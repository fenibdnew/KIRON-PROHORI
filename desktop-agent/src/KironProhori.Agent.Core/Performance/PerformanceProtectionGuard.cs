using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using KironProhori.Agent.Core.Models;

namespace KironProhori.Agent.Core.Performance;

/// <summary>
/// Zero-Lag / Anti-Hang Performance Engine, Eco-Power Mode (Green Computing) &amp; Resource Throttle Guard.
/// Features:
/// - Runs file, USB, and memory scans strictly off the UI thread (Task.Run) with ThreadPriority.BelowNormal.
/// - Enforces bounded 64 KB streaming buffers and controlled concurrency (MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount / 2)).
/// - Auto-throttles background scans when fullscreen apps or high CPU load (&gt; 40%) are detected so Windows never hangs or lags.
/// - Preserves unchanged clean file cache (avoids repeatedly scanning unchanged files with identical path, size, and LastWriteTimeUtc).
/// - Cooperative Pause / Resume / Stop support.
/// </summary>
public sealed class PerformanceProtectionGuard
{
    public const int StreamingBufferSizeBytes = 65536; // 64 KB bounded streaming buffer
    public const int EcoCpuThresholdPercent = 40;

    /// <summary>
    /// Controlled default concurrency cap so multi-core systems scan briskly without starving Windows or UI threads.
    /// </summary>
    public static int RecommendedMaxDegreeOfParallelism => Math.Max(1, Environment.ProcessorCount / 2);

    private readonly ConcurrentDictionary<string, (long Length, DateTime LastWriteUtc, string SignatureEpoch)> _cleanFileCache =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ManualResetEventSlim _pauseGate = new(initialState: true); // Set = running, Reset = paused
    private readonly object _telemetryLock = new();

    private DateTimeOffset _lastAdaptiveCheckUtc = DateTimeOffset.MinValue;
    private ulong _prevIdleTime;
    private ulong _prevKernelTime;
    private ulong _prevUserTime;
    private bool _hasCpuBaseline;

    public ScanThrottleProfile CurrentProfile { get; set; } = ScanThrottleProfile.BalancedDefault;
    public int MaxCpuLimitPercent { get; set; } = 35;
    public int MaxConcurrentFiles { get; set; } = RecommendedMaxDegreeOfParallelism;
    public bool RespectBatteryPower { get; set; } = true;
    public bool EnableUnchangedFileCache { get; set; } = true;
    public bool AutoThrottleOnFullscreenOrHighCpu { get; set; } = true;
    public bool IsOnBatteryPowerSimulated { get; set; } = false;
    public bool IsSystemUnderHeavyLoadSimulated { get; set; } = false;
    public bool IsFullscreenAppSimulated { get; set; } = false;
    public string CurrentSignatureEpoch { get; set; } = "v2.0.0-zerolag";
    public bool EcoPowerModeEnabled { get; set; } = true;

    public bool IsFullscreenAutoThrottleActive { get; private set; }
    public bool IsHighCpuLoadDetected { get; private set; }
    public double LastSampledCpuPercent { get; private set; }

    public bool IsPaused => !_pauseGate.IsSet;
    public int CachedCleanFileCount => _cleanFileCache.Count;

    public string EcoStatusBadgeLabel =>
        EcoPowerModeEnabled
            ? "Eco-Mode Active · Low Energy"
            : "Standard Balanced Power";

    /// <summary>
    /// Sets the active scan throttle profile and updates concurrency/CPU caps cleanly.
    /// </summary>
    public void SetThrottleProfile(ScanThrottleProfile profile)
    {
        CurrentProfile = profile;
        MaxConcurrentFiles = profile switch
        {
            ScanThrottleProfile.LowImpactBackground => 1,
            ScanThrottleProfile.BalancedDefault => RecommendedMaxDegreeOfParallelism,
            ScanThrottleProfile.HighSpeedForeground => RecommendedMaxDegreeOfParallelism,
            _ => RecommendedMaxDegreeOfParallelism
        };
    }

    /// <summary>
    /// Toggles Eco-Power Mode (Green Computing) and adjusts scan throttle profile and CPU cap.
    /// </summary>
    public void SetEcoPowerMode(bool enabled)
    {
        EcoPowerModeEnabled = enabled;
        if (enabled)
        {
            CurrentProfile = ScanThrottleProfile.LowImpactBackground;
            MaxCpuLimitPercent = Math.Min(MaxCpuLimitPercent, EcoCpuThresholdPercent);
            RespectBatteryPower = true;
            TrySetBackgroundLowPriority(true);
        }
        else
        {
            CurrentProfile = ScanThrottleProfile.BalancedDefault;
            MaxCpuLimitPercent = 40;
            TrySetBackgroundLowPriority(false);
        }
    }

    /// <summary>
    /// Computes the effective MaxDegreeOfParallelism for controlled background scan concurrency.
    /// Automatically scales down to 1 worker when fullscreen apps, high CPU load, or low-impact mode are active.
    /// </summary>
    public int ComputeEffectiveParallelism()
    {
        RefreshAdaptiveLoadStateIfDue();

        if (CurrentProfile == ScanThrottleProfile.LowImpactBackground ||
            IsFullscreenAutoThrottleActive ||
            IsHighCpuLoadDetected ||
            IsSystemUnderHeavyLoadSimulated ||
            (RespectBatteryPower && IsOnBatteryPowerSimulated))
        {
            return 1;
        }

        int cap = RecommendedMaxDegreeOfParallelism;
        int requested = MaxConcurrentFiles > 0 ? MaxConcurrentFiles : cap;
        return Math.Clamp(requested, 1, cap);
    }

    /// <summary>
    /// Runs scan or audit work strictly off the UI thread via Task.Run with ThreadPriority.BelowNormal,
    /// restoring the worker thread priority safely in a finally block.
    /// </summary>
    public static Task<T> RunBelowNormalBackgroundAsync<T>(
        Func<Task<T>> asyncWork,
        CancellationToken cancellationToken = default)
    {
        if (asyncWork is null) throw new ArgumentNullException(nameof(asyncWork));

        return Task.Run(async () =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            ThreadPriority previousPriority = ThreadPriority.Normal;
            bool priorityChanged = false;
            try
            {
                previousPriority = Thread.CurrentThread.Priority;
                if (previousPriority != ThreadPriority.BelowNormal)
                {
                    Thread.CurrentThread.Priority = ThreadPriority.BelowNormal;
                    priorityChanged = true;
                }
            }
            catch
            {
                // Non-fatal on restricted platforms
            }

            try
            {
                return await asyncWork().ConfigureAwait(false);
            }
            finally
            {
                if (priorityChanged)
                {
                    try
                    {
                        Thread.CurrentThread.Priority = previousPriority;
                    }
                    catch
                    {
                        // Ignore cleanup priority restoration failures
                    }
                }
            }
        }, cancellationToken);
    }

    /// <summary>
    /// Runs synchronous CPU/I/O inspection work strictly off the UI thread at ThreadPriority.BelowNormal.
    /// </summary>
    public static Task<T> RunBelowNormalBackgroundAsync<T>(
        Func<T> syncWork,
        CancellationToken cancellationToken = default)
    {
        if (syncWork is null) throw new ArgumentNullException(nameof(syncWork));
        return RunBelowNormalBackgroundAsync(() => Task.FromResult(syncWork()), cancellationToken);
    }

    /// <summary>
    /// Pauses an active scan without losing progress.
    /// </summary>
    public void PauseScan() => _pauseGate.Reset();

    /// <summary>
    /// Resumes a paused scan.
    /// </summary>
    public void ResumeScan() => _pauseGate.Set();

    /// <summary>
    /// Sets current process priority to BelowNormal during background scans and restores Normal when complete.
    /// </summary>
    public static void TrySetBackgroundLowPriority(bool enableLowPriority)
    {
        try
        {
            using var currentProcess = Process.GetCurrentProcess();
            currentProcess.PriorityClass = enableLowPriority
                ? ProcessPriorityClass.BelowNormal
                : ProcessPriorityClass.Normal;
        }
        catch
        {
            // Ignore if OS restricts priority adjustment
        }
    }

    /// <summary>
    /// Waits if the scan is paused by the user, and applies adaptive Zero-Lag / Fullscreen / High-CPU (&gt;40%) / battery pacing.
    /// </summary>
    public async Task WaitForPauseAndThrottleAsync(CancellationToken cancellationToken)
    {
        while (!_pauseGate.IsSet)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await Task.Delay(50, cancellationToken).ConfigureAwait(false);
        }

        RefreshAdaptiveLoadStateIfDue();

        int delayMs = CurrentProfile switch
        {
            ScanThrottleProfile.LowImpactBackground => 8,
            ScanThrottleProfile.BalancedDefault => 2,
            ScanThrottleProfile.HighSpeedForeground => 0,
            _ => 2
        };

        if (EcoPowerModeEnabled)
        {
            delayMs = Math.Max(delayMs, 6);
        }

        if (AutoThrottleOnFullscreenOrHighCpu && (IsFullscreenAutoThrottleActive || IsHighCpuLoadDetected))
        {
            delayMs = Math.Max(delayMs, 20);
        }

        if ((RespectBatteryPower && IsOnBatteryPowerSimulated) || IsSystemUnderHeavyLoadSimulated)
        {
            delayMs = Math.Max(delayMs, 15);
        }

        if (delayMs > 0)
        {
            await Task.Delay(delayMs, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Checks whether a clean file is unchanged since the last scan under the same signature epoch.
    /// </summary>
    public bool CanSkipUnchangedCleanFile(FileInfo fileInfo)
    {
        if (!EnableUnchangedFileCache) return false;

        if (_cleanFileCache.TryGetValue(fileInfo.FullName, out var cached))
        {
            return cached.Length == fileInfo.Length &&
                   cached.LastWriteUtc == fileInfo.LastWriteTimeUtc &&
                   cached.SignatureEpoch == CurrentSignatureEpoch;
        }
        return false;
    }

    public void RecordCleanFile(FileInfo fileInfo)
    {
        if (!EnableUnchangedFileCache) return;
        _cleanFileCache[fileInfo.FullName] = (fileInfo.Length, fileInfo.LastWriteTimeUtc, CurrentSignatureEpoch);
    }

    public void InvalidateCacheForNewSignatures(string newSignatureEpoch)
    {
        CurrentSignatureEpoch = newSignatureEpoch;
        _cleanFileCache.Clear();
    }

    /// <summary>
    /// Evaluates fullscreen foreground window state and live system CPU load at most once every 2 seconds
    /// so anti-hang throttling stays accurate with negligible overhead.
    /// </summary>
    public void RefreshAdaptiveLoadStateIfDue(bool force = false)
    {
        if (!AutoThrottleOnFullscreenOrHighCpu)
        {
            IsFullscreenAutoThrottleActive = false;
            IsHighCpuLoadDetected = false;
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (!force && (now - _lastAdaptiveCheckUtc) < TimeSpan.FromSeconds(2))
        {
            return;
        }

        lock (_telemetryLock)
        {
            if (!force && (now - _lastAdaptiveCheckUtc) < TimeSpan.FromSeconds(2))
            {
                return;
            }

            _lastAdaptiveCheckUtc = now;

            bool fullscreen = IsFullscreenAppSimulated || CheckWindowsFullscreenForegroundWindow();
            double cpuPct = SampleSystemCpuLoadPercent();
            bool highCpu = IsSystemUnderHeavyLoadSimulated || cpuPct >= Math.Max(EcoCpuThresholdPercent, MaxCpuLimitPercent);

            LastSampledCpuPercent = Math.Round(cpuPct, 1);
            IsFullscreenAutoThrottleActive = fullscreen;
            IsHighCpuLoadDetected = highCpu;
        }
    }

    /// <summary>
    /// Captures live process memory and CPU throttling optimization metrics for Phase 3 Resource Usage Optimization.
    /// </summary>
    public (double WorkingSetMemoryMb, string ProcessPriority, int CachedCleanFiles, bool EcoModeActive, int MaxCpuCapPercent) GetResourceOptimizationSnapshot()
    {
        double workingSetMb = 0;
        string priority = "Normal";
        try
        {
            using var proc = Process.GetCurrentProcess();
            workingSetMb = Math.Round(proc.WorkingSet64 / (1024.0 * 1024.0), 2);
            priority = proc.PriorityClass.ToString();
        }
        catch
        {
            // Fallback on restricted environments
        }

        return (workingSetMb, priority, CachedCleanFileCount, EcoPowerModeEnabled, MaxCpuLimitPercent);
    }

    // -------------------------------------------------------------------------
    // Native Windows CPU & Fullscreen Detection Helpers (Synchronous, P/Invoke)
    // -------------------------------------------------------------------------

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTimeStruct
    {
        public uint LowDateTime;
        public uint HighDateTime;
        public ulong ToUInt64() => ((ulong)HighDateTime << 32) | LowDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MonitorInfo
    {
        public int cbSize;
        public NativeRect rcMonitor;
        public NativeRect rcWork;
        public uint dwFlags;
    }

    [DllImport("kernel32.dll", SetLastError = false)]
    private static extern bool GetSystemTimes(out FileTimeStruct idleTime, out FileTimeStruct kernelTime, out FileTimeStruct userTime);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hWnd, out NativeRect lpRect);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint dwFlags);

    [DllImport("user32.dll")]
    private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MonitorInfo lpmi);

    private double SampleSystemCpuLoadPercent()
    {
        if (!OperatingSystem.IsWindows())
        {
            return IsSystemUnderHeavyLoadSimulated ? 82.0 : 0.0;
        }

        try
        {
            if (!GetSystemTimes(out var idleFt, out var kernelFt, out var userFt))
            {
                return 0.0;
            }

            ulong idle = idleFt.ToUInt64();
            ulong kernel = kernelFt.ToUInt64();
            ulong user = userFt.ToUInt64();

            if (!_hasCpuBaseline)
            {
                _prevIdleTime = idle;
                _prevKernelTime = kernel;
                _prevUserTime = user;
                _hasCpuBaseline = true;
                return 0.0;
            }

            ulong idleDelta = idle >= _prevIdleTime ? idle - _prevIdleTime : 0;
            ulong kernelDelta = kernel >= _prevKernelTime ? kernel - _prevKernelTime : 0;
            ulong userDelta = user >= _prevUserTime ? user - _prevUserTime : 0;

            _prevIdleTime = idle;
            _prevKernelTime = kernel;
            _prevUserTime = user;

            ulong total = kernelDelta + userDelta;
            if (total == 0) return 0.0;

            double busy = total > idleDelta ? (double)(total - idleDelta) : 0.0;
            return Math.Clamp((busy / total) * 100.0, 0.0, 100.0);
        }
        catch
        {
            return 0.0;
        }
    }

    private static bool CheckWindowsFullscreenForegroundWindow()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            IntPtr hwnd = GetForegroundWindow();
            if (hwnd == IntPtr.Zero) return false;
            if (!GetWindowRect(hwnd, out var winRect)) return false;

            IntPtr hMon = MonitorFromWindow(hwnd, 2); // MONITOR_DEFAULTTONEAREST
            if (hMon == IntPtr.Zero) return false;

            var mi = new MonitorInfo { cbSize = Marshal.SizeOf<MonitorInfo>() };
            if (!GetMonitorInfo(hMon, ref mi)) return false;

            int winW = winRect.Right - winRect.Left;
            int winH = winRect.Bottom - winRect.Top;
            int monW = mi.rcMonitor.Right - mi.rcMonitor.Left;
            int monH = mi.rcMonitor.Bottom - mi.rcMonitor.Top;

            return winW >= monW && winH >= monH && monW > 0 && monH > 0;
        }
        catch
        {
            return false;
        }
    }
}
