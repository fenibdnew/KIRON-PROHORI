using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using KironProhori.Agent.Core.Models;
using KironProhori.Agent.Core.Performance;
using KironProhori.Agent.Core.Quarantine;
using KironProhori.Agent.Core.Scanning;
using Microsoft.Win32;

namespace KironProhori.Agent.Core.WindowsSecurity;

// =================================================================================================
// 1. AUTO-NEUTRALIZE GUARD (AUTOMATIC KILL & QUARANTINE WITH STRICT OS BINARY SAFETY)
// =================================================================================================

public sealed record AutoNeutralizeResult(
    string FilePath,
    string DetectionName,
    bool Neutralized,
    bool Quarantined,
    bool BlockedByOsSafetyGuard,
    string QuarantineId,
    string Summary,
    DateTimeOffset ExecutedAtUtc
);

/// <summary>
/// v2.0.0 — Automatic Kill &amp; Quarantine coordinator for confirmed malware, EICAR, and USB worm threats.
/// Strictly verifies Windows Authenticode / OS system paths before neutralizing so critical Windows binaries
/// can NEVER be terminated or quarantined.
/// </summary>
public sealed class AutoNeutralizeGuard
{
    public bool IsAutoNeutralizeEnabled { get; set; } = true;

    public async Task<AutoNeutralizeResult> TryNeutralizeThreatAsync(
        ScanFinding finding,
        QuarantineManager quarantineManager,
        bool isConfirmedOrUsbThreat = true,
        CancellationToken cancellationToken = default)
    {
        if (finding is null) throw new ArgumentNullException(nameof(finding));
        if (quarantineManager is null) throw new ArgumentNullException(nameof(quarantineManager));

        var sig = AuthenticodeSignatureVerifier.VerifyFileSignature(finding.FilePath);
        if (sig.IsProtectedSystemBinary || !sig.CanSafelyTerminateOrQuarantine)
        {
            return new AutoNeutralizeResult(
                FilePath: finding.FilePath,
                DetectionName: finding.DetectionName,
                Neutralized: false,
                Quarantined: false,
                BlockedByOsSafetyGuard: true,
                QuarantineId: string.Empty,
                Summary: $"OS_SAFETY_BLOCKED: Refused to neutralize protected Windows/Microsoft binary '{finding.FilePath}'.",
                ExecutedAtUtc: DateTimeOffset.UtcNow
            );
        }

        if (!IsAutoNeutralizeEnabled || !isConfirmedOrUsbThreat)
        {
            return new AutoNeutralizeResult(
                FilePath: finding.FilePath,
                DetectionName: finding.DetectionName,
                Neutralized: false,
                Quarantined: false,
                BlockedByOsSafetyGuard: false,
                QuarantineId: string.Empty,
                Summary: "Auto-Neutralize paused or finding requires manual review before quarantine.",
                ExecutedAtUtc: DateTimeOffset.UtcNow
            );
        }

        if (!File.Exists(finding.FilePath))
        {
            return new AutoNeutralizeResult(
                FilePath: finding.FilePath,
                DetectionName: finding.DetectionName,
                Neutralized: false,
                Quarantined: false,
                BlockedByOsSafetyGuard: false,
                QuarantineId: string.Empty,
                Summary: "Target file was already removed prior to neutralization.",
                ExecutedAtUtc: DateTimeOffset.UtcNow
            );
        }

        cancellationToken.ThrowIfCancellationRequested();
        var entry = await quarantineManager.QuarantineFileAsync(finding, userConfirmed: true).ConfigureAwait(false);
        return new AutoNeutralizeResult(
            FilePath: finding.FilePath,
            DetectionName: finding.DetectionName,
            Neutralized: true,
            Quarantined: true,
            BlockedByOsSafetyGuard: false,
            QuarantineId: entry.QuarantineId,
            Summary: $"Auto-Neutralized '{finding.FileName}' ({finding.DetectionName}) into encrypted Quarantine Vault ({entry.QuarantineId}).",
            ExecutedAtUtc: DateTimeOffset.UtcNow
        );
    }
}

// =================================================================================================
// 2. USB AUTO-HEAL & USB VACCINE GUARD
// =================================================================================================

public sealed record UsbAutoHealReport(
    string DriveRootPath,
    int FilesScanned,
    int ThreatsDetected,
    int ThreatsQuarantined,
    IReadOnlyList<string> UnhiddenUserFolders,
    bool IsDriveVaccinated,
    string Summary,
    DateTimeOffset CompletedAtUtc
);

public sealed record UsbVaccineResult(
    string DriveRootPath,
    string GuardFolderPath,
    bool IsVaccinated,
    string Summary
);

/// <summary>
/// v2.0.0 — USB Auto-Heal &amp; USB Vaccine Guard.
/// Scans removable drives for .lnk shortcut worms and malicious autorun.inf, quarantines confirmed malware,
/// restores hidden user folders (FileAttributes.Normal), and vaccinates the drive with a read-only autorun.inf guard folder.
/// </summary>
public static class UsbAutoHealAndVaccineGuard
{
    private const string VaccineMarkerFileName = ".kp_usb_vaccine_guard.txt";

    public static async Task<UsbAutoHealReport> ScanAndAutoHealUsbDriveAsync(
        string driveRootPath,
        ModularScanPipeline scanPipeline,
        QuarantineManager quarantineManager,
        bool autoQuarantineThreats = true,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(driveRootPath) || !Directory.Exists(driveRootPath))
        {
            throw new DirectoryNotFoundException($"USB drive root directory does not exist: '{driveRootPath}'");
        }

        return await PerformanceProtectionGuard.RunBelowNormalBackgroundAsync(async () =>
        {
            string normalizedRoot = Path.GetFullPath(driveRootPath);
            var scanReport = await scanPipeline.ScanDirectoriesAsync(
                ScanType.CustomFolderScan,
                new[] { normalizedRoot },
                cancellationToken: cancellationToken).ConfigureAwait(false);

            int quarantinedCount = 0;
            var neutralizer = new AutoNeutralizeGuard { IsAutoNeutralizeEnabled = autoQuarantineThreats };

            if (autoQuarantineThreats)
            {
                foreach (var finding in scanReport.Findings)
                {
                    bool isUsbOrConfirmed =
                        finding.Verdict == DetectionVerdict.ConfirmedDetection ||
                        finding.DetectionName.Contains("UsbWorm", StringComparison.OrdinalIgnoreCase) ||
                        finding.FileName.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ||
                        finding.FileName.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase);

                    if (!isUsbOrConfirmed || !File.Exists(finding.FilePath)) continue;

                    var res = await neutralizer.TryNeutralizeThreatAsync(
                        finding,
                        quarantineManager,
                        isConfirmedOrUsbThreat: true,
                        cancellationToken).ConfigureAwait(false);

                    if (res.Quarantined)
                    {
                        quarantinedCount++;
                    }
                }
            }

            // Unhide user folders hidden by USB shortcut worms (never touches System Volume Information / $RECYCLE.BIN)
            var unhiddenFolders = ModularScanPipeline.RecoverHiddenUsbFolders(normalizedRoot);
            bool vaccinated = IsUsbDriveVaccinated(normalizedRoot);

            string summary =
                $"USB Auto-Heal finished on '{normalizedRoot}': {scanReport.TotalFilesScanned} file(s) scanned, " +
                $"{scanReport.Findings.Count} threat(s) detected, {quarantinedCount} quarantined, " +
                $"{unhiddenFolders.Count} hidden folder(s) restored. Vaccine: {(vaccinated ? "ACTIVE" : "Not Applied")}.";

            return new UsbAutoHealReport(
                DriveRootPath: normalizedRoot,
                FilesScanned: scanReport.TotalFilesScanned,
                ThreatsDetected: scanReport.Findings.Count,
                ThreatsQuarantined: quarantinedCount,
                UnhiddenUserFolders: unhiddenFolders,
                IsDriveVaccinated: vaccinated,
                Summary: summary,
                CompletedAtUtc: DateTimeOffset.UtcNow
            );
        }, cancellationToken).ConfigureAwait(false);
    }

    public static bool IsUsbDriveVaccinated(string driveRootPath)
    {
        if (string.IsNullOrWhiteSpace(driveRootPath)) return false;
        string guardDir = Path.Combine(driveRootPath, "autorun.inf");
        return Directory.Exists(guardDir) && File.Exists(Path.Combine(guardDir, VaccineMarkerFileName));
    }

    /// <summary>
    /// Creates a protected read-only `autorun.inf` directory on a USB drive root so classic USB worms
    /// cannot create a malicious `autorun.inf` file at the drive root.
    /// </summary>
    public static UsbVaccineResult VaccinateUsbDrive(string driveRootPath)
    {
        if (string.IsNullOrWhiteSpace(driveRootPath) || !Directory.Exists(driveRootPath))
        {
            throw new DirectoryNotFoundException($"USB drive root does not exist: '{driveRootPath}'");
        }

        string normalizedRoot = Path.GetFullPath(driveRootPath);
        if (AuthenticodeSignatureVerifier.IsProtectedSystemPath(normalizedRoot))
        {
            throw new InvalidOperationException("Refused to apply USB vaccine to a protected Windows system directory.");
        }

        string guardDir = Path.Combine(normalizedRoot, "autorun.inf");
        if (File.Exists(guardDir))
        {
            File.SetAttributes(guardDir, FileAttributes.Normal);
            File.Delete(guardDir);
        }

        Directory.CreateDirectory(guardDir);
        string markerPath = Path.Combine(guardDir, VaccineMarkerFileName);
        if (File.Exists(markerPath))
        {
            File.SetAttributes(markerPath, FileAttributes.Normal);
        }

        File.WriteAllText(
            markerPath,
            "KIRON PROHORI v2.0 USB VACCINE GUARD DIRECTORY\nThis read-only folder prevents autorun.inf USB worms from creating an autorun script on this drive.\n",
            Encoding.UTF8);

        try
        {
            File.SetAttributes(markerPath, FileAttributes.ReadOnly | FileAttributes.Hidden);
            new DirectoryInfo(guardDir).Attributes = FileAttributes.Directory | FileAttributes.ReadOnly | FileAttributes.Hidden;
        }
        catch
        {
            // Non-Windows filesystems may ignore Hidden/ReadOnly flags cleanly
        }

        return new UsbVaccineResult(
            DriveRootPath: normalizedRoot,
            GuardFolderPath: guardDir,
            IsVaccinated: true,
            Summary: $"USB Drive '{normalizedRoot}' vaccinated cleanly with protected read-only 'autorun.inf' guard folder."
        );
    }

    public static bool RemoveUsbVaccine(string driveRootPath)
    {
        string guardDir = Path.Combine(driveRootPath, "autorun.inf");
        if (!Directory.Exists(guardDir)) return false;

        try
        {
            string markerPath = Path.Combine(guardDir, VaccineMarkerFileName);
            if (File.Exists(markerPath))
            {
                File.SetAttributes(markerPath, FileAttributes.Normal);
                File.Delete(markerPath);
            }
            new DirectoryInfo(guardDir).Attributes = FileAttributes.Directory;
            Directory.Delete(guardDir, recursive: false);
            return true;
        }
        catch
        {
            return false;
        }
    }
}

// =================================================================================================
// 3. REVERSIBLE WINDOWS HOSTS MALWARE & PHISHING BLOCKER
// =================================================================================================

public sealed record HostsBlockerStatus(
    string HostsFilePath,
    string BackupFilePath,
    bool IsProtectionActive,
    int ManagedBlockedDomainCount,
    bool HasBackupFile,
    string Summary
);

/// <summary>
/// v2.0.0 — Reversible System-Wide Windows Hosts Malware &amp; Phishing Blocker.
/// Manages ONLY a strictly delimited KIRON PROHORI block inside the Windows hosts file,
/// always creates a clean backup before editing, preserves all existing user entries, and supports 1-click restore.
/// </summary>
public sealed class WindowsHostsMalwareBlocker
{
    public const string BlockStartMarker = "# >>> KIRON PROHORI v2.0 MALWARE & PHISHING SHIELD START";
    public const string BlockEndMarker = "# <<< KIRON PROHORI v2.0 MALWARE & PHISHING SHIELD END";

    private static readonly Regex ValidDomainRegex = new(
        @"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static readonly IReadOnlyList<string> DefaultMaliciousPhishingDomains = new[]
    {
        "phishing-login-verify.kiron-test.invalid",
        "malware-payload-drop.kiron-test.invalid",
        "malvertising-redirect-chain.kiron-test.invalid",
        "c2-tracker-beacon.kiron-test.invalid",
        "fake-captcha-clickfix.kiron-test.invalid",
        "bkash-bonus-claim.kiron-test.invalid",
        "nagad-reward-verify.kiron-test.invalid",
        "microsoft-security-verify.kiron-test.invalid",
        "paypal-account-unlock.kiron-test.invalid"
    };

    public string HostsFilePath { get; }
    public string BackupFilePath { get; }

    public WindowsHostsMalwareBlocker(string? hostsFilePathOverride = null)
    {
        if (!string.IsNullOrWhiteSpace(hostsFilePathOverride))
        {
            HostsFilePath = Path.GetFullPath(hostsFilePathOverride);
        }
        else
        {
            string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
            HostsFilePath = string.IsNullOrWhiteSpace(sysDir)
                ? Path.Combine(Path.GetTempPath(), "kiron-hosts-preview")
                : Path.Combine(sysDir, "drivers", "etc", "hosts");
        }
        BackupFilePath = HostsFilePath + ".kiron_backup";
    }

    public static IReadOnlyList<string> ParseManagedBlockedDomains(string hostsContent)
    {
        var results = new List<string>();
        if (string.IsNullOrWhiteSpace(hostsContent)) return results;

        bool insideBlock = false;
        foreach (string rawLine in hostsContent.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line == BlockStartMarker)
            {
                insideBlock = true;
                continue;
            }
            if (line == BlockEndMarker)
            {
                insideBlock = false;
                continue;
            }
            if (!insideBlock || string.IsNullOrWhiteSpace(line) || line.StartsWith('#')) continue;

            string[] parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1"))
            {
                string domain = parts[1].Trim().ToLowerInvariant();
                if (ValidDomainRegex.IsMatch(domain))
                {
                    results.Add(domain);
                }
            }
        }

        return results.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static string BuildUpdatedHostsContent(string existingContent, IEnumerable<string> domainsToBlock)
    {
        string cleanedBase = StripManagedBlock(existingContent ?? string.Empty).TrimEnd('\r', '\n');
        var validDomains = (domainsToBlock ?? Array.Empty<string>())
            .Select(d => (d ?? string.Empty).Trim().ToLowerInvariant())
            .Where(d => ValidDomainRegex.IsMatch(d) && d != "localhost")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (validDomains.Count == 0)
        {
            return cleanedBase + Environment.NewLine;
        }

        var sb = new StringBuilder();
        if (!string.IsNullOrEmpty(cleanedBase))
        {
            sb.AppendLine(cleanedBase);
            sb.AppendLine();
        }

        sb.AppendLine(BlockStartMarker);
        sb.AppendLine("# Managed strictly by KIRON PROHORI v2.0 (Reversible — backup stored in hosts.kiron_backup)");
        foreach (string domain in validDomains)
        {
            sb.Append("0.0.0.0 ").AppendLine(domain);
        }
        sb.AppendLine(BlockEndMarker);
        return sb.ToString();
    }

    public static string StripManagedBlock(string existingContent)
    {
        if (string.IsNullOrEmpty(existingContent)) return string.Empty;

        var keptLines = new List<string>();
        bool insideBlock = false;
        foreach (string rawLine in existingContent.Replace("\r\n", "\n").Split('\n'))
        {
            string trimmed = rawLine.Trim();
            if (trimmed == BlockStartMarker)
            {
                insideBlock = true;
                continue;
            }
            if (trimmed == BlockEndMarker)
            {
                insideBlock = false;
                continue;
            }
            if (!insideBlock)
            {
                keptLines.Add(rawLine);
            }
        }

        return string.Join(Environment.NewLine, keptLines);
    }

    public HostsBlockerStatus GetStatus()
    {
        string content = File.Exists(HostsFilePath) ? File.ReadAllText(HostsFilePath, Encoding.UTF8) : string.Empty;
        var blocked = ParseManagedBlockedDomains(content);
        bool hasBackup = File.Exists(BackupFilePath);

        return new HostsBlockerStatus(
            HostsFilePath: HostsFilePath,
            BackupFilePath: BackupFilePath,
            IsProtectionActive: blocked.Count > 0,
            ManagedBlockedDomainCount: blocked.Count,
            HasBackupFile: hasBackup,
            Summary: blocked.Count > 0
                ? $"Hosts Malware/Phishing Blocker ACTIVE ({blocked.Count} verified threat domain(s) sinkholed to 0.0.0.0)."
                : "Hosts Malware/Phishing Blocker ready (not yet enabled)."
        );
    }

    public async Task<HostsBlockerStatus> ApplyMalwareBlockListAsync(
        IEnumerable<string>? customDomains = null,
        bool userConfirmed = true,
        CancellationToken cancellationToken = default)
    {
        if (!userConfirmed)
        {
            throw new InvalidOperationException("USER_CONFIRMATION_REQUIRED: Explicit user confirmation is required before updating the Windows hosts file.");
        }

        string? parentDir = Path.GetDirectoryName(HostsFilePath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        string existing = File.Exists(HostsFilePath)
            ? await File.ReadAllTextAsync(HostsFilePath, Encoding.UTF8, cancellationToken).ConfigureAwait(false)
            : "# Windows Hosts File\n127.0.0.1 localhost\n";

        if (!File.Exists(BackupFilePath))
        {
            await File.WriteAllTextAsync(BackupFilePath, existing, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
        }

        var domains = customDomains ?? DefaultMaliciousPhishingDomains;
        string updated = BuildUpdatedHostsContent(existing, domains);
        await File.WriteAllTextAsync(HostsFilePath, updated, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
        return GetStatus();
    }

    public async Task<HostsBlockerStatus> RemoveManagedBlockOrRestoreAsync(
        bool restoreOriginalBackup = true,
        CancellationToken cancellationToken = default)
    {
        if (restoreOriginalBackup && File.Exists(BackupFilePath))
        {
            string original = await File.ReadAllTextAsync(BackupFilePath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
            await File.WriteAllTextAsync(HostsFilePath, original, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
        }
        else if (File.Exists(HostsFilePath))
        {
            string existing = await File.ReadAllTextAsync(HostsFilePath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
            string stripped = StripManagedBlock(existing).TrimEnd('\r', '\n') + Environment.NewLine;
            await File.WriteAllTextAsync(HostsFilePath, stripped, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
        }

        return GetStatus();
    }
}

// =================================================================================================
// 4. CLIPBOARD & CLICKFIX ATTACK GUARD
// =================================================================================================

public sealed record ClipboardThreatAssessment(
    bool IsSuspicious,
    string Severity,
    int RiskScore0To100,
    string Category,
    string MatchedIndicator,
    string Explanation,
    bool RecommendClearClipboard,
    DateTimeOffset EvaluatedAtUtc
);

/// <summary>
/// v2.0.0 — Clipboard &amp; ClickFix Attack Guard.
/// Detects paste-jacked PowerShell/MSHTA/CMD/CertUtil/Rundll32 ClickFix commands (commonly delivered by
/// fake browser CAPTCHA prompts instructing users to press Win+R and Ctrl+V) and warns/clears safely.
/// </summary>
public static class ClipboardClickFixGuard
{
    private static readonly (string Category, int Score, Regex Pattern, string Explanation)[] ClickFixRules =
    {
        (
            "CLICKFIX_POWERSHELL_DROPPER",
            94,
            new Regex(@"(powershell|pwsh)(\.exe)?\s+[^\r\n]*(-enc\b|-encodedcommand\b|-w\s+hidden\b|-windowstyle\s+hidden\b|iex\s*\(|invoke-expression\b|irm\s+http|invoke-restmethod\s+http|downloadstring\s*\()", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(200)),
            "Clipboard contains a hidden/encoded PowerShell remote-execution command (classic ClickFix / Fake CAPTCHA malware attack)."
        ),
        (
            "CLICKFIX_MSHTA_PAYLOAD",
            92,
            new Regex(@"mshta(\.exe)?\s+[^\r\n]*(https?://|javascript:|vbscript:|\.hta\b)", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(200)),
            "Clipboard contains an MSHTA remote script launcher (frequently abused in ClickFix Win+R clipboard hijacks)."
        ),
        (
            "CLICKFIX_LOLBIN_DOWNLOADER",
            86,
            new Regex(@"(cmd(\.exe)?\s+/c\s+[^\r\n]*(curl\b|certutil\b|bitsadmin\b|powershell\b|mshta\b))|(certutil(\.exe)?\s+[^\r\n]*-urlcache\b)|(rundll32(\.exe)?\s+[^\r\n]*javascript:)", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(200)),
            "Clipboard contains a Windows Living-Off-The-Land (LOLBin) command-line downloader."
        ),
        (
            "SUSPICIOUS_SCRIPT_EXECUTION",
            75,
            new Regex(@"(wscript|cscript)(\.exe)?\s+[^\r\n]*(\.vbs|\.vbe|\.js|\.jse|\.wsf)", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(200)),
            "Clipboard contains a Windows Script Host execution command targeting an obfuscated script."
        )
    };

    public static ClipboardThreatAssessment InspectClipboardText(string? clipboardText)
    {
        var now = DateTimeOffset.UtcNow;
        if (string.IsNullOrWhiteSpace(clipboardText))
        {
            return new ClipboardThreatAssessment(
                IsSuspicious: false,
                Severity: "CLEAN",
                RiskScore0To100: 0,
                Category: "CLEAN",
                MatchedIndicator: string.Empty,
                Explanation: "Clipboard is empty or contains normal text.",
                RecommendClearClipboard: false,
                EvaluatedAtUtc: now);
        }

        string sample = clipboardText.Length > 4096 ? clipboardText[..4096] : clipboardText;
        foreach (var (category, score, regex, explanation) in ClickFixRules)
        {
            try
            {
                var match = regex.Match(sample);
                if (match.Success)
                {
                    string snippet = match.Value.Length <= 80 ? match.Value : match.Value[..80] + "...";
                    return new ClipboardThreatAssessment(
                        IsSuspicious: true,
                        Severity: score >= 85 ? "CRITICAL" : "HIGH",
                        RiskScore0To100: score,
                        Category: category,
                        MatchedIndicator: snippet,
                        Explanation: explanation,
                        RecommendClearClipboard: true,
                        EvaluatedAtUtc: now);
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // Bounded timeout keeps UI responsive
            }
        }

        return new ClipboardThreatAssessment(
            IsSuspicious: false,
            Severity: "CLEAN",
            RiskScore0To100: 0,
            Category: "CLEAN",
            MatchedIndicator: string.Empty,
            Explanation: "No ClickFix or malicious command-line hijack patterns detected in clipboard.",
            RecommendClearClipboard: false,
            EvaluatedAtUtc: now);
    }
}

// =================================================================================================
// 5. GAMING / SILENT ECO MODE DETECTOR & SYSTEM SECURITY HARDENING AUDITOR
// =================================================================================================

public sealed record GamingSilentModeState(
    bool IsFullscreenAppDetected,
    bool IsSilentModeActive,
    string ActiveStatusSummary
);

public static class GamingSilentEcoDetector
{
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

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hWnd, out NativeRect lpRect);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint dwFlags);

    [DllImport("user32.dll")]
    private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MonitorInfo lpmi);

    public static bool IsFullscreenWindowActive()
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

    public static GamingSilentModeState EvaluateAndApply(PerformanceProtectionGuard performanceGuard, bool userGamingModeEnabled)
    {
        bool fullscreen = IsFullscreenWindowActive();
        bool silentActive = userGamingModeEnabled || fullscreen;
        if (silentActive)
        {
            performanceGuard.SetEcoPowerMode(true);
            performanceGuard.SetThrottleProfile(ScanThrottleProfile.LowImpactBackground);
        }

        string summary = fullscreen
            ? "Gaming / Silent Eco Mode AUTO-ACTIVE (Fullscreen app detected: popups deferred, low CPU scan priority)."
            : userGamingModeEnabled
                ? "Gaming / Silent Eco Mode ENABLED by user (non-critical notifications suppressed, Eco CPU cap active)."
                : "Normal Interactive Mode (all real-time alerts enabled).";

        return new GamingSilentModeState(fullscreen, silentActive, summary);
    }
}

public sealed record SystemHardeningAuditItem(
    string CheckId,
    string Title,
    bool IsHardened,
    string CurrentValue,
    string Severity,
    string Recommendation,
    bool SupportsOneClickSafeHardening
);

public sealed class SystemSecurityHardeningAuditor
{
    public IReadOnlyList<SystemHardeningAuditItem> RunHardeningAudit(WindowsSecurityMonitor? securityMonitor = null)
    {
        var items = new List<SystemHardeningAuditItem>();
        var monitor = securityMonitor ?? new WindowsSecurityMonitor();
        var winSnapshot = monitor.GetSecuritySnapshot();

        // 1. Known File Extensions Visibility (prevents .pdf.exe double-extension social engineering)
        bool extensionsVisible = false;
        string hideExtVal = "Unknown (Non-Windows)";
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", writable: false);
                object? raw = key?.GetValue("HideFileExt");
                int val = raw is int i ? i : 1;
                extensionsVisible = val == 0;
                hideExtVal = extensionsVisible ? "Shown (HideFileExt=0)" : "Hidden (HideFileExt=1 — Double-Extension Risk)";
            }
            catch
            {
                hideExtVal = "Inaccessible";
            }
        }
        items.Add(new SystemHardeningAuditItem(
            CheckId: "HARDEN-FILE-EXT",
            Title: "Show Known File Extensions in File Explorer",
            IsHardened: extensionsVisible,
            CurrentValue: hideExtVal,
            Severity: extensionsVisible ? "SAFE" : "MEDIUM",
            Recommendation: extensionsVisible
                ? "File extensions are visible, making deceptive '.pdf.exe' double-extensions easy to spot."
                : "Enable visible file extensions so malware cannot disguise executables as PDFs or images.",
            SupportsOneClickSafeHardening: true));

        // 2. USB / Removable Media AutoRun Policy
        bool autoRunDisabled = false;
        string autoRunVal = "Default";
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", writable: false);
                object? raw = key?.GetValue("NoDriveTypeAutoRun");
                int val = raw is int i ? i : 0;
                autoRunDisabled = (val & 0xFF) == 0xFF || (val & 0x91) == 0x91;
                autoRunVal = raw == null ? "Not Restricted (Default)" : $"0x{val:X2}";
            }
            catch
            {
                autoRunVal = "Inaccessible";
            }
        }
        items.Add(new SystemHardeningAuditItem(
            CheckId: "HARDEN-USB-AUTORUN",
            Title: "Disable Removable Media AutoRun (HKCU Policy)",
            IsHardened: autoRunDisabled,
            CurrentValue: autoRunVal,
            Severity: autoRunDisabled ? "SAFE" : "HIGH",
            Recommendation: autoRunDisabled
                ? "AutoRun is restricted for removable drives."
                : "Restrict NoDriveTypeAutoRun (0xFF) and use KIRON USB Vaccine to prevent USB worm autorun execution.",
            SupportsOneClickSafeHardening: true));

        // 3. Microsoft Defender Coexistence Health
        bool defenderOk = winSnapshot.RealTimeProtectionEnabled ||
                          winSnapshot.MicrosoftDefenderStatus.Contains("Active", StringComparison.OrdinalIgnoreCase);
        items.Add(new SystemHardeningAuditItem(
            CheckId: "HARDEN-DEFENDER-COEXIST",
            Title: "Microsoft Defender Real-Time Coexistence",
            IsHardened: defenderOk,
            CurrentValue: winSnapshot.MicrosoftDefenderStatus,
            Severity: defenderOk ? "SAFE" : "HIGH",
            Recommendation: defenderOk
                ? "Microsoft Defender is active and safely coexisting alongside KIRON PROHORI."
                : "Verify Windows Security -> Virus & threat protection is enabled (KIRON never disables Defender).",
            SupportsOneClickSafeHardening: false));

        // 4. Windows User Account Control (UAC)
        bool uacEnabled = true;
        string uacVal = "Enabled";
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", writable: false);
                object? raw = key?.GetValue("EnableLUA");
                int val = raw is int i ? i : 1;
                uacEnabled = val == 1;
                uacVal = uacEnabled ? "Enabled (EnableLUA=1)" : "DISABLED (Critical Risk)";
            }
            catch
            {
                uacVal = "Protected / Default";
            }
        }
        items.Add(new SystemHardeningAuditItem(
            CheckId: "HARDEN-UAC",
            Title: "Windows User Account Control (UAC)",
            IsHardened: uacEnabled,
            CurrentValue: uacVal,
            Severity: uacEnabled ? "SAFE" : "CRITICAL",
            Recommendation: uacEnabled
                ? "UAC is active, preventing silent privilege escalation."
                : "Re-enable UAC in Windows Control Panel to block silent malware elevation.",
            SupportsOneClickSafeHardening: false));

        return items;
    }

    /// <summary>
    /// Safely hardens user-profile HKCU Explorer settings (shows known file extensions + disables HKCU AutoRun).
    /// Zero system-wide or kernel risk.
    /// </summary>
    public static (bool Applied, string Summary) ApplySafeUserHardening()
    {
        if (!OperatingSystem.IsWindows())
        {
            return (false, "Non-Windows environment: safe HKCU hardening is applied only on Windows 10/11.");
        }

        try
        {
            using (var advKey = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"))
            {
                advKey?.SetValue("HideFileExt", 0, RegistryValueKind.DWord);
            }

            using (var polKey = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"))
            {
                polKey?.SetValue("NoDriveTypeAutoRun", 0xFF, RegistryValueKind.DWord);
            }

            return (true, "Applied safe user hardening: File Extensions are now visible (HideFileExt=0) and HKCU AutoRun is disabled (0xFF).");
        }
        catch (Exception ex)
        {
            return (false, $"Could not apply user hardening: {ex.Message}");
        }
    }
}
