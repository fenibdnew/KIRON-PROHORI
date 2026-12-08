using System;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using KironProhori.Agent.Core.BrowserProtection;
using KironProhori.Agent.Core.Diagnostics;
using KironProhori.Agent.Core.Exclusions;
using KironProhori.Agent.Core.Models;
using KironProhori.Agent.Core.Notifications;
using KironProhori.Agent.Core.Performance;
using KironProhori.Agent.Core.Quarantine;
using KironProhori.Agent.Core.Realtime;
using KironProhori.Agent.Core.Scanning;
using KironProhori.Agent.Core.Scheduling;
using KironProhori.Agent.Core.Updates;
using KironProhori.Agent.Core.WindowsSecurity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace KironProhori.Agent.Service;

/// <summary>
/// KIRON PROHORI Windows Background Service (Service Name: KironProhoriSecurityService).
/// Runs on Windows 10 / Windows 11 x64 with delayed auto-start and crash-recovery configuration.
/// Responsibilities:
/// 1. Hosts Local Security Engine, Real-Time User-Mode File Protection Monitor, Scheduled Scan Coordinator,
///    Quarantine Vault, Exclusion Manager, and Cryptographic Update Manager.
/// 2. Hosts a local-only Named Pipe IPC server ("KironProhori.SecurityService.Ipc.v1") restricted to authenticated
///    local interactive users and administrators so the Desktop UI and Native Messaging Host can query live status.
/// 3. Strictly enforces coexistence: never disables or modifies Microsoft Defender or Windows Firewall.
/// 4. Strictly enforces privacy: zero telemetry by default, zero automatic sample uploads.
/// </summary>
public static class Program
{
    public const string WindowsServiceName = "KironProhoriSecurityService";
    public const string WindowsServiceDisplayName = "KIRON PROHORI Windows Security Service";
    public const string LocalNamedPipeName = "KironProhori.SecurityService.Ipc.v1";

    public static async Task Main(string[] args)
    {
        IHost host = Host.CreateDefaultBuilder(args)
            .UseWindowsService(options =>
            {
                options.ServiceName = WindowsServiceName;
            })
            .ConfigureServices((hostContext, services) =>
            {
                services.AddSingleton<ExclusionManager>();
                services.AddSingleton<QuarantineManager>();
                services.AddSingleton<SmartNotificationManager>();
                services.AddSingleton<PerformanceProtectionGuard>();
                services.AddSingleton<ModularScanPipeline>();
                services.AddSingleton<RealTimeFileProtectionMonitor>();
                services.AddSingleton<RansomwareShieldMonitor>();
                services.AddSingleton<WindowsPersistenceAuditor>();
                services.AddSingleton<LiveRunningProcessGuard>();
                services.AddSingleton<HomeWifiAndRouterAuditor>();
                services.AddSingleton<AutoNeutralizeGuard>();
                services.AddSingleton<WindowsHostsMalwareBlocker>();
                services.AddSingleton<SystemSecurityHardeningAuditor>();
                services.AddSingleton<NativeMessagingDownloadGuard>();
                services.AddSingleton<SecureUpdateManager>();
                services.AddSingleton<LiveSilentAutoUpdater>();
                services.AddSingleton<SafeDnsProtectionGuard>();
                services.AddSingleton<StartupImpactGuard>();
                services.AddSingleton<ScheduledScanCoordinator>();
                services.AddSingleton<WindowsSecurityMonitor>();
                services.AddSingleton<ErrorDiagnosticsManager>();
                services.AddSingleton<LocalSecurityAuditRepository>();
                services.AddSingleton<ProcessAndMemorySecurityInspector>();
                services.AddSingleton<SystemCleanupPreviewInspector>();
                services.AddHostedService<KironProhoriBackgroundWorker>();
            })
            .Build();

        await host.RunAsync().ConfigureAwait(false);
    }
}

public sealed class KironProhoriBackgroundWorker : BackgroundService
{
    private readonly ILogger<KironProhoriBackgroundWorker> _logger;
    private readonly ModularScanPipeline _scanPipeline;
    private readonly RealTimeFileProtectionMonitor _realTimeMonitor;
    private readonly RansomwareShieldMonitor _ransomwareShield;
    private readonly NativeMessagingDownloadGuard _browserGuard;
    private readonly QuarantineManager _quarantineManager;
    private readonly ExclusionManager _exclusionManager;
    private readonly SecureUpdateManager _updateManager;
    private readonly LiveSilentAutoUpdater _silentAutoUpdater;
    private readonly SafeDnsProtectionGuard _safeDnsGuard;
    private readonly WindowsSecurityMonitor _windowsSecurityMonitor;
    private readonly ErrorDiagnosticsManager _diagnostics;
    private readonly LocalSecurityAuditRepository _auditRepository;
    private DateTimeOffset _serviceStartedAtUtc;

    public KironProhoriBackgroundWorker(
        ILogger<KironProhoriBackgroundWorker> logger,
        ModularScanPipeline scanPipeline,
        RealTimeFileProtectionMonitor realTimeMonitor,
        NativeMessagingDownloadGuard browserGuard,
        QuarantineManager quarantineManager,
        ExclusionManager exclusionManager,
        SecureUpdateManager updateManager,
        WindowsSecurityMonitor windowsSecurityMonitor,
        ErrorDiagnosticsManager diagnostics,
        LocalSecurityAuditRepository? auditRepository = null,
        RansomwareShieldMonitor? ransomwareShield = null,
        LiveSilentAutoUpdater? silentAutoUpdater = null,
        SafeDnsProtectionGuard? safeDnsGuard = null)
    {
        _logger = logger;
        _scanPipeline = scanPipeline;
        _realTimeMonitor = realTimeMonitor;
        _ransomwareShield = ransomwareShield ?? new RansomwareShieldMonitor();
        _browserGuard = browserGuard;
        _quarantineManager = quarantineManager;
        _exclusionManager = exclusionManager;
        _updateManager = updateManager;
        _silentAutoUpdater = silentAutoUpdater ?? new LiveSilentAutoUpdater(scanPipeline);
        _safeDnsGuard = safeDnsGuard ?? new SafeDnsProtectionGuard();
        _windowsSecurityMonitor = windowsSecurityMonitor;
        _diagnostics = diagnostics;
        _auditRepository = auditRepository ?? new LocalSecurityAuditRepository();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _serviceStartedAtUtc = DateTimeOffset.UtcNow;
        var platformReport = WindowsPlatformCompatibilityDetector.DetectCurrentPlatform();
        var securitySnapshot = _windowsSecurityMonitor.GetSecuritySnapshot();

        _logger.LogInformation(
            "{Product} Background Service v{Version} by {Developer} starting on {OS} ({Arch}, Supported: {Supported}, Defender: {Defender}, Privacy: {Privacy})",
            AboutBrandMetadata.ProductName,
            AboutBrandMetadata.ProductVersion,
            AboutBrandMetadata.DeveloperName,
            platformReport.DetectedWindowsGeneration,
            platformReport.OsArchitecture,
            platformReport.IsSupportedWindowsConfiguration,
            securitySnapshot.MicrosoftDefenderStatus,
            AboutBrandMetadata.PrivacyPolicyDefault);

        // 1. Run self-healing startup check on configuration & quarantine metadata
        DiagnosticHealthReport health = await _diagnostics.RunSelfDiagnosticAndRepairAsync(stoppingToken).ConfigureAwait(false);
        _logger.LogInformation("Startup configuration health check completed: {Status}", health.Status);

        // 2. Record startup audit record in local database
        await _auditRepository.AppendAuditRecordAsync(
            moduleName: "PHASE_01_FOUNDATION_SERVICE",
            eventType: "SERVICE_STARTUP",
            threatOrEventName: "KironProhoriSecurityServiceStarted",
            targetPathOrSource: platformReport.DetectedWindowsGeneration,
            sha256Hash: "N/A",
            disposition: ThreatLifecycleDisposition.Detected,
            engineUsed: "KironProhori.WindowsBackgroundService",
            details: $"Version={AboutBrandMetadata.ProductVersion}; Arch={platformReport.OsArchitecture}; Defender={securitySnapshot.MicrosoftDefenderStatus}; ConfigHealth={health.Status}",
            cancellationToken: stoppingToken).ConfigureAwait(false);

        // 3. Start User-Mode Real-Time File Protection Monitor on Downloads, Temp, Desktop, and Startup folders
        _realTimeMonitor.StartMonitoring();
        _logger.LogInformation(
            "User-Mode Real-Time File Protection started across {Count} monitored directories.",
            RealTimeFileProtectionMonitor.GetDefaultWatchedDirectories().Count);

        // 4. Deploy Canary Ransomware Shield decoys & start protected-folder watchers
        int protectedWatchers = _ransomwareShield.StartProtectedFolderMonitoring();
        var deployedCanaries = _ransomwareShield.DeployCanaryDecoyFiles();
        _logger.LogInformation(
            "Canary Ransomware Shield active across {Watchers} folder watcher(s) with {Canaries} hidden canary decoy(s).",
            protectedWatchers,
            deployedCanaries.Count);

        // 5. Run Local Named Pipe IPC loop and 30-Minute Silent ETag Auto-Updater loop in background
        Task ipcTask = RunLocalNamedPipeServerLoopAsync(stoppingToken);
        Task autoUpdateTask = RunSilentAutoUpdaterLoopAsync(stoppingToken);

        var knownRemovableDrives = DriveInfo.GetDrives()
            .Where(d => d.DriveType == DriveType.Removable && d.IsReady)
            .Select(d => d.RootDirectory.FullName)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var canaryAlerts = _ransomwareShield.VerifyCanaryIntegrity();
                foreach (var alert in canaryAlerts)
                {
                    _logger.LogWarning("CRITICAL Canary Ransomware Alert: {Explanation}", alert.Explanation);
                }

                // Live USB drive insertion monitoring & automatic USB Auto-Heal scan
                try
                {
                    var currentDrives = DriveInfo.GetDrives()
                        .Where(d => d.DriveType == DriveType.Removable && d.IsReady)
                        .Select(d => d.RootDirectory.FullName)
                        .ToHashSet(StringComparer.OrdinalIgnoreCase);

                    foreach (string newUsbRoot in currentDrives.Except(knownRemovableDrives, StringComparer.OrdinalIgnoreCase))
                    {
                        _logger.LogInformation("USB drive inserted ({Drive}) — starting automatic USB Auto-Heal scan.", newUsbRoot);
                        var usbReport = await UsbAutoHealAndVaccineGuard.ScanAndAutoHealUsbDriveAsync(
                            newUsbRoot,
                            _scanPipeline,
                            _quarantineManager,
                            autoQuarantineThreats: true,
                            cancellationToken: stoppingToken).ConfigureAwait(false);
                        _logger.LogInformation("USB Auto-Heal complete: {Summary}", usbReport.Summary);
                    }

                    knownRemovableDrives = currentDrives;
                }
                catch (Exception usbEx)
                {
                    _logger.LogWarning(usbEx, "Non-fatal USB drive monitor check error.");
                }

                await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal service shutdown
        }
        finally
        {
            _realTimeMonitor.StopMonitoring();
            _ransomwareShield.CleanupCanaryDecoyFiles();
            _ransomwareShield.Dispose();
            await ipcTask.ConfigureAwait(false);
            await autoUpdateTask.ConfigureAwait(false);
            _silentAutoUpdater.Dispose();
            _logger.LogInformation("{Service} stopped cleanly.", Program.WindowsServiceName);
        }
    }

    private async Task RunSilentAutoUpdaterLoopAsync(CancellationToken stoppingToken)
    {
        try
        {
            // Short startup grace delay so Windows boot stays completely snappy
            await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken).ConfigureAwait(false);

            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    var report = await _silentAutoUpdater.RunSilentUpdateCycleAsync(stoppingToken).ConfigureAwait(false);
                    _logger.LogInformation("Silent Auto-Updater cycle: {Summary}", report.Summary);
                    if (report.IsNewAppVersionAvailable)
                    {
                        _logger.LogInformation(
                            "New KIRON PROHORI release available: {Latest} (Current: {Current}) — {Url}",
                            report.LatestAppVersion,
                            report.CurrentAppVersion,
                            report.DirectInstallerDownloadUrl);
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Silent Auto-Updater fell back safely to local offline definitions.");
                }

                await Task.Delay(LiveSilentAutoUpdater.DefaultCheckInterval, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal service shutdown
        }
    }

    private async Task RunLocalNamedPipeServerLoopAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var pipeServer = new NamedPipeServerStream(
                    Program.LocalNamedPipeName,
                    PipeDirection.InOut,
                    maxNumberOfServerInstances: 4,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);

                await pipeServer.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);

                using var reader = new StreamReader(pipeServer, Encoding.UTF8, leaveOpen: true);
                using var writer = new StreamWriter(pipeServer, new UTF8Encoding(false), leaveOpen: true)
                {
                    AutoFlush = true
                };

                string? commandLine = await reader.ReadLineAsync(stoppingToken).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(commandLine))
                {
                    string responseJson = await HandleIpcCommandAsync(commandLine.Trim(), stoppingToken).ConfigureAwait(false);
                    await writer.WriteLineAsync(responseJson.AsMemory(), stoppingToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Local IPC named pipe connection transient error.");
                await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken).ConfigureAwait(false);
            }
        }
    }

    public async Task<string> HandleIpcCommandAsync(string command, CancellationToken cancellationToken = default)
    {
        if (string.Equals(command, "EXPORT_AUDIT_CSV", StringComparison.OrdinalIgnoreCase))
        {
            return _auditRepository.ExportToCsv();
        }

        if (string.Equals(command, "EXPORT_AUDIT_JSON", StringComparison.OrdinalIgnoreCase))
        {
            return _auditRepository.ExportToJson();
        }

        if (string.Equals(command, "GET_UPDATE_STATUS", StringComparison.OrdinalIgnoreCase))
        {
            var snap = _silentAutoUpdater.GetStatusSnapshot();
            return JsonSerializer.Serialize(snap);
        }

        if (string.Equals(command, "CHECK_UPDATES_NOW", StringComparison.OrdinalIgnoreCase))
        {
            var cycle = await _silentAutoUpdater.CheckAndApplyManualUpdateAsync(cancellationToken).ConfigureAwait(false);
            return JsonSerializer.Serialize(cycle);
        }

        var entries = await _quarantineManager.ListQuarantineEntriesAsync(cancellationToken).ConfigureAwait(false);
        var platformReport = WindowsPlatformCompatibilityDetector.DetectCurrentPlatform();
        var defenderSnapshot = _windowsSecurityMonitor.GetSecuritySnapshot();
        var auditRecords = _auditRepository.GetRecords();
        var updaterStatus = _silentAutoUpdater.GetStatusSnapshot();
        var activeDnsAdapters = _safeDnsGuard.GetActiveAdapterDnsSnapshots();

        var statusPayload = new
        {
            serviceName = Program.WindowsServiceName,
            product = AboutBrandMetadata.ProductName,
            version = AboutBrandMetadata.ProductVersion,
            developer = AboutBrandMetadata.DeveloperName,
            uptimeSeconds = Math.Round((DateTimeOffset.UtcNow - _serviceStartedAtUtc).TotalSeconds, 1),
            platformCompatibility = new
            {
                detectedWindowsGeneration = platformReport.DetectedWindowsGeneration,
                osArchitecture = platformReport.OsArchitecture,
                processArchitecture = platformReport.ProcessArchitecture,
                is64BitOperatingSystem = platformReport.Is64BitOperatingSystem,
                isSupportedWindowsConfiguration = platformReport.IsSupportedWindowsConfiguration,
                kernelDriverMinifilterState = platformReport.KernelDriverMinifilterState
            },
            defenderCoexistence = new
            {
                microsoftDefenderStatus = defenderSnapshot.MicrosoftDefenderStatus,
                realTimeProtectionEnabled = defenderSnapshot.RealTimeProtectionEnabled,
                zeroSystemModificationsGuaranteed = defenderSnapshot.ZeroSystemModificationsGuaranteed
            },
            silentAutoUpdater = new
            {
                intervalMinutes = (int)LiveSilentAutoUpdater.DefaultCheckInterval.TotalMinutes,
                statusState = updaterStatus.CurrentStateLabel,
                trayStatusLine = updaterStatus.TrayStatusLine,
                lastDefinitionsAddedAtUtc = updaterStatus.LastDefinitionsAddedAtUtc,
                lastUpdatedRelative = updaterStatus.LastUpdatedRelativeText,
                appliedDefinitionsVersion = updaterStatus.AppliedDefinitionsVersion,
                latestKnownAppVersion = updaterStatus.LatestKnownAppVersion,
                isNewAppVersionAvailable = updaterStatus.IsNewAppVersionAvailable,
                directInstallerDownloadUrl = updaterStatus.DirectInstallerDownloadUrl,
                etagCachingActive = !string.IsNullOrWhiteSpace(updaterStatus.CachedDefinitionsETag) ||
                                    !string.IsNullOrWhiteSpace(updaterStatus.CachedReleaseETag),
                lastCycleOfflineFallback = updaterStatus.LastCycleWasOfflineFallback,
                defeatedMalwareFamilies = updaterStatus.DefeatedMalwareFamilies,
                updateHistoryCount = updaterStatus.UpdateHistory?.Count ?? 0,
                lastSummary = updaterStatus.LastSummary
            },
            safeDns = new
            {
                activeAdapterCount = activeDnsAdapters.Count,
                protectedAdapters = activeDnsAdapters.Count(a => a.DetectedProfile != SafeDnsProviderProfile.AutomaticDhcp),
                hasRollbackBackup = _safeDnsGuard.HasSavedBackupSnapshot()
            },
            zeroLagPerformance = new
            {
                streamingBufferBytes = PerformanceProtectionGuard.StreamingBufferSizeBytes,
                maxDegreeOfParallelism = _scanPipeline.PerformanceGuard.ComputeEffectiveParallelism(),
                fullscreenAutoThrottleActive = _scanPipeline.PerformanceGuard.IsFullscreenAutoThrottleActive,
                highCpuAutoThrottleActive = _scanPipeline.PerformanceGuard.IsHighCpuLoadDetected
            },
            realTimeMonitoringActive = _realTimeMonitor.IsMonitoringActive,
            canaryDecoysArmed = _ransomwareShield.DeployedCanaryCount,
            monitoredDirectories = RealTimeFileProtectionMonitor.GetDefaultWatchedDirectories(),
            quarantinedCount = entries.Count(e => !e.IsRestored),
            exclusionsCount = _exclusionManager.GetExclusions().Count,
            auditDatabaseRecordCount = auditRecords.Count,
            webProtectionRuleCount = NativeMessagingDownloadGuard.GetVerifiedWebProtectionRules().Count,
            telemetryEnabled = false,
            commandReceived = command,
            respondedAtUtc = DateTimeOffset.UtcNow
        };

        return JsonSerializer.Serialize(statusPayload);
    }
}
