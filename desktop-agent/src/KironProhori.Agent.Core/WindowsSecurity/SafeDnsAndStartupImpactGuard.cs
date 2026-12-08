using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using KironProhori.Agent.Core.Performance;

namespace KironProhori.Agent.Core.WindowsSecurity;

// =================================================================================================
// 1. ONE-CLICK SAFE DNS PROTECTION GUARD (CLOUDFLARE 1.1.1.2 / QUAD9 9.9.9.9 / AUTOMATIC DHCP)
// =================================================================================================

public enum SafeDnsProviderProfile
{
    AutomaticDhcp,
    CloudflareMalwareBlocking,
    Quad9MalwareBlocking
}

public sealed record SafeDnsEndpointPair(
    SafeDnsProviderProfile Profile,
    string DisplayName,
    string PrimaryIpv4,
    string SecondaryIpv4,
    string Description
);

public sealed record AdapterDnsSnapshot(
    string AdapterName,
    string InterfaceType,
    IReadOnlyList<string> CurrentDnsServers,
    SafeDnsProviderProfile DetectedProfile
);

public sealed record SafeDnsOperationResult(
    bool Success,
    SafeDnsProviderProfile TargetProfile,
    int AdaptersUpdated,
    IReadOnlyList<string> UpdatedAdapterNames,
    bool RequiresAdministratorElevation,
    string BackupFilePath,
    string Summary,
    DateTimeOffset ExecutedAtUtc
);

/// <summary>
/// One-Click Reversible Safe DNS Protection Guard (Cloudflare Malware Blocking 1.1.1.2 / Quad9 9.9.9.9 / Automatic DHCP).
/// Security &amp; OS Safety:
/// - Always saves a local JSON backup of active adapters' current DNS servers prior to modification.
/// - Uses strictly validated adapter names and parameterized ProcessStartInfo.ArgumentList (zero shell injection).
/// - Never modifies Windows OS binaries or disables Windows Firewall / Microsoft Defender.
/// </summary>
public sealed class SafeDnsProtectionGuard
{
    public const string CloudflarePrimaryIpv4 = "1.1.1.2";
    public const string CloudflareSecondaryIpv4 = "1.0.0.2";
    public const string Quad9PrimaryIpv4 = "9.9.9.9";
    public const string Quad9SecondaryIpv4 = "149.112.112.112";

    private static readonly Regex SafeAdapterNameRegex = new(
        @"^[A-Za-z0-9 _\-\.\(\)\[\]#]{1,128}$",
        RegexOptions.Compiled);

    public string BackupFilePath { get; }

    public SafeDnsProtectionGuard(string? customBackupDirectory = null)
    {
        string dir = !string.IsNullOrWhiteSpace(customBackupDirectory)
            ? customBackupDirectory
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "KironProhori",
                "Network");

        try
        {
            Directory.CreateDirectory(dir);
        }
        catch
        {
            dir = Path.GetTempPath();
        }

        BackupFilePath = Path.Combine(dir, "safe-dns-backup.json");
    }

    public static SafeDnsEndpointPair GetProviderEndpoints(SafeDnsProviderProfile profile) => profile switch
    {
        SafeDnsProviderProfile.CloudflareMalwareBlocking => new SafeDnsEndpointPair(
            Profile: SafeDnsProviderProfile.CloudflareMalwareBlocking,
            DisplayName: "Cloudflare Malware Blocking (1.1.1.2)",
            PrimaryIpv4: CloudflarePrimaryIpv4,
            SecondaryIpv4: CloudflareSecondaryIpv4,
            Description: "Blocks known malware & phishing domains at the DNS resolver with low latency."),
        SafeDnsProviderProfile.Quad9MalwareBlocking => new SafeDnsEndpointPair(
            Profile: SafeDnsProviderProfile.Quad9MalwareBlocking,
            DisplayName: "Quad9 Malware Blocking (9.9.9.9)",
            PrimaryIpv4: Quad9PrimaryIpv4,
            SecondaryIpv4: Quad9SecondaryIpv4,
            Description: "Non-profit Swiss threat-intelligence DNS blocking malicious domains with zero IP logging."),
        _ => new SafeDnsEndpointPair(
            Profile: SafeDnsProviderProfile.AutomaticDhcp,
            DisplayName: "Automatic (DHCP)",
            PrimaryIpv4: string.Empty,
            SecondaryIpv4: string.Empty,
            Description: "Restores default router/ISP automatic DHCP DNS configuration.")
    };

    public static bool IsSafeAdapterName(string? adapterName) =>
        !string.IsNullOrWhiteSpace(adapterName) && SafeAdapterNameRegex.IsMatch(adapterName.Trim());

    public static SafeDnsProviderProfile ClassifyProfileFromDnsList(IEnumerable<string>? dnsServers)
    {
        if (dnsServers is null) return SafeDnsProviderProfile.AutomaticDhcp;
        var set = new HashSet<string>(
            dnsServers.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()),
            StringComparer.OrdinalIgnoreCase);

        if (set.Contains(CloudflarePrimaryIpv4)) return SafeDnsProviderProfile.CloudflareMalwareBlocking;
        if (set.Contains(Quad9PrimaryIpv4)) return SafeDnsProviderProfile.Quad9MalwareBlocking;
        return SafeDnsProviderProfile.AutomaticDhcp;
    }

    public static IReadOnlyList<string> BuildNetshStaticDnsArguments(string adapterName, string primaryIpv4)
    {
        if (!IsSafeAdapterName(adapterName))
        {
            throw new ArgumentException("Adapter name contains invalid characters.", nameof(adapterName));
        }

        return new[]
        {
            "interface", "ip", "set", "dns",
            $"name={adapterName.Trim()}",
            "source=static",
            $"address={primaryIpv4}",
            "validate=no"
        };
    }

    public static IReadOnlyList<string> BuildNetshSecondaryDnsArguments(string adapterName, string secondaryIpv4)
    {
        if (!IsSafeAdapterName(adapterName))
        {
            throw new ArgumentException("Adapter name contains invalid characters.", nameof(adapterName));
        }

        return new[]
        {
            "interface", "ip", "add", "dns",
            $"name={adapterName.Trim()}",
            $"address={secondaryIpv4}",
            "index=2",
            "validate=no"
        };
    }

    public static IReadOnlyList<string> BuildNetshRestoreDhcpArguments(string adapterName)
    {
        if (!IsSafeAdapterName(adapterName))
        {
            throw new ArgumentException("Adapter name contains invalid characters.", nameof(adapterName));
        }

        return new[]
        {
            "interface", "ip", "set", "dns",
            $"name={adapterName.Trim()}",
            "source=dhcp"
        };
    }

    /// <summary>
    /// Inspects active non-loopback network adapters read-only and classifies their current DNS protection profile.
    /// </summary>
    public IReadOnlyList<AdapterDnsSnapshot> GetActiveAdapterDnsSnapshots()
    {
        var snapshots = new List<AdapterDnsSnapshot>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                if (!IsSafeAdapterName(nic.Name)) continue;

                var dnsList = new List<string>();
                try
                {
                    var ipProps = nic.GetIPProperties();
                    foreach (var addr in ipProps.DnsAddresses)
                    {
                        dnsList.Add(addr.ToString());
                    }
                }
                catch
                {
                    // Skip unreadable interface properties safely
                }

                snapshots.Add(new AdapterDnsSnapshot(
                    AdapterName: nic.Name,
                    InterfaceType: nic.NetworkInterfaceType.ToString(),
                    CurrentDnsServers: dnsList,
                    DetectedProfile: ClassifyProfileFromDnsList(dnsList)));
            }
        }
        catch
        {
            // Return empty gracefully on restricted platforms
        }

        return snapshots;
    }

    public void SaveBackupSnapshot(IReadOnlyList<AdapterDnsSnapshot> snapshots)
    {
        var dto = new
        {
            SavedAtUtc = DateTimeOffset.UtcNow,
            Adapters = snapshots
        };
        string json = JsonSerializer.Serialize(dto, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(BackupFilePath, json, Encoding.UTF8);
    }

    public bool HasSavedBackupSnapshot() => File.Exists(BackupFilePath);

    /// <summary>
    /// Applies Cloudflare (1.1.1.2) or Quad9 (9.9.9.9) Safe DNS to active Windows network adapters
    /// after backing up the prior configuration. Runs off the UI thread at ThreadPriority.BelowNormal.
    /// </summary>
    public Task<SafeDnsOperationResult> ApplySafeDnsProfileAsync(
        SafeDnsProviderProfile profile,
        bool userConfirmed = true,
        CancellationToken cancellationToken = default) =>
        PerformanceProtectionGuard.RunBelowNormalBackgroundAsync(async () =>
        {
            if (!userConfirmed)
            {
                throw new InvalidOperationException("USER_CONFIRMATION_REQUIRED: Explicit user confirmation is required to update DNS settings.");
            }

            if (profile == SafeDnsProviderProfile.AutomaticDhcp)
            {
                return await RestoreAutomaticDhcpDnsCoreAsync(cancellationToken).ConfigureAwait(false);
            }

            var snapshots = GetActiveAdapterDnsSnapshots();
            if (!File.Exists(BackupFilePath))
            {
                SaveBackupSnapshot(snapshots);
            }

            var endpoints = GetProviderEndpoints(profile);
            if (!OperatingSystem.IsWindows())
            {
                return new SafeDnsOperationResult(
                    Success: false,
                    TargetProfile: profile,
                    AdaptersUpdated: 0,
                    UpdatedAdapterNames: Array.Empty<string>(),
                    RequiresAdministratorElevation: false,
                    BackupFilePath: BackupFilePath,
                    Summary: $"Safe DNS ({endpoints.DisplayName}) backup saved. Live netsh DNS configuration applies on Windows 10/11.",
                    ExecutedAtUtc: DateTimeOffset.UtcNow);
            }

            if (snapshots.Count == 0)
            {
                return new SafeDnsOperationResult(
                    Success: false,
                    TargetProfile: profile,
                    AdaptersUpdated: 0,
                    UpdatedAdapterNames: Array.Empty<string>(),
                    RequiresAdministratorElevation: false,
                    BackupFilePath: BackupFilePath,
                    Summary: "No active Wi-Fi or Ethernet network adapter found.",
                    ExecutedAtUtc: DateTimeOffset.UtcNow);
            }

            var updated = new List<string>();
            bool elevationNeeded = false;

            foreach (var adapter in snapshots)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var (ok1, out1) = await RunNetshSafeAsync(BuildNetshStaticDnsArguments(adapter.AdapterName, endpoints.PrimaryIpv4), cancellationToken).ConfigureAwait(false);
                if (!ok1)
                {
                    if (out1.Contains("elevation", StringComparison.OrdinalIgnoreCase) ||
                        out1.Contains("administrator", StringComparison.OrdinalIgnoreCase) ||
                        out1.Contains("denied", StringComparison.OrdinalIgnoreCase))
                    {
                        elevationNeeded = true;
                    }
                    continue;
                }

                await RunNetshSafeAsync(BuildNetshSecondaryDnsArguments(adapter.AdapterName, endpoints.SecondaryIpv4), cancellationToken).ConfigureAwait(false);
                updated.Add(adapter.AdapterName);
            }

            return new SafeDnsOperationResult(
                Success: updated.Count > 0,
                TargetProfile: profile,
                AdaptersUpdated: updated.Count,
                UpdatedAdapterNames: updated,
                RequiresAdministratorElevation: elevationNeeded && updated.Count == 0,
                BackupFilePath: BackupFilePath,
                Summary: updated.Count > 0
                    ? $"Safe DNS ACTIVE ({endpoints.PrimaryIpv4} / {endpoints.SecondaryIpv4}) on {updated.Count} adapter(s): {string.Join(", ", updated)}."
                    : elevationNeeded
                        ? "Run KIRON PROHORI as Administrator to update Windows network adapter DNS settings."
                        : "Could not apply Safe DNS to active adapters.",
                ExecutedAtUtc: DateTimeOffset.UtcNow);
        }, cancellationToken);

    /// <summary>
    /// One-Click Restore to Automatic DHCP DNS on all active Windows network adapters.
    /// </summary>
    public Task<SafeDnsOperationResult> RestoreAutomaticDhcpDnsAsync(
        bool userConfirmed = true,
        CancellationToken cancellationToken = default) =>
        PerformanceProtectionGuard.RunBelowNormalBackgroundAsync(async () =>
        {
            if (!userConfirmed)
            {
                throw new InvalidOperationException("USER_CONFIRMATION_REQUIRED: Explicit user confirmation is required to restore DHCP DNS.");
            }

            return await RestoreAutomaticDhcpDnsCoreAsync(cancellationToken).ConfigureAwait(false);
        }, cancellationToken);

    private async Task<SafeDnsOperationResult> RestoreAutomaticDhcpDnsCoreAsync(CancellationToken cancellationToken)
    {
        var snapshots = GetActiveAdapterDnsSnapshots();
        if (!OperatingSystem.IsWindows())
        {
            return new SafeDnsOperationResult(
                Success: false,
                TargetProfile: SafeDnsProviderProfile.AutomaticDhcp,
                AdaptersUpdated: 0,
                UpdatedAdapterNames: Array.Empty<string>(),
                RequiresAdministratorElevation: false,
                BackupFilePath: BackupFilePath,
                Summary: "Automatic DHCP DNS restore runs on Windows 10/11 network adapters.",
                ExecutedAtUtc: DateTimeOffset.UtcNow);
        }

        var restored = new List<string>();
        bool elevationNeeded = false;

        foreach (var adapter in snapshots)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (ok, output) = await RunNetshSafeAsync(BuildNetshRestoreDhcpArguments(adapter.AdapterName), cancellationToken).ConfigureAwait(false);
            if (ok)
            {
                restored.Add(adapter.AdapterName);
            }
            else if (output.Contains("elevation", StringComparison.OrdinalIgnoreCase) ||
                     output.Contains("administrator", StringComparison.OrdinalIgnoreCase) ||
                     output.Contains("denied", StringComparison.OrdinalIgnoreCase))
            {
                elevationNeeded = true;
            }
        }

        return new SafeDnsOperationResult(
            Success: restored.Count > 0,
            TargetProfile: SafeDnsProviderProfile.AutomaticDhcp,
            AdaptersUpdated: restored.Count,
            UpdatedAdapterNames: restored,
            RequiresAdministratorElevation: elevationNeeded && restored.Count == 0,
            BackupFilePath: BackupFilePath,
            Summary: restored.Count > 0
                ? $"Restored Automatic (DHCP) DNS on {restored.Count} adapter(s): {string.Join(", ", restored)}."
                : elevationNeeded
                    ? "Run KIRON PROHORI as Administrator to restore Automatic (DHCP) DNS."
                    : "No adapters updated.",
            ExecutedAtUtc: DateTimeOffset.UtcNow);
    }

    private static async Task<(bool Success, string Output)> RunNetshSafeAsync(
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken)
    {
        try
        {
            string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string netshPath = string.IsNullOrWhiteSpace(sysDir) ? "netsh.exe" : Path.Combine(sysDir, "netsh.exe");

            var psi = new ProcessStartInfo
            {
                FileName = netshPath,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            foreach (string arg in arguments)
            {
                psi.ArgumentList.Add(arg);
            }

            using var proc = Process.Start(psi);
            if (proc is null) return (false, "Failed to launch netsh.exe");

            string stdout = await proc.StandardOutput.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
            string stderr = await proc.StandardError.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

            string combined = (stdout + " " + stderr).Trim();
            return (proc.ExitCode == 0, combined);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }
}

// =================================================================================================
// 2. LIGHTWEIGHT STARTUP IMPACT GUARD (AUTHENTICODE-PROTECTED OS SAFETY)
// =================================================================================================

public enum StartupImpactLevel
{
    Low,
    Medium,
    High
}

public sealed record StartupImpactEntry(
    string EntryName,
    string SourceType,
    string Location,
    string ResolvedExecutablePath,
    StartupImpactLevel ImpactLevel,
    int EstimatedBootDelayMs,
    bool IsAuthenticodeSigned,
    bool IsProtectedSystemBinary,
    bool CanSafelyDisable,
    int SecurityRiskScore0To100,
    string Recommendation
);

public sealed record StartupImpactReport(
    DateTimeOffset AuditedAtUtc,
    int TotalStartupItems,
    int HighImpactCount,
    int MediumImpactCount,
    int LowImpactCount,
    int ProtectedSystemCount,
    int EstimatedTotalBootOverheadMs,
    IReadOnlyList<StartupImpactEntry> Entries
);

/// <summary>
/// Lightweight Startup Impact Guard for Windows 10/11 Tools.
/// Evaluates boot impact (High / Medium / Low) across Registry Run/RunOnce, Startup Folders, and Scheduled Tasks
/// strictly off the UI thread (ThreadPriority.BelowNormal), while verifying Authenticode digital signatures so
/// Windows OS and Microsoft system binaries are strictly protected and never recommended for disabling.
/// </summary>
public sealed class StartupImpactGuard
{
    private readonly WindowsPersistenceAuditor _persistenceAuditor;

    public StartupImpactGuard(WindowsPersistenceAuditor? persistenceAuditor = null)
    {
        _persistenceAuditor = persistenceAuditor ?? new WindowsPersistenceAuditor();
    }

    public static string ExtractExecutablePathFromCommand(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return string.Empty;
        string trimmed = commandLine.Trim();

        if (trimmed.StartsWith('"'))
        {
            int closeQuote = trimmed.IndexOf('"', 1);
            if (closeQuote > 1)
            {
                return Environment.ExpandEnvironmentVariables(trimmed[1..closeQuote].Trim());
            }
        }

        // Look for first known executable/script extension boundary
        string[] exts = { ".exe", ".bat", ".cmd", ".vbs", ".ps1", ".msc", ".com", ".scr", ".lnk" };
        foreach (string ext in exts)
        {
            int idx = trimmed.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
            if (idx > 0)
            {
                return Environment.ExpandEnvironmentVariables(trimmed[..(idx + ext.Length)].Trim('"'));
            }
        }

        int firstSpace = trimmed.IndexOf(' ');
        string candidate = firstSpace > 0 ? trimmed[..firstSpace] : trimmed;
        return Environment.ExpandEnvironmentVariables(candidate.Trim('"'));
    }

    public static StartupImpactEntry EvaluateStartupImpact(PersistenceAuditItem item)
    {
        string resolvedPath = ExtractExecutablePathFromCommand(item.CommandOrTarget);
        string lower = (item.CommandOrTarget ?? string.Empty).ToLowerInvariant();

        bool isProtected = item.IsProtectedMicrosoftEntry;
        bool isSigned = false;
        long fileSizeBytes = 0;

        if (!string.IsNullOrWhiteSpace(resolvedPath))
        {
            var sig = AuthenticodeSignatureVerifier.VerifyFileSignature(resolvedPath);
            isSigned = sig.IsTrustedSignature;
            if (sig.IsProtectedSystemBinary || sig.IsMicrosoftSigned)
            {
                isProtected = true;
            }

            try
            {
                if (File.Exists(resolvedPath))
                {
                    fileSizeBytes = new FileInfo(resolvedPath).Length;
                }
            }
            catch
            {
                // Non-fatal
            }
        }

        int delayMs = 120;
        if (fileSizeBytes >= 30L * 1024 * 1024) delayMs += 950;
        else if (fileSizeBytes >= 8L * 1024 * 1024) delayMs += 450;
        else if (fileSizeBytes >= 1L * 1024 * 1024) delayMs += 180;

        if (lower.Contains("electron") || lower.Contains("teams") || lower.Contains("discord") ||
            lower.Contains("steam") || lower.Contains("adobe") || lower.Contains("updater") ||
            lower.Contains("cloud") || lower.Contains("sync"))
        {
            delayMs += 650;
        }

        if (lower.Contains("powershell") || lower.Contains("wscript") || lower.Contains("mshta") || lower.Contains("cmd.exe"))
        {
            delayMs += 400;
        }

        if (item.RiskScore0To100 >= 45)
        {
            delayMs += 500;
        }

        StartupImpactLevel level = delayMs >= 900 || item.RiskScore0To100 >= 45
            ? StartupImpactLevel.High
            : delayMs >= 420
                ? StartupImpactLevel.Medium
                : StartupImpactLevel.Low;

        bool canSafelyDisable = !isProtected;
        string recommendation = isProtected
            ? "Protected Windows/Microsoft binary — keep enabled."
            : item.RiskScore0To100 >= 45
                ? $"Suspicious startup entry (Risk {item.RiskScore0To100}/100) — review & disable."
                : level == StartupImpactLevel.High
                    ? "High boot impact — safe to disable if not needed at sign-in."
                    : level == StartupImpactLevel.Medium
                        ? "Moderate boot impact — optional at sign-in."
                        : "Low boot impact.";

        return new StartupImpactEntry(
            EntryName: item.EntryName,
            SourceType: item.SourceType,
            Location: item.Location,
            ResolvedExecutablePath: string.IsNullOrWhiteSpace(resolvedPath) ? item.CommandOrTarget : resolvedPath,
            ImpactLevel: level,
            EstimatedBootDelayMs: delayMs,
            IsAuthenticodeSigned: isSigned,
            IsProtectedSystemBinary: isProtected,
            CanSafelyDisable: canSafelyDisable,
            SecurityRiskScore0To100: item.RiskScore0To100,
            Recommendation: recommendation
        );
    }

    public Task<StartupImpactReport> InspectStartupImpactAsync(CancellationToken cancellationToken = default) =>
        PerformanceProtectionGuard.RunBelowNormalBackgroundAsync(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            var rawItems = _persistenceAuditor.AuditAllPersistenceLocations();
            var entries = rawItems
                .Select(EvaluateStartupImpact)
                .OrderByDescending(e => e.SecurityRiskScore0To100)
                .ThenByDescending(e => e.EstimatedBootDelayMs)
                .ToList();

            return new StartupImpactReport(
                AuditedAtUtc: DateTimeOffset.UtcNow,
                TotalStartupItems: entries.Count,
                HighImpactCount: entries.Count(e => e.ImpactLevel == StartupImpactLevel.High),
                MediumImpactCount: entries.Count(e => e.ImpactLevel == StartupImpactLevel.Medium),
                LowImpactCount: entries.Count(e => e.ImpactLevel == StartupImpactLevel.Low),
                ProtectedSystemCount: entries.Count(e => e.IsProtectedSystemBinary),
                EstimatedTotalBootOverheadMs: entries.Sum(e => e.EstimatedBootDelayMs),
                Entries: entries
            );
        }, cancellationToken);
}
