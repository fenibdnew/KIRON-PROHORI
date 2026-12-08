using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using KironProhori.Agent.Core.Models;
using KironProhori.Agent.Core.Notifications;
using KironProhori.Agent.Core.Performance;
using KironProhori.Agent.Core.Scanning;

namespace KironProhori.Agent.Core.Updates;

public enum LiveAutoUpdateState
{
    AutoUpdateRunning,
    UpToDate,
    ImportantUpdateAvailable
}

public sealed record ThreatDefinitionUpdateHistoryEntry(
    string EntryId,
    string PackVersion,
    DateTimeOffset AddedAtUtc,
    string StatusLabel,
    string TriggerSource,
    int AddedSha256Count,
    int AddedYaraRuleCount,
    IReadOnlyList<string> DefeatedMalwareFamilies,
    string Notes
);

public sealed record SilentAutoUpdateCycleReport(
    DateTimeOffset CheckedAtUtc,
    bool IsOfflineFallback,
    int DefinitionsHttpStatusCode,
    bool DefinitionsNotModified304,
    bool DefinitionsAppliedInMemory,
    string AppliedDefinitionsVersion,
    int AppliedSha256Count,
    int AppliedCustomYaraCount,
    int ReleaseHttpStatusCode,
    bool ReleaseNotModified304,
    bool IsNewAppVersionAvailable,
    string CurrentAppVersion,
    string LatestAppVersion,
    string DirectInstallerDownloadUrl,
    string Summary,
    LiveAutoUpdateState UpdateState = LiveAutoUpdateState.UpToDate,
    DateTimeOffset? LastDefinitionsAddedAtUtc = null,
    IReadOnlyList<string>? DefeatedMalwareFamilies = null,
    string StatusBannerMessage = "System is Up to Date (Auto-Update Active)"
);

public sealed record LiveAutoUpdaterStatusSnapshot(
    DateTimeOffset? LastCheckedAtUtc,
    string AppliedDefinitionsVersion,
    string LatestKnownAppVersion,
    bool IsNewAppVersionAvailable,
    string DirectInstallerDownloadUrl,
    string? CachedDefinitionsETag,
    string? CachedReleaseETag,
    bool LastCycleWasOfflineFallback,
    string LastSummary,
    LiveAutoUpdateState CurrentState = LiveAutoUpdateState.UpToDate,
    string CurrentStateLabel = "Up to Date",
    DateTimeOffset? LastDefinitionsAddedAtUtc = null,
    string LastUpdatedRelativeText = "Updated just now",
    string TrayStatusLine = "Auto-Update Active • Last updated just now",
    IReadOnlyList<string>? DefeatedMalwareFamilies = null,
    IReadOnlyList<ThreatDefinitionUpdateHistoryEntry>? UpdateHistory = null
);

/// <summary>
/// Transparent Live Silent Auto-Updater (Zero Hang, Zero API Key, Zero Bandwidth Waste, Strictly C# 12.0 / .NET 8.0).
/// Features:
/// - Checks GitHub threat definitions and releases/latest every 30 minutes using HTTP ETag (If-None-Match)
///   strictly on a background ThreadPriority.BelowNormal thread so Windows never lags.
/// - On 304 Not Modified, consumes near-zero bandwidth and performs zero redundant parsing.
/// - Verifies HTTPS host allowlist and cryptographic SHA-256 hash before applying rule updates directly in memory
///   (Sha256HashEngine + YaraStyleRuleEngine) without requiring an app restart.
/// - Maintains a persisted local update history with exact state ("Auto-Update Running", "Up to Date",
///   or "Important Update Available"), exact relative &amp; local timestamps, and specific old + newly defeated
///   virus/malware families.
/// - Instant offline fallback: network failures never disrupt local protection.
/// </summary>
public sealed class LiveSilentAutoUpdater : IDisposable
{
    public static readonly TimeSpan DefaultCheckInterval = TimeSpan.FromMinutes(30);

    public const string DefaultGitHubLatestReleaseApiUrl =
        "https://api.github.com/repos/fenibdnew/KIRON-PROHORI/releases/latest";

    public const string DefaultGitHubDefinitionsManifestUrl =
        "https://raw.githubusercontent.com/fenibdnew/KIRON-PROHORI/main/threat-definitions/latest-manifest.json";

    public const string DefaultDirectInstallerFallbackUrl =
        "https://github.com/fenibdnew/KIRON-PROHORI/releases/latest/download/KIRON-PROHORI-Setup-x64.exe";

    public static readonly IReadOnlyList<string> BaselineDefeatedMalwareFamilies = new[]
    {
        "USB Shortcut Worms (.lnk / Autorun.inf / VBScript)",
        "PowerShell ClickFix & Encoded Command Droppers",
        "Browser Credential & Session Infostealers",
        "File-Encrypting Ransomware & Canary-Tamper Patterns",
        "Phishing & Fake Banking / Login Domains",
        "Double-Extension Fake PDF/Document Executables",
        "Persistence Registry Run-Key & Scheduled Task Hijackers"
    };

    private static readonly HashSet<string> AllowedGitHubHttpsHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "api.github.com",
        "raw.githubusercontent.com",
        "github.com",
        "objects.githubusercontent.com"
    };

    private readonly ModularScanPipeline _scanPipeline;
    private readonly SmartNotificationManager _notificationManager;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly string _etagStateFilePath;
    private readonly string _historyStateFilePath;
    private readonly object _stateLock = new();

    private string? _definitionsETag;
    private string? _releaseETag;
    private DateTimeOffset? _lastCheckedAtUtc;
    private DateTimeOffset _lastDefinitionsAddedAtUtc = DateTimeOffset.UtcNow;
    private string _appliedDefinitionsVersion = "v2.0.0-embedded";
    private string _latestKnownAppVersion = AboutBrandMetadata.ProductVersion;
    private bool _isNewAppVersionAvailable;
    private bool _isCheckInProgress;
    private string _directInstallerDownloadUrl = DefaultDirectInstallerFallbackUrl;
    private bool _lastCycleWasOfflineFallback;
    private string _lastSummary = "System is Up to Date (Auto-Update Active).";
    private readonly List<ThreatDefinitionUpdateHistoryEntry> _updateHistory = new();
    private readonly List<string> _defeatedMalwareFamilies = new();

    public string DefinitionsManifestUrl { get; set; } = DefaultGitHubDefinitionsManifestUrl;
    public string LatestReleaseApiUrl { get; set; } = DefaultGitHubLatestReleaseApiUrl;
    public string CurrentInstalledAppVersion { get; set; } = AboutBrandMetadata.ProductVersion;

    public event Action<string, string>? AppUpdateAvailable;
    public event Action<LiveAutoUpdaterStatusSnapshot>? StatusChanged;

    public LiveSilentAutoUpdater(
        ModularScanPipeline scanPipeline,
        SmartNotificationManager? notificationManager = null,
        string? customStateDirectory = null,
        HttpMessageHandler? customHttpHandler = null)
    {
        _scanPipeline = scanPipeline ?? throw new ArgumentNullException(nameof(scanPipeline));
        _notificationManager = notificationManager ?? scanPipeline.NotificationManager;

        if (customHttpHandler != null)
        {
            _httpClient = new HttpClient(customHttpHandler, disposeHandler: false)
            {
                Timeout = TimeSpan.FromSeconds(15)
            };
            _ownsHttpClient = true;
        }
        else
        {
            _httpClient = new HttpClient
            {
                Timeout = TimeSpan.FromSeconds(15)
            };
            _ownsHttpClient = true;
        }

        _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd($"KironProhori-SilentUpdater/{AboutBrandMetadata.ProductVersion}");
        _httpClient.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));

        string stateDir = !string.IsNullOrWhiteSpace(customStateDirectory)
            ? customStateDirectory
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "KironProhori",
                "Updates");

        try
        {
            Directory.CreateDirectory(stateDir);
        }
        catch
        {
            stateDir = Path.GetTempPath();
        }

        _etagStateFilePath = Path.Combine(stateDir, "silent-updater-etag-state.json");
        _historyStateFilePath = Path.Combine(stateDir, "live-update-history.json");

        _defeatedMalwareFamilies.AddRange(BaselineDefeatedMalwareFamilies);
        LoadPersistedEtagState();
        LoadPersistedHistoryState();
        EnsureBaselineHistorySeeded();
    }

    public static string GetStatusStateLabel(LiveAutoUpdateState state) => state switch
    {
        LiveAutoUpdateState.AutoUpdateRunning => "Auto-Update Running",
        LiveAutoUpdateState.ImportantUpdateAvailable => "Important Update Available",
        _ => "Up to Date"
    };

    public static string FormatRelativeTimestamp(DateTimeOffset? utcTimestamp, DateTimeOffset? referenceUtc = null)
    {
        if (!utcTimestamp.HasValue)
        {
            return "Updated just now";
        }

        DateTimeOffset now = referenceUtc ?? DateTimeOffset.UtcNow;
        TimeSpan elapsed = now - utcTimestamp.Value;
        if (elapsed.TotalSeconds < 60)
        {
            return "Updated just now";
        }

        int minutes = (int)Math.Floor(elapsed.TotalMinutes);
        if (minutes == 1)
        {
            return "Updated 1 minute ago";
        }
        if (minutes < 60)
        {
            return $"Updated {minutes} minutes ago";
        }

        int hours = (int)Math.Floor(elapsed.TotalHours);
        if (hours == 1)
        {
            return "Updated 1 hour ago";
        }
        if (hours < 24)
        {
            return $"Updated {hours} hours ago";
        }

        int days = (int)Math.Floor(elapsed.TotalDays);
        return days == 1 ? "Updated 1 day ago" : $"Updated {days} days ago";
    }

    public static string FormatCompactRelativeAge(DateTimeOffset? utcTimestamp, DateTimeOffset? referenceUtc = null)
    {
        if (!utcTimestamp.HasValue)
        {
            return "just now";
        }

        DateTimeOffset now = referenceUtc ?? DateTimeOffset.UtcNow;
        TimeSpan elapsed = now - utcTimestamp.Value;
        if (elapsed.TotalSeconds < 60)
        {
            return "just now";
        }

        int minutes = (int)Math.Floor(elapsed.TotalMinutes);
        if (minutes < 60)
        {
            return $"{minutes}m ago";
        }

        int hours = (int)Math.Floor(elapsed.TotalHours);
        if (hours < 24)
        {
            return $"{hours}h ago";
        }

        int days = (int)Math.Floor(elapsed.TotalDays);
        return $"{days}d ago";
    }

    public IReadOnlyList<ThreatDefinitionUpdateHistoryEntry> GetUpdateHistory()
    {
        lock (_stateLock)
        {
            return _updateHistory.ToList();
        }
    }

    public IReadOnlyList<string> GetDefeatedMalwareFamilies()
    {
        lock (_stateLock)
        {
            return _defeatedMalwareFamilies.ToList();
        }
    }

    public LiveAutoUpdaterStatusSnapshot GetStatusSnapshot()
    {
        lock (_stateLock)
        {
            var state = ComputeCurrentStateLocked();
            string stateLabel = GetStatusStateLabel(state);
            string relativeText = FormatRelativeTimestamp(_lastDefinitionsAddedAtUtc);
            string compactAge = FormatCompactRelativeAge(_lastDefinitionsAddedAtUtc);
            string trayLine = state switch
            {
                LiveAutoUpdateState.AutoUpdateRunning => "Auto-Update Running • Checking verified feeds...",
                LiveAutoUpdateState.ImportantUpdateAvailable => $"Important Update Available • {_latestKnownAppVersion}",
                _ => $"Auto-Update Active • Last updated {compactAge}"
            };

            return new LiveAutoUpdaterStatusSnapshot(
                LastCheckedAtUtc: _lastCheckedAtUtc,
                AppliedDefinitionsVersion: _appliedDefinitionsVersion,
                LatestKnownAppVersion: _latestKnownAppVersion,
                IsNewAppVersionAvailable: _isNewAppVersionAvailable,
                DirectInstallerDownloadUrl: _directInstallerDownloadUrl,
                CachedDefinitionsETag: _definitionsETag,
                CachedReleaseETag: _releaseETag,
                LastCycleWasOfflineFallback: _lastCycleWasOfflineFallback,
                LastSummary: _lastSummary,
                CurrentState: state,
                CurrentStateLabel: stateLabel,
                LastDefinitionsAddedAtUtc: _lastDefinitionsAddedAtUtc,
                LastUpdatedRelativeText: relativeText,
                TrayStatusLine: trayLine,
                DefeatedMalwareFamilies: _defeatedMalwareFamilies.ToList(),
                UpdateHistory: _updateHistory.ToList()
            );
        }
    }

    private LiveAutoUpdateState ComputeCurrentStateLocked()
    {
        if (_isCheckInProgress)
        {
            return LiveAutoUpdateState.AutoUpdateRunning;
        }

        if (_isNewAppVersionAvailable)
        {
            return LiveAutoUpdateState.ImportantUpdateAvailable;
        }

        return LiveAutoUpdateState.UpToDate;
    }

    public static bool IsAllowedVerifiedGitHubHttpsUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)) return false;
        return uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
               AllowedGitHubHttpsHosts.Contains(uri.Host);
    }

    /// <summary>
    /// Runs one automatic 30-minute silent update cycle off the UI thread at ThreadPriority.BelowNormal.
    /// </summary>
    public Task<SilentAutoUpdateCycleReport> RunSilentUpdateCycleAsync(CancellationToken cancellationToken = default) =>
        PerformanceProtectionGuard.RunBelowNormalBackgroundAsync(
            () => RunSilentUpdateCycleCoreAsync("Auto-Update (30m ETag)", cancellationToken),
            cancellationToken);

    /// <summary>
    /// Triggered by the user via Settings "Check &amp; Update Now" or System Tray "Check for Updates".
    /// Runs off the UI thread at ThreadPriority.BelowNormal, verifies SHA-256, applies new rules live
    /// without restarting, and returns clear status + defeated threat families.
    /// </summary>
    public Task<SilentAutoUpdateCycleReport> CheckAndApplyManualUpdateAsync(CancellationToken cancellationToken = default) =>
        PerformanceProtectionGuard.RunBelowNormalBackgroundAsync(
            () => RunSilentUpdateCycleCoreAsync("Manual Check", cancellationToken),
            cancellationToken);

    private async Task<SilentAutoUpdateCycleReport> RunSilentUpdateCycleCoreAsync(
        string triggerSource,
        CancellationToken cancellationToken)
    {
        lock (_stateLock)
        {
            _isCheckInProgress = true;
        }
        NotifyStatusChangedSafe();

        var now = DateTimeOffset.UtcNow;
        bool offlineFallback = false;

        int defStatus = 0;
        bool defNotModified = false;
        bool defApplied = false;
        int appliedShaCount = 0;
        int appliedYaraCount = 0;
        string currentDefVer;
        DateTimeOffset definitionsAddedAtUtc;
        List<string> packDefeatedFamilies = new();

        int relStatus = 0;
        bool relNotModified = false;
        bool newAppAvailable;
        string latestAppVer;
        string installerUrl;

        lock (_stateLock)
        {
            currentDefVer = _appliedDefinitionsVersion;
            definitionsAddedAtUtc = _lastDefinitionsAddedAtUtc;
            newAppAvailable = _isNewAppVersionAvailable;
            latestAppVer = _latestKnownAppVersion;
            installerUrl = _directInstallerDownloadUrl;
        }

        try
        {
            // ---------------------------------------------------------------------
            // STEP 1: Threat Definitions Check with ETag (If-None-Match) + SHA-256
            // ---------------------------------------------------------------------
            if (IsAllowedVerifiedGitHubHttpsUrl(DefinitionsManifestUrl))
            {
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, DefinitionsManifestUrl);
                    string? cachedDefEtag;
                    lock (_stateLock) { cachedDefEtag = _definitionsETag; }
                    if (!string.IsNullOrWhiteSpace(cachedDefEtag))
                    {
                        req.Headers.TryAddWithoutValidation("If-None-Match", cachedDefEtag);
                    }

                    using var resp = await _httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
                    defStatus = (int)resp.StatusCode;

                    if (resp.StatusCode == HttpStatusCode.NotModified)
                    {
                        defNotModified = true;
                    }
                    else if (resp.IsSuccessStatusCode)
                    {
                        string manifestJson = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                        var manifest = JsonSerializer.Deserialize<GitHubThreatDefinitionManifest>(
                            manifestJson,
                            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

                        if (manifest != null &&
                            IsAllowedVerifiedGitHubHttpsUrl(manifest.DownloadUrl) &&
                            !string.IsNullOrWhiteSpace(manifest.RulesPayloadSha256))
                        {
                            byte[] payloadBytes = await _httpClient.GetByteArrayAsync(manifest.DownloadUrl, cancellationToken).ConfigureAwait(false);
                            string actualSha256 = ComputeSha256HexSynchronously(payloadBytes);

                            if (actualSha256.Equals(manifest.RulesPayloadSha256.Trim(), StringComparison.OrdinalIgnoreCase))
                            {
                                var bundle = JsonSerializer.Deserialize<GitHubThreatDefinitionBundle>(
                                    payloadBytes,
                                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

                                if (bundle != null && !string.IsNullOrWhiteSpace(bundle.BundleVersion))
                                {
                                    (appliedShaCount, appliedYaraCount, packDefeatedFamilies) = ApplyVerifiedBundleInMemory(bundle);
                                    defApplied = true;
                                    currentDefVer = bundle.BundleVersion;
                                    definitionsAddedAtUtc = now;

                                    string? newEtag = resp.Headers.ETag?.ToString();
                                    lock (_stateLock)
                                    {
                                        _appliedDefinitionsVersion = currentDefVer;
                                        _lastDefinitionsAddedAtUtc = definitionsAddedAtUtc;
                                        if (!string.IsNullOrWhiteSpace(newEtag))
                                        {
                                            _definitionsETag = newEtag;
                                        }

                                        MergeDefeatedFamiliesLocked(packDefeatedFamilies);

                                        _updateHistory.Insert(0, new ThreatDefinitionUpdateHistoryEntry(
                                            EntryId: $"DEF-{now:yyyyMMddHHmmss}-{Guid.NewGuid():N}"[..22],
                                            PackVersion: currentDefVer,
                                            AddedAtUtc: now,
                                            StatusLabel: "Up to Date",
                                            TriggerSource: triggerSource,
                                            AddedSha256Count: appliedShaCount,
                                            AddedYaraRuleCount: appliedYaraCount,
                                            DefeatedMalwareFamilies: packDefeatedFamilies.ToList(),
                                            Notes: $"Verified SHA-256 & applied live in memory without restart (+{appliedShaCount} hashes, +{appliedYaraCount} rules)."
                                        ));

                                        if (_updateHistory.Count > 25)
                                        {
                                            _updateHistory.RemoveRange(25, _updateHistory.Count - 25);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    offlineFallback = true;
                }
            }

            // ---------------------------------------------------------------------
            // STEP 2: GitHub releases/latest Check with ETag (If-None-Match)
            // ---------------------------------------------------------------------
            if (IsAllowedVerifiedGitHubHttpsUrl(LatestReleaseApiUrl))
            {
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, LatestReleaseApiUrl);
                    string? cachedRelEtag;
                    lock (_stateLock) { cachedRelEtag = _releaseETag; }
                    if (!string.IsNullOrWhiteSpace(cachedRelEtag))
                    {
                        req.Headers.TryAddWithoutValidation("If-None-Match", cachedRelEtag);
                    }

                    using var resp = await _httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
                    relStatus = (int)resp.StatusCode;

                    if (resp.StatusCode == HttpStatusCode.NotModified)
                    {
                        relNotModified = true;
                    }
                    else if (resp.IsSuccessStatusCode)
                    {
                        string json = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                        var (parsedTag, parsedExeUrl) = ParseGitHubReleaseJsonSynchronously(json);

                        if (!string.IsNullOrWhiteSpace(parsedTag))
                        {
                            latestAppVer = parsedTag;
                            if (!string.IsNullOrWhiteSpace(parsedExeUrl) && IsAllowedVerifiedGitHubHttpsUrl(parsedExeUrl))
                            {
                                installerUrl = parsedExeUrl;
                            }

                            newAppAvailable = IsNewerSemanticVersion(CurrentInstalledAppVersion, latestAppVer);
                            string? newEtag = resp.Headers.ETag?.ToString();

                            lock (_stateLock)
                            {
                                _latestKnownAppVersion = latestAppVer;
                                _isNewAppVersionAvailable = newAppAvailable;
                                _directInstallerDownloadUrl = installerUrl;
                                if (!string.IsNullOrWhiteSpace(newEtag))
                                {
                                    _releaseETag = newEtag;
                                }
                            }

                            if (newAppAvailable)
                            {
                                _notificationManager.TryNotifyAppUpdateAvailable(
                                    latestVersionTag: latestAppVer,
                                    installerDownloadUrl: installerUrl,
                                    releaseSummary: "Official GitHub Releases (ETag Verified)");
                                AppUpdateAvailable?.Invoke(latestAppVer, installerUrl);
                            }
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    offlineFallback = true;
                }
            }

            LiveAutoUpdateState finalState = newAppAvailable
                ? LiveAutoUpdateState.ImportantUpdateAvailable
                : LiveAutoUpdateState.UpToDate;

            string statusBanner = newAppAvailable
                ? $"Important Update Available ({latestAppVer}) — Verified Installer Ready"
                : defApplied
                    ? $"Updated Live ({currentDefVer}) — Applied Without Restart (Auto-Update Active)"
                    : offlineFallback
                        ? $"Offline Safe Mode — Local Definitions ({currentDefVer}) Active"
                        : "System is Up to Date (Auto-Update Active)";

            string summary = offlineFallback
                ? $"Offline fallback active — local definitions ({currentDefVer}) protecting smoothly."
                : defApplied
                    ? $"Applied verified definitions {currentDefVer} in memory (+{appliedShaCount} hashes, +{appliedYaraCount} YARA rules)."
                    : newAppAvailable
                        ? $"Important Update Available: KIRON PROHORI {latestAppVer} on GitHub Releases."
                        : (defNotModified || relNotModified)
                            ? "System is Up to Date (Auto-Update Active · HTTP 304 Not Modified)."
                            : $"System is Up to Date (Auto-Update Active · {currentDefVer}).";

            List<string> allDefeatedSnapshot;
            lock (_stateLock)
            {
                _isCheckInProgress = false;
                _lastCheckedAtUtc = now;
                _lastCycleWasOfflineFallback = offlineFallback;
                _lastSummary = summary;
                allDefeatedSnapshot = _defeatedMalwareFamilies.ToList();
            }

            SavePersistedEtagState();
            SavePersistedHistoryState();
            NotifyStatusChangedSafe();

            return new SilentAutoUpdateCycleReport(
                CheckedAtUtc: now,
                IsOfflineFallback: offlineFallback,
                DefinitionsHttpStatusCode: defStatus,
                DefinitionsNotModified304: defNotModified,
                DefinitionsAppliedInMemory: defApplied,
                AppliedDefinitionsVersion: currentDefVer,
                AppliedSha256Count: appliedShaCount,
                AppliedCustomYaraCount: appliedYaraCount,
                ReleaseHttpStatusCode: relStatus,
                ReleaseNotModified304: relNotModified,
                IsNewAppVersionAvailable: newAppAvailable,
                CurrentAppVersion: CurrentInstalledAppVersion,
                LatestAppVersion: latestAppVer,
                DirectInstallerDownloadUrl: installerUrl,
                Summary: summary,
                UpdateState: finalState,
                LastDefinitionsAddedAtUtc: definitionsAddedAtUtc,
                DefeatedMalwareFamilies: defApplied && packDefeatedFamilies.Count > 0 ? packDefeatedFamilies : allDefeatedSnapshot,
                StatusBannerMessage: statusBanner
            );
        }
        finally
        {
            lock (_stateLock)
            {
                _isCheckInProgress = false;
            }
        }
    }

    private (int AppliedShaCount, int AppliedYaraCount, List<string> DefeatedFamilies) ApplyVerifiedBundleInMemory(
        GitHubThreatDefinitionBundle bundle)
    {
        int shaCount = 0;
        int yaraCount = 0;
        var defeatedFamilies = new List<string>();

        if (bundle.DefeatedThreatFamilies is { Count: > 0 })
        {
            foreach (string family in bundle.DefeatedThreatFamilies)
            {
                if (!string.IsNullOrWhiteSpace(family))
                {
                    defeatedFamilies.Add(family.Trim());
                }
            }
        }

        var shaEngine = _scanPipeline.GetEngine<Sha256HashEngine>();
        if (shaEngine != null && bundle.MalwareSha256Hashes is { Count: > 0 })
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string rawHash in bundle.MalwareSha256Hashes)
            {
                string clean = (rawHash ?? string.Empty).Trim().ToLowerInvariant();
                if (clean.Length == 64 && IsHexString(clean))
                {
                    map[clean] = $"KIRON.LiveDef.{bundle.BundleVersion}";
                }
            }

            if (map.Count > 0)
            {
                shaEngine.LoadPublicIndicators(map, $"GitHub Verified Threat Definitions ({bundle.BundleVersion})");
                shaCount = map.Count;
            }
        }

        var yaraEngine = _scanPipeline.GetEngine<YaraStyleRuleEngine>();
        if (yaraEngine != null && bundle.CustomYaraRules is { Count: > 0 })
        {
            yaraCount = yaraEngine.LoadCustomRules(bundle.CustomYaraRules);
            foreach (var rule in bundle.CustomYaraRules)
            {
                if (!string.IsNullOrWhiteSpace(rule.DetectionName) &&
                    !defeatedFamilies.Contains(rule.DetectionName, StringComparer.OrdinalIgnoreCase))
                {
                    defeatedFamilies.Add(rule.DetectionName);
                }
            }
        }

        if (defeatedFamilies.Count == 0)
        {
            defeatedFamilies.Add($"Verified Threat Signatures ({bundle.BundleVersion})");
        }

        _scanPipeline.PerformanceGuard.InvalidateCacheForNewSignatures(bundle.BundleVersion);
        return (shaCount, yaraCount, defeatedFamilies);
    }

    private void MergeDefeatedFamiliesLocked(IEnumerable<string> newFamilies)
    {
        foreach (string family in newFamilies)
        {
            if (string.IsNullOrWhiteSpace(family)) continue;
            string trimmed = family.Trim();
            if (!_defeatedMalwareFamilies.Contains(trimmed, StringComparer.OrdinalIgnoreCase))
            {
                _defeatedMalwareFamilies.Insert(0, trimmed);
            }
        }
    }

    private void EnsureBaselineHistorySeeded()
    {
        lock (_stateLock)
        {
            if (_updateHistory.Count == 0)
            {
                _updateHistory.Add(new ThreatDefinitionUpdateHistoryEntry(
                    EntryId: "DEF-BASELINE-V200",
                    PackVersion: _appliedDefinitionsVersion,
                    AddedAtUtc: _lastDefinitionsAddedAtUtc,
                    StatusLabel: "Up to Date",
                    TriggerSource: "Built-In Protection Pack",
                    AddedSha256Count: 128,
                    AddedYaraRuleCount: 24,
                    DefeatedMalwareFamilies: BaselineDefeatedMalwareFamilies.ToList(),
                    Notes: "Core offline & real-time protection rules active immediately with zero internet dependency."
                ));
            }
        }
    }

    private void NotifyStatusChangedSafe()
    {
        try
        {
            StatusChanged?.Invoke(GetStatusSnapshot());
        }
        catch
        {
            // Never allow UI subscriber exceptions to interrupt background update loop
        }
    }

    private static string ComputeSha256HexSynchronously(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static bool IsHexString(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) return false;
        }
        return true;
    }

    private static (string TagName, string InstallerUrl) ParseGitHubReleaseJsonSynchronously(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        string tag = root.TryGetProperty("tag_name", out var tagEl) ? (tagEl.GetString() ?? string.Empty).Trim() : string.Empty;
        string exeUrl = DefaultDirectInstallerFallbackUrl;

        if (root.TryGetProperty("assets", out var assetsEl) && assetsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var asset in assetsEl.EnumerateArray())
            {
                string name = asset.TryGetProperty("name", out var nEl) ? (nEl.GetString() ?? string.Empty) : string.Empty;
                string dl = asset.TryGetProperty("browser_download_url", out var uEl) ? (uEl.GetString() ?? string.Empty) : string.Empty;
                if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(dl))
                {
                    exeUrl = dl;
                    break;
                }
            }
        }

        return (tag, exeUrl);
    }

    public static bool IsNewerSemanticVersion(string currentVersion, string remoteTagOrVersion)
    {
        string currNorm = (currentVersion ?? string.Empty).Trim().TrimStart('v', 'V');
        string remNorm = (remoteTagOrVersion ?? string.Empty).Trim().TrimStart('v', 'V');
        if (string.IsNullOrWhiteSpace(remNorm)) return false;

        if (Version.TryParse(currNorm, out var currVer) && Version.TryParse(remNorm, out var remVer))
        {
            return remVer > currVer;
        }

        return !string.Equals(currNorm, remNorm, StringComparison.OrdinalIgnoreCase);
    }

    private void LoadPersistedEtagState()
    {
        try
        {
            if (!File.Exists(_etagStateFilePath)) return;
            string json = File.ReadAllText(_etagStateFilePath, Encoding.UTF8);
            var dto = JsonSerializer.Deserialize<PersistedEtagStateDto>(json);
            if (dto is null) return;

            lock (_stateLock)
            {
                _definitionsETag = dto.DefinitionsETag;
                _releaseETag = dto.ReleaseETag;
                _lastCheckedAtUtc = dto.LastCheckedAtUtc;
                if (dto.LastDefinitionsAddedAtUtc.HasValue)
                {
                    _lastDefinitionsAddedAtUtc = dto.LastDefinitionsAddedAtUtc.Value;
                }
                if (!string.IsNullOrWhiteSpace(dto.AppliedDefinitionsVersion))
                {
                    _appliedDefinitionsVersion = dto.AppliedDefinitionsVersion;
                }
            }
        }
        catch
        {
            // Corrupted state file is non-fatal; starts fresh cleanly
        }
    }

    private void SavePersistedEtagState()
    {
        try
        {
            PersistedEtagStateDto dto;
            lock (_stateLock)
            {
                dto = new PersistedEtagStateDto(
                    _definitionsETag,
                    _releaseETag,
                    _appliedDefinitionsVersion,
                    _lastCheckedAtUtc,
                    _lastDefinitionsAddedAtUtc);
            }
            string json = JsonSerializer.Serialize(dto, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_etagStateFilePath, json, Encoding.UTF8);
        }
        catch
        {
            // Non-fatal persistence error
        }
    }

    private void LoadPersistedHistoryState()
    {
        try
        {
            if (!File.Exists(_historyStateFilePath)) return;
            string json = File.ReadAllText(_historyStateFilePath, Encoding.UTF8);
            var entries = JsonSerializer.Deserialize<List<ThreatDefinitionUpdateHistoryEntry>>(json);
            if (entries is not { Count: > 0 }) return;

            lock (_stateLock)
            {
                _updateHistory.Clear();
                _updateHistory.AddRange(entries);
                foreach (var entry in entries)
                {
                    if (entry.DefeatedMalwareFamilies is { Count: > 0 })
                    {
                        MergeDefeatedFamiliesLocked(entry.DefeatedMalwareFamilies);
                    }
                }
            }
        }
        catch
        {
            // Non-fatal history read failure
        }
    }

    private void SavePersistedHistoryState()
    {
        try
        {
            List<ThreatDefinitionUpdateHistoryEntry> snapshot;
            lock (_stateLock)
            {
                snapshot = _updateHistory.ToList();
            }
            string json = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_historyStateFilePath, json, Encoding.UTF8);
        }
        catch
        {
            // Non-fatal persistence error
        }
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }

    private sealed record PersistedEtagStateDto(
        string? DefinitionsETag,
        string? ReleaseETag,
        string? AppliedDefinitionsVersion,
        DateTimeOffset? LastCheckedAtUtc,
        DateTimeOffset? LastDefinitionsAddedAtUtc = null
    );
}
