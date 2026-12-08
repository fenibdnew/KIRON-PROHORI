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
    string Summary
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
    string LastSummary
);

/// <summary>
/// Live Silent Auto-Updater (Zero API Key, Zero Bandwidth Waste, Strictly C# 12.0 / .NET 8.0).
/// Features:
/// - Checks GitHub threat definitions and releases/latest every 30 minutes using HTTP ETag (If-None-Match).
/// - On 304 Not Modified, consumes near-zero bandwidth and performs zero redundant parsing.
/// - Verifies HTTPS host allowlist and cryptographic SHA-256 hash before applying rule updates directly in memory
///   (Sha256HashEngine + YaraStyleRuleEngine) and invalidating stale unchanged-file cache epochs.
/// - Detects newer .exe releases cleanly and notifies the user via SmartNotificationManager without auto-executing installers.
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
    private readonly object _stateLock = new();

    private string? _definitionsETag;
    private string? _releaseETag;
    private DateTimeOffset? _lastCheckedAtUtc;
    private string _appliedDefinitionsVersion = "v2.0.0-embedded";
    private string _latestKnownAppVersion = AboutBrandMetadata.ProductVersion;
    private bool _isNewAppVersionAvailable;
    private string _directInstallerDownloadUrl = DefaultDirectInstallerFallbackUrl;
    private bool _lastCycleWasOfflineFallback;
    private string _lastSummary = "Silent Auto-Updater ready (30-minute ETag interval, zero API keys).";

    public string DefinitionsManifestUrl { get; set; } = DefaultGitHubDefinitionsManifestUrl;
    public string LatestReleaseApiUrl { get; set; } = DefaultGitHubLatestReleaseApiUrl;
    public string CurrentInstalledAppVersion { get; set; } = AboutBrandMetadata.ProductVersion;

    public event Action<string, string>? AppUpdateAvailable;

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
        LoadPersistedEtagState();
    }

    public LiveAutoUpdaterStatusSnapshot GetStatusSnapshot()
    {
        lock (_stateLock)
        {
            return new LiveAutoUpdaterStatusSnapshot(
                LastCheckedAtUtc: _lastCheckedAtUtc,
                AppliedDefinitionsVersion: _appliedDefinitionsVersion,
                LatestKnownAppVersion: _latestKnownAppVersion,
                IsNewAppVersionAvailable: _isNewAppVersionAvailable,
                DirectInstallerDownloadUrl: _directInstallerDownloadUrl,
                CachedDefinitionsETag: _definitionsETag,
                CachedReleaseETag: _releaseETag,
                LastCycleWasOfflineFallback: _lastCycleWasOfflineFallback,
                LastSummary: _lastSummary
            );
        }
    }

    public static bool IsAllowedVerifiedGitHubHttpsUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri)) return false;
        return uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
               AllowedGitHubHttpsHosts.Contains(uri.Host);
    }

    /// <summary>
    /// Runs one silent auto-update cycle off the UI thread at ThreadPriority.BelowNormal:
    /// 1) Checks GitHub threat definitions manifest with HTTP If-None-Match (ETag), verifying SHA-256 and applying rules in memory.
    /// 2) Checks GitHub releases/latest with HTTP If-None-Match (ETag), notifying user cleanly if a newer .exe version is available.
    /// 3) Falls back immediately to local offline definitions if unreachable.
    /// </summary>
    public Task<SilentAutoUpdateCycleReport> RunSilentUpdateCycleAsync(CancellationToken cancellationToken = default) =>
        PerformanceProtectionGuard.RunBelowNormalBackgroundAsync(
            () => RunSilentUpdateCycleCoreAsync(cancellationToken),
            cancellationToken);

    private async Task<SilentAutoUpdateCycleReport> RunSilentUpdateCycleCoreAsync(CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        bool offlineFallback = false;

        int defStatus = 0;
        bool defNotModified = false;
        bool defApplied = false;
        int appliedShaCount = 0;
        int appliedYaraCount = 0;
        string currentDefVer;

        int relStatus = 0;
        bool relNotModified = false;
        bool newAppAvailable;
        string latestAppVer;
        string installerUrl;

        lock (_stateLock)
        {
            currentDefVer = _appliedDefinitionsVersion;
            newAppAvailable = _isNewAppVersionAvailable;
            latestAppVer = _latestKnownAppVersion;
            installerUrl = _directInstallerDownloadUrl;
        }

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
                                (appliedShaCount, appliedYaraCount) = ApplyVerifiedBundleInMemory(bundle);
                                defApplied = true;
                                currentDefVer = bundle.BundleVersion;

                                string? newEtag = resp.Headers.ETag?.ToString();
                                lock (_stateLock)
                                {
                                    _appliedDefinitionsVersion = currentDefVer;
                                    if (!string.IsNullOrWhiteSpace(newEtag))
                                    {
                                        _definitionsETag = newEtag;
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

        string summary = offlineFallback
            ? $"Offline fallback active — local definitions ({currentDefVer}) protecting smoothly."
            : defApplied
                ? $"Applied verified definitions {currentDefVer} in memory (+{appliedShaCount} hashes, +{appliedYaraCount} YARA rules)."
                : newAppAvailable
                    ? $"New app version {latestAppVer} available on GitHub Releases."
                    : (defNotModified || relNotModified)
                        ? $"Up to date (HTTP 304 Not Modified — zero bandwidth wasted)."
                        : $"Checked GitHub Releases ({latestAppVer}); definitions {currentDefVer} active.";

        lock (_stateLock)
        {
            _lastCheckedAtUtc = now;
            _lastCycleWasOfflineFallback = offlineFallback;
            _lastSummary = summary;
        }

        SavePersistedEtagState();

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
            Summary: summary
        );
    }

    private (int AppliedShaCount, int AppliedYaraCount) ApplyVerifiedBundleInMemory(GitHubThreatDefinitionBundle bundle)
    {
        int shaCount = 0;
        int yaraCount = 0;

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
        }

        _scanPipeline.PerformanceGuard.InvalidateCacheForNewSignatures(bundle.BundleVersion);
        return (shaCount, yaraCount);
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
                    _lastCheckedAtUtc);
            }
            string json = JsonSerializer.Serialize(dto, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_etagStateFilePath, json, Encoding.UTF8);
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
        DateTimeOffset? LastCheckedAtUtc
    );
}
