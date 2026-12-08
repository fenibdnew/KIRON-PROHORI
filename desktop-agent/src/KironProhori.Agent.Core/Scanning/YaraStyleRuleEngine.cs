using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using KironProhori.Agent.Core.Models;

namespace KironProhori.Agent.Core.Scanning;

/// <summary>
/// KIRON PROHORI v2.0.0 — Built-In Multi-Rule YARA-Style Byte, String, Regex &amp; PE Entropy Engine.
/// Runs 100% locally in pure .NET 8 User-Mode with zero external dependencies, zero cloud uploads, and zero telemetry.
/// Covers:
/// 1. Packed / high-entropy PE executables with suspicious process-injection API imports (VirtualAllocEx, WriteProcessMemory, CreateRemoteThread).
/// 2. Obfuscated scripts &amp; LOLBin droppers (powershell -enc, mshta, wscript, certutil, .vbs, .js, .bat, .hta).
/// 3. Infostealer / credential-exfiltration string clusters (browser Login Data + CryptUnprotectData + webhook/bot exfil).
/// 4. USB shortcut virus artifacts (.lnk pointing to cmd/powershell/mshta/wscript and malicious autorun.inf).
/// 5. Dynamically loaded rules from cryptographically verified GitHub threat definition bundles.
/// </summary>
public sealed class YaraStyleRuleEngine : IScanEngine
{
    private const int MaxInspectBytes = 512 * 1024; // Read up to 512 KB per file for fast, bounded static inspection

    public string EngineId => "KIRON-YARA-RULE-ENGINE";
    public string DisplayName => "KIRON Built-In YARA-Style Multi-Rule Heuristic Engine (v2.0)";
    public string License => "MIT License — ARIFUZZAMAN (Kiron)";
    public FeatureMaturityTier MaturityTier => FeatureMaturityTier.WorkingPhase7A;

    private static readonly string[] SuspiciousPeInjectionApis =
    {
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtUnmapViewOfSection",
        "QueueUserAPC",
        "SetWindowsHookEx",
        "MiniDumpWriteDump",
        "NtCreateThreadEx",
        "RtlMoveMemory"
    };

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf", ".wsh", ".txt"
    };

    private static readonly HashSet<string> PeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".ocx", ".sys"
    };

    private static readonly Regex LolBinObfuscatedRegex = new(
        @"(powershell(\.exe)?\s+[^\r\n]*(-enc\b|-encodedcommand\b|-w\s+hidden\b|-windowstyle\s+hidden\b|bypass\b))|" +
        @"(mshta(\.exe)?\s+[^\r\n]*(http|javascript:|vbscript:))|" +
        @"(certutil(\.exe)?\s+[^\r\n]*(-urlcache\b|-decode\b))|" +
        @"(bitsadmin(\.exe)?\s+[^\r\n]*/transfer\b)|" +
        @"(wscript(\.exe)?\s+[^\r\n]*(\.vbs|\.js|\.jse))|" +
        @"(FromBase64String\s*\([^\)]{16,}\))|" +
        @"(Invoke-Expression|IEX\s*\(\s*\(?New-Object\s+Net\.WebClient)|" +
        @"(ActiveXObject\s*\(\s*['""]WScript\.Shell['""]\s*\))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(250));

    private static readonly Regex UsbAutorunMaliciousRegex = new(
        @"(open|shellexecute|shell\\open\\command)\s*=\s*[^\r\n]*(\.exe|\.vbs|\.vbe|\.bat|\.cmd|\.scr|\.js|\.hta|wscript|powershell|cmd\.exe)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private readonly List<YaraStyleCustomRule> _customRules = new();
    private readonly object _ruleLock = new();

    public IReadOnlyList<YaraStyleCustomRule> GetLoadedCustomRules()
    {
        lock (_ruleLock)
        {
            return _customRules.ToList();
        }
    }

    /// <summary>
    /// Loads verified custom YARA-style string/regex rules from a signed JSON threat definition bundle.
    /// </summary>
    public int LoadCustomRules(IEnumerable<YaraStyleCustomRule> rules)
    {
        if (rules is null) return 0;
        var valid = rules
            .Where(r => !string.IsNullOrWhiteSpace(r.RuleId) &&
                        !string.IsNullOrWhiteSpace(r.DetectionName) &&
                        r.RequiredLiterals is { Count: > 0 })
            .ToList();

        lock (_ruleLock)
        {
            _customRules.Clear();
            _customRules.AddRange(valid);
            return _customRules.Count;
        }
    }

    public EngineDescriptor GetDescriptor()
    {
        int customCount;
        lock (_ruleLock)
        {
            customCount = _customRules.Count;
        }

        return new EngineDescriptor(
            EngineId: EngineId,
            DisplayName: DisplayName,
            License: License,
            Status: EngineStatus.Ready,
            StatusDetail: $"Built-in PE entropy/API injection, LOLBin script, infostealer, and USB worm ruleset active (+{customCount} dynamic verified rules).",
            stringExecutablePathOrEndpoint: "In-Process .NET 8 Static Byte/Regex Rule Engine (Zero External Dependencies)",
            MaturityTier: MaturityTier
        );
    }

    /// <summary>
    /// Computes exact Shannon entropy in bits per byte (range 0.0 to 8.0).
    /// High entropy (>= 6.85–7.2) in an executable frequently indicates packing, obfuscation, or encryption.
    /// </summary>
    public static double CalculateShannonEntropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0.0;

        Span<int> counts = stackalloc int[256];
        foreach (byte b in data)
        {
            counts[b]++;
        }

        double length = data.Length;
        double entropy = 0.0;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = counts[i] / length;
            entropy -= p * Math.Log2(p);
        }

        return Math.Round(entropy, 4);
    }

    public async Task<ScanFinding?> ScanFileAsync(
        string filePath,
        string precomputedSha256Hex,
        long fileSizeBytes,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath) || fileSizeBytes <= 0)
        {
            return null;
        }

        byte[] buffer;
        int bytesRead;
        try
        {
            int toRead = (int)Math.Min(fileSizeBytes, MaxInspectBytes);
            buffer = new byte[toRead];
            await using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            bytesRead = await fs.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
            if (bytesRead <= 0) return null;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return null;
        }

        return EvaluateBufferSynchronously(
            filePath,
            fileSizeBytes,
            precomputedSha256Hex,
            buffer,
            bytesRead,
            cancellationToken);
    }

    private ScanFinding? EvaluateBufferSynchronously(
        string filePath,
        long fileSizeBytes,
        string precomputedSha256Hex,
        byte[] buffer,
        int bytesRead,
        CancellationToken cancellationToken)
    {
        string fileName = Path.GetFileName(filePath);
        string ext = Path.GetExtension(fileName);
        ReadOnlySpan<byte> slice = buffer.AsSpan(0, bytesRead);
        string asciiView = Encoding.Latin1.GetString(buffer, 0, bytesRead);

        // Rule 1: USB Shortcut (.lnk) & autorun.inf Worm Detection
        if (fileName.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase))
        {
            if (UsbAutorunMaliciousRegex.IsMatch(asciiView))
            {
                return BuildFinding(
                    filePath, fileName, fileSizeBytes, precomputedSha256Hex,
                    ThreatSeverity.High,
                    "YaraRule.UsbWorm.MaliciousAutorunInf",
                    "Detected autorun.inf configured to launch an executable or script automatically from removable media.",
                    88);
            }
        }
        else if (ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            // Inspect both ASCII and UTF-16LE representations embedded inside Windows Shell Link (.lnk) binary structures
            string utf16View = Encoding.Unicode.GetString(buffer, 0, bytesRead - (bytesRead % 2));
            bool targetsSuspiciousInterpreter =
                ContainsAnyIgnoreCase(asciiView, "cmd.exe", "powershell", "wscript.exe", "mshta.exe", "/c start") ||
                ContainsAnyIgnoreCase(utf16View, "cmd.exe", "powershell", "wscript.exe", "mshta.exe", "/c start");

            if (targetsSuspiciousInterpreter)
            {
                return BuildFinding(
                    filePath, fileName, fileSizeBytes, precomputedSha256Hex,
                    ThreatSeverity.High,
                    "YaraRule.UsbWorm.SuspiciousShortcutTarget",
                    "Windows Shortcut (.lnk) contains command-interpreter invocation (cmd.exe / PowerShell / WScript / MSHTA), matching USB shortcut worm techniques.",
                    86);
            }
        }

        // Rule 2: Packed High-Entropy PE Executable with Suspicious Process-Injection Imports
        bool hasPeMagic = bytesRead >= 2 && slice[0] == 0x4D && slice[1] == 0x5A; // 'MZ'
        if (hasPeMagic && (PeExtensions.Contains(ext) || fileSizeBytes >= 1024))
        {
            var matchedApis = SuspiciousPeInjectionApis
                .Where(api => asciiView.Contains(api, StringComparison.OrdinalIgnoreCase))
                .ToList();

            double entropy = CalculateShannonEntropy(slice);

            if ((entropy >= 6.85 && matchedApis.Count >= 2) || matchedApis.Count >= 3)
            {
                string apiList = string.Join(", ", matchedApis.Take(5));
                return BuildFinding(
                    filePath, fileName, fileSizeBytes, precomputedSha256Hex,
                    entropy >= 7.1 ? ThreatSeverity.Critical : ThreatSeverity.High,
                    "YaraRule.PE.PackedProcessInjection",
                    $"PE binary exhibits Shannon entropy {entropy:F2}/8.00 and contains suspicious memory/process-injection API imports ({apiList}).",
                    Math.Clamp((int)(entropy * 10) + matchedApis.Count * 6, 75, 97));
            }
        }

        // Rule 3: Obfuscated Script & LOLBin Dropper Patterns
        if (ScriptExtensions.Contains(ext))
        {
            try
            {
                var match = LolBinObfuscatedRegex.Match(asciiView);
                if (match.Success)
                {
                    return BuildFinding(
                        filePath, fileName, fileSizeBytes, precomputedSha256Hex,
                        ThreatSeverity.High,
                        "YaraRule.Script.ObfuscatedLolBinDropper",
                        $"Script matched Living-Off-The-Land (LOLBin) or encoded dropper pattern ('{Truncate(match.Value, 64)}').",
                        85);
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // Bounded regex timeout protects UI responsiveness
            }
        }

        // Rule 4: Infostealer / Browser Credential & Exfiltration Cluster
        bool hasCredentialIndicators =
            ContainsAnyIgnoreCase(asciiView, "CryptUnprotectData", "os_crypt", "encrypted_key") &&
            ContainsAnyIgnoreCase(asciiView, "Login Data", "Local State", "Web Data", "wallet.dat");

        bool hasExfilChannel =
            ContainsAnyIgnoreCase(asciiView, "discord.com/api/webhooks", "api.telegram.org/bot", "pastebin.com/api");

        if (hasCredentialIndicators && hasExfilChannel)
        {
            return BuildFinding(
                filePath, fileName, fileSizeBytes, precomputedSha256Hex,
                ThreatSeverity.Critical,
                "YaraRule.Trojan.InfostealerCredentialCluster",
                "File combines browser/wallet credential decryption indicators (CryptUnprotectData / Login Data) with external webhook/bot exfiltration endpoints.",
                95);
        }

        // Rule 5: Dynamic Verified Custom Rules (from GitHub Threat Definition Updates)
        List<YaraStyleCustomRule> customSnapshot;
        lock (_ruleLock)
        {
            customSnapshot = _customRules.ToList();
        }

        foreach (var rule in customSnapshot)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (rule.RequiredLiterals.All(lit => asciiView.Contains(lit, StringComparison.OrdinalIgnoreCase)))
            {
                return BuildFinding(
                    filePath, fileName, fileSizeBytes, precomputedSha256Hex,
                    rule.Severity,
                    rule.DetectionName,
                    rule.Description,
                    rule.RiskScore0To100);
            }
        }

        return null;
    }

    private ScanFinding BuildFinding(
        string filePath,
        string fileName,
        long fileSizeBytes,
        string sha256Hex,
        ThreatSeverity severity,
        string detectionName,
        string description,
        int riskScore)
    {
        return new ScanFinding(
            FindingId: $"YARA-{Guid.NewGuid():N}"[..16].ToUpperInvariant(),
            FilePath: filePath,
            FileName: fileName,
            FileSizeBytes: fileSizeBytes,
            Sha256Hash: sha256Hex,
            Severity: severity,
            Confidence: DetectionConfidence.HeuristicSuspicious,
            DetectionName: detectionName,
            DetectionEngineId: EngineId,
            DetectionSourceAttribution: "KIRON PROHORI v2.0 Built-In YARA-Style Rule Engine",
            Description: description,
            FalsePositiveGuidance: "Inspect file publisher and digital signature. If this is a trusted developer utility or custom script, restore from Quarantine or add a KIRON-local exclusion.",
            DetectedAtUtc: DateTimeOffset.UtcNow,
            Verdict: DetectionVerdict.Suspicious,
            RecommendedAction: RemediationAction.Quarantine,
            LocalAiRiskScore0To100: Math.Clamp(riskScore, 0, 100)
        );
    }

    private static bool ContainsAnyIgnoreCase(string haystack, params string[] needles)
    {
        foreach (string needle in needles)
        {
            if (haystack.Contains(needle, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static string Truncate(string input, int maxLen) =>
        input.Length <= maxLen ? input : input[..maxLen] + "...";
}

public sealed record YaraStyleCustomRule(
    string RuleId,
    string DetectionName,
    ThreatSeverity Severity,
    IReadOnlyList<string> RequiredLiterals,
    string Description,
    int RiskScore0To100 = 85
);
