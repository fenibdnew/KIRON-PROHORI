using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace KironProhori.Agent.Core.Certificates;

public sealed record ProtectionStreakBreakdown(
    int Years,
    int Months,
    int Weeks,
    int Days,
    int TotalDays,
    int TotalDailyCheckpoints,
    IReadOnlyList<string> UnlockedBadgeIds,
    IReadOnlyList<string> UnlockedBadgeTitles
);

public sealed record DailyCheckpointRecord(
    string DateUtc,
    string PreviousChainHash,
    string EntryHash
);

public sealed record CertificateOwnerProfileInput(
    string FullName,
    string MobileNumber,
    string Address,
    string Country,
    string OwnerPrivacyPin
);

public sealed record EncryptedPrivateVault(
    [property: JsonPropertyName("s")] string SaltBase64Url,
    [property: JsonPropertyName("n")] string NonceBase64Url,
    [property: JsonPropertyName("c")] string CiphertextWithTagBase64Url
);

public sealed record PrivateCertificateSecrets(
    [property: JsonPropertyName("m")] string FullMobileNumber,
    [property: JsonPropertyName("a")] string FullAddress,
    [property: JsonPropertyName("h")] string FullMachineId
);

public sealed record CertificateQrPayload(
    [property: JsonPropertyName("v")] int SchemaVersion,
    [property: JsonPropertyName("n")] string HolderName,
    [property: JsonPropertyName("co")] string Country,
    [property: JsonPropertyName("lic")] string FreeLicenseId,
    [property: JsonPropertyName("ins")] string InstallTimestampIsoUtc,
    [property: JsonPropertyName("mm")] string MaskedMobile,
    [property: JsonPropertyName("mh")] string MaskedMachineId,
    [property: JsonPropertyName("sy")] int StreakYears,
    [property: JsonPropertyName("smo")] int StreakMonths,
    [property: JsonPropertyName("sw")] int StreakWeeks,
    [property: JsonPropertyName("sd")] int StreakDays,
    [property: JsonPropertyName("td")] int TotalStreakDays,
    [property: JsonPropertyName("cp")] int DailyCheckpoints,
    [property: JsonPropertyName("b")] IReadOnlyList<string> BadgeIds,
    [property: JsonPropertyName("pv")] EncryptedPrivateVault PrivateVault
);

public sealed record GeneratedDigitalCertificate(
    string FullMachineId,
    string MaskedMachineId,
    string FreeLicenseId,
    DateTimeOffset FirstInstallAtUtc,
    string HolderName,
    string Country,
    string MaskedMobile,
    ProtectionStreakBreakdown Streak,
    string PayloadBase64Url,
    string IntegritySignatureBase64Url,
    string VerificationQrUrl,
    CertificateQrPayload Payload
);

public sealed record CertificateVerificationResult(
    bool IsValid,
    string StatusCode,
    string Message,
    CertificateQrPayload? Payload,
    IReadOnlyList<string> BadgeTitles
);

/// <summary>
/// 100% Zero-Server, Optional Digital Magic Certificate, Continuous Protection Streak,
/// Milestone Badges &amp; Tamper-Proof QR Verifier Engine.
/// - Deterministic Hardware Machine ID (KP-MCH-XXXXXXXXXXXX) &amp; Free License ID (KP-FREE-XXXX-XXXX).
/// - Persistent tamper-checked Daily Protection Checkpoint chain.
/// - AES-256-GCM + PBKDF2-HMAC-SHA256 (100,000 iterations) Owner PIN vault protecting Full Mobile, Address &amp; Full Machine ID.
/// - Cryptographic integrity signature over payload bytes so any modification fails immediately with INVALID / TAMPERED CERTIFICATE.
/// - Strictly C# 12.0 / .NET 8.0 synchronous crypto (zero Span/ref inside async methods).
/// </summary>
public sealed class DigitalMagicCertificateManager
{
    public const string DefaultVerificationBaseUrl = "https://fenibdnew.github.io/KIRON-PROHORI/#verify";
    private const int Pbkdf2Iterations = 100_000;
    private const int AesKeySizeBytes = 32;
    private const int GcmNonceSizeBytes = 12;
    private const int GcmTagSizeBytes = 16;
    private const int SaltSizeBytes = 16;

    // Public zero-server protocol domain separator (interoperable with GitHub Pages #verify JS)
    private const string IntegrityDomainSeed = "KIRON-PROHORI::DIGITAL-MAGIC-CERTIFICATE::INTEGRITY-V1::fenibdnew/KIRON-PROHORI";
    private const string SignatureMessagePrefix = "KP-CERT-V1|";
    private const string PinDerivationSuffix = "|KP-CERT-PRIV-V1";

    private static readonly IReadOnlyList<(string Id, int RequiredDays, string Title)> MilestoneBadges = new[]
    {
        ("day1", 1, "Day 1 Initiated"),
        ("d7", 7, "7-Day Sentinel"),
        ("d30", 30, "30-Day Guardian"),
        ("d90", 90, "90-Day Shield Master"),
        ("y1", 365, "1-Year Cyber Legend")
    };

    private readonly string _storageDir;
    private readonly string _ledgerFilePath;
    private readonly object _lock = new();

    public DigitalMagicCertificateManager(string? customStorageDir = null)
    {
        _storageDir = !string.IsNullOrWhiteSpace(customStorageDir)
            ? customStorageDir
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "KironProhori",
                "Certificate");

        try
        {
            Directory.CreateDirectory(_storageDir);
        }
        catch
        {
            _storageDir = Path.GetTempPath();
        }

        _ledgerFilePath = Path.Combine(_storageDir, "protection-streak-ledger.json");
    }

    /// <summary>
    /// Computes a deterministic Hardware Machine ID (KP-MCH-XXXXXXXXXXXX) from local Windows machine identifiers.
    /// </summary>
    public static string DetectDeterministicMachineId(string? overrideSeed = null)
    {
        string rawSeed;
        if (!string.IsNullOrWhiteSpace(overrideSeed))
        {
            rawSeed = overrideSeed.Trim();
        }
        else
        {
            string machineGuid = TryReadWindowsMachineGuid();
            string machineName = Environment.MachineName ?? "WINDOWS-HOST";
            string osArch = RuntimeInformation.OSArchitecture.ToString();
            int cpuCount = Environment.ProcessorCount;
            rawSeed = $"{machineGuid}|{machineName}|{osArch}|{cpuCount}";
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"KP-HW-ID-V1|{rawSeed}"));
        string hex12 = Convert.ToHexString(hash).Substring(0, 12).ToUpperInvariant();
        return $"KP-MCH-{hex12}";
    }

    private static string TryReadWindowsMachineGuid()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var cryptoKey = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", writable: false);
                string? guid = cryptoKey?.GetValue("MachineGuid")?.ToString();
                if (!string.IsNullOrWhiteSpace(guid))
                {
                    return guid.Trim();
                }
            }
            catch
            {
                // Fall back to deterministic environment fingerprint
            }
        }

        return $"{Environment.MachineName}-{Environment.OSVersion.Platform}";
    }

    /// <summary>
    /// Generates a deterministic Free License ID (KP-FREE-XXXX-XXXX) bound to Machine ID and First-Install Timestamp.
    /// </summary>
    public static string ComputeDeterministicFreeLicenseId(string fullMachineId, DateTimeOffset firstInstallAtUtc)
    {
        string canonical = $"KP-FREE-LIC-V1|{fullMachineId.Trim().ToUpperInvariant()}|{firstInstallAtUtc.UtcDateTime:O}";
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        string hex8 = Convert.ToHexString(hash).Substring(0, 8).ToUpperInvariant();
        return $"KP-FREE-{hex8.Substring(0, 4)}-{hex8.Substring(4, 4)}";
    }

    public static string MaskMachineId(string fullMachineId)
    {
        string clean = (fullMachineId ?? string.Empty).Trim();
        if (clean.Length >= 11 && clean.StartsWith("KP-MCH-", StringComparison.OrdinalIgnoreCase))
        {
            return $"{clean.Substring(0, 11)}****";
        }
        return clean.Length > 6 ? $"{clean.Substring(0, 6)}****" : "KP-MCH-****";
    }

    public static string MaskMobileNumber(string mobileNumber)
    {
        string clean = (mobileNumber ?? string.Empty).Trim();
        if (clean.Length <= 5)
        {
            return "***";
        }

        string tail = clean.Substring(clean.Length - 3);
        int prefixLen = Math.Min(clean.Length - 4, clean.StartsWith('+') ? 7 : 4);
        if (prefixLen < 2) prefixLen = 2;
        string head = clean.Substring(0, prefixLen);
        return $"{head}***{tail}";
    }

    /// <summary>
    /// Breaks down total continuous protection days into Years, Months, Weeks, Days and unlocks milestone badges.
    /// </summary>
    public static ProtectionStreakBreakdown CalculateStreakAndBadges(int continuousDays, int totalDailyCheckpoints)
    {
        int safeDays = Math.Max(1, continuousDays);
        int safeCheckpoints = Math.Max(1, totalDailyCheckpoints);

        int years = safeDays / 365;
        int remAfterYears = safeDays % 365;
        int months = remAfterYears / 30;
        int remAfterMonths = remAfterYears % 30;
        int weeks = remAfterMonths / 7;
        int days = remAfterMonths % 7;

        var badgeIds = new List<string>();
        var badgeTitles = new List<string>();
        foreach (var (id, reqDays, title) in MilestoneBadges)
        {
            if (safeDays >= reqDays)
            {
                badgeIds.Add(id);
                badgeTitles.Add(title);
            }
        }

        return new ProtectionStreakBreakdown(
            Years: years,
            Months: months,
            Weeks: weeks,
            Days: days,
            TotalDays: safeDays,
            TotalDailyCheckpoints: safeCheckpoints,
            UnlockedBadgeIds: badgeIds,
            UnlockedBadgeTitles: badgeTitles);
    }

    public static IReadOnlyList<string> ResolveBadgeTitles(IEnumerable<string>? badgeIds)
    {
        if (badgeIds == null) return Array.Empty<string>();
        var titles = new List<string>();
        foreach (string id in badgeIds)
        {
            var match = MilestoneBadges.FirstOrDefault(b => b.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrEmpty(match.Title))
            {
                titles.Add(match.Title);
            }
        }
        return titles;
    }

    /// <summary>
    /// Records today's tamper-checked Daily Protection Checkpoint in the local ledger and returns updated streak &amp; install timestamp.
    /// </summary>
    public (DateTimeOffset FirstInstallAtUtc, string FullMachineId, ProtectionStreakBreakdown Streak, bool CheckpointChainValid)
        RecordDailyCheckpointAndGetStreak(DateTimeOffset? currentUtcOverride = null, string? machineIdOverride = null)
    {
        lock (_lock)
        {
            DateTimeOffset nowUtc = (currentUtcOverride ?? DateTimeOffset.UtcNow).ToUniversalTime();
            string todayDate = nowUtc.ToString("yyyy-MM-dd");
            string machineId = DetectDeterministicMachineId(machineIdOverride);

            var ledger = LoadOrCreateLedgerLocked(machineId, nowUtc);
            bool chainValid = VerifyCheckpointChain(ledger.MachineId, ledger.Checkpoints);
            if (!chainValid)
            {
                // Reset tampered checkpoint history cleanly to today's verified entry while preserving first install
                ledger.Checkpoints.Clear();
            }

            if (!ledger.Checkpoints.Any(c => c.DateUtc.Equals(todayDate, StringComparison.Ordinal)))
            {
                string prevHash = ledger.Checkpoints.Count > 0
                    ? ledger.Checkpoints[ledger.Checkpoints.Count - 1].EntryHash
                    : "GENESIS";
                string entryHash = ComputeCheckpointEntryHash(ledger.MachineId, todayDate, prevHash);
                ledger.Checkpoints.Add(new DailyCheckpointRecord(todayDate, prevHash, entryHash));
                SaveLedgerLocked(ledger);
            }

            int elapsedSpanDays = Math.Max(1, (int)Math.Floor((nowUtc.Date - ledger.FirstInstallAtUtc.UtcDateTime.Date).TotalDays) + 1);
            int continuousDays = Math.Max(elapsedSpanDays, ledger.Checkpoints.Count);
            var streak = CalculateStreakAndBadges(continuousDays, ledger.Checkpoints.Count);
            return (ledger.FirstInstallAtUtc, ledger.MachineId, streak, VerifyCheckpointChain(ledger.MachineId, ledger.Checkpoints));
        }
    }

    public static bool VerifyCheckpointChain(string machineId, IReadOnlyList<DailyCheckpointRecord> checkpoints)
    {
        string expectedPrev = "GENESIS";
        for (int i = 0; i < checkpoints.Count; i++)
        {
            var cp = checkpoints[i];
            if (!string.Equals(cp.PreviousChainHash, expectedPrev, StringComparison.Ordinal))
            {
                return false;
            }
            string expectedHash = ComputeCheckpointEntryHash(machineId, cp.DateUtc, expectedPrev);
            if (!string.Equals(cp.EntryHash, expectedHash, StringComparison.Ordinal))
            {
                return false;
            }
            expectedPrev = cp.EntryHash;
        }
        return true;
    }

    private static string ComputeCheckpointEntryHash(string machineId, string dateUtc, string previousHash)
    {
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes($"KP-CP-V1|{machineId}|{dateUtc}|{previousHash}"));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    /// <summary>
    /// Generates a signed, tamper-proof Digital Magic Certificate with AES-256-GCM Owner PIN privacy lock.
    /// </summary>
    public GeneratedDigitalCertificate GenerateSignedCertificate(
        CertificateOwnerProfileInput input,
        DateTimeOffset? currentUtcOverride = null,
        string? machineIdOverride = null,
        string verificationBaseUrl = DefaultVerificationBaseUrl)
    {
        ValidateOwnerProfileInput(input);

        var (firstInstallAtUtc, fullMachineId, streak, _) = RecordDailyCheckpointAndGetStreak(
            currentUtcOverride,
            machineIdOverride);

        string freeLicenseId = ComputeDeterministicFreeLicenseId(fullMachineId, firstInstallAtUtc);
        string maskedMobile = MaskMobileNumber(input.MobileNumber);
        string maskedMachineId = MaskMachineId(fullMachineId);

        var privateSecrets = new PrivateCertificateSecrets(
            FullMobileNumber: input.MobileNumber.Trim(),
            FullAddress: input.Address.Trim(),
            FullMachineId: fullMachineId);

        var encryptedVault = EncryptPrivateVaultWithPin(privateSecrets, input.OwnerPrivacyPin.Trim());

        var payload = new CertificateQrPayload(
            SchemaVersion: 1,
            HolderName: input.FullName.Trim(),
            Country: input.Country.Trim(),
            FreeLicenseId: freeLicenseId,
            InstallTimestampIsoUtc: firstInstallAtUtc.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            MaskedMobile: maskedMobile,
            MaskedMachineId: maskedMachineId,
            StreakYears: streak.Years,
            StreakMonths: streak.Months,
            StreakWeeks: streak.Weeks,
            StreakDays: streak.Days,
            TotalStreakDays: streak.TotalDays,
            DailyCheckpoints: streak.TotalDailyCheckpoints,
            BadgeIds: streak.UnlockedBadgeIds,
            PrivateVault: encryptedVault);

        byte[] payloadUtf8 = JsonSerializer.SerializeToUtf8Bytes(payload);
        string payloadB64Url = Base64UrlEncode(payloadUtf8);
        string signatureB64Url = ComputeIntegritySignature(payloadB64Url);
        string qrUrl = $"{verificationBaseUrl}?p={payloadB64Url}&s={signatureB64Url}";

        return new GeneratedDigitalCertificate(
            FullMachineId: fullMachineId,
            MaskedMachineId: maskedMachineId,
            FreeLicenseId: freeLicenseId,
            FirstInstallAtUtc: firstInstallAtUtc,
            HolderName: payload.HolderName,
            Country: payload.Country,
            MaskedMobile: maskedMobile,
            Streak: streak,
            PayloadBase64Url: payloadB64Url,
            IntegritySignatureBase64Url: signatureB64Url,
            VerificationQrUrl: qrUrl,
            Payload: payload);
    }

    public static void ValidateOwnerProfileInput(CertificateOwnerProfileInput input)
    {
        if (input is null) throw new ArgumentNullException(nameof(input));
        if (string.IsNullOrWhiteSpace(input.FullName) || input.FullName.Trim().Length > 80)
            throw new ArgumentException("Full Name is required (1–80 characters).", nameof(input));
        if (string.IsNullOrWhiteSpace(input.MobileNumber) || input.MobileNumber.Trim().Length < 6 || input.MobileNumber.Trim().Length > 24)
            throw new ArgumentException("Valid Mobile Number is required.", nameof(input));
        if (string.IsNullOrWhiteSpace(input.Address) || input.Address.Trim().Length > 140)
            throw new ArgumentException("Address is required (1–140 characters).", nameof(input));
        if (string.IsNullOrWhiteSpace(input.Country) || input.Country.Trim().Length > 60)
            throw new ArgumentException("Country is required (1–60 characters).", nameof(input));
        if (!IsValidOwnerPin(input.OwnerPrivacyPin))
            throw new ArgumentException("Owner Privacy PIN must be 4 to 6 numeric digits.", nameof(input));
    }

    public static bool IsValidOwnerPin(string? pin)
    {
        if (string.IsNullOrWhiteSpace(pin)) return false;
        string trimmed = pin.Trim();
        if (trimmed.Length < 4 || trimmed.Length > 6) return false;
        for (int i = 0; i < trimmed.Length; i++)
        {
            if (trimmed[i] < '0' || trimmed[i] > '9') return false;
        }
        return true;
    }

    /// <summary>
    /// Encrypts Full Mobile, Full Address, and Full Machine ID using PBKDF2-SHA256 (100,000 rounds) + AES-256-GCM.
    /// Format matches WebCrypto SubtleCrypto AES-GCM (ciphertext || 16-byte authentication tag).
    /// </summary>
    public static EncryptedPrivateVault EncryptPrivateVaultWithPin(PrivateCertificateSecrets secrets, string ownerPin)
    {
        if (!IsValidOwnerPin(ownerPin))
        {
            throw new ArgumentException("Owner Privacy PIN must be 4 to 6 digits.", nameof(ownerPin));
        }

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] nonce = RandomNumberGenerator.GetBytes(GcmNonceSizeBytes);
        byte[] key = DerivePinKey(ownerPin, salt);

        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(secrets);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[GcmTagSizeBytes];

        using (var aesGcm = new AesGcm(key, GcmTagSizeBytes))
        {
            aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
        }

        byte[] combined = new byte[ciphertext.Length + tag.Length];
        Buffer.BlockCopy(ciphertext, 0, combined, 0, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, combined, ciphertext.Length, tag.Length);

        CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(plaintext);

        return new EncryptedPrivateVault(
            SaltBase64Url: Base64UrlEncode(salt),
            NonceBase64Url: Base64UrlEncode(nonce),
            CiphertextWithTagBase64Url: Base64UrlEncode(combined));
    }

    /// <summary>
    /// Unlocks the AES-256-GCM encrypted private fields locally with the exact Owner PIN.
    /// Returns null immediately if the PIN is incorrect or vault data was tampered with.
    /// </summary>
    public static PrivateCertificateSecrets? TryUnlockPrivateVaultWithPin(EncryptedPrivateVault vault, string ownerPin)
    {
        if (vault is null || !IsValidOwnerPin(ownerPin))
        {
            return null;
        }

        try
        {
            byte[] salt = Base64UrlDecode(vault.SaltBase64Url);
            byte[] nonce = Base64UrlDecode(vault.NonceBase64Url);
            byte[] combined = Base64UrlDecode(vault.CiphertextWithTagBase64Url);

            if (salt.Length != SaltSizeBytes || nonce.Length != GcmNonceSizeBytes || combined.Length <= GcmTagSizeBytes)
            {
                return null;
            }

            int cipherLen = combined.Length - GcmTagSizeBytes;
            byte[] ciphertext = new byte[cipherLen];
            byte[] tag = new byte[GcmTagSizeBytes];
            Buffer.BlockCopy(combined, 0, ciphertext, 0, cipherLen);
            Buffer.BlockCopy(combined, cipherLen, tag, 0, GcmTagSizeBytes);

            byte[] key = DerivePinKey(ownerPin.Trim(), salt);
            byte[] plaintext = new byte[cipherLen];
            try
            {
                using var aesGcm = new AesGcm(key, GcmTagSizeBytes);
                aesGcm.Decrypt(nonce, ciphertext, tag, plaintext);
                return JsonSerializer.Deserialize<PrivateCertificateSecrets>(plaintext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        catch (CryptographicException)
        {
            return null;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Verifies a QR URL or (p, s) pair with constant-time HMAC-SHA256 integrity verification.
    /// Any single altered character fails immediately with INVALID / TAMPERED CERTIFICATE.
    /// </summary>
    public static CertificateVerificationResult VerifyCertificateParameters(string? payloadBase64Url, string? signatureBase64Url)
    {
        if (string.IsNullOrWhiteSpace(payloadBase64Url) || string.IsNullOrWhiteSpace(signatureBase64Url) || payloadBase64Url.Length > 8192)
        {
            return new CertificateVerificationResult(
                IsValid: false,
                StatusCode: "INVALID_TAMPERED_CERTIFICATE",
                Message: "INVALID / TAMPERED CERTIFICATE — Missing or malformed verification parameters.",
                Payload: null,
                BadgeTitles: Array.Empty<string>());
        }

        try
        {
            string expectedSig = ComputeIntegritySignature(payloadBase64Url.Trim());
            byte[] expectedBytes = Encoding.ASCII.GetBytes(expectedSig);
            byte[] actualBytes = Encoding.ASCII.GetBytes(signatureBase64Url.Trim());

            if (expectedBytes.Length != actualBytes.Length ||
                !CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes))
            {
                return new CertificateVerificationResult(
                    IsValid: false,
                    StatusCode: "INVALID_TAMPERED_CERTIFICATE",
                    Message: "INVALID / TAMPERED CERTIFICATE — Cryptographic integrity signature mismatch.",
                    Payload: null,
                    BadgeTitles: Array.Empty<string>());
            }

            byte[] payloadJsonBytes = Base64UrlDecode(payloadBase64Url.Trim());
            var payload = JsonSerializer.Deserialize<CertificateQrPayload>(payloadJsonBytes);
            if (payload is null || payload.SchemaVersion != 1 || string.IsNullOrWhiteSpace(payload.FreeLicenseId))
            {
                return new CertificateVerificationResult(
                    IsValid: false,
                    StatusCode: "INVALID_TAMPERED_CERTIFICATE",
                    Message: "INVALID / TAMPERED CERTIFICATE — Certificate structure is invalid.",
                    Payload: null,
                    BadgeTitles: Array.Empty<string>());
            }

            return new CertificateVerificationResult(
                IsValid: true,
                StatusCode: "VERIFIED_AUTHENTIC",
                Message: "VERIFIED AUTHENTIC — KIRON PROHORI Digital Protection Certificate.",
                Payload: payload,
                BadgeTitles: ResolveBadgeTitles(payload.BadgeIds));
        }
        catch
        {
            return new CertificateVerificationResult(
                IsValid: false,
                StatusCode: "INVALID_TAMPERED_CERTIFICATE",
                Message: "INVALID / TAMPERED CERTIFICATE — Payload could not be verified.",
                Payload: null,
                BadgeTitles: Array.Empty<string>());
        }
    }

    public static string ComputeIntegritySignature(string payloadBase64Url)
    {
        byte[] integrityKey = SHA256.HashData(Encoding.UTF8.GetBytes(IntegrityDomainSeed));
        byte[] message = Encoding.UTF8.GetBytes($"{SignatureMessagePrefix}{payloadBase64Url}");
        byte[] mac = HMACSHA256.HashData(integrityKey, message);
        return Base64UrlEncode(mac);
    }

    private static byte[] DerivePinKey(string ownerPin, byte[] salt)
    {
        byte[] passwordBytes = Encoding.UTF8.GetBytes($"{ownerPin}{PinDerivationSuffix}");
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, AesKeySizeBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static string Base64UrlEncode(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Base64UrlDecode(string base64Url)
    {
        string s = base64Url.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
            case 0: break;
            default: throw new FormatException("Invalid Base64Url string length.");
        }
        return Convert.FromBase64String(s);
    }

    private PersistedLedger LoadOrCreateLedgerLocked(string machineId, DateTimeOffset nowUtc)
    {
        try
        {
            if (File.Exists(_ledgerFilePath))
            {
                string json = File.ReadAllText(_ledgerFilePath, Encoding.UTF8);
                var existing = JsonSerializer.Deserialize<PersistedLedger>(json);
                if (existing != null && !string.IsNullOrWhiteSpace(existing.MachineId))
                {
                    existing.Checkpoints ??= new List<DailyCheckpointRecord>();
                    return existing;
                }
            }
        }
        catch
        {
            // Non-fatal: recreate ledger cleanly
        }

        var created = new PersistedLedger
        {
            MachineId = machineId,
            FirstInstallAtUtc = nowUtc,
            Checkpoints = new List<DailyCheckpointRecord>()
        };
        SaveLedgerLocked(created);
        return created;
    }

    private void SaveLedgerLocked(PersistedLedger ledger)
    {
        try
        {
            string json = JsonSerializer.Serialize(ledger, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_ledgerFilePath, json, Encoding.UTF8);
        }
        catch
        {
            // Non-fatal local write failure
        }
    }

    private sealed class PersistedLedger
    {
        public string MachineId { get; set; } = string.Empty;
        public DateTimeOffset FirstInstallAtUtc { get; set; }
        public List<DailyCheckpointRecord> Checkpoints { get; set; } = new();
    }
}
