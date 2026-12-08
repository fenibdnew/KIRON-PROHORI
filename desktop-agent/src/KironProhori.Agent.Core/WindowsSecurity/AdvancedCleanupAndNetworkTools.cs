using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using KironProhori.Agent.Core.Models;
using KironProhori.Agent.Core.Quarantine;
using Microsoft.Win32;

namespace KironProhori.Agent.Core.WindowsSecurity;

// =================================================================================================
// 1. AUTHENTICODE DIGITAL SIGNATURE VERIFIER & CRITICAL OS BINARY GUARD
// =================================================================================================

public sealed record AuthenticodeVerificationResult(
    string FilePath,
    bool IsTrustedSignature,
    bool IsMicrosoftSigned,
    string SignerSubject,
    bool IsProtectedSystemBinary,
    bool CanSafelyTerminateOrQuarantine,
    string AssessmentNote
);

/// <summary>
/// Verifies Windows Authenticode signatures (WinVerifyTrust P/Invoke + X.509 certificate inspection)
/// and enforces strict OS system binary protection so critical Windows files can NEVER be terminated or quarantined.
/// </summary>
public static class AuthenticodeSignatureVerifier
{
    private static readonly HashSet<string> CriticalProtectedProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Idle", "Registry", "smss", "csrss", "wininit", "winlogon", "services",
        "lsass", "lsaiso", "svchost", "dwm", "explorer", "fontdrvhost", "Memory Compression",
        "MsMpEng", "NisSrv", "SecurityHealthService", "SecurityHealthSystray", "MpDefenderCoreService",
        "KironProhori.Desktop", "KironProhori.Service", "taskmgr", "sihost", "ctfmon"
    };

    private static readonly Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static bool IsProtectedSystemPath(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath)) return true;
        try
        {
            string full = Path.GetFullPath(filePath);
            string normalized = full.Replace('/', '\\');

            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrWhiteSpace(winDir) &&
                normalized.StartsWith(winDir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (normalized.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase) ||
                normalized.StartsWith(@"C:\Program Files\Windows Defender\", StringComparison.OrdinalIgnoreCase) ||
                normalized.StartsWith(@"C:\ProgramData\Microsoft\Windows Defender\", StringComparison.OrdinalIgnoreCase) ||
                normalized.StartsWith("/usr/", StringComparison.Ordinal) ||
                normalized.StartsWith("/bin/", StringComparison.Ordinal) ||
                normalized.StartsWith("/sbin/", StringComparison.Ordinal) ||
                normalized.StartsWith("/etc/", StringComparison.Ordinal))
            {
                return true;
            }

            return false;
        }
        catch
        {
            return true;
        }
    }

    public static bool IsProtectedProcessName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return true;
        string clean = processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? processName[..^4]
            : processName;
        return CriticalProtectedProcessNames.Contains(clean.Trim());
    }

    public static AuthenticodeVerificationResult VerifyFileSignature(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return new AuthenticodeVerificationResult(
                "", false, false, "Unavailable", true, false,
                "Empty path treated as protected; operation blocked.");
        }

        bool isProtectedPath = IsProtectedSystemPath(filePath);
        string fileName = Path.GetFileNameWithoutExtension(filePath);
        bool isProtectedName = IsProtectedProcessName(fileName);

        if (!File.Exists(filePath))
        {
            return new AuthenticodeVerificationResult(
                filePath, false, false, "File Not Found", isProtectedPath || isProtectedName, false,
                "File does not exist on disk.");
        }

        bool winTrustValid = false;
        string subject = "Unsigned";
        bool isMicrosoft = false;

        if (OperatingSystem.IsWindows())
        {
            winTrustValid = VerifyWithWinVerifyTrust(filePath);
        }

        try
        {
#pragma warning disable SYSLIB0057
            using var cert = X509Certificate.CreateFromSignedFile(filePath);
#pragma warning restore SYSLIB0057
            subject = cert.Subject ?? "Signed (Unknown Subject)";
            isMicrosoft = subject.Contains("Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
                          subject.Contains("Microsoft Windows", StringComparison.OrdinalIgnoreCase);
            if (!OperatingSystem.IsWindows())
            {
                winTrustValid = !string.IsNullOrWhiteSpace(cert.GetCertHashString());
            }
        }
        catch
        {
            // File is unsigned or lacks an embedded Authenticode certificate
        }

        bool protectedSystem = isProtectedPath || isProtectedName || (winTrustValid && isMicrosoft);
        bool canSafelyRemediate = !protectedSystem;
        string note = protectedSystem
            ? "PROTECTED SYSTEM/MICROSOFT BINARY: Termination and quarantine are strictly prohibited."
            : winTrustValid
                ? $"Valid Authenticode signature ({subject}). Review carefully before remediation."
                : "Unsigned binary outside protected Windows directories. Safe to inspect or quarantine on user confirmation.";

        return new AuthenticodeVerificationResult(
            FilePath: filePath,
            IsTrustedSignature: winTrustValid,
            IsMicrosoftSigned: isMicrosoft,
            SignerSubject: subject,
            IsProtectedSystemBinary: protectedSystem,
            CanSafelyTerminateOrQuarantine: canSafelyRemediate,
            AssessmentNote: note
        );
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public string? pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, IntPtr pWVTData);

    private static bool VerifyWithWinVerifyTrust(string filePath)
    {
        IntPtr fileInfoPtr = IntPtr.Zero;
        IntPtr trustDataPtr = IntPtr.Zero;
        try
        {
            var fileInfo = new WinTrustFileInfo
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                pcwszFilePath = filePath,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            };
            fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var trustData = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2,          // WTD_UI_NONE
                fdwRevocationChecks = 0, // WTD_REVOKE_NONE (fast offline-safe verification)
                dwUnionChoice = 1,       // WTD_CHOICE_FILE
                pFile = fileInfoPtr,
                dwStateAction = 1,       // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x00000010 // WTD_SAFER_FLAG
            };
            trustDataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
            Marshal.StructureToPtr(trustData, trustDataPtr, false);

            int result = WinVerifyTrust(IntPtr.Zero, WinTrustActionGenericVerifyV2, trustDataPtr);

            // Clean up state data
            trustData.dwStateAction = 2; // WTD_STATEACTION_CLOSE
            Marshal.StructureToPtr(trustData, trustDataPtr, true);
            WinVerifyTrust(IntPtr.Zero, WinTrustActionGenericVerifyV2, trustDataPtr);

            return result == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (trustDataPtr != IntPtr.Zero) Marshal.FreeHGlobal(trustDataPtr);
            if (fileInfoPtr != IntPtr.Zero) Marshal.FreeHGlobal(fileInfoPtr);
        }
    }
}

// =================================================================================================
// 2. LIVE RUNNING PROCESS GUARD (PARENT-CHILD ANOMALIES + SAFE TERMINATE & QUARANTINE)
// =================================================================================================

public sealed record SuspiciousProcessFinding(
    int ProcessId,
    string ProcessName,
    string ExecutablePath,
    string ParentProcessName,
    string CommandLine,
    bool IsAuthenticodeSigned,
    bool IsProtectedSystemProcess,
    int RiskScore0To100,
    string Severity,
    string Reason,
    bool CanTerminateAndQuarantine
);

public sealed class LiveRunningProcessGuard
{
    private static readonly HashSet<string> OfficeAndBrowserParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword", "excel", "powerpnt", "outlook", "msaccess", "acrobat", "acrord32",
        "chrome", "msedge", "firefox", "brave", "opera"
    };

    private static readonly HashSet<string> ScriptInterpreterChildren = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "cmd", "mshta", "wscript", "cscript", "regsvr32", "rundll32", "certutil", "bitsadmin"
    };

    /// <summary>
    /// Evaluates a running process snapshot for unsigned execution in %TEMP%/%APPDATA%, suspicious command-line flags,
    /// and Office/Browser -> Script Interpreter parent-child anomalies.
    /// </summary>
    public static SuspiciousProcessFinding EvaluateProcessDescriptor(
        int processId,
        string processName,
        string executablePath,
        string parentProcessName,
        string commandLine,
        bool isSigned,
        bool isProtectedSystem)
    {
        int score = 0;
        var reasons = new List<string>();

        string cleanProc = (processName ?? "").Replace(".exe", "", StringComparison.OrdinalIgnoreCase).Trim();
        string cleanParent = (parentProcessName ?? "").Replace(".exe", "", StringComparison.OrdinalIgnoreCase).Trim();
        string lowerPath = (executablePath ?? "").ToLowerInvariant();
        string lowerCmd = (commandLine ?? "").ToLowerInvariant();

        bool runsFromTempOrAppData =
            lowerPath.Contains(@"\appdata\local\temp\") ||
            lowerPath.Contains(@"\appdata\roaming\") ||
            lowerPath.Contains(@"\users\public\") ||
            lowerPath.Contains("/tmp/");

        if (runsFromTempOrAppData && !isSigned)
        {
            score += 45;
            reasons.Add("Unsigned executable running from %TEMP% / %APPDATA% / Public directory");
        }

        if (OfficeAndBrowserParents.Contains(cleanParent) && ScriptInterpreterChildren.Contains(cleanProc))
        {
            score += 50;
            reasons.Add($"Parent-child anomaly: '{cleanParent}' spawned script/LOLBin interpreter '{cleanProc}'");
        }

        if (lowerCmd.Contains("-enc ") || lowerCmd.Contains("-encodedcommand") ||
            lowerCmd.Contains("downloadstring") || lowerCmd.Contains("frombase64string") ||
            lowerCmd.Contains("mshta http") || lowerCmd.Contains("certutil -urlcache") ||
            lowerCmd.Contains("-w hidden") || lowerCmd.Contains("-windowstyle hidden"))
        {
            score += 45;
            reasons.Add("Obfuscated or remote-payload command-line arguments detected");
        }

        score = Math.Clamp(score, 0, 100);
        string severity = score >= 75 ? "CRITICAL" : score >= 45 ? "HIGH" : score >= 25 ? "MEDIUM" : "LOW";
        bool canRemediate = !isProtectedSystem && !AuthenticodeSignatureVerifier.IsProtectedProcessName(cleanProc);

        return new SuspiciousProcessFinding(
            ProcessId: processId,
            ProcessName: processName ?? "unknown",
            ExecutablePath: executablePath ?? "",
            ParentProcessName: parentProcessName ?? "unknown",
            CommandLine: commandLine ?? "",
            IsAuthenticodeSigned: isSigned,
            IsProtectedSystemProcess: isProtectedSystem || !canRemediate,
            RiskScore0To100: score,
            Severity: severity,
            Reason: reasons.Count > 0 ? string.Join("; ", reasons) : "Normal running process.",
            CanTerminateAndQuarantine: canRemediate && score >= 45
        );
    }

    public IReadOnlyList<SuspiciousProcessFinding> InspectLiveProcesses(int maxCount = 120)
    {
        var results = new List<SuspiciousProcessFinding>();
        var parentAndCmdMap = QueryWindowsProcessMetadata();

        try
        {
            foreach (var proc in Process.GetProcesses().Take(maxCount))
            {
                try
                {
                    int pid = proc.Id;
                    string name = proc.ProcessName;
                    string exePath = "";
                    try { exePath = proc.MainModule?.FileName ?? ""; } catch { /* Access denied for elevated/system processes */ }

                    string parentName = "unknown";
                    string cmdLine = "";
                    if (parentAndCmdMap.TryGetValue(pid, out var meta))
                    {
                        parentName = meta.ParentName;
                        cmdLine = meta.CommandLine;
                        if (string.IsNullOrWhiteSpace(exePath)) exePath = meta.ExecutablePath;
                    }

                    bool protectedName = AuthenticodeSignatureVerifier.IsProtectedProcessName(name);
                    var sig = string.IsNullOrWhiteSpace(exePath)
                        ? new AuthenticodeVerificationResult(exePath, false, false, "Inaccessible", protectedName, false, "Process path inaccessible.")
                        : AuthenticodeSignatureVerifier.VerifyFileSignature(exePath);

                    var eval = EvaluateProcessDescriptor(
                        pid, name, exePath, parentName, cmdLine,
                        sig.IsTrustedSignature,
                        sig.IsProtectedSystemBinary || protectedName);

                    if (eval.RiskScore0To100 > 0)
                    {
                        results.Add(eval);
                    }
                }
                catch
                {
                    // Skip transient or protected OS process cleanly
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch
        {
            // Non-fatal
        }

        return results.OrderByDescending(r => r.RiskScore0To100).ToList();
    }

    /// <summary>
    /// Safely terminates a verified non-system suspicious process and quarantines its binary into the .kpq vault.
    /// Strictly refuses to terminate or quarantine Microsoft-signed or critical Windows OS processes.
    /// </summary>
    public static async Task<(bool Terminated, bool Quarantined, string Summary)> TerminateAndQuarantineProcessAsync(
        int processId,
        string executablePath,
        QuarantineManager quarantineManager,
        bool userConfirmed)
    {
        if (!userConfirmed)
        {
            throw new InvalidOperationException("USER_CONFIRMATION_REQUIRED: Explicit user confirmation is required before terminating and quarantining a process.");
        }

        var sig = AuthenticodeSignatureVerifier.VerifyFileSignature(executablePath);
        if (sig.IsProtectedSystemBinary || !sig.CanSafelyTerminateOrQuarantine)
        {
            throw new InvalidOperationException($"PROTECTED_OS_BINARY_BLOCKED: Refused to terminate or quarantine '{executablePath}'. {sig.AssessmentNote}");
        }

        bool terminated = false;
        if (processId > 4)
        {
            try
            {
                using var proc = Process.GetProcessById(processId);
                if (AuthenticodeSignatureVerifier.IsProtectedProcessName(proc.ProcessName))
                {
                    throw new InvalidOperationException($"PROTECTED_OS_PROCESS_BLOCKED: Refused to terminate critical Windows process '{proc.ProcessName}'.");
                }
                proc.Kill(entireProcessTree: false);
                proc.WaitForExit(3000);
                terminated = true;
            }
            catch (ArgumentException)
            {
                // Process already exited
            }
        }

        bool quarantined = false;
        if (File.Exists(executablePath))
        {
            string sha256 = await KironProhori.Agent.Core.Scanning.Sha256HashEngine.ComputeFileSha256Async(executablePath).ConfigureAwait(false);
            var info = new FileInfo(executablePath);
            var finding = new ScanFinding(
                FindingId: $"PROC-{Guid.NewGuid():N}"[..16].ToUpperInvariant(),
                FilePath: executablePath,
                FileName: info.Name,
                FileSizeBytes: info.Length,
                Sha256Hash: sha256,
                Severity: ThreatSeverity.High,
                Confidence: DetectionConfidence.HeuristicSuspicious,
                DetectionName: "ProcessGuard.SuspiciousUnsignedProcess",
                DetectionEngineId: "KIRON-PROCESS-GUARD",
                DetectionSourceAttribution: "KIRON PROHORI v2.0 Live Process Guard",
                Description: "User-approved Terminate & Quarantine of suspicious unsigned running executable.",
                FalsePositiveGuidance: "Restore from Quarantine Vault if needed.",
                DetectedAtUtc: DateTimeOffset.UtcNow,
                Verdict: DetectionVerdict.Suspicious,
                RecommendedAction: RemediationAction.Quarantine,
                LocalAiRiskScore0To100: 85
            );
            await quarantineManager.QuarantineFileAsync(finding, userConfirmed: true).ConfigureAwait(false);
            quarantined = true;
        }

        return (terminated, quarantined, $"Process PID {processId}: Terminated={terminated}, Quarantined={quarantined}.");
    }

    private static Dictionary<int, (string ParentName, string CommandLine, string ExecutablePath)> QueryWindowsProcessMetadata()
    {
        var map = new Dictionary<int, (string ParentName, string CommandLine, string ExecutablePath)>();
        if (!OperatingSystem.IsWindows()) return map;

        try
        {
            var pidToName = new Dictionary<int, string>();
            var rawRows = new List<(int Pid, int ParentPid, string Name, string Cmd, string Path)>();
            using var searcher = new System.Management.ManagementObjectSearcher(
                "SELECT ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath FROM Win32_Process");
            foreach (var obj in searcher.Get())
            {
                int pid = Convert.ToInt32(obj["ProcessId"] ?? 0);
                int ppid = Convert.ToInt32(obj["ParentProcessId"] ?? 0);
                string name = obj["Name"]?.ToString() ?? "";
                string cmd = obj["CommandLine"]?.ToString() ?? "";
                string path = obj["ExecutablePath"]?.ToString() ?? "";
                pidToName[pid] = name;
                rawRows.Add((pid, ppid, name, cmd, path));
            }

            foreach (var row in rawRows)
            {
                string parentName = pidToName.TryGetValue(row.ParentPid, out var pn) ? pn : $"PID:{row.ParentPid}";
                map[row.Pid] = (parentName, row.Cmd, row.Path);
            }
        }
        catch
        {
            // WMI query may be restricted in standard user mode; degrade gracefully
        }

        return map;
    }
}

// =================================================================================================
// 3. PERSISTENCE & HIJACK CLEANER (RUN/RUNONCE, STARTUP FOLDERS, SCHEDULED TASKS + AUTO BACKUP)
// =================================================================================================

public sealed record PersistenceAuditItem(
    string EntryId,
    string SourceType,      // HKCU_RUN, HKCU_RUNONCE, HKLM_RUN, HKLM_RUNONCE, STARTUP_FOLDER, SCHEDULED_TASK
    string Location,        // Registry key path, folder path, or task path
    string EntryName,
    string CommandOrTarget,
    int RiskScore0To100,
    string Severity,
    string RiskReason,
    bool IsProtectedMicrosoftEntry
);

public sealed class WindowsPersistenceAuditor
{
    public static PersistenceAuditItem EvaluatePersistenceEntry(
        string sourceType,
        string location,
        string entryName,
        string commandOrTarget)
    {
        string cmd = (commandOrTarget ?? "").Trim();
        string lower = cmd.ToLowerInvariant();
        int score = 0;
        var reasons = new List<string>();

        bool isMicrosoft =
            lower.Contains(@"\windows\system32\securityhealthsystray.exe") ||
            lower.Contains(@"\windows defender\") ||
            lower.Contains(@"\microsoft\onedrive\") ||
            lower.Contains("kironprohori.desktop.exe");

        if (!isMicrosoft)
        {
            if (lower.Contains(@"\appdata\local\temp\") || lower.Contains(@"\users\public\") || lower.Contains(@"\programdata\"))
            {
                score += 45;
                reasons.Add("Startup target located in high-risk temporary or public directory");
            }
            if (lower.Contains("powershell") && (lower.Contains("-enc") || lower.Contains("-w hidden") || lower.Contains("bypass") || lower.Contains("downloadstring")))
            {
                score += 55;
                reasons.Add("Encoded or hidden PowerShell persistence command");
            }
            if (lower.Contains("mshta") || lower.Contains("wscript") || lower.Contains("cscript") || lower.Contains("regsvr32") || lower.Contains("certutil"))
            {
                score += 45;
                reasons.Add("LOLBin script interpreter configured for automatic startup");
            }
            if (lower.EndsWith(".vbs", StringComparison.Ordinal) || lower.EndsWith(".vbe", StringComparison.Ordinal) ||
                lower.EndsWith(".hta", StringComparison.Ordinal) || lower.EndsWith(".js", StringComparison.Ordinal) ||
                lower.EndsWith(".bat", StringComparison.Ordinal) || lower.EndsWith(".scr", StringComparison.Ordinal))
            {
                score += 35;
                reasons.Add("Script or screensaver auto-start payload");
            }
        }

        score = Math.Clamp(score, 0, 100);
        string severity = score >= 75 ? "CRITICAL" : score >= 45 ? "HIGH" : score >= 25 ? "MEDIUM" : "CLEAN";

        return new PersistenceAuditItem(
            EntryId: $"PERS-{Guid.NewGuid():N}"[..14].ToUpperInvariant(),
            SourceType: sourceType,
            Location: location,
            EntryName: entryName,
            CommandOrTarget: cmd,
            RiskScore0To100: score,
            Severity: severity,
            RiskReason: reasons.Count > 0 ? string.Join("; ", reasons) : "Standard verified startup entry.",
            IsProtectedMicrosoftEntry: isMicrosoft
        );
    }

    public IReadOnlyList<PersistenceAuditItem> AuditAllPersistenceLocations()
    {
        var items = new List<PersistenceAuditItem>();

        if (OperatingSystem.IsWindows())
        {
            ReadRunKey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU_RUN", items);
            ReadRunKey(Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU_RUNONCE", items);
            ReadRunKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM_RUN", items);
            ReadRunKey(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM_RUNONCE", items);
            AuditScheduledTasksReadOnly(items);
        }

        string userStartup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        AuditStartupFolder(userStartup, items);

        string commonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
        if (!string.Equals(commonStartup, userStartup, StringComparison.OrdinalIgnoreCase))
        {
            AuditStartupFolder(commonStartup, items);
        }

        return items.OrderByDescending(i => i.RiskScore0To100).ToList();
    }

    /// <summary>
    /// Creates an automatic local JSON backup of a persistence entry before safely disabling/removing it.
    /// Never removes protected Microsoft/KIRON entries and requires explicit user confirmation.
    /// </summary>
    public static async Task<(bool Disabled, string BackupFilePath, string Summary)> BackupAndDisablePersistenceEntryAsync(
        PersistenceAuditItem entry,
        string backupDirectory,
        bool userConfirmed,
        CancellationToken cancellationToken = default)
    {
        if (!userConfirmed)
        {
            throw new InvalidOperationException("USER_CONFIRMATION_REQUIRED: Explicit user confirmation is required to disable a startup entry.");
        }

        if (entry.IsProtectedMicrosoftEntry)
        {
            throw new InvalidOperationException($"PROTECTED_ENTRY_BLOCKED: Refused to disable protected entry '{entry.EntryName}'.");
        }

        Directory.CreateDirectory(backupDirectory);
        string backupFile = Path.Combine(
            backupDirectory,
            $"persistence-backup-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}-{entry.EntryId}.json");

        string backupJson = JsonSerializer.Serialize(new
        {
            BackedUpAtUtc = DateTimeOffset.UtcNow,
            Entry = entry
        }, new JsonSerializerOptions { WriteIndented = true });

        await File.WriteAllTextAsync(backupFile, backupJson, Encoding.UTF8, cancellationToken).ConfigureAwait(false);

        bool removed = false;
        if (entry.SourceType == "STARTUP_FOLDER" && File.Exists(entry.CommandOrTarget))
        {
            string disabledPath = entry.CommandOrTarget + ".kp_disabled";
            File.Move(entry.CommandOrTarget, disabledPath, overwrite: true);
            removed = true;
        }
        else if (OperatingSystem.IsWindows() && entry.SourceType.StartsWith("HKCU_", StringComparison.Ordinal))
        {
            using var key = Registry.CurrentUser.OpenSubKey(entry.Location, writable: true);
            if (key != null && key.GetValue(entry.EntryName) != null)
            {
                key.DeleteValue(entry.EntryName, throwOnMissingValue: false);
                removed = true;
            }
        }
        else if (OperatingSystem.IsWindows() && entry.SourceType.StartsWith("HKLM_", StringComparison.Ordinal))
        {
            using var key = Registry.LocalMachine.OpenSubKey(entry.Location, writable: true);
            if (key != null && key.GetValue(entry.EntryName) != null)
            {
                key.DeleteValue(entry.EntryName, throwOnMissingValue: false);
                removed = true;
            }
        }

        return (
            removed,
            backupFile,
            removed
                ? $"Backed up to '{Path.GetFileName(backupFile)}' and safely disabled '{entry.EntryName}'."
                : $"Backup saved to '{Path.GetFileName(backupFile)}'. Entry requires elevation or was already removed."
        );
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void ReadRunKey(RegistryKey root, string subKeyPath, string sourceType, List<PersistenceAuditItem> sink)
    {
        try
        {
            using var key = root.OpenSubKey(subKeyPath, writable: false);
            if (key == null) return;
            foreach (string valueName in key.GetValueNames())
            {
                string val = key.GetValue(valueName)?.ToString() ?? "";
                if (!string.IsNullOrWhiteSpace(val))
                {
                    sink.Add(EvaluatePersistenceEntry(sourceType, subKeyPath, valueName, val));
                }
            }
        }
        catch
        {
            // Read-only skip on restricted key
        }
    }

    private static void AuditStartupFolder(string? folderPath, List<PersistenceAuditItem> sink)
    {
        if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath)) return;
        try
        {
            foreach (string file in Directory.EnumerateFiles(folderPath))
            {
                string name = Path.GetFileName(file);
                if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                sink.Add(EvaluatePersistenceEntry("STARTUP_FOLDER", folderPath, name, file));
            }
        }
        catch
        {
            // Non-fatal
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void AuditScheduledTasksReadOnly(List<PersistenceAuditItem> sink)
    {
        try
        {
            var psi = new ProcessStartInfo("schtasks.exe", "/query /fo CSV /v /nh")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return;
            string output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(4000);

            foreach (string line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Take(80))
            {
                if (!line.Contains("\\Microsoft\\", StringComparison.OrdinalIgnoreCase) &&
                    (line.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
                     line.Contains("mshta", StringComparison.OrdinalIgnoreCase) ||
                     line.Contains("wscript", StringComparison.OrdinalIgnoreCase) ||
                     line.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)))
                {
                    string[] cols = line.Split("\",\"");
                    string taskName = cols.Length > 1 ? cols[1].Trim('"') : "CustomScheduledTask";
                    string taskCmd = cols.Length > 8 ? cols[8].Trim('"') : line.Trim();
                    sink.Add(EvaluatePersistenceEntry("SCHEDULED_TASK", "TaskScheduler", taskName, taskCmd));
                }
            }
        }
        catch
        {
            // Non-fatal
        }
    }
}

// =================================================================================================
// 4. LIVE OUTBOUND NETWORK PROCESS MAPPER & WINDOWS FIREWALL COMPANION
// =================================================================================================

public sealed record ProcessNetworkConnectionItem(
    int ProcessId,
    string ProcessName,
    string ExecutablePath,
    string LocalEndpoint,
    string RemoteEndpoint,
    string Protocol,
    string State,
    bool IsAuthenticodeSigned,
    bool IsSuspiciousUnsignedOutbound,
    string RiskAssessment
);

public sealed class ProcessNetworkConnectionMapper
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public int OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int dwOutBufLen,
        bool sort,
        int ipVersion,
        int tblClass,
        uint reserved);

    public IReadOnlyList<ProcessNetworkConnectionItem> GetActiveOutboundConnections(int maxRows = 100)
    {
        if (OperatingSystem.IsWindows())
        {
            var mapped = QueryWindowsExtendedTcpTable(maxRows);
            if (mapped.Count > 0) return mapped;
        }

        // Cross-platform fallback via IPGlobalProperties
        var fallback = new List<ProcessNetworkConnectionItem>();
        try
        {
            var props = IPGlobalProperties.GetIPGlobalProperties();
            foreach (var conn in props.GetActiveTcpConnections().Take(maxRows))
            {
                if (IPAddress.IsLoopback(conn.RemoteEndPoint.Address)) continue;
                fallback.Add(new ProcessNetworkConnectionItem(
                    ProcessId: 0,
                    ProcessName: "ActiveSocket",
                    ExecutablePath: "",
                    LocalEndpoint: conn.LocalEndPoint.ToString(),
                    RemoteEndpoint: conn.RemoteEndPoint.ToString(),
                    Protocol: "TCP",
                    State: conn.State.ToString(),
                    IsAuthenticodeSigned: true,
                    IsSuspiciousUnsignedOutbound: false,
                    RiskAssessment: "Active TCP session (IPGlobalProperties)."
                ));
            }
        }
        catch
        {
            // Non-fatal
        }
        return fallback;
    }

    /// <summary>
    /// Builds a strict, injection-safe Windows Firewall outbound block rule command (`netsh advfirewall`).
    /// Never disables Windows Firewall or modifies inbound OS rules.
    /// </summary>
    public static (string FileName, string Arguments, string RuleName) BuildWindowsFirewallBlockCommand(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            throw new ArgumentException("Executable path is required.", nameof(executablePath));
        }

        var sig = AuthenticodeSignatureVerifier.VerifyFileSignature(executablePath);
        if (sig.IsProtectedSystemBinary)
        {
            throw new InvalidOperationException($"PROTECTED_OS_BINARY_BLOCKED: Refused to firewall-block protected Windows binary '{executablePath}'.");
        }

        string safePath = Path.GetFullPath(executablePath).Replace("\"", "");
        string safeFileName = Regex.Replace(Path.GetFileNameWithoutExtension(safePath), @"[^a-zA-Z0-9_\-]", "_");
        string ruleName = $"KIRON_PROHORI_BLOCK_OUT_{safeFileName}";
        string args = $"advfirewall firewall add rule name=\"{ruleName}\" dir=out action=block program=\"{safePath}\" enable=yes";
        return ("netsh.exe", args, ruleName);
    }

    public static async Task<(bool Applied, string RuleName, string Output)> BlockOutboundApplicationAsync(
        string executablePath,
        bool userConfirmed,
        CancellationToken cancellationToken = default)
    {
        if (!userConfirmed)
        {
            throw new InvalidOperationException("USER_CONFIRMATION_REQUIRED: Explicit user confirmation is required to create a Windows Firewall block rule.");
        }

        var (fileName, arguments, ruleName) = BuildWindowsFirewallBlockCommand(executablePath);

        if (!OperatingSystem.IsWindows())
        {
            return (false, ruleName, $"Non-Windows host: prepared command '{fileName} {arguments}'.");
        }

        var psi = new ProcessStartInfo(fileName, arguments)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to launch netsh.exe.");
        string stdout = await proc.StandardOutput.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        string stderr = await proc.StandardError.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);

        bool ok = proc.ExitCode == 0;
        return (ok, ruleName, ok ? $"Windows Firewall outbound block rule '{ruleName}' created cleanly." : $"netsh exited ({proc.ExitCode}): {stderr} {stdout}".Trim());
    }

    private static List<ProcessNetworkConnectionItem> QueryWindowsExtendedTcpTable(int maxRows)
    {
        var list = new List<ProcessNetworkConnectionItem>();
        int bufferSize = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, AfInet, TcpTableOwnerPidAll, 0);
        if (bufferSize <= 0) return list;

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            uint ret = GetExtendedTcpTable(buffer, ref bufferSize, true, AfInet, TcpTableOwnerPidAll, 0);
            if (ret != 0) return list;

            int rowCount = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();

            var sigCache = new Dictionary<string, AuthenticodeVerificationResult>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < rowCount && list.Count < maxRows; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);

                var remoteIp = new IPAddress(row.RemoteAddr);
                int remotePort = (ushort)IPAddress.NetworkToHostOrder((short)row.RemotePort);
                if (remotePort == 0 || IPAddress.IsLoopback(remoteIp) || remoteIp.Equals(IPAddress.Any))
                {
                    continue;
                }

                var localIp = new IPAddress(row.LocalAddr);
                int localPort = (ushort)IPAddress.NetworkToHostOrder((short)row.LocalPort);

                string procName = $"PID:{row.OwningPid}";
                string exePath = "";
                try
                {
                    using var p = Process.GetProcessById(row.OwningPid);
                    procName = p.ProcessName;
                    try { exePath = p.MainModule?.FileName ?? ""; } catch { /* Elevated process */ }
                }
                catch { /* Process exited */ }

                bool signed = true;
                bool suspicious = false;
                if (!string.IsNullOrWhiteSpace(exePath))
                {
                    if (!sigCache.TryGetValue(exePath, out var sig))
                    {
                        sig = AuthenticodeSignatureVerifier.VerifyFileSignature(exePath);
                        sigCache[exePath] = sig;
                    }
                    signed = sig.IsTrustedSignature || sig.IsProtectedSystemBinary;
                    string lower = exePath.ToLowerInvariant();
                    suspicious = !signed && (lower.Contains(@"\temp\") || lower.Contains(@"\appdata\") || lower.Contains(@"\downloads\"));
                }

                list.Add(new ProcessNetworkConnectionItem(
                    ProcessId: row.OwningPid,
                    ProcessName: procName,
                    ExecutablePath: exePath,
                    LocalEndpoint: $"{localIp}:{localPort}",
                    RemoteEndpoint: $"{remoteIp}:{remotePort}",
                    Protocol: "TCP",
                    State: row.State == 5 ? "ESTABLISHED" : $"STATE_{row.State}",
                    IsAuthenticodeSigned: signed,
                    IsSuspiciousUnsignedOutbound: suspicious,
                    RiskAssessment: suspicious
                        ? "SUSPICIOUS: Unsigned process in user Temp/AppData/Downloads making outbound connection."
                        : signed
                            ? "Signed / system outbound connection."
                            : "Unsigned outbound application — review if unexpected."
                ));
            }
        }
        catch
        {
            // Non-fatal
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return list.OrderByDescending(c => c.IsSuspiciousUnsignedOutbound).ToList();
    }
}

// =================================================================================================
// 5. HOME WI-FI & ROUTER SECURITY AUDITOR (GATEWAY, ARP LAN DEVICES, RISKY PORT SCANNER)
// =================================================================================================

public sealed record LanDeviceEntry(string IpAddress, string MacAddress, string EntryType);

public sealed record ExposedPortAuditResult(int Port, string ServiceName, bool IsOpen, string Severity, string RemediationAdvice);

public sealed record HomeWifiAuditReport(
    string DefaultGatewayIp,
    string LocalInterfaceName,
    IReadOnlyList<LanDeviceEntry> DiscoveredLanDevices,
    IReadOnlyList<ExposedPortAuditResult> RiskyPortResults,
    string OverallSecurityRating,
    DateTimeOffset AuditedAtUtc
);

public sealed class HomeWifiAndRouterAuditor
{
    private static readonly (int Port, string Service, string Severity, string Advice)[] RiskyPorts =
    {
        (21, "FTP", "HIGH", "Disable unencrypted FTP on router/LAN host; use SFTP/HTTPS instead."),
        (23, "Telnet", "CRITICAL", "Disable Telnet immediately in router admin panel (transmits credentials in cleartext)."),
        (445, "SMB File Sharing", "HIGH", "Ensure SMB port 445 is never exposed to WAN and restrict local LAN guest sharing."),
        (3389, "RDP Remote Desktop", "HIGH", "Disable RDP if unused or require Network Level Authentication (NLA) + VPN.")
    };

    private static readonly Regex ArpLineRegex = new(
        @"(?<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?<mac>[0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+(?<type>\w+)",
        RegexOptions.Compiled);

    public static (string GatewayIp, string InterfaceName) DetectDefaultGateway()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                var props = nic.GetIPProperties();
                var gw = props.GatewayAddresses
                    .Select(g => g.Address)
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));

                if (gw != null)
                {
                    return (gw.ToString(), nic.Name);
                }
            }
        }
        catch
        {
            // Non-fatal
        }

        return ("127.0.0.1", "Loopback / Offline");
    }

    public static IReadOnlyList<LanDeviceEntry> ParseArpTableOutput(string rawArpOutput)
    {
        var devices = new List<LanDeviceEntry>();
        if (string.IsNullOrWhiteSpace(rawArpOutput)) return devices;

        foreach (Match m in ArpLineRegex.Matches(rawArpOutput))
        {
            string ip = m.Groups["ip"].Value;
            string mac = m.Groups["mac"].Value.ToUpperInvariant();
            string type = m.Groups["type"].Value;
            if (mac == "FF-FF-FF-FF-FF-FF" || mac == "FF:FF:FF:FF:FF:FF") continue;
            devices.Add(new LanDeviceEntry(ip, mac, type));
        }

        return devices.DistinctBy(d => d.IpAddress).ToList();
    }

    public static async Task<IReadOnlyList<ExposedPortAuditResult>> ProbeRiskyPortsAsync(
        string targetHostIp,
        int timeoutMs = 300,
        CancellationToken cancellationToken = default)
    {
        var results = new List<ExposedPortAuditResult>();
        foreach (var (port, service, severity, advice) in RiskyPorts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            bool isOpen = false;
            try
            {
                using var tcp = new TcpClient();
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutCts.CancelAfter(Math.Clamp(timeoutMs, 100, 1500));
                await tcp.ConnectAsync(targetHostIp, port, timeoutCts.Token).ConfigureAwait(false);
                isOpen = tcp.Connected;
            }
            catch
            {
                isOpen = false;
            }

            results.Add(new ExposedPortAuditResult(
                Port: port,
                ServiceName: service,
                IsOpen: isOpen,
                Severity: isOpen ? severity : "SAFE",
                RemediationAdvice: isOpen ? advice : $"Port {port} ({service}) is closed / filtered."
            ));
        }

        return results;
    }

    public async Task<HomeWifiAuditReport> RunHomeWifiAuditAsync(CancellationToken cancellationToken = default)
    {
        var (gatewayIp, ifaceName) = DetectDefaultGateway();
        var arpDevices = new List<LanDeviceEntry>();

        try
        {
            var psi = new ProcessStartInfo("arp", "-a")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc != null)
            {
                string raw = await proc.StandardOutput.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
                await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
                arpDevices.AddRange(ParseArpTableOutput(raw));
            }
        }
        catch
        {
            // Non-fatal if arp utility is unavailable
        }

        var portResults = await ProbeRiskyPortsAsync(gatewayIp, timeoutMs: 250, cancellationToken).ConfigureAwait(false);
        int openRisky = portResults.Count(p => p.IsOpen);
        string rating = openRisky == 0
            ? "SECURE (No risky router ports exposed)"
            : openRisky == 1
                ? "WARNING (1 risky port exposed on gateway)"
                : $"ACTION_REQUIRED ({openRisky} risky ports exposed on gateway)";

        return new HomeWifiAuditReport(
            DefaultGatewayIp: gatewayIp,
            LocalInterfaceName: ifaceName,
            DiscoveredLanDevices: arpDevices,
            RiskyPortResults: portResults,
            OverallSecurityRating: rating,
            AuditedAtUtc: DateTimeOffset.UtcNow
        );
    }
}

// =================================================================================================
// 6. REAL 3-PASS DoD 5220.22-M SECURE FILE SHREDDER
// =================================================================================================

public sealed record FileShredResult(
    string OriginalFilePath,
    long OriginalBytesOverwritten,
    int PassesCompleted,
    string StandardApplied,
    bool DeletedPermanently,
    DateTimeOffset CompletedAtUtc,
    string Summary
);

public static class SecureFileShredder
{
    public const string Dod3PassStandard = "DoD 5220.22-M (3-Pass: 0x00 Zeroes -> 0xFF Ones -> CSPRNG Random)";

    /// <summary>
    /// Performs a genuine 3-pass DoD 5220.22-M overwrite (0x00, 0xFF, CSPRNG random bytes), flushes each pass
    /// to physical storage, truncates, scrambles filename metadata, and permanently deletes the target file.
    /// Strictly blocks shredding of protected Windows system paths and requires explicit user confirmation.
    /// </summary>
    public static async Task<FileShredResult> ShredFile3PassDodAsync(
        string filePath,
        bool userConfirmed,
        CancellationToken cancellationToken = default)
    {
        if (!userConfirmed)
        {
            throw new InvalidOperationException("USER_CONFIRMATION_REQUIRED: Explicit user confirmation is required before permanently shredding any file.");
        }

        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("File path is required.", nameof(filePath));
        }

        string fullPath = Path.GetFullPath(filePath);
        if (AuthenticodeSignatureVerifier.IsProtectedSystemPath(fullPath))
        {
            throw new InvalidOperationException($"PROTECTED_SYSTEM_PATH_BLOCKED: Refused to shred protected operating system file '{fullPath}'.");
        }

        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException("Target file does not exist.", fullPath);
        }

        var fileInfo = new FileInfo(fullPath);
        if ((fileInfo.Attributes & FileAttributes.ReadOnly) != 0)
        {
            fileInfo.Attributes &= ~FileAttributes.ReadOnly;
        }

        long length = fileInfo.Length;
        const int chunkSize = 64 * 1024;
        byte[] buffer = new byte[chunkSize];

        await using (var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Write, FileShare.None, chunkSize, FileOptions.WriteThrough))
        {
            // Pass 1: 0x00 zeroes
            Array.Fill(buffer, (byte)0x00);
            await OverwriteStreamPassAsync(fs, length, buffer, useRandomPerChunk: false, cancellationToken).ConfigureAwait(false);

            // Pass 2: 0xFF ones
            Array.Fill(buffer, (byte)0xFF);
            await OverwriteStreamPassAsync(fs, length, buffer, useRandomPerChunk: false, cancellationToken).ConfigureAwait(false);

            // Pass 3: Cryptographically secure random bytes (CSPRNG)
            await OverwriteStreamPassAsync(fs, length, buffer, useRandomPerChunk: true, cancellationToken).ConfigureAwait(false);

            // Truncate file to 0 bytes before closing
            fs.SetLength(0);
            fs.Flush(flushToDisk: true);
        }

        // Scrub directory entry name before deletion
        string dir = Path.GetDirectoryName(fullPath) ?? "";
        string scrambledPath = Path.Combine(dir, $".kp_shred_{Guid.NewGuid():N}.tmp");
        try
        {
            File.Move(fullPath, scrambledPath, overwrite: true);
            File.Delete(scrambledPath);
        }
        catch
        {
            if (File.Exists(fullPath)) File.Delete(fullPath);
            if (File.Exists(scrambledPath)) File.Delete(scrambledPath);
        }

        return new FileShredResult(
            OriginalFilePath: fullPath,
            OriginalBytesOverwritten: length,
            PassesCompleted: 3,
            StandardApplied: Dod3PassStandard,
            DeletedPermanently: !File.Exists(fullPath),
            CompletedAtUtc: DateTimeOffset.UtcNow,
            Summary: $"Shredded '{Path.GetFileName(fullPath)}' ({length:N0} bytes) using 3-pass DoD 5220.22-M overwrite and permanently removed."
        );
    }

    private static async Task OverwriteStreamPassAsync(
        FileStream fs,
        long totalLength,
        byte[] buffer,
        bool useRandomPerChunk,
        CancellationToken cancellationToken)
    {
        fs.Position = 0;
        long remaining = totalLength;
        while (remaining > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int toWrite = (int)Math.Min(buffer.Length, remaining);
            if (useRandomPerChunk)
            {
                FillRandomChunk(buffer, toWrite);
            }
            await fs.WriteAsync(buffer.AsMemory(0, toWrite), cancellationToken).ConfigureAwait(false);
            remaining -= toWrite;
        }
        fs.Flush(flushToDisk: true);
    }

    private static void FillRandomChunk(byte[] buffer, int count)
    {
        RandomNumberGenerator.Fill(buffer.AsSpan(0, count));
    }
}
