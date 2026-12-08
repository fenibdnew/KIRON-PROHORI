# Changelog (`CHANGELOG.md`)

All notable changes to **KIRON PROHORI** are documented in this file.

## [2.0.0] — 2026-12-08 (MIT License — ARIFUZZAMAN (Kiron))

### Added & Upgraded
- **Multi-Layer Real Threat Detection Engine (`YaraStyleRuleEngine.cs` & `SecureUpdateManager.cs`)**:
  - Built-in pure-.NET 8 YARA-style multi-rule byte/string/regex & PE Shannon entropy engine detecting packed high-entropy unsigned PE binaries with suspicious injection APIs (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `NtUnmapViewOfSection`), obfuscated LOLBin script droppers (`powershell -enc`, `mshta`, `wscript`, `certutil`, `.vbs`, `.js`, `.bat`, `.hta`), infostealer credential clusters, and USB `.lnk`/`autorun.inf` worms.
  - Zero-account GitHub raw/release JSON threat definition updater with HTTPS host enforcement, RSA-2048/SHA-256 verification, and automatic `.known_good` rollback on malformed rulesets.
- **Active Protection & Canary Ransomware Shield (`RansomwareShieldMonitor.cs` & `KironProhori.Agent.Service`)**:
  - Real User-Mode Canary Trap deploying hidden read-verified `.kp_canary_guard.txt` decoy files across protected folders (`Desktop`, `Documents`, `Pictures`) with live tamper/deletion alerts and background service integrity verification.
- **Malwarebytes-Grade Cleanup, Process Guard & Persistence Auditor (`AdvancedCleanupAndNetworkTools.cs`)**:
  - `AuthenticodeSignatureVerifier` (`WinVerifyTrust` P/Invoke + X.509 certificate verification) guaranteeing critical/signed Microsoft Windows OS binaries can never be terminated or quarantined.
  - `LiveRunningProcessGuard` detecting unsigned `%TEMP%`/`%APPDATA%` processes, suspicious command lines, and Office/Browser → Script Interpreter parent-child anomalies with safe Terminate & Quarantine.
  - `WindowsPersistenceAuditor` inspecting `HKCU`/`HKLM` Run & RunOnce keys, Startup folders, and Scheduled Tasks with risk scoring and automatic local JSON backup before disabling.
- **Full Internet Security, Firewall Companion & Privacy Guard**:
  - Strengthened offline phishing/scam heuristics (punycode `xn--`, high-abuse TLDs + credential-harvest URL patterns) and explicit risky double-extension download blocking (`.pdf.exe`, `.jpg.scr`, `.doc.vbs`, `.zip.lnk`).
  - `ProcessNetworkConnectionMapper` mapping live outbound TCP connections to owning processes (`GetExtendedTcpTable` / `IPGlobalProperties`) with one-click Windows Firewall outbound block (`netsh advfirewall`).
  - `HomeWifiAndRouterAuditor` detecting default gateway IP, parsing ARP LAN devices, and probing risky exposed ports (FTP 21, Telnet 23, SMB 445, RDP 3389) with remediation advice.
  - Enhanced `PrivacyProtectionMonitor` live webcam/microphone active consumer alerts (`LastUsedTimeStop == 0`).
  - Real **3-Pass DoD 5220.22-M Secure File Shredder** (`0x00` -> `0xFF` -> CSPRNG random bytes -> truncate & delete) blocking protected Windows OS paths.
- **Flagship Modern WPF Desktop UI & Release Automation**:
  - Added sleek left navigation rail, live Protection Score (0–100), real-time RAM/Eco gauge, Canary Trap status indicator, dual themes (Obsidian Cyber Dark & Light Minimal Glass), bilingual EN/বাংলা switching, and MIT License attribution.
  - Expanded automated xUnit suite to **38 tests** (`Test01`–`Test38`) covering every v2.0.0 engine and safety invariant.

## [1.0.0] — 2026-11-24

### Added
- **Phase 0 & Phase 1 Foundation (`LocalSecurityAuditRepository.cs`)**:
  - `WindowsPlatformCompatibilityDetector` verifying Windows 10 (`x86`/`x64`, Build 19041+) and Windows 11 (`x64`, Build 22000+) support with honest user-mode vs. kernel-minifilter status reporting.
  - `ProcessAndMemorySecurityInspector` providing running process execution-path risk analysis while protecting critical Windows system processes (`lsass`, `csrss`, `svchost`, `wininit`, `explorer`, etc.) from automatic termination.
  - `SystemCleanupPreviewInspector` providing read-only temporary file cleanup previews and requiring explicit user approval while preserving browser passwords, cookies, and personal documents.
  - `LocalSecurityAuditRepository` persisting timestamped security records separated by disposition (`Detected`, `Blocked`, `Quarantined`, `Removed`, `Unresolved`) with **CSV** and **JSON** export.
- **Core Antivirus, Real-Time Guard & Ransomware Shield**:
  - 64 KB streaming SHA-256 engine (`Sha256HashEngine`), explainable 0–100 local heuristic engine (`HeuristicSuspiciousFileEngine`), multi-mode scanner (`ModularScanPipeline`), XOR `.kpq` Quarantine Vault (`QuarantineManager`), user-mode `FileSystemWatcher` real-time monitor (`RealTimeFileProtectionMonitor`), and behavioral ransomware monitor (`RansomwareShieldMonitor`).
- **Internet Security, Safe Banking & Smart Firewall**:
  - Chrome & Microsoft Edge Manifest V3 web protection extension + Native Messaging 4-state download scanner (`NativeMessagingDownloadGuard`), Safe Banking URL verifier (`SafeBankingProtectionModule`), Email Attachment scanner (`EmailAttachmentSecurityScanner`), and read-only Windows Firewall / TCP monitor with user-approved rule builder (`WindowsSecurityMonitor`).
  - Transparent master `kp-logo.png` (`1024x1024`), multi-DPI variants (`32–512px`), 6-frame `KironProhori.ico` (`16–256px`), high-DPI WPF UI (`MainWindow.xaml`), Windows Background Service (`KironProhoriSecurityService`), and Inno Setup installer (`KironProhoriSetup.iss`) with Windows Explorer `"Scan with KIRON PROHORI"` context menu integration.
- **Phases 5–8 Advanced Defense, Cloud/Privacy, QA & Release Engineering**:
  - Parent-child LOLBin behavioral process detection, user-mode memory & loaded module scanning, driver/service persistence rootkit path audit, read-only DEP/ASLR/SEHOP/UAC exploit mitigation audit, and explainable 0–100 layered threat scoring.
  - RSA-2048 SHA-256 signed security update verification, atomic `.known_good` rollback, zero-telemetry Privacy Dashboard summary, user-approved temporary file cleanup, and CSV/JSON disposition-separated security reports.
  - 32 automated xUnit tests (`AgentPhase7ATests.cs`), Windows 10 (`win-x86` & `win-x64`) and Windows 11 (`win-x64`) release packaging, `SHA256SUMS.txt` manifest generation & verification (`Phase8ReleasePackagingManager`), and automated GitHub Release publication (`windows-build-and-release.yml`).
