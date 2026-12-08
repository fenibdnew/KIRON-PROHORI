# Security Policy & Vulnerability Reporting (`SECURITY.md`)

**Product:** KIRON PROHORI v2.0.0 (MIT License)  
**Developer & Maintainer:** ARIFUZZAMAN (Kiron)

---

## 1. Core Security & Privacy Commitments

- **Zero Telemetry by Default:** KIRON PROHORI does not collect analytics, personal documents, browsing history, or credentials. Zero ads, zero sign-up, zero API keys.
- **Zero Automatic File Uploads:** Suspicious or quarantined files are never automatically uploaded to external servers.
- **Coexistence & OS Safety First:** KIRON PROHORI never disables Microsoft Defender Antivirus or Windows Firewall, and verifies Authenticode digital signatures (`WinVerifyTrust`) before allowing process termination, quarantine, or file shredding so protected Windows system binaries can never be harmed.
- **Quarantine-First Policy:** Detected threats are isolated into the local `.kpq` Quarantine Vault; permanent file deletion and 3-pass DoD shredding always require explicit user confirmation.
- **Cryptographic Update Verification:** Only RSA-2048 / SHA-256 verified update manifests over HTTPS from verified GitHub hosts are accepted; unsigned or tampered packages are rejected with automatic rollback.

## 2. Supported Versions

| Version | Target Platforms | Supported |
| :--- | :--- | :--- |
| **v2.0.x** | Windows 10 (x86 / x64, Build 19041+) & Windows 11 (x64, Build 22000+) | Yes (Current) |
| **v1.0.x** | Windows 10 (x86 / x64, Build 19041+) & Windows 11 (x64, Build 22000+) | Maintenance |

## 3. Reporting a Vulnerability or False Positive

1. **Private Vulnerability Disclosure:** Please report security vulnerabilities privately via the GitHub repository's **Security → Report a vulnerability** tab rather than opening a public issue with exploit details.
2. **False-Positive Reports:** If a legitimate file or domain is flagged by KIRON PROHORI heuristics, submit the **SHA-256 hash** (not the personal file itself) via GitHub Issues so the rule or signature can be audited.
3. **Checksum Verification:** Always verify downloaded installers (`KIRON-PROHORI-Setup-x64.exe`) against the official `SHA256SUMS.txt` published on GitHub Releases using:
   ```powershell
   Get-FileHash .\KIRON-PROHORI-Setup-x64.exe -Algorithm SHA256
   ```
