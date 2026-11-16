# INTEGRIX — GitHub reference review 08

**Review date:** 2026-11-16  
**Scope:** Windows NTFS journal projects, FIM baseline patterns, ransomware canaries, and forensic audit-chain concepts.  
**Research status:** candidate catalog / source review only. No upstream code copied into INTEGRIX.

## 1. Strong candidates and useful references

### A. `inthemoon8/NTFS-Monitor`

- Repository: https://github.com/inthemoon8/NTFS-Monitor
- Branch: `main`; reviewed commit: `b16a23b23bd5a205774f59f8751db9e219ea1024`.
- License: MIT (root LICENSE inspected).
- Stack: Windows 10/11 x64, .NET desktop application, NTFS USN Journal.
- Reviewed source: README and LICENSE; this review did not inspect all C# implementation files.
- Useful feature patterns:
  - select and monitor multiple NTFS volumes;
  - volume-level journal events, grouped notifications and filtering;
  - tray settings, startup option, configurable overlay and optional disk logging;
  - separates event filtering for display from raw event logging.
- Critical product mismatch:
  - reading the USN Journal requires administrator privileges according to the README;
  - only NTFS volumes are supported;
  - it is a C# desktop app, not a reusable Python library;
  - does not provide INTEGRIX's cryptographic baseline, HMAC event chain or protected restore design.
- INTEGRIX decision: **high-value Windows feature reference only.** Consider a later optional USN Journal backend only if Watchdog + reconciliation + Security 4663 have a demonstrated coverage gap and the permission design is approved. Do not replace the current least-privilege default or silently request elevation.

### B. `codeprentice-org/change-journal`

- Repository: https://github.com/codeprentice-org/change-journal
- Branch: `main`; reviewed commit: `a94a1d438c9936533729be38a76ce55a0b4e75ed`.
- License: MIT (root LICENSE inspected).
- Stack: Rust; intended cross-platform abstraction over Linux fanotify and Windows USN Journal.
- Reviewed README and LICENSE.
- Key finding: README explicitly says **neither backend is currently supported/implemented**; USN Journal backend is roadmap work, and reading it requires administrator privileges.
- INTEGRIX decision: **do not treat as a working USN implementation.** It is a useful architecture note about platform-specific backends and common event APIs, but not a dependency candidate.

### C. `andrestubbe/FastFileWatch`

- Repository: https://github.com/andrestubbe/FastFileWatch
- Branch: `main`; metadata identifies MIT; README advertises an alpha Java 17+ Windows module.
- Reviewed README only; exact root LICENSE and pinned commit were not confirmed in this batch.
- README's claims are internally inconsistent: the headline says ReadDirectoryChangesW, but the architecture comparison says it uses the NTFS USN Journal and direct IOCTLs. It advertises zero event loss and atomic rename correlation without independent validation.
- INTEGRIX decision: **unverified performance research lead only.** Do not adopt its claimed zero-loss guarantees or add Java/native dependencies. Verify implementation and tests before citing it as evidence.

### D. `espi0207/fim-guard`

- Repository: https://github.com/espi0207/fim-guard
- Branch: `main`; reviewed commit: `7d67241898c9a9ce4fe9a85cccad0442d8e924fe`.
- License: MIT (repository metadata); root license text not independently re-opened in this batch.
- Stack: Python 3.10+, zero third-party runtime dependencies, CLI, Linux-tested.
- Reviewed README.
- Useful patterns:
  - HMAC-SHA256-signed baseline;
  - stores exclusion patterns in the signed baseline;
  - includes permissions, owner and symlink target in inventory;
  - does not overwrite an existing baseline by default;
  - separate result codes for changed, operational error and invalid signature;
  - threat-oriented detection examples for suspicious extensions, setuid and external symlinks.
- Important mismatch:
  - README says it is intended for Linux and tested there;
  - key storage examples use a local file or environment variable, not Windows DPAPI;
  - it is point-in-time CLI checking, not a Windows real-time GUI;
  - HMAC key compromise permits baseline resealing.
- INTEGRIX decision: **high-value test and user-facing risk-classification reference.** Compare signed exclusions, explicit result states and no-overwrite baseline behavior with existing INTEGRIX. Do not copy Linux permission/owner logic as Windows ACL handling.

### E. `Ganatra-Ruchir/ransomware-canary-detector`

- Repository: https://github.com/Ganatra-Ruchir/ransomware-canary-detector
- Branch: `main-1`; reviewed commit: `75007415bf64956521aa8be2d37e59273f16f09c`.
- License: MIT (root LICENSE inspected).
- Stack: Python, Watchdog, configurable canary files and alert rules.
- Reviewed README and LICENSE.
- Useful idea: a canary file can provide a high-signal alert when a protected decoy is accessed, modified or deleted.
- Security / UX cautions:
  - canary placement must not overwrite or modify real user data;
  - hidden decoys can create false positives from indexing, antivirus, backup or preview tools;
  - the README mentions optional mitigation but this review did not verify its safety or implementation;
  - a canary alert is a signal, not proof of ransomware.
- INTEGRIX decision: **optional future feature concept only.** If ever adopted, use a clearly disclosed, user-approved decoy in a dedicated app-owned test folder, not silently scattered across user directories. No process killing or destructive response.

### F. `PG300604/HashWatch`

- Repository: https://github.com/PG300604/HashWatch
- Branch: `main`; reviewed commit: `e9b46c053c6d9707d516f3364dc0a57f70008d19`.
- License: GitHub metadata returned `NOASSERTION`; README badge says MIT but exact LICENSE must be checked before any source reuse.
- Stack: Java 17, Spring Boot, PostgreSQL, Ed25519 signed baselines.
- Reviewed README only.
- Useful ideas:
  - signature binds canonical domain tag + normalized path + SHA-256 + file size;
  - key fingerprint pinning and distinct integrity states;
  - separates file content tampering from baseline/database tampering.
- Caveats:
  - README feature and test claims are not independently verified;
  - server/PostgreSQL architecture is not needed for INTEGRIX's local/offline scope;
  - asymmetric signatures require public/private key lifecycle, backup and recovery decisions.
- INTEGRIX decision: **cryptographic design reference only.** Consider canonical context-binding test cases, but preserve DPAPI-protected HMAC architecture unless a specific threat model justifies asymmetric signing.

### G. `sahiee-dev/Tesserae`

- Repository: https://github.com/sahiee-dev/Tesserae
- Branch: `main`; reviewed commit: `a3f8710161e3493eb716f6199e37f444f7ed96b9`.
- License: Apache-2.0 (repository metadata); inspect NOTICE and file-level attribution before copying.
- Stack: Python 3.11+, canonical JSON, SHA-256 chain, optional Ed25519 signatures, Merkle commitment and server-side chain seal.
- Reviewed README only.
- Useful concepts:
  - explicit completeness checks and LOG_DROP events when capture fails;
  - separates local hash-chain evidence from externally witnessed authoritative evidence;
  - public-key signatures and Merkle roots can provide stronger verification when a trusted independent witness exists;
  - documents trust assumptions instead of overclaiming.
- Mismatch:
  - designed for AI agent sessions and optional server ingestion, not Windows FIM;
  - server-side authority and remote storage conflict with INTEGRIX's local-first, no-server requirement;
  - README claims of adversarial tests were not independently executed.
- INTEGRIX decision: **high-value threat-model and journal-completeness reference; no dependency or server adoption.** Review its LOG_DROP / completeness ideas against INTEGRIX's event guard and lost-event reconciliation.

## 2. Additional candidates catalogued (lead only)

The following were discovered through GitHub search. They are **not yet source-reviewed**, and their licenses or implementation quality must not be inferred from their names:

- FIM / Windows: `OAAmine/File-Integrity-Monitor`, `Tanmay-Paygude/Windows-File-Integrity-Monitoring-Tool`, `JSmawley/file-attribute-monitor`, `pwssOrg/File-Integrity-GUI`, `CrusaderSVK287/File-Integrity-Monitoring`, `temi1994/file-integrity-monitoring`, `saumya-007/File_Integrity_Monitor`, `Salikk778/File-Integrity-Monitor`, `yasir-noman/FileIntegrityMonitor`, `paxvirs/file-integrity-monitor`, `visionxstack/FileGuard-FIM`, `mivige/IntegrityMonitor`, `hammingweight/fim_sidecar`, `Sukumar-Git/FIM-File-Integrity-Monitor`, `ItsPiyushVishwakarma/Python-File-Integrity-Checker`, `president-xd/moni-fim`, `nijupatel1324/File-Integrity-Monitoring-System`.
- NTFS / filesystem event research: `fswatcher/fswatcher`, `lukem570/fsutil`, `mohanlan-layne/diskmon`, `hy-1008/FileWatch`, `ihsan6133/change-journal`.
- Audit / chain: `RomaLytar/yammi-audit-log`, `sahiee-dev/Sasana`, `AuditKitDev/auditkit`, `realMNohgee/Audit_Chain`, `akkarajurohit05/tamper-evident-audit-log`, `deekshithburra/tamper-evident-audit-log`, `trevorportfolio/hash-chained-audit-logger`, `detmerspublish/tamper-evident-log`, `LucasMSg/audit-chain`, `Samreen241/tamper-evident-audit-log-service`, `Keks20/audit-log-hash-chain`, `rmwaniki-oss/audit-log`, `rsantacroce/chainlog`.
- Signed baseline / FIM: `r3clusionn/file-integrity-monitor`, `PrajwalVijaykumar123/file-integrity-monitor`, `syphia07-cloud/file-integrity-monitor`, `zainsplace/file-integrity-monitor`, `NumenDev/file-integrity-checker`, `umer-78/file-integrity-monitor`, `Cosmos0560/file-integrity-monitor`, `leetovdev/fimon`, `b0ok/integrity-check`, `Sashagran/integrity-watch`, `arjunpotluri7-spec/driftguard`, `SUKRIT06-AI/Fim-Guard`, `Zoel-Manchon/phosphor`, `ssin-sec/rust-fim`.
- Ransomware / canary: `Mukul2408/Ransomware-Detection-System`, `Mangesh-Bhattacharya/Ransomware-Detection-System`, `Boudhik-Shaj/ransomware-detection-tool`, `padmavathimunta/RANSOMWARE-BEHAVIOUR-DETECTION-USING-FILE-ACTIVITY-MONITORING`, `saranyasaravanan1220/Ransomware-Behavior-Detection`, `GreyTeddy/ransomware_mitigation`, `husna-fathima-713/Ransomware-Detection-Response-System`, `vansh2207/Ransomware-Detection-Via-File-System-Behaviour-Monitoring`, `Abhiram-20-max/ransomware-pre-detection`, `rajeevappukuttan20-source/Ransomware-Behavior-Simulator-Detector`, `shrishtimunjal/Ransomware-Detection-Tool`, `affafbusy/Ransomware-Early-Detection-System-`, `varshinickswamy-dot/Ransomware-Detection`, `Hamid-01/ransomware-detection-kafka`.
- EDR / Windows security: `AlirezaBahador/SentinelEDR`, `Qapler/Q-EDR`, `h4vox/PlanqX_EDR-Endpoint-Detection-and-Response`, `sunilgentyala/bait-edr`, `Latrodect/WT-EDR`, `Madhan-mohan14/Automated-Threat-Detection-and-Response-using-an-Open-Source-SIEM`, `secops-gthub/Eventlog_Visualizer`, `NitinSukthe-G/Windows-Sysmon-Log-Analysis-Lab`.
- Desktop / report / installer: `EternalBlue813/live-agent-monitoring`, `AnkitSaini491/Cybersecurity-Analytics-Dashboard`, `Tengen-12/SIEM-Dashboard`, `kanishk-2010-tech/Windows-Security-Monitor`, `RiderIfection/python-security-log-monitor`, `EzerZuniga/BodegApp`, `Om-Sharma-sys/installer-building-demo`, `ambatideekshith/web-vapt-tool`, `mskeerthikakeerthi-create/File-Integrity-Monitor`, `cornish/python-task-scheduler`.

## 3. Metadata checks from this batch

| Repository | GitHub license metadata | Decision |
|---|---|---|
| `OAAmine/File-Integrity-Monitor` | NOASSERTION | No source copy until license verified |
| `redblueteam/WinFIM.NET` | GPL-3.0 | Reference only; no code copy |
| `allwaysoft/FileIntegrityMonitor` | GPL-3.0 | Reference only; no code copy |
| `Ytrog/FileKnight` | GPL-2.0 | Reference only; no code copy |
| `codeprentice-org/change-journal` | MIT | Readme says USN backend not implemented |
| `inthemoon8/NTFS-Monitor` | MIT | Windows feature reference; requires admin |
| `andrestubbe/FastFileWatch` | MIT metadata | Alpha; README implementation claims conflict |
| `Ganatra-Ruchir/ransomware-canary-detector` | MIT | Canary idea only; safe placement needed |
| `AlirezaBahador/SentinelEDR` | MIT | Lead; source review pending |
| `Qapler/Q-EDR` | Apache-2.0 | Lead; source review pending |
| `PG300604/HashWatch` | NOASSERTION | README badge alone is not license proof |
| `r3clusionn/file-integrity-monitor` | MIT | Lead; source review pending |
| `espi0207/fim-guard` | MIT | Linux CLI test-pattern reference |
| `RomaLytar/yammi-audit-log` | MIT | Lead; source review pending |
| `sahiee-dev/Tesserae` | Apache-2.0 | Threat-model reference; server architecture not adopted |

## 4. Integration implications

- INTEGRIX already has Watchdog, lost-event recovery, authoritative reconciliation, HMAC baseline/event integrity, DPAPI protection and AES-GCM backup/restore. Candidate code must prove a concrete gap before it is considered.
- USN Journal can improve volume-wide event coverage but requires administrator access and is not a silent or automatic permission upgrade. Keep it optional and out of scope until measured coverage justifies it.
- Canary files may add an early-warning signal, but only with explicit user consent and safe app-owned placement.
- Public-key signatures, Merkle trees and remote witness services add key lifecycle and deployment complexity. They are not automatic upgrades over the existing local trust model.
- Linux file metadata and POSIX permissions must not be translated directly into Windows ACL claims.

## 5. Verification status

- Selected README/license/metadata reviewed: yes, as listed.
- Full upstream source audits: no.
- Upstream test suites executed: no.
- INTEGRIX tests executed: no.
- Windows runtime / USN Journal / DPAPI / ACL tests: no.
- Code copied into INTEGRIX: **none**.
