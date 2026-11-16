# INTEGRIX — GitHub reference research, batch 3

## A. `Egyan07/GhostBackup` — strong backup/restore reference

- README describes a Windows-only, local-first backup application using AES-256-GCM per-file encryption, streaming encryption, per-file nonces, Watchdog change detection, scheduled backups, SQLite audit records, integrity verification, dry-run restore preview and retention policies.
- README also describes a React/Electron UI with a FastAPI/Python backend, so its overall architecture is **not** directly compatible with the current Tkinter, single-process local INTEGRIX app.
- Root license reviewed: MIT.
- Relevance: **very high for backup/restore workflow comparison**, especially restore preview, auditability, per-file authenticated encryption, startup self-checks and recovery drills.
- Important review questions before adopting any idea: nonce uniqueness and key lifecycle; authentication-tag verification before writing plaintext; path traversal and symlink/reparse defenses; atomic staging/replace; partial restore rollback; retention/pruning safety; source consistency while files change.
- Do not import the whole app or its FastAPI/Electron architecture. Compare narrowly with the existing INTEGRIX AES-GCM encrypted bundle and rollback implementation.
- Source: https://github.com/Egyan07/GhostBackup

## B. `senani-derradji/CRYPTERIA` — encryption/key storage reference

- README describes AES-256-GCM file encryption, OS keyring integration (including Windows Credential Manager), SHA-256 verification, SQLite metadata and optional Google Drive support.
- README advertises MIT; root license was not separately verified in this pass, so keep license as **claimed but not yet verified**.
- Relevance: medium for key-storage API comparison and encryption interface design.
- Caution: cloud sync is unnecessary for INTEGRIX. Existing DPAPI key handling must not be replaced with a generic keyring without proving equivalent protection, recovery behavior and threat-model fit.
- Source: https://github.com/senani-derradji/crypteria

## C. `kashishchand13/Background-Process-Security-Analyzer` — Windows process UI reference

- README describes a Windows 11 desktop starter using Python, PySide6 and psutil for read-only process monitoring, parent-child process heuristics, resource metrics, path reputation, selected process-path checks, history and alerts.
- Its README identifies Oracle Database 21c/Express as part of its data layer, so it is not a direct fit for INTEGRIX's local SQLite-only architecture.
- Relevance: medium for process inventory presentation and cautious alert wording. It explicitly says a heuristic is not proof of malware and that it does not terminate processes or alter system services.
- Decision: reference-only; do not add Oracle, PySide6 or its database model to INTEGRIX.
- Source: https://github.com/kashishchand13/Background-Process-Security-Analyzer

## Backup and restore shortlist update

1. GhostBackup — first candidate for detailed backup/restore workflow review (MIT root license reviewed; architecture mismatch noted).
2. INTEGRIX existing secure backup implementation remains the product source of truth. Any improvement must preserve AES-GCM authentication, DPAPI key protection, event guard, signed manifest, pre-restore recovery archive, staging and rollback.
3. Crypteria — key storage/encryption interface concepts only; root license still needs confirmation.
4. No candidate has yet been proven to offer a safer complete replacement for INTEGRIX's current secure restore flow.

No product code has been changed in this research batch.
