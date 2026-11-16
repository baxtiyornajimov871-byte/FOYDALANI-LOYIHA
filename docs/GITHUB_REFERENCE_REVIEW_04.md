# INTEGRIX — GitHub reference research, batch 4: Windows watcher and backup internals

## 1. Watchdog Windows backend — concrete findings

Files inspected in upstream repository:
- `src/watchdog/observers/read_directory_changes.py`
- `src/watchdog/observers/winapi.py`
- `src/watchdog/events.py`
- `tests/test_observers_winapi.py`

Source: https://github.com/gorakhargosh/watchdog

### Findings that matter to INTEGRIX

1. **Lost-event signal:** Watchdog now has an explicit `EventsLostEvent` for Windows `ReadDirectoryChangesW` buffer overflow. The changelog notes that overflows were previously silently dropped as zero events. This is highly relevant to any FIM: after lost events, an incremental event stream cannot be trusted until the affected watched directory is reconciled with a full scan.
2. **Rename pairing across batches:** `WindowsApiEmitter` keeps the last renamed source path because the old-name and new-name halves are not guaranteed to arrive in the same `get_events()` batch. This is a useful pattern for move/rename race tests.
3. **Notify filter tuning:** `ReadDirectoryChangesW` supports a selectable notification bitmask. Watchdog documents that last-access-time changes can flood a watcher and supports narrower filters. INTEGRIX should include only notifications relevant to integrity (names, writes, size, attributes/security as required) after checking what its existing backend already requests.
4. **Buffer limits:** Watchdog documents a 64,000-byte buffer and a network-share limitation above 64 KB. Overflow behavior must be explicit; do not assume increasing a buffer eliminates event loss.
5. **Windows tests:** The upstream test suite includes Windows-only tests for event buffer parsing, moves, attribute changes, overflow and notify-filter behavior. This is a useful model for INTEGRIX Windows-specific regression coverage.

### Recommended INTEGRIX adaptation (proposal only)

- On `EventsLostEvent` or equivalent queue overflow, mark the watched root as **reconciliation required** and perform a full authoritative scan before trusting subsequent incremental events.
- Ensure rename pairing survives batch boundaries or treat unpaired halves conservatively and reconcile.
- Avoid last-access notifications unless the product explicitly needs them.
- Add tests for overflow → full scan → state convergence; split rename halves; case-only renames; non-ASCII paths; network-share limits; observer stop while blocked in a read.
- Do not duplicate Watchdog internals if the current installed Watchdog version already provides these guarantees; first inspect the exact version in INTEGRIX's dependency lock.

This is an especially valuable source-review result because it directly informs the event-loss and move-race areas already tracked in the INTEGRIX project.

## 2. GhostBackup encryption/backup internals — initial code inspection

Files inspected:
- `backend/syncer.py`
- `backend/config.py`
- `README.md`
- `CHANGELOG.md`

Source: https://github.com/Egyan07/GhostBackup

### Useful concepts

- Fixed-size chunk streaming is used to keep memory usage bounded for large files.
- The stream format includes a magic marker, version byte, 12-byte nonce and chunk-length framing.
- AES-GCM is used for authenticated encryption; HKDF derives a 256-bit key.
- The changelog documents regression tests for path traversal, restore concurrency and encryption fallback.
- The changelog describes fail-hard behavior when encryption is configured but the key is missing or initialization fails.
- The README describes dry-run restore preview, audit history and startup integrity self-checks.

### Important differences and cautions

- Its key material is described as a Fernet key/environment variable with optional OS keyring fallback; INTEGRIX uses Windows DPAPI-protected key material. Do not replace DPAPI with environment variables.
- It uses a FastAPI/Electron/React architecture, which INTEGRIX does not need.
- Custom chunked AES-GCM framing requires careful independent validation of per-chunk nonce uniqueness, authenticated metadata, ordering, truncation detection and final-chunk handling. Do not copy its format without a dedicated protocol review.
- It uses xxhash for backup verification in its described flow; INTEGRIX should retain cryptographic SHA-256/HMAC protections for security-critical integrity.
- This is a workflow and test-case reference, not a replacement implementation.

## 3. Current adoption ranking after source inspection

| Candidate | Current classification | Why |
|---|---|---|
| watchdog Windows backend | **Adopt concepts / inspect installed version** | Lost-event signaling, rename pairing, notify filters and Windows-specific tests are directly relevant |
| CHAITHANYAHEGDE/file-integrity-monitor | **Inspect further** | HMAC chained audit + SQLite; key handling has a known environment-variable limitation |
| leetovdev/fimon | **Inspect further** | HMAC baseline and atomic writes; fast metadata shortcut is unsuitable for authoritative checks |
| GhostBackup | **Reference-only for now** | Excellent backup workflow/test ideas; different architecture and custom encryption framing |
| Wazuh / OSSEC | **Architecture reference-only** | Mature FIM ideas, but GPL-2.0 obligations and large platform mismatch |
| Achiefs/fim | **Architecture reference-only** | Useful audit concepts, Rust and GPL-3.0 |
| PyETWkit | **Hold** | Powerful Windows ETW, but native dependency/license/runtime cost not yet justified |
| Taskpulse | **Reference-only** | Useful Task Scheduler diagnostics, but no clear need to add another product component |

No INTEGRIX source code was changed in this research batch.
