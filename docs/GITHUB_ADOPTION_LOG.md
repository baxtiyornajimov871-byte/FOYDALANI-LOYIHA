# INTEGRIX — upstream adoption log

This log records each upstream implementation idea or code dependency intentionally adopted into the product. Research-only projects are not product dependencies.

## 2026-11-16 — Watchdog Windows lost-event handling

**Upstream:** [gorakhargosh/watchdog](https://github.com/gorakhargosh/watchdog)  
**Reviewed upstream commit:** `6fd883ab9bda96a5e11ab884ae3424011bcefa6e`  
**Relevant upstream files:**
- `src/watchdog/events.py` — `EventsLostEvent` and `FileSystemEventHandler.on_events_lost()`
- `src/watchdog/observers/read_directory_changes.py` — emits `EventsLostEvent` when the Windows `ReadDirectoryChangesW` buffer overflows
- `src/watchdog/observers/winapi.py` — distinguishes a zero-byte successful read as an overflow rather than an empty event batch
- Windows backend tests covering overflow behavior

**Upstream license:** Apache License 2.0 (repository root license reviewed).  
**Adoption type:** use the upstream public API; no upstream source implementation copied.

### INTEGRIX changes

- Added `_Handler.on_events_lost()` to receive Watchdog's explicit loss notification.
- Added `FileMonitor._events_lost()` to validate that the affected watch belongs to the monitored root, record the loss, and schedule the existing full-root reconciliation recovery.
- If there is no trusted database/baseline available, the monitor stops rather than silently continuing after an unrecoverable event gap.
- Added regression tests for nested-watch overflow, outside-root rejection and fail-closed behavior without a database.
- Raised the minimum Watchdog version from 6.0.0 to 7.1.0 because the Windows lost-event notification was added in the 7.1.0 release line; the previous minimum could silently omit this signal.

### Security and compatibility notes

- The full reconciliation uses INTEGRIX's own trusted baseline, HMAC checks, exclusions and existing overflow recovery logic; it does not adopt Watchdog's internal hashing or persistence (Watchdog does not provide those).
- The event's watched directory is validated against the configured root; events outside the root are ignored.
- This change does not add a server, network requirement, new service, or new database.
- Dependency upgrade and Windows runtime behavior still require validation on a Windows 10/11 machine with Watchdog 7.1.0 or newer.

**Product commits:** `c8465bcb940b870a42c29d51bf0462a8edde4756`, `62f39a74bd40245c54aeac7584835ce24f4393f2`, `5acae300ca89134bdffbbd96a378f987281f5f89` (implementation, handler-level regression tests/adoption log, and recovery retry hardening).

## Adoption policy

For future entries, record the upstream repository, exact commit, file paths, license, whether code was copied or only an API/pattern was used, security impact, regression tests and validation status. Do not merge GPL-licensed code without an explicit license compatibility decision.

## 2026-11-16 — Restore preflight and explicit preview confirmation

**Upstream:** [Egyan07/GhostBackup](https://github.com/Egyan07/GhostBackup)
**Reviewed upstream commit:** `ad54e67ce3b3bb6680b002940020e8768a4bb66b`
**Relevant upstream files:**
- `src/pages/RestoreUI.tsx` — dry-run preview before writing restored files
- `src/tests/restore.test.jsx` — tests for preview result and files-to-restore count
- `backend/syncer.py` — restore and integrity-verification workflow

**Upstream license:** MIT (root `LICENSE` reviewed).
**Adoption type:** workflow idea only; no GhostBackup code or cryptographic implementation copied.

### INTEGRIX changes

- The selected `.fimbackup` archive is fully verified asynchronously before local or background monitoring is stopped.
- A failed preflight leaves the current database and monitoring state untouched.
- After successful verification, the UI displays archive creation time, file count and original database path, then asks for a separate final restore confirmation.
- The archive is verified again immediately before restore to reduce the time-of-check/time-of-use risk if the file changes after preview.
- Existing INTEGRIX AES-GCM, DPAPI, HMAC, database validation and transactional restore/rollback remain authoritative.

### Security and compatibility notes

- The preview is metadata-only; it does not extract or write restored application data.
- Restore still requires explicit user confirmation.
- No remote service, server, account or additional dependency is introduced.
- GUI flow and Windows runtime still require manual validation.

**Product commits:** `636ba8cef99c81df6f970fe67f6c524b245951a0`, `ee5ded663225764b9d7d27ae60e84aa944da693f`.


## 2026-11-16 — FIMon comparison: preserve full content hashing

**Upstream:** [leetovdev/fimon](https://github.com/leetovdev/fimon)  
**Reviewed upstream:** current `HEAD` at review time; repository root `LICENSE` reviewed (MIT).  
**Relevant upstream file:** `fimon/core.py` — `snapshot()` reuses an existing digest when file size and mtime are unchanged in its optional fast path.

**Adoption type:** security lesson and regression-test scenario only; no source code copied.

### INTEGRIX decision

- INTEGRIX continues to calculate SHA-256 for each queued file-change verification; it does not trust size/mtime equality as proof that file content is unchanged.
- The optional upstream fast path is intentionally not adopted. An attacker or tool can modify content and restore the previous mtime, causing metadata-only shortcuts to miss the change.
- Added a regression test that changes a file to different content of the same size, restores its original modification timestamp, and verifies that INTEGRIX still records the SHA-256 change in the HMAC-protected event journal.

### Security and compatibility notes

- This is a test-only adoption; no schema migration or new dependency is introduced.
- Test execution is pending; Windows file timestamp behavior still needs a Windows 10/11 run.
- The upstream project advertises MIT and its root license file was reviewed. Its environment-variable HMAC key model is not adopted; INTEGRIX keeps DPAPI-protected key handling.


### Follow-up hardening — incomplete reconciliation must not clear overflow

- Code review found that `_reconcile_startup_state()` previously returned `True` whenever it acquired the reconciliation lock, even if the underlying scan reported unreadable files or aborted with an error.
- The method now propagates the actual scan result. Partial/error scans return `False`, so the overflow recovery worker keeps its recovery-needed state and retries rather than declaring the lost-event gap reconciled.
- Unexpected ordinary exceptions during reconciliation are also converted into a logged failed attempt, not an unhandled recovery-thread exit.
- Added regression coverage for partial scan status and retry-after-failure behavior.


### Follow-up hardening — partial scans and bounded retry pressure

- A partial scan now still queues create/modify checks for files it successfully read, while it deliberately avoids declaring unseen baseline files deleted until a complete scan succeeds.
- Failed reconciliation retries now use exponential backoff capped at 30 seconds. This avoids a tight retry loop and repeated high-frequency scans when a protected directory remains inaccessible.
- Regression coverage verifies visible-file processing, suppression of unsafe deletion conclusions, and retry after an incomplete scan.


### Follow-up hardening — wait for a genuinely drained event queue

- Overflow recovery now waits until both debounce timers and active hash jobs reach zero before starting authoritative reconciliation. A small non-empty queue is no longer treated as drained.
- This prevents recovery scans from repeatedly re-queuing the same pending path and resetting its debounce timer before its worker can process it.
- Added a regression test proving a single pending item blocks reconciliation until it drains.


### Follow-up hardening — do not reset already-pending debounce timers

- Reconciliation now recognizes paths already waiting in the debounce queue and leaves their existing timer untouched.
- This prevents a reconciliation pass from continually canceling/restarting a timer for a file whose normal worker is already scheduled to hash it.
- Added regression coverage for pending-path timer preservation.


## 2026-11-16 — Task Scheduler removal status accuracy

- Reviewed the Windows logon-task lifecycle and found that `remove_logon_task()` returned a generic success if even one of the current/legacy task deletion commands succeeded.
- It now reports exactly which task names were removed and which failed; if all fail, it returns failure with bounded command diagnostics.
- Added regression tests for partial and total deletion failures.
- No privilege elevation, task ownership changes, or unrelated scheduled-task deletion is introduced.

- The Windows settings UI now distinguishes partial task removal from complete success and uses a warning dialog for partial results instead of showing a full-success message.


## 2026-11-16 — Windows audit field range validation

- Windows Security 4663 parsing now enforces the native 32-bit unsigned ranges for process IDs and access masks, rejecting negative and oversized values instead of accepting arbitrary Python integers.
- Added parameterized regression tests for malformed process IDs and access masks.


## 2026-11-16 — Upstream-inspired full-scan race and fail-closed regressions

**Upstream references:**
- [felipewatter/sentinel-fim](https://github.com/felipewatter/sentinel-fim), MIT, reviewed commit `fabef496f96df5001074f76a199fbdabc4e3c19`.
- [jj375600/file-sentry](https://github.com/jj375600/file-sentry), MIT, reviewed commit `77db265275fbca316e9363162076ab2ff887674c`.

**Adoption type:** independently authored regression tests inspired by upstream behavior and threat-model review; no third-party source code copied.

### INTEGRIX changes

Added `tests/test_upstream_adaptation_regressions.py` with cases for:
- replacing the monitored root directory while a full scan is running;
- changing the exclusion policy during a scan;
- surfacing an audit-journal write failure instead of silently treating the operation as a cleanly journaled scan.

The tests assert that root replacement and policy changes fail closed without appending misleading events. The journal failure is explicitly returned in `FullIntegrityScanResult.journal_error`.

### Validation

- Source and test files committed to `integration/upstream-adaptations-01`.
- Test execution has not been performed in this GitHub-only step; run locally on Windows and a non-Windows development environment before considering these regressions validated.
- No product dependency, privilege, service, server or database migration was added.


## 2026-11-16 — Ransomware burst detection regression suite

**Upstream references:**
- [mojtaba-py-code/ransomwareshield](https://github.com/mojtaba-py-code/ransomwareshield), MIT, reviewed commit `13f2261a5d7e08b0974ef10297e59f9d1aafc8d5`.
- [felipewatter/sentinel-fim](https://github.com/felipewatter/sentinel-fim), MIT, reviewed commit `fabef496f96df5001074f76a199fbdabc4e3c19`.

**Adoption type:** independently authored tests of INTEGRIX's existing bounded detector; no third-party runtime code copied.

Added `tests/test_upstream_threat_adaptation.py` to check:
- repeated events against one path do not satisfy a multi-file burst threshold;
- events expire just beyond the configured rolling-window boundary;
- extension summaries remain sorted and bounded;
- create-only activity does not trigger a ransomware-like modification/deletion signal.

The existing INTEGRIX response remains alert-only. No process termination, file quarantine, network isolation, or automatic destructive response is introduced.

**Validation:** source committed; test execution remains pending on local Python/Windows 11.

## 2026-11-16 — Portable backup archive name-collision rejection

**Upstream reference:** [mojtaba-py-code/vault-backup](https://github.com/mojtaba-py-code/vault-backup), MIT, reviewed commit `a94f36e685be83ebfc2ad2af6006fd2607815844`.

**Adoption type:** defensive archive-validation extension informed by secure-backup review; no upstream source code copied.

### INTEGRIX changes

- ZIP validation now rejects member names that differ only by letter case, in addition to exact duplicate names.
- This prevents a bundle from describing two distinct entries on a case-sensitive development system that collide when interpreted on the usual case-insensitive Windows file system.
- Added a focused regression test using `database/fim.db` and `Database/FIM.DB`.

### Validation

- Changes committed on `integration/upstream-adaptations-01`.
- Tests have not been executed locally; Windows validation remains pending.
- Existing AES-256-GCM, DPAPI, HMAC and restore rollback formats are unchanged.

## 2026-11-16 — Windows ZIP member portability hardening

**Reference:** `mojtaba-py-code/vault-backup` (MIT; reviewed commit `a94f36e685be83ebfc2ad2af6006fd2607815844`), used for secure-backup validation patterns only.

- ZIP validation now rejects Windows reserved device names (`CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, including the superscript variants), trailing spaces/dots, control characters and Win32-forbidden filename characters.
- Existing traversal, symlink, exact duplicate, case-insensitive collision, compression-ratio and total-size checks remain in place.
- Added nine parameterized regression cases for reserved and ambiguous path components.
- No upstream runtime code was copied; existing AES-256-GCM, DPAPI and rollback design remain unchanged.
- Changes are committed to `integration/upstream-adaptations-01`; local test execution and Windows installer validation are still outstanding.

## 2026-11-16 — Monitoring shutdown timeout validation

- `FileMonitor.stop()` now rejects boolean, non-numeric and non-finite timeout values before changing monitor state.
- Negative finite values retain the existing immediate-shutdown behavior.
- Added parameterized regression coverage proving invalid inputs do not close the monitor and a subsequent valid stop still succeeds.
- No change to the monitoring lifecycle, worker-drain policy or Windows permission model.
- Tests are added but have not yet been executed in a local Windows environment.

## 2026-11-16 — Per-user Inno Setup discovery

- Windows build packaging now checks `%LOCALAPPDATA%\\Programs\\Inno Setup 6\\ISCC.exe` before machine-wide Inno Setup locations.
- This covers standard non-administrator installations and avoids incorrectly reporting that Inno Setup is missing when it is installed only for the current user.
- Added a regression test for all supported discovery paths and updated the Windows build guide.
- The PowerShell build and actual Setup creation still require execution on Windows; no installer artifact is claimed yet.

## 2026-11-17 — Monitoring worker exception visibility

- Worker futures previously released their queue slot when complete, but an unexpected exception raised outside the guarded file-processing paths was not surfaced to the audit journal.
- Completion callbacks now inspect worker exceptions, record the failed event type/path and schedule a full baseline reconciliation when a trusted database is available.
- Without a trusted baseline, the monitor records a security error and stops rather than silently continuing after a potentially missed event.
- Added regression tests for both recovery paths.
- Tests are committed but have not been executed in a local Windows environment.

## 2026-11-17 — Release branch and installer gate

- README, Windows build guide, release checklist and final validation runbook now point to `integration/upstream-adaptations-01`, the branch that contains the current integrated work. This avoids accidentally building the unchanged product branch.
- The default Windows release script now fails if Inno Setup is missing or the expected Setup artifact is not produced. `-SkipInstaller` remains available only for an explicitly portable-only development build.
- Added a source-level regression test for the installer gate.
- This is a build-policy guard; no Windows installer or test pass is claimed until the script is executed on Windows.
