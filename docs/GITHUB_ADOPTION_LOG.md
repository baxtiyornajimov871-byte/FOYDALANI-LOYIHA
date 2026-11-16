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
