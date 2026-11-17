# INTEGRIX — Upstream adaptation batch 01

Date: 2026-11-16
Target product baseline: `feature/advanced-threat-detection`
Working branch: `integration/upstream-adaptations-01`

## Important handling rule

The 1,482 previously reported items are search-result counts across batches, not 1,482 audited and globally deduplicated source projects. This batch only uses repositories whose relevant metadata/source was already reviewed in the research notes. No third-party source is copied merely because it appeared in search results. Each candidate must pass license, provenance, security, platform and test review before code reuse.

## Existing product baseline inspected

The product already contains its own SHA-256 scanner, Watchdog real-time monitor, HMAC/DPAPI baseline protection, AES-256-GCM encrypted backup/restore, SQLite audit journal, process attribution, threat detection and 9-screen UI. Existing tests cover baseline, monitor, backup crypto/restore, full scan, database backup, permissions and UI contracts. Therefore, wholesale replacement would regress security boundaries and duplicate existing implementations.

## Screened upstream candidates and adaptation targets

| Upstream repository | Reviewed license / pinned revision | Reusable contribution | INTEGRIX target | Decision |
|---|---|---|---|---|
| `felipewatter/sentinel-fim` | MIT; `fabef496f96df5001074f76a199fbdabc4e3c19` | Fail-closed scan behavior, resource limits, symlink refusal, mutation-race tests | `core/integrity_scan.py`, `core/scanner.py`, tests | Test-pattern reuse only; keep INTEGRIX HMAC/DPAPI |
| `jj375600/file-sentry` | MIT; `77db265275fbca316e9363162076ab2ff887674c` | Scanner/diff/watcher separation, debounce and event result modelling | `core/monitor.py`, `core/integrity.py` | Architecture reference; do not adopt its plain hash-chain storage |
| `mmdverse/auditchain` | MIT; `0126f17cdd905960875da34cc9d58413df3628af` | Expected-count/checkpoint and Merkle completeness concepts | `storage/database.py`, journal tests | Threat-model/test reference; same-disk checkpoints are not independent |
| `espi0207/fim-guard` | MIT metadata; `7d67241898c9a9ce4fe9a85cccad0442d8e924fe` | Signed baseline, explicit error results, exclusions and symlink handling | `security/baseline.py`, scanner tests | Behavior/test reference; retain Windows DPAPI implementation |
| `inthemoon8/NTFS-Monitor` | MIT; `b16a23b23bd5a205774f59f8751db9e219ea1024` | NTFS USN Journal as an optional future event-source concept | Windows monitoring adapter | Feature research only; admin requirement and NTFS-only scope prevent default adoption |
| `triplePoint3r/BASIC-Evtx-analyzer` | MIT; root LICENSE reviewed | EVTX evidence parsing, chronology and evidence hash workflow | Optional event evidence viewer / reports | Optional isolated feature; do not add privilege escalation |
| `mojtaba-py-code/vault-backup` | MIT; `a94f36e685be83ebfc2ad2af6006fd2607815844` | Atomic restore, path validation, corruption/traversal test patterns | `core/backups.py`, `storage/database.py` tests | Test-pattern reuse only; do not replace AES-GCM/DPAPI format |
| `ArfaouiKhalil/Python-Network-Security-Toolkit` | MIT; `f4ae56d2ff3601d2ea8def6f39a3028316aa665c` | Modular CustomTkinter UI and report test patterns | `ui/app.py`, reports | UI/report reference only; preserve INTEGRIX design and Uzbek copy |

## Batch 01 work map

1. Scan correctness: test partial scan failure, file replacement during hashing, reparse-point substitution, stable ordering and bounded resource use.
2. Journal completeness: test deleted tail, truncated tail, missing checkpoint, duplicate event and checkpoint rollback; do not treat a local hash chain as independent trust.
3. Restore safety: test archive path traversal, duplicate ZIP names, oversized expansion, changed archive between preview and restore, and rollback of DB/key/journal guard.
4. Windows event sources: document USN Journal as optional and privilege-gated; no silent elevation, service installation or Sysmon installation.
5. Evidence/reporting: preserve original event evidence, timestamp ordering and hashes when an EVTX viewer is introduced.
6. UI: retain Uzbek-first labels, existing theme tokens, explicit destructive-action confirmation and background-worker/UI-thread separation.

## Current execution status

- Upstream projects in this batch with prior source/metadata review: 8.
- New third-party code copied in this batch: 0.
- Existing upstream adoptions already recorded in `docs/GITHUB_ADOPTION_LOG.md`: Watchdog lost-event handling and GhostBackup-inspired restore preflight workflow.
- Product code changed by this planning commit: no.
- Windows build/tests run by this planning commit: no.

This is deliberate: the source review establishes safe adaptation boundaries before code is copied. Next implementation changes must be tied to a specific upstream file, commit, license and INTEGRIX regression test. Unknown-license, GPL/AGPL, archived, unrelated or unverified candidates remain excluded.
