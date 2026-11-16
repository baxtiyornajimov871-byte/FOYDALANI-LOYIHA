# INTEGRIX — GitHub reference review 07

**Review date:** 2026-11-16  
**Research scope:** dedicated FIM tools, tamper-evident audit logs, and anti-truncation/checkpoint designs.  
**Active product branch:** `feature/advanced-threat-detection` (last verified HEAD during this work: `877d016c872a95653be80e58d617bbb491882948`).  
**Research branch:** `research/github-reference-library`.

This is a source and design review, not an independent security audit. No source code was copied into INTEGRIX. Upstream tests and INTEGRIX tests were not executed.

## 1. Strong FIM candidates

### A. `felipewatter/sentinel-fim` — SentinelFIM

- Repository: https://github.com/felipewatter/sentinel-fim
- Reviewed ref: `main`; pinned commit: `fabef496f96df500107f4a76a199fbdabc4e3c19`.
- License: MIT; exact root LICENSE inspected.
- Stack: Python >=3.10, standard-library runtime dependencies (none).
- Reviewed files: `src/sentinelfim/core.py`, `docs/THREAT_MODEL.md`, `tests/test_process_concurrency.py`, README, LICENSE, `pyproject.toml`.
- Useful engineering patterns:
  - fail-closed scan result: scan/integrity errors are not reported as “clean”;
  - chunked SHA-256, deterministic canonical JSON and strict duplicate-key rejection;
  - explicit resource budgets: maximum file size, file count, aggregate bytes, depth and manifest size;
  - symlink refusal / non-following behavior and path containment;
  - before/after file identity and metadata checks to detect concurrent mutation during hashing;
  - explicit refusal to overwrite an existing key/baseline;
  - atomic baseline creation and concurrent reader/approver regression tests;
  - threat model documents rollback and same-host trust limitations honestly.
- Important limitations:
  - It is a CLI / point-in-time scanner, not a Windows real-time GUI FIM.
  - POSIX mode-bit protection is not a substitute for Windows ACLs; its threat model explicitly says Windows ACLs need separate configuration.
  - Its own threat model says rollback to an older, validly signed manifest is not cryptographically prevented without an external immutable anchor or trusted monotonic counter.
  - HMAC is not a digital signature: a holder of the secret can produce a new valid baseline.
- INTEGRIX decision: **high-value reference for test coverage and fail-closed scan/resource-limit patterns; no wholesale copy.** Compare INTEGRIX scanner limits, file mutation races, malformed manifest handling, and concurrent baseline/approval tests. Preserve DPAPI key protection and Windows-specific baseline design.
- Confidence: high for reviewed source and explicit limitations; no upstream tests or Windows runtime verified.

### B. `jj375600/file-sentry` — file-sentry

- Repository: https://github.com/jj375600/file-sentry
- Reviewed ref: `main`; pinned commit: `77db265275fbca316e9363162076ab2ff887674c`.
- License: MIT; exact root LICENSE inspected.
- Stack: Python >=3.10, Click, PyYAML, Watchdog; SQLite baseline and JSONL audit log.
- Reviewed files: `file_sentry/auditlog.py`, `file_sentry/baseline.py`, `file_sentry/watcher.py`, `SECURITY.md`, README, `pyproject.toml`.
- Useful patterns:
  - one shared scan/diff code path for on-demand and watch-triggered scans;
  - clear separation between scanner, baseline, diff engine, watcher, alerts and reporting;
  - debounce before a full scan rather than assuming each event is a complete source of truth;
  - testable added/removed/modified/permission-changed result model;
  - explicit security documentation for what a local FIM can and cannot guarantee.
- Critical limitations identified by its own SECURITY.md and source:
  - audit chain is plain SHA-256, not keyed HMAC; anyone able to rewrite the log can recompute the chain;
  - pure tail truncation is not detected by chain verification alone; it needs an independent expected count or trusted checkpoint;
  - local SQLite baseline is trusted as-is; a privileged attacker who edits it can conceal changes;
  - it intentionally uses PollingObserver, so its watch mode is not sub-second native real-time monitoring;
  - its README acknowledges point-in-time scans cannot see change-and-revert activity between scans.
- INTEGRIX decision: **architecture and regression-test reference only.** INTEGRIX already uses a stronger authenticated baseline/event architecture and native Watchdog events with lost-event reconciliation. Do not replace those with this project’s unauthenticated SQLite baseline or polling watcher.
- Confidence: high for the explicitly documented limitations; no upstream tests executed.

## 2. Audit-chain and anti-truncation candidates

### C. `mmdverse/auditchain`

- Repository: https://github.com/mmdverse/auditchain
- Reviewed ref: `main`; pinned commit: `0126f17cdd905960875da34cc9d58413df3628af`.
- License: MIT; exact root LICENSE inspected.
- Stack: Python >=3.10; zero runtime dependencies for core backends; optional Ed25519 support via cryptography.
- Reviewed files: `src/auditchain/verify.py`, `src/auditchain/checkpoint.py`, `tests/test_checkpoint.py`, README, LICENSE.
- Useful design patterns:
  - explicitly documents that a hash chain alone cannot detect tail truncation;
  - optional independent expected record count and signed checkpoints;
  - checkpoint binds sequence number, last record hash and Merkle root;
  - Ed25519 public-key verification separates audit verification from the secret that can create HMAC records;
  - key IDs and keyring support for rotation;
  - multi-backend and concurrent writer design is available for reference.
- Important caveats:
  - HMAC still allows a holder of the HMAC key to rewrite and reseal history; public-key signatures change that trust model but add key lifecycle complexity.
  - A checkpoint stored only beside the log on the same writable disk does not provide independent rollback protection; its trust anchor must be protected separately.
  - It is a general audit-log library, not a FIM engine or Windows DPAPI integration.
  - Its async API, multiple backends, Merkle proofs and Ed25519 are likely unnecessary complexity for INTEGRIX's current local student-project scope.
- INTEGRIX decision: **high-value conceptual and test-pattern reference for event journal truncation/anchor design; do not replace the current journal implementation or import the whole library.** First inspect INTEGRIX's existing `.event.guard`, restore bundle and journal verification to ensure a proposed checkpoint is not redundant or weaker.
- Confidence: high for reviewed source/docs; no upstream tests executed.

### D. `Viprasol-Tech/audit-log`

- Repository: https://github.com/Viprasol-Tech/audit-log
- Reviewed ref: `main`.
- License: MIT indicated by README badge and linked LICENSE; the exact LICENSE text should be rechecked before source copying.
- Reviewed README and LICENSE path availability; design is a small append-only in-memory SHA-256 hash chain with canonical JSON and first-tamper index reporting.
- Roadmap itself lists durable SQLite/file backends and signed checkpoints as unfinished.
- INTEGRIX decision: **low-value educational reference only.** It is less capable than INTEGRIX's existing authenticated persistent event store and not a candidate for code reuse.

### E. `cognis-digital/auditrail`

- Repository: https://github.com/cognis-digital/auditrail
- Repository metadata reports `NOASSERTION`; no verified permissive license in this review.
- Description: tamper-evident audit-log aggregator with hash-chained attestation.
- INTEGRIX decision: **do not copy or depend on it until license and source are inspected.** Candidate only for later architectural research if its implementation proves relevant.

### F. `bureyk/Tamper-Evident-Audit-Logging-Service`

- Repository: https://github.com/bureyk/Tamper-Evident-Audit-Logging-Service
- License: not confirmed.
- Description indicates a client/server log service, hash-chained records and proof-of-work-style log-flood deterrence.
- INTEGRIX decision: **reference only / likely out of scope.** A server and proof-of-work layer would add complexity and resource cost without solving a demonstrated local INTEGRIX requirement.

## 3. Lower-confidence FIM candidates

### G. `ShuvoE05/Windows-FIM-Agent-Python`

- Repository: https://github.com/ShuvoE05/Windows-FIM-Agent-Python
- Reviewed ref: `main`.
- License: not confirmed in the inspected root files.
- README is only a short project announcement and does not provide enough implementation or test evidence to justify adoption.
- INTEGRIX decision: **do not copy.** Revisit only if source modules and license become inspectable.

### H. `Huzaifa-codes1/SecureVault`

- Repository: https://github.com/Huzaifa-codes1/SecureVault
- Repository metadata did not provide a verified license; README fetch failed in this review.
- Description suggests a PySide6/SQLite Windows file-protection desktop app with encryption, SHA-256, backup, recovery and activity logs.
- INTEGRIX decision: **unverified discovery lead only.** No feature claims are accepted until the code, license and test suite can be inspected.

## 4. Direct lessons for INTEGRIX

| INTEGRIX concern | Best reference | What to compare | Do not do |
|---|---|---|---|
| Fail-closed file scan | SentinelFIM | Error handling and “never clean on incomplete scan” tests | Replace existing scanner without a reproduced gap |
| Resource exhaustion | SentinelFIM | File count, per-file/aggregate bytes, depth and manifest bounds | Add limits that silently skip critical files |
| File changes during hashing | SentinelFIM | Before/after identity and metadata checks | Treat metadata checks as an atomic filesystem snapshot |
| Baseline concurrency | SentinelFIM | Multi-process baseline/approval race tests | Allow concurrent approval to overwrite without revalidation |
| Watch/debounce design | file-sentry | Shared scan/diff path after event debounce | Replace Watchdog lost-event recovery with polling |
| Event journal truncation | auditchain | Independent checkpoint/expected count tests | Store the only checkpoint beside the journal and call it independent |
| Hash-chain honesty | file-sentry / auditchain | Explicitly distinguish middle edits from tail truncation | Claim a plain hash chain alone prevents truncation |
| Signed external audit anchor | auditchain | Public-key verification and protected anchor lifecycle | Add Ed25519/Merkle complexity without a real need |

## 5. Candidate decisions

- **Adopt as research/test inspiration:** SentinelFIM, file-sentry, auditchain.
- **Reference only:** Viprasol audit-log, auditrail, Tamper-Evident-Audit-Logging-Service.
- **Unverified / no adoption:** Windows-FIM-Agent-Python, SecureVault.
- **Source code copied into INTEGRIX:** none.
- **New runtime dependencies added:** none.

## 6. Verification status

- Repository metadata, README, selected source and license material inspected: yes, as specified above.
- Upstream tests executed: no.
- INTEGRIX tests executed: no.
- Windows runtime, DPAPI, ACL, ETW or installer verification: no.
- Security certification / independent audit: no.
