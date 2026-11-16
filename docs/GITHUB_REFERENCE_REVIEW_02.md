# INTEGRIX — GitHub reference research, batch 2

This batch expands the initial catalogue with HMAC-based FIM examples, Windows ETW and scheduled-task auditing. This is still a documentation-only research pass; no upstream source has been copied into the product branch.

## New candidates and verified README/license observations

### A. `CHAITHANYAHEGDE/file-integrity-monitor`
- README describes SHA-256 file baselines, SQLite persistence, HMAC-SHA256 chained audit logs, configurable exclusions and 44 automated tests (the test count is the author's README claim, not independently executed here).
- README explicitly identifies polling delay and an environment-variable HMAC secret as limitations.
- Root license reviewed: MIT.
- Relevance: **very high for comparison** with INTEGRIX's HMAC event-chain design, SQLite baseline, exclusions and regression-test scenarios.
- Security caveat: environment-variable key handling is not equivalent to INTEGRIX's Windows DPAPI-protected key and must not replace it.
- Decision: inspect implementation/tests for independent design comparisons; do not transplant its key management.
- Source: https://github.com/CHAITHANYAHEGDE/file-integrity-monitor

### B. `leetovdev/fimon`
- README describes streaming SHA-256, HMAC-signed baseline database, watch mode, atomic database writes, exclusions, and exit codes for clean/change/error/tampered states.
- README says `--fast` skips files when size and mtime match; this optimization can miss content changes if metadata is preserved, so it must not be used for authoritative integrity verification.
- Root license reviewed: MIT.
- Relevance: **very high for comparison** with baseline tamper detection, atomic persistence, exclusion behavior and CLI/reporting patterns.
- Security caveat: README uses an environment variable for the HMAC secret and describes Telegram notifications/cron, which are not required by the offline-first INTEGRIX product.
- Decision: inspect source and tests; selectively borrow concepts only.
- Source: https://github.com/leetovdev/fimon

### C. `m96-chan/PyETWkit`
- README describes a Python toolkit with Rust backend for Windows Event Tracing for Windows (ETW), including file, process, registry, disk and network kernel providers; Windows 10/11/Server support is stated.
- README advertises MIT, but a root `LICENSE` file was not found at the queried path. Treat license as **unverified** until package metadata or another authoritative license file is checked.
- Relevance: **advanced research only** for process/file telemetry and potential future threat-detection enrichment.
- Risks: native Rust extension, platform/version compatibility, possible administrator/provider privileges, and substantial dependency/packaging cost. It may be excessive for the current university FIM scope.
- Decision: do not add as a dependency yet; inspect exact event-provider requirements and packaging footprint first.
- Source: https://github.com/m96-chan/PyETWkit

### D. `uhsear/taskpulse`
- README describes read-only Windows Task Scheduler auditing, detecting blocked/stuck tasks, configuration drift and risky task settings; it includes an offline self-test claim.
- Root license reviewed: MIT.
- Relevance: **medium** for verifying INTEGRIX startup-task health and reporting actionable scheduler errors.
- Decision: inspect only the task XML parsing and diagnostics concepts; do not add a separate scheduled-task auditing product to the UI unless a real gap is identified.
- Source: https://github.com/uhsear/taskpulse

### E. `ShuvoE05/Windows-FIM-Agent-Python`
- README currently provides only a brief project announcement in the retrieved content; no substantive implementation detail was established.
- Root `LICENSE` was not found at the queried path.
- Relevance: potentially useful because it is Windows/Python-specific, but **not yet validated**.
- Decision: keep in candidate queue only; no code copying until source files, tests and license are reviewed.
- Source: https://github.com/ShuvoE05/Windows-FIM-Agent-Python

## Updated module mapping

| INTEGRIX area | Strongest references so far | Reusable ideas to inspect | Explicit non-goals / cautions |
|---|---|---|---|
| SHA-256 baseline + HMAC | CHAITHANYAHEGDE/file-integrity-monitor; leetovdev/fimon | HMAC chain verification, atomic state writes, exclusions, test matrices | Do not downgrade DPAPI key protection or directory binding |
| File event monitoring | watchdog; Wazuh/OSSEC; PyETWkit | Event normalization, rename/delete, queue overflow, Windows telemetry | Avoid introducing a heavyweight ETW dependency without demonstrated need |
| Event journal | CHAITHANYAHEGDE/file-integrity-monitor; Wazuh/OSSEC | Chained HMAC audit semantics, alert classification | Preserve INTEGRIX's existing event guard and truncation/deletion detection |
| Windows startup | taskpulse; Windows-specific FIM candidate | Task Scheduler diagnostics and XML validation | No forced admin elevation or credentials |
| Backup/restore | No sufficiently close, reviewed candidate yet | Continue dedicated search for transactional encrypted backup/restore | Keep existing AES-GCM + DPAPI + guard rollback implementation as source of truth |
| UI and reports | No strong matching candidate yet | Search focused Windows security dashboard/report projects | Keep Uzbek-first, local-only app; no web dashboard dependency |

## License handling summary

- MIT reviewed: `CHAITHANYAHEGDE/file-integrity-monitor`, `leetovdev/fimon`, `uhsear/taskpulse`.
- Apache-2.0 reviewed: `gorakhargosh/watchdog`.
- GPL-2.0 reviewed: Wazuh, OSSEC.
- GPL-3.0 reviewed: Achiefs/fim.
- Unverified: `m96-chan/PyETWkit` root license path, `ShuvoE05/Windows-FIM-Agent-Python`, `iomoath/file_watchtower`, `jacobtaylorsec/py-fim`.

A repository-level license is not sufficient by itself for every copied file: preserve copyright notices, inspect file-level headers and dependency licenses, and record the exact upstream commit and path.

## Next review actions

1. Inspect actual source/tests of the two MIT HMAC FIM candidates and compare their threat models against INTEGRIX.
2. Inspect watchdog's Windows backend and lifecycle tests against the existing worker shutdown/queue implementation.
3. Verify PyETWkit's license and dependency footprint before considering it.
4. Search and inspect Windows DPAPI and encrypted backup references, but do not replace the already implemented INTEGRIX secure restore flow without a proven defect.
5. Finish with a ranked adoption report: adopt / adapt / reference-only / reject, each with file-level evidence.

No product code has been changed in this research batch.
