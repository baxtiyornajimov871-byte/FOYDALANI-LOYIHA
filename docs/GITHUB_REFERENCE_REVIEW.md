# INTEGRIX — first source and license review

This is a limited first-pass review of repository metadata, README files and selected root license files. It is not a source-code security audit.

## Findings

### 1. `iomoath/file_watchtower`
- README confirms content-change, create, delete and rename detection, exclusion filters, single/multiple targets, logging and email reports.
- Its workflow relies on scheduled cron scans and an email queue.
- Potential value: compare event taxonomy, exclusion configuration, and rename/delete handling.
- Not a direct fit: cron/email are not the local Windows desktop workflow INTEGRIX needs.
- A root `LICENSE` file was not found at the queried path. **Do not copy code unless a valid license is located and reviewed.**
- Source: https://github.com/iomoath/file_watchtower

### 2. `jacobtaylorsec/py-fim`
- README describes SHA-256 baseline creation and later detection of modified, added and deleted files; it documents a controlled Windows test environment.
- Potential value: simple Windows FIM demonstration and test-scenario ideas.
- Limitations: README describes a JSON hash baseline, not HMAC-authenticated storage, protected keys, signed event chains or secure restore. It is not a substitute for INTEGRIX security architecture.
- A root `LICENSE` file was not found at the queried path. **Treat as reference-only until licensing is clarified.**
- Source: https://github.com/jacobtaylorsec/py-fim

### 3. `gorakhargosh/watchdog`
- Repository description identifies it as a Python filesystem-event monitoring library.
- Root license reviewed: Apache License 2.0.
- Potential value: study Windows observer/event handling and event lifecycle. First compare with the version already used by INTEGRIX; avoid duplicating or downgrading an existing dependency.
- Apache-2.0 obligations still apply to any copied code (license and notice handling, plus other applicable terms).
- Source: https://github.com/gorakhargosh/watchdog

### 4. `wazuh/wazuh`
- Repository describes a broad open-source endpoint security platform.
- Root license reviewed: GNU GPL version 2, with additional OpenSSL linking permissions and file-level license notices.
- Potential value: architecture and FIM behavior research only at this stage.
- Recommendation: do not copy source into INTEGRIX without a deliberate GPL compatibility decision and file-level review.
- Source: https://github.com/wazuh/wazuh

### 5. `ossec/ossec-hids`
- Repository description confirms host-based intrusion detection with file integrity checking, policy monitoring, rootkit detection, real-time alerting and active response.
- Root license reviewed: GNU GPL version 2.
- Potential value: FIM architecture and defensive monitoring concepts.
- Recommendation: use as a design reference for now; no source transplantation without license compatibility review.
- Source: https://github.com/ossec/ossec-hids

### 6. `Achiefs/fim`
- Repository description identifies a Rust host-based FIM with filesystem analysis, integrity checking, real-time alerts and audit data.
- Root license reviewed: GNU GPL version 3.
- Potential value: event semantics and audit-data concepts.
- Recommendation: reference-only unless INTEGRIX's distribution and licensing strategy is intentionally made GPL-compatible; Rust implementation is not a direct fit for the current Python application.
- Source: https://github.com/Achiefs/fim

## Initial adoption decision

| Candidate | Decision now | Reason |
|---|---|---|
| watchdog | Inspect implementation and compare with current dependency | Strongest focused Python/Windows event-library fit; Apache-2.0 |
| Wazuh / OSSEC | Study architecture; no copying | Valuable mature FIM designs, but GPL-2.0 obligations and different scale |
| Achiefs/fim | Study concepts; no copying | Useful FIM/audit reference, GPL-3.0 and Rust |
| file_watchtower | Study selected behavior; no copying yet | Rename/delete/exclusion ideas; root license not found; email/cron mismatch |
| py-fim | Study baseline/test scenarios; no copying yet | Basic SHA-256 example only; root license not found |
| Windows-FIM-Agent-Python | Await source and license review | Windows/Python relevance is promising, but metadata/README alone cannot establish quality |

## Next source-review sequence

1. Inspect the actual INTEGRIX dependency versions and current watcher adapter.
2. Read watchdog's Windows backend, observer shutdown, event dispatch and tests.
3. Compare its behavior with INTEGRIX's worker/queue/stop implementation; propose only evidence-backed changes.
4. Inspect Windows-FIM-Agent-Python source and license.
5. Inspect Wazuh/OSSEC FIM-specific source and tests for architecture only.
6. Search dedicated Windows installer, DPAPI, SQLite backup and AES-GCM reference implementations.
7. Record every accepted code snippet with exact upstream path, commit, license and attribution before porting.

No external source code has been copied into the active development branch by this review.
