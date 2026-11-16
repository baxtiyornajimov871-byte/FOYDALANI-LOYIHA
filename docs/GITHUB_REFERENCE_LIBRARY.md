# INTEGRIX — GitHub reference implementation library

**Purpose:** keep a curated, read-only research catalogue of public repositories that may provide reusable ideas or compatible implementation patterns for INTEGRIX. This is a research branch and does not change the active development branch.

- Active development branch at catalogue creation: `feature/advanced-threat-detection`
- Source HEAD used: `8d3165c2cc0f5086a2390e0455f49600a44bfd78`
- Research branch: `research/github-reference-library`
- Product constraints: Windows desktop app, local/offline-first, no mandatory server/account/payment, Uzbek UI.
- Rule: do not copy code until its exact file, dependency, license, security model, platform fit and tests have been reviewed.

## 1. Initial repository shortlist

| Priority | Repository | What it offers | INTEGRIX areas to study | Initial fit |
|---|---|---|---|---|
| A | [ossec/ossec-hids](https://github.com/ossec/ossec-hids) | Mature host-based intrusion detection with file integrity checking, policy monitoring, rootkit detection, alerting and response | FIM design, file metadata coverage, event classification, integrity-check strategy | High as an architecture/reference source; not a direct code transplant because it is a larger cross-platform security product |
| A | [wazuh/wazuh](https://github.com/wazuh/wazuh) | Large open-source endpoint security platform; includes file integrity monitoring capabilities | FIM event lifecycle, baseline/configuration patterns, alert pipeline, testing and operational edge cases | High as a design/reference source; far larger and differently architected than this offline Windows desktop app |
| A | [gorakhargosh/watchdog](https://github.com/gorakhargosh/watchdog) | Python filesystem event monitoring library | Observer lifecycle, Windows event backend, event normalization, move/create/delete handling, queue behavior | High for targeted watcher improvements; check current dependency/version and existing INTEGRIX usage before changing anything |
| B | [Achiefs/fim](https://github.com/Achiefs/fim) | Rust host-based FIM with filesystem analysis, integrity checking, real-time alerts and audit data | Detection model, event semantics, audit integration, coverage ideas | Medium; useful concepts, but Rust implementation is not directly reusable in the Python/Tkinter codebase |
| B | [iomoath/file_watchtower](https://github.com/iomoath/file_watchtower) | Lightweight file integrity monitoring tool | Small FIM workflow, baseline and change-detection approach | Medium; inspect code maturity and license before considering any code |
| B | [ShuvoE05/Windows-FIM-Agent-Python](https://github.com/ShuvoE05/Windows-FIM-Agent-Python) | Python FIM agent specifically described for Windows and critical-file change monitoring | Windows-specific monitoring, packaging and agent structure | Medium; likely useful as a focused comparison, but maturity and security guarantees are not yet established |
| B | [jacobtaylorsec/py-fim](https://github.com/jacobtaylorsec/py-fim) | Lightweight Python FIM; SHA-256 baseline and modified/added/deleted file reporting; author describes controlled Windows testing | Baseline workflow, SHA-256 comparisons, Windows behavior | Medium; a simple reference only, not a replacement for INTEGRIX HMAC/DPAPI protections |
| C | [OAAmine/File-Integrity-Monitor](https://github.com/OAAmine/File-Integrity-Monitor) | Basic FIM implementation | Beginner-level workflow comparison and test ideas | Low-to-medium; use for ideas, not as a security foundation |

## 2. Mapping to INTEGRIX

| INTEGRIX module / requirement | Best references to inspect first | What to extract (conceptually) | What must remain INTEGRIX-specific |
|---|---|---|---|
| Real-time file monitoring | watchdog, Wazuh, OSSEC | Windows event handling, duplicate-event coalescing, rename/move semantics, overflow recovery | Existing Python worker lifecycle, safe stop/lock behavior, fail-closed rescans |
| Baseline and SHA-256 | Wazuh, OSSEC, py-fim | File inventory strategy, metadata capture, change classification | HMAC-authenticated baseline, key-loss handling, directory binding and tamper evidence |
| Event journal and alerts | Wazuh, OSSEC, Achiefs/fim | Event categories, alert lifecycle, audit-style reporting | Existing signed/HMAC event chain, truncation/deletion detection and local database schema |
| Windows process/security context | Wazuh, OSSEC, Windows-FIM-Agent-Python | Windows-specific process and file event concepts | Least privilege, DPAPI, ACL, no silent elevation or security bypass |
| Backup/restore | To be researched separately | Transactional backup, integrity validation, recovery sequencing | Existing AES-GCM encrypted bundle, DPAPI key, guard and atomic rollback invariants |
| UI / reporting | No strong UI match found yet | Report layout and alert presentation only | Uzbek-first Tkinter UI, nine screens, local/offline behavior and current UI contract |
| Installer / startup | Windows-FIM-Agent-Python and dedicated Windows packaging projects (not yet shortlisted) | Startup registration and packaging patterns | Per-user install, safe Task Scheduler behavior, no forced admin prompt on every launch |

## 3. Mandatory review gate before adopting code

For every candidate file or module, record:

1. Exact repository, commit SHA, file path and upstream URL.
2. License identifier and obligations (at repository and file level); no code copying while unknown.
3. Whether the code is maintained and whether dependencies are maintained.
4. Windows compatibility and supported Python/runtime versions.
5. Threat model: symlinks/reparse points, path traversal, TOCTOU, permissions, race conditions, queue overflow and shutdown.
6. Whether it weakens existing INTEGRIX guarantees (HMAC, DPAPI, AES-GCM, journal integrity, fail-closed behavior).
7. A small isolated adaptation and regression test before merging into the active branch.

**Never import a whole project wholesale.** Prefer a small, explainable algorithm or tested pattern. Preserve upstream copyright/license notices when code is legally reusable. If a license is absent or unclear, treat the code as reference-only and reimplement the idea independently.

## 4. Separation policy

- This branch is for research notes and compatibility mapping only.
- Do not merge it into `feature/advanced-threat-detection` automatically.
- Do not modify active product files from this branch as part of catalogue collection.
- After the shortlist is reviewed, port approved improvements one module at a time to the active branch, with regression tests.
- The product remains local/offline-first; a server-based architecture from an upstream project is not a reason to add a server to INTEGRIX.

## 5. Research status

- [x] Initial public-repository discovery
- [x] Initial relevance grouping and INTEGRIX mapping
- [ ] Read source trees and key implementation files
- [ ] Verify exact licenses and dependency obligations
- [ ] Review security model and Windows compatibility
- [ ] Produce a per-module adoption matrix with file-level references
- [ ] Port only approved, tested improvements

This catalogue is an initial shortlist, not a claim that every listed project has been audited or is safe to copy.


## Additional review batches

- [Second source and license review](GITHUB_REFERENCE_REVIEW_02.md) — HMAC-based FIM candidates, ETW and Task Scheduler references.

- [Third source review](GITHUB_REFERENCE_REVIEW_03.md) — Windows AES-GCM backup/restore and process-monitoring references.

- [Fourth source review](GITHUB_REFERENCE_REVIEW_04.md) — Watchdog Windows backend, lost-event handling, rename pairing and GhostBackup encryption workflow.

- [Fifth source review](GITHUB_REFERENCE_REVIEW_05.md) — encrypted backup/restore, ransomware behavior signals, and CustomTkinter dashboard patterns; includes file-level security caveats and adoption decisions.

- [Sixth source review](GITHUB_REFERENCE_REVIEW_06.md) — Windows API bindings, ETW consumers, Sysmon event taxonomy and Inno Setup references; includes privilege and license gates.

- [Seventh source review](GITHUB_REFERENCE_REVIEW_07.md) — dedicated FIM projects, tamper-evident audit logs, anti-truncation checkpoints and resource-limit test patterns.

- [Eighth source review](GITHUB_REFERENCE_REVIEW_08.md) — NTFS/USN Journal tools, Windows FIM projects, canary detection, signed baselines and audit-chain references; includes additional unreviewed discovery leads.

- [Ninth source review](GITHUB_REFERENCE_REVIEW_09.md) — EVTX evidence preservation and timeline analysis, cryptographic audit libraries, event completeness and trust-level semantics.

- [Discovery batch 10](GITHUB_CANDIDATE_CATALOG_10.md) — additional FIM, file-hash, Windows HIDS, registry-monitoring and forensic GUI leads; metadata-only candidates clearly marked pending review.

- [Discovery batch 11](GITHUB_CANDIDATE_CATALOG_11.md) — Windows event logging, extra FIM GUI and file-comparison leads; metadata and follow-up checks recorded.

- [Large discovery batch 12](GITHUB_CANDIDATE_CATALOG_12.md) — ten GitHub search areas, 836 unique repositories in this batch and 817 new names after excluding 19 known entries; search leads are not yet source/license audited.

- [Large discovery batch 13](GITHUB_CANDIDATE_CATALOG_13.md) — 12 additional search areas, 241 unique repositories in this batch and 240 new names after excluding one known repository; all are discovery leads pending source/license review.

- [Large discovery batch 14](GITHUB_CANDIDATE_CATALOG_14.md) — 12 search areas covering C#/Rust/Go FIM, audit logs, backups, DPAPI, desktop UI and Windows Security 4663; 132 unique repositories within this batch, awaiting full-ledger deduplication and review.

- [Large discovery batch 15](GITHUB_CANDIDATE_CATALOG_15.md) and [supplement 15B](GITHUB_CANDIDATE_CATALOG_15B.md) — 22 search areas total; 273 unique repository names across the two lists after within-batch deduplication; full cross-catalog deduplication and license/source review pending.
