# INTEGRIX — GitHub reference review 05

**Review date:** 2026-11-16  
**Research branch:** `research/github-reference-library`  
**Research branch HEAD before this review:** `64d43043281f62d0b974ff47e47dbdc0de7dbefe`  
**Active product branch HEAD observed during review:** `877d016c872a95653be80e58d617bbb491882948`

This batch adds targeted research for encrypted backup/restore, ransomware behavior detection, and desktop dashboard/UI patterns. It is a source review, not a security certification. No upstream source code has been copied into INTEGRIX and no upstream test suite was executed by this review.

## 1. High-value candidates

### A. `mojtaba-py-code/vault-backup` — SecureSync

- Repository: https://github.com/mojtaba-py-code/vault-backup
- Reviewed ref: `main`
- Pinned commit: `a94f36e685be83ebfc2ad2af6006fd2607815844`
- License: MIT (root LICENSE and project metadata both identify MIT).
- Stack: Python >=3.11, `cryptography>=50`, `argon2-cffi>=23`; pytest, Ruff, mypy in development extras.
- Reviewed files: `src/securesync/crypto.py`, `src/securesync/restore.py`, `src/securesync/store.py`, `tests/test_security.py`, `pyproject.toml`, README and LICENSE.
- Relevant ideas:
  - authenticated data binding to a chunk identifier (prevents valid encrypted chunks being substituted);
  - explicit separation of purpose-specific subkeys via HKDF;
  - atomic same-directory temporary write, flush/fsync and replace;
  - restore-path traversal checks and tests for traversal, chunk substitution, corrupt/missing chunks, symlink behavior and concurrent repository locking;
  - staged backup/restore verification and explicit failure behavior.
- Important mismatch:
  - It uses AES-256-GCM-SIV and Argon2id password-wrapped repository keys. INTEGRIX already has its own AES-GCM encrypted bundle, Windows DPAPI key protection, HMAC-authenticated baseline/event chain and rollback workflow. These cryptographic designs are not interchangeable.
  - The sample restore code is not a drop-in replacement for INTEGRIX's Windows-specific database + DPAPI key + event guard transaction.
  - Its incremental backup reuses files using path/size/mtime according to the README; this is not acceptable as the authoritative FIM integrity check because preserved metadata can hide content changes.
- INTEGRIX decision: **architecture/test-pattern reference only; do not copy crypto or replace the existing backup system.** Compare its atomic-write and restore safety tests against INTEGRIX tests, and adopt only a narrowly scoped missing regression test or non-cryptographic workflow improvement after reviewing current INTEGRIX code.
- Review confidence: high for the exact files and stated design; independent test execution and external security audit are not established.

### B. `im0d00/ransomwareshield` — RansomwareShield

- Repository: https://github.com/im0d00/ransomwareshield
- Reviewed ref: `main`
- Pinned commit: `13f2261a5d7e08b0974ef10297e59f9d1aafc8d5`
- License: MIT (root LICENSE and project metadata identify MIT).
- Stack: Python >=3.8, Watchdog >=3.0, PyYAML >=6.
- Reviewed files: `src/ransomwareshield/monitor.py`, `src/ransomwareshield/entropy.py`, README, LICENSE and `pyproject.toml`.
- Relevant ideas:
  - combine short-window file-change rate with file-content entropy as separate signals;
  - configurable extensions/thresholds and named custom rules;
  - keep detection rules separate from the Watchdog event adapter.
- Security/quality caveats found in the reviewed implementation:
  - `file_entropy()` reads the entire file into memory; large files can cause memory pressure.
  - Entropy is checked only on modification events and a single threshold can create false positives/negatives; it is not proof of ransomware.
  - Event-rate windows use wall-clock `time.time()`, not a monotonic clock.
  - Rate tracking repeatedly rebuilds a list and is not designed as a bounded high-volume event structure.
  - The `kill_process` demo sends SIGSTOP to the monitor's own PID; it does not attribute the offending process and must not be reused as a response implementation.
  - The repository README's feature claims should not be treated as independently validated production guarantees.
- INTEGRIX decision: **concepts and test ideas only.** INTEGRIX already has a dedicated ransomware burst detector and Windows process-attribution module. Compare signal semantics and false-positive tests; do not import the monitor or response code. Any process response must remain disabled unless a safe, attributable, explicitly authorized design is implemented.
- Review confidence: medium; source inspected, but no tests or Windows runtime behavior independently executed.

### C. `ArfaouiKhalil/Python-Network-Security-Toolkit` — desktop dashboard pattern

- Repository: https://github.com/ArfaouiKhalil/Python-Network-Security-Toolkit
- Reviewed ref: `main`
- Pinned commit: `f4ae56d2ff3601d2ea8def6f39a3028316aa665c`
- License: MIT (root LICENSE).
- Stack: Python, CustomTkinter, threading, queue, CSV, unittest.
- Reviewed files: `gui/app.py`, `toolkit/csv_reporter.py`, tests and README.
- Relevant ideas:
  - separation of GUI, functional modules and report exporter;
  - background work with GUI-safe result handoff;
  - CSV report validation and focused unit tests;
  - dashboard summary metrics and clear empty/status states.
- Mismatch:
  - The project is a small localhost-only network scanner, not a file-integrity monitor.
  - Its README describes 27 unit tests, but this review did not execute them; GUI interactions are described as manually tested.
  - It does not provide an INTEGRIX-ready UI architecture or security subsystem.
- INTEGRIX decision: **low-priority UI/reporting reference only.** The existing INTEGRIX UI contract and nine-screen layout should remain authoritative. Reuse no code unless a specific component is independently reviewed and needed.

## 2. Reference-only / reject-for-copy candidates

### D. `Waqas-Khan-CodeCanvas/CustomTkinter-UI-Studio`

- Repository: https://github.com/Waqas-Khan-CodeCanvas/CustomTkinter-UI-Studio
- Reviewed ref: `main`; inspected tree and dashboard example.
- License: no root LICENSE file appeared in the reviewed tree; treat as **license unverified**.
- The repository contains CustomTkinter widget examples, layout examples, custom widgets and dashboard samples. One inspected dashboard example is almost entirely commented-out design-token code.
- INTEGRIX decision: **visual inspiration only; no code copying** until a valid license and useful executable components are verified. Its light theme also differs from INTEGRIX's established dark palette.

### E. `oneillal/FIMpy`

- Repository: https://github.com/oneillal/FIMpy
- Reviewed ref: `master`.
- License: no root LICENSE was found in the initial check; treat as **license unverified**.
- README material is from an old Python 2 / Werkzeug 0.13-era deployment and includes a historical live-server address, a self-signed TLS certificate example, and what appears to be a credential embedded in a curl command.
- INTEGRIX decision: **do not use as a code or deployment reference.** At most, note that older FIM projects used HMAC fields in baseline records; INTEGRIX already has a stronger, locally protected design.

### F. `boned101/Local-FIM`

- Repository: https://github.com/boned101/Local-FIM
- License: GPL-3.0.
- INTEGRIX decision: **do not copy or adapt source code** without a separate compatibility/legal decision. High-level ideas may be independently considered.

### G. Large endpoint platforms: Wazuh, OSSEC, osquery and Velociraptor

- Wazuh and OSSEC were already listed in earlier research batches as GPL-family projects; they remain architecture references, not source-copy candidates.
- osquery and Velociraptor are large, differently architected endpoint platforms. The repository API metadata returned `NOASSERTION` for their license fields in this review, so exact file-level license obligations remain unverified here.
- INTEGRIX decision: **architecture and feature-coverage references only** until license and relevant subcomponent provenance are checked. Do not import their agents, services, or server architecture into this local/offline Windows student project.

## 3. Updated INTEGRIX adoption matrix

| INTEGRIX area | Candidate | Extractable pattern | Adoption status | Guardrail |
|---|---|---|---|---|
| Secure backup / restore | SecureSync | Atomic writes, AAD binding concept, restore traversal tests | Research only | Preserve INTEGRIX AES-GCM + DPAPI + HMAC + rollback design |
| Backup integrity tests | SecureSync | Chunk substitution, corruption, missing object, path traversal tests | Candidate test ideas | Add only tests that map to actual INTEGRIX behavior |
| Ransomware signals | RansomwareShield | Entropy and change-rate as independent signals | Compare with existing detector | No single entropy threshold as verdict; no self-kill behavior |
| Process response | RansomwareShield | None safe to adopt from reviewed implementation | Rejected | Keep process attribution and response separate; no automatic termination |
| GUI composition | Network Security Toolkit | UI/backend separation, worker-to-GUI result handoff, CSV tests | Low-priority reference | Do not replace the current nine-screen UI contract |
| CustomTkinter styling | UI Studio | Widget/layout inspiration | Reference only | No license confirmed; do not copy source |
| FIM/HMAC history | FIMpy | Historical concept only | Rejected for implementation | Old Python 2-era sample and credential/TLS hygiene concerns |
| FIM architecture | Wazuh / OSSEC / osquery / Velociraptor | Coverage and event lifecycle ideas | Reference only | No bulk code import; license review required |

## 4. Next research tasks

1. Review the actual INTEGRIX backup, restore and ransomware-detector files side by side with the above candidate patterns; identify only concrete gaps, not speculative rewrites.
2. Expand Windows-native references for ReadDirectoryChangesW, ETW, process attribution, DPAPI and Task Scheduler. Prefer Microsoft documentation and mature, permissively licensed libraries.
3. Inspect Inno Setup examples only for installer UX and per-user deployment; preserve INTEGRIX's least-privilege installer policy.
4. Review report/PDF/CSV generation patterns that fit the existing Uzbek reporting screen.
5. Add an adoption log with exact upstream commit, file path, license and copyright obligations before any source code is copied.

## 5. Test and adoption status

- Source files inspected: yes, as listed above.
- Exact upstream license inspected: MIT for SecureSync, RansomwareShield and Network Security Toolkit; GPL-3.0 for Local-FIM; unverified for UI Studio and FIMpy.
- Upstream tests executed by this review: **no**.
- INTEGRIX tests executed by this review: **no**.
- Windows runtime / DPAPI / ACL / installer verification: **no**.
- Source code copied into INTEGRIX: **none**.
- This document records research findings and does not claim that any candidate is secure or production-ready.
