# INTEGRIX — GitHub reference review 09

**Review date:** 2026-11-16  
**Scope:** Windows EVTX forensic analysis, cryptographic audit-log libraries and independent audit sealing.  
**No code copied into INTEGRIX.** This batch is a reference review, not a certification.

## 1. Windows Event Log / EVTX analysis

### A. `triplePoint3r/BASIC-Evtx-analyzer`

- Repository: https://github.com/triplePoint3r/BASIC-Evtx-analyzer
- Branch: `main`; license: MIT (root LICENSE inspected).
- Reviewed README and LICENSE.
- Stack: Python, PyQt6, python-evtx, CSV/JSON exports.
- Useful workflow patterns:
  - preserve original EVTX evidence before analysis;
  - hash source and copied evidence with SHA-256;
  - record preservation actions in JSONL;
  - convert EVTX to XML, merge events chronologically, filter by channel/event ID/time;
  - keep long-running conversion and analysis off the GUI thread;
  - export timeline CSV and statistics JSON.
- Caveats:
  - README identifies it as a student/educational forensic project and asks users to independently validate results;
  - its startup helper attempts administrator elevation, unlike INTEGRIX's least-privilege default;
  - it is a forensic viewer, not a continuous FIM monitor;
  - full source/test audit not performed.
- INTEGRIX decision: **useful reference for a future Windows event-log export/viewer and evidence-preservation workflow.** Keep it optional and do not adopt its automatic elevation behavior. Compare its timeline/export patterns with the existing reports and process-attribution screens.

### B. Additional EVTX discovery leads

- `KickbuttowskiK/Windows-Event-Log-Parser` — GitHub metadata license `NOASSERTION`; source review pending.
- `shreya293/Windows-EventLog-ThreatDetector` — license `NOASSERTION`; source review pending.
- `FoldupChaff3/evtx_analyzer` — MIT metadata; source review pending.
- `NicolasR1412/Event-Log-Monitor`, `cwccie/slogparse`, `webberchance/windows-logs-threat-hunter`, `secops-gthub/Eventlog_Visualizer` — discovery leads only; no quality or license conclusions yet.

## 2. Cryptographic audit-log libraries

### C. `0xV8/signledger`

- Repository: https://github.com/0xV8/signledger
- Branch: `main`; GitHub license metadata: MIT; root LICENSE inspected.
- Reviewed README and LICENSE.
- README advertises Python immutable audit logs, hash chains, RSA/ECDSA/Ed25519 signatures, multiple storage backends and thread safety.
- Useful concepts:
  - explicit append/verify API;
  - pluggable storage backend;
  - separation of signing from record append;
  - verification and statistics interface.
- Caveats:
  - README's "production-ready", performance and security claims were not independently verified;
  - broad optional backend stack (PostgreSQL/MongoDB/framework integrations) is not needed for INTEGRIX;
  - this is a general library, not a Windows DPAPI-aware journal.
- INTEGRIX decision: **API and test-pattern reference only.** Do not add as a dependency or replace the existing SQLite/HMAC event journal. Review only if a concrete signing interface gap is identified.

### D. `sphragis-oss/sphragis`

- Repository: https://github.com/sphragis-oss/sphragis
- Branch: `main`; license: Apache-2.0 (metadata and README badge).
- Reviewed README.
- Stack: Go local gateway, local hash-chained JSONL audit log, optional external timestamp anchoring.
- Useful concepts:
  - append log fails closed if audit capture fails;
  - external timestamp anchor stores only an opaque commitment;
  - clear separation between local integrity and independent public anchoring;
  - explicit early-project status and trust boundary.
- Mismatch: LLM privacy gateway, Go application, unrelated runtime; optional public anchoring adds network dependence.
- INTEGRIX decision: **trust-model reference only.** No Go dependency, gateway, or online anchoring added.

### E. `sahiee-dev/Sasana`

- Repository: https://github.com/sahiee-dev/Sasana
- Branch: `main`; license: MIT (metadata).
- Reviewed README.
- Useful concepts:
  - distinguishes an internally consistent hash chain from authoritative evidence;
  - makes dropped-event state explicit;
  - requires a pinned trusted public key for an external seal;
  - differentiates INTACT, PARTIAL, COMPROMISED and ERROR states.
- Mismatch: AI-agent session logging and a separate sealing service, not local Windows FIM.
- INTEGRIX decision: **high-value threat-model and result-state reference.** Compare explicit partial/incomplete event states with Watchdog overflow and recovery UI. Do not add a server/sealing authority to the current offline design.

### F. `TieshaTripathi/cryptographic-log-sentinel`

- Repository: https://github.com/TieshaTripathi/cryptographic-log-sentinel
- GitHub license metadata: `NOASSERTION`; no source reuse until license is verified.
- Discovery lead only; README/source not reviewed in this batch.
- INTEGRIX decision: **catalogue only**.

## 3. Direct integration opportunities

| INTEGRIX area | Reference | Candidate improvement | Gate |
|---|---|---|---|
| Event export and review | BASIC-Evtx-analyzer | Chronological EVTX timeline, SHA-256 evidence copy, CSV/JSON stats | Optional feature; preserve least privilege |
| Event completeness | Sasana | Explicit PARTIAL / ERROR semantics for lost or unverified events | Compare with existing recovery states |
| Audit trust level | Sasana / Sphragis | Explain local chain vs externally witnessed evidence | Do not overstate local HMAC guarantees |
| Signing API | SignLedger | Separate signer/verifier test interfaces | No new dependency without a concrete gap |
| External anchoring | Sphragis / Sasana | Research-only independent timestamp proof | Not required; offline-first remains primary |

## 4. Additional discovery leads from this batch

- Event log analysis: `KickbuttowskiK/Windows-Event-Log-Parser`, `devestation131-hub/security-log-parser`, `hnmasiya/ad-security-log-parser`, `ShaunVR/soc-log-parser`, `M-MOHAMED-IRFAN-MN/Windows-event-log-soc-parser`, `shreya293/Windows-EventLog-ThreatDetector`, `Tanay777G/security-scripts`, `NicolasR1412/Event-Log-Monitor`, `sahifasyed/Log-Analyzer-for-Security-Events`, `Prakashgode/log-analyzer`, `Alii-baloch/Security-log-analyzer`, `Glenn456/log-analysis-toolkit`, `mankiratrandhawa/Windows-failed-login-detector`, `cwccie/slogparse`, `Vikram2003-07/LogParser`, `UsamaSec/SOC-Log-Analyzer`, `AhmadDev000/soc-log-triage`, `Megabitsyt/Windows_Log_Analyzer`, `asmit2704/mini-siem-python`, `nnorian/log-threat-detector`, `triplePoint3r/BASIC-Evtx-analyzer`, `FoldupChaff3/evtx_analyzer`, `webberchance/windows-logs-threat-hunter`, `spratikd/security-operations-toolkit`, `SomarGuy/log-analyzer-threat-detector`, `ryangallagher2326/Mini-IDS`.
- Cryptographic audit logs: `0xV8/signledger`, `TieshaTripathi/cryptographic-log-sentinel`, `sphragis-oss/sphragis`, `sahiee-dev/Sasana`, `RomaLytar/yammi-audit-log`, `AuditKitDev/auditkit`, `realMNohgee/Audit_Chain`, `Keks20/audit-log-hash-chain`, `rsantacroce/chainlog`.

## 5. Verification status

- Selected README and license material inspected: yes.
- Full source audit: no.
- Upstream tests executed: no.
- INTEGRIX tests executed: no.
- Windows EVTX runtime behavior tested: no.
- Code copied into INTEGRIX: **none**.
