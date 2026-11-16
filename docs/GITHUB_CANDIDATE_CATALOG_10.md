# INTEGRIX — GitHub discovery batch 10

**Date:** 2026-11-16  
**Purpose:** Expand the candidate pool for the 500-project reference collection. This is a discovery/metadata batch, not a full source review. Candidate names below must not be treated as vetted implementation recommendations.

## 1. Newly discovered FIM and file-hash tools

| Repository | Branch | GitHub license metadata | Status / initial decision |
|---|---|---|---|
| `bocaletto-luca/FileIntegrityChecker` | main | GPL-3.0 | Candidate lead; no source copy under current policy |
| `Anujadhav23/file-integrity-checker` | main | NOASSERTION | License and code review pending |
| `typer-hx/fingerprint_tool-File-Integrity-Checker` | main | NOASSERTION | License and code review pending |
| `bylickilabs/FileHashChecker` | main | MIT | Low-priority hash utility lead; inspect code/tests |
| `D3epDiv3r/Filesystem-Monitoring` | main | not checked | Search lead only |
| `zeeneddie/Filesystem-Monitoring` | main | not checked | Search lead only |
| `SHiT7776/TiDY` | main | not checked | Search lead only |
| `Moddy14/filescan-db` | main | not checked | Search lead only |
| `EthanLeow/Chronocrypt` | main | not checked | Search lead only |
| `here-is-leo/Alexandria` | main | not checked | Search lead only |
| `bocaletto-luca/FileIntegrityChecker` | main | GPL-3.0 | Already listed above; do not duplicate in unique count |

## 2. Windows host security / registry / system monitor leads

| Repository | Branch | GitHub license metadata | Status |
|---|---|---|---|
| `AyushMGowda/Real-Time-Host-Based-Intrusion-Detection-System-HIDS` | main | NOASSERTION | Needs source/license review |
| `kupetsovkn24-lgtm/HIDS` | main | NOASSERTION | Needs source/license review |
| `Cristian160497/hids-project` | main | NOASSERTION | Needs source/license review |
| `unknownspy333/Windows-Registry-Change-Monitoring-System` | main | NOASSERTION | Needs source/license review |
| `kumarashwar2022-del/WINDOWS-REGISTRY-CHANGE-MONITORING-SYSTEM` | main | not checked | Search lead only |
| `naeemraja1230/registry_monitoring_system-` | main | not checked | Search lead only |
| `hufflepuff-pixel/system-health` | main | not checked | Search lead only |
| `fethiahmetyildirim/system_info_collector` | main | NOASSERTION | Needs source/license review |
| `MeghavPatel/Halcyon-System-Monitor` | main | NOASSERTION | Needs source/license review |
| `kashishchand13/Background-Process-Security-Analyzer` | main | not checked | Previously reviewed at concept level; process inventory UI only |

## 3. Additional UI and forensic leads

- `iamsheron/NetGuard`
- `bocaletto-luca/FileIntegrityChecker`
- `it-milanocristian/File-integrity-checker`
- `khadeerthewizard/FileSec`
- `WallaceScott240/Shamar`
- `sakshamuppal12/Secure-File-Mangement-System`
- `JatinPatil3502/FILE_INTERGITY_CHECKER`
- `KshitijShetty27/Secure-File-Transfer-System`
- `knbhatt/HIDS-log-analyzer`
- `OrwaMian/Network-Sentinel`
- `Collistus-Kibe/Shield_AI`
- `Sfedfcv/redesigned-pancake`

These are search-result leads only. Some may be unrelated, duplicated, abandoned, or have no reusable license. They must be filtered before counting toward the final 500 verified candidates.

## 4. Rules for the 500-project collection

The final target is a **500-entry deduplicated candidate catalogue**, not 500 code imports. Every entry will carry a review state:

1. **Verified and relevant** — repository and relevant source files inspected; license identified.
2. **Relevant lead** — repository exists and topic appears relevant, but source/license not fully reviewed.
3. **Reference only** — useful architecture or concept, but not suitable for direct adoption.
4. **Rejected** — duplicate, inactive, irrelevant, insecure, incompatible, or license-incompatible.
5. **Unverified** — inaccessible source or unresolved license; never copy.

The same repository mirrored by multiple accounts or repeated search results counts only once. Forks and template copies are not separate entries unless they contain independently relevant changes. Search-result quantity is not treated as quality.

## 5. Current batch limits

- GitHub metadata was checked for the ten repositories in sections 1–2 where values are supplied.
- Source code was not reviewed for this batch.
- No tests were executed.
- No dependencies or source code were added to INTEGRIX.
