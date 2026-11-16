# INTEGRIX — GitHub reference review 06

**Review date:** 2026-11-16  
**Research branch HEAD before this review:** `a93ab7372ebeb2db0ad6d94ea6510392cf9e18df`  
**Active product branch HEAD observed:** `877d016c872a95653be80e58d617bbb491882948`

This batch investigates Windows-native monitoring and event telemetry references. It does not authorize silent elevation, kernel-driver installation, system-wide Sysmon deployment, or adding an ETW service to INTEGRIX. No upstream code was copied and no Windows runtime tests were run.

## 1. Windows API access

### A. `mhammond/pywin32`

- Repository: https://github.com/mhammond/pywin32
- Reviewed ref: `main`
- Pinned commit: `682853556b394f3276e723d58334ddc5f641d17d`
- License indication: README advertises **PSF-2.0**. The root-level LICENSE / LICENSE.txt lookup did not resolve; per-directory license files exist. Confirm exact distribution obligations before copying any source.
- Repository status at review: active, established Python-for-Windows extensions project; 5.6k+ stars and recent updates.
- Reviewed material: README and repository tree. It provides Python access to many Windows APIs, including COM, event log and other Win32 functionality.
- INTEGRIX relevance:
  - candidate API layer for Windows-only capabilities where the standard library is insufficient;
  - potential access to Windows Event Log / Security audit records and native process/file metadata;
  - avoid hand-written ctypes declarations when a maintained wrapper already exposes the needed API.
- Caveats:
  - pywin32 is a substantial Windows-specific dependency and wheel/runtime packaging must be checked for the exact Python version;
  - its post-install instructions distinguish normal user installs from elevated installs; do not run global post-install steps or COM/service registration without a concrete requirement;
  - the project README says binary releases are no longer supported in the old standalone-installer sense; normal pip packaging is the recommended route.
- INTEGRIX decision: **dependency/API reference, not wholesale source-copy candidate.** First check whether the existing implementation already uses pywin32 for the relevant operation. Add a dependency only for a concrete missing API and verify packaging on the supported Windows/Python matrix.

### B. `mgtek/pyetw`

- Repository: https://github.com/mgtek/pyetw
- Reviewed ref: `main`
- Pinned commit: `cfba0ab653ccc9b1a90da875070f54ede9dfdf6b`
- License: MIT (root LICENSE inspected).
- Reviewed files: README and LICENSE.
- Purpose: bridges Python's standard `logging` records to Windows ETW using `EventWriteTransfer`; provides an ETW provider / logging handler.
- INTEGRIX relevance: could be considered if the product later needs to publish its own application diagnostics into Windows ETW.
- Important mismatch: it is an **ETW event writer**, not a kernel/file ETW event consumer. It does not provide the file activity stream needed to replace Watchdog or the current monitor.
- INTEGRIX decision: **optional diagnostics reference only; no current adoption.** It adds little to the assignment's core FIM requirement.

## 2. ETW consumers and kernel telemetry

### C. `mauricelambert/PyEtwMonitor`

- Repository: https://github.com/mauricelambert/PyEtwMonitor
- Reviewed ref: `main`.
- License: GPL-3.0 (repository metadata).
- README describes a ctypes-based Windows ETW consumer for kernel file, process, network, registry and memory providers; it states administrator privileges are required to create/manage ETW sessions.
- INTEGRIX decision: **do not copy or integrate source** under the current project policy. GPL-3.0 requires a separate compatibility decision, and the admin-only ETW session conflicts with the current least-privilege, no-forced-elevation UX. Use the provider names and event taxonomy only as research leads.

### D. `m96-chan/PyETWkit`

- Repository: https://github.com/m96-chan/PyETWkit
- Reviewed ref: `main`
- Pinned commit: `d9b575726e96803ebe4b0d0c95ea81ff8417f1d5`
- License: README shows an MIT badge, but a root LICENSE file was not found in the reviewed lookup; treat as **unverified** until the license text is located and checked.
- README describes a Rust-backed ETW consumer with real-time kernel providers (file, process, registry, disk, network), ETL reading, filtering and event correlation. Its quick-start says listening to ETW events requires administrator privileges.
- INTEGRIX relevance: possible future research source for file/process event correlation and ETL offline analysis.
- Caveats:
  - requires a Rust-backed native extension and adds a larger dependency/build surface;
  - ETW session privileges may require elevation depending on provider/session configuration;
  - README feature claims and test coverage were not independently validated here;
  - adding this now would complicate an already implemented Watchdog + Windows Security 4663 architecture.
- INTEGRIX decision: **future optional experiment only; do not add as a dependency in this phase.** Revisit only if a measured, documented Watchdog/Security-log coverage gap cannot be solved with the current design.

## 3. Sysmon configuration reference

### E. `SwiftOnSecurity/sysmon-config`

- Repository: https://github.com/SwiftOnSecurity/sysmon-config
- Reviewed ref: `master`
- Pinned commit: `1836897f12fbd6a0a473665ef6abc34a6b497e31`
- License: no root LICENSE was located in the initial tree/file check; treat as **unverified** for copying configuration text.
- README describes a heavily commented Sysmon XML configuration template, with event filtering and performance considerations.
- INTEGRIX relevance:
  - learn which Windows process/file/registry events are useful for incident timelines;
  - review filtering and noise-reduction concepts;
  - compare event coverage with INTEGRIX's existing Security 4663 process attribution.
- Operational caveats:
  - applying the configuration requires installing/updating Sysmon with administrator rights;
  - the README explicitly says it must be tested and customized in the target environment, including exclusions for antivirus/software noise;
  - Sysmon is a separate system component and should not be silently installed or modified by INTEGRIX.
- INTEGRIX decision: **event-taxonomy reference only.** No Sysmon installation, config changes, or copied XML in the current project.

## 4. Installer reference

### F. `jrsoftware/issrc` — Inno Setup source

- Repository: https://github.com/jrsoftware/issrc
- Reviewed ref: `main`.
- Repository metadata returned `NOASSERTION`; README points to a separate `license.txt`, so the exact license must be reviewed before copying source.
- INTEGRIX relevance: authoritative upstream context for the Inno Setup tool already used by the project; useful for understanding compiler behavior and supported installer directives.
- INTEGRIX decision: **tool/documentation reference only.** Do not copy Inno Setup source into INTEGRIX. Keep the existing per-user installer and `PrivilegesRequired=lowest` policy.

## 5. Updated Windows integration decision matrix

| Need | Candidate | What it can contribute | Decision |
|---|---|---|---|
| Windows API bindings | pywin32 | Maintained Python wrappers for Win32 APIs | Evaluate only for a concrete missing API |
| Write application diagnostics to ETW | pyetw | Python logging handler that publishes ETW events | Optional; not needed for core FIM |
| Consume kernel ETW file/process events | PyEtwMonitor | File/process provider event stream | Reject source copy (GPL-3.0); admin requirement |
| Consume/correlate ETW events | PyETWkit | Rust-backed high-throughput ETW consumer | Research only; license unresolved and admin requirement |
| Event filtering/noise reduction | Sysmon config | Commented event taxonomy and filters | Reference only; no Sysmon installation |
| Installer behavior | Inno Setup source | Understand supported installer mechanics | Use installed tool/docs; do not copy source |

## 6. Fit with the existing INTEGRIX architecture

The current architecture already includes:
- Watchdog event monitoring with lost-event recovery and authoritative reconciliation;
- Windows Security 4663 process attribution with validated PID/access-mask fields;
- least-privilege per-user installation and Task Scheduler modes;
- explicit safe handling when a permission is unavailable.

Therefore, adding ETW or Sysmon now would be a major architecture and privilege expansion, not a simple enhancement. It is not justified without a reproducible monitoring gap and a user-visible permission/security design.

## 7. Remaining review gates

1. Locate and verify pywin32's exact distribution license file and confirm dependency packaging for the project's Python version.
2. If ETW becomes necessary, compare provider access, session permissions and cleanup semantics against the current Watchdog/Security-log implementation on a real Windows test machine.
3. Confirm any PyETWkit license from the actual root license text before even considering dependency use.
4. Keep Sysmon deployment external and explicitly user-managed unless the project requirements are changed.
5. Do not add a new dependency solely because a repository has many stars or a feature-rich README.

## 8. Verification status

- Repository metadata and selected README/license material inspected: yes.
- Full source audit of these upstream projects: no.
- Upstream tests executed: no.
- INTEGRIX tests executed: no.
- Windows ETW/Sysmon/DPAPI/ACL runtime tests: no.
- Source code copied into INTEGRIX: **none**.
