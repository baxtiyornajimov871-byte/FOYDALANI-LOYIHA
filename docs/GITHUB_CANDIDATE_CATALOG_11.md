# INTEGRIX — GitHub discovery batch 11

**Date:** 2026-11-16  
**Scope:** Windows event logging, additional FIM GUI candidates and system utilities. Metadata-only unless stated.

## 1. New repository leads

| Repository | Branch | License metadata | Initial relevance |
|---|---|---|---|
| `Sumanth123456789/winlogger` | main | NOASSERTION | Windows logging lead; inspect source/license |
| `Pear1790/File-Integrity-Monitor-master-FIM-` | main | MIT | FIM lead; source/tests review pending |
| `Rakshil04/IBM-project-` | main | NOASSERTION | Project lead; relevance and license pending |
| `shr3sth/mini_security_toolkit_project_IDEA_lab` | main | MIT | Archived security toolkit; low priority |
| `joybindroo/PyXComparer` | main | Apache-2.0 | File comparison utility; possible report/test idea |
| `darsono6/HOTS-Uninstaller` | main | GPL-3.0 | Windows system utility; not a FIM candidate and no source copy |

## 2. Duplicates and noisy results excluded

Search also returned repeated mirrors of `helloy-word` and `blast-ON`, as well as repositories whose names/metadata did not establish relevance to INTEGRIX. These are not counted as unique FIM candidates. Search ranking is not proof of relevance.

## 3. Follow-up review queue

1. Inspect `winlogger` for Windows Event Log API usage and confirm whether it reads events or only writes application logs.
2. Inspect `Pear1790/File-Integrity-Monitor-master-FIM-` for its baseline model, watcher, test suite and license obligations.
3. Inspect `PyXComparer` only if a useful binary/text comparison or report workflow is present.
4. Do not use archived or GPL-licensed projects as source-copy candidates without a separate compatibility decision.

## 4. Status

- Repository metadata checked: yes.
- Source reviewed in this batch: no.
- Tests executed: no.
- Code copied into INTEGRIX: none.
