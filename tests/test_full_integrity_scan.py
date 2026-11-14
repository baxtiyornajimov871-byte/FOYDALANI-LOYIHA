from pathlib import Path

from fim_app.core.integrity import compare_baseline_to_scan
from fim_app.core.risk import classify_event_risk
from fim_app.core.scanner import scan_directory_detailed
from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def test_full_scan_comparison_records_all_differences_without_rewriting_baseline(tmp_path: Path) -> None:
    root = tmp_path / "watched"
    root.mkdir()
    same = root / "same.txt"
    modified = root / "modified.txt"
    missing = root / "missing.txt"
    same.write_text("unchanged", encoding="utf-8")
    modified.write_text("before", encoding="utf-8")
    missing.write_text("to be deleted", encoding="utf-8")

    database = Database(
        tmp_path / "fim.db",
        integrity=BaselineIntegrity(tmp_path / "security.key"),
    )
    database.initialize()
    initial_hashes, errors = scan_directory_detailed(root)
    assert not errors
    initial_records = []
    for path, digest in initial_hashes.items():
        info = Path(path).stat()
        initial_records.append({
            "path": path,
            "sha256": digest,
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
        })
    database.replace_baseline(initial_records, root=root, exclusions=())
    trusted_baseline = database.get_trusted_baseline_snapshot(root, ())

    modified.write_text("after", encoding="utf-8")
    missing.unlink()
    (root / "new.txt").write_text("new file", encoding="utf-8")
    current_hashes, errors = scan_directory_detailed(root)
    assert not errors
    difference = compare_baseline_to_scan(trusted_baseline, current_hashes)

    assert len(difference.modified) == 1
    assert len(difference.missing) == 1
    assert len(difference.created) == 1

    audit_events = []
    for path, old_digest in difference.missing:
        audit_events.append({
            "event_type": "DELETED",
            "path": path,
            "old_sha256": old_digest,
            "details": "Full scan",
        })
    for path, old_digest, new_digest in difference.modified:
        audit_events.append({
            "event_type": "FILE_INTEGRITY_MISMATCH",
            "path": path,
            "old_sha256": old_digest,
            "new_sha256": new_digest,
            "details": "Full scan",
        })
    for path, new_digest in difference.created:
        audit_events.append({
            "event_type": "CREATED",
            "path": path,
            "new_sha256": new_digest,
            "details": "Full scan",
        })
    audit_events.append({
        "event_type": "FULL_SCAN_COMPLETED",
        "path": str(root),
        "details": "Full scan completed",
    })
    database.add_events(audit_events)

    assert database.verify_event_integrity()
    assert {row["event_type"] for row in database.get_events(20)} >= {
        "DELETED", "FILE_INTEGRITY_MISMATCH", "CREATED", "FULL_SCAN_COMPLETED",
    }
    assert classify_event_risk("FILE_INTEGRITY_MISMATCH") == "YUQORI"
    assert classify_event_risk("FULL_SCAN_COMPLETED") == "PAST"
    assert database.get_trusted_baseline_snapshot(root, ()) == trusted_baseline
