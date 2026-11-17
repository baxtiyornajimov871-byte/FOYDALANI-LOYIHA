from pathlib import Path

from fim_app.core.integrity_scan import perform_full_integrity_scan
from fim_app.core.risk import classify_event_risk
from fim_app.core.scanner import scan_directory_detailed
from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def test_full_scan_service_records_all_differences_without_rewriting_baseline(tmp_path: Path) -> None:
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

    result = perform_full_integrity_scan(database, root, ())

    assert result.scanned_files == 3
    assert len(result.difference.modified) == 1
    assert len(result.difference.missing) == 1
    assert len(result.difference.created) == 1
    assert result.journal_error is None
    assert database.verify_event_integrity()
    assert {row["event_type"] for row in database.get_events(20)} >= {
        "DELETED", "FILE_INTEGRITY_MISMATCH", "CREATED", "FULL_SCAN_COMPLETED",
    }
    assert classify_event_risk("FILE_INTEGRITY_MISMATCH") == "YUQORI"
    assert classify_event_risk("FULL_SCAN_COMPLETED") == "PAST"
    assert database.get_trusted_baseline_snapshot(root, ()) == trusted_baseline


def test_full_scan_does_not_log_partial_results_when_any_file_cannot_be_read(tmp_path: Path, monkeypatch) -> None:
    import pytest

    from fim_app.core import integrity_scan
    from fim_app.core.scanner import ScanError

    root = tmp_path / "watched"
    root.mkdir()
    sample = root / "sample.txt"
    sample.write_text("trusted", encoding="utf-8")
    database = Database(
        tmp_path / "fim.db",
        integrity=BaselineIntegrity(tmp_path / "security.key"),
    )
    database.initialize()
    hashes, errors = scan_directory_detailed(root)
    assert not errors
    info = sample.stat()
    database.replace_baseline(
        [{
            "path": str(sample),
            "sha256": next(iter(hashes.values())),
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
        }],
        root=root,
        exclusions=(),
    )

    monkeypatch.setattr(
        integrity_scan,
        "scan_directory_detailed",
        lambda *_args, **_kwargs: ({}, [ScanError(str(sample), "access denied")]),
    )

    with pytest.raises(RuntimeError, match="Tekshiruv to‘liq bajarilmadi"):
        perform_full_integrity_scan(database, root, ())

    assert database.count_events() == 0
    assert database.verify_event_integrity()



def test_full_scan_rejects_baseline_change_during_hashing(tmp_path: Path, monkeypatch) -> None:
    import pytest

    from fim_app.core import integrity_scan

    root = tmp_path / "watched"
    root.mkdir()
    sample = root / "critical.txt"
    sample.write_text("trusted", encoding="utf-8")
    database = Database(
        tmp_path / "fim.db",
        integrity=BaselineIntegrity(tmp_path / "security.key"),
    )
    database.initialize()
    initial = sample.stat()
    database.replace_baseline(
        [{
            "path": str(sample),
            "sha256": __import__("hashlib").sha256(sample.read_bytes()).hexdigest(),
            "size": initial.st_size,
            "mtime_ns": initial.st_mtime_ns,
        }],
        root=root,
        exclusions=(),
    )
    real_scan = integrity_scan.scan_directory_detailed

    def scan_then_change_baseline(*args, **kwargs):
        result = real_scan(*args, **kwargs)
        database.set_baseline(str(sample), "b" * 64, size=initial.st_size, mtime_ns=initial.st_mtime_ns)
        return result

    monkeypatch.setattr(integrity_scan, "scan_directory_detailed", scan_then_change_baseline)
    with pytest.raises(PermissionError, match="etalon"):
        perform_full_integrity_scan(database, root, ())

    assert database.count_events() == 0
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()


def test_full_scan_rejects_malformed_exclusion_rules_before_scanning(tmp_path: Path, monkeypatch) -> None:
    import pytest
    from fim_app.core import integrity_scan

    root = tmp_path / "watched"
    root.mkdir()
    sample = root / "sample.txt"
    sample.write_text("trusted", encoding="utf-8")
    database = Database(
        tmp_path / "fim.db",
        integrity=BaselineIntegrity(tmp_path / "security.key"),
    )
    database.initialize()
    hashes, errors = scan_directory_detailed(root)
    assert not errors
    info = sample.stat()
    database.replace_baseline(
        [{
            "path": str(sample),
            "sha256": next(iter(hashes.values())),
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
        }],
        root=root,
        exclusions=(),
    )

    def must_not_scan(*_args, **_kwargs):
        raise AssertionError("Invalid exclusion rules must be rejected before scanning")

    monkeypatch.setattr(integrity_scan, "scan_directory_detailed", must_not_scan)
    with pytest.raises((TypeError, ValueError)):
        perform_full_integrity_scan(database, root, [None])  # type: ignore[list-item]
    assert database.count_events() == 0
    assert database.verify_baseline_integrity()


def test_full_scan_rejects_monitor_root_replacement_during_scan(tmp_path: Path, monkeypatch) -> None:
    import pytest
    from fim_app.core import integrity_scan

    root = tmp_path / "watched"
    root.mkdir()
    sample = root / "trusted.txt"
    sample.write_text("trusted", encoding="utf-8")
    replacement = tmp_path / "replacement"
    replacement.mkdir()
    (replacement / "attacker.txt").write_text("replacement tree", encoding="utf-8")

    database = Database(
        tmp_path / "fim.db",
        integrity=BaselineIntegrity(tmp_path / "security.key"),
    )
    database.initialize()
    info = sample.stat()
    database.replace_baseline(
        [{
            "path": str(sample),
            "sha256": __import__("hashlib").sha256(sample.read_bytes()).hexdigest(),
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
        }],
        root=root,
        exclusions=(),
    )
    real_scan = integrity_scan.scan_directory_detailed

    def scan_then_swap_root(*args, **kwargs):
        result = real_scan(*args, **kwargs)
        displaced = tmp_path / "displaced"
        root.rename(displaced)
        replacement.rename(root)
        return result

    monkeypatch.setattr(integrity_scan, "scan_directory_detailed", scan_then_swap_root)
    with pytest.raises(RuntimeError, match="boshqa obyekt"):
        perform_full_integrity_scan(database, root, ())

    assert database.count_events() == 0
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
