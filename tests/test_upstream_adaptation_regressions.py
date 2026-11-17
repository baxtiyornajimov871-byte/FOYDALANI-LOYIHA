"""Upstream'dan o'rganilgan fail-closed va race-condition regressiya sinovlari.

Manba g'oyalari: felipewatter/sentinel-fim (MIT, pinned in
docs/UPSTREAM_ADAPTATION_BATCH_01.md) va jj375600/file-sentry (MIT).
Bu testlar mustaqil yozilgan; uchinchi tomon kodi ko'chirilmagan.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from fim_app.core import integrity_scan
from fim_app.core.integrity_scan import perform_full_integrity_scan
from fim_app.core.scanner import scan_directory_detailed
from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def _prepared_database(tmp_path: Path, root: Path) -> Database:
    database = Database(
        tmp_path / "fim.db",
        integrity=BaselineIntegrity(tmp_path / "security.key"),
    )
    database.initialize()
    hashes, errors = scan_directory_detailed(root)
    assert not errors
    records = []
    for path, digest in hashes.items():
        info = Path(path).stat()
        records.append({
            "path": path,
            "sha256": digest,
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
        })
    database.replace_baseline(records, root=root, exclusions=())
    return database


def test_full_scan_fails_closed_if_root_directory_is_replaced_mid_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "watched"
    root.mkdir()
    (root / "trusted.txt").write_text("trusted", encoding="utf-8")
    database = _prepared_database(tmp_path, root)
    real_scan = integrity_scan.scan_directory_detailed

    def replace_root_during_scan(directory, **kwargs):
        result = real_scan(directory, **kwargs)
        moved = tmp_path / "original-watched"
        Path(directory).rename(moved)
        Path(directory).mkdir()
        (Path(directory) / "attacker.txt").write_text("replacement", encoding="utf-8")
        return result

    monkeypatch.setattr(integrity_scan, "scan_directory_detailed", replace_root_during_scan)

    with pytest.raises(RuntimeError, match="kuzatuv jildi boshqa obyekt bilan almashtirildi"):
        perform_full_integrity_scan(database, root, ())

    assert database.count_events() == 0
    assert database.verify_event_integrity()


def test_full_scan_fails_closed_if_exclusion_policy_changes_mid_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "watched"
    root.mkdir()
    (root / "trusted.txt").write_text("trusted", encoding="utf-8")
    database = _prepared_database(tmp_path, root)

    class ChangedPolicy:
        def load(self):
            return ("newly-excluded/**",)

    real_scan = integrity_scan.scan_directory_detailed
    monkeypatch.setattr(
        integrity_scan, "scan_directory_detailed",
        lambda directory, **kwargs: real_scan(directory, **kwargs),
    )

    with pytest.raises(RuntimeError, match="istisno qoidalari o'zgardi"):
        perform_full_integrity_scan(
            database, root, (), exclusion_policy=ChangedPolicy(),
        )

    assert database.count_events() == 0
    assert database.verify_event_integrity()


def test_full_scan_does_not_convert_journal_write_failure_into_clean_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "watched"
    root.mkdir()
    (root / "trusted.txt").write_text("trusted", encoding="utf-8")
    database = _prepared_database(tmp_path, root)

    def fail_write(*_args, **_kwargs):
        raise OSError("simulated journal storage failure")

    monkeypatch.setattr(database, "add_events", fail_write)
    result = perform_full_integrity_scan(database, root, ())

    assert result.journal_error == "simulated journal storage failure"
    assert result.scanned_files == 1
