"""Etalonning imzolangan bo‘sh holati va jildga bog‘langan holatini ajratish sinovlari."""
from __future__ import annotations

from pathlib import Path

from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def _database(tmp_path: Path) -> Database:
    database = Database(
        tmp_path / "fim.db",
        integrity=BaselineIntegrity(tmp_path / "security.key"),
    )
    database.initialize()
    return database


def test_new_database_has_signed_empty_baseline_but_no_root(tmp_path: Path) -> None:
    database = _database(tmp_path)

    assert database.has_baseline_signature()
    assert database.verify_baseline_integrity()
    assert database.count_baseline() == 0
    assert not database.has_baseline_root()
    assert database.get_baseline_root() is None


def test_empty_baseline_is_still_bound_to_its_selected_root(tmp_path: Path) -> None:
    database = _database(tmp_path)
    watched = tmp_path / "watched"
    watched.mkdir()

    assert database.replace_baseline([], root=watched, exclusions=()) == 0

    assert database.has_baseline_root()
    assert database.verify_baseline_integrity()
    assert database.verify_baseline_root(watched)
    assert database.get_baseline_root() == database._normalize_root(watched)
    assert database.count_baseline() == 0

def test_trusted_baseline_snapshot_validates_root_and_exclusions_atomically(tmp_path: Path) -> None:
    import pytest

    database = _database(tmp_path)
    watched = tmp_path / "watched"
    other = tmp_path / "other"
    watched.mkdir()
    other.mkdir()
    database.replace_baseline(
        [{
            "path": str(watched / "sample.txt"),
            "sha256": "a" * 64,
            "size": 12,
            "mtime_ns": 34,
        }],
        root=watched,
        exclusions=("*.tmp",),
    )

    rows = database.get_trusted_baseline_snapshot(watched, ("*.tmp",))
    assert len(rows) == 1
    assert rows[0]["sha256"] == "a" * 64

    with pytest.raises(PermissionError):
        database.get_trusted_baseline_snapshot(other, ("*.tmp",))
    with pytest.raises(PermissionError):
        database.get_trusted_baseline_snapshot(watched, ("*.bak",))


def test_trusted_baseline_snapshot_rejects_tampered_baseline(tmp_path: Path) -> None:
    import sqlite3
    import pytest

    database = _database(tmp_path)
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline(
        [{"path": str(watched / "sample.txt"), "sha256": "a" * 64}],
        root=watched,
        exclusions=(),
    )
    with sqlite3.connect(database.database_path) as connection:
        stored_path = connection.execute("SELECT path FROM baseline").fetchone()[0]
        cursor = connection.execute(
            "UPDATE baseline SET sha256=? WHERE path=?", ("b" * 64, stored_path)
        )
        assert cursor.rowcount == 1

    with pytest.raises(PermissionError):
        database.get_trusted_baseline_snapshot(watched, ())

