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
