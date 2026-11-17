from pathlib import Path

import pytest

from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def _database(tmp_path: Path) -> Database:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    return database


def test_get_verified_event_returns_exact_hmac_checked_record(tmp_path: Path) -> None:
    database = _database(tmp_path)
    database.add_event("MODIFIED", "C:/watched/file.txt", details="changed")
    event = database.get_verified_event(1)
    assert event is not None
    assert event["id"] == 1
    assert event["event_type"] == "MODIFIED"
    assert event["path"] == "C:/watched/file.txt"
    assert event["details"] == "changed"
    assert event["integrity_status"] == "HMAC bilan tasdiqlangan"


def test_get_verified_event_returns_none_for_missing_or_invalid_id(tmp_path: Path) -> None:
    database = _database(tmp_path)
    assert database.get_verified_event(1) is None
    assert database.get_verified_event(0) is None


def test_get_verified_event_rejects_tampered_journal(tmp_path: Path) -> None:
    import sqlite3
    database = _database(tmp_path)
    database.add_event("MODIFIED", "trusted.txt")
    with sqlite3.connect(database.database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=1")
    with pytest.raises(PermissionError, match="yaxlitligi"):
        database.get_verified_event(1)


def test_get_events_rejects_tampered_journal_before_ui_replay(tmp_path: Path) -> None:
    import sqlite3

    database = _database(tmp_path)
    database.add_event("MODIFIED", "trusted.txt", details="original")
    with sqlite3.connect(database.database_path) as connection:
        connection.execute("UPDATE events SET details='tampered' WHERE id=1")

    with pytest.raises(PermissionError, match="HMAC zanjiri"):
        database.get_events(limit=500)
