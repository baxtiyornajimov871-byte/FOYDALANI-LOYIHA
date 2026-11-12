from pathlib import Path
import hashlib
import sqlite3

import pytest

from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database
from fim_app.core.monitor import FileMonitor


def test_delete_event_does_not_erase_trusted_baseline(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    target = tmp_path / "important.txt"
    target.write_text("original", encoding="utf-8")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    database.set_baseline(str(target.resolve()), digest)
    monitor = FileMonitor(tmp_path, database)
    monitor._deleted(str(target))
    assert database.get_baseline(str(target.resolve())) is not None
    assert database.verify_baseline_integrity()
    assert database.get_events(1)[0]["event_type"] == "DELETED"


def test_move_event_preserves_source_baseline(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    source = tmp_path / "source.txt"
    destination = tmp_path / "destination.txt"
    source.write_text("content", encoding="utf-8")
    destination.write_text("content", encoding="utf-8")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    database.set_baseline(str(source.resolve()), digest)
    monitor = FileMonitor(tmp_path, database)
    monitor._moved(str(source), str(destination))
    assert database.get_baseline(str(source.resolve())) is not None
    assert database.verify_baseline_integrity()
    assert database.get_events(1)[0]["event_type"] == "MOVED"
    monitor.stop()


def test_monitor_refuses_untrusted_baseline(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.set_baseline("trusted.txt", "a" * 64)
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE baseline SET sha256=?", ("b" * 64,))
    monitor = FileMonitor(tmp_path, database)
    with pytest.raises(PermissionError):
        monitor.start()


def test_monitor_requires_same_root_as_signed_baseline(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    other = tmp_path / "other"
    watched.mkdir()
    other.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    wrong_monitor = FileMonitor(other, database)
    with pytest.raises(PermissionError, match="boshqa katalog"):
        wrong_monitor.start()
    right_monitor = FileMonitor(watched, database)
    right_monitor.start()
    right_monitor.stop()
