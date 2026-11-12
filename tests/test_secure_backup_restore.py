"""Windows DPAPI bilan to'liq zaxira tiklash sinovlari."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from fim_app.storage.database import Database
from fim_app.security.baseline import BaselineIntegrity


pytestmark = pytest.mark.skipif(
    os.name != "nt",
    reason="To'liq himoyalangan zaxira sinovi Windows DPAPI talab qiladi.",
)


def _database(tmp_path):
    database_path = tmp_path / "fim.db"
    key_path = tmp_path / "security.key.dpapi"
    database = Database(database_path, integrity=BaselineIntegrity(key_path))
    database.initialize()
    return database


def test_secure_backup_restore_returns_database_key_and_journal(tmp_path):
    database = _database(tmp_path)
    database.add_event("CREATED", r"C:\FIM-test\bir.txt", details="oldingi holat")
    archive = database.export_secure_backup(tmp_path / "before.fimbackup")
    database.add_event("DELETED", r"C:\FIM-test\ikki.txt", details="keyingi holat")
    assert database.count_events() == 2

    assert archive.read_bytes().startswith(b"FIMENC1" + bytes([0]))
    payload = database.restore_secure_backup_bundle(archive)

    assert payload["format"] == "FIM-SECURE-BACKUP"
    emergency = Path(payload["pre_restore_recovery"])
    assert emergency.is_file()
    assert emergency.suffix == ".fimbackup"
    assert database.verify_secure_backup_bundle(emergency)["format"] == "FIM-SECURE-BACKUP"
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    assert database.count_events() == 1
    assert list(database.iter_events())[0]["details"] == "oldingi holat"
    assert database.integrity._load_existing_key()


def test_tampered_backup_is_rejected_without_changing_database(tmp_path):
    database = _database(tmp_path)
    database.add_event("CREATED", r"C:\FIM-test\bir.txt")
    archive = database.export_secure_backup(tmp_path / "valid.fimbackup")
    database.add_event("MODIFIED", r"C:\FIM-test\bir.txt")
    before_count = database.count_events()

    # AES-GCM autentifikatsiya belgisining bitta baytini o'zgartirish shifrdan ochishni rad etishi kerak.
    tampered = tmp_path / "tampered.fimbackup"
    damaged = bytearray(archive.read_bytes())
    damaged[-1] ^= 0x01
    tampered.write_bytes(damaged)

    with pytest.raises(Exception):
        database.restore_secure_backup_bundle(tampered)

    assert database.count_events() == before_count
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()


def test_restore_rolls_back_if_post_install_validation_fails(tmp_path, monkeypatch):
    database = _database(tmp_path)
    database.add_event("CREATED", r"C:\FIM-test\old.txt")
    archive = database.export_secure_backup(tmp_path / "restore.fimbackup")
    database.add_event("MODIFIED", r"C:\FIM-test\old.txt")
    before_count = database.count_events()

    original_verify = database.verify_baseline_integrity
    calls = {"count": 0}

    def fail_once_after_install():
        calls["count"] += 1
        # Arxivni tekshirish alohida Database obyektida; bu chaqiriq tiklangan
        # restore oldidagi tekshiruv va favqulodda arxiv ichidagi tekshiruvlardan keyin,
        # fayllar o'rnatilgandan keyingi yakuniy tekshiruvni yiqitamiz.
        if calls["count"] == 4:
            return False
        return original_verify()

    monkeypatch.setattr(database, "verify_baseline_integrity", fail_once_after_install)
    with pytest.raises(PermissionError):
        database.restore_secure_backup_bundle(archive)
    monkeypatch.setattr(database, "verify_baseline_integrity", original_verify)

    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    assert database.count_events() == before_count
