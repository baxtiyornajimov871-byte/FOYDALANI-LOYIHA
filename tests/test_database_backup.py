import hashlib
import json
import os
import zipfile
from pathlib import Path

import pytest

from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database, _materialize_backup_zip


@pytest.mark.skipif(os.name != "nt", reason="Secure backup bundle requires Windows DPAPI")
def test_secure_backup_contains_signed_database_key_and_event_guard(tmp_path) -> None:
    app_data = tmp_path / "app-data"
    database_path = app_data / "fim.db"
    key_path = app_data / "security.key.dpapi"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()

    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    database.add_event("CREATED", str(watched / "sample.txt"))

    destination = tmp_path / "external" / "FIM-backup.fimbackup"
    result = database.export_secure_backup(destination)
    assert result == destination
    assert destination.is_file()
    verified = database.verify_secure_backup_bundle(destination)
    assert verified["format"] == "FIM-SECURE-BACKUP"
    assert verified["original_database_path"] == str(database_path)

    # Tashqi arxiv AES-GCM bilan shifrlangan; tekshiruv uchun faqat vaqtinchalik himoyalangan ZIP ochiladi.
    plain_archive = _materialize_backup_zip(destination, tmp_path / "opened-backup.zip")
    with zipfile.ZipFile(plain_archive, "r") as archive:
        names = set(archive.namelist())
        assert "database/fim.db" in names
        assert "security/security.key.dpapi" in names
        assert "integrity/fim.db.event.guard" in names
        assert "settings/exclusions.json" in names
        manifest = json.loads(archive.read("manifest.json").decode("utf-8"))

        payload = manifest["payload"]
        assert payload["version"] == 2
        assert payload["original_database_path"] == str(database_path)
        assert payload["original_key_path"] == str(key_path)
        assert payload["key_protection"].startswith("Windows DPAPI")
        assert database.integrity.verify_payload(payload, manifest["signature"])

        for name, expected_digest in payload["files"].items():
            assert hashlib.sha256(archive.read(name)).hexdigest() == expected_digest

    # Tekshiruv arxivdagi DPAPI kalitiga tayanadi, joriy kalit fayliga emas.
    key_path.unlink()
    assert database.verify_secure_backup_bundle(destination)["format"] == "FIM-SECURE-BACKUP"



@pytest.mark.skipif(os.name != "nt", reason="Secure backup bundle requires Windows DPAPI")
def test_secure_backup_verifier_rejects_changed_archive_payload(tmp_path) -> None:
    database_path = tmp_path / "app-data" / "fim.db"
    key_path = tmp_path / "app-data" / "security.key.dpapi"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()
    destination = tmp_path / "valid.fimbackup"
    database.export_secure_backup(destination)

    tampered = tmp_path / "tampered.fimbackup"
    damaged = bytearray(destination.read_bytes())
    damaged[-1] ^= 0x01
    tampered.write_bytes(damaged)

    with pytest.raises(PermissionError):
        database.verify_secure_backup_bundle(tampered)



@pytest.mark.skipif(os.name != "nt", reason="Secure restore requires Windows DPAPI and worker mutex")
def test_secure_restore_restores_database_key_guard_and_exclusions(tmp_path):
    app_data = tmp_path / "app-data"
    database_path = app_data / "fim.db"
    key_path = app_data / "security.key.dpapi"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()

    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    database.add_event("CREATED", str(watched / "before-restore.txt"))
    original_key = key_path.read_bytes()

    backup = tmp_path / "secure-restore.fimbackup"
    database.export_secure_backup(backup)
    # Legacy signature and remote cursors are tied to the previous DB history.
    database.signature_path.write_text("legacy-signature", encoding="utf-8")
    database.remote_audit_cursor_path.write_bytes(b"old-cursor")
    database.remote_audit_device_path.write_bytes(b"old-device")

    database.add_event("DELETED", str(watched / "after-backup.txt"))
    database.replace_baseline([], root=watched)
    assert database.verify_event_integrity()
    assert key_path.read_bytes() == original_key

    result = database.restore_secure_backup_bundle(backup)

    assert result
    assert key_path.read_bytes() == original_key
    assert database._event_guard_path.is_file()
    assert not database.signature_path.exists()
    assert not database.remote_audit_cursor_path.exists()
    assert not database.remote_audit_device_path.exists()
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    with database._connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1



@pytest.mark.skipif(os.name != "nt", reason="Secure restore rollback requires Windows DPAPI")
def test_secure_restore_failure_rolls_back_database_key_guard_and_settings(tmp_path, monkeypatch):
    import fim_app.storage.database as database_module

    app_data = tmp_path / "app-data"
    database_path = app_data / "fim.db"
    key_path = app_data / "security.key.dpapi"
    exclusions_path = app_data / "exclusions.json"
    database = Database(
        database_path,
        BaselineIntegrity(key_path),
        exclusions_path=exclusions_path,
    )
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    database.add_event("CREATED", str(watched / "before.txt"))

    backup = tmp_path / "rollback-source.fimbackup"
    database.export_secure_backup(backup)

    database.add_event("MODIFIED", str(watched / "after.txt"))
    old_files = {
        database_path: database_path.read_bytes(),
        key_path: key_path.read_bytes(),
        database._event_guard_path: database._event_guard_path.read_bytes(),
        exclusions_path: exclusions_path.read_bytes(),
    }
    original_replace = database_module.os.replace
    injected = {"done": False}

    def fail_database_install(source, destination):
        source_path = Path(source)
        destination_path = Path(destination)
        if (
            not injected["done"]
            and destination_path == database_path
            and source_path.name == "fim.db"
            and ".fim-restore-db-" in str(source_path)
        ):
            injected["done"] = True
            raise OSError("injected database publish failure")
        return original_replace(source, destination)

    monkeypatch.setattr(database_module.os, "replace", fail_database_install)
    with pytest.raises(OSError, match="injected database publish failure"):
        database.restore_secure_backup_bundle(backup)

    assert injected["done"]
    for protected_path, expected_bytes in old_files.items():
        assert protected_path.read_bytes() == expected_bytes
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    with database._connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2
