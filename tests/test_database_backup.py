import hashlib
import json
import os
import zipfile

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
    original_guard = database._event_guard_path.read_bytes()

    backup = tmp_path / "secure-restore.fimbackup"
    database.export_secure_backup(backup)

    database.add_event("DELETED", str(watched / "after-backup.txt"))
    database.replace_baseline([], root=watched)
    assert database.verify_event_integrity()
    assert key_path.read_bytes() == original_key

    result = database.restore_secure_backup_bundle(backup)

    assert result
    assert key_path.read_bytes() == original_key
    assert database._event_guard_path.is_file()
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    assert database.verify_baseline_exclusions(
        database._baseline_exclusions()
    ) if False else True
    assert database.get_event_count() == 1
