"""Windows DPAPI bilan to'liq zaxira tiklash sinovlari."""
from __future__ import annotations

import os
import json
import hashlib
import zipfile
from pathlib import Path

import pytest

from fim_app.storage.database import Database, _encrypt_backup_file, _materialize_backup_zip
from fim_app.security.baseline import BaselineIntegrity
from fim_app.core.exclusions import ExclusionPolicy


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
    database.remote_audit_device_path.write_text("old-device-generation", encoding="utf-8")
    database.remote_audit_cursor_path.write_text("old-cursor", encoding="utf-8")
    payload = database.restore_secure_backup_bundle(archive)
    assert not database.remote_audit_device_path.exists()
    assert not database.remote_audit_cursor_path.exists()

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
    database.remote_audit_device_path.write_text("old-device-generation", encoding="utf-8")
    database.remote_audit_cursor_path.write_text("old-cursor", encoding="utf-8")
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
    assert database.remote_audit_device_path.read_text(encoding="utf-8") == "old-device-generation"
    assert database.remote_audit_cursor_path.read_text(encoding="utf-8") == "old-cursor"


def test_restore_holds_worker_control_lock_for_entire_restore(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from fim_app import background

    database = _database(tmp_path)
    state = {"locked": False, "restore_called": False}

    @contextmanager
    def fake_control_lock():
        assert not state["locked"]
        state["locked"] = True
        try:
            yield
        finally:
            state["locked"] = False

    monkeypatch.setattr(background, "_worker_control_lock", fake_control_lock)
    monkeypatch.setattr(background, "background_worker_status", lambda: (False, None))

    def fake_restore(source):
        assert state["locked"] is True
        state["restore_called"] = True
        return {"source": str(source)}

    monkeypatch.setattr(database, "_restore_secure_backup_bundle_locked", fake_restore)
    result = database.restore_secure_backup_bundle(tmp_path / "archive.fimbackup")

    assert result["source"].endswith("archive.fimbackup")
    assert state["restore_called"] is True
    assert state["locked"] is False


def test_restore_recovers_signed_exclusions_even_if_current_policy_is_wrong(tmp_path):
    database = _database(tmp_path)
    watched = tmp_path / "watched"
    watched.mkdir()
    original_patterns = ("Cache/", "*.tmp")
    policy = ExclusionPolicy(database.exclusions_path, integrity=database.integrity)
    policy.save(original_patterns)
    database.replace_baseline([], root=watched, exclusions=original_patterns)
    database.add_event("CREATED", str(watched / "old.txt"))

    archive = database.export_secure_backup(tmp_path / "with-settings.fimbackup")

    # Joriy sozlama fayli boshqa, lekin o'z kaliti bilan imzolangan siyosatga almashtiriladi.
    policy.save(("Different/",))
    database.add_event("MODIFIED", str(watched / "old.txt"))

    payload = database.restore_secure_backup_bundle(archive)

    restored_policy = ExclusionPolicy(
        database.exclusions_path, integrity=database.integrity
    )
    assert restored_policy.load() == original_patterns
    assert database.verify_baseline_exclusions(original_patterns)
    assert database.count_events() == 1
    assert payload["pre_restore_recovery"] is None


def test_legacy_v1_archive_rebuilds_signed_exclusions_from_baseline(tmp_path):
    database = _database(tmp_path)
    watched = tmp_path / "watched"
    watched.mkdir()
    original_patterns = ("Cache/", "*.tmp")
    policy = ExclusionPolicy(database.exclusions_path, integrity=database.integrity)
    policy.save(original_patterns)
    database.replace_baseline([], root=watched, exclusions=original_patterns)
    database.add_event("CREATED", str(watched / "old.txt"))

    current_archive = database.export_secure_backup(tmp_path / "current-v2.fimbackup")
    opened = _materialize_backup_zip(current_archive, tmp_path / "opened-v2.zip")
    legacy_zip = tmp_path / "legacy-v1.zip"
    with zipfile.ZipFile(opened, "r") as source, zipfile.ZipFile(legacy_zip, "w", compression=zipfile.ZIP_DEFLATED) as target:
        for name in source.namelist():
            if name == "settings/exclusions.json":
                continue
            if name == "manifest.json":
                manifest = json.loads(source.read(name).decode("utf-8"))
                manifest["payload"]["version"] = 1
                manifest["payload"]["files"].pop("settings/exclusions.json")
                manifest["signature"] = database.integrity.sign_payload(manifest["payload"])
                target.writestr(name, json.dumps(manifest, sort_keys=True))
            else:
                target.writestr(name, source.read(name))

    legacy_encrypted = tmp_path / "legacy-v1.fimbackup"
    _encrypt_backup_file(
        legacy_zip,
        legacy_encrypted,
        database.integrity._load_existing_key(),
        database.integrity.key_path.read_bytes(),
    )
    policy.save(("Different/",))

    payload = database.restore_secure_backup_bundle(legacy_encrypted)

    assert payload["version"] == 1
    assert ExclusionPolicy(database.exclusions_path, integrity=database.integrity).load() == original_patterns
    assert database.verify_baseline_exclusions(original_patterns)




@pytest.mark.parametrize(
    "failed_target",
    [
        "security.key.dpapi",
        "fim.db",
        "fim.db.event.guard",
        "exclusions.json",
    ],
)
def test_restore_rolls_back_when_any_protected_file_replacement_fails(
    tmp_path, monkeypatch, failed_target
):
    import fim_app.storage.database as database_module

    database = _database(tmp_path)
    database.add_event("CREATED", r"C:\FIM-test\before.txt")
    archive = database.export_secure_backup(tmp_path / "restore-replace.fimbackup")
    database.add_event("MODIFIED", r"C:\FIM-test\after.txt")
    before_count = database.count_events()

    original_replace = database_module.os.replace
    failure = {"raised": False}

    def fail_one_install(source, destination):
        source_text = str(source)
        if (
            Path(destination).name == failed_target
            and ".fim-restore-" in source_text
            and not failure["raised"]
        ):
            failure["raised"] = True
            raise OSError(f"test: {failed_target} replacement failure")
        return original_replace(source, destination)

    monkeypatch.setattr(database_module.os, "replace", fail_one_install)
    with pytest.raises(OSError, match="replacement failure"):
        database.restore_secure_backup_bundle(archive)

    monkeypatch.setattr(database_module.os, "replace", original_replace)
    assert failure["raised"] is True
    assert database.count_events() == before_count
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    assert database.integrity._load_existing_key()
    assert ExclusionPolicy(database.exclusions_path, integrity=database.integrity).load() == ()


def test_restore_refuses_stale_sqlite_rollback_journal(tmp_path):
    source_database = _database(tmp_path)
    source_database.add_event("CREATED", r"C:\\FIM-test\\source.txt")
    archive = source_database.export_secure_backup(tmp_path / "source.fimbackup")

    target_dir = tmp_path / "restore-target"
    target_dir.mkdir()
    target = Database(
        target_dir / "fim.db",
        integrity=BaselineIntegrity(target_dir / "security.key.dpapi"),
    )
    stale_journal = Path(str(target.database_path) + "-journal")
    stale_journal.write_bytes(b"stale rollback journal")

    with pytest.raises(RuntimeError, match="rollback jurnal"):
        target.restore_secure_backup_bundle(archive)

    assert not target.database_path.exists()
    assert stale_journal.is_file()

def test_incomplete_rollback_preserves_all_snapshots_for_manual_recovery(tmp_path, monkeypatch):
    import fim_app.storage.database as database_module

    database = _database(tmp_path)
    ExclusionPolicy(database.exclusions_path, integrity=database.integrity).save(())
    database.add_event("CREATED", r"C:\\FIM-test\\before.txt")
    archive = database.export_secure_backup(tmp_path / "rollback-failure.fimbackup")
    database.add_event("MODIFIED", r"C:\\FIM-test\\after.txt")
    before_count = database.count_events()

    original_replace = database_module.os.replace
    failures = {"install": False, "rollback": False}

    def inject_install_and_rollback_failures(source, destination):
        source_text = str(source)
        destination_name = Path(destination).name
        if (
            destination_name == "fim.db"
            and ".fim-restore-db-" in source_text
            and not failures["install"]
        ):
            failures["install"] = True
            raise OSError("test: injected database install failure")
        if (
            destination_name == "exclusions.json"
            and source_text.endswith(".rollback.tmp")
            and not failures["rollback"]
        ):
            failures["rollback"] = True
            raise OSError("test: injected exclusions rollback failure")
        return original_replace(source, destination)

    monkeypatch.setattr(database_module.os, "replace", inject_install_and_rollback_failures)
    with pytest.raises(RuntimeError, match="qutqaruv nusxalari saqlandi"):
        database.restore_secure_backup_bundle(archive)

    monkeypatch.setattr(database_module.os, "replace", original_replace)
    assert failures == {"install": True, "rollback": True}

    recovery_dirs = list((tmp_path / "recovery").glob("fim-rollback-failure-*"))
    assert len(recovery_dirs) == 1
    recovery_dir = recovery_dirs[0]
    manifest = json.loads((recovery_dir / "recovery.json").read_text(encoding="utf-8"))
    assert manifest["format"] == "FIM-ROLLBACK-RECOVERY"
    assert len(manifest["files"]) == 7
    assert len(list(recovery_dir.glob("old-*.bin"))) == 4
    for entry in manifest["files"].values():
        if entry["existed_before_restore"]:
            snapshot = recovery_dir / entry["snapshot"]
            assert snapshot.stat().st_size == entry["size"]
            assert hashlib.sha256(snapshot.read_bytes()).hexdigest() == entry["sha256"]

    # Bitta rollback qadami ataylab yiqitilgan bo'lsa ham, qolgan fayllar qaytarilishi kerak.
    assert database.count_events() == before_count
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()

def test_windows_dpapi_key_round_trip_and_tamper_rejection(tmp_path):
    from fim_app.security.baseline import _dpapi

    raw_key = os.urandom(32)
    protected = _dpapi(raw_key, protect=True)
    assert protected != raw_key
    assert _dpapi(protected, protect=False) == raw_key

    damaged = bytearray(protected)
    damaged[-1] ^= 0x01
    with pytest.raises(OSError):
        _dpapi(bytes(damaged), protect=False)


def test_secure_restore_failure_after_publish_restores_all_auxiliary_files(tmp_path, monkeypatch):
    database = _database(tmp_path)
    database_path = database.database_path
    key_path = database.integrity.key_path
    exclusions_path = database.exclusions_path
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    database.add_event("CREATED", str(watched / "before.txt"))
    backup = tmp_path / "publish-rollback.fimbackup"
    database.export_secure_backup(backup)

    database.add_event("MODIFIED", str(watched / "after.txt"))
    database.signature_path.write_bytes(b"legacy-signature-before")
    database.remote_audit_cursor_path.write_bytes(b"cursor-before")
    database.remote_audit_device_path.write_bytes(b"device-before")
    targets = (
        database_path, key_path, database._event_guard_path, exclusions_path,
        database.signature_path, database.remote_audit_cursor_path,
        database.remote_audit_device_path,
    )
    before = {path: path.read_bytes() for path in targets}
    original_secure_acl = database._secure_storage_acl
    injected = {"failed": False}

    def fail_once_after_publish():
        if not injected["failed"]:
            injected["failed"] = True
            raise OSError("injected final ACL failure after publish")
        return original_secure_acl()

    monkeypatch.setattr(database, "_secure_storage_acl", fail_once_after_publish)
    with pytest.raises(OSError, match="final ACL failure"):
        database.restore_secure_backup_bundle(backup)

    assert injected["failed"]
    for path, expected in before.items():
        assert path.read_bytes() == expected
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    with database._connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


def test_secure_restore_rollback_keeps_previously_absent_sidecars_absent(tmp_path, monkeypatch):
    database_path = tmp_path / "app-data" / "fim.db"
    key_path = tmp_path / "app-data" / "security.key.dpapi"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    backup = tmp_path / "absent-sidecars.fimbackup"
    database.export_secure_backup(backup)

    # These optional files are deliberately absent before the restore transaction.
    optional_targets = (
        database.signature_path,
        database.remote_audit_cursor_path,
        database.remote_audit_device_path,
    )
    assert all(not path.exists() for path in optional_targets)
    original_secure_acl = database._secure_storage_acl
    injected = {"failed": False}

    def fail_once_after_publish():
        if not injected["failed"]:
            injected["failed"] = True
            raise OSError("injected ACL failure for absent-sidecar rollback")
        return original_secure_acl()

    monkeypatch.setattr(database, "_secure_storage_acl", fail_once_after_publish)
    with pytest.raises(OSError, match="absent-sidecar rollback"):
        database.restore_secure_backup_bundle(backup)

    assert injected["failed"]
    assert all(not path.exists() for path in optional_targets)
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()



def test_secure_restore_failure_after_publish_restores_all_auxiliary_files(tmp_path, monkeypatch):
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
    backup = tmp_path / "publish-rollback.fimbackup"
    database.export_secure_backup(backup)

    database.add_event("MODIFIED", str(watched / "after.txt"))
    database.signature_path.write_bytes(b"legacy-signature-before")
    database.remote_audit_cursor_path.write_bytes(b"cursor-before")
    database.remote_audit_device_path.write_bytes(b"device-before")
    targets = (
        database_path, key_path, database._event_guard_path, exclusions_path,
        database.signature_path, database.remote_audit_cursor_path,
        database.remote_audit_device_path,
    )
    before = {path: path.read_bytes() for path in targets}
    original_secure_acl = database._secure_storage_acl
    injected = {"failed": False}

    def fail_once_after_publish():
        if not injected["failed"]:
            injected["failed"] = True
            raise OSError("injected final ACL failure after publish")
        return original_secure_acl()

    monkeypatch.setattr(database, "_secure_storage_acl", fail_once_after_publish)
    with pytest.raises(OSError, match="final ACL failure"):
        database.restore_secure_backup_bundle(backup)

    assert injected["failed"]
    for path, expected in before.items():
        assert path.read_bytes() == expected
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    with database._connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


def test_secure_restore_rollback_keeps_previously_absent_sidecars_absent(tmp_path, monkeypatch):
    database_path = tmp_path / "app-data" / "fim.db"
    key_path = tmp_path / "app-data" / "security.key.dpapi"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    backup = tmp_path / "absent-sidecars.fimbackup"
    database.export_secure_backup(backup)

    # These optional files are deliberately absent before the restore transaction.
    optional_targets = (
        database.signature_path,
        database.remote_audit_cursor_path,
        database.remote_audit_device_path,
    )
    assert all(not path.exists() for path in optional_targets)
    original_secure_acl = database._secure_storage_acl
    injected = {"failed": False}

    def fail_once_after_publish():
        if not injected["failed"]:
            injected["failed"] = True
            raise OSError("injected ACL failure for absent-sidecar rollback")
        return original_secure_acl()

    monkeypatch.setattr(database, "_secure_storage_acl", fail_once_after_publish)
    with pytest.raises(OSError, match="absent-sidecar rollback"):
        database.restore_secure_backup_bundle(backup)

    assert injected["failed"]
    assert all(not path.exists() for path in optional_targets)
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()

