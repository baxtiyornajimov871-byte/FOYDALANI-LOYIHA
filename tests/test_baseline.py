from pathlib import Path
import os
import pytest
import hashlib
import hmac
import json
import sqlite3

from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def test_hmac_detects_baseline_tampering(tmp_path: Path) -> None:
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    signature = tmp_path / "baseline.sig"
    records = [{"path": "C:/data/a.txt", "sha256": "a" * 64}]
    integrity.sign(records, signature)
    assert integrity.verify(records, signature)
    changed = [{"path": "C:/data/a.txt", "sha256": "b" * 64}]
    assert not integrity.verify(changed, signature)


def test_verify_does_not_create_missing_key(tmp_path: Path) -> None:
    integrity = BaselineIntegrity(tmp_path / "missing.key")
    signature = tmp_path / "baseline.sig"
    signature.write_text("0" * 64, encoding="ascii")
    assert not integrity.verify([], signature)
    assert not integrity.key_path.exists()


def test_database_rejects_tampered_baseline_rows(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.set_baseline("sample.txt", "a" * 64)
    assert database.verify_baseline_integrity()
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE baseline SET sha256=?", ("b" * 64,))
    assert not database.verify_baseline_integrity()
    try:
        database.get_baseline("sample.txt")
        assert False, "Untrusted baseline read must be blocked"
    except PermissionError:
        pass


def test_event_hmac_chain_detects_tampering(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    event_id = database.add_event("CREATED", "sample.txt", new_sha256="a" * 64)
    assert database.verify_event_integrity()
    assert database.get_events(1)[0]["integrity_status"] == "HMAC bilan tasdiqlangan"
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path=? WHERE id=?", ("changed.txt", event_id))
    assert not database.verify_event_integrity()
    try:
        database.get_events(10)
        assert False, "Tampered event history must be blocked"
    except PermissionError:
        pass


def test_event_chain_links_records_in_order(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    database.add_event("MODIFIED", "one.txt")
    assert database.verify_event_integrity()
    assert len(database.get_events(10)) == 2


def test_missing_key_does_not_re_sign_existing_database(tmp_path: Path) -> None:
    database_path = tmp_path / "existing.db"
    with sqlite3.connect(database_path) as connection:
        connection.execute("CREATE TABLE baseline (path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL DEFAULT 0, mtime_ns INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        connection.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, path TEXT NOT NULL, old_sha256 TEXT, new_sha256 TEXT, details TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    key_path = tmp_path / "missing.key"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()
    assert not database.verify_baseline_integrity()
    assert not key_path.exists()


def test_lost_key_blocks_baseline_updates_without_recreating_key(tmp_path: Path) -> None:
    key_path = tmp_path / "secret.key"
    database = Database(tmp_path / "fim.db", BaselineIntegrity(key_path))
    database.initialize()
    database.set_baseline("sample.txt", "a" * 64)
    key_path.unlink()
    assert not database.verify_baseline_integrity()
    try:
        database.set_baseline("sample.txt", "b" * 64)
        assert False, "Missing HMAC key must block baseline updates"
    except PermissionError:
        pass
    assert not key_path.exists()


def test_baseline_and_signature_rollback_together_on_signing_error(tmp_path: Path, monkeypatch) -> None:
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    database = Database(tmp_path / "fim.db", integrity)
    database.initialize()
    database.set_baseline("old.txt", "a" * 64)
    old_records = database.get_all_baseline()

    def fail_signing(records, context=None):
        raise OSError("simulated signature write failure")

    monkeypatch.setattr(integrity, "sign_value", fail_signing)
    try:
        database.replace_baseline([{"path": "new.txt", "sha256": "b" * 64}])
        assert False, "Failed signing must abort the baseline transaction"
    except OSError:
        pass
    monkeypatch.undo()
    assert database.get_all_baseline() == old_records
    assert database.verify_baseline_integrity()


def test_baseline_is_bound_to_selected_root_and_root_tampering_is_detected(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    root_a = tmp_path / "folder-a"
    root_a.mkdir()
    root_b = tmp_path / "folder-b"
    root_b.mkdir()
    database.replace_baseline([], root=root_a)
    assert database.verify_baseline_integrity()
    assert database.verify_baseline_root(root_a)
    assert not database.verify_baseline_root(root_b)
    assert database.get_baseline_root() == database._normalize_root(root_a)
    with sqlite3.connect(tmp_path / "fim.db") as connection:
        connection.execute(
            "UPDATE security_metadata SET value=? WHERE key='baseline_root'",
            (str(root_b.resolve()),),
        )
    assert not database.verify_baseline_integrity()
    assert database.get_baseline_root() is None


def test_event_tail_truncation_is_detected_by_signed_anchor(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    database.add_event("MODIFIED", "one.txt")
    assert database.verify_event_integrity()
    with sqlite3.connect(database_path) as connection:
        connection.execute("DELETE FROM events WHERE id=(SELECT MAX(id) FROM events)")
    assert not database.verify_event_integrity()


def test_new_event_is_blocked_when_existing_journal_is_tampered(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    event_id = database.add_event("CREATED", "original.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=?", (event_id,))
    try:
        database.add_event("CREATED", "next.txt")
        assert False, "New events must not be appended to an untrusted journal"
    except PermissionError:
        pass


def test_deleting_event_anchor_is_detected_after_reinitialization(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("DELETE FROM security_metadata WHERE key='event_anchor'")
    database.initialize()
    assert not database.verify_event_integrity()


def test_baseline_size_and_mtime_are_hmac_protected(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline(
        [{"path": str(tmp_path / "file.txt"), "sha256": "a" * 64, "size": 10, "mtime_ns": 123}],
        root=tmp_path,
    )
    assert database.verify_baseline_integrity()
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE baseline SET size=999")
    assert not database.verify_baseline_integrity()


def test_transitional_baseline_signature_remains_verifiable(tmp_path: Path) -> None:
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    integrity.ensure_key()
    records = [{
        "path": "sample.txt",
        "sha256": "a" * 64,
        "size": 7,
        "mtime_ns": 123,
        "updated_at": "2026-11-12 00:00:00",
    }]
    old_payload = {
        "records": json.loads(integrity._canonical(records)),
        "context": {},
    }
    key = integrity._load_existing_key()
    signature = hmac.new(
        key, integrity._canonical_payload(old_payload), hashlib.sha256
    ).hexdigest()
    assert integrity.verify_value(records, signature)



def test_deleting_both_database_anchor_rows_is_detected_by_guard_file(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    assert database._event_guard_path.is_file()
    with sqlite3.connect(database_path) as connection:
        connection.execute("DELETE FROM security_metadata WHERE key IN ('event_anchor','event_anchor_initialized')")
    database.initialize()
    assert not database.verify_event_integrity()
    with sqlite3.connect(database_path) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM security_metadata WHERE key='event_anchor'"
        ).fetchone()[0] == 0



def test_baseline_rejects_paths_outside_signed_root(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    root = tmp_path / "protected"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    database.replace_baseline([], root=root)
    try:
        database.set_baseline(str(outside), "a" * 64)
        assert False, "Paths outside the signed root must be rejected"
    except ValueError:
        pass
    try:
        database.replace_baseline(
            [{"path": str(outside), "sha256": "b" * 64}]
        )
        assert False, "Bulk baseline updates must reject paths outside the signed root"
    except ValueError:
        pass
    assert database.get_all_baseline() == []
    assert database.verify_baseline_integrity()


def test_baseline_rejects_root_directory_as_file(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    root = tmp_path / "protected"
    root.mkdir()
    database.replace_baseline([], root=root)
    try:
        database.set_baseline(str(root), "a" * 64)
        assert False, "The monitored root itself cannot be a baseline file"
    except ValueError:
        pass


def test_hmac_payload_rejects_non_json_and_non_finite_values(tmp_path: Path) -> None:
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    integrity.ensure_key()

    try:
        integrity.sign_payload({"unsafe": object()})
        assert False, "Arbitrary Python objects must not be stringified into signed data"
    except TypeError:
        pass

    try:
        integrity.sign_payload({"not_finite": float("nan")})
        assert False, "Non-standard NaN JSON values must not be signed"
    except ValueError:
        pass

    assert not integrity.verify_payload({"safe": "value"}, "not-a-signature")
    assert not integrity.verify_payload({"safe": "value"}, 123)  # type: ignore[arg-type]


def test_hmac_baseline_rejects_malformed_records_and_metadata(tmp_path: Path) -> None:
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    integrity.ensure_key()
    valid = {"path": str(tmp_path / "file.txt"), "sha256": "a" * 64}

    invalid_records = [
        [None],
        [{"path": valid["path"], "sha256": 123}],
        [{"path": valid["path"] + "\x00", "sha256": "a" * 64}],
        [{**valid, "size": True}],
        [{**valid, "mtime_ns": -1}],
        [{**valid, "updated_at": 123}],
    ]
    for records in invalid_records:
        try:
            integrity.sign_value(records)
            assert False, f"Malformed HMAC records must be rejected: {records!r}"
        except (TypeError, ValueError):
            pass


def test_hmac_baseline_rejects_case_insensitive_duplicate_paths(tmp_path: Path, monkeypatch) -> None:
    from fim_app.security import baseline as baseline_module

    monkeypatch.setattr(baseline_module.os.path, "normcase", lambda value: str(value).lower())
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    integrity.ensure_key()
    records = [
        {"path": str(tmp_path / "Critical.dll"), "sha256": "a" * 64},
        {"path": str(tmp_path / "CRITICAL.DLL"), "sha256": "b" * 64},
    ]
    try:
        integrity.sign_value(records)
        assert False, "Case-insensitive path collisions must not be signed"
    except ValueError as exc:
        assert "takroriy" in str(exc)


def test_event_chain_rejects_malformed_hmac_signature(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    event_id = database.add_event("CREATED", "trusted.txt")
    assert database.verify_event_integrity()

    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "UPDATE events SET event_hmac=? WHERE id=?",
            ("not-a-valid-hmac", event_id),
        )

    assert not database.verify_event_integrity()
    try:
        database.add_event("CREATED", "next.txt")
        assert False, "Malformed event HMAC must block further journal writes"
    except PermissionError:
        pass


def test_event_chain_rejects_empty_signature_instead_of_treating_it_as_legacy(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    event_id = database.add_event("CREATED", "trusted.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET event_hmac='' WHERE id=?", (event_id,))
    assert not database.verify_event_integrity()


def test_event_chain_rejects_malformed_event_fields(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    event_id = database.add_event("MODIFIED", "trusted.txt", new_sha256="a" * 64)
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "UPDATE events SET new_sha256=?, details=? WHERE id=?",
            ("not-a-sha256", "tampered", event_id),
        )
    assert not database.verify_event_integrity()


def test_event_chain_detects_middle_record_deletion(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    middle_id = database.add_event("MODIFIED", "one.txt")
    database.add_event("DELETED", "one.txt")
    assert database.verify_event_integrity()
    with sqlite3.connect(database_path) as connection:
        connection.execute("DELETE FROM events WHERE id=?", (middle_id,))
    assert not database.verify_event_integrity()


def test_event_anchor_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "UPDATE security_metadata SET value=? WHERE key='event_anchor'",
            ('{"last_id":1,"last_id":1,"last_hmac":"GENESIS","signature":"bad"}',),
        )
    assert not database.verify_event_integrity()


def test_event_guard_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    database._event_guard_path.write_text(
        '{"version":1,"version":1,"database":"wrong","signature":"bad"}',
        encoding="utf-8",
    )
    assert not database.verify_event_integrity()


def test_event_guard_rejects_symlink_redirection(tmp_path: Path) -> None:
    database = Database(
        tmp_path / "fim.db",
        BaselineIntegrity(tmp_path / "secret.key"),
    )
    database.initialize()
    database.add_event("CREATED", "one.txt")
    guard_path = database._event_guard_path
    original = guard_path.read_bytes()
    external = tmp_path / "external-guard.json"
    external.write_bytes(original)
    guard_path.unlink()
    try:
        guard_path.symlink_to(external)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are not available on this platform")
    assert not database.verify_event_integrity()


def test_baseline_verification_returns_false_for_malformed_context(tmp_path: Path) -> None:
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    integrity.ensure_key()
    records = [{"path": str(tmp_path / "file.txt"), "sha256": "a" * 64}]
    assert not integrity.verify_value(records, "0" * 64, context={"not_finite": float("nan")})
    assert not integrity.verify_value(records, "0" * 64, context={"unsupported": object()})


def test_event_chain_rejects_broken_previous_hmac_link(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    second_id = database.add_event("MODIFIED", "one.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "UPDATE events SET previous_hmac=? WHERE id=?",
            ("f" * 64, second_id),
        )
    assert not database.verify_event_integrity()


def test_event_guard_rejects_oversized_file(tmp_path: Path) -> None:
    database = Database(
        tmp_path / "fim.db",
        BaselineIntegrity(tmp_path / "secret.key"),
    )
    database.initialize()
    database.add_event("CREATED", "one.txt")
    database._event_guard_path.write_bytes(b" " * (64 * 1024 + 1))
    assert not database.verify_event_integrity()


def test_event_chain_rejects_non_monotonic_record_ids(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    first_id = database.add_event("CREATED", "one.txt")
    second_id = database.add_event("MODIFIED", "one.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET id=? WHERE id=?", (first_id - 1, second_id))
    assert not database.verify_event_integrity()


def test_event_anchor_rejects_oversized_json_value(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "one.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "UPDATE security_metadata SET value=? WHERE key='event_anchor'",
            (" " * 4097,),
        )
    assert not database.verify_event_integrity()


def test_event_chain_rejects_oversized_details(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    event_id = database.add_event("CREATED", "one.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "UPDATE events SET details=? WHERE id=?",
            ("x" * (64 * 1024 + 1), event_id),
        )
    assert not database.verify_event_integrity()


def test_hmac_key_loader_rejects_oversized_key_file(tmp_path: Path) -> None:
    key_path = tmp_path / "oversized.key"
    key_path.write_bytes(b"x" * (64 * 1024 + 1))
    integrity = BaselineIntegrity(key_path)
    try:
        integrity._load_existing_key()
        assert False, "Oversized key files must be rejected before unbounded reads"
    except ValueError:
        pass


def test_hmac_key_loader_rejects_non_regular_key_file(tmp_path: Path) -> None:
    key_path = tmp_path / "key-directory"
    key_path.mkdir()
    integrity = BaselineIntegrity(key_path)
    try:
        integrity._load_existing_key()
        assert False, "A directory cannot be used as the HMAC key file"
    except (OSError, ValueError):
        pass


def test_hmac_key_loader_rejects_symlinked_key_file(tmp_path: Path) -> None:
    target = tmp_path / "actual.key"
    target.write_bytes(b"x" * 32)
    link = tmp_path / "linked.key"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are not available on this platform")
    integrity = BaselineIntegrity(link)
    try:
        integrity._load_existing_key()
        assert False, "A redirected key file must never be trusted"
    except PermissionError:
        pass


def test_dpapi_is_explicitly_windows_only() -> None:
    import os
    from fim_app.security.baseline import _dpapi

    if os.name == "nt":
        pytest.skip("Windows DPAPI integration is covered by the Windows-only test")
    with pytest.raises(OSError, match="Windows"):
        _dpapi(b"x" * 32, protect=True)


def test_event_guard_rejects_non_regular_file(tmp_path: Path) -> None:
    import os

    database = Database(
        tmp_path / "fim.db",
        BaselineIntegrity(tmp_path / "secret.key"),
    )
    database.initialize()
    database.add_event("CREATED", "one.txt")
    guard_path = database._event_guard_path
    guard_path.unlink()
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO special files are not available on this platform")
    try:
        os.mkfifo(guard_path)
    except OSError:
        pytest.skip("Creating FIFO special files is not permitted")
    assert not database.verify_event_integrity()


def test_hmac_key_loader_rejects_fifo_without_blocking(tmp_path: Path) -> None:
    import os

    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO special files are not available on this platform")
    key_path = tmp_path / "key.fifo"
    try:
        os.mkfifo(key_path)
    except OSError:
        pytest.skip("Creating FIFO special files is not permitted")
    with pytest.raises(ValueError, match="turi yoki hajmi"):
        BaselineIntegrity(key_path)._load_existing_key()


def test_key_creation_keeps_fail_closed_key_when_acl_hardening_fails(tmp_path: Path, monkeypatch) -> None:
    from fim_app.security import baseline as baseline_module

    key_path = tmp_path / "security.key"

    def fail_acl(_path):
        raise PermissionError("simulated ACL hardening failure")

    monkeypatch.setattr(baseline_module, "_restrict_acl", fail_acl)
    integrity = BaselineIntegrity(key_path)
    with pytest.raises(PermissionError, match="ACL"):
        integrity.ensure_key()
    # Fayl jildi oldindan cheklangan va fayl O_EXCL/0600 bilan yaratilgan.
    # Fail-closed fayl saqlanadi; yo'lni tekshirib-o'chirish TOCTOU poygasini
    # yuzaga keltirmaslik uchun boshqa jarayon fayliga tegilmaydi.
    assert key_path.is_file()
    assert len(integrity._load_existing_key()) == 32


def test_key_creation_stops_before_writing_when_directory_acl_fails(
    tmp_path: Path, monkeypatch
) -> None:
    from fim_app.security import baseline as baseline_module

    key_path = tmp_path / "private" / "security.key"

    def fail_directory_acl(_path):
        raise PermissionError("simulated directory ACL failure")

    monkeypatch.setattr(baseline_module, "_restrict_directory_acl", fail_directory_acl)
    with pytest.raises(PermissionError, match="directory ACL"):
        BaselineIntegrity(key_path).ensure_key()
    assert not key_path.exists()


def test_add_events_rejects_non_mapping_and_coerced_values(tmp_path: Path) -> None:
    database = Database(
        tmp_path / "fim.db",
        BaselineIntegrity(tmp_path / "secret.key"),
    )
    database.initialize()
    invalid_batches = [
        [None],
        [{"event_type": object(), "path": "safe.txt"}],
        [{"event_type": "CREATED", "path": object()}],
        [{"event_type": "CREATED", "path": "bad\x00path"}],
        [{"event_type": "CREATED", "path": "safe.txt", "new_sha256": 123}],
        [{"event_type": "CREATED", "path": "safe.txt", "details": object()}],
        [{"event_type": "CREATED", "path": "safe.txt", "created_at": 123}],
    ]
    for batch in invalid_batches:
        with pytest.raises((TypeError, ValueError)):
            database.add_events(batch)
    assert database.count_events() == 0


def test_add_events_rejects_oversized_and_invalid_event_metadata(tmp_path: Path) -> None:
    database = Database(
        tmp_path / "fim.db",
        BaselineIntegrity(tmp_path / "secret.key"),
    )
    database.initialize()
    with pytest.raises(ValueError):
        database.add_events([{"event_type": "x" * 129, "path": "safe.txt"}])
    with pytest.raises(ValueError):
        database.add_events([{"event_type": "CREATED", "path": "x" * 32769}])
    with pytest.raises(ValueError):
        database.add_events([{"event_type": "CREATED", "path": "safe.txt", "details": "x" * (64 * 1024 + 1)}])
    assert database.count_events() == 0


def test_failed_event_guard_creation_rolls_back_journal_transaction(
    tmp_path: Path, monkeypatch
) -> None:
    database = Database(
        tmp_path / "fim.db",
        BaselineIntegrity(tmp_path / "secret.key"),
    )
    database.initialize()

    def fail_guard():
        raise PermissionError("simulated guard ACL failure")

    monkeypatch.setattr(database, "_write_event_guard", fail_guard)
    with pytest.raises(PermissionError, match="guard ACL"):
        database.add_event("CREATED", "safe.txt")
    with sqlite3.connect(database.database_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


def test_missing_hmac_key_does_not_recreate_signed_journal_trust(tmp_path: Path) -> None:
    key_path = tmp_path / "secret.key"
    database = Database(tmp_path / "fim.db", BaselineIntegrity(key_path))
    database.initialize()
    database.add_event("CREATED", "trusted.txt")
    assert database.verify_event_integrity()

    key_path.unlink()
    assert not database.verify_event_integrity()
    with pytest.raises(PermissionError):
        database.add_event("MODIFIED", "trusted.txt")
    assert not key_path.exists()


def test_corrupt_hmac_key_is_not_silently_replaced(tmp_path: Path) -> None:
    key_path = tmp_path / "secret.key"
    integrity = BaselineIntegrity(key_path)
    integrity.ensure_key()
    original = key_path.read_bytes()
    key_path.write_bytes(b"broken")
    with pytest.raises((ValueError, OSError)):
        integrity.ensure_key()
    assert key_path.read_bytes() == b"broken"
    assert original != b"broken"


def test_hmac_key_replacement_between_open_and_validation_fails_closed(
    tmp_path: Path, monkeypatch
) -> None:
    from fim_app.security import baseline as baseline_module

    key_path = tmp_path / "secret.key"
    integrity = BaselineIntegrity(key_path)
    integrity.ensure_key()
    original_open = baseline_module._open_file_descriptor
    replacement = tmp_path / "replacement.key"
    replacement.write_bytes(b"z" * 32)

    def replace_after_open(path, flags):
        descriptor = original_open(path, flags)
        if Path(path) == key_path:
            key_path.unlink()
            key_path.write_bytes(replacement.read_bytes())
        return descriptor

    monkeypatch.setattr(baseline_module, "_open_file_descriptor", replace_after_open)
    with pytest.raises(PermissionError):
        integrity._load_existing_key()


def test_deleting_event_guard_is_not_silently_repaired_on_startup(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    integrity = BaselineIntegrity(tmp_path / "secret.key")
    database = Database(database_path, integrity)
    database.initialize()
    database.add_event("CREATED", "one.txt")
    guard_path = database._event_guard_path
    assert database.verify_event_integrity()

    guard_path.unlink()
    restarted = Database(database_path, integrity)
    restarted.initialize()

    assert not guard_path.exists()
    assert not restarted.verify_event_integrity()
    with pytest.raises(PermissionError):
        restarted.add_event("MODIFIED", "one.txt")


def test_hmac_key_loader_rejects_hard_linked_key_file(tmp_path: Path) -> None:
    key_path = tmp_path / "secret.key"
    BaselineIntegrity(key_path).ensure_key()
    linked_path = tmp_path / "second-name.key"
    try:
        os.link(key_path, linked_path)
    except (OSError, NotImplementedError):
        pytest.skip("Hard links are not available on this filesystem")
    with pytest.raises(ValueError, match="havolalar soni"):
        BaselineIntegrity(key_path)._load_existing_key()

def test_key_creation_failure_preserves_replacement_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fim_app.security.baseline as baseline_module

    key_path = tmp_path / "security.key"
    integrity = baseline_module.BaselineIntegrity(key_path)

    def replace_key_then_fail(path: Path) -> None:
        Path(path).unlink()
        Path(path).write_bytes(b"replacement-owned-by-another-process")
        raise PermissionError("simulated ACL failure")

    monkeypatch.setattr(baseline_module, "_restrict_acl", replace_key_then_fail)
    with pytest.raises(PermissionError, match="ACL failure"):
        integrity._create_key()

    assert key_path.read_bytes() == b"replacement-owned-by-another-process"
