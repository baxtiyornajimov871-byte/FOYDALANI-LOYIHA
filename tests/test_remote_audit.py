from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from fim_app.security.baseline import BaselineIntegrity
from fim_app.security.remote_audit import RemoteAuditForwarder
from fim_app.storage.database import Database


class _Response:
    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size=-1):
        return self.body[:size]


class _Opener:
    def __init__(self, response):
        self.response = response
        self.request = None
        self.timeout = None

    def open(self, request, timeout):
        self.request = request
        self.timeout = timeout
        return self.response


def _database(tmp_path):
    db = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "security.key"))
    db.initialize()
    db.add_event("CREATED", str(tmp_path / "sample.txt"), new_sha256="a" * 64)
    return db


def test_remote_audit_posts_signed_batch_and_persists_cursor(tmp_path, monkeypatch):
    db = _database(tmp_path)
    token = "t" * 48
    opener = _Opener(_Response(b'{"accepted_through":1}'))
    forwarder = RemoteAuditForwarder(db, "https://collector.example/api/audit", token)
    monkeypatch.setattr(forwarder, "_opener", opener)

    result = forwarder.sync_once()

    assert result == {"sent": 1, "last_event_id": 1, "status": "delivered"}
    assert opener.timeout <= 10
    body = opener.request.data
    headers = {key.lower(): value for key, value in opener.request.header_items()}
    assert headers["authorization"] == "Bearer " + token
    assert headers["idempotency-key"] == "fim-1-1"
    expected = hmac.new(token.encode(), body, hashlib.sha256).hexdigest()
    assert headers["x-fim-signature"] == "sha256=" + expected
    payload = json.loads(body)
    assert payload["schema"] == "fim.remote-audit.v1"
    assert payload["events"][0]["event_hmac"]
    assert forwarder._read_cursor()[0] == 1
    assert forwarder.sync_once()["status"] == "up-to-date"


def test_remote_audit_does_not_advance_cursor_without_exact_ack(tmp_path, monkeypatch):
    db = _database(tmp_path)
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    monkeypatch.setattr(forwarder, "_opener", _Opener(_Response(b'{"accepted_through":0}')))
    with pytest.raises(OSError, match="oxirgi ID"):
        forwarder.sync_once()
    assert not db.remote_audit_cursor_path.exists()


def test_remote_audit_rejects_http_and_short_token(tmp_path):
    db = _database(tmp_path)
    with pytest.raises(ValueError, match="HTTPS"):
        RemoteAuditForwarder(db, "http://collector.example/audit", "x" * 40)
    with pytest.raises(ValueError, match="32"):
        RemoteAuditForwarder(db, "https://collector.example/audit", "short")
    with pytest.raises(ValueError, match="query"):
        RemoteAuditForwarder(db, "https://collector.example/audit?token=secret", "x" * 40)
    with pytest.raises(ValueError, match="HTTPS endpoint"):
        RemoteAuditForwarder(db, "https://collector.example:99999/audit", "x" * 40)


def test_remote_audit_rejects_tampered_cursor(tmp_path):
    db = _database(tmp_path)
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    forwarder._write_cursor(1, "a" * 64)
    document = json.loads(db.remote_audit_cursor_path.read_text(encoding="utf-8"))
    document["last_event_id"] = 2
    db.remote_audit_cursor_path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(PermissionError, match="HMAC"):
        forwarder._read_cursor()


def test_remote_audit_configuration_requires_both_environment_values(tmp_path, monkeypatch):
    db = _database(tmp_path)
    monkeypatch.setenv("FIM_REMOTE_AUDIT_URL", "https://collector.example/audit")
    monkeypatch.delenv("FIM_REMOTE_AUDIT_TOKEN", raising=False)
    with pytest.raises(ValueError, match="ikkalasi"):
        RemoteAuditForwarder.from_environment(db)


def test_remote_cursor_ahead_of_restored_database_fails_closed(tmp_path):
    db = _database(tmp_path)
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    forwarder._write_cursor(2, "b" * 64)
    with pytest.raises(PermissionError, match="zanjiriga mos emas"):
        forwarder._read_cursor()


def test_remote_batch_reader_rejects_tampered_local_event_chain(tmp_path):
    db = _database(tmp_path)
    with db._connect() as connection:
        connection.execute("UPDATE events SET details='forged' WHERE id=1")
    with pytest.raises(PermissionError, match="yaxlitligi"):
        db.iter_events_after(0, limit=10)


def test_remote_audit_rejects_boolean_acknowledgement(tmp_path, monkeypatch):
    db = _database(tmp_path)
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    monkeypatch.setattr(forwarder, "_opener", _Opener(_Response(b'{"accepted_through":true}')))
    with pytest.raises(OSError, match="tasdiq javobi"):
        forwarder.sync_once()
    assert not db.remote_audit_cursor_path.exists()


def test_remote_audit_cursor_rejects_unknown_fields(tmp_path):
    db = _database(tmp_path)
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    forwarder._write_cursor(1, db.get_event_hmac(1) or "")
    document = json.loads(db.remote_audit_cursor_path.read_text(encoding="utf-8"))
    document["untrusted"] = "ignored?"
    db.remote_audit_cursor_path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(PermissionError, match="formatga mos emas"):
        forwarder._read_cursor()


def test_remote_cursor_rejects_oversized_file(tmp_path):
    db = _database(tmp_path)
    db.remote_audit_cursor_path.write_bytes(b" " * (16 * 1024 + 1))
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    with pytest.raises(PermissionError, match="16 KiB"):
        forwarder._read_cursor()


def test_remote_cursor_acl_failure_removes_published_file(tmp_path, monkeypatch):
    import fim_app.security.remote_audit as remote_audit

    db = _database(tmp_path)
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    forwarder._device_id()
    calls = []
    def fail_after_publish(path):
        calls.append(path)
        if len(calls) == 2:
            raise PermissionError("ACL denied")
    monkeypatch.setattr(remote_audit, "_restrict_acl", fail_after_publish)
    with pytest.raises(PermissionError, match="ACL denied"):
        forwarder._write_cursor(0, "GENESIS")
    assert len(calls) == 2
    assert not db.remote_audit_cursor_path.exists()


def test_remote_audit_device_id_distinguishes_database_profiles(tmp_path, monkeypatch):
    from fim_app.security.remote_audit import RemoteAuditForwarder
    from fim_app.storage.database import Database
    from fim_app.security.baseline import BaselineIntegrity

    db_one = Database(tmp_path / "profile-one" / "fim.db", BaselineIntegrity(tmp_path / "profile-one" / "key"))
    db_two = Database(tmp_path / "profile-two" / "fim.db", BaselineIntegrity(tmp_path / "profile-two" / "key"))
    for db in (db_one, db_two):
        db.initialize()
        db.add_event("CREATED", str(tmp_path / "file.txt"), new_sha256="a" * 64)
    forwarder_one = RemoteAuditForwarder(db_one, "https://collector.example/audit", "x" * 40)
    forwarder_two = RemoteAuditForwarder(db_two, "https://collector.example/audit", "x" * 40)
    monkeypatch.setattr(forwarder_one, "_opener", _Opener(_Response(b'{"accepted_through":1}')))
    monkeypatch.setattr(forwarder_two, "_opener", _Opener(_Response(b'{"accepted_through":1}')))

    forwarder_one.sync_once()
    forwarder_two.sync_once()

    body_one = json.loads(forwarder_one._opener.request.data)
    body_two = json.loads(forwarder_two._opener.request.data)
    assert body_one["device"] != body_two["device"]


def test_remote_device_identity_is_stable_and_hmac_protected(tmp_path):
    db = _database(tmp_path)
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    first = forwarder._device_id()
    assert forwarder._device_id() == first
    document = json.loads(db.remote_audit_device_path.read_text(encoding="utf-8"))
    document["device_uuid"] = "0" * 32
    db.remote_audit_device_path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(PermissionError, match="HMAC"):
        forwarder._device_id()


def test_remote_cursor_is_bound_to_device_incarnation(tmp_path):
    db = _database(tmp_path)
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    forwarder._write_cursor(1, db.get_event_hmac(1) or "")
    original_device = forwarder._device_id()
    db.remote_audit_device_path.unlink()
    assert forwarder._device_id() != original_device
    with pytest.raises(PermissionError, match="endpoint"):
        forwarder._read_cursor()


def test_remote_device_identity_stays_within_collector_schema_limit(tmp_path, monkeypatch):
    import fim_app.security.remote_audit as remote_audit

    db = _database(tmp_path)
    monkeypatch.setattr(remote_audit.socket, "gethostname", lambda: "H" * 250)
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    assert len(forwarder._device_id()) <= 128


def test_remote_audit_adapts_batch_size_to_collector_body_limit(tmp_path, monkeypatch):
    db = _database(tmp_path)
    for index in range(80):
        db.add_event("MODIFIED", str(tmp_path / f"large-{index}.txt"), details="d" * 16000)
    forwarder = RemoteAuditForwarder(
        db, "https://collector.example/audit", "x" * 40, batch_size=100
    )

    class DynamicAckOpener:
        request = None
        def open(self, request, timeout):
            self.request = request
            last_id = json.loads(request.data)["last_event_id"]
            return _Response(json.dumps({"accepted_through": last_id}).encode())

    opener = DynamicAckOpener()
    monkeypatch.setattr(forwarder, "_opener", opener)
    result = forwarder.sync_once()
    assert result["sent"] < 81
    assert len(opener.request.data) <= 1024 * 1024
    assert forwarder._read_cursor()[0] == result["last_event_id"]


def test_remote_audit_rejects_duplicate_ack_json_keys(tmp_path, monkeypatch):
    db = _database(tmp_path)
    forwarder = RemoteAuditForwarder(db, "https://collector.example/audit", "x" * 40)
    monkeypatch.setattr(
        forwarder, "_opener",
        _Opener(_Response(b'{"accepted_through":1,"accepted_through":1}')),
    )
    with pytest.raises(OSError, match="tasdiq javobi noto'g'ri"):
        forwarder.sync_once()
    assert not db.remote_audit_cursor_path.exists()


def test_remote_audit_reads_new_integrx_environment_names(tmp_path, monkeypatch):
    db = _database(tmp_path)
    monkeypatch.setenv("INTEGRIX_REMOTE_AUDIT_URL", "https://collector.example/audit")
    monkeypatch.setenv("INTEGRIX_REMOTE_AUDIT_TOKEN", "i" * 40)
    monkeypatch.delenv("FIM_REMOTE_AUDIT_URL", raising=False)
    monkeypatch.delenv("FIM_REMOTE_AUDIT_TOKEN", raising=False)
    forwarder = RemoteAuditForwarder.from_environment(db)
    assert forwarder is not None
    assert forwarder.endpoint == "https://collector.example/audit"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout_seconds": float("nan")},
        {"timeout_seconds": float("inf")},
        {"timeout_seconds": 0},
        {"batch_size": 0},
        {"batch_size": 101},
    ],
)
def test_remote_audit_rejects_invalid_sender_limits(tmp_path, kwargs):
    db = _database(tmp_path)
    with pytest.raises(ValueError):
        RemoteAuditForwarder(
            db, "https://collector.example/audit", "x" * 40, **kwargs
        )

@pytest.mark.parametrize("batch_size", [True, False, 0, 101, 1.5, "10", None])
def test_forwarder_rejects_non_integer_batch_size(tmp_path, batch_size):
    database = Database(
        tmp_path / "sender.db",
        BaselineIntegrity(tmp_path / "sender.key"),
    )
    database.initialize()
    with pytest.raises(ValueError, match="butun son"):
        RemoteAuditForwarder(
            database,
            "https://collector.example/api/audit",
            "collector-shared-secret-" + "x" * 32,
            batch_size=batch_size,
        )


@pytest.mark.parametrize("timeout_seconds", [True, False])
def test_forwarder_rejects_boolean_timeout(tmp_path, timeout_seconds):
    database = Database(
        tmp_path / "sender.db",
        BaselineIntegrity(tmp_path / "sender.key"),
    )
    database.initialize()
    with pytest.raises(ValueError, match="timeout"):
        RemoteAuditForwarder(
            database,
            "https://collector.example/api/audit",
            "collector-shared-secret-" + "x" * 32,
            timeout_seconds=timeout_seconds,
        )
