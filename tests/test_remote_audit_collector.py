from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import ssl
import socket
import sqlite3
import stat
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from fim_app.security.baseline import BaselineIntegrity
from fim_app.security.remote_audit import RemoteAuditForwarder
from fim_app.security.remote_audit_collector import RemoteAuditCollector, create_tls_collector_server
from fim_app.storage.database import Database


TOKEN = "collector-shared-secret-" + "x" * 32


def _sender_events(tmp_path, count=2):
    database = Database(
        tmp_path / "sender.db",
        BaselineIntegrity(tmp_path / "sender.key"),
    )
    database.initialize()
    for index in range(count):
        database.add_event(
            "CREATED",
            str(tmp_path / f"file-{index}.txt"),
            new_sha256=hashlib.sha256(f"file-{index}".encode()).hexdigest(),
        )
    return database.iter_events_after(0, limit=100)


def _body(events, device="test-device"):
    exported = [{
        key: event.get(key) for key in (
            "id", "event_type", "path", "old_sha256", "new_sha256",
            "details", "created_at", "previous_hmac", "event_hmac",
        )
    } for event in events]
    document = {
        "schema": "fim.remote-audit.v1",
        "device": device,
        "first_event_id": exported[0]["id"],
        "last_event_id": exported[-1]["id"],
        "events": exported,
    }
    return json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _signature(body):
    return "sha256=" + hmac.new(TOKEN.encode(), body, hashlib.sha256).hexdigest()


def test_collector_accepts_authenticated_batch_and_is_idempotent(tmp_path):
    events = _sender_events(tmp_path)
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", TOKEN)
    body = _body(events)

    assert collector.accept_batch(body, TOKEN, _signature(body)) == {
        "accepted_through": events[-1]["id"]
    }
    assert collector.accept_batch(body, TOKEN, _signature(body)) == {
        "accepted_through": events[-1]["id"]
    }
    assert collector.count_events("test-device") == len(events)
    assert collector.verify_integrity() is True


def test_collector_rejects_wrong_bearer_token_and_body_signature(tmp_path):
    events = _sender_events(tmp_path)
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", TOKEN)
    body = _body(events)

    with pytest.raises(PermissionError, match="Bearer"):
        collector.accept_batch(body, "wrong-" + TOKEN, _signature(body))
    with pytest.raises(PermissionError, match="HMAC"):
        collector.accept_batch(body, TOKEN, "sha256=" + "0" * 64)
    assert collector.count_events() == 0


def test_collector_rejects_event_id_replay_with_changed_content(tmp_path):
    events = _sender_events(tmp_path)
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", TOKEN)
    body = _body(events[:1])
    collector.accept_batch(body, TOKEN, _signature(body))

    changed = [dict(events[0])]
    changed[0]["details"] = "altered after original acceptance"
    changed_body = _body(changed)
    with pytest.raises(PermissionError, match="different content"):
        collector.accept_batch(changed_body, TOKEN, _signature(changed_body))


def test_collector_checks_chain_continuity_across_batches(tmp_path):
    events = _sender_events(tmp_path)
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", TOKEN)
    first = _body(events[:1])
    collector.accept_batch(first, TOKEN, _signature(first))

    broken = [dict(events[1])]
    broken[0]["previous_hmac"] = "f" * 64
    broken_body = _body(broken)
    with pytest.raises(PermissionError, match="continue"):
        collector.accept_batch(broken_body, TOKEN, _signature(broken_body))
    assert collector.count_events("test-device") == 1


def test_collector_rejects_discontinuous_chain_inside_batch(tmp_path):
    events = _sender_events(tmp_path)
    broken = [dict(events[0]), dict(events[1])]
    broken[1]["previous_hmac"] = "f" * 64
    body = _body(broken)
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", TOKEN)
    with pytest.raises(ValueError, match="discontinuous"):
        collector.accept_batch(body, TOKEN, _signature(body))


def test_collector_persists_events_across_instances(tmp_path):
    events = _sender_events(tmp_path)
    database_path = tmp_path / "collector" / "collector.db"
    first = RemoteAuditCollector(database_path, TOKEN)
    body = _body(events)
    first.accept_batch(body, TOKEN, _signature(body))

    reopened = RemoteAuditCollector(database_path, TOKEN)
    assert reopened.count_events("test-device") == len(events)
    assert reopened.accept_batch(body, TOKEN, _signature(body))["accepted_through"] == events[-1]["id"]


def test_collector_rejects_oversized_or_invalid_batch(tmp_path):
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", TOKEN, max_body_bytes=1024)
    with pytest.raises(ValueError, match="exceeds"):
        collector.accept_batch(b"x" * 2048, TOKEN, _signature(b"x" * 2048))
    with pytest.raises(ValueError, match="UTF-8 JSON"):
        body = b"{not-json}"
        collector.accept_batch(body, TOKEN, _signature(body))


def test_collector_requires_strong_token(tmp_path):
    with pytest.raises(ValueError, match="32"):
        RemoteAuditCollector(tmp_path / "collector" / "collector.db", "short")


def test_tls_http_collector_accepts_authenticated_post(tmp_path):
    events = _sender_events(tmp_path)
    token = TOKEN
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", token)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow() - timedelta(minutes=1))
        .not_valid_after(datetime.utcnow() + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "collector.crt"
    key_path = tmp_path / "collector.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    server = create_tls_collector_server(
        collector,
        host="127.0.0.1",
        port=0,
        certificate=cert_path,
        private_key=key_path,
    )
    if os.name != "nt":
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        body = _body(events)
        request = urllib.request.Request(
            f"https://127.0.0.1:{server.server_address[1]}/api/audit",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                "X-FIM-Signature": _signature(body),
            },
            method="POST",
        )
        context = ssl._create_unverified_context()
        with urllib.request.urlopen(request, context=context, timeout=5) as response:
            assert response.status == 200
            assert json.loads(response.read())["accepted_through"] == events[-1]["id"]
        assert collector.count_events("test-device") == len(events)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_collector_rejects_duplicate_json_object_keys(tmp_path):
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", TOKEN)
    body = b'{"schema":"fim.remote-audit.v1","schema":"fim.remote-audit.v1"}'
    with pytest.raises(ValueError, match="Duplicate JSON"):
        collector.accept_batch(body, TOKEN, _signature(body))


def test_windows_collector_storage_gets_directory_and_file_acl(monkeypatch, tmp_path):
    from types import SimpleNamespace
    import fim_app.security.remote_audit_collector as collector_module

    calls = []
    monkeypatch.setattr(collector_module, "os", SimpleNamespace(
        name="nt", open=os.open, O_WRONLY=os.O_WRONLY, O_CREAT=os.O_CREAT,
        O_EXCL=os.O_EXCL, fdopen=os.fdopen, fsync=os.fsync,
    ))
    monkeypatch.setattr(
        collector_module, "_restrict_directory_acl",
        lambda path: calls.append(("directory", path)),
    )
    monkeypatch.setattr(
        collector_module, "_restrict_acl",
        lambda path: calls.append(("file", path)),
    )

    database_path = tmp_path / "collector" / "remote.db"
    RemoteAuditCollector(database_path, TOKEN)

    assert calls == [
        ("directory", database_path.parent),
        ("file", Path(str(database_path) + ".hmac.key")),
        ("file", database_path),
    ]


def test_sender_and_tls_collector_complete_end_to_end_delivery(tmp_path):
    import urllib.request

    sender = Database(tmp_path / "sender" / "fim.db", BaselineIntegrity(tmp_path / "sender" / "security.key"))
    sender.initialize()
    sender.add_event("CREATED", str(tmp_path / "e2e.txt"), new_sha256="b" * 64)
    collector = RemoteAuditCollector(tmp_path / "collector" / "remote.db", TOKEN)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow() - timedelta(minutes=1))
        .not_valid_after(datetime.utcnow() + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "e2e.crt"
    key_path = tmp_path / "e2e.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    server = create_tls_collector_server(
        collector, host="127.0.0.1", port=0,
        certificate=cert_path, private_key=key_path,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        forwarder = RemoteAuditForwarder(
            sender,
            f"https://127.0.0.1:{server.server_address[1]}/api/audit",
            TOKEN,
        )
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context())
        )
        forwarder._opener = opener

        assert forwarder.sync_once()["status"] == "delivered"
        assert collector.count_events() == 1
        assert forwarder.sync_once()["status"] == "up-to-date"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_collector_refuses_database_symlink(tmp_path):
    real_database = tmp_path / "real.db"
    real_database.write_bytes(b"not a database")
    linked_database = tmp_path / "linked.db"
    try:
        linked_database.symlink_to(real_database)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available")
    with pytest.raises(PermissionError, match="symlinks"):
        RemoteAuditCollector(linked_database, TOKEN)
    assert real_database.read_bytes() == b"not a database"


def test_collector_refuses_sqlite_sidecar_symlink(tmp_path):
    outside = tmp_path / "outside-wal"
    outside.write_bytes(b"not a sqlite WAL")
    database_path = tmp_path / "collector" / "collector.db"
    database_path.parent.mkdir()
    try:
        Path(str(database_path) + "-wal").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available")
    with pytest.raises(PermissionError, match="sidecar"):
        RemoteAuditCollector(database_path, TOKEN)
    assert outside.read_bytes() == b"not a sqlite WAL"


def test_collector_detects_at_rest_event_tampering(tmp_path):
    events = _sender_events(tmp_path)
    database_path = tmp_path / "collector" / "collector.db"
    collector = RemoteAuditCollector(database_path, TOKEN)
    body = _body(events)
    collector.accept_batch(body, TOKEN, _signature(body))

    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE remote_events SET event_json='{}' WHERE event_id=1")

    with pytest.raises(PermissionError, match="storage HMAC"):
        collector.verify_integrity()


def test_collector_fails_closed_if_integrity_key_changes_at_runtime(tmp_path):
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", TOKEN)
    collector.key_path.write_bytes(b"x" * 32)

    with pytest.raises(PermissionError, match="integrity key changed"):
        collector.count_events()


def test_collector_signed_head_detects_tail_event_deletion(tmp_path):
    events = _sender_events(tmp_path)
    database_path = tmp_path / "collector" / "collector.db"
    collector = RemoteAuditCollector(database_path, TOKEN)
    body = _body(events)
    collector.accept_batch(body, TOKEN, _signature(body))

    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "DELETE FROM remote_events WHERE device=? AND event_id=?",
            ("test-device", events[-1]["id"]),
        )

    with pytest.raises(PermissionError, match="signed head"):
        collector.verify_integrity()


def test_collector_signed_head_detects_event_table_truncation(tmp_path):
    events = _sender_events(tmp_path)
    database_path = tmp_path / "collector" / "collector.db"
    collector = RemoteAuditCollector(database_path, TOKEN)
    body = _body(events)
    collector.accept_batch(body, TOKEN, _signature(body))

    with sqlite3.connect(database_path) as connection:
        connection.execute("DELETE FROM remote_events WHERE device=?", ("test-device",))

    with pytest.raises(PermissionError, match="events are missing"):
        collector.verify_integrity()


def test_collector_refuses_to_regenerate_missing_key_for_existing_history(tmp_path):
    events = _sender_events(tmp_path)
    database_path = tmp_path / "collector" / "collector.db"
    collector = RemoteAuditCollector(database_path, TOKEN)
    body = _body(events)
    collector.accept_batch(body, TOKEN, _signature(body))
    collector.key_path.unlink()

    with pytest.raises(PermissionError, match="refusing to create a replacement"):
        RemoteAuditCollector(database_path, TOKEN)
    assert not collector.key_path.exists()


def test_collector_reads_integrx_environment_and_verifies_before_listen(tmp_path, monkeypatch):
    import fim_app.security.remote_audit_collector as module

    captured = {}
    class FakeCollector:
        def __init__(self, database, token):
            captured["database"] = database
            captured["token"] = token
        def verify_integrity(self):
            captured["verified"] = True

    monkeypatch.setattr(module, "RemoteAuditCollector", FakeCollector)
    monkeypatch.setattr(
        module, "create_tls_collector_server",
        lambda collector, **kwargs: (collector, kwargs),
    )
    values = {
        "INTEGRIX_COLLECTOR_TOKEN": TOKEN,
        "INTEGRIX_COLLECTOR_CERT": str(tmp_path / "cert.pem"),
        "INTEGRIX_COLLECTOR_KEY": str(tmp_path / "key.pem"),
        "INTEGRIX_COLLECTOR_DB": str(tmp_path / "collector" / "remote.db"),
        "INTEGRIX_COLLECTOR_BIND": "127.0.0.1",
        "INTEGRIX_COLLECTOR_PORT": "9443",
        "INTEGRIX_COLLECTOR_PATH": "/audit",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    server = module.create_collector_from_environment()
    assert captured["token"] == TOKEN
    assert captured["database"] == str(tmp_path / "collector" / "remote.db")
    assert captured["verified"] is True
    assert server[1]["host"] == "127.0.0.1"
    assert server[1]["port"] == 9443
    assert server[1]["endpoint_path"] == "/audit"


def test_collector_does_not_start_when_stored_history_is_tampered(tmp_path, monkeypatch):
    import fim_app.security.remote_audit_collector as module

    collector = RemoteAuditCollector(tmp_path / "collector" / "remote.db", TOKEN)
    monkeypatch.setattr(module, "RemoteAuditCollector", lambda *args: collector)
    monkeypatch.setattr(module, "create_tls_collector_server", lambda *args, **kwargs: pytest.fail("listener must not start"))
    monkeypatch.setenv("INTEGRIX_COLLECTOR_TOKEN", TOKEN)
    monkeypatch.setenv("INTEGRIX_COLLECTOR_CERT", str(tmp_path / "cert.pem"))
    monkeypatch.setenv("INTEGRIX_COLLECTOR_KEY", str(tmp_path / "key.pem"))
    monkeypatch.setenv("INTEGRIX_COLLECTOR_DB", str(tmp_path / "collector" / "remote.db"))
    with sqlite3.connect(collector.database_path) as connection:
        connection.execute(
            "INSERT INTO remote_heads(device,event_id,event_hmac,collector_hmac,head_hmac) VALUES(?,?,?,?,?)",
            ("tampered-device", 1, "a" * 64, "b" * 64, "c" * 64),
        )
    with pytest.raises(PermissionError, match="head"):
        collector.verify_integrity()
    # The factory must run verification before exposing the listener.
    monkeypatch.setattr(collector, "verify_integrity", lambda: (_ for _ in ()).throw(PermissionError("tampered")))
    with pytest.raises(PermissionError, match="tampered"):
        module.create_collector_from_environment()


def test_collector_http_server_bounds_concurrent_request_workers():
    from http.server import BaseHTTPRequestHandler
    from fim_app.security.remote_audit_collector import _BoundedThreadingHTTPServer

    server = _BoundedThreadingHTTPServer(
        ("127.0.0.1", 0), BaseHTTPRequestHandler, max_workers=1
    )
    client, request_socket = socket.socketpair()
    try:
        assert server._request_slots.acquire(blocking=False)
        server.process_request(request_socket, ("local-test", 0))
        response = client.recv(1024)
        assert b"503 Service Unavailable" in response
        assert server._request_slots._value == 0
    finally:
        server._request_slots.release()
        client.close()
        server.server_close()


@pytest.mark.skipif(os.name == "nt", reason="Unix chmod branch is not used on Windows")
def test_collector_fails_closed_when_unix_directory_permissions_cannot_be_restricted(tmp_path, monkeypatch):
    import fim_app.security.remote_audit_collector as module

    def fail_chmod(_path, _mode):
        raise OSError("chmod denied")

    monkeypatch.setattr(module.os, "chmod", fail_chmod)
    with pytest.raises(PermissionError, match="directory permissions"):
        RemoteAuditCollector(tmp_path / "collector" / "remote.db", TOKEN)


@pytest.mark.skipif(os.name == "nt", reason="Unix chmod branch is not used on Windows")
def test_collector_fails_closed_when_unix_database_permissions_cannot_be_restricted(tmp_path, monkeypatch):
    import fim_app.security.remote_audit_collector as module

    database_path = tmp_path / "collector" / "remote.db"
    real_chmod = os.chmod

    def fail_database_chmod(path, mode):
        if Path(path) == database_path:
            raise OSError("database chmod denied")
        return real_chmod(path, mode)

    monkeypatch.setattr(module.os, "chmod", fail_database_chmod)
    with pytest.raises(PermissionError, match="database permissions"):
        RemoteAuditCollector(database_path, TOKEN)


def test_collector_refuses_shared_directory_before_restricting_permissions(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    unrelated = shared / "keep-me.txt"
    unrelated.write_text("do not change this directory", encoding="utf-8")
    original_mode = shared.stat().st_mode
    with pytest.raises(PermissionError, match="not dedicated"):
        RemoteAuditCollector(shared / "remote.db", TOKEN)
    assert unrelated.read_text(encoding="utf-8") == "do not change this directory"
    assert shared.stat().st_mode == original_mode


def test_collector_requires_absolute_database_path():
    with pytest.raises(ValueError, match="absolute"):
        RemoteAuditCollector("relative-collector.db", TOKEN)


@pytest.mark.parametrize("protected_name", ["remote.db", "remote.db.hmac.key"])
def test_collector_rejects_directory_in_place_of_protected_file(tmp_path, protected_name):
    storage = tmp_path / "collector"
    storage.mkdir()
    (storage / protected_name).mkdir()
    with pytest.raises(PermissionError, match="regular file"):
        RemoteAuditCollector(storage / "remote.db", TOKEN)


def test_tls_collector_rejects_symlinked_private_key(tmp_path):
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", TOKEN)
    certificate = tmp_path / "certificate.pem"
    certificate.write_text("placeholder certificate", encoding="utf-8")
    real_key = tmp_path / "real-private-key.pem"
    real_key.write_text("private key", encoding="utf-8")
    linked_key = tmp_path / "linked-private-key.pem"
    try:
        linked_key.symlink_to(real_key)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available")
    with pytest.raises(PermissionError, match="regular non-reparse"):
        create_tls_collector_server(
            collector, certificate=certificate, private_key=linked_key
        )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"host": ""},
        {"port": 65536},
        {"port": True},
        {"endpoint_path": "api/audit"},
        {"endpoint_path": "/api/audit\nX-Injected: yes"},
        {"endpoint_path": "/x" * 1100},
    ],
)
def test_tls_collector_rejects_invalid_listener_configuration(tmp_path, kwargs):
    collector = RemoteAuditCollector(tmp_path / "collector" / "collector.db", TOKEN)
    with pytest.raises(ValueError, match="host, port or endpoint"):
        create_tls_collector_server(
            collector,
            certificate=tmp_path / "missing-cert.pem",
            private_key=tmp_path / "missing-key.pem",
            **kwargs,
        )

@pytest.mark.parametrize("max_body_bytes", [True, False, 0, 1023, 1024 * 1024 + 1, 1.5, "4096", None])
def test_collector_rejects_ambiguous_body_size_configuration(tmp_path, max_body_bytes):
    with pytest.raises(ValueError, match="max_body_bytes"):
        RemoteAuditCollector(
            tmp_path / "collector" / "remote.db",
            TOKEN,
            max_body_bytes=max_body_bytes,
        )


@pytest.mark.parametrize("max_workers", [True, False, 0, 65, 1.5, "4", None])
def test_collector_rejects_ambiguous_worker_limit(max_workers):
    from http.server import BaseHTTPRequestHandler
    from fim_app.security.remote_audit_collector import _BoundedThreadingHTTPServer

    with pytest.raises(ValueError, match="max_workers"):
        _BoundedThreadingHTTPServer(
            ("127.0.0.1", 0),
            BaseHTTPRequestHandler,
            max_workers=max_workers,
        )

@pytest.mark.parametrize(
    "timestamp",
    ["not-a-date", "2026-11-12T12:00:00", "2026-99-99T12:00:00+00:00"],
)
def test_collector_rejects_invalid_or_timezone_free_event_timestamp(tmp_path, timestamp):
    events = _sender_events(tmp_path, count=1)
    altered = [dict(events[0])]
    altered[0]["created_at"] = timestamp
    body = _body(altered)
    collector = RemoteAuditCollector(tmp_path / "collector" / "remote.db", TOKEN)

    with pytest.raises(ValueError, match="created_at"):
        collector.accept_batch(body, TOKEN, _signature(body))


def test_tls_collector_rejects_control_characters_in_bind_host(tmp_path):
    collector = RemoteAuditCollector(tmp_path / "collector" / "remote.db", TOKEN)
    with pytest.raises(ValueError, match="host, port or endpoint"):
        create_tls_collector_server(
            collector,
            host="127.0.0.1\nX-Injected",
            certificate=tmp_path / "missing-cert.pem",
            private_key=tmp_path / "missing-key.pem",
        )

def _raw_tls_collector_response(tmp_path, request_bytes):
    collector = RemoteAuditCollector(tmp_path / "raw-http" / "remote.db", TOKEN)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow() - timedelta(minutes=1))
        .not_valid_after(datetime.utcnow() + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "raw-http.crt"
    key_path = tmp_path / "raw-http.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    server = create_tls_collector_server(
        collector, host="127.0.0.1", port=0,
        certificate=cert_path, private_key=key_path,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        context = ssl._create_unverified_context()
        with socket.create_connection(server.server_address, timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as secure:
                secure.settimeout(15)
                secure.sendall(request_bytes)
                # Keep TLS open; the server's bounded read timeout detects
                # incomplete bodies without an abrupt TLS close-notify race.
                chunks = []
                while True:
                    try:
                        part = secure.recv(4096)
                    except (ConnectionResetError, ssl.SSLError):
                        break
                    if not part:
                        break
                    chunks.append(part)
        return b"".join(chunks)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize(
    ("headers", "expected_status"),
    [
        (b"Transfer-Encoding: chunked\r\n", b"400 Bad Request"),
        (b"Content-Length: 1\r\nContent-Length: 1\r\n", b"411 Length Required"),
        (b"Content-Length: 1\r\nContent-Encoding: gzip\r\n", b"415 Unsupported Media Type"),
    ],
)
def test_tls_collector_rejects_ambiguous_http_framing(tmp_path, headers, expected_status):
    request = (
        b"POST /api/audit HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Type: application/json\r\n"
        + headers
        + b"Connection: close\r\n\r\n"
    )
    response = _raw_tls_collector_response(tmp_path, request)
    assert expected_status in response.split(b"\r\n", 1)[0]


def test_tls_collector_rejects_incomplete_request_body(tmp_path):
    request = (
        b"POST /api/audit HTTP/1.1\r\n"
        b"Host: localhost\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 100\r\n"
        b"Connection: close\r\n\r\n"
        b"{"
    )
    response = _raw_tls_collector_response(tmp_path, request)
    assert b"400 Bad Request" in response.split(b"\r\n", 1)[0]

def test_collector_bounds_tls_handshake_and_closes_failed_peer(monkeypatch):
    from http.server import HTTPServer
    import fim_app.security.remote_audit_collector as collector_module

    class FakeTLS:
        def __init__(self):
            self.timeout = None
            self.closed = False

        def settimeout(self, value):
            self.timeout = value

        def do_handshake(self):
            raise TimeoutError("handshake timeout")

    peer = FakeTLS()
    server = object.__new__(collector_module._BoundedThreadingHTTPServer)
    closed = []
    server.shutdown_request = lambda request: closed.append(request)
    monkeypatch.setattr(HTTPServer, "get_request", lambda _self: (peer, ("127.0.0.1", 1)))
    monkeypatch.setattr(collector_module.ssl, "SSLSocket", FakeTLS)

    with pytest.raises(TimeoutError, match="handshake timeout"):
        server.get_request()

    assert peer.timeout == 10.0
    assert closed == [peer]

