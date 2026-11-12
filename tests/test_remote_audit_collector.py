from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from fim_app.security.baseline import BaselineIntegrity
from fim_app.security.remote_audit_collector import RemoteAuditCollector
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
    collector = RemoteAuditCollector(tmp_path / "collector.db", TOKEN)
    body = _body(events)

    assert collector.accept_batch(body, TOKEN, _signature(body)) == {
        "accepted_through": events[-1]["id"]
    }
    assert collector.accept_batch(body, TOKEN, _signature(body)) == {
        "accepted_through": events[-1]["id"]
    }
    assert collector.count_events("test-device") == len(events)


def test_collector_rejects_wrong_bearer_token_and_body_signature(tmp_path):
    events = _sender_events(tmp_path)
    collector = RemoteAuditCollector(tmp_path / "collector.db", TOKEN)
    body = _body(events)

    with pytest.raises(PermissionError, match="Bearer"):
        collector.accept_batch(body, "wrong-" + TOKEN, _signature(body))
    with pytest.raises(PermissionError, match="HMAC"):
        collector.accept_batch(body, TOKEN, "sha256=" + "0" * 64)
    assert collector.count_events() == 0


def test_collector_rejects_event_id_replay_with_changed_content(tmp_path):
    events = _sender_events(tmp_path)
    collector = RemoteAuditCollector(tmp_path / "collector.db", TOKEN)
    body = _body(events[:1])
    collector.accept_batch(body, TOKEN, _signature(body))

    changed = [dict(events[0])]
    changed[0]["details"] = "altered after original acceptance"
    changed_body = _body(changed)
    with pytest.raises(PermissionError, match="different content"):
        collector.accept_batch(changed_body, TOKEN, _signature(changed_body))


def test_collector_checks_chain_continuity_across_batches(tmp_path):
    events = _sender_events(tmp_path)
    collector = RemoteAuditCollector(tmp_path / "collector.db", TOKEN)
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
    collector = RemoteAuditCollector(tmp_path / "collector.db", TOKEN)
    with pytest.raises(ValueError, match="discontinuous"):
        collector.accept_batch(body, TOKEN, _signature(body))


def test_collector_persists_events_across_instances(tmp_path):
    events = _sender_events(tmp_path)
    database_path = tmp_path / "collector.db"
    first = RemoteAuditCollector(database_path, TOKEN)
    body = _body(events)
    first.accept_batch(body, TOKEN, _signature(body))

    reopened = RemoteAuditCollector(database_path, TOKEN)
    assert reopened.count_events("test-device") == len(events)
    assert reopened.accept_batch(body, TOKEN, _signature(body))["accepted_through"] == events[-1]["id"]


def test_collector_rejects_oversized_or_invalid_batch(tmp_path):
    collector = RemoteAuditCollector(tmp_path / "collector.db", TOKEN, max_body_bytes=1024)
    with pytest.raises(ValueError, match="exceeds"):
        collector.accept_batch(b"x" * 2048, TOKEN, _signature(b"x" * 2048))
    with pytest.raises(ValueError, match="UTF-8 JSON"):
        body = b"{not-json}"
        collector.accept_batch(body, TOKEN, _signature(body))


def test_collector_requires_strong_token(tmp_path):
    with pytest.raises(ValueError, match="32"):
        RemoteAuditCollector(tmp_path / "collector.db", "short")
