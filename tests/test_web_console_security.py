import copy
import time

import app as web_console


def test_public_state_redacts_file_paths_hashes_and_host_details():
    with web_console.STATE_LOCK:
        original = copy.deepcopy(web_console.STATE)
        web_console.STATE.update({
            "agent_id": "private-agent-identifier",
            "host": "PRIVATE-WINDOWS-HOST",
            "platform": "Windows 11",
            "version": "0.7.0",
            "received_at": time.time(),
            "metrics": {
                "files_count": 1,
                "events_count": 1,
                "scans_count": 3,
                "backups_count": 2,
            },
            "monitoring": {
                "active": True,
                "folder": r"C:\Users\Private\Documents",
                "sources_count": 1,
                "sources": [{"path": r"C:\Users\Private\Documents", "type": "DIRECTORY"}],
            },
            "integrity": {"safe_count": 1, "changed_count": 0, "last_scan": "2026-11-14T12:00:00Z"},
            "files": [{
                "name": "private-contract.docx",
                "path": r"C:\Users\Private\Documents\private-contract.docx",
                "sha256": "a" * 64,
                "size": 1234,
                "status": "SAFE",
                "modified_at": "2026-11-14T12:00:00Z",
            }],
            "events": [{
                "event_type": "FILE_INTEGRITY_MISMATCH",
                "path": r"C:\Users\Private\Documents\private-contract.docx",
                "detail": "private customer information",
                "severity": "YUQORI",
                "timestamp": "2026-11-14T12:01:00Z",
            }],
        })

    try:
        response = web_console.app.test_client().get("/api/state")
        assert response.status_code == 200
        body = response.get_json()
        serialized = response.get_data(as_text=True)

        assert body["connected"] is True
        assert body["metrics"]["files_count"] == 1
        assert body["files"][0]["name"] == "Himoyalangan fayl 001"
        assert body["files"][0]["sha256"] == "Maxfiy"
        assert body["events"][0]["path"] == "Himoyalangan manzil"
        assert body["monitoring"]["folder"] == "Himoyalangan jild"
        for secret in (
            "PRIVATE-WINDOWS-HOST",
            "private-agent-identifier",
            "private-contract.docx",
            "C:\\Users\\Private",
            "private customer information",
            "a" * 64,
        ):
            assert secret not in serialized
    finally:
        with web_console.STATE_LOCK:
            web_console.STATE.clear()
            web_console.STATE.update(original)


def test_agent_report_requires_configured_bearer_token(monkeypatch):
    monkeypatch.setattr(web_console, "AGENT_TOKEN", "test-secret")
    client = web_console.app.test_client()
    with web_console.STATE_LOCK:
        original = copy.deepcopy(web_console.STATE)
    try:
        unauthorized = client.post("/api/agent/report", json={"metrics": {}})
        assert unauthorized.status_code == 401

        accepted = client.post(
            "/api/agent/report",
            headers={"Authorization": "Bearer test-secret"},
            json={"metrics": {"files_count": 7}},
        )
        assert accepted.status_code == 200
        assert accepted.get_json()["accepted"] is True
    finally:
        with web_console.STATE_LOCK:
            web_console.STATE.clear()
            web_console.STATE.update(original)


def test_agent_health_does_not_expose_agent_identifier():
    response = web_console.app.test_client().get("/api/agent/health")
    assert response.status_code == 200
    assert "agent_id" not in response.get_json()
