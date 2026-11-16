import json

from fim_app.security import web_agent
from supabase_store import SupabaseStore


class FakeDatabase:
    def get_all_baseline(self):
        return [{
            "path": r"C:\Users\Sample\report.docx",
            "sha256": "a" * 64,
            "size": 123,
            "updated_at": "2026-11-16T04:00:00+00:00",
        }]

    def get_events(self, limit=100):
        return [{
            "id": 17,
            "event_type": "FILE_INTEGRITY_MISMATCH",
            "path": r"C:\Users\Sample\report.docx",
            "details": "document changed",
            "created_at": "2026-11-16T04:01:00+00:00",
        }]

    def verify_baseline_integrity(self):
        return True

    def verify_event_integrity(self):
        return True

    def get_baseline_root(self):
        return r"C:\Users\Sample"

    def verify_baseline_root(self, root):
        return True

    def count_events(self):
        return 1


def test_windows_heartbeat_does_not_upload_file_paths_or_hashes(monkeypatch):
    monkeypatch.setattr(web_agent, "background_worker_status", lambda: (True, 321))
    reporter = web_agent.WebAgentReporter(
        FakeDatabase(), interval_seconds=30,
        monitor_active_provider=lambda: True,
    )
    report = reporter._snapshot()
    serialized = json.dumps(report, ensure_ascii=False)

    assert report["metrics"]["files_count"] == 1
    assert report["monitoring"]["active"] is True
    assert report["integrity"]["verified"] is True
    assert report["files"][0]["status"] == "PENDING"
    assert len(report["files"][0]["file_fingerprint"]) == 64
    assert "report.docx" not in serialized
    assert "C:\\Users\\Sample" not in serialized
    assert "document changed" not in serialized
    assert "a" * 64 not in serialized
    assert "sha256" not in serialized.lower()


def test_supabase_ingest_stores_only_hashed_file_identity():
    calls = []
    store = SupabaseStore(
        "https://example.supabase.co", "publishable-placeholder", "server-placeholder"
    )

    def fake_request(table, *, method="GET", query=None, payload=None, prefer=None):
        calls.append({"table": table, "method": method, "query": query, "payload": payload})
        if table == "integrix_agents":
            return [{"id": "f2c5a8c0-58c9-4e8a-b4d2-4c63d70d0e0d"}]
        return []

    store._request = fake_request
    result = store.ingest_report("agent-token-" + "x" * 40, {
        "metrics": {"files_count": 1, "events_count": 1},
        "monitoring": {"active": True, "folder": True, "sources_count": 1},
        "integrity": {"verified": True, "safe_count": 1},
        "files": [{
            "file_fingerprint": "b" * 64,
            "path": r"C:\Users\Sample\report.docx",
            "sha256": "c" * 64,
            "size": 123,
            "status": "PENDING",
        }],
        "events": [{
            "id": 17, "event_type": "FILE_INTEGRITY_MISMATCH",
            "timestamp": "2026-11-16T04:01:00+00:00",
            "path": r"C:\Users\Sample\report.docx",
            "detail": "document details",
        }],
    })

    assert result["accepted"] is True
    file_call = next(item for item in calls if item["table"] == "integrix_protected_files")
    serialized = json.dumps(file_call["payload"])
    assert "b" * 64 in serialized
    assert "report.docx" not in serialized
    assert "C:\\Users\\Sample" not in serialized
    assert "c" * 64 not in serialized


def test_event_keys_are_deterministic_and_event_specific():
    first = {"id": 10, "event_type": "FILE_MODIFIED", "timestamp": "2026-11-16T04:00:00Z"}
    same = dict(first)
    other = {**first, "id": 11}
    assert SupabaseStore._stable_event_key(first) == SupabaseStore._stable_event_key(same)
    assert SupabaseStore._stable_event_key(first) != SupabaseStore._stable_event_key(other)



def test_remote_integrity_command_checks_baseline_journal_and_root():
    reporter = web_agent.WebAgentReporter(FakeDatabase())
    result = reporter._execute_command({"command_type": "verify_integrity"})
    assert result["success"] is True
    assert "tasdiqlandi" in result["message"]


def test_remote_monitor_start_refuses_to_duplicate_local_monitor(monkeypatch):
    reporter = web_agent.WebAgentReporter(
        FakeDatabase(), monitor_active_provider=lambda: True
    )
    result = reporter._execute_command({"command_type": "start_monitoring"})
    assert result["success"] is False
    assert result["error_code"] == "LOCAL_MONITOR_ACTIVE"


def test_remote_monitor_start_waits_for_real_worker_mutex(monkeypatch):
    monkeypatch.setattr(web_agent, "background_worker_status", lambda: (True, 321))
    monkeypatch.setattr(web_agent, "start_background_worker", lambda root: (True, "started"))
    reporter = web_agent.WebAgentReporter(
        FakeDatabase(), monitor_active_provider=lambda: False
    )
    result = reporter._execute_command({"command_type": "start_monitoring"})
    assert result["success"] is True


def test_remote_monitor_stop_requires_running_background_worker(monkeypatch):
    monkeypatch.setattr(web_agent, "background_worker_status", lambda: (False, None))
    reporter = web_agent.WebAgentReporter(FakeDatabase())
    result = reporter._execute_command({"command_type": "stop_monitoring"})
    assert result["success"] is False
    assert result["error_code"] == "MONITOR_NOT_ACTIVE"



def test_reporter_stop_keeps_reference_until_thread_really_exits():
    reporter = web_agent.WebAgentReporter(FakeDatabase())

    class SlowThread:
        def __init__(self):
            self.alive = True
            self.join_timeouts = []

        def is_alive(self):
            return self.alive

        def join(self, timeout=None):
            self.join_timeouts.append(timeout)

    thread = SlowThread()
    reporter._thread = thread

    assert reporter.stop(wait_timeout=0.1) is False
    assert reporter._thread is thread
    assert thread.join_timeouts == [0.1]

    thread.alive = False
    assert reporter.stop(wait_timeout=0.1) is True
    assert reporter._thread is None
