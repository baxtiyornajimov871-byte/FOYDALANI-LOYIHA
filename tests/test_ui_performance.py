from collections import deque

import pytest
pytest.importorskip("tkinter")

from fim_app.ui.app import FIMDashboard


class FakeRoot:
    def __init__(self):
        self.callbacks = []
        self.cancelled = []

    def after(self, delay, callback):
        self.callbacks.append((delay, callback))
        return "after-" + str(len(self.callbacks))

    def after_cancel(self, token):
        self.cancelled.append(token)

    def winfo_exists(self):
        return True


def test_file_event_burst_coalesces_table_refresh_but_keeps_alert_evaluation():
    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.root = FakeRoot()
    dashboard._pending_ui_events = deque(maxlen=500)
    dashboard._ui_refresh_scheduled = False
    dashboard._event_rows = {}
    dashboard.current_page = "events"
    dashboard.refresh_calls = 0
    dashboard.metric_calls = 0
    dashboard.processed = []
    dashboard._refresh_events = lambda: setattr(dashboard, "refresh_calls", dashboard.refresh_calls + 1)
    dashboard._update_event_counts_fast = lambda: setattr(dashboard, "metric_calls", dashboard.metric_calls + 1)
    dashboard._on_event = lambda event, refresh=True: dashboard.processed.append(event)

    for event_id in range(100):
        dashboard._queue_event_ui_update({"id": str(event_id)})

    assert len(dashboard.root.callbacks) == 1
    assert dashboard.root.callbacks[0][0] == 140
    dashboard.root.callbacks[0][1]()

    assert dashboard.refresh_calls == 1
    assert dashboard.metric_calls == 1
    assert len(dashboard.processed) == 100
    assert dashboard.processed[0]["id"] == "0"
    assert dashboard.processed[-1]["id"] == "99"


def test_search_refresh_debounces_rapid_keystrokes():
    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.root = FakeRoot()
    dashboard._search_refresh_after = None
    dashboard.event_search = type("SearchValue", (), {"get": lambda self: ""})()
    dashboard._last_event_query = ""
    dashboard._event_page = 0
    dashboard.refresh_calls = 0
    dashboard._refresh_events = lambda: setattr(dashboard, "refresh_calls", dashboard.refresh_calls + 1)

    dashboard._schedule_search_refresh()
    first = dashboard._search_refresh_after
    dashboard._schedule_search_refresh()
    assert dashboard.root.cancelled == [first]
    assert len(dashboard.root.callbacks) == 2
    delay, callback = dashboard.root.callbacks[-1]
    assert delay == 180
    callback()
    assert dashboard.refresh_calls == 1
    assert dashboard._search_refresh_after is None


def test_failed_event_refresh_clears_stale_selection_cache():
    class FakeTable:
        def __init__(self):
            self.items = []
            self.inserted = []

        def get_children(self):
            return list(self.items)

        def delete(self, item):
            self.items.remove(item)

        def insert(self, _parent, _index, *, values, tags):
            self.inserted.append((values, tags))

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.table = FakeTable()
    dashboard.table.items = ["old-row"]
    dashboard._event_rows = {17: {"id": 17, "path": "stale.txt"}}
    dashboard._event_page = 0
    dashboard._event_page_size = 500
    dashboard._last_event_query = ""
    dashboard.database = type("BrokenDatabase", (), {
        "get_events_page": lambda self, **_kwargs: (_ for _ in ()).throw(OSError("journal unavailable"))
    })()

    dashboard._refresh_events()

    assert dashboard._event_rows == {}
    assert dashboard.table.items == []
    assert dashboard.table.inserted[0][0][2] == "JURNAL XATOSI"

def test_manual_file_mismatch_is_written_to_protected_audit_journal():
    class FakeDatabase:
        def __init__(self):
            self.events = []

        def add_events(self, events, **kwargs):
            self.events.append((events, kwargs))

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.database = FakeDatabase()
    dashboard._operator_context = lambda: "foydalanuvchi=test"

    error = dashboard._record_file_mismatch(
        "C:/watched/file.txt", "a" * 64, "b" * 64, "trusted-signature",
    )

    assert error is None
    event = dashboard.database.events[0][0][0]
    assert event["event_type"] == "FILE_INTEGRITY_MISMATCH"
    assert event["path"] == "C:/watched/file.txt"
    assert event["old_sha256"] == "a" * 64
    assert event["new_sha256"] == "b" * 64
    assert dashboard.database.events[0][1]["expected_baseline_signature"] == "trusted-signature"


def test_manual_file_mismatch_result_warns_and_refreshes_audit_views(monkeypatch):
    from fim_app.ui import app as ui_module

    class FakeButton:
        def config(self, **kwargs):
            pass

    class FakeStatus:
        def set(self, _value):
            pass

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.root = FakeRoot()
    dashboard._file_verify_active = True
    dashboard._scan_active = True
    dashboard.file_verify_button = FakeButton()
    dashboard.full_scan_buttons = []
    dashboard.status = FakeStatus()
    dashboard._stop_scan_progress = lambda: None
    dashboard.database = type("FakeDatabase", (), {"get_display_counts": lambda self: (1, 2)})()
    dashboard.integrity_updates = []
    dashboard._apply_integrity_metrics = lambda *args, **kwargs: dashboard.integrity_updates.append((args, kwargs))
    warnings = []
    monkeypatch.setattr(ui_module.messagebox, "showwarning", lambda *args, **kwargs: warnings.append(args))

    dashboard._finish_file_verification(
        "C:/watched/file.txt", "a" * 64, "b" * 64, None, None,
    )

    assert dashboard._file_verify_active is False
    assert dashboard._scan_active is False
    assert len(dashboard.integrity_updates) == 1
    assert dashboard.integrity_updates[0][1]["integrity_label"] == "Ishonchli"
    assert dashboard.integrity_updates[0][1]["baseline_label"] == "Ishonchli"
    assert dashboard.integrity_updates[0][1]["journal_label"] == "Ishonchli"
    assert warnings


def test_manual_file_match_shows_success_without_audit_warning(monkeypatch):
    from fim_app.ui import app as ui_module

    class FakeButton:
        def config(self, **kwargs):
            pass

    class FakeStatus:
        def set(self, _value):
            pass

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.root = FakeRoot()
    dashboard._file_verify_active = True
    dashboard._scan_active = True
    dashboard.file_verify_button = FakeButton()
    dashboard.full_scan_buttons = []
    dashboard.status = FakeStatus()
    dashboard._stop_scan_progress = lambda: None
    infos = []
    warnings = []
    monkeypatch.setattr(ui_module.messagebox, "showinfo", lambda *args, **kwargs: infos.append(args))
    monkeypatch.setattr(ui_module.messagebox, "showwarning", lambda *args, **kwargs: warnings.append(args))

    dashboard._finish_file_verification("C:/watched/file.txt", "a" * 64, "a" * 64, None)

    assert dashboard._file_verify_active is False
    assert dashboard._scan_active is False
    assert infos
    assert warnings == []


def test_file_list_paginates_large_baselines_and_keeps_navigation_in_sync():
    class FakeTable:
        def __init__(self):
            self.items = []
            self.rows = []

        def get_children(self):
            return list(self.items)

        def delete(self, item):
            self.items.remove(item)

        def insert(self, _parent, _index, *, values, tags=()):
            item_id = f"row-{len(self.rows)}"
            self.items.append(item_id)
            self.rows.append((values, tags))
            return item_id

    class FakeValue:
        def __init__(self, value=""):
            self.value = value

        def get(self):
            return self.value

        def config(self, **kwargs):
            self.value = kwargs.get("text", self.value)

    class FakeButton:
        def __init__(self):
            self.state = None

        def config(self, **kwargs):
            self.state = kwargs.get("state", self.state)

    class FakeDatabase:
        def get_all_baseline(self):
            return [
                {"path": f"C:/watched/{index:04}.txt", "size": 12, "sha256": "a" * 64}
                for index in range(501)
            ]

        def has_baseline_root(self):
            return True

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.database = FakeDatabase()
    dashboard.file_table = FakeTable()
    dashboard.file_search = FakeValue("")
    dashboard._file_page = 0
    dashboard._file_page_size = 500
    dashboard._last_file_query = ""
    dashboard.file_prev_button = FakeButton()
    dashboard.file_next_button = FakeButton()
    dashboard.file_page_label = FakeValue()
    dashboard.file_summary = FakeValue()
    dashboard.status = FakeValue()

    dashboard._refresh_files()

    assert len(dashboard.file_table.items) == 500
    assert dashboard.file_prev_button.state == "disabled"
    assert dashboard.file_next_button.state == "normal"
    assert dashboard.file_page_label.value == "1 / 2"

    dashboard._next_file_page()

    assert dashboard._file_page == 1
    assert len(dashboard.file_table.items) == 1
    assert dashboard.file_prev_button.state == "normal"
    assert dashboard.file_next_button.state == "disabled"
    assert dashboard.file_page_label.value == "2 / 2"

    dashboard.file_search.value = "0500"
    dashboard._refresh_files()

    assert dashboard._file_page == 0
    assert len(dashboard.file_table.items) == 1
    assert dashboard.file_table.rows[-1][0][0].endswith("0500.txt")
    assert dashboard.file_page_label.value == "1 / 1"

def test_file_search_refresh_debounces_rapid_keystrokes():
    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.root = FakeRoot()
    dashboard._file_search_after = None
    dashboard.refresh_calls = 0
    dashboard._refresh_files = lambda: setattr(dashboard, "refresh_calls", dashboard.refresh_calls + 1)

    dashboard._schedule_file_refresh()
    first = dashboard._file_search_after
    dashboard._schedule_file_refresh()

    assert dashboard.root.cancelled == [first]
    assert len(dashboard.root.callbacks) == 2
    delay, callback = dashboard.root.callbacks[-1]
    assert delay == 180
    callback()
    assert dashboard.refresh_calls == 1
    assert dashboard._file_search_after is None

def test_async_report_export_completion_releases_busy_controls(monkeypatch):
    from fim_app.ui import app as ui_module

    class FakeButton:
        def __init__(self):
            self.states = []

        def config(self, **kwargs):
            self.states.append(kwargs)

    class FakeStatus:
        def __init__(self):
            self.value = ""

        def set(self, value):
            self.value = value

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.root = FakeRoot()
    dashboard._scan_active = True
    dashboard.file_verify_button = FakeButton()
    dashboard.full_scan_buttons = [FakeButton()]
    dashboard.status = FakeStatus()
    dashboard._stop_scan_progress = lambda: None
    actions = []
    dashboard._record_ui_action = lambda *args: actions.append(args)
    messages = []
    monkeypatch.setattr(ui_module.messagebox, "showinfo", lambda *args, **kwargs: messages.append(args))

    dashboard._finish_report_export("events_json", "audit.json", None)

    assert dashboard._scan_active is False
    assert dashboard.file_verify_button.states[-1] == {"state": "normal"}
    assert dashboard.full_scan_buttons[0].states[-1] == {"state": "normal"}
    assert actions[0][0] == "REPORT_EXPORTED"
    assert actions[0][1] == "audit.json"
    assert messages


def test_async_backup_export_failure_releases_busy_controls(monkeypatch):
    from fim_app.ui import app as ui_module

    class FakeButton:
        def __init__(self):
            self.states = []

        def config(self, **kwargs):
            self.states.append(kwargs)

    class FakeStatus:
        def set(self, _value):
            pass

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.root = FakeRoot()
    dashboard._scan_active = True
    dashboard.file_verify_button = FakeButton()
    dashboard.full_scan_buttons = [FakeButton()]
    dashboard.status = FakeStatus()
    dashboard._stop_scan_progress = lambda: None
    dashboard.RED = "#ff0000"
    dashboard._set_security_status = lambda *args: None
    errors = []
    dashboard._show_error = lambda error: errors.append(error)

    dashboard._finish_backup_export("backup.fimbackup", None, "disk full")

    assert dashboard._scan_active is False
    assert dashboard.file_verify_button.states[-1] == {"state": "normal"}
    assert dashboard.full_scan_buttons[0].states[-1] == {"state": "normal"}
    assert errors and "disk full" in errors[0]

def test_record_ui_action_reports_whether_audit_write_succeeded(monkeypatch):
    from fim_app.ui import app as ui_module

    class FakeStatus:
        def set(self, value):
            self.value = value

    class FakeLabel:
        def config(self, **kwargs):
            self.last = kwargs

    class GoodDatabase:
        def add_event(self, *_args, **_kwargs):
            pass

    good = FIMDashboard.__new__(FIMDashboard)
    good.database = GoodDatabase()
    good.current_page = "settings"
    good.status = FakeStatus()
    good._operator_context = lambda: "operator=test"
    good._update_event_counts_fast = lambda: None
    assert good._record_ui_action("REPORT_EXPORTED", "report.json", "test") is True

    class BrokenDatabase:
        def add_event(self, *_args, **_kwargs):
            raise PermissionError("journal locked")

    broken = FIMDashboard.__new__(FIMDashboard)
    broken.database = BrokenDatabase()
    broken.current_page = "settings"
    broken.status = FakeStatus()
    broken.metric_integrity = FakeLabel()
    broken.report_metric_journal = FakeLabel()
    broken.YELLOW = "#f0c000"
    broken._operator_context = lambda: "operator=test"
    broken._set_security_status = lambda *_args: None
    broken.root = FakeRoot()
    warnings = []
    monkeypatch.setattr(ui_module.messagebox, "showwarning", lambda *args, **kwargs: warnings.append(args))

    assert broken._record_ui_action("REPORT_EXPORTED", "report.json", "test") is False
    assert "jurnalga yozilmadi" in broken.status.value
    assert warnings

def test_full_scan_reports_file_differences_without_marking_database_untrusted(monkeypatch):
    from fim_app.ui import app as ui_module

    class FakeButton:
        def config(self, **kwargs):
            pass

    class FakeStatus:
        def set(self, value):
            self.value = value

    class FakeDatabase:
        def get_display_counts(self):
            return 10, 3

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.root = FakeRoot()
    dashboard._scan_active = True
    dashboard.file_verify_button = FakeButton()
    dashboard.full_scan_buttons = []
    dashboard.status = FakeStatus()
    dashboard._stop_scan_progress = lambda: None
    dashboard.database = FakeDatabase()
    dashboard.current_page = "settings"
    dashboard.integrity_updates = []
    dashboard._apply_integrity_metrics = lambda *args, **kwargs: dashboard.integrity_updates.append((args, kwargs))
    warnings = []
    monkeypatch.setattr(ui_module.messagebox, "showwarning", lambda *args, **kwargs: warnings.append(args))

    dashboard._finish_full_scan({
        "scanned": 10,
        "missing": 0,
        "modified": 1,
        "created": 0,
        "samples": ["C:/watched/changed.txt"],
        "journal_error": None,
    }, None)

    assert dashboard._scan_active is False
    assert dashboard.integrity_updates[0][1]["integrity_label"] == "Ishonchli"
    assert dashboard.integrity_updates[0][1]["baseline_label"] == "Ishonchli"
    assert dashboard.integrity_updates[0][1]["journal_label"] == "Ishonchli"
    assert warnings

def test_event_journal_pages_allow_browsing_older_verified_events():
    class FakeTable:
        def __init__(self):
            self.rows = []

        def get_children(self):
            return list(range(len(self.rows)))

        def delete(self, _item):
            if self.rows:
                self.rows.pop(0)

        def insert(self, _parent, _index, *, values, tags):
            self.rows.append((values, tags))

    class FakeValue:
        def __init__(self, value=""):
            self.value = value

        def get(self):
            return self.value

        def config(self, **kwargs):
            self.value = kwargs.get("text", self.value)

    class FakeButton:
        def __init__(self):
            self.state = None

        def config(self, **kwargs):
            self.state = kwargs.get("state", self.state)

    class FakeDatabase:
        def __init__(self):
            self.events = [
                {"id": 3, "event_type": "CREATED", "path": "new.txt", "created_at": "t3", "new_sha256": "c" * 64, "integrity_status": "HMAC bilan tasdiqlangan"},
                {"id": 2, "event_type": "CREATED", "path": "middle.txt", "created_at": "t2", "new_sha256": "b" * 64, "integrity_status": "HMAC bilan tasdiqlangan"},
                {"id": 1, "event_type": "CREATED", "path": "old.txt", "created_at": "t1", "new_sha256": "a" * 64, "integrity_status": "HMAC bilan tasdiqlangan"},
            ]

        def get_events_page(self, *, limit, offset):
            return self.events[offset:offset + limit], len(self.events)

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.table = FakeTable()
    dashboard._event_rows = {}
    dashboard._event_page = 0
    dashboard._event_page_size = 2
    dashboard._event_page_count = 1
    dashboard._last_event_query = ""
    dashboard.event_search = FakeValue("")
    dashboard.risk_filter = FakeValue("Barcha darajalar")
    dashboard.event_prev_button = FakeButton()
    dashboard.event_next_button = FakeButton()
    dashboard.event_page_label = FakeValue()
    dashboard.event_summary = FakeValue()
    dashboard.database = FakeDatabase()
    dashboard.MUTED = "#999999"
    dashboard._event_label = lambda event_type: event_type
    dashboard._risk_label = lambda risk: risk
    dashboard._display_timestamp = lambda value: value

    dashboard._refresh_events()

    assert [row[0][4] for row in dashboard.table.rows] == ["new.txt", "middle.txt"]
    assert dashboard.event_page_label.value == "1 / 2"
    assert dashboard.event_prev_button.state == "disabled"
    assert dashboard.event_next_button.state == "normal"

    dashboard._next_event_page()

    assert [row[0][4] for row in dashboard.table.rows] == ["old.txt"]
    assert dashboard.event_page_label.value == "2 / 2"
    assert dashboard.event_prev_button.state == "normal"
    assert dashboard.event_next_button.state == "disabled"

def test_fast_ui_counter_refresh_uses_non_verifying_display_counts():
    class FakeMetric:
        def config(self, **kwargs):
            self.values = kwargs

    class FakeDatabase:
        def get_display_counts(self):
            return 12, 34

        def count_baseline(self):
            raise AssertionError("full baseline HMAC scan should not run for a counter refresh")

        def count_events(self):
            raise AssertionError("full journal HMAC scan should not run for a counter refresh")

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.database = FakeDatabase()
    dashboard.metric_files = FakeMetric()
    dashboard.metric_events = FakeMetric()
    dashboard.report_metric_files = FakeMetric()
    dashboard.report_metric_events = FakeMetric()
    dashboard.TEXT = "#ffffff"
    dashboard.RED = "#ff0000"

    dashboard._update_event_counts_fast()

    assert dashboard.metric_files.values["text"] == "12"
    assert dashboard.metric_events.values["text"] == "34"

def test_async_file_restore_completion_refreshes_journal_and_releases_controls(monkeypatch):
    from fim_app.ui import app as ui_module

    class FakeButton:
        def __init__(self):
            self.states = []

        def config(self, **kwargs):
            self.states.append(kwargs)

    class FakeStatus:
        def set(self, value):
            self.value = value

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.root = FakeRoot()
    dashboard._scan_active = True
    dashboard.file_verify_button = FakeButton()
    dashboard.full_scan_buttons = [FakeButton()]
    dashboard.status = FakeStatus()
    dashboard._stop_scan_progress = lambda: None
    refreshed = []
    dashboard._refresh_events = lambda: refreshed.append("events")
    dashboard._update_metrics = lambda: refreshed.append("metrics")
    messages = []
    monkeypatch.setattr(ui_module.messagebox, "showinfo", lambda *args, **kwargs: messages.append(args))

    dashboard._finish_file_restore("C:/watched/file.txt", "C:/watched/file.txt", None, None)

    assert dashboard._scan_active is False
    assert dashboard.file_verify_button.states[-1] == {"state": "normal"}
    assert dashboard.full_scan_buttons[0].states[-1] == {"state": "normal"}
    assert refreshed == ["events", "metrics"]
    assert messages


def test_async_file_restore_reports_when_audit_record_cannot_be_saved(monkeypatch):
    from fim_app.ui import app as ui_module

    class FakeButton:
        def config(self, **kwargs):
            pass

    class FakeStatus:
        def set(self, value):
            self.value = value

    dashboard = FIMDashboard.__new__(FIMDashboard)
    dashboard.root = FakeRoot()
    dashboard._scan_active = True
    dashboard.file_verify_button = FakeButton()
    dashboard.full_scan_buttons = []
    dashboard.status = FakeStatus()
    dashboard._stop_scan_progress = lambda: None
    dashboard._refresh_events = lambda: None
    dashboard._update_metrics = lambda: None
    warnings = []
    monkeypatch.setattr(ui_module.messagebox, "showwarning", lambda *args, **kwargs: warnings.append(args))

    dashboard._finish_file_restore("C:/watched/file.txt", "C:/watched/file.txt", None, "journal damaged")

    assert dashboard._scan_active is False
    assert "audit qaydi yozilmadi" in dashboard.status.value
    assert warnings

