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
    dashboard.refresh_calls = 0
    dashboard.metric_calls = 0
    dashboard.processed = []
    dashboard._refresh_events = lambda: setattr(dashboard, "refresh_calls", dashboard.refresh_calls + 1)
    dashboard._update_metrics = lambda: setattr(dashboard, "metric_calls", dashboard.metric_calls + 1)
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
    dashboard.database = type("BrokenDatabase", (), {
        "get_events": lambda self, _limit: (_ for _ in ()).throw(OSError("journal unavailable"))
    })()

    dashboard._refresh_events()

    assert dashboard._event_rows == {}
    assert dashboard.table.items == []
    assert dashboard.table.inserted[0][0][2] == "JURNAL XATOSI"
