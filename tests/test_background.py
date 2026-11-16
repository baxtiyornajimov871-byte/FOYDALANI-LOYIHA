from pathlib import Path
import os
from types import SimpleNamespace

from fim_app import background


def test_read_worker_pid_returns_positive_pid(tmp_path: Path, monkeypatch) -> None:
    pid_file = tmp_path / "worker.pid"
    pid_file.write_text("12345", encoding="ascii")
    monkeypatch.setattr(background, "PID_FILE", pid_file)
    assert background._read_worker_pid() == 12345


def test_read_worker_pid_rejects_invalid_and_nonpositive_values(
    tmp_path: Path, monkeypatch
) -> None:
    pid_file = tmp_path / "worker.pid"
    monkeypatch.setattr(background, "PID_FILE", pid_file)
    for value in ("", "not-a-pid", "0", "-12"):
        pid_file.write_text(value, encoding="ascii")
        assert background._read_worker_pid() is None


def test_read_worker_pid_handles_missing_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(background, "PID_FILE", tmp_path / "missing.pid")
    assert background._read_worker_pid() is None


def test_non_windows_worker_mutex_probe_is_false(monkeypatch) -> None:
    monkeypatch.setattr(background.os, "name", "posix")
    assert background._worker_mutex_is_active() is False


def test_background_worker_status_is_inactive_off_windows(monkeypatch) -> None:
    monkeypatch.setattr(background.os, "name", "posix")
    assert background.background_worker_status() == (False, None)


class _FakeWinApiFunction:
    def __init__(self, result):
        self.result = result
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.result


def _mock_windows_process_api(monkeypatch, *, open_result=123, wait_result=0x102, last_error=0):
    kernel32 = SimpleNamespace(
        OpenProcess=_FakeWinApiFunction(open_result),
        WaitForSingleObject=_FakeWinApiFunction(wait_result),
        CloseHandle=_FakeWinApiFunction(True),
    )
    monkeypatch.setattr(
        background, "os", SimpleNamespace(name="nt", kill=os.kill)
    )
    monkeypatch.setattr(
        background, "ctypes",
        SimpleNamespace(
            WinDLL=lambda *args, **kwargs: kernel32,
            get_last_error=lambda: last_error,
        ),
    )


def test_windows_pid_probe_uses_wait_timeout_as_running(monkeypatch):
    _mock_windows_process_api(monkeypatch, wait_result=0x102)
    assert background._pid_is_running(12345) is True


def test_windows_pid_probe_detects_exited_process(monkeypatch):
    _mock_windows_process_api(monkeypatch, wait_result=0x00000000)
    assert background._pid_is_running(12345) is False


def test_windows_pid_probe_treats_access_denied_as_running(monkeypatch):
    _mock_windows_process_api(monkeypatch, open_result=None, last_error=5)
    assert background._pid_is_running(12345) is True


def test_windows_pid_probe_rejects_nonexistent_process(monkeypatch):
    _mock_windows_process_api(monkeypatch, open_result=None, last_error=87)
    assert background._pid_is_running(12345) is False


def test_windows_pid_probe_treats_unknown_open_error_as_running(monkeypatch):
    _mock_windows_process_api(monkeypatch, open_result=None, last_error=6)
    assert background._pid_is_running(12345) is True


def test_active_worker_mutex_wins_over_stale_pid_file(monkeypatch):
    monkeypatch.setattr(background, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(background, "_worker_mutex_is_active", lambda: True)
    monkeypatch.setattr(background, "_read_worker_pid", lambda: 987654)
    monkeypatch.setattr(background, "_pid_is_running", lambda _pid: False)

    assert background.background_worker_status() == (True, None)


def test_worker_mutex_is_released_and_handle_cleared(monkeypatch):
    calls = []
    class FakeFunction:
        def __init__(self):
            self.argtypes = None
            self.restype = None

        def __call__(self, handle):
            calls.append(handle)
            return True

    kernel32 = SimpleNamespace(
        ReleaseMutex=FakeFunction(),
        CloseHandle=FakeFunction(),
    )
    monkeypatch.setattr(
        background, "ctypes",
        SimpleNamespace(WinDLL=lambda *args, **kwargs: kernel32),
    )
    monkeypatch.setattr(background, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(background, "_WORKER_MUTEX_HANDLE", 456)

    background._release_worker_mutex()

    assert calls == [456, 456]
    assert background._WORKER_MUTEX_HANDLE is None


def test_worker_acquires_mutex_inside_control_lock_before_monitor_start(tmp_path, monkeypatch):
    from contextlib import contextmanager

    state = {"locked": False, "mutex_acquired": False, "monitor_started": False, "monitor_stopped": False, "mutex_released": False}
    class FakeLogger:
        def info(self, *args, **kwargs):
            pass
        def exception(self, *args, **kwargs):
            pass

    class FakeDatabase:
        def verify_baseline_integrity(self):
            return True
        def verify_baseline_root(self, _directory):
            return True
        def verify_baseline_exclusions(self, _patterns):
            return True
        def verify_event_integrity(self):
            return True
        def add_event(self, *args, **kwargs):
            pass

    class FakePolicy:
        def __init__(self, _path):
            pass
        def load(self):
            return ()

    class FakeObserver:
        def is_alive(self):
            return True

    class FakeMonitor:
        def __init__(self, *_args, **_kwargs):
            self._closed = False
            self._observer = FakeObserver()
            self.stop_calls = 0
        def start(self):
            assert state["locked"] is True
            state["monitor_started"] = True
        def stop(self, *, wait_timeout=10.0):
            assert state["mutex_acquired"] is True
            assert state["mutex_released"] is False
            self.stop_calls += 1
            state["monitor_stopped"] = self.stop_calls >= 2
            return state["monitor_stopped"]

    @contextmanager
    def fake_control_lock():
        assert state["locked"] is False
        state["locked"] = True
        try:
            yield
        finally:
            state["locked"] = False

    app_data = tmp_path / "app-data"
    app_data.mkdir()
    pid_file = app_data / "worker.pid"
    stop_file = app_data / "worker.stop"
    database_path = app_data / "fim.db"
    database_path.write_bytes(b"test database placeholder")
    stop_file.write_text("stop", encoding="ascii")

    monkeypatch.setattr(background, "APP_DATA_DIR", app_data)
    monkeypatch.setattr(background, "DATABASE_PATH", database_path)
    monkeypatch.setattr(background, "PID_FILE", pid_file)
    monkeypatch.setattr(background, "STOP_FILE", stop_file)
    monkeypatch.setattr(background, "WORKER_LOG", app_data / "worker.log")
    monkeypatch.setattr(background, "_worker_control_lock", fake_control_lock)
    monkeypatch.setattr(background, "_validate_control_path", lambda _path: None)
    monkeypatch.setattr(background, "_restrict_acl", lambda _path: None)
    monkeypatch.setattr(background, "_worker_logger", lambda: FakeLogger())
    monkeypatch.setattr(background, "_acquire_worker_mutex", lambda: (
        state.__setitem__("mutex_acquired", state["locked"]) or True
    ))
    monkeypatch.setattr(background, "_release_worker_mutex", lambda: state.__setitem__("mutex_released", True))
    monkeypatch.setattr(background.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(background, "Database", lambda *_args, **_kwargs: FakeDatabase())
    monkeypatch.setattr(background, "ExclusionPolicy", FakePolicy)
    monkeypatch.setattr(background, "FileMonitor", FakeMonitor)

    assert background.run_background_worker(tmp_path) == 0
    assert state["mutex_acquired"] is True
    assert state["monitor_started"] is True
    assert state["monitor_stopped"] is True
    assert state["mutex_released"] is True
    assert state["locked"] is False
    assert not pid_file.exists()
    assert not stop_file.exists()


def test_worker_control_lock_file_gets_restrictive_acl(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(background, "APP_DATA_DIR", tmp_path)
    monkeypatch.setattr(background, "_restrict_acl", lambda path: calls.append(Path(path)))
    with background._worker_control_lock():
        assert (tmp_path / "worker.control.lock").is_file()
    assert calls == [tmp_path / "worker.control.lock"]
