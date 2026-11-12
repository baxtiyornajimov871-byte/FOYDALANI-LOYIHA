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
