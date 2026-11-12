"""Single-instance mutex tests."""
from __future__ import annotations

import os
from types import SimpleNamespace

from fim_app.security import instance_lock


class _FakeFunction:
    def __init__(self, result):
        self.result = result
        self.argtypes = None
        self.restype = None
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        return self.result


def _mock_windows(monkeypatch, *, last_error=0):
    api = SimpleNamespace(
        CreateMutexW=_FakeFunction(123),
        CloseHandle=_FakeFunction(True),
        ReleaseMutex=_FakeFunction(True),
    )
    fake_ctypes = SimpleNamespace(
        c_void_p=object,
        c_bool=bool,
        c_wchar_p=str,
        set_last_error=lambda _value: None,
        get_last_error=lambda: last_error,
        WinDLL=lambda *args, **kwargs: api,
    )
    monkeypatch.setattr(instance_lock, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(instance_lock, "ctypes", fake_ctypes)
    return api


def test_single_instance_guard_acquires_and_releases_mutex(monkeypatch):
    api = _mock_windows(monkeypatch)
    guard = instance_lock.SingleInstanceGuard()

    assert guard.acquire() is True
    guard.release()

    assert len(api.CreateMutexW.calls) == 1
    assert len(api.ReleaseMutex.calls) == 1
    assert len(api.CloseHandle.calls) == 1


def test_single_instance_guard_rejects_existing_mutex(monkeypatch):
    api = _mock_windows(monkeypatch, last_error=183)
    guard = instance_lock.SingleInstanceGuard()

    assert guard.acquire() is False
    guard.release()

    assert len(api.ReleaseMutex.calls) == 0
    assert len(api.CloseHandle.calls) == 1


def test_single_instance_guard_is_noop_off_windows(monkeypatch):
    monkeypatch.setattr(instance_lock, "os", SimpleNamespace(name="posix"))
    guard = instance_lock.SingleInstanceGuard()
    assert guard.acquire() is True
    guard.release()
