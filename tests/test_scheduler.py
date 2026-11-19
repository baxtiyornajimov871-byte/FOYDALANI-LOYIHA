"""Windows logon task command construction tests."""
from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import fim_app.security.scheduler as scheduler


def _mock_windows(monkeypatch, calls):
    monkeypatch.setattr(
        scheduler, "os",
        SimpleNamespace(name="nt", path=os.path, fspath=os.fspath),
    )

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        assert kwargs.get("creationflags") == 0x08000000
        return SimpleNamespace(returncode=0, stderr="", stdout="")

    monkeypatch.setattr(scheduler.subprocess, "run", fake_run)


def test_install_logon_task_uses_valid_command_entry_and_cli_switch(tmp_path, monkeypatch):
    calls = []
    _mock_windows(monkeypatch, calls)
    monkeypatch.setattr(scheduler.sys, "frozen", False, raising=False)
    monkeypatch.setattr(scheduler, "is_windows_admin", lambda: False)

    success, _message = scheduler.install_logon_task(tmp_path)

    assert success
    assert calls[0][0][0] == "schtasks.exe"
    assert calls[0][0][1] == "/Create"
    create_args = calls[0][0]
    assert create_args[create_args.index("/TN") + 1] == "INTEGRIX Fon Kuzatuvi"
    assert calls[1][0][1] == "/Delete"
    assert create_args[0] == "schtasks.exe"
    assert create_args[1] == "/Create"
    assert create_args[create_args.index("/RL") + 1] == "LIMITED"
    action = create_args[create_args.index("/TR") + 1]
    expected_entry = Path(scheduler.__file__).resolve().parents[3] / "run.py"
    assert str(expected_entry) in action
    assert "--fon-kuzatuvi" in action
    assert "--worker" not in action


def test_frozen_logon_task_uses_same_background_cli_switch(tmp_path, monkeypatch):
    calls = []
    _mock_windows(monkeypatch, calls)
    monkeypatch.setattr(scheduler.sys, "frozen", True, raising=False)

    success, _message = scheduler.install_logon_task(tmp_path)

    assert success
    action = calls[0][0][calls[0][0].index("/TR") + 1]
    assert "--fon-kuzatuvi" in action
    assert "--worker" not in action


def test_remove_logon_task_uses_real_schtasks_executable(monkeypatch):
    calls = []
    _mock_windows(monkeypatch, calls)

    success, _message = scheduler.remove_logon_task()

    assert success
    assert len(calls) == 3
    assert all(call[0][0] == "schtasks.exe" for call in calls)
    assert [call[0][call[0].index("/TN") + 1] for call in calls] == [
        "INTEGRIX Fon Kuzatuvi", "FIM Fon Kuzatuvi", "FIM Background Monitor",
    ]


def test_admin_logon_task_uses_highest_run_level(tmp_path, monkeypatch):
    calls = []
    _mock_windows(monkeypatch, calls)
    monkeypatch.setattr(scheduler.sys, "frozen", False, raising=False)
    monkeypatch.setattr(scheduler, "is_windows_admin", lambda: True)

    success, _message = scheduler.install_logon_task(tmp_path)

    assert success
    create_args = calls[0][0]
    assert create_args[create_args.index("/RL") + 1] == "HIGHEST"


def test_failed_integrx_task_creation_keeps_legacy_tasks(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(
        scheduler, "os",
        SimpleNamespace(name="nt", path=os.path, fspath=os.fspath),
    )
    monkeypatch.setattr(scheduler.sys, "frozen", True, raising=False)
    def fake_run(args, **kwargs):
        calls.append(args)
        assert kwargs.get("creationflags") == 0x08000000
        if args[1] == "/Create":
            return SimpleNamespace(returncode=1, stderr="create failed", stdout="")
        return SimpleNamespace(returncode=0, stderr="", stdout="")
    monkeypatch.setattr(scheduler.subprocess, "run", fake_run)
    success, message = scheduler.install_logon_task(tmp_path)
    assert not success
    assert "create failed" in message
    assert len(calls) == 1
    assert calls[0][1] == "/Create"

def test_get_logon_task_status_detects_current_task(monkeypatch):
    calls = []
    _mock_windows(monkeypatch, calls)

    def query(args, **kwargs):
        calls.append((args, kwargs))
        assert kwargs.get("creationflags") == 0x08000000
        return SimpleNamespace(
            returncode=0, stderr="",
            stdout='"\\\\INTEGRIX Fon Kuzatuvi","Ready"\n',
        )

    monkeypatch.setattr(scheduler.subprocess, "run", query)

    status, detail = scheduler.get_logon_task_status()

    assert status is True
    assert detail == "INTEGRIX Fon Kuzatuvi"
    assert calls[0][0] == ["schtasks.exe", "/Query", "/FO", "CSV", "/NH"]


def test_get_logon_task_status_reports_disabled_when_no_task_exists(monkeypatch):
    calls = []
    _mock_windows(monkeypatch, calls)

    status, _detail = scheduler.get_logon_task_status()

    assert status is False


def test_get_logon_task_status_reports_unknown_when_query_fails(monkeypatch):
    calls = []
    _mock_windows(monkeypatch, calls)
    monkeypatch.setattr(
        scheduler.subprocess, "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1, stderr="Access is denied", stdout="",
        ),
    )

    status, detail = scheduler.get_logon_task_status()

    assert status is None
    assert detail == "Access is denied"



def test_remove_logon_task_reports_partial_failure(monkeypatch):
    calls = []
    _mock_windows(monkeypatch, calls)

    def partial(args, **kwargs):
        calls.append((args, kwargs))
        assert kwargs.get("creationflags") == 0x08000000
        failed = args[args.index("/TN") + 1] == "FIM Fon Kuzatuvi"
        return SimpleNamespace(
            returncode=1 if failed else 0,
            stderr="Access is denied" if failed else "",
            stdout="",
        )

    monkeypatch.setattr(scheduler.subprocess, "run", partial)
    success, message = scheduler.remove_logon_task()

    assert success
    assert "INTEGRIX Fon Kuzatuvi" in message
    assert "FIM Background Monitor" in message
    assert "FIM Fon Kuzatuvi" in message
    assert "alohida tekshiring" in message


def test_remove_logon_task_reports_all_failures(monkeypatch):
    calls = []
    _mock_windows(monkeypatch, calls)
    monkeypatch.setattr(
        scheduler.subprocess, "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1, stderr="Access is denied", stdout="",
        ),
    )

    success, message = scheduler.remove_logon_task()

    assert not success
    assert "Hech bir" in message
    assert "Access is denied" in message
