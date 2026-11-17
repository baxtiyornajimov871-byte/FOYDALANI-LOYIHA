"""Windows muhit diagnostikasi uchun platformadan mustaqil sinovlar."""
from __future__ import annotations

from types import SimpleNamespace

from fim_app.security import windows_compat


def test_non_windows_report_is_explicit_and_does_not_claim_compatibility(monkeypatch):
    monkeypatch.setattr(windows_compat.sys, "platform", "linux")
    report = windows_compat.inspect_windows_environment()
    assert report.is_windows is False
    assert report.build is None
    assert report.is_windows_11_or_newer is False
    assert report.compatible is False
    assert report.warnings


def test_windows_11_build_is_recognized_without_elevation(monkeypatch):
    monkeypatch.setattr(windows_compat.sys, "platform", "win32")
    monkeypatch.setattr(
        windows_compat.sys, "getwindowsversion",
        lambda: SimpleNamespace(major=10, minor=0, build=22631),
    )
    monkeypatch.setattr(windows_compat.sys, "version_info", (3, 13, 0, "final", 0))
    monkeypatch.setattr(windows_compat.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(windows_compat, "_admin_status", lambda: False)
    report = windows_compat.inspect_windows_environment()
    assert report.is_windows is True
    assert report.build == 22631
    assert report.is_windows_11_or_newer is True
    assert report.python_supported is True
    assert report.elevated is False
    assert report.warnings == ()


def test_older_windows_and_32_bit_python_produce_actionable_warnings(monkeypatch):
    monkeypatch.setattr(windows_compat.sys, "platform", "win32")
    monkeypatch.setattr(
        windows_compat.sys, "getwindowsversion",
        lambda: SimpleNamespace(major=10, minor=0, build=19045),
    )
    monkeypatch.setattr(windows_compat.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(windows_compat, "struct", SimpleNamespace(calcsize=lambda _fmt: 4))
    monkeypatch.setattr(windows_compat, "_admin_status", lambda: False)
    report = windows_compat.inspect_windows_environment()
    assert report.is_windows_11_or_newer is False
    assert any("32-bit Python" in warning for warning in report.warnings)

def test_unsupported_windows_version_is_reported(monkeypatch):
    monkeypatch.setattr(windows_compat.sys, "platform", "win32")
    monkeypatch.setattr(
        windows_compat.sys, "getwindowsversion",
        lambda: SimpleNamespace(major=6, minor=3, build=9600),
    )
    monkeypatch.setattr(windows_compat.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(windows_compat, "_admin_status", lambda: False)
    report = windows_compat.inspect_windows_environment()
    assert report.is_windows is True
    assert report.is_windows_11_or_newer is False
    assert any("Windows 10" in warning for warning in report.warnings)


def test_admin_execution_is_reported_as_a_warning(monkeypatch):
    monkeypatch.setattr(windows_compat.sys, "platform", "win32")
    monkeypatch.setattr(
        windows_compat.sys, "getwindowsversion",
        lambda: SimpleNamespace(major=10, minor=0, build=22631),
    )
    monkeypatch.setattr(windows_compat.sys, "version_info", (3, 13, 0, "final", 0))
    monkeypatch.setattr(windows_compat.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(windows_compat, "_admin_status", lambda: True)
    report = windows_compat.inspect_windows_environment()
    assert report.elevated is True
    assert any("administrator" in warning.lower() for warning in report.warnings)
    assert report.compatible is False

def test_dpi_awareness_is_noop_off_windows(monkeypatch):
    monkeypatch.setattr(windows_compat.sys, "platform", "linux")
    assert "Windows emas" in windows_compat.enable_dpi_awareness()


def test_dpi_awareness_prefers_per_monitor_v2(monkeypatch):
    calls = []
    user32 = SimpleNamespace(
        SetProcessDpiAwarenessContext=lambda context: calls.append(context) or 1,
    )
    monkeypatch.setattr(windows_compat.sys, "platform", "win32")
    monkeypatch.setattr(windows_compat.ctypes, "windll", SimpleNamespace(user32=user32), raising=False)
    assert windows_compat.enable_dpi_awareness() == "Per-Monitor DPI Awareness V2"
    assert len(calls) == 1


def test_dpi_awareness_falls_back_when_v2_is_unavailable(monkeypatch):
    shcore = SimpleNamespace(SetProcessDpiAwareness=lambda _level: 0)
    user32 = SimpleNamespace()
    monkeypatch.setattr(windows_compat.sys, "platform", "win32")
    monkeypatch.setattr(
        windows_compat.ctypes, "windll",
        SimpleNamespace(shcore=shcore, user32=user32), raising=False,
    )
    assert windows_compat.enable_dpi_awareness() == "Per-Monitor DPI Awareness"

def test_dpi_awareness_falls_back_to_system_awareness(monkeypatch):
    user32 = SimpleNamespace(
        SetProcessDpiAwarenessContext=lambda _context: 0,
        SetProcessDPIAware=lambda: 1,
    )
    shcore = SimpleNamespace(SetProcessDpiAwareness=lambda _level: 1)
    monkeypatch.setattr(windows_compat.sys, "platform", "win32")
    monkeypatch.setattr(
        windows_compat.ctypes, "windll",
        SimpleNamespace(user32=user32, shcore=shcore), raising=False,
    )
    assert windows_compat.enable_dpi_awareness() == "System DPI Awareness"


def test_dpi_awareness_handles_missing_windows_apis(monkeypatch):
    monkeypatch.setattr(windows_compat.sys, "platform", "win32")
    monkeypatch.setattr(windows_compat.ctypes, "windll", SimpleNamespace(), raising=False)
    assert windows_compat.enable_dpi_awareness() == "Windows standart DPI sozlamasi"


def test_windows_version_api_failure_is_reported(monkeypatch):
    monkeypatch.setattr(windows_compat.sys, "platform", "win32")
    monkeypatch.setattr(windows_compat.sys, "getwindowsversion", lambda: (_ for _ in ()).throw(OSError("unavailable")))
    monkeypatch.setattr(windows_compat, "_admin_status", lambda: False)
    report = windows_compat.inspect_windows_environment()
    assert report.windows_version == "Aniqlanmadi"
    assert report.build is None
    assert any("aniqlab bo‘lmadi" in item.lower() for item in report.warnings)
