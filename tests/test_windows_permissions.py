"""Permission policy tests: do not request elevation when access already exists."""
from __future__ import annotations

from fim_app.security import windows


def test_protected_root_does_not_trigger_admin_prompt_when_access_is_checked_later(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(windows, "is_protected_path", lambda _path: True)
    monkeypatch.setattr(windows, "is_windows_admin", lambda: False)

    # The UI follows this with check_directory_access() and the real scan.
    # Protected location alone is not evidence that elevation is necessary.
    assert windows.protected_path_warning(tmp_path) is None


def test_non_admin_readable_protected_folder_is_not_blocked_by_policy(
    monkeypatch, tmp_path
):
    protected = tmp_path / "Windows"
    protected.mkdir()
    (protected / "readable.txt").write_text("sample", encoding="utf-8")
    monkeypatch.setattr(windows, "platform", type("Platform", (), {"system": lambda: "Windows"})())
    monkeypatch.setattr(windows, "is_windows_admin", lambda: False)

    # Actual access validation remains authoritative.
    assert windows.check_directory_access(protected) == (True, None)
    assert windows.protected_path_warning(protected) is None
