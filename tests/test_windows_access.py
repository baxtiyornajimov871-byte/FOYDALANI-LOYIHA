"""INTEGRIX katalog ruxsatlari va UAC chegaralari sinovlari."""
from __future__ import annotations

from pathlib import Path

import fim_app.security.windows as windows


def test_missing_directory_is_rejected(tmp_path):
    missing = tmp_path / "mavjud-emas"
    allowed, detail = windows.check_directory_access(missing)
    assert not allowed
    assert "Jild topilmadi" in detail


def test_file_is_not_accepted_as_directory(tmp_path):
    target = tmp_path / "fayl.txt"
    target.write_text("sinov", encoding="utf-8")
    allowed, detail = windows.check_directory_access(target)
    assert not allowed
    assert "jild emas" in detail


def test_reparse_directory_is_rejected(tmp_path, monkeypatch):
    target = tmp_path / "havola"
    target.mkdir()
    monkeypatch.setattr(windows, "has_reparse_component", lambda _path: True)
    allowed, detail = windows.check_directory_access(target)
    assert not allowed
    assert "ramziy havola" in detail


def test_protected_location_does_not_itself_request_elevation(tmp_path, monkeypatch):
    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    # Administrator huquqi faqat katalog nomiga qarab talab qilinmasligi kerak.
    assert windows.protected_path_warning(tmp_path) is None
