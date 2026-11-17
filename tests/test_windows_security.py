"""Windows ruxsatlari va xavfsiz jild tanlash qoidalari."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from fim_app.security import windows
from fim_app.security import scheduler


def test_directory_access_accepts_readable_regular_tree(tmp_path):
    root = tmp_path / "monitor"
    nested = root / "nested"
    nested.mkdir(parents=True)
    (nested / "sample.txt").write_text("INTEGRIX", encoding="utf-8")
    accessible, detail = windows.check_directory_access(root)
    assert accessible is True
    assert detail is None


def test_directory_access_rejects_missing_path_and_regular_file(tmp_path):
    missing, missing_detail = windows.check_directory_access(tmp_path / "missing")
    sample = tmp_path / "sample.txt"
    sample.write_text("data", encoding="utf-8")
    regular, regular_detail = windows.check_directory_access(sample)
    assert missing is False
    assert "topilmadi" in (missing_detail or "").lower()
    assert regular is False
    assert "jild emas" in (regular_detail or "").lower()


def test_directory_access_rejects_symlink_root(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Ushbu muhitda ramziy havola yaratib bo‘lmadi: {exc}")
    accessible, detail = windows.check_directory_access(link)
    assert accessible is False
    assert "ramziy havola" in (detail or "").lower()


def test_directory_access_skips_linked_children_without_following_them(tmp_path):
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "private.txt").write_text("outside", encoding="utf-8")
    link = root / "linked"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Ushbu muhitda ramziy havola yaratib bo‘lmadi: {exc}")
    accessible, detail = windows.check_directory_access(root)
    assert accessible is False
    assert "maxsus yo‘naltirilgan" in (detail or "").lower()


def test_admin_detection_is_false_off_windows(monkeypatch):
    monkeypatch.setattr(windows.platform, "system", lambda: "Linux")
    assert windows.is_windows_admin() is False


def test_admin_detection_does_not_raise_when_windows_api_unavailable(monkeypatch):
    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    monkeypatch.setattr(windows.ctypes, "windll", None, raising=False)
    assert windows.is_windows_admin() is False


def test_scheduler_rejects_reparse_directory(tmp_path):
    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "junction"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Ushbu muhitda ramziy havola yaratib bo‘lmadi: {exc}")
    with pytest.raises(PermissionError):
        scheduler._validated_directory(link)


def test_scheduler_accepts_regular_directory(tmp_path):
    folder = tmp_path / "regular"
    folder.mkdir()
    assert scheduler._validated_directory(folder) == folder

def test_protected_windows_folder_detection_uses_path_boundaries(tmp_path, monkeypatch):
    protected = tmp_path / "Program Files"
    nested = protected / "Vendor" / "App"
    nested.mkdir(parents=True)
    sibling = tmp_path / "Program Files Extra"
    sibling.mkdir()
    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    monkeypatch.setenv("ProgramFiles", str(protected))
    monkeypatch.delenv("WINDIR", raising=False)
    monkeypatch.delenv("ProgramData", raising=False)
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    assert windows.is_protected_path(nested) is True
    assert windows.is_protected_path(sibling) is False


def test_directory_access_rejects_unreadable_regular_file(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    sample = root / "secret.txt"
    sample.write_text("secret", encoding="utf-8")
    real_open = windows.os.open

    def denied_open(path, flags, *args, **kwargs):
        if Path(path) == sample:
            raise PermissionError("access denied")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(windows.os, "open", denied_open)
    accessible, detail = windows.check_directory_access(root)
    assert accessible is False
    assert "o‘qish ruxsati" in (detail or "").lower()


def test_directory_access_opens_only_regular_files(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    (root / "readable.txt").write_text("data", encoding="utf-8")
    calls = []
    real_open = windows.os.open

    def tracked_open(path, flags, *args, **kwargs):
        calls.append(Path(path).name)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(windows.os, "open", tracked_open)
    accessible, detail = windows.check_directory_access(root)
    assert accessible is True
    assert detail is None
    assert calls == ["readable.txt"]

def test_directory_access_fails_closed_when_path_security_check_errors(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    monkeypatch.setattr(
        windows, "has_reparse_component",
        lambda _path: (_ for _ in ()).throw(OSError("metadata unavailable")),
    )
    accessible, detail = windows.check_directory_access(root)
    assert accessible is False
    assert "xavfsizlik atributlarini" in (detail or "").lower()

def test_directory_access_rechecks_nested_directory_before_traversal(tmp_path, monkeypatch):
    root = tmp_path / "root"
    nested = root / "nested"
    nested.mkdir(parents=True)
    (nested / "secret.txt").write_text("secret", encoding="utf-8")
    real_check = windows.has_reparse_component

    def changed_to_reparse(path):
        candidate = Path(path)
        if candidate == nested:
            return True
        return real_check(path)

    monkeypatch.setattr(windows, "has_reparse_component", changed_to_reparse)
    accessible, detail = windows.check_directory_access(root)
    assert accessible is False
    assert "ichki jild maxsus yo‘naltirilgan" in (detail or "").lower()


def test_directory_access_fails_closed_on_nested_enumeration_error(tmp_path, monkeypatch):
    root = tmp_path / "root"
    nested = root / "nested"
    nested.mkdir(parents=True)
    real_scandir = windows.os.scandir

    def denied_scandir(path):
        if Path(path) == nested:
            raise PermissionError("access denied")
        return real_scandir(path)

    monkeypatch.setattr(windows.os, "scandir", denied_scandir)
    accessible, detail = windows.check_directory_access(root)
    assert accessible is False
    assert "ichki jildga kirish ruxsati" in (detail or "").lower()
