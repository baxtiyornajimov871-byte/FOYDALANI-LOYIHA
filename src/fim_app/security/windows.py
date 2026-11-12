"""Windows administrator huquqi va himoyalangan kataloglarni tekshirish."""
from __future__ import annotations

import ctypes
import os
import platform
import stat
from pathlib import Path

from fim_app.core.hash_engine import has_reparse_component


def is_windows_admin() -> bool:
    if platform.system() != "Windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def is_protected_path(directory: str | Path) -> bool:
    if platform.system() != "Windows":
        return False
    target = Path(directory).expanduser().resolve()
    roots = [os.environ.get("WINDIR"), os.environ.get("ProgramFiles"),
             os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramData")]
    for value in roots:
        if not value:
            continue
        try:
            root = Path(value).resolve()
            if os.path.commonpath((str(target).casefold(), str(root).casefold())) == str(root).casefold():
                return True
        except (OSError, ValueError):
            continue
    return False


def check_directory_access(directory: str | Path) -> tuple[bool, str | None]:
    path = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
    if not path.exists():
        return False, f"Katalog topilmadi: {path}"
    if not path.is_dir():
        return False, f"Ko'rsatilgan yo'l katalog emas: {path}"
    if has_reparse_component(path):
        return False, (
            "Katalog yoki uning ota yo'llaridan biri symlink/junction/reparse-point. "
            "Xavfsiz monitoring uchun oddiy katalog tanlang."
        )

    # Link/junction ichiga kirmaymiz; kirish xatosi bo'lsa qisman ruxsat bermaymiz.
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if stat.S_ISLNK(info.st_mode) or (
                            getattr(info, "st_file_attributes", 0) & 0x400
                        ):
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            stack.append(Path(entry.path))
                    except OSError as exc:
                        return False, (
                            f"Ichki obyekt ruxsatini tekshirishda xatolik "
                            f"({entry.path}): {exc}"
                        )
        except PermissionError:
            return False, f"Ichki katalogga ruxsat yetarli emas: {current}"
        except OSError as exc:
            return False, f"Katalogni o'qishda xatolik ({current}): {exc}"
    return True, None


def protected_path_warning(directory: str | Path) -> str | None:
    if is_protected_path(directory) and not is_windows_admin():
        return ("Tanlangan manzil Windows himoyalangan katalogiga kiradi. "
                "To'liq skanerlash va monitoring uchun FIM dasturini "
                "Administrator sifatida ishga tushiring. Amal bajarilmadi.")
    return None
