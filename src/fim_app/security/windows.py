"""Windows administrator huquqi va himoyalangan kataloglarni tekshirish."""
from __future__ import annotations
import ctypes
import os
import platform
from pathlib import Path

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
    path = Path(directory).expanduser()
    if not path.exists():
        return False, f"Katalog topilmadi: {path}"
    if not path.is_dir():
        return False, f"Ko'rsatilgan yo'l katalog emas: {path}"
    # Barcha ichki kataloglar tekshiriladi; symlink orqali tashqi daraxtga kirmaymiz.
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                    except OSError as exc:
                        return False, f"Ichki katalog ruxsatini tekshirishda xatolik ({entry.path}): {exc}"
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
