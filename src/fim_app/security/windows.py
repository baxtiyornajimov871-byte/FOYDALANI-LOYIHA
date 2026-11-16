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
        return False, f"Jild topilmadi: {path}"
    if not path.is_dir():
        return False, f"Ko‘rsatilgan manzil jild emas: {path}"
    if has_reparse_component(path):
        return False, (
            "Jild yoki unga olib boruvçi yo‘llardan birida ramziy havola yoki maxsus yo‘naltirish mavjud. "
            "Xavfsiz kuzatuv uchun oddiy jild tanlang."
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
                            f"Ichki fayl yoki jild ruxsatini tekshirishda xatolik "
                            f"({entry.path}): {exc}"
                        )
        except PermissionError:
            return False, f"Ichki jildga kirish ruxsati yetarli emas: {current}"
        except OSError as exc:
            return False, f"Jildni o‘qishda xatolik ({current}): {exc}"
    return True, None


def protected_path_warning(directory: str | Path) -> str | None:
    """Do not demand elevation solely because a path is under a protected root.

    INTEGRIX reads and observes files; it does not need administrator rights
    when the current token already has the required access. The caller must
    run check_directory_access() and the actual scan, which fail closed on
    inaccessible content. Windows ACLs/UAC are never modified or bypassed here.
    """
    del directory  # Kept for API compatibility with existing UI call sites.
    return None
