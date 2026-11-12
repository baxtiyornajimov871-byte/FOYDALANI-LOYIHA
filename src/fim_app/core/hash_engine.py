"""Katta fayllar uchun xotirani tejaydigan va yo'l almashtirishni tekshiradigan SHA-256."""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

_REPARSE_POINT = 0x400


def has_reparse_component(file_path: str | Path) -> bool:
    """Yo'lning o'zi yoki ota kataloglaridan biri symlink/junction bo'lsa True."""
    path = Path(os.path.abspath(os.fspath(file_path)))
    for component in (path, *path.parents):
        try:
            info = component.lstat()
        except FileNotFoundError:
            # Yo'lning hali mavjud bo'lmagan oxirgi qismini tekshirishda
            # mavjud ota kataloglar ham baribir ko'rib chiqiladi.
            continue
        if stat.S_ISLNK(info.st_mode):
            return True
        if getattr(info, "st_file_attributes", 0) & _REPARSE_POINT:
            return True
        is_junction = getattr(component, "is_junction", None)
        if is_junction is not None and is_junction():
            return True
    return False


def _identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def calculate_sha256(file_path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Faylni bo'laklab xeshlaydi; yo'l linklari va xeshlash paytidagi o'zgarishni rad etadi."""
    if chunk_size < 1:
        raise ValueError("chunk_size kamida 1 bayt bo'lishi kerak")
    path = Path(os.path.abspath(os.fspath(file_path)))
    if has_reparse_component(path):
        raise OSError(f"Symlink yoki reparse-point yo'l rad etildi: {path}")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise OSError(f"Oddiy fayl emas: {path}")
        if has_reparse_component(path):
            raise OSError(f"Fayl ochilgandan keyin yo'l reparse-point bo'ldi: {path}")

        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                digest.update(chunk)

        after = os.fstat(fd)
        if has_reparse_component(path):
            raise OSError(f"Xeshlash davomida yo'l reparse-point bilan almashtirildi: {path}")
        current_path = path.stat()
        if _identity(before) != _identity(after) or _identity(after) != _identity(current_path):
            raise OSError(f"Fayl xeshlash vaqtida o'zgardi yoki almashtirildi: {path}")
        return digest.hexdigest()
    finally:
        os.close(fd)
