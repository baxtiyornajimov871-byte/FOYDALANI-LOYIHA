"""Katta fayllar uchun xotirani tejaydigan SHA-256 hisoblash."""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path


def calculate_sha256(file_path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Ochiq fayl deskriptori orqali SHA-256 hisoblaydi va xeshlash paytidagi o'zgarishni aniqlaydi."""
    path = Path(file_path)
    if chunk_size < 1:
        raise ValueError("chunk_size kamida 1 bayt bo'lishi kerak")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise OSError(f"Oddiy fayl emas yoki symlink orqali ochishga urinish: {path}")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while chunk := stream.read(chunk_size):
                digest.update(chunk)
        after = os.fstat(fd)
        try:
            current_path = path.stat()
        except FileNotFoundError as exc:
            raise OSError(f"Fayl xeshlash vaqtida manzildan yo'qoldi: {path}") from exc
        identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        identity_path = (current_path.st_dev, current_path.st_ino, current_path.st_size, current_path.st_mtime_ns)
        if identity_before != identity_after or identity_after != identity_path:
            raise OSError(f"Fayl xeshlash vaqtida o'zgardi yoki almashtirildi: {path}")
        return digest.hexdigest()
    finally:
        os.close(fd)
