"""Kataloglarni xatolarga chidamli rekursiv skanerlash."""
from __future__ import annotations
import os
import time
from pathlib import Path
from typing import NamedTuple
from fim_app.core.hash_engine import calculate_sha256

class ScanError(NamedTuple):
    path: str
    error: str

def _is_link_or_reparse(path: Path) -> bool:
    """Symlink va Windows junction/reparse-point obyektlarini kuzatuv daraxtidan chiqaradi."""
    info = path.lstat()
    if path.is_symlink():
        return True
    if getattr(info, "st_file_attributes", 0) & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction and is_junction())


def scan_directory(directory: str | Path, *, follow_symlinks: bool = False) -> dict[str, str]:
    """O'qiladigan fayllar uchun {absolyut_yo'l: SHA-256} qaytaradi."""
    results, _ = scan_directory_detailed(directory, follow_symlinks=follow_symlinks)
    return results

def _stable_sha256(path: Path, attempts: int = 3) -> str:
    """Xeshlash davomida fayl o'zgarmaganini stat orqali tasdiqlaydi."""
    last_error: OSError | None = None
    for attempt in range(attempts):
        try:
            before = path.stat()
            digest = calculate_sha256(path)
            after = path.stat()
            identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            if identity_before == identity_after:
                return digest
            last_error = OSError(f"Fayl xeshlash vaqtida o'zgardi: {path}")
        except OSError as exc:
            last_error = exc
        if attempt + 1 < attempts:
            time.sleep(0.1 * (attempt + 1))
    raise last_error or OSError(f"Faylni barqaror xeshlab bo'lmadi: {path}")


def scan_directory_detailed(directory: str | Path, *, follow_symlinks: bool = False) -> tuple[dict[str, str], list[ScanError]]:
    """Xeshlar va o'qib bo'lmagan fayllar xatolarini qaytaradi."""
    root = Path(directory).expanduser()
    if not root.exists():
        raise FileNotFoundError(f"Katalog topilmadi: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Katalog emas: {root}")
    results: dict[str, str] = {}
    errors: list[ScanError] = []
    def on_walk_error(error: OSError) -> None:
        errors.append(ScanError(str(error.filename or root), str(error)))
    for current, dirs, names in os.walk(root, topdown=True, onerror=on_walk_error, followlinks=follow_symlinks):
        safe_dirs = []
        for name in sorted(dirs):
            candidate = Path(current) / name
            try:
                if follow_symlinks or not _is_link_or_reparse(candidate):
                    safe_dirs.append(name)
            except OSError as exc:
                errors.append(ScanError(str(candidate), str(exc)))
        dirs[:] = safe_dirs
        for name in sorted(names):
            path = Path(current) / name
            try:
                if not follow_symlinks and _is_link_or_reparse(path):
                    continue
                if path.is_file():
                    results[str(path.resolve())] = _stable_sha256(path)
            except OSError as exc:
                errors.append(ScanError(str(path), str(exc)))
    return results, errors
