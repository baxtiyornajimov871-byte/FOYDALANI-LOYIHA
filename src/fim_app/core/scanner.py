"""Kataloglarni xatolarga chidamli rekursiv skanerlash."""
from __future__ import annotations
import os
from pathlib import Path
from typing import NamedTuple
from fim_app.core.hash_engine import calculate_sha256

class ScanError(NamedTuple):
    path: str
    error: str

def scan_directory(directory: str | Path, *, follow_symlinks: bool = False) -> dict[str, str]:
    """O'qiladigan fayllar uchun {absolyut_yo'l: SHA-256} qaytaradi."""
    results, _ = scan_directory_detailed(directory, follow_symlinks=follow_symlinks)
    return results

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
        dirs[:] = sorted(name for name in dirs if follow_symlinks or not (Path(current) / name).is_symlink())
        for name in sorted(names):
            path = Path(current) / name
            try:
                if path.is_symlink() and not follow_symlinks:
                    continue
                if path.is_file():
                    results[str(path.resolve())] = calculate_sha256(path)
            except OSError as exc:
                errors.append(ScanError(str(path), str(exc)))
    return results, errors
