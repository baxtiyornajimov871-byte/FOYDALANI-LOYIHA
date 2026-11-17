"""Kataloglarni xatolarga chidamli va linklardan himoyalangan rekursiv skanerlash."""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import NamedTuple

from fim_app.core.hash_engine import calculate_sha256, has_reparse_component
from fim_app.core.exclusions import is_path_excluded


class ScanError(NamedTuple):
    path: str
    error: str


def _is_link_or_reparse(path: Path) -> bool:
    """Symlink, junction va boshqa Windows reparse-point obyektlarini aniqlaydi."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if os.path.islink(path):
        return True
    if getattr(info, "st_file_attributes", 0) & 0x400:
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction and is_junction())


def scan_directory(
    directory: str | Path, *, follow_symlinks: bool = False,
    excluded_patterns: tuple[str, ...] = (),
) -> dict[str, str]:
    """Faqat to‘liq skan muvaffaqiyatli bo‘lsa {absolyut_yo‘l: SHA-256} qaytaradi."""
    results, errors = scan_directory_detailed(
        directory, follow_symlinks=follow_symlinks,
        excluded_patterns=excluded_patterns,
    )
    if errors:
        preview = "; ".join(f"{item.path}: {item.error}" for item in errors[:5])
        suffix = f"; yana {len(errors) - 5} ta xato" if len(errors) > 5 else ""
        raise OSError(f"Jildni to‘liq tekshirish bajarilmadi: {preview}{suffix}")
    return results


def _stable_sha256(path: Path, attempts: int = 3) -> str:
    """Fayl identifikatori, metadata va yo‘l xavfsizligini xeshlash oldi/keyin tekshiradi."""
    if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 1:
        raise ValueError("Qayta urinishlar soni musbat butun son bo‘lishi kerak")
    last_error: OSError | None = None
    for attempt in range(attempts):
        try:
            if has_reparse_component(path):
                raise OSError(f"Ramziy havola yoki maxsus yo‘naltirilgan manzil rad etildi: {path}")
            before = path.stat()
            digest = calculate_sha256(path)
            if has_reparse_component(path):
                raise OSError(f"Xeshlash davomida manzil ramziy havola yoki maxsus yo‘naltirilgan manzil bilan almashtirildi: {path}")
            after = path.stat()
            identity_before = (before.st_dev, before.st_ino, before.st_size,
                               before.st_mtime_ns, before.st_ctime_ns)
            identity_after = (after.st_dev, after.st_ino, after.st_size,
                              after.st_mtime_ns, after.st_ctime_ns)
            if identity_before == identity_after:
                return digest
            last_error = OSError(f"Fayl xeshlash vaqtida o‘zgardi: {path}")
        except OSError as exc:
            last_error = exc
        if attempt + 1 < attempts:
            time.sleep(0.1 * (attempt + 1))
    raise last_error or OSError(f"Faylni barqaror xeshlab bo‘lmadi: {path}")


def scan_directory_detailed(
    directory: str | Path, *, follow_symlinks: bool = False,
    excluded_patterns: tuple[str, ...] = (),
) -> tuple[dict[str, str], list[ScanError]]:
    """Xeshlar va o‘qib bo‘lmagan fayllar xatolarini qaytaradi.

    Symlink/junction bo‘ylab yurish xavfsizlik sababli qo‘llab-quvvatlanmaydi.
    follow_symlinks=True aniq ValueError bilan rad etiladi.
    """
    if follow_symlinks:
        raise ValueError(
            "Xavfsizlik sababli symlink/junction bo‘ylab skanerlash qo‘llab-quvvatlanmaydi"
        )
    root = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
    if not root.exists():
        raise FileNotFoundError(f"Jild topilmadi: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Katalog emas: {root}")
    if not follow_symlinks and has_reparse_component(root):
        raise OSError(f"Kuzatuvning asosiy jildi ramziy havola yoki maxsus yo‘naltirilgan manzil bo‘lishi mumkin emas: {root}")

    results: dict[str, str] = {}
    errors: list[ScanError] = []

    def on_walk_error(error: OSError) -> None:
        errors.append(ScanError(str(error.filename or root), str(error)))

    for current, dirs, names in os.walk(
        root, topdown=True, onerror=on_walk_error, followlinks=False
    ):
        safe_dirs: list[str] = []
        for name in sorted(dirs):
            candidate = Path(current) / name
            try:
                relative = candidate.relative_to(root).as_posix()
                if is_path_excluded(relative, excluded_patterns, is_directory=True):
                    continue
                if not _is_link_or_reparse(candidate):
                    safe_dirs.append(name)
            except OSError as exc:
                errors.append(ScanError(str(candidate), str(exc)))
        dirs[:] = safe_dirs

        for name in sorted(names):
            path = Path(current) / name
            try:
                relative = path.relative_to(root).as_posix()
                if is_path_excluded(relative, excluded_patterns):
                    continue
                if _is_link_or_reparse(path):
                    continue
                if path.is_file():
                    digest = _stable_sha256(path)
                    # resolve() ishlatilmaydi: symlink yo'nalishini skanerlashdan keyin
                    # qayta yechib, boshqa fayl yo'lini baseline'ga yozib qo'ymaslik uchun.
                    results[os.path.normcase(os.path.abspath(os.fspath(path)))] = digest
            except OSError as exc:
                errors.append(ScanError(str(path), str(exc)))
    return results, errors
