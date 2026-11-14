"""Trusted baseline va joriy skan natijalarini taqqoslash uchun sof yordamchi funksiya."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Mapping


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class FileIntegrityDiff:
    """Etalondan farq qiladigan fayllarning aniq ro‘yxati."""

    missing: tuple[tuple[str, str], ...]
    modified: tuple[tuple[str, str, str], ...]
    created: tuple[tuple[str, str], ...]

    @property
    def total(self) -> int:
        return len(self.missing) + len(self.modified) + len(self.created)


def compare_baseline_to_scan(
    baseline_rows: list[Mapping[str, Any]],
    current_hashes: Mapping[str, str],
) -> FileIntegrityDiff:
    """Etalon va to‘liq skan natijalarini yo‘l hamda SHA-256 bo‘yicha solishtiradi.

    Fayl tizimiga yozmaydi va bazani o‘zgartirmaydi. Takroriy yo‘l yoki noto‘g‘ri
    SHA-256 qiymatini jim qabul qilmasdan xato qaytaradi.
    """
    expected: dict[str, tuple[str, str]] = {}
    for row in baseline_rows:
        raw_path = os.fspath(row.get("path") or "")
        digest = str(row.get("sha256") or "")
        if not raw_path or not _SHA256_RE.fullmatch(digest):
            raise ValueError("Etalondagi fayl manzili yoki SHA-256 qiymati noto‘g‘ri.")
        path = os.path.abspath(raw_path)
        if not path or not _SHA256_RE.fullmatch(digest):
            raise ValueError(f"Etalondagi fayl manzili yoki SHA-256 qiymati noto‘g‘ri: {path}")
        key = os.path.normcase(path)
        if key in expected:
            raise ValueError(f"Etalonda takroriy fayl manzili aniqlandi: {path}")
        expected[key] = (path, digest.lower())

    current: dict[str, tuple[str, str]] = {}
    for raw_path, raw_digest in current_hashes.items():
        raw_path = os.fspath(raw_path)
        digest = str(raw_digest or "")
        if not raw_path or not _SHA256_RE.fullmatch(digest):
            raise ValueError("Joriy skandagi fayl manzili yoki SHA-256 qiymati noto‘g‘ri.")
        path = os.path.abspath(raw_path)
        if not path or not _SHA256_RE.fullmatch(digest):
            raise ValueError(f"Joriy skandagi fayl manzili yoki SHA-256 qiymati noto‘g‘ri: {path}")
        key = os.path.normcase(path)
        if key in current:
            raise ValueError(f"Joriy skanda takroriy fayl manzili aniqlandi: {path}")
        current[key] = (path, digest.lower())

    missing = tuple(
        expected[key] for key in sorted(expected.keys() - current.keys())
    )
    created = tuple(
        current[key] for key in sorted(current.keys() - expected.keys())
    )
    modified = tuple(
        (expected[key][0], expected[key][1], current[key][1])
        for key in sorted(expected.keys() & current.keys())
        if expected[key][1] != current[key][1]
    )
    return FileIntegrityDiff(missing=missing, modified=modified, created=created)
