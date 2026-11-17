"""Trusted baseline va joriy skan natijalarini taqqoslash uchun sof yordamchi funksiya."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Mapping


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _validated_path(raw_path: object, label: str) -> tuple[str, str]:
    try:
        value = os.fspath(raw_path)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} fayl manzili noto‘g‘ri.") from exc
    if not isinstance(value, str) or not value.strip() or "\\x00" in value:
        raise ValueError(f"{label} fayl manzili bo‘sh yoki noto‘g‘ri.")
    try:
        path = os.path.abspath(value)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{label} fayl manzilini me’yorlashtirib bo‘lmadi.") from exc
    return path, os.path.normcase(path)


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
        if not isinstance(row, Mapping):
            raise ValueError("Etalon yozuvi lug‘at ko‘rinishida bo‘lishi kerak.")
        path, key = _validated_path(row.get("path"), "Etalondagi")
        digest = row.get("sha256")
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise ValueError("Etalondagi SHA-256 qiymati 64 ta o‘n oltilik belgidan iborat bo‘lishi kerak.")
        if key in expected:
            raise ValueError(f"Etalonda takroriy fayl manzili aniqlandi: {path}")
        expected[key] = (path, digest.lower())

    if not isinstance(current_hashes, Mapping):
        raise ValueError("Joriy skan natijasi fayl manzili va SHA-256 xaritasi bo‘lishi kerak.")
    current: dict[str, tuple[str, str]] = {}
    for raw_path, raw_digest in current_hashes.items():
        path, key = _validated_path(raw_path, "Joriy skandagi")
        if not isinstance(raw_digest, str) or not _SHA256_RE.fullmatch(raw_digest):
            raise ValueError("Joriy skandagi SHA-256 qiymati 64 ta o‘n oltilik belgidan iborat bo‘lishi kerak.")
        if key in current:
            raise ValueError(f"Joriy skanda takroriy fayl manzili aniqlandi: {path}")
        current[key] = (path, raw_digest.lower())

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
