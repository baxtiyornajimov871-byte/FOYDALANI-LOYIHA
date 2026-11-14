"""Etalon bilan to‘liq fayl solishtiruvi va audit natijalarini atomik qayd etish."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from fim_app.core.exclusions import ExclusionPolicy
from fim_app.core.hash_engine import has_reparse_component
from fim_app.core.integrity import FileIntegrityDiff, compare_baseline_to_scan
from fim_app.core.scanner import scan_directory_detailed
from fim_app.storage.database import Database


@dataclass(frozen=True)
class FullIntegrityScanResult:
    scanned_files: int
    difference: FileIntegrityDiff
    journal_error: str | None = None

    @property
    def sample_paths(self) -> tuple[str, ...]:
        return (
            tuple(path for path, _digest in self.difference.missing[:4])
            + tuple(path for path, _old, _new in self.difference.modified[:4])
            + tuple(path for path, _digest in self.difference.created[:4])
        )


def perform_full_integrity_scan(
    database: Database,
    directory: str | Path,
    patterns: Iterable[str],
    *,
    exclusion_policy: ExclusionPolicy | None = None,
) -> FullIntegrityScanResult:
    """Barcha fayllarni ishonchli etalon bilan solishtiradi va farqlarni HMAC jurnaliga yozadi.

    Qisman skan natijasi hech qachon audit farqi sifatida qayd etilmaydi. Etalon
    o‘zgartirilmaydi; u tekshiruv boshida va oxirida bitta SQLite snapshot bilan
    tasdiqlanadi. Jurnal yozuvi bitta atomik bulk tranzaksiyada bajariladi.
    """
    root = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
    if has_reparse_component(root):
        raise PermissionError("Kuzatuv jildi ramziy havola yoki maxsus yo‘naltirilgan manzilga aylangan.")
    root_before = root.stat()
    root_identity = (root_before.st_dev, root_before.st_ino)

    expected_exclusions = tuple(str(item) for item in patterns)
    baseline_rows, baseline_signature = database.get_trusted_baseline_snapshot(
        root, expected_exclusions, include_signature=True,
    )
    if not database.verify_event_integrity():
        raise PermissionError("Nazorat jurnalining HMAC zanjiri yoki himoya belgisi haqiqiy emas.")

    current_hashes, errors = scan_directory_detailed(
        root, excluded_patterns=expected_exclusions,
    )
    root_after = root.stat()
    if (
        has_reparse_component(root)
        or (root_identity[1] > 0 and root_identity != (root_after.st_dev, root_after.st_ino))
    ):
        raise RuntimeError("To‘liq tekshiruv davomida kuzatuv jildi boshqa obyekt bilan almashtirildi.")
    if errors:
        details = "\n".join(f"{item.path}: {item.error}" for item in errors[:12])
        extra = f"\nYana {len(errors) - 12} ta xato." if len(errors) > 12 else ""
        raise RuntimeError(
            f"Tekshiruv to‘liq bajarilmadi: {len(errors)} ta fayl/jild xatosi. "
            "Qisman natijadan noto‘g‘ri xulosa chiqarmaslik uchun hodisalar yozilmadi.\n\n"
            + details + extra
        )
    if exclusion_policy is not None and exclusion_policy.load() != expected_exclusions:
        raise RuntimeError("Tekshiruv davomida istisno qoidalari o‘zgardi; natija bekor qilindi.")

    baseline_after, signature_after = database.get_trusted_baseline_snapshot(
        root, expected_exclusions, include_signature=True,
    )
    if baseline_after != baseline_rows or signature_after != baseline_signature:
        raise PermissionError(
            "Tekshiruv davomida etalon, uning jild bog‘lanishi yoki istisno siyosati o‘zgardi."
        )

    difference = compare_baseline_to_scan(baseline_rows, current_hashes)
    events: list[dict[str, object]] = []
    for path, old_digest in difference.missing:
        events.append({
            "event_type": "DELETED",
            "path": path,
            "old_sha256": old_digest,
            "details": "To‘liq tekshiruvda etalondagi fayl kuzatuv jildida topilmadi.",
        })
    for path, old_digest, new_digest in difference.modified:
        events.append({
            "event_type": "FILE_INTEGRITY_MISMATCH",
            "path": path,
            "old_sha256": old_digest,
            "new_sha256": new_digest,
            "details": "To‘liq tekshiruvda faylning joriy SHA-256 xeshi etalon bilan mos kelmadi.",
        })
    for path, new_digest in difference.created:
        events.append({
            "event_type": "CREATED",
            "path": path,
            "new_sha256": new_digest,
            "details": "To‘liq tekshiruvda etalonda bo‘lmagan yangi fayl aniqlandi.",
        })
    events.append({
        "event_type": "FULL_SCAN_COMPLETED",
        "path": str(root),
        "details": (
            f"To‘liq solishtirish yakunlandi; tekshirilgan fayllar={len(current_hashes)}; "
            f"o‘zgargan={len(difference.modified)}; o‘chirilgan={len(difference.missing)}; "
            f"yangi={len(difference.created)}. Etalon avtomatik o‘zgartirilmadi."
        ),
    })

    journal_error = None
    try:
        database.add_events(
            events, expected_baseline_signature=baseline_signature,
        )
    except Exception as exc:
        journal_error = str(exc)
    return FullIntegrityScanResult(
        scanned_files=len(current_hashes),
        difference=difference,
        journal_error=journal_error,
    )
