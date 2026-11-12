"""Monitoring hodisalarini xavfsiz, atomik UTF-8 CSV hisobotga eksport qilish."""
from __future__ import annotations

import csv
import os
import tempfile
from pathlib import Path
from fim_app.storage.database import Database
from fim_app.core.risk import classify_event_risk


def _safe_spreadsheet_cell(value):
    """Excel/LibreOffice formula injection'ni oldini olish uchun xavfli matnni neytrallaydi."""
    if not isinstance(value, str):
        return value
    stripped = value.lstrip()
    if stripped.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


class ReportExporter:
    def __init__(self, database: Database) -> None:
        self.database = database

    def export_csv(self, destination: str | Path) -> None:
        """Hisobotni vaqtinchalik faylga yozib, muvaffaqiyatli bo'lgach atomik almashtiradi."""
        target = Path(os.path.abspath(os.path.expanduser(os.fspath(destination))))
        if target.exists() and target.is_dir():
            raise IsADirectoryError(f"Hisobot manzili katalog: {target}")
        if target.is_symlink():
            raise OSError(f"Hisobot manzili symlink bo'lishi mumkin emas: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", newline="", encoding="utf-8-sig") as stream:
                writer = csv.DictWriter(
                    stream,
                    fieldnames=["id", "created_at", "event_type", "risk_level", "path",
                                "old_sha256", "new_sha256", "details"],
                    extrasaction="ignore",
                    lineterminator="\r\n",
                )
                writer.writeheader()
                for row in self.database.iter_events(batch_size=512):
                    safe_row = {
                        key: _safe_spreadsheet_cell(row.get(key))
                        for key in writer.fieldnames
                    }
                    safe_row["risk_level"] = classify_event_risk(row.get("event_type", ""))
                    writer.writerow(safe_row)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
