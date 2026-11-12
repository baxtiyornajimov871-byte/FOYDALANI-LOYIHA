"""Monitoring hodisalarini UTF-8 BOM bilan CSV hisobotga eksport qilish."""
from __future__ import annotations
import csv
from pathlib import Path
from fim_app.storage.database import Database
from fim_app.core.risk import classify_event_risk


def _safe_spreadsheet_cell(value):
    """Excel/LibreOffice formula injection'ni oldini olish uchun xavfli matnni neytrallaydi."""
    if not isinstance(value, str):
        return value
    stripped = value.lstrip()
    if stripped.startswith(("=", "+", "-", "@", chr(9), chr(13))):
        return "'" + value
    return value


class ReportExporter:
    def __init__(self, database: Database) -> None:
        self.database = database

    def export_csv(self, destination: str | Path) -> None:
        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        rows = self.database.get_events(1000000)
        with target.open("w", newline="", encoding="utf-8-sig") as stream:
            writer = csv.DictWriter(
                stream,
                fieldnames=["id", "created_at", "event_type", "risk_level", "path",
                            "old_sha256", "new_sha256", "details"],
                extrasaction="ignore",
            )
            writer.writeheader()
            for row in rows:
                safe_row = {key: _safe_spreadsheet_cell(row.get(key)) for key in writer.fieldnames}
                safe_row["risk_level"] = classify_event_risk(row.get("event_type", ""))
                writer.writerow(safe_row)
