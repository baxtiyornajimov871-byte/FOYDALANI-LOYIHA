"""Monitoring hodisalarini UTF-8 BOM bilan CSV hisobotga eksport qilish."""
from __future__ import annotations
import csv
from pathlib import Path
from fim_app.storage.database import Database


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
                fieldnames=["id", "created_at", "event_type", "path",
                            "old_sha256", "new_sha256", "details"],
                extrasaction="ignore",
            )
            writer.writeheader()
            writer.writerows(rows)
