"""CSV hisobotlari haqiqiy ma’lumotlarni eksport qilishi va formula injection'ni to‘sishi kerak."""
from __future__ import annotations

import csv
from pathlib import Path

from fim_app.reports.exporter import ReportExporter
from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def _database(tmp_path: Path) -> Database:
    database = Database(
        tmp_path / "fim.db",
        integrity=BaselineIntegrity(tmp_path / "security.key"),
    )
    database.initialize()
    return database


def test_baseline_csv_exports_only_verified_rows_and_neutralizes_formulas(tmp_path: Path) -> None:
    database = _database(tmp_path)
    root = tmp_path / "watched"
    root.mkdir()
    database.replace_baseline(
        [{"path": "=formula.txt", "sha256": "a" * 64, "size": 42, "mtime_ns": 1}],
        root=root,
        exclusions=(),
    )

    destination = tmp_path / "baseline.csv"
    ReportExporter(database).export_baseline_csv(destination)

    with destination.open("r", encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))

    assert len(rows) == 1
    assert rows[0]["Fayl manzili"] == "'=formula.txt"
    assert rows[0]["SHA-256 xeshi"] == "a" * 64
    assert rows[0]["Hajmi (bayt)"] == "42"


def test_event_csv_neutralizes_formula_injection_in_user_controlled_fields(tmp_path: Path) -> None:
    database = _database(tmp_path)
    database.add_event(
        "CREATED",
        "=HYPERLINK(\"https://example.invalid\")",
        details="  +SUM(1,2)",
    )

    destination = tmp_path / "events.csv"
    ReportExporter(database).export_csv(destination)

    with destination.open("r", encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))

    assert len(rows) == 1
    assert rows[0]["Fayl manzili"].startswith("'=")
    assert rows[0]["Izoh"].startswith("'  +")
