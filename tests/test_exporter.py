import csv
from pathlib import Path

from fim_app.reports.exporter import ReportExporter
from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database


def test_csv_export_neutralizes_formula_injection(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", '=HYPERLINK("https://example.invalid")')
    destination = tmp_path / "report.csv"
    ReportExporter(database).export_csv(destination)
    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["path"].startswith("'=")
