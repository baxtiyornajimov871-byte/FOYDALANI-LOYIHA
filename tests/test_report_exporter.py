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



def test_html_report_exports_escaped_event_data_and_summary_counts(tmp_path: Path) -> None:
    database = _database(tmp_path)
    database.add_event(
        "RANSOMWARE_SUSPECTED",
        '<script>alert("x")</script>',
        details='<img src=x onerror="alert(1)">',
    )
    database.add_event("RETRY", "C:/files/retry.txt")
    destination = tmp_path / "security-report.html"

    ReportExporter(database).export_html(destination)
    report = destination.read_text(encoding="utf-8")

    assert '<script>alert("x")</script>' not in report
    assert '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;' in report
    assert '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;' in report
    assert "Jami: 2; jiddiy: 1; o‘rta: 1." in report
    assert '<html lang="uz">' in report
    assert "<h2>Hodisalar tarkibi</h2>" in report
    assert "To‘lov dasturi hujumi alomati" in report
    assert "50.0%" in report
    assert "Chop etish / PDF saqlash" in report
    assert "__BREAKDOWN__" not in report
    assert report.count("<h2>Hodisalarning batafsil ro‘yxati</h2>") == 1


def test_html_report_refuses_to_replace_protected_database(tmp_path: Path) -> None:
    import pytest

    database = _database(tmp_path)
    before = database.database_path.read_bytes()
    with pytest.raises(ValueError, match="himoyalangan"):
        ReportExporter(database).export_html(database.database_path)
    assert database.database_path.read_bytes() == before
    assert database.verify_event_integrity()



def test_html_report_refuses_to_replace_legacy_signature_sidecar(tmp_path: Path) -> None:
    import pytest

    database = _database(tmp_path)
    database.signature_path.write_bytes(b"protected-signature")
    before = database.signature_path.read_bytes()

    with pytest.raises(ValueError, match="himoyalangan"):
        ReportExporter(database).export_html(database.signature_path)

    assert database.signature_path.read_bytes() == before



def test_html_report_supports_empty_verified_journal(tmp_path: Path) -> None:
    database = _database(tmp_path)
    destination = tmp_path / "empty-report.html"

    ReportExporter(database).export_html(destination)
    report = destination.read_text(encoding="utf-8")

    assert "Jami hodisalar" in report
    assert "Jiddiy xavf" in report
    assert "O‘rta xavf" in report
    assert "Hozircha hodisa mavjud emas" in report
    assert "Jami: 0; jiddiy: 0; o‘rta: 0." in report


def test_html_report_does_not_create_temp_output_if_journal_verification_fails(
    tmp_path: Path, monkeypatch,
) -> None:
    database = _database(tmp_path)

    def fail_events(*_args, **_kwargs):
        raise RuntimeError("journal verification failed")

    monkeypatch.setattr(database, "iter_events", fail_events)
    destination = tmp_path / "must-not-exist.html"

    import pytest
    with pytest.raises(RuntimeError, match="journal verification failed"):
        ReportExporter(database).export_html(destination)

    assert not destination.exists()
    assert not list(tmp_path.glob(".must-not-exist.html.*.tmp"))



def test_html_report_contains_accessible_client_side_filters_and_row_metadata(tmp_path: Path) -> None:
    database = _database(tmp_path)
    database.add_event("RANSOMWARE_SUSPECTED", "C:/watch/locked.txt", details="Threat signal")
    destination = tmp_path / "filtered-report.html"

    ReportExporter(database).export_html(destination)
    report = destination.read_text(encoding="utf-8")

    assert 'id="reportSearch"' in report
    assert 'id="reportRisk"' in report
    assert 'id="reportFrom"' in report
    assert 'id="reportTo"' in report
    assert 'id="reportReset"' in report
    assert 'data-risk="JIDDIY"' in report
    assert 'data-date="' in report
    assert 'aria-live="polite"' in report
    assert 'row.hidden=!ok' in report



def test_pdf_report_creates_standalone_document_with_verified_event_content(tmp_path: Path) -> None:
    database = _database(tmp_path)
    database.add_event(
        "RANSOMWARE_SUSPECTED",
        "C:/watch/locked.txt",
        details="Fayl o‘zgartirilgan",
    )
    destination = tmp_path / "security-report.pdf"

    ReportExporter(database).export_pdf(destination)

    content = destination.read_bytes()
    assert content.startswith(b"%PDF-")
    assert len(content) > 1000
    assert b"%%EOF" in content[-2048:]
    assert not list(tmp_path.glob(".security-report.pdf.*.tmp"))


def test_pdf_report_supports_empty_journal_and_protects_database(tmp_path: Path) -> None:
    import pytest

    database = _database(tmp_path)
    destination = tmp_path / "empty-report.pdf"
    ReportExporter(database).export_pdf(destination)
    assert destination.read_bytes().startswith(b"%PDF-")

    original = database.database_path.read_bytes()
    with pytest.raises(ValueError, match="himoyalangan"):
        ReportExporter(database).export_pdf(database.database_path)
    assert database.database_path.read_bytes() == original


def test_pdf_report_does_not_publish_output_when_journal_verification_fails(
    tmp_path: Path, monkeypatch,
) -> None:
    import pytest

    database = _database(tmp_path)

    def fail_events(*_args, **_kwargs):
        raise RuntimeError("journal verification failed")

    monkeypatch.setattr(database, "iter_events", fail_events)
    destination = tmp_path / "invalid-journal.pdf"
    with pytest.raises(RuntimeError, match="jou"):
        ReportExporter(database).export_pdf(destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".invalid-journal.pdf.*.tmp"))
