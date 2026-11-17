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
    assert rows[0]["Fayl manzili"].startswith("'=")



def test_csv_export_includes_risk_level(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("SECURITY_ERROR", "C:/protected/file.dll")
    destination = tmp_path / "risk-report.csv"
    ReportExporter(database).export_csv(destination)
    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["Xavf darajasi"] == "JIDDIY"


def test_iter_events_streams_all_verified_rows_in_descending_order(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    for index in range(7):
        database.add_event("CREATED", f"file-{index}.txt")
    rows = list(database.iter_events(batch_size=2))
    assert [row["path"] for row in rows] == [
        f"file-{index}.txt" for index in reversed(range(7))
    ]
    assert all(row["integrity_status"] == "HMAC bilan tasdiqlangan" for row in rows)


def test_iter_events_rejects_tampered_journal_before_yielding(tmp_path: Path) -> None:
    import sqlite3
    import pytest

    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "original.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=1")
    with pytest.raises(PermissionError):
        list(database.iter_events(batch_size=1))



def test_csv_export_uses_new_uzbek_alphabet_for_medium_risk(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("RETRY", "C:/files/sample.txt")
    destination = tmp_path / "medium-risk.csv"
    ReportExporter(database).export_csv(destination)
    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["Xavf darajasi"] == "O‘RTA"



def test_csv_export_does_not_expose_untranslated_event_codes(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("UNRECOGNIZED_INTERNAL_EVENT", "C:/files/sample.txt")
    destination = tmp_path / "unknown-event.csv"
    ReportExporter(database).export_csv(destination)
    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["Hodisa turi"] == "BOSHQA HODISA"


def test_csv_export_translates_ransomware_and_exclusion_events(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("RANSOMWARE_SUSPECTED", "C:/watched")
    database.add_event("EXCLUSIONS_UPDATED", "exclusions.json")
    destination = tmp_path / "security-events.csv"
    ReportExporter(database).export_csv(destination)
    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    labels = {row["Hodisa turi"] for row in rows}
    assert "To‘lov dasturi hujumi alomati" in labels
    assert "Kuzatuv istisnolari yangilandi" in labels
    assert all(row["Xavf darajasi"] == "JIDDIY" for row in rows if row["Hodisa turi"] == "To‘lov dasturi hujumi alomati")

def test_bulk_event_insert_preserves_hmac_chain_and_anchor(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()

    event_ids = database.add_events([
        {"event_type": "CREATED", "path": "first.txt"},
        {
            "event_type": "FILE_INTEGRITY_MISMATCH",
            "path": "changed.txt",
            "old_sha256": "a" * 64,
            "new_sha256": "b" * 64,
            "details": "Bulk tekshiruv",
        },
        {"event_type": "DELETED", "path": "missing.txt"},
    ])

    assert len(event_ids) == 3
    assert event_ids == sorted(event_ids)
    assert database.verify_event_integrity()
    rows = list(database.iter_events(batch_size=2))
    assert [row["path"] for row in rows] == ["missing.txt", "changed.txt", "first.txt"]
    assert all(row["integrity_status"] == "HMAC bilan tasdiqlangan" for row in rows)


def test_bulk_event_insert_rejects_invalid_item_without_partial_writes(tmp_path: Path) -> None:
    import pytest

    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    before = database.count_events()

    with pytest.raises(ValueError):
        database.add_events([
            {"event_type": "CREATED", "path": "valid.txt"},
            {"event_type": "", "path": "invalid.txt"},
        ])

    assert database.count_events() == before
    assert database.verify_event_integrity()

def test_file_integrity_mismatch_is_exported_as_high_risk(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event(
        "FILE_INTEGRITY_MISMATCH",
        "C:/watched/changed.txt",
        old_sha256="a" * 64,
        new_sha256="b" * 64,
    )
    destination = tmp_path / "file-mismatch.csv"

    ReportExporter(database).export_csv(destination)

    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["Hodisa turi"] == "Fayl yaxlitligi etalonga mos emas"
    assert rows[0]["Xavf darajasi"] == "YUQORI"

def test_bulk_event_insert_refuses_to_extend_a_tampered_journal(tmp_path: Path) -> None:
    import sqlite3
    import pytest

    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "original.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=1")

    with pytest.raises(PermissionError):
        database.add_events([{"event_type": "CREATED", "path": "new.txt"}])

    with sqlite3.connect(database_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1

def test_bulk_event_insert_revalidates_the_exact_baseline_snapshot(tmp_path: Path) -> None:
    import sqlite3
    import pytest

    database_path = tmp_path / "fim.db"
    root = tmp_path / "watched"
    root.mkdir()
    file_path = root / "sample.txt"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline(
        [{"path": str(file_path), "sha256": "a" * 64}],
        root=root,
        exclusions=(),
    )
    trusted_rows, trusted_signature = database.get_trusted_baseline_snapshot(
        root, (), include_signature=True,
    )
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "UPDATE baseline SET sha256=? WHERE path=?",
            ("b" * 64, trusted_rows[0]["path"]),
        )

    with pytest.raises(PermissionError):
        database.add_events(
            [{"event_type": "FULL_SCAN_COMPLETED", "path": str(root)}],
            expected_baseline_signature=trusted_signature,
        )

    assert database.count_events() == 0

def test_json_export_contains_verified_audit_metadata_and_unicode(tmp_path: Path) -> None:
    import json

    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event(
        "FILE_INTEGRITY_MISMATCH",
        "C:/fayllar/o‘quv.txt",
        old_sha256="a" * 64,
        new_sha256="b" * 64,
        details="Etalon bilan mos kelmadi",
    )
    destination = tmp_path / "audit.json"

    ReportExporter(database).export_json(destination)

    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["format"] == "INTEGRIX-AUDIT-1"
    assert len(payload["generated_at"]) >= 20
    assert payload["events"][0]["event_type"] == "FILE_INTEGRITY_MISMATCH"
    assert payload["events"][0]["event_type_label"] == "Fayl yaxlitligi etalonga mos emas"
    assert payload["events"][0]["risk_level"] == "YUQORI"
    assert payload["events"][0]["integrity_status"] == "HMAC bilan tasdiqlangan"
    assert len(payload["events"][0]["event_hmac"]) == 64
    assert payload["events"][0]["previous_hmac"] == "GENESIS"
    assert payload["events"][0]["path"] == "C:/fayllar/o‘quv.txt"


def test_json_export_does_not_replace_existing_report_when_journal_is_tampered(tmp_path: Path) -> None:
    import sqlite3
    import pytest

    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "trusted.txt")
    destination = tmp_path / "audit.json"
    destination.write_text("old-valid-report", encoding="utf-8")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=1")

    with pytest.raises(PermissionError):
        ReportExporter(database).export_json(destination)

    assert destination.read_text(encoding="utf-8") == "old-valid-report"
    assert not list(tmp_path.glob(".audit.json.*.tmp"))

def test_baseline_replacement_and_audit_event_commit_atomically(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    root = tmp_path / "watched"
    root.mkdir()
    target = root / "sample.txt"

    count = database.replace_baseline(
        [{"path": str(target), "sha256": "a" * 64, "size": 10}],
        root=root,
        exclusions=(),
        audit_event={
            "event_type": "BASELINE_CREATED",
            "path": str(root),
            "details": "Etalon va audit bir tranzaksiyada",
        },
    )

    assert count == 1
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    events = list(database.iter_events())
    assert len(events) == 1
    assert events[0]["event_type"] == "BASELINE_CREATED"
    assert events[0]["integrity_status"] == "HMAC bilan tasdiqlangan"


def test_baseline_is_not_replaced_if_audit_journal_is_tampered(tmp_path: Path) -> None:
    import sqlite3
    import pytest

    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    root = tmp_path / "watched"
    root.mkdir()
    old_file = root / "old.txt"
    new_file = root / "new.txt"
    database.replace_baseline(
        [{"path": str(old_file), "sha256": "a" * 64}],
        root=root,
        exclusions=(),
    )
    database.add_event("CREATED", str(old_file))
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=1")

    with pytest.raises(PermissionError):
        database.replace_baseline(
            [{"path": str(new_file), "sha256": "b" * 64}],
            root=root,
            exclusions=(),
            audit_event={
                "event_type": "BASELINE_CREATED",
                "path": str(root),
                "details": "Bu yozuv commit qilinmasligi kerak",
            },
        )

    rows = database.get_all_baseline()
    assert len(rows) == 1
    # Windows fayl yo‘llari bazada registrdan mustaqil normallashtiriladi.
    assert rows[0]["path"].casefold() == str(old_file).casefold()
    assert rows[0]["sha256"] == "a" * 64
    assert database.verify_baseline_integrity()

def test_get_events_page_returns_descending_pages_and_total_count(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    for index in range(7):
        database.add_event("CREATED", f"file-{index}.txt")

    first_page, total = database.get_events_page(limit=3, offset=0)
    second_page, second_total = database.get_events_page(limit=3, offset=3)
    last_page, last_total = database.get_events_page(limit=3, offset=6)

    assert total == second_total == last_total == 7
    assert [row["path"] for row in first_page] == ["file-6.txt", "file-5.txt", "file-4.txt"]
    assert [row["path"] for row in second_page] == ["file-3.txt", "file-2.txt", "file-1.txt"]
    assert [row["path"] for row in last_page] == ["file-0.txt"]
    assert all(row["integrity_status"] == "HMAC bilan tasdiqlangan" for row in first_page)


def test_get_events_page_refuses_to_show_tampered_journal(tmp_path: Path) -> None:
    import sqlite3
    import pytest

    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "trusted.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=1")

    with pytest.raises(PermissionError):
        database.get_events_page(limit=1, offset=0)

def test_display_counts_are_fast_but_do_not_claim_journal_integrity(tmp_path: Path) -> None:
    import sqlite3

    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("CREATED", "trusted.txt")

    assert database.get_display_counts() == (0, 1)
    assert database.verify_event_integrity()

    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=1")

    # UI sonlarni tez ko‘rsatishi mumkin, ammo xavfsizlik holati alohida HMAC tekshiruviga tayanadi.
    assert database.get_display_counts() == (0, 1)
    assert database.verify_event_integrity() is False

def test_report_export_refuses_to_replace_the_live_database(tmp_path: Path) -> None:
    import pytest

    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    before = database_path.read_bytes()

    with pytest.raises(ValueError, match="himoyalangan"):
        ReportExporter(database).export_json(database_path)

    assert database_path.read_bytes() == before
    assert database.verify_event_integrity()



def test_csv_export_translates_unknown_event_and_risk_labels_consistently(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("UNRECOGNIZED_INTERNAL_EVENT", "C:/files/sample.txt")
    database.add_event("RETRY", "C:/files/retry.txt")
    destination = tmp_path / "translated.csv"

    ReportExporter(database).export_csv(destination)

    with destination.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    by_path = {row["Fayl manzili"]: row for row in rows}
    assert by_path["C:/files/sample.txt"]["Hodisa turi"] == "BOSHQA HODISA"
    assert by_path["C:/files/retry.txt"]["Xavf darajasi"] == "O‘RTA"



def test_json_export_uses_same_uzbek_medium_risk_label_as_csv(tmp_path: Path) -> None:
    import json
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.add_event("RETRY", "C:/files/retry.txt")
    destination = tmp_path / "medium-risk.json"

    ReportExporter(database).export_json(destination)

    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["events"][0]["risk_level"] == "O‘RTA"
