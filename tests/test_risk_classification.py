"""Foydalanuvchi amallari xavf darajasini to‘g‘ri ko‘rsatish sinovlari."""
from fim_app.core.risk import classify_event_risk


def test_successful_export_backup_restore_and_full_scan_are_low_risk() -> None:
    assert classify_event_risk("REPORT_EXPORTED") == "PAST"
    assert classify_event_risk("BACKUP_RESTORED") == "PAST"
    assert classify_event_risk("FULL_SCAN_COMPLETED") == "PAST"


def test_integrity_tampering_remains_critical() -> None:
    assert classify_event_risk("BASELINE_TAMPERED") == "KRITIK"
    assert classify_event_risk("JOURNAL_INTEGRITY_ERROR") == "KRITIK"

def test_file_content_mismatch_is_high_risk_but_not_baseline_signature_tampering() -> None:
    assert classify_event_risk("FILE_INTEGRITY_MISMATCH") == "YUQORI"
    assert classify_event_risk("BASELINE_TAMPERED") == "KRITIK"

