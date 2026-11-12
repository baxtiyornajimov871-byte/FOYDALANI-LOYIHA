from fim_app.core.risk import classify_event_risk


def test_event_risk_classification() -> None:
    assert classify_event_risk("SECURITY_ERROR") == "KRITIK"
    assert classify_event_risk("DELETED") == "YUQORI"
    assert classify_event_risk("RETRY") == "O'RTA"
    assert classify_event_risk("CREATED") == "PAST"
    assert classify_event_risk("UNEXPECTED_EVENT") == "NOMA'LUM"
