"""Windows Security 4663 process attribution parser tests."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import os
import pytest

import fim_app.security.process_attribution as attribution

from fim_app.security.process_attribution import parse_security_4663_events


def _event_xml(*, event_id=4663, seconds_ago=0, access_mask="0x2"):
    created = (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago))
    timestamp = created.isoformat(timespec="seconds").replace("+00:00", "Z")
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
  <EventID>{event_id}</EventID>
  <TimeCreated SystemTime="{timestamp}" />
  <EventRecordID>7788</EventRecordID>
</System>
<EventData>
  <Data Name="ObjectName">C:\\watched\\report.txt</Data>
  <Data Name="ProcessName">C:\\Windows\\System32\\notepad.exe</Data>
  <Data Name="ProcessId">0x1A4</Data>
  <Data Name="AccessMask">{access_mask}</Data>
</EventData>
</Event>"""


def test_parse_recent_file_write_event_and_process_identity():
    events = parse_security_4663_events(_event_xml())

    assert len(events) == 1
    assert events[0]["object_name"] == r"C:\watched\report.txt"
    assert events[0]["process_name"] == r"C:\Windows\System32\notepad.exe"
    assert events[0]["process_id"] == 420
    assert events[0]["access_mask"] == "0x00000002"
    assert events[0]["event_record_id"] == 7788
    assert events[0]["source"] == "Windows Security 4663"


def test_parser_ignores_read_only_audit_access():
    assert parse_security_4663_events(_event_xml(access_mask="0x1")) == []


def test_parser_ignores_other_event_ids_and_old_records():
    xml = _event_xml(event_id=4656) + _event_xml(seconds_ago=30)
    assert parse_security_4663_events(xml, max_age_seconds=5) == []


def test_parser_rejects_incomplete_or_invalid_process_fields():
    xml = _event_xml().replace(
        '<Data Name="ProcessId">0x1A4</Data>',
        '<Data Name="ProcessId">not-a-pid</Data>',
    )
    assert parse_security_4663_events(xml) == []


def test_parser_orders_same_path_events_newest_first():
    older = _event_xml(seconds_ago=4).replace("notepad.exe", "older.exe")
    newer = _event_xml(seconds_ago=1).replace("notepad.exe", "newer.exe")
    events = parse_security_4663_events(older + newer, max_age_seconds=5)
    assert [event["process_name"] for event in events] == [
        r"C:\Windows\System32\newer.exe",
        r"C:\Windows\System32\older.exe",
    ]


def test_resolver_queries_security_log_and_matches_exact_path(monkeypatch):
    xml = _event_xml()
    monkeypatch.setattr(
        attribution, "os", SimpleNamespace(name="nt", fspath=os.fspath)
    )
    monkeypatch.setattr(
        attribution.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout=xml, stderr=""
        ),
    )
    resolver = attribution.WindowsAuditProcessResolver()
    result = resolver.resolve(r"C:\watched\report.txt")

    assert result is not None
    assert result["process_id"] == 420
    assert result["process_name"].endswith("notepad.exe")


def test_normalize_extended_windows_path_prefixes():
    normalize = attribution.WindowsAuditProcessResolver._normalize_path
    expected = normalize(r"C:\watched\report.txt")
    assert normalize(r"\\?\C:\watched\report.txt") == expected
    assert normalize(r"\??\C:\watched\report.txt") == expected


def test_parser_ignores_metadata_only_access_masks():
    # FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES, WRITE_DAC va WRITE_OWNER
    # fayl mazmunini yozish/o'chirishni isbotlamaydi.
    for mask in ("0x10", "0x100", "0x40000", "0x80000"):
        assert parse_security_4663_events(_event_xml(access_mask=mask)) == []


def test_parser_accepts_append_and_delete_access_masks():
    append = parse_security_4663_events(_event_xml(access_mask="0x4"))
    delete = parse_security_4663_events(_event_xml(access_mask="0x10000"))
    assert len(append) == 1
    assert len(delete) == 1


def test_resolver_does_not_match_different_path(monkeypatch):
    xml = _event_xml()
    monkeypatch.setattr(
        attribution, "os", SimpleNamespace(name="nt", fspath=os.fspath)
    )
    monkeypatch.setattr(
        attribution.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=xml, stderr=""),
    )
    resolver = attribution.WindowsAuditProcessResolver()
    assert resolver.resolve(r"C:\watched\other.txt") is None


def test_resolver_fails_closed_when_security_log_query_fails(monkeypatch):
    monkeypatch.setattr(
        attribution, "os", SimpleNamespace(name="nt", fspath=os.fspath)
    )
    def denied(*args, **kwargs):
        raise PermissionError("access denied")
    monkeypatch.setattr(attribution.subprocess, "run", denied)
    resolver = attribution.WindowsAuditProcessResolver()
    assert resolver.resolve(r"C:\watched\report.txt") is None
    assert "access denied" in (resolver.last_error or "")


def test_resolver_uses_configured_age_window_in_wevtutil_query(monkeypatch):
    captured = {}
    monkeypatch.setattr(
        attribution, "os", SimpleNamespace(name="nt", fspath=os.fspath)
    )
    def fake_run(command, **kwargs):
        captured["command"] = command
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(attribution.subprocess, "run", fake_run)
    resolver = attribution.WindowsAuditProcessResolver(max_age_seconds=12)
    assert resolver._query_recent_events() == []
    query = next(part for part in captured["command"] if part.startswith("/q:"))
    assert "12000" in query


def test_resolver_caps_age_window_and_timeout():
    resolver = attribution.WindowsAuditProcessResolver(
        max_age_seconds=999, timeout_seconds=999
    )
    assert resolver.max_age_seconds == 30
    assert resolver.timeout_seconds == 10


def test_resolver_matches_case_insensitive_windows_path(monkeypatch):
    xml = _event_xml()
    monkeypatch.setattr(
        attribution, "os", SimpleNamespace(name="nt", fspath=os.fspath)
    )
    monkeypatch.setattr(
        attribution.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=xml, stderr=""),
    )
    resolver = attribution.WindowsAuditProcessResolver()
    assert resolver.resolve(r"c:\WATCHED\REPORT.TXT") is not None


def test_parser_accepts_decimal_process_id():
    xml = _event_xml().replace(
        '<Data Name="ProcessId">0x1A4</Data>',
        '<Data Name="ProcessId">420</Data>',
    )
    events = parse_security_4663_events(xml)
    assert len(events) == 1
    assert events[0]["process_id"] == 420


def test_nt_device_path_matches_dos_path_after_mapping(monkeypatch):
    monkeypatch.setattr(
        attribution, "os", SimpleNamespace(name="nt", fspath=os.fspath)
    )
    monkeypatch.setattr(
        attribution,
        "_windows_device_path_to_dos",
        lambda value: value.replace(
            "\\Device\\HarddiskVolume4", "C:"
        ),
    )
    native = r"\Device\HarddiskVolume4\watched\report.txt"
    dos = r"C:\watched\report.txt"
    assert attribution.WindowsAuditProcessResolver._normalize_path(native) == (
        attribution.WindowsAuditProcessResolver._normalize_path(dos)
    )


def test_native_device_mapping_does_not_change_dos_path(monkeypatch):
    monkeypatch.setattr(attribution, "os", SimpleNamespace(name="posix"))
    path = r"C:\watched\report.txt"
    assert attribution._windows_device_path_to_dos(path) == path


def test_native_device_mapping_api_failure_returns_original_path(monkeypatch):
    monkeypatch.setattr(
        attribution, "os", SimpleNamespace(name="nt", fspath=os.fspath)
    )
    monkeypatch.setattr(
        attribution.ctypes, "WinDLL",
        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("API unavailable")),
    )
    path = r"\Device\HarddiskVolume4\watched\report.txt"
    assert attribution._windows_device_path_to_dos(path) == path


def test_nt_device_path_prefix_is_case_insensitive(monkeypatch):
    monkeypatch.setattr(
        attribution, "os", SimpleNamespace(name="nt", fspath=os.fspath)
    )
    monkeypatch.setattr(
        attribution, "_windows_device_path_to_dos",
        lambda value: value.replace(
            "\\dEVICE\\hARDDISKvOLUME4", "C:"
        ),
    )
    native = r"\dEVICE\hARDDISKvOLUME4\watched\report.txt"
    dos = r"C:\watched\report.txt"
    assert attribution.WindowsAuditProcessResolver._normalize_path(native) == (
        attribution.WindowsAuditProcessResolver._normalize_path(dos)
    )


@pytest.mark.parametrize(
    "settings",
    [
        {"refresh_interval": float("nan")},
        {"max_age_seconds": float("inf")},
        {"timeout_seconds": float("-inf")},
    ],
)
def test_resolver_rejects_non_finite_timing_settings(settings):
    with pytest.raises(ValueError, match="chekli son"):
        attribution.WindowsAuditProcessResolver(**settings)


@pytest.mark.parametrize(
    "settings",
    [
        {"refresh_interval": True},
        {"max_age_seconds": False},
        {"timeout_seconds": "1.5"},
    ],
)
def test_resolver_rejects_boolean_or_non_numeric_time_settings(settings):
    with pytest.raises(ValueError, match="vaqt sozlamalari"):
        attribution.WindowsAuditProcessResolver(**settings)


@pytest.mark.parametrize("max_events", [True, 16.5, "128"])
def test_resolver_rejects_non_integer_event_limits(max_events):
    with pytest.raises(ValueError, match="butun son"):
        attribution.WindowsAuditProcessResolver(max_events=max_events)


@pytest.mark.parametrize("process_id", ["-1", "0x100000000", "4294967296"])
def test_parser_rejects_out_of_range_process_ids(process_id):
    xml = _event_xml().replace(
        '<Data Name="ProcessId">0x1A4</Data>',
        f'<Data Name="ProcessId">{process_id}</Data>',
    )
    assert parse_security_4663_events(xml) == []


@pytest.mark.parametrize("access_mask", ["-1", "0x100000000", "4294967296"])
def test_parser_rejects_out_of_range_access_masks(access_mask):
    assert parse_security_4663_events(_event_xml(access_mask=access_mask)) == []
