from pathlib import Path
import os
import hashlib
import sqlite3
import threading

import pytest

from fim_app.security.baseline import BaselineIntegrity
from fim_app.storage.database import Database
from fim_app.core.monitor import FileMonitor, _Handler


def test_delete_event_does_not_erase_trusted_baseline(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    target = tmp_path / "important.txt"
    target.write_text("original", encoding="utf-8")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    database.set_baseline(str(target.resolve()), digest)
    monitor = FileMonitor(tmp_path, database)
    monitor._deleted(str(target))
    assert database.get_baseline(str(target.resolve())) is not None
    assert database.verify_baseline_integrity()
    assert database.get_events(1)[0]["event_type"] == "DELETED"


def test_move_event_preserves_source_baseline(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    source = tmp_path / "source.txt"
    destination = tmp_path / "destination.txt"
    source.write_text("content", encoding="utf-8")
    destination.write_text("content", encoding="utf-8")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    database.set_baseline(str(source.resolve()), digest)
    monitor = FileMonitor(tmp_path, database)
    monitor._moved(str(source), str(destination))
    assert database.get_baseline(str(source.resolve())) is not None
    assert database.verify_baseline_integrity()
    assert database.get_events(1)[0]["event_type"] == "MOVED"
    monitor.stop()


def test_monitor_hashes_same_size_file_even_when_mtime_is_restored(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "critical.txt"
    target.write_bytes(b"alpha")
    original_stat = target.stat()
    old_digest = hashlib.sha256(b"alpha").hexdigest()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline(
        [{
            "path": str(target.resolve()),
            "sha256": old_digest,
            "size": original_stat.st_size,
            "mtime_ns": original_stat.st_mtime_ns,
        }],
        root=watched,
    )

    # Simulate a file-content change while preserving both size and modification time.
    target.write_bytes(b"bravo")
    os.utime(target, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
    assert target.stat().st_size == original_stat.st_size
    assert target.stat().st_mtime_ns == original_stat.st_mtime_ns

    monitor = FileMonitor(watched, database)
    monitor._process("MODIFIED", str(target.resolve()))

    events = database.get_events(10)
    assert any(
        event["event_type"] == "MODIFIED"
        and event["path"] == os.path.normcase(str(target.resolve()))
        and event["old_sha256"] == old_digest
        and event["new_sha256"] == hashlib.sha256(b"bravo").hexdigest()
        for event in events
    )
    assert database.verify_event_integrity()
    monitor.stop()


def test_monitor_refuses_untrusted_baseline(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.set_baseline("trusted.txt", "a" * 64)
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE baseline SET sha256=?", ("b" * 64,))
    monitor = FileMonitor(tmp_path, database)
    with pytest.raises(PermissionError):
        monitor.start()


def test_monitor_requires_same_root_as_signed_baseline(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    other = tmp_path / "other"
    watched.mkdir()
    other.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    wrong_monitor = FileMonitor(other, database)
    with pytest.raises(PermissionError, match="boşqa jild"):
        wrong_monitor.start()
    right_monitor = FileMonitor(watched, database)
    right_monitor.start()
    right_monitor.stop()



def test_directory_deletion_records_all_baseline_descendants(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    nested = watched / "nested"
    nested.mkdir(parents=True)
    file_a = nested / "a.txt"
    file_b = nested / "b.txt"
    file_a.write_text("a", encoding="utf-8")
    file_b.write_text("b", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    rows = [
        {"path": str(p.resolve()), "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
         "size": p.stat().st_size, "mtime_ns": p.stat().st_mtime_ns}
        for p in (file_a, file_b)
    ]
    database.replace_baseline(rows, root=watched)
    monitor = FileMonitor(watched, database)
    monitor._deleted_directory(str(nested))
    events = database.get_events(10)
    deleted_paths = {e["path"] for e in events if e["event_type"] == "DELETED"}
    assert deleted_paths == {os.path.normcase(str(file_a.resolve())), os.path.normcase(str(file_b.resolve()))}
    assert database.verify_baseline_integrity()



def test_directory_move_records_moved_baseline_descendants(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    source_dir = watched / "old"
    source_dir.mkdir(parents=True)
    source_file = source_dir / "report.txt"
    source_file.write_text("report", encoding="utf-8")
    destination_dir = watched / "new"
    destination_dir.mkdir()
    destination_file = destination_dir / "report.txt"
    destination_file.write_text("report", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline(
        [{"path": str(source_file.resolve()),
          "sha256": hashlib.sha256(source_file.read_bytes()).hexdigest(),
          "size": source_file.stat().st_size, "mtime_ns": source_file.stat().st_mtime_ns}],
        root=watched,
    )
    monitor = FileMonitor(watched, database)
    monitor._moved_directory(str(source_dir), str(destination_dir))
    events = database.get_events(10)
    assert any(e["event_type"] == "MOVED" and e["path"] == os.path.normcase(str(source_file.resolve())) for e in events)
    assert database.get_baseline(str(source_file.resolve())) is not None



def test_duplicate_delete_events_are_recorded_once_within_dedupe_window(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    target = tmp_path / "important.txt"
    target.write_text("original", encoding="utf-8")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    database.set_baseline(str(target.resolve()), digest)
    monitor = FileMonitor(tmp_path, database)
    monitor._deleted(str(target))
    monitor._deleted(str(target))
    events = database.get_events(10)
    assert len([event for event in events if event["event_type"] == "DELETED"]) == 1


def test_duplicate_directory_child_move_is_recorded_once(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    source = tmp_path / "old.txt"
    destination = tmp_path / "new.txt"
    source.write_text("same content", encoding="utf-8")
    destination.write_text("same content", encoding="utf-8")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    database.set_baseline(str(source.resolve()), digest)
    monitor = FileMonitor(tmp_path, database)
    monitor._moved(str(source), str(destination))
    monitor._moved(str(source), str(destination))
    events = database.get_events(10)
    assert len([event for event in events if event["event_type"] == "MOVED"]) == 1


def test_pending_queue_coalesces_windows_case_variants(tmp_path: Path, monkeypatch) -> None:
    monitor = FileMonitor(tmp_path)
    monkeypatch.setattr(monitor, "_path_key", lambda path: os.path.abspath(os.fspath(path)).lower())
    monkeypatch.setattr(monitor, "_path_is_within_root", lambda _path: True)
    monkeypatch.setattr(monitor, "_is_excluded_path", lambda _path: False)
    monkeypatch.setattr(monitor, "_path_has_reparse_component", lambda _path: False)

    first = str(tmp_path / "Report.TXT")
    second = str(tmp_path / "REPORT.txt")
    monitor._queue("CREATED", first, delay=60)
    first_timer = next(iter(monitor._timers.values()))
    monitor._queue("MODIFIED", second, delay=60)

    assert len(monitor._timers) == 1
    assert first_timer.finished.is_set() or first_timer.is_alive() is False
    current_timer = next(iter(monitor._timers.values()))
    assert current_timer.args == ("MODIFIED", os.path.abspath(second))
    monitor.stop()


def test_observed_hash_cache_uses_canonical_path_key_for_delete(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "Report.TXT"
    target.write_text("content", encoding="utf-8")
    monitor = FileMonitor(tmp_path)
    monkeypatch.setattr(
        monitor, "_path_key",
        lambda path: os.path.abspath(os.fspath(path)).lower(),
    )
    monitor._process("CREATED", str(target))
    canonical = os.path.abspath(str(target)).lower()
    assert canonical in monitor._last_seen_hashes

    monitor._deleted(str(target).replace("Report.TXT", "REPORT.txt"))
    assert canonical not in monitor._last_seen_hashes
    monitor.stop()


def test_stale_debounce_callback_cannot_remove_newer_timer(tmp_path: Path, monkeypatch) -> None:
    monitor = FileMonitor(tmp_path)
    path = str(tmp_path / "same.txt")
    key = monitor._path_key(path)
    stale_timer = object()
    current_timer = object()
    monitor._timers[key] = current_timer
    monkeypatch.setattr(threading, "current_thread", lambda: stale_timer)

    monitor._dispatch_process("CREATED", path)

    assert monitor._timers[key] is current_timer
    monitor._timers.clear()
    monitor.stop()


def test_pending_event_queue_is_bounded_and_reports_overflow(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    monitor = FileMonitor(tmp_path, database)
    monitor._max_pending_events = 1
    monitor._queue("CREATED", str(tmp_path / "first.txt"), delay=60)
    monitor._queue("CREATED", str(tmp_path / "second.txt"), delay=60)
    assert len(monitor._timers) == 1
    events = database.get_events(10)
    assert any(
        event["event_type"] == "ERROR" and "navbati" in (event["details"] or "")
        for event in events
    )
    monitor.stop()


def test_stop_cancels_startup_reconciliation(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    monitor.start()
    periodic_thread = monitor._periodic_reconcile_thread
    monitor.stop()
    assert monitor._reconcile_cancel.is_set()
    assert monitor._closed
    assert periodic_thread is None or not periodic_thread.is_alive()


def test_overflow_recovery_waits_for_every_pending_job(tmp_path, monkeypatch):
    monitor = FileMonitor(tmp_path)
    pending_key = os.path.normcase(os.path.abspath(tmp_path / "still-pending.txt"))
    monitor._timers[pending_key] = object()
    called = threading.Event()
    monkeypatch.setattr(monitor, "_reconcile_startup_state", lambda: called.set() or True)
    worker = threading.Thread(target=monitor._recover_after_overflow, daemon=True)
    worker.start()

    assert not called.wait(0.15)
    with monitor._lock:
        monitor._timers.clear()
    assert called.wait(2)
    worker.join(timeout=2)
    assert not worker.is_alive()
    monitor.stop()


def test_overflow_recovery_waits_for_pending_queue_to_drain(tmp_path: Path, monkeypatch) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    monitor = FileMonitor(tmp_path, database)
    monitor._max_pending_events = 1
    called = threading.Event()
    def fake_reconcile():
        called.set()

    monkeypatch.setattr(monitor, "_reconcile_startup_state", fake_reconcile)
    monitor._queue("CREATED", str(tmp_path / "first.txt"), delay=0.1)
    monitor._queue("CREATED", str(tmp_path / "second.txt"), delay=0.1)
    assert called.wait(3)
    monitor.stop()


def test_monitor_does_not_follow_symlink_outside_root(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    outside = tmp_path / "outside"
    watched.mkdir()
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("private", encoding="utf-8")
    link = watched / "linked.txt"
    try:
        link.symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are not available on this platform")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    monitor._queue("CREATED", str(link), delay=0.1)
    assert str(link) not in monitor._timers
    assert monitor._path_is_within_root(link)
    assert not monitor._path_is_within_root(secret)
    monitor.stop()


def test_monitor_rejects_event_path_outside_root(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    outside = tmp_path / "outside.txt"
    watched.mkdir()
    outside.write_text("outside", encoding="utf-8")
    monitor = FileMonitor(watched)
    monitor._queue("CREATED", str(outside), delay=60)
    assert not monitor._timers
    monitor.stop()


def test_monitor_identifies_reparse_point_before_hashing(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "linked.txt"
    external = tmp_path / "external.txt"
    external.write_text("external", encoding="utf-8")
    try:
        target.symlink_to(external)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are not available on this platform")
    monitor = FileMonitor(watched)
    assert monitor._is_reparse_or_symlink(target)
    monitor.stop()


def test_delete_outside_root_is_ignored(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    monitor._deleted(str(outside))
    assert database.get_events(10) == []
    monitor.stop()


def test_process_logs_security_event_for_symlink_without_hashing(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    external = tmp_path / "external.txt"
    external.write_text("secret", encoding="utf-8")
    link = watched / "link.txt"
    try:
        link.symlink_to(external)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are not available on this platform")
    recorded = []
    monitor = FileMonitor(watched, callback=recorded.append)

    def forbidden_hash(_path):
        raise AssertionError("Symlink target must never be hashed")

    monkeypatch.setattr("fim_app.core.monitor.calculate_sha256", forbidden_hash)
    monitor._process("CREATED", str(link))
    assert any(item["event_type"] == "SECURITY_ERROR" for item in recorded)
    monitor.stop()


def test_monitor_rejects_file_inside_symlinked_parent_without_hashing(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    outside = tmp_path / "outside"
    watched.mkdir()
    outside.mkdir()
    external_file = outside / "secret.txt"
    external_file.write_text("private", encoding="utf-8")
    linked_directory = watched / "linked-directory"
    try:
        linked_directory.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Directory symlinks are not available on this platform")
    target = linked_directory / "secret.txt"
    missing_target = linked_directory / "not-created-yet.txt"
    recorded = []
    monitor = FileMonitor(watched, callback=recorded.append)

    def forbidden_hash(_path):
        raise AssertionError("A file under a symlinked parent must never be hashed")

    monkeypatch.setattr("fim_app.core.monitor.calculate_sha256", forbidden_hash)
    assert monitor._path_has_reparse_component(target)
    assert monitor._path_has_reparse_component(missing_target)
    monitor._process("CREATED", str(target))
    assert any(item["event_type"] == "SECURITY_ERROR" for item in recorded)
    monitor.stop()


def test_pending_timer_capacity_is_bounded_to_prevent_thread_exhaustion(tmp_path: Path) -> None:
    monitor = FileMonitor(tmp_path)
    assert 1 <= monitor._max_pending_events <= 256
    monitor.stop()

def test_monitor_rechecks_reparse_path_after_hashing(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "changing.txt"
    target.write_text("safe", encoding="utf-8")
    external = tmp_path / "external.txt"
    external.write_text("outside", encoding="utf-8")
    recorded = []
    monitor = FileMonitor(watched, callback=recorded.append)

    def swap_to_symlink(_path):
        target.unlink()
        try:
            target.symlink_to(external)
        except (OSError, NotImplementedError):
            pytest.skip("File symlinks are not available on this platform")
        return "a" * 64

    monkeypatch.setattr("fim_app.core.monitor.calculate_sha256", swap_to_symlink)
    monitor._process("CREATED", str(target))
    assert any(item["event_type"] == "SECURITY_ERROR" for item in recorded)
    assert not any(item["event_type"] == "CREATED" for item in recorded)
    monitor.stop()

def test_moved_file_rechecks_reparse_path_after_hashing(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    source = watched / "source.txt"
    destination = watched / "destination.txt"
    external = tmp_path / "external.txt"
    source.write_text("source", encoding="utf-8")
    destination.write_text("destination", encoding="utf-8")
    external.write_text("external secret", encoding="utf-8")
    recorded = []
    monitor = FileMonitor(watched, callback=recorded.append)

    def swap_to_symlink(_path):
        destination.unlink()
        try:
            destination.symlink_to(external)
        except (OSError, NotImplementedError):
            pytest.skip("File symlinks are not available on this platform")
        return hashlib.sha256(b"destination").hexdigest()

    monkeypatch.setattr("fim_app.core.monitor.calculate_sha256", swap_to_symlink)
    monitor._moved(str(source), str(destination))
    assert any(item["event_type"] == "SECURITY_ERROR" for item in recorded)
    assert not any(item["event_type"] == "MOVED" for item in recorded)
    monitor.stop()




def test_monitor_audit_records_observer_context(tmp_path: Path) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    monitor = FileMonitor(tmp_path, database)
    monitor._record("CREATED", str(tmp_path / "new.txt"), "a" * 64)
    event = database.get_events(1)[0]
    details = event["details"] or ""
    assert "Kuzatuv muhiti:" in details
    assert "foydalanuvçi=" in details
    assert "kompyuter=" in details
    assert "PID=" in details



def test_monitor_refuses_untrusted_event_journal_on_startup(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    database.add_event("CREATED", "original.txt")
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=1")
    monitor = FileMonitor(watched, database)
    with pytest.raises(PermissionError, match="Nazorat jurnali"):
        monitor.start()


def test_monitor_stops_and_reports_when_journal_is_tampered_at_runtime(tmp_path: Path) -> None:
    database_path = tmp_path / "fim.db"
    database = Database(database_path, BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    event_id = database.add_event("CREATED", "original.txt")
    reported = []
    monitor = FileMonitor(watched, database, callback=reported.append)
    monitor.start()
    with sqlite3.connect(database_path) as connection:
        connection.execute("UPDATE events SET path='tampered.txt' WHERE id=?", (event_id,))
    monitor._record("CREATED", str(watched / "new.txt"), "a" * 64)
    assert monitor._closed
    assert monitor._process_cancel.is_set()
    assert monitor._reconcile_cancel.is_set()
    assert reported
    assert reported[-1]["event_type"] == "JOURNAL_INTEGRITY_ERROR"
    monitor.stop()




def test_monitor_stops_if_a_trusted_journal_cannot_persist_an_event(tmp_path: Path, monkeypatch) -> None:
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    reported = []
    monitor = FileMonitor(watched, database, callback=reported.append)
    monitor.start()

    def fail_write(_events, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(database, "add_events", fail_write)
    monitor._record("CREATED", str(watched / "new.txt"), "a" * 64)

    assert monitor._closed
    assert monitor._process_cancel.is_set()
    assert reported
    assert reported[-1]["event_type"] == "JOURNAL_WRITE_ERROR"
    assert "kuzatuv xavfsizlik sababli to‘xtatildi" in (reported[-1]["details"] or "")
    monitor.stop()

def test_monitor_event_deduplication_cache_has_a_hard_limit(tmp_path: Path) -> None:
    monitor = FileMonitor(tmp_path)
    for index in range(2500):
        monitor._record("DELETED", str(tmp_path / f"removed-{index}.txt"), None)
    assert len(monitor._recent_events) <= 2048
    monitor.stop()


def test_monitor_ignores_excluded_paths_for_queue_and_deletion(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    ignored = watched / "ignored"
    ignored.mkdir(parents=True)
    temp_file = watched / "scratch.tmp"
    temp_file.write_text("temporary", encoding="utf-8")
    ignored_file = ignored / "secret.txt"
    ignored_file.write_text("ignored", encoding="utf-8")
    reported = []
    monitor = FileMonitor(
        watched, callback=reported.append,
        exclude_patterns=("*.tmp", "ignored/"),
    )
    monitor._queue("CREATED", str(temp_file), delay=60)
    monitor._queue("CREATED", str(ignored_file), delay=60)
    monitor._deleted(str(temp_file))
    monitor._deleted(str(ignored_file))
    assert monitor._timers == {}
    assert reported == []
    monitor.stop()


def test_monitor_records_ransomware_like_burst_as_critical_event(tmp_path: Path) -> None:
    reported = []
    monitor = FileMonitor(tmp_path, callback=reported.append)
    monitor._threat_detector.minimum_events = 5
    monitor._threat_detector.minimum_unique_paths = 5
    for index in range(5):
        monitor._record("MODIFIED", str(tmp_path / f"document-{index}.txt"), "a" * 64, "b" * 64)
    assert reported[-1]["event_type"] == "RANSOMWARE_SUSPECTED"
    assert "5 ta fayl hodisasi" in (reported[-1]["details"] or "")
    monitor.stop()


def test_move_from_watched_root_to_outside_is_still_audited_with_exclusions(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    source = watched / "important.txt"
    destination = tmp_path / "moved-out.txt"
    source.write_text("important", encoding="utf-8")
    destination.write_text("important", encoding="utf-8")
    reported = []
    monitor = FileMonitor(watched, callback=reported.append, exclude_patterns=("*.tmp",))
    monitor._moved(str(source), str(destination))
    assert any(event["event_type"] == "MOVED" for event in reported)
    monitor.stop()


def test_move_from_monitored_to_excluded_path_is_audited(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    (watched / "ignored").mkdir(parents=True)
    source = watched / "important.txt"
    destination = watched / "ignored" / "important.txt"
    source.write_text("important", encoding="utf-8")
    destination.write_text("important", encoding="utf-8")
    reported = []
    monitor = FileMonitor(watched, callback=reported.append, exclude_patterns=("ignored/",))
    monitor._moved(str(source), str(destination))
    assert any(event["event_type"] == "MOVED" for event in reported)
    monitor.stop()


def test_move_from_excluded_to_monitored_path_is_seen_as_created(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    (watched / "ignored").mkdir(parents=True)
    source = watched / "ignored" / "new.txt"
    destination = watched / "new.txt"
    source.write_text("new", encoding="utf-8")
    destination.write_text("new", encoding="utf-8")
    monitor = FileMonitor(watched, exclude_patterns=("ignored/",))
    monitor._moved(str(source), str(destination))
    assert os.path.abspath(str(destination)) in monitor._timers
    monitor.stop()


def test_reconciliation_detects_a_change_missed_by_filesystem_notifications(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "important.txt"
    target.write_text("current content", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline(
        [{"path": str(target.resolve()), "sha256": hashlib.sha256(b"old content").hexdigest(),
          "size": 11, "mtime_ns": 1}],
        root=watched,
    )
    monitor = FileMonitor(watched, database, reconcile_interval_seconds=30)
    queued = []
    monkeypatch.setattr(monitor, "_queue", lambda event_type, path, delay=None: queued.append((event_type, path)))
    monitor._reconcile_startup_state()
    assert queued == [("MODIFIED", os.path.normcase(str(target.resolve())))]
    monitor.stop()


def test_monitor_refuses_exclusion_policy_different_from_signed_baseline(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched, exclusions=("Cache/",))
    monitor = FileMonitor(watched, database, exclude_patterns=())
    with pytest.raises(PermissionError, match="istisno"):
        monitor.start()
    monitor.stop()


def test_running_monitor_halts_when_baseline_exclusion_policy_changes(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched, exclusions=("Cache/",))
    monitor = FileMonitor(watched, database, exclude_patterns=("Cache/",))
    monitor.start()
    database.replace_baseline([], root=watched, exclusions=("build/",))
    assert not monitor._trusted(str(watched / "file.txt"))
    assert monitor._closed
    assert any(
        event["event_type"] == "SECURITY_ERROR"
        and "istisno siyosati" in (event["details"] or "")
        for event in database.get_events(10)
    )
    monitor.stop()


def test_record_includes_only_resolved_source_process_details(tmp_path, monkeypatch):
    recorded = []
    monitor = FileMonitor(tmp_path, callback=recorded.append)
    process_info = {
        "process_name": r"C:\Windows\System32\notepad.exe",
        "process_id": 420,
        "access_mask": "0x00000002",
        "source": "Windows Security 4663",
        "event_time": "2026-11-12T08:00:00.000+00:00",
    }
    monkeypatch.setattr(
        monitor._process_attribution, "resolve", lambda _path: process_info
    )

    monitor._record("MODIFIED", str(tmp_path / "report.txt"), "b" * 64, "a" * 64)

    details = recorded[-1]["details"]
    assert "notepad.exe" in details
    assert "PID=420" in details
    assert "Windows Security 4663" in details
    monitor.stop()


def test_stop_reports_undrained_jobs_and_blocks_unsafe_restart(tmp_path):
    import pytest

    monitor = FileMonitor(tmp_path)
    monitor._active_jobs = 1
    monitor._jobs_drained.clear()

    assert monitor.stop(wait_timeout=0.01) is False
    with pytest.raises(RuntimeError, match="hali yakunlanmagan"):
        monitor.start()

    with monitor._lock:
        monitor._active_jobs = 0
        monitor._jobs_drained.set()
    assert monitor.stop(wait_timeout=0.01) is True


def test_stop_reports_observer_that_did_not_exit(tmp_path):
    class StuckObserver:
        def stop(self):
            pass

        def join(self, timeout=None):
            pass

        def is_alive(self):
            return True

    monitor = FileMonitor(tmp_path)
    monitor._observer = StuckObserver()
    assert monitor.stop(wait_timeout=0.01) is False


def test_timed_out_reconcile_thread_is_retained_and_blocks_restart(tmp_path):
    import pytest

    class StuckThread:
        alive = True

        def is_alive(self):
            return self.alive

        def join(self, timeout=None):
            pass

    monitor = FileMonitor(tmp_path)
    stuck = StuckThread()
    monitor._reconcile_thread = stuck

    assert monitor.stop(wait_timeout=0.01) is False
    assert monitor._reconcile_thread is stuck
    with pytest.raises(RuntimeError, match="hali tugamagan"):
        monitor.start()

    stuck.alive = False
    assert monitor.stop(wait_timeout=0.01) is True
    assert monitor._reconcile_thread is None


def test_new_directory_is_logged_and_existing_children_are_queued(tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    new_dir = watched / "incoming"
    new_dir.mkdir()
    child = new_dir / "already-there.txt"
    child.write_text("arrived with directory", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    monitor._queue = lambda event_type, path, delay=None: queued.append((event_type, path))
    queued = []

    monitor._created_directory(str(new_dir))

    assert queued == [("CREATED", os.path.normcase(os.path.abspath(child)))]
    events = database.get_events(10)
    assert any(event["event_type"] == "DIRECTORY_CREATED" for event in events)
    monitor.stop()


def test_reconcile_startup_reports_when_another_reconcile_owns_lock(tmp_path):
    monitor = FileMonitor(tmp_path)
    assert monitor._reconcile_lock.acquire(blocking=False)
    try:
        assert monitor._reconcile_startup_state() is False
    finally:
        monitor._reconcile_lock.release()
    monitor.stop()


def test_stop_cancels_and_joins_remote_audit_thread(tmp_path):
    monitor = FileMonitor(tmp_path)
    remote_thread = threading.Thread(target=monitor._remote_audit_cancel.wait, daemon=True)
    monitor._remote_audit_thread = remote_thread
    remote_thread.start()
    assert remote_thread.is_alive()
    assert monitor.stop(wait_timeout=1.0) is True
    assert not remote_thread.is_alive()
    assert monitor._remote_audit_thread is None


def test_new_directory_partial_scan_still_queues_readable_files(tmp_path, monkeypatch):
    from fim_app.core.scanner import ScanError

    watched = tmp_path / "watched"
    watched.mkdir()
    new_dir = watched / "incoming"
    new_dir.mkdir()
    child = new_dir / "visible.txt"
    child.write_text("visible", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monkeypatch.setattr(
        "fim_app.core.scanner.scan_directory_detailed",
        lambda *_args, **_kwargs: (
            {os.path.abspath(child): "a" * 64},
            [ScanError(str(new_dir / "locked.txt"), "access denied")],
        ),
    )
    queued = []
    monitor = FileMonitor(watched, database)
    monkeypatch.setattr(monitor, "_queue", lambda kind, path, delay=None: queued.append((kind, path)))

    monitor._created_directory(str(new_dir))

    assert queued == [("CREATED", os.path.abspath(child))]
    types = {event["event_type"] for event in database.get_events(10)}
    assert "DIRECTORY_CREATED" in types
    assert "ERROR" in types
    monitor.stop()


def test_moved_directory_partial_scan_still_queues_readable_files(tmp_path, monkeypatch):
    from fim_app.core.scanner import ScanError

    watched = tmp_path / "watched"
    watched.mkdir()
    moved_dir = watched / "incoming"
    moved_dir.mkdir()
    child = moved_dir / "visible.txt"
    child.write_text("visible", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monkeypatch.setattr(
        "fim_app.core.scanner.scan_directory_detailed",
        lambda *_args, **_kwargs: (
            {os.path.abspath(child): "a" * 64},
            [ScanError(str(moved_dir / "locked.txt"), "access denied")],
        ),
    )
    queued = []
    monitor = FileMonitor(watched, database)
    monkeypatch.setattr(monitor, "_queue", lambda kind, path, delay=None: queued.append((kind, path)))

    monitor._moved_directory(str(tmp_path / "outside" / "incoming"), str(moved_dir))

    assert queued == [("CREATED", os.path.abspath(child))]
    types = {event["event_type"] for event in database.get_events(10)}
    assert "DIRECTORY_MOVED" in types
    assert "ERROR" in types
    monitor.stop()


def test_moved_file_process_attribution_uses_destination_path(tmp_path, monkeypatch):
    source = tmp_path / "source.txt"
    destination = tmp_path / "destination.txt"
    source.write_text("source", encoding="utf-8")
    destination.write_text("destination", encoding="utf-8")
    monitor = FileMonitor(tmp_path)
    resolved_paths = []
    monkeypatch.setattr(
        monitor._process_attribution,
        "resolve",
        lambda path: resolved_paths.append(path) or None,
    )

    monitor._record(
        "MOVED", str(source), "a" * 64, "b" * 64,
        details=f"Yangi manzil: {destination}", process_path=str(destination),
    )

    assert resolved_paths == [str(destination)]
    monitor.stop()


def test_deleted_directory_includes_current_session_files_and_cancels_pending_jobs(tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    removed_dir = watched / "removed"
    removed_dir.mkdir()
    observed = removed_dir / "created-after-baseline.txt"
    pending = removed_dir / "still-pending.txt"
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    monitor._last_seen_hashes[str(observed)] = "a" * 64
    timer = threading.Timer(60, lambda: None)
    timer.start()
    monitor._timers[str(pending)] = timer

    monitor._deleted_directory(str(removed_dir))

    events = database.get_events(10)
    deleted_paths = {event["path"] for event in events if event["event_type"] == "DELETED"}
    assert str(observed) in deleted_paths
    assert str(pending) in deleted_paths
    assert not timer.is_alive()
    assert any(event["event_type"] == "DIRECTORY_DELETED" for event in events)
    monitor.stop()


def test_reconciliation_does_not_reset_existing_pending_path_timer(tmp_path, monkeypatch):
    watched = tmp_path / "watched"
    watched.mkdir()
    target = watched / "new.txt"
    target.write_text("new", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    timer = threading.Timer(60, lambda: None)
    pending_key = os.path.normcase(os.path.abspath(target))
    monitor._timers[pending_key] = timer
    queued = []
    monkeypatch.setattr(
        monitor, "_queue",
        lambda kind, path, delay=None: queued.append((kind, os.path.normcase(os.path.abspath(path)))),
    )

    assert monitor._reconcile_once() is True
    assert queued == []
    assert monitor._timers[pending_key] is timer
    monitor.stop()


def test_reconciliation_reports_incomplete_scan_to_overflow_recovery(tmp_path, monkeypatch):
    from fim_app.core.scanner import ScanError

    watched = tmp_path / "watched"
    watched.mkdir()
    visible = watched / "visible.txt"
    visible.write_text("visible", encoding="utf-8")
    inaccessible_baseline_path = watched / "restricted" / "important.txt"
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline(
        [{
            "path": str(inaccessible_baseline_path.resolve()),
            "sha256": "a" * 64,
        }],
        root=watched,
    )
    monitor = FileMonitor(watched, database)
    queued = []
    monkeypatch.setattr(
        monitor, "_queue",
        lambda kind, path, delay=None: queued.append((kind, os.path.normcase(os.path.abspath(path)))),
    )
    monkeypatch.setattr(
        "fim_app.core.scanner.scan_directory_detailed",
        lambda *_args, **_kwargs: (
            {os.path.abspath(visible): hashlib.sha256(b"visible").hexdigest()},
            [ScanError(str(watched / "restricted"), "access denied")],
        ),
    )

    assert monitor._reconcile_startup_state() is False
    assert queued == [("CREATED", os.path.normcase(os.path.abspath(visible)))]
    assert not any(event["event_type"] == "DELETED" for event in database.get_events(10))
    assert any(
        event["event_type"] == "ERROR"
        and "ko‘rinadigan fayllar tekshiriladi" in (event["details"] or "")
        for event in database.get_events(10)
    )
    monitor.stop()


def test_overflow_recovery_retries_after_incomplete_reconciliation(tmp_path, monkeypatch):
    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    monitor._overflow_reported = True
    attempts = []

    def reconcile():
        attempts.append(True)
        return len(attempts) > 1

    monkeypatch.setattr(monitor, "_reconcile_startup_state", reconcile)
    worker = threading.Thread(target=monitor._recover_after_overflow, daemon=True)
    worker.start()
    worker.join(timeout=3)

    assert not worker.is_alive()
    assert len(attempts) == 2
    assert monitor._overflow_reported is False
    monitor.stop()


def test_reconciliation_reports_success_only_after_error_free_scan(tmp_path, monkeypatch):
    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    monkeypatch.setattr(
        "fim_app.core.scanner.scan_directory_detailed",
        lambda *_args, **_kwargs: ({}, []),
    )

    assert monitor._reconcile_startup_state() is True
    monitor.stop()


def test_reconciliation_detects_changes_to_files_created_after_baseline(tmp_path, monkeypatch):
    watched = tmp_path / "watched"
    watched.mkdir()
    dynamic = watched / "dynamic.txt"
    dynamic.write_text("new contents", encoding="utf-8")
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database, reconcile_interval_seconds=30)
    monitor._last_seen_hashes[str(dynamic)] = hashlib.sha256(b"old contents").hexdigest()
    queued = []
    monkeypatch.setattr(monitor, "_queue", lambda kind, path, delay=None: queued.append((kind, path)))

    monitor._reconcile_once()

    assert queued == [("MODIFIED", os.path.normcase(os.path.abspath(dynamic)))]
    monitor.stop()


def test_reconciliation_detects_deletion_of_file_created_after_baseline(tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    dynamic = watched / "dynamic.txt"
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database, reconcile_interval_seconds=30)
    monitor._last_seen_hashes[str(dynamic)] = hashlib.sha256(b"previous contents").hexdigest()

    monitor._reconcile_once()

    events = database.get_events(10)
    assert any(
        event["event_type"] == "DELETED" and event["path"] == str(dynamic)
        for event in events
    )
    monitor.stop()


def test_watch_root_disappearance_stops_monitor_and_records_security_event(tmp_path: Path) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database, reconcile_interval_seconds=30)
    monitor.start()
    # Simulate the watched mount/path disappearing without relying on OS-specific
    # directory-handle deletion semantics (especially on Windows).
    monitor.directory = tmp_path / "watched-missing"

    root_thread = monitor._root_health_thread
    assert root_thread is not None
    root_thread.join(timeout=15)
    assert not root_thread.is_alive()
    assert monitor._closed
    events = database.get_events(20)
    assert any(
        event["event_type"] == "SECURITY_ERROR"
        and "asosiy jild" in (event["details"] or "")
        for event in events
    )


def test_root_health_detects_directory_replaced_at_same_path(tmp_path, monkeypatch):
    watched = tmp_path / "watched"
    watched.mkdir()
    recorded = []
    monitor = FileMonitor(watched, callback=recorded.append)
    original_identity = monitor._directory_identity()
    assert original_identity is not None
    monitor._root_identity = original_identity
    old_path = tmp_path / "old-watched"
    watched.rename(old_path)
    watched.mkdir()
    assert monitor._directory_identity() != original_identity
    monkeypatch.setattr(monitor._reconcile_cancel, "wait", lambda _timeout: False)

    monitor._watch_root_health()

    assert monitor._closed
    assert any(
        event["event_type"] == "SECURITY_ERROR"
        and "almashtirildi" in (event.get("details") or "")
        for event in recorded
    )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"reconcile_interval_seconds": float("nan")},
        {"reconcile_interval_seconds": float("inf")},
        {"debounce_seconds": float("-inf")},
    ],
)
def test_monitor_rejects_non_finite_timing_configuration(tmp_path, kwargs):
    with pytest.raises(ValueError, match="chekli son"):
        FileMonitor(tmp_path, **kwargs)

@pytest.mark.parametrize(
    "kwargs",
    [
        {"reconcile_interval_seconds": True},
        {"reconcile_interval_seconds": False},
        {"debounce_seconds": True},
        {"debounce_seconds": False},
    ],
)
def test_monitor_rejects_boolean_timing_configuration(tmp_path, kwargs):
    with pytest.raises(ValueError, match="sozlamalari"):
        FileMonitor(tmp_path, **kwargs)


def test_watchdog_lost_events_trigger_full_reconciliation(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    nested = watched / "nested"
    nested.mkdir(parents=True)
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    scheduled = []
    recorded = []
    monkeypatch.setattr(monitor, "_schedule_overflow_recovery", lambda: scheduled.append(True))
    monkeypatch.setattr(monitor, "_record", lambda *args, **kwargs: recorded.append((args, kwargs)))

    _Handler(monitor).on_events_lost(type("LostEvents", (), {"src_path": str(nested)})())

    assert monitor._overflow_reported is True
    assert scheduled == [True]
    assert any("hodisalar yo‘qoldi" in item[1]["details"] for item in recorded)

    # A second loss reuses the recovery scheduler; it must not be hidden by
    # the already-set overflow flag if an earlier recovery worker has exited.
    monitor._events_lost(str(watched))
    assert scheduled == [True, True]
    assert len(recorded) == 1
    monitor.stop()


def test_watchdog_lost_events_outside_root_are_ignored(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    monitor = FileMonitor(watched)
    scheduled = []
    monkeypatch.setattr(monitor, "_schedule_overflow_recovery", lambda: scheduled.append(True))

    monitor._events_lost(str(outside))

    assert not monitor._overflow_reported
    assert scheduled == []
    monitor.stop()


def test_watchdog_lost_events_without_baseline_stop_monitor(tmp_path: Path, monkeypatch) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    monitor = FileMonitor(watched)
    stopped = []
    monkeypatch.setattr(monitor, "_record", lambda *args, **kwargs: None)
    monkeypatch.setattr(monitor, "stop", lambda **kwargs: stopped.append(kwargs))

    monitor._events_lost(str(watched))

    assert stopped == [{"wait_timeout": 10.0}]


@pytest.mark.parametrize("timeout", [float("nan"), float("inf"), float("-inf"), True, "noto'g'ri"])
def test_stop_rejects_invalid_wait_timeout_without_closing_monitor(tmp_path: Path, timeout) -> None:
    monitor = FileMonitor(tmp_path)
    with pytest.raises(ValueError):
        monitor.stop(wait_timeout=timeout)
    assert not monitor._closed
    assert monitor.stop(wait_timeout=0.0)


def test_unexpected_worker_failure_is_reported_and_reconciled(tmp_path, monkeypatch):
    from concurrent.futures import Future

    monitor = FileMonitor(tmp_path)
    recorded = []
    recovery = []
    monkeypatch.setattr(monitor, "_record", lambda *args, **kwargs: recorded.append((args, kwargs)))
    monkeypatch.setattr(monitor, "_schedule_overflow_recovery", lambda: recovery.append(True))
    future = Future()
    future.set_exception(RuntimeError("worker exploded"))
    semaphore = threading.BoundedSemaphore(1)

    monitor._active_jobs = 1
    monitor._jobs_drained.clear()
    monitor._processing_finished(semaphore, future, "MODIFIED", str(tmp_path / "file.txt"))

    assert monitor._active_jobs == 0
    assert monitor._jobs_drained.is_set()
    assert semaphore.acquire(blocking=False)
    assert recovery == [True]
    assert recorded[0][0][0] == "ERROR"
    assert "worker exploded" in recorded[0][1]["details"]
    monkeypatch.undo()
    monitor.stop()


def test_unexpected_worker_failure_without_baseline_stops_monitor(tmp_path, monkeypatch):
    from concurrent.futures import Future

    monitor = FileMonitor(tmp_path)
    recorded = []
    stopped = []
    original_stop = monitor.stop
    monkeypatch.setattr(monitor, "_record", lambda *args, **kwargs: recorded.append((args, kwargs)))
    monkeypatch.setattr(monitor, "stop", lambda **kwargs: stopped.append(kwargs))
    future = Future()
    future.set_exception(RuntimeError("worker exploded"))

    monitor._processing_finished(threading.BoundedSemaphore(1), future, "CREATED", str(tmp_path / "file.txt"))

    assert [item[0][0] for item in recorded] == ["ERROR", "SECURITY_ERROR"]
    assert stopped == [{"wait_timeout": 10.0}]
    monkeypatch.undo()
    original_stop()


def test_watchdog_callback_failure_is_reported_and_reconciled(tmp_path, monkeypatch):
    from watchdog.events import DirCreatedEvent

    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    recorded = []
    recovery = []
    monkeypatch.setattr(monitor, "_record", lambda *args, **kwargs: recorded.append((args, kwargs)))
    monkeypatch.setattr(monitor, "_schedule_overflow_recovery", lambda: recovery.append(True))
    monkeypatch.setattr(
        monitor, "_created_directory",
        lambda _path: (_ for _ in ()).throw(RuntimeError("observer callback exploded")),
    )

    _Handler(monitor).dispatch(DirCreatedEvent(str(watched / "new-folder")))

    assert recorded
    assert recorded[0][0][0] == "ERROR"
    assert "observer callback exploded" in recorded[0][1]["details"]
    assert recovery == [True]
    monitor.stop()


def test_watchdog_callback_failure_without_baseline_stops_monitor(tmp_path, monkeypatch):
    from watchdog.events import DirCreatedEvent

    watched = tmp_path / "watched"
    watched.mkdir()
    monitor = FileMonitor(watched)
    recorded = []
    stopped = []
    monkeypatch.setattr(monitor, "_record", lambda *args, **kwargs: recorded.append((args, kwargs)))
    monkeypatch.setattr(monitor, "stop", lambda **kwargs: stopped.append(kwargs))
    monkeypatch.setattr(
        monitor, "_created_directory",
        lambda _path: (_ for _ in ()).throw(RuntimeError("observer callback exploded")),
    )

    _Handler(monitor).dispatch(DirCreatedEvent(str(watched / "new-folder")))

    assert [item[0][0] for item in recorded] == ["ERROR", "SECURITY_ERROR"]
    assert stopped == [{"wait_timeout": 10.0}]


def test_watchdog_callback_failure_stops_if_recovery_cannot_start(tmp_path, monkeypatch):
    from watchdog.events import DirCreatedEvent

    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    recorded = []
    stopped = []
    monkeypatch.setattr(monitor, "_record", lambda *args, **kwargs: recorded.append((args, kwargs)))
    monkeypatch.setattr(
        monitor, "_schedule_overflow_recovery",
        lambda: (_ for _ in ()).throw(RuntimeError("recovery thread unavailable")),
    )
    monkeypatch.setattr(monitor, "stop", lambda **kwargs: stopped.append(kwargs))
    monkeypatch.setattr(
        monitor, "_created_directory",
        lambda _path: (_ for _ in ()).throw(RuntimeError("observer callback exploded")),
    )

    _Handler(monitor).dispatch(DirCreatedEvent(str(watched / "new-folder")))

    assert [item[0][0] for item in recorded] == ["ERROR", "SECURITY_ERROR"]
    assert "recovery thread unavailable" in recorded[1][1]["details"]
    assert stopped == [{"wait_timeout": 10.0}]
    monkeypatch.undo()
    monitor.stop()


@pytest.mark.parametrize(
    ("event_factory", "expected"),
    [
        (lambda path: __import__("watchdog.events", fromlist=["FileCreatedEvent"]).FileCreatedEvent(path), "CREATED"),
        (lambda path: __import__("watchdog.events", fromlist=["FileModifiedEvent"]).FileModifiedEvent(path), "MODIFIED"),
        (lambda path: __import__("watchdog.events", fromlist=["FileDeletedEvent"]).FileDeletedEvent(path), "DELETED"),
    ],
)
def test_watchdog_file_events_are_dispatched_to_expected_monitor_actions(
    tmp_path, monkeypatch, event_factory, expected
):
    watched = tmp_path / "watched"
    watched.mkdir()
    monitor = FileMonitor(watched)
    calls = []
    monkeypatch.setattr(monitor, "_queue", lambda kind, path, delay=None: calls.append((kind, path)))
    monkeypatch.setattr(
        monitor, "_queue_background_job",
        lambda kind, path, callback, *args: calls.append((kind, path, callback, args)),
    )
    monkeypatch.setattr(monitor, "_deleted", lambda path: calls.append(("DELETED", path)))

    path = str(watched / "sample.txt")
    _Handler(monitor).dispatch(event_factory(path))

    if expected == "DELETED":
        assert calls == [("DELETED", path, monitor._deleted, (path,))]
    else:
        assert calls == [(expected, path)]
    monitor.stop()


def test_watchdog_move_event_dispatches_both_paths(tmp_path, monkeypatch):
    from watchdog.events import FileMovedEvent

    watched = tmp_path / "watched"
    watched.mkdir()
    monitor = FileMonitor(watched)
    calls = []
    monkeypatch.setattr(monitor, "_moved", lambda source, destination: calls.append((source, destination)))

    source = str(watched / "old.txt")
    destination = str(watched / "new.txt")
    _Handler(monitor).dispatch(FileMovedEvent(source, destination))

    assert calls == [(source, destination)]
    monitor.stop()



def test_monitor_threat_alert_includes_destructive_event_breakdown(tmp_path: Path) -> None:
    reported = []
    monitor = FileMonitor(tmp_path, callback=reported.append)
    monitor._threat_detector.minimum_events = 4
    monitor._threat_detector.minimum_unique_paths = 4
    monitor._record("MODIFIED", str(tmp_path / "a.txt"), "a" * 64, "b" * 64)
    monitor._record("DELETED", str(tmp_path / "b.txt"), "a" * 64, None)
    monitor._record("MOVED", str(tmp_path / "c.txt"), "a" * 64, "b" * 64)
    monitor._record("DIRECTORY_DELETED", str(tmp_path / "d"), None, None)

    alert = next(item for item in reported if item["event_type"] == "RANSOMWARE_SUSPECTED")
    details = alert["details"] or ""
    assert "3 tasi o'chirish yoki ko'chirish hodisasi" in details
    assert "DELETED=1" in details
    assert "DIRECTORY_DELETED=1" in details
    assert "Xavf bahosi: YUQORI." in details
    monitor.stop()



def test_monitor_records_threat_detector_failure_without_stopping_file_monitoring(tmp_path: Path, monkeypatch) -> None:
    reported = []
    monitor = FileMonitor(tmp_path, callback=reported.append)

    def fail_detector(*_args, **_kwargs):
        raise RuntimeError("injected detector failure")

    monkeypatch.setattr(monitor._threat_detector, "observe", fail_detector)
    monitor._record("MODIFIED", str(tmp_path / "sample.txt"), "a" * 64, "b" * 64)

    assert any(
        item["event_type"] == "ERROR"
        and "Tahdid oqimini tahlil qilishda xato" in (item["details"] or "")
        for item in reported
    )
    assert not monitor._closed
    monitor.stop()


def test_watchdog_file_move_is_dispatched_to_bounded_worker(tmp_path, monkeypatch):
    from watchdog.events import FileMovedEvent

    monitor = FileMonitor(tmp_path)
    entered = threading.Event()
    release = threading.Event()

    def slow_move(source, destination):
        entered.set()
        assert release.wait(2)

    monkeypatch.setattr(monitor, "_moved", slow_move)
    handler = _Handler(monitor)
    event = FileMovedEvent(
        str(tmp_path / "source.txt"),
        str(tmp_path / "destination.txt"),
    )

    handler.on_moved(event)
    assert entered.wait(1)
    assert monitor._active_jobs == 1
    release.set()
    assert monitor._jobs_drained.wait(2)
    assert monitor.stop(wait_timeout=2) is True


def test_watchdog_move_queue_does_not_submit_after_shutdown(tmp_path, monkeypatch):
    monitor = FileMonitor(tmp_path)
    monitor._closed = True
    submitted = []
    monkeypatch.setattr(monitor._executor, "submit", lambda *args, **kwargs: submitted.append(args))

    monitor._queue_move(str(tmp_path / "source.txt"), str(tmp_path / "destination.txt"))

    assert submitted == []
    assert monitor._active_jobs == 0
    assert monitor.stop(wait_timeout=1) is True


def test_watchdog_directory_move_is_dispatched_to_bounded_worker(tmp_path, monkeypatch):
    from watchdog.events import DirMovedEvent

    monitor = FileMonitor(tmp_path)
    entered = threading.Event()
    release = threading.Event()

    def slow_directory_move(source, destination):
        entered.set()
        assert release.wait(2)

    monkeypatch.setattr(monitor, "_moved_directory", slow_directory_move)
    handler = _Handler(monitor)
    event = DirMovedEvent(
        str(tmp_path / "old"),
        str(tmp_path / "new"),
    )

    handler.on_moved(event)
    assert entered.wait(1)
    assert monitor._active_jobs == 1
    release.set()
    assert monitor._jobs_drained.wait(2)
    assert monitor.stop(wait_timeout=2) is True


@pytest.mark.parametrize(
    ("event_type", "method_name"),
    [("created", "_created_directory"), ("deleted", "_deleted_directory")],
)
def test_watchdog_directory_lifecycle_is_dispatched_to_worker(
    tmp_path, monkeypatch, event_type, method_name,
):
    from watchdog.events import DirCreatedEvent, DirDeletedEvent

    monitor = FileMonitor(tmp_path)
    entered = threading.Event()
    release = threading.Event()

    def slow_directory_event(path):
        entered.set()
        assert release.wait(2)

    monkeypatch.setattr(monitor, method_name, slow_directory_event)
    handler = _Handler(monitor)
    path = str(tmp_path / "folder")
    event = (
        DirCreatedEvent(path)
        if event_type == "created"
        else DirDeletedEvent(path)
    )

    getattr(handler, f"on_{event_type}")(event)
    assert entered.wait(1)
    assert monitor._active_jobs == 1
    release.set()
    assert monitor._jobs_drained.wait(2)
    assert monitor.stop(wait_timeout=2) is True


def test_monitor_cannot_restart_while_previous_worker_is_active(tmp_path):
    monitor = FileMonitor(tmp_path)
    monitor._closed = True
    monitor._active_jobs = 1
    monitor._jobs_drained.clear()

    with pytest.raises(RuntimeError, match="Oldingi fayl hodisalari"):
        monitor.start()

    assert monitor._observer is None
    assert monitor._active_jobs == 1

def test_repeated_timer_queue_overflow_always_requests_reconciliation(
    tmp_path, monkeypatch
):
    monitor = FileMonitor(tmp_path)
    monitor._max_pending_events = 1
    existing_timer = threading.Timer(60, lambda: None)
    monitor._timers["already-pending"] = existing_timer
    monitor._overflow_reported = True
    recovery_requests = []
    monkeypatch.setattr(
        monitor, "_schedule_overflow_recovery",
        lambda: recovery_requests.append(True),
    )
    monkeypatch.setattr(monitor, "_record", lambda *_args, **_kwargs: None)

    monitor._queue("MODIFIED", str(tmp_path / "new-file.txt"))

    assert recovery_requests == [True]
    assert len(monitor._timers) == 1
    assert monitor.stop(wait_timeout=1) is True

def test_watchdog_file_deletion_is_dispatched_to_bounded_worker(tmp_path, monkeypatch):
    from watchdog.events import FileDeletedEvent

    monitor = FileMonitor(tmp_path)
    entered = threading.Event()
    release = threading.Event()

    def slow_delete(path):
        entered.set()
        assert release.wait(2)

    monkeypatch.setattr(monitor, "_deleted", slow_delete)
    event = FileDeletedEvent(str(tmp_path / "removed.txt"))

    _Handler(monitor).on_deleted(event)

    assert entered.wait(1)
    assert monitor._active_jobs == 1
    release.set()
    assert monitor._jobs_drained.wait(2)
    assert monitor.stop(wait_timeout=2) is True

def test_unresolved_file_event_requests_full_reconciliation(tmp_path, monkeypatch):
    watched = tmp_path / "watched"
    watched.mkdir()
    database = Database(tmp_path / "fim.db", BaselineIntegrity(tmp_path / "secret.key"))
    database.initialize()
    database.replace_baseline([], root=watched)
    monitor = FileMonitor(watched, database)
    recovery = []
    monkeypatch.setattr(
        monitor, "_schedule_overflow_recovery",
        lambda: recovery.append(True),
    )

    monitor._report_unresolved_file_event(
        str(watched / "busy.txt"),
        "Qayta urinishlar tugadi.",
    )

    assert recovery == [True]
    events = database.get_events(10)
    assert any(
        event["event_type"] == "ERROR"
        and event["path"] == str(watched / "busy.txt")
        and "Qayta urinishlar tugadi" in (event["details"] or "")
        for event in events
    )
    monitor.stop()


def test_unresolved_file_event_without_baseline_stops_monitor(tmp_path, monkeypatch):
    monitor = FileMonitor(tmp_path)
    stopped = []
    monkeypatch.setattr(monitor, "stop", lambda **kwargs: stopped.append(kwargs))
    recorded = []
    monkeypatch.setattr(
        monitor, "_record",
        lambda event_type, path, *_args, **kwargs: recorded.append((event_type, path, kwargs)),
    )

    monitor._report_unresolved_file_event(
        str(tmp_path / "busy.txt"),
        "Qayta urinishlar tugadi.",
    )

    assert [item[0] for item in recorded] == ["ERROR", "SECURITY_ERROR"]
    assert stopped == [{"wait_timeout": 10.0}]
