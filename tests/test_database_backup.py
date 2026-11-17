from fim_app.core.threat_detection import RansomwareDetector
from fim_app.core.risk import classify_event_risk
import pytest


def test_detector_requires_both_burst_and_unique_file_thresholds(tmp_path):
    detector = RansomwareDetector(
        window_seconds=20, minimum_events=5, minimum_unique_paths=4,
        cooldown_seconds=10, max_samples=20,
    )
    for index in range(4):
        assert detector.observe("MODIFIED", tmp_path / f"{index}.txt", now=100 + index * 0.1) is None
    signal = detector.observe("DELETED", tmp_path / "fourth.txt", now=100.5)
    assert signal is not None
    assert signal.event_count == 5
    assert signal.unique_paths == 5


def test_detector_ignores_creates_and_deduplicates_alerts(tmp_path):
    detector = RansomwareDetector(
        window_seconds=20, minimum_events=3, minimum_unique_paths=3,
        cooldown_seconds=10, max_samples=10,
    )
    for index in range(3):
        assert detector.observe("CREATED", tmp_path / f"{index}.txt", now=10 + index) is None
    for index in range(3):
        signal = detector.observe("MODIFIED", tmp_path / f"file-{index}.txt", now=20 + index)
    assert signal is not None
    assert detector.observe("DELETED", tmp_path / "another.txt", now=25) is None


def test_detector_discards_old_samples_and_has_bounded_memory(tmp_path):
    detector = RansomwareDetector(
        window_seconds=2, minimum_events=3, minimum_unique_paths=3,
        cooldown_seconds=0, max_samples=5,
    )
    for index in range(10):
        detector.observe("MODIFIED", tmp_path / f"{index}.txt", now=float(index))
    assert len(detector._samples) <= 5
    assert len(detector._samples) == 3


def test_ransomware_signal_is_classified_as_critical():
    assert classify_event_risk("RANSOMWARE_SUSPECTED") == "KRITIK"


def test_detector_default_thresholds_are_conservative_and_bounded():
    detector = RansomwareDetector()
    assert detector.window_seconds == 20.0
    assert detector.minimum_events == 25
    assert detector.minimum_unique_paths == 15
    assert detector.cooldown_seconds == 120.0
    assert detector.max_samples == 4096


def test_first_alert_is_not_suppressed_during_first_two_minutes_after_boot(tmp_path):
    detector = RansomwareDetector(
        window_seconds=20, minimum_events=3, minimum_unique_paths=3,
        cooldown_seconds=120, max_samples=10,
    )
    signal = None
    for index in range(3):
        signal = detector.observe("MODIFIED", tmp_path / f"boot-{index}.txt", now=5 + index)
    assert signal is not None


@pytest.mark.parametrize(
    "kwargs",
    [
        {"window_seconds": float("nan")},
        {"window_seconds": float("inf")},
        {"cooldown_seconds": float("-inf")},
        {"window_seconds": True},
        {"cooldown_seconds": False},
        {"window_seconds": 10**10000},
    ],
)
def test_detector_rejects_non_finite_or_boolean_time_limits(kwargs):
    with pytest.raises(ValueError, match="vaqt chegaralari"):
        RansomwareDetector(**kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"minimum_events": True},
        {"minimum_unique_paths": 3.5},
        {"max_samples": False},
    ],
)
def test_detector_rejects_non_integer_count_limits(kwargs):
    with pytest.raises(ValueError, match="butun son"):
        RansomwareDetector(**kwargs)


@pytest.mark.parametrize("timestamp", [float("nan"), float("inf"), float("-inf"), True])
def test_detector_rejects_non_finite_or_boolean_event_timestamp(tmp_path, timestamp):
    detector = RansomwareDetector(minimum_events=2, minimum_unique_paths=2)
    with pytest.raises(ValueError, match="vaqti"):
        detector.observe("MODIFIED", tmp_path / "sample.txt", now=timestamp)


def test_detector_rejects_impossible_unique_path_threshold(tmp_path):
    with pytest.raises(ValueError, match="xotira yoki vaqt"):
        RansomwareDetector(
            minimum_events=3, minimum_unique_paths=6, max_samples=5,
        )


def test_detector_rejects_out_of_order_explicit_timestamps(tmp_path):
    detector = RansomwareDetector(minimum_events=2, minimum_unique_paths=2)
    detector.observe("MODIFIED", tmp_path / "first.txt", now=10.0)
    with pytest.raises(ValueError, match="ortga qaytmasligi"):
        detector.observe("MODIFIED", tmp_path / "second.txt", now=9.0)


def test_detector_reset_clears_timestamp_order_guard(tmp_path):
    detector = RansomwareDetector(minimum_events=2, minimum_unique_paths=2)
    detector.observe("MODIFIED", tmp_path / "first.txt", now=10.0)
    detector.reset()
    assert detector.observe("MODIFIED", tmp_path / "second.txt", now=1.0) is None



@pytest.mark.skipif(__import__("os").name != "nt", reason="Secure restore requires Windows DPAPI")
def test_secure_restore_failure_after_publish_restores_all_auxiliary_files(tmp_path, monkeypatch):
    app_data = tmp_path / "app-data"
    database_path = app_data / "fim.db"
    key_path = app_data / "security.key.dpapi"
    exclusions_path = app_data / "exclusions.json"
    database = Database(
        database_path,
        BaselineIntegrity(key_path),
        exclusions_path=exclusions_path,
    )
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    database.add_event("CREATED", str(watched / "before.txt"))
    backup = tmp_path / "publish-rollback.fimbackup"
    database.export_secure_backup(backup)

    database.add_event("MODIFIED", str(watched / "after.txt"))
    database.signature_path.write_bytes(b"legacy-signature-before")
    database.remote_audit_cursor_path.write_bytes(b"cursor-before")
    database.remote_audit_device_path.write_bytes(b"device-before")
    targets = (
        database_path, key_path, database._event_guard_path, exclusions_path,
        database.signature_path, database.remote_audit_cursor_path,
        database.remote_audit_device_path,
    )
    before = {path: path.read_bytes() for path in targets}
    original_secure_acl = database._secure_storage_acl
    injected = {"failed": False}

    def fail_once_after_publish():
        if not injected["failed"]:
            injected["failed"] = True
            raise OSError("injected final ACL failure after publish")
        return original_secure_acl()

    monkeypatch.setattr(database, "_secure_storage_acl", fail_once_after_publish)
    with pytest.raises(OSError, match="final ACL failure"):
        database.restore_secure_backup_bundle(backup)

    assert injected["failed"]
    for path, expected in before.items():
        assert path.read_bytes() == expected
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    with database._connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


@pytest.mark.skipif(__import__("os").name != "nt", reason="Secure restore requires Windows DPAPI")
def test_secure_restore_rollback_keeps_previously_absent_sidecars_absent(tmp_path, monkeypatch):
    database_path = tmp_path / "app-data" / "fim.db"
    key_path = tmp_path / "app-data" / "security.key.dpapi"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    backup = tmp_path / "absent-sidecars.fimbackup"
    database.export_secure_backup(backup)

    # These optional files are deliberately absent before the restore transaction.
    optional_targets = (
        database.signature_path,
        database.remote_audit_cursor_path,
        database.remote_audit_device_path,
    )
    assert all(not path.exists() for path in optional_targets)
    original_secure_acl = database._secure_storage_acl
    injected = {"failed": False}

    def fail_once_after_publish():
        if not injected["failed"]:
            injected["failed"] = True
            raise OSError("injected ACL failure for absent-sidecar rollback")
        return original_secure_acl()

    monkeypatch.setattr(database, "_secure_storage_acl", fail_once_after_publish)
    with pytest.raises(OSError, match="absent-sidecar rollback"):
        database.restore_secure_backup_bundle(backup)

    assert injected["failed"]
    assert all(not path.exists() for path in optional_targets)
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()



@pytest.mark.skipif(__import__("os").name != "nt", reason="Secure restore requires Windows DPAPI")
def test_secure_restore_failure_after_publish_restores_all_auxiliary_files(tmp_path, monkeypatch):
    app_data = tmp_path / "app-data"
    database_path = app_data / "fim.db"
    key_path = app_data / "security.key.dpapi"
    exclusions_path = app_data / "exclusions.json"
    database = Database(
        database_path,
        BaselineIntegrity(key_path),
        exclusions_path=exclusions_path,
    )
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    database.add_event("CREATED", str(watched / "before.txt"))
    backup = tmp_path / "publish-rollback.fimbackup"
    database.export_secure_backup(backup)

    database.add_event("MODIFIED", str(watched / "after.txt"))
    database.signature_path.write_bytes(b"legacy-signature-before")
    database.remote_audit_cursor_path.write_bytes(b"cursor-before")
    database.remote_audit_device_path.write_bytes(b"device-before")
    targets = (
        database_path, key_path, database._event_guard_path, exclusions_path,
        database.signature_path, database.remote_audit_cursor_path,
        database.remote_audit_device_path,
    )
    before = {path: path.read_bytes() for path in targets}
    original_secure_acl = database._secure_storage_acl
    injected = {"failed": False}

    def fail_once_after_publish():
        if not injected["failed"]:
            injected["failed"] = True
            raise OSError("injected final ACL failure after publish")
        return original_secure_acl()

    monkeypatch.setattr(database, "_secure_storage_acl", fail_once_after_publish)
    with pytest.raises(OSError, match="final ACL failure"):
        database.restore_secure_backup_bundle(backup)

    assert injected["failed"]
    for path, expected in before.items():
        assert path.read_bytes() == expected
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
    with database._connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


@pytest.mark.skipif(__import__("os").name != "nt", reason="Secure restore requires Windows DPAPI")
def test_secure_restore_rollback_keeps_previously_absent_sidecars_absent(tmp_path, monkeypatch):
    database_path = tmp_path / "app-data" / "fim.db"
    key_path = tmp_path / "app-data" / "security.key.dpapi"
    database = Database(database_path, BaselineIntegrity(key_path))
    database.initialize()
    watched = tmp_path / "watched"
    watched.mkdir()
    database.replace_baseline([], root=watched)
    backup = tmp_path / "absent-sidecars.fimbackup"
    database.export_secure_backup(backup)

    # These optional files are deliberately absent before the restore transaction.
    optional_targets = (
        database.signature_path,
        database.remote_audit_cursor_path,
        database.remote_audit_device_path,
    )
    assert all(not path.exists() for path in optional_targets)
    original_secure_acl = database._secure_storage_acl
    injected = {"failed": False}

    def fail_once_after_publish():
        if not injected["failed"]:
            injected["failed"] = True
            raise OSError("injected ACL failure for absent-sidecar rollback")
        return original_secure_acl()

    monkeypatch.setattr(database, "_secure_storage_acl", fail_once_after_publish)
    with pytest.raises(OSError, match="absent-sidecar rollback"):
        database.restore_secure_backup_bundle(backup)

    assert injected["failed"]
    assert all(not path.exists() for path in optional_targets)
    assert database.verify_baseline_integrity()
    assert database.verify_event_integrity()
