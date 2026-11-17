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



@pytest.mark.parametrize("event_type", [None, 7, b"MODIFIED", object()])
def test_detector_rejects_non_text_event_type(tmp_path, event_type):
    detector = RansomwareDetector()
    with pytest.raises(ValueError, match="turi"):
        detector.observe(event_type, tmp_path / "sample.txt")


@pytest.mark.parametrize("path", ["", "   ", "bad\x00path", b"C:\\sample.txt", object()])
def test_detector_rejects_invalid_or_non_text_path(path):
    detector = RansomwareDetector()
    with pytest.raises(ValueError, match="yo'li"):
        detector.observe("MODIFIED", path)



def test_detector_rejects_mixing_explicit_and_monotonic_clock_sources(tmp_path):
    detector = RansomwareDetector(minimum_events=2, minimum_unique_paths=2)
    detector.observe("MODIFIED", tmp_path / "explicit.txt", now=10.0)
    with pytest.raises(ValueError, match="vaqt manbalarini"):
        detector.observe("MODIFIED", tmp_path / "automatic.txt")

    detector.reset()
    detector.observe("MODIFIED", tmp_path / "automatic-first.txt")
    with pytest.raises(ValueError, match="vaqt manbalarini"):
        detector.observe("MODIFIED", tmp_path / "explicit-second.txt", now=10.0)



def test_signal_exposes_event_composition_and_destructive_activity(tmp_path):
    detector = RansomwareDetector(
        window_seconds=20,
        minimum_events=4,
        minimum_unique_paths=4,
        cooldown_seconds=0,
        max_samples=20,
    )
    detector.observe("MODIFIED", tmp_path / "a.txt", now=1)
    detector.observe("DELETED", tmp_path / "b.txt", now=2)
    detector.observe("MOVED", tmp_path / "c.txt", now=3)
    signal = detector.observe("DIRECTORY_DELETED", tmp_path / "d", now=4)

    assert signal is not None
    assert signal.event_breakdown == (
        ("DELETED", 1),
        ("DIRECTORY_DELETED", 1),
        ("MODIFIED", 1),
        ("MOVED", 1),
    )
    assert signal.destructive_events == 3


def test_signal_composition_uses_only_current_window(tmp_path):
    detector = RansomwareDetector(
        window_seconds=3,
        minimum_events=3,
        minimum_unique_paths=3,
        cooldown_seconds=0,
        max_samples=10,
    )
    detector.observe("DELETED", tmp_path / "expired.txt", now=1)
    detector.observe("MODIFIED", tmp_path / "a.txt", now=4)
    detector.observe("MOVED", tmp_path / "b.txt", now=5)
    signal = detector.observe("MODIFIED", tmp_path / "c.txt", now=6)

    assert signal is not None
    assert signal.event_breakdown == (("MODIFIED", 2), ("MOVED", 1))
    assert signal.destructive_events == 1



@pytest.mark.parametrize(
    "kwargs",
    [
        {"window_seconds": 3600.01},
        {"cooldown_seconds": 86400.01},
        {"minimum_events": 65537, "max_samples": 65537},
        {"minimum_unique_paths": 65537, "max_samples": 65537},
        {"max_samples": 65537},
    ],
)
def test_detector_rejects_excessive_resource_limits(kwargs):
    with pytest.raises(ValueError):
        RansomwareDetector(**kwargs)



def test_signal_severity_requires_multiple_destructive_events_and_ratio(tmp_path):
    detector = RansomwareDetector(
        window_seconds=20,
        minimum_events=4,
        minimum_unique_paths=4,
        cooldown_seconds=0,
        max_samples=20,
    )
    detector.observe("MODIFIED", tmp_path / "a.txt", now=1)
    detector.observe("DELETED", tmp_path / "b.txt", now=2)
    detector.observe("MOVED", tmp_path / "c.txt", now=3)
    signal = detector.observe("DIRECTORY_DELETED", tmp_path / "d", now=4)
    assert signal is not None
    assert signal.severity == "YUQORI"

    detector.reset()
    detector.observe("MODIFIED", tmp_path / "e.txt", now=1)
    detector.observe("MODIFIED", tmp_path / "f.txt", now=2)
    detector.observe("MODIFIED", tmp_path / "g.txt", now=3)
    signal = detector.observe("DELETED", tmp_path / "h.txt", now=4)
    assert signal is not None
    assert signal.severity == "KUZATUV"



def test_detector_requires_unique_paths_not_repeated_events_on_one_file(tmp_path):
    detector = RansomwareDetector(
        window_seconds=20,
        minimum_events=4,
        minimum_unique_paths=3,
        cooldown_seconds=0,
        max_samples=10,
    )
    same = tmp_path / "same.txt"
    for index in range(4):
        assert detector.observe("MODIFIED", same, now=index + 1) is None
    signal = detector.observe("DELETED", tmp_path / "second.txt", now=5)
    assert signal is None
    signal = detector.observe("MOVED", tmp_path / "third.txt", now=6)
    assert signal is not None
    assert signal.unique_paths == 3


def test_detector_cooldown_expires_and_allows_a_new_alert(tmp_path):
    detector = RansomwareDetector(
        window_seconds=20,
        minimum_events=3,
        minimum_unique_paths=3,
        cooldown_seconds=5,
        max_samples=20,
    )
    for index in range(3):
        detector.observe("MODIFIED", tmp_path / f"first-{index}.txt", now=index + 1)
    assert detector.observe("MODIFIED", tmp_path / "cooldown.txt", now=4) is None

    signal = detector.observe("DELETED", tmp_path / "after-cooldown.txt", now=9)
    assert signal is not None
    assert signal.event_count == 5


def test_detector_classifies_directory_move_as_destructive(tmp_path):
    detector = RansomwareDetector(
        window_seconds=20,
        minimum_events=3,
        minimum_unique_paths=3,
        cooldown_seconds=0,
        max_samples=10,
    )
    detector.observe("MODIFIED", tmp_path / "a.txt", now=1)
    detector.observe("DIRECTORY_MOVED", tmp_path / "folder", now=2)
    signal = detector.observe("DIRECTORY_DELETED", tmp_path / "other-folder", now=3)
    assert signal is not None
    assert signal.destructive_events == 2
    assert dict(signal.event_breakdown)["DIRECTORY_MOVED"] == 1
