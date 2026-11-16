"""Ransomware burst aniqlash uchun upstream-inspired regressiya sinovlari.

G'oya manbalari: mojtaba-py-code/ransomwareshield (MIT, signallarni
chegaralash bo'yicha ko'rib chiqilgan) va felipewatter/sentinel-fim
(MIT, fail-safe sinov yondashuvi). Kod mustaqil yozilgan.
"""
from pathlib import Path

from fim_app.core.threat_detection import RansomwareDetector


def test_repeated_changes_to_one_file_do_not_trigger_multi_file_burst(tmp_path: Path) -> None:
    detector = RansomwareDetector(
        window_seconds=10,
        minimum_events=5,
        minimum_unique_paths=4,
        cooldown_seconds=0,
        max_samples=20,
    )
    target = tmp_path / "single.txt"
    signals = [
        detector.observe("MODIFIED", target, now=100 + index * 0.1)
        for index in range(10)
    ]
    assert all(signal is None for signal in signals)


def test_old_events_expire_at_window_boundary(tmp_path: Path) -> None:
    detector = RansomwareDetector(
        window_seconds=5,
        minimum_events=3,
        minimum_unique_paths=3,
        cooldown_seconds=0,
        max_samples=10,
    )
    assert detector.observe("MODIFIED", tmp_path / "a.txt", now=10) is None
    assert detector.observe("MODIFIED", tmp_path / "b.txt", now=11) is None
    # At timestamp 15, the event at 10 is outside the active 5-second window.
    signal = detector.observe("MODIFIED", tmp_path / "c.txt", now=15.01)
    assert signal is None
    signal = detector.observe("DELETED", tmp_path / "d.txt", now=15.1)
    assert signal is not None
    assert signal.event_count == 3
    assert signal.unique_paths == 3


def test_threat_signal_reports_only_bounded_sorted_extensions(tmp_path: Path) -> None:
    detector = RansomwareDetector(
        window_seconds=20,
        minimum_events=3,
        minimum_unique_paths=3,
        cooldown_seconds=0,
        max_samples=20,
    )
    detector.observe("MODIFIED", tmp_path / "z.locked", now=1)
    detector.observe("MODIFIED", tmp_path / "a.enc", now=2)
    signal = detector.observe("DELETED", tmp_path / "m.crypt", now=3)
    assert signal is not None
    assert signal.changed_extensions == (".crypt", ".enc", ".locked")
    assert signal.unique_paths == 3


def test_creation_only_activity_never_looks_like_encryption_burst(tmp_path: Path) -> None:
    detector = RansomwareDetector(
        window_seconds=20,
        minimum_events=3,
        minimum_unique_paths=3,
        cooldown_seconds=0,
        max_samples=20,
    )
    for index in range(10):
        assert detector.observe("CREATED", tmp_path / f"new-{index}.txt", now=index) is None
