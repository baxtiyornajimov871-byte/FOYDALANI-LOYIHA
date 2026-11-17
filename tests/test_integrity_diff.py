from pathlib import Path

import pytest

from fim_app.core.integrity import compare_baseline_to_scan


def test_compare_baseline_to_scan_detects_created_deleted_and_modified_files(tmp_path: Path) -> None:
    root = tmp_path / "watched"
    unchanged = str(root / "same.txt")
    modified = str(root / "changed.txt")
    missing = str(root / "missing.txt")
    created = str(root / "new.txt")
    baseline = [
        {"path": unchanged, "sha256": "a" * 64},
        {"path": modified, "sha256": "b" * 64},
        {"path": missing, "sha256": "c" * 64},
    ]
    current = {
        unchanged: "a" * 64,
        modified: "d" * 64,
        created: "e" * 64,
    }

    difference = compare_baseline_to_scan(baseline, current)

    assert difference.missing == ((str(Path(missing).absolute()), "c" * 64),)
    assert difference.modified == ((str(Path(modified).absolute()), "b" * 64, "d" * 64),)
    assert difference.created == ((str(Path(created).absolute()), "e" * 64),)
    assert difference.total == 3


def test_compare_baseline_to_scan_returns_empty_diff_for_matching_files(tmp_path: Path) -> None:
    path = str(tmp_path / "watched" / "same.txt")
    rows = [{"path": path, "sha256": "a" * 64}]

    difference = compare_baseline_to_scan(rows, {path: "a" * 64})

    assert difference.missing == ()
    assert difference.modified == ()
    assert difference.created == ()
    assert difference.total == 0


def test_compare_baseline_to_scan_rejects_invalid_hashes_and_duplicate_paths(tmp_path: Path) -> None:
    path = str(tmp_path / "watched" / "same.txt")

    with pytest.raises(ValueError):
        compare_baseline_to_scan([{"path": path, "sha256": "not-a-hash"}], {})

    with pytest.raises(ValueError):
        compare_baseline_to_scan([{"path": "", "sha256": "a" * 64}], {})

    with pytest.raises(ValueError):
        compare_baseline_to_scan(
            [
                {"path": path, "sha256": "a" * 64},
                {"path": path, "sha256": "b" * 64},
            ],
            {},
        )


def test_compare_baseline_to_scan_rejects_malformed_record_types(tmp_path: Path) -> None:
    path = str(tmp_path / "sample.txt")
    with pytest.raises(ValueError, match="lug‘at"):
        compare_baseline_to_scan([None], {})
    with pytest.raises(ValueError, match="SHA-256"):
        compare_baseline_to_scan([{"path": path, "sha256": 123}], {})
    with pytest.raises(ValueError, match="manzili"):
        compare_baseline_to_scan([{"path": b"sample.txt", "sha256": "a" * 64}], {})
    with pytest.raises(ValueError, match="xaritasi"):
        compare_baseline_to_scan([], [])
    with pytest.raises(ValueError, match="SHA-256"):
        compare_baseline_to_scan([], {path: b"a" * 64})


def test_compare_baseline_to_scan_rejects_nul_byte_paths(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="manzili"):
        compare_baseline_to_scan(
            [{"path": str(tmp_path / "bad\x00name.txt"), "sha256": "a" * 64}],
            {},
        )


def test_compare_baseline_to_scan_rejects_windows_case_collisions(tmp_path: Path, monkeypatch) -> None:
    from fim_app.core import integrity

    monkeypatch.setattr(integrity.os.path, "normcase", lambda value: str(value).lower())
    first = str(tmp_path / "Critical.txt")
    second = str(tmp_path / "CRITICAL.TXT")
    with pytest.raises(ValueError, match="takroriy"):
        compare_baseline_to_scan(
            [
                {"path": first, "sha256": "a" * 64},
                {"path": second, "sha256": "b" * 64},
            ],
            {},
        )
