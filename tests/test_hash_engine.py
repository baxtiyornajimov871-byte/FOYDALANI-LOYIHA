from pathlib import Path
import hashlib
import pytest

from fim_app.core.hash_engine import calculate_sha256


def test_sha256_matches_standard_library(tmp_path: Path) -> None:
    target = tmp_path / "sample.bin"
    payload = b"FIM integrity test" * 1000
    target.write_bytes(payload)
    assert calculate_sha256(target) == hashlib.sha256(payload).hexdigest()


def test_sha256_rejects_invalid_chunk_size(tmp_path: Path) -> None:
    target = tmp_path / "sample.txt"
    target.write_text("abc", encoding="utf-8")
    with pytest.raises(ValueError):
        calculate_sha256(target, 0)
