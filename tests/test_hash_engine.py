from pathlib import Path
import hashlib
import pytest

from fim_app.core.hash_engine import calculate_sha256


def test_sha256_matches_standard_library(tmp_path: Path) -> None:
    target = tmp_path / "sample.bin"
    payload = b"FIM integrity test" * 1000
    target.write_bytes(payload)
    assert calculate_sha256(target) == hashlib.sha256(payload).hexdigest()


@pytest.mark.parametrize("chunk_size", [0, -1, True, False, 1.5, "1024", None, 64 * 1024 * 1024 + 1])
def test_sha256_rejects_invalid_chunk_size(tmp_path: Path, chunk_size) -> None:
    target = tmp_path / "sample.txt"
    target.write_text("abc", encoding="utf-8")
    with pytest.raises(ValueError):
        calculate_sha256(target, chunk_size)



def test_sha256_handles_empty_and_multi_chunk_files(tmp_path: Path) -> None:
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    payload = bytes(range(256)) * 19
    large = tmp_path / "large.bin"
    large.write_bytes(payload)

    assert calculate_sha256(empty, 7) == hashlib.sha256(b"").hexdigest()
    assert calculate_sha256(large, 31) == hashlib.sha256(payload).hexdigest()


def test_sha256_rejects_symlink_when_platform_supports_nofollow(tmp_path: Path) -> None:
    import os

    if not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("Platform does not expose O_NOFOLLOW")
    target = tmp_path / "target.txt"
    target.write_text("protected", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(OSError):
        calculate_sha256(link)


def test_sha256_rejects_path_replacement_after_open(tmp_path: Path, monkeypatch) -> None:
    import os
    from fim_app.core import hash_engine

    target = tmp_path / "protected.bin"
    replacement = tmp_path / "replacement.bin"
    target.write_bytes(b"trusted-original-content")
    replacement.write_bytes(b"attacker-replacement-content")
    real_open = hash_engine._open_file_descriptor
    calls = {"done": False}

    def replace_after_open(path, flags):
        fd = real_open(path, flags)
        if not calls["done"]:
            calls["done"] = True
            displaced = tmp_path / "displaced.bin"
            os.replace(target, displaced)
            os.replace(replacement, target)
        return fd

    monkeypatch.setattr(hash_engine, "_open_file_descriptor", replace_after_open)
    with pytest.raises(OSError, match="o‘zgardi|almashtirildi"):
        calculate_sha256(target)
