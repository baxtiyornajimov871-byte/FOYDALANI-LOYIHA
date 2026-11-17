from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from fim_app.core.backups import BackupStore


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> BackupStore:
    import fim_app.core.backups as backups_module
    monkeypatch.setattr(backups_module, "_restrict_acl", lambda _path: None)
    return BackupStore(tmp_path / "backup-store")


def test_store_and_restore_file_preserves_exact_sha256_content(tmp_path: Path, store: BackupStore) -> None:
    root = tmp_path / "watched"
    root.mkdir()
    target = root / "sample.txt"
    target.write_bytes(b"trusted original content")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()

    snapshot = store.store_file(target, digest)
    target.write_bytes(b"changed content")
    restored = store.restore_file(target, digest, root)

    assert snapshot.is_file()
    assert restored == target
    assert target.read_bytes() == b"trusted original content"
    assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
    assert store.has_snapshot(digest)


def test_restore_refuses_destination_outside_monitored_root(tmp_path: Path, store: BackupStore) -> None:
    root = tmp_path / "watched"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    digest = hashlib.sha256(b"trusted").hexdigest()

    with pytest.raises(ValueError, match="ichida"):
        store.restore_file(outside, digest, root)

    assert not outside.exists()


def test_restore_refuses_corrupted_snapshot(tmp_path: Path, store: BackupStore) -> None:
    root = tmp_path / "watched"
    root.mkdir()
    target = root / "sample.txt"
    target.write_bytes(b"trusted")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    snapshot = store.store_file(target, digest)
    snapshot.write_bytes(b"tampered")

    assert store.has_snapshot(digest) is False
    with pytest.raises(OSError, match="SHA-256"):
        store.restore_file(target, digest, root)
    assert target.read_bytes() == b"trusted"


def test_restore_refuses_symlink_destination(tmp_path: Path, store: BackupStore) -> None:
    root = tmp_path / "watched"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside data")
    link = root / "linked.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Ushbu muhitda ramziy havola yaratish huquqi yo‘q")
    digest = hashlib.sha256(b"trusted").hexdigest()

    with pytest.raises(PermissionError, match="havola"):
        store.restore_file(link, digest, root)

    assert outside.read_bytes() == b"outside data"


def test_backup_store_rejects_malformed_sha256_name(tmp_path: Path, store: BackupStore) -> None:
    with pytest.raises(ValueError, match="SHA-256"):
        store.has_snapshot("../../outside")


def test_restore_applies_restrictive_acl_before_replacing_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fim_app.core.backups as backups_module

    restricted: list[Path] = []
    monkeypatch.setattr(
        backups_module, "_restrict_acl",
        lambda path: restricted.append(Path(path)),
    )
    store = BackupStore(tmp_path / "backup-store")
    root = tmp_path / "watched"
    root.mkdir()
    target = root / "sample.txt"
    target.write_bytes(b"trusted original")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    store.store_file(target, digest)
    restricted.clear()

    target.write_bytes(b"modified")
    store.restore_file(target, digest, root)

    assert len(restricted) == 1
    assert restricted[0].name.startswith(".sample.txt.fim-restore-")
    assert restricted[0].exists() is False
    assert target.read_bytes() == b"trusted original"
