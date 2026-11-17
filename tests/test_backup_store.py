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
    # has_snapshot() is a predicate API: malformed digests are rejected as
    # "not present" rather than leaking validation exceptions to callers.
    assert store.has_snapshot("../../outside") is False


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



def test_store_file_does_not_overwrite_snapshot_created_during_publish_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fim_app.core.backups as backups_module

    store = BackupStore(tmp_path / "backup-store")
    source = tmp_path / "source.bin"
    source.write_bytes(b"trusted snapshot bytes")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    target = store._snapshot_path(digest)
    original_link = backups_module.os.link

    def create_competing_target(source_path, destination_path, *args, **kwargs):
        Path(destination_path).write_bytes(b"user-owned competing file")
        return original_link(source_path, destination_path, *args, **kwargs)

    monkeypatch.setattr(backups_module.os, "link", create_competing_target)
    with pytest.raises(OSError, match="SHA-256"):
        store.store_file(source, digest)

    assert target.read_bytes() == b"user-owned competing file"

def test_store_file_cleanup_does_not_delete_competing_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fim_app.core.backups as backups_module

    store = BackupStore(tmp_path / "backup-store")
    source = tmp_path / "source.bin"
    source.write_bytes(b"trusted snapshot bytes")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    target = store._snapshot_path(digest)
    original_restrict = backups_module._restrict_acl

    def replace_published_target(path):
        if Path(path) == target:
            target.unlink()
            target.write_bytes(b"user-owned replacement")
            raise PermissionError("ACL test failure")
        return original_restrict(path)

    monkeypatch.setattr(backups_module, "_restrict_acl", replace_published_target)
    with pytest.raises(PermissionError, match="ACL test failure"):
        store.store_file(source, digest)

    assert target.read_bytes() == b"user-owned replacement"
