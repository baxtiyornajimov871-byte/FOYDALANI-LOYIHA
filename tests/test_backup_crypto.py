"""AES-256-GCM zaxira arxivi oqimini Windows'siz ham tekshiradi."""
from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path

import pytest

from fim_app.storage.database import (
    _encrypt_backup_file,
    _materialize_backup_zip,
    _validate_backup_zip_members,
)
from fim_app.security.baseline import _dpapi


def test_backup_encryption_round_trip_and_authenticated_header(tmp_path):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest-test.txt", "FIM backup test data")

    key_material = os.urandom(32)
    # Windows'da bu qiymat DPAPI blob bo'ladi; testda BaselineIntegrity uni
    # platformaga mos ravishda ochishi uchun joriy platforma kalit baytlarini beramiz.
    key_blob = _dpapi(key_material, protect=True) if os.name == "nt" else key_material
    encrypted = tmp_path / "encrypted.fimbackup"
    _encrypt_backup_file(source, encrypted, key_material, key_blob)

    assert encrypted.read_bytes().startswith(b"FIMENC1" + bytes([0]))
    opened = _materialize_backup_zip(encrypted, tmp_path / "opened.zip")
    with zipfile.ZipFile(opened, "r") as archive:
        assert archive.read("manifest-test.txt") == b"FIM backup test data"


def test_tampered_gcm_tag_is_rejected_and_plaintext_removed(tmp_path):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("item.txt", "secret")

    key_material = os.urandom(32)
    encrypted = tmp_path / "encrypted.fimbackup"
    key_blob = _dpapi(key_material, protect=True) if os.name == "nt" else key_material
    _encrypt_backup_file(source, encrypted, key_material, key_blob)

    damaged = bytearray(encrypted.read_bytes())
    damaged[-1] ^= 0x80
    tampered = tmp_path / "tampered.fimbackup"
    tampered.write_bytes(damaged)
    destination = tmp_path / "must-not-remain.zip"

    with pytest.raises(Exception):
        _materialize_backup_zip(tampered, destination)
    assert not destination.exists()


def test_legacy_plain_zip_is_read_without_claiming_encryption(tmp_path):
    legacy = tmp_path / "legacy.fimbackup"
    with zipfile.ZipFile(legacy, "w") as archive:
        archive.writestr("old.txt", "legacy")
    result = _materialize_backup_zip(legacy, tmp_path / "unused.zip")
    assert result == legacy



def test_backup_zip_rejects_extreme_compression_ratio(tmp_path):
    archive_path = tmp_path / "zip-bomb.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        archive.writestr("payload.bin", b"0" * (2 * 1024 * 1024))

    with zipfile.ZipFile(archive_path, "r") as archive:
        with pytest.raises(ValueError, match="haddan tashqari siqilgan"):
            _validate_backup_zip_members(archive)


def test_backup_zip_rejects_symlink_entries(tmp_path):
    archive_path = tmp_path / "symlink.zip"
    link = zipfile.ZipInfo("security/key.dpapi")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr(link, b"../../outside")

    with zipfile.ZipFile(archive_path, "r") as archive:
        with pytest.raises(ValueError, match="oddiy fayl bo'lmagan"):
            _validate_backup_zip_members(archive)


def test_backup_zip_rejects_path_traversal(tmp_path):
    archive_path = tmp_path / "traversal.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("../outside.txt", b"unsafe")

    with zipfile.ZipFile(archive_path, "r") as archive:
        with pytest.raises(ValueError, match="xavfsiz bo'lmagan fayl yo'li"):
            _validate_backup_zip_members(archive)



@pytest.mark.parametrize(
    "unsafe_name",
    [
        r"folder\..\outside.txt",
        r"\\server\share\outside.txt",
        r"C:\outside.txt",
        r"folder\file.txt",
    ],
)
def test_backup_zip_rejects_windows_path_separators(tmp_path, unsafe_name):
    # Windows zipfile writers may normalize backslashes before storing them.
    # Supply the raw member metadata directly to test the validator itself.
    from types import SimpleNamespace

    member = SimpleNamespace(
        filename=unsafe_name,
        is_dir=lambda: False,
        external_attr=0,
        flag_bits=0,
        compress_type=zipfile.ZIP_STORED,
        file_size=1,
        compress_size=1,
    )
    archive = SimpleNamespace(infolist=lambda: [member])
    with pytest.raises(ValueError, match="xavfsiz bo'lmagan fayl yo'li"):
        _validate_backup_zip_members(archive)


def test_backup_zip_rejects_duplicate_member_names(tmp_path):
    archive_path = tmp_path / "duplicate.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("database/fim.db", b"first")
        archive.writestr("database/fim.db", b"second")

    with zipfile.ZipFile(archive_path, "r") as archive:
        with pytest.raises(ValueError, match="takroriy fayl nomlari"):
            _validate_backup_zip_members(archive)



def test_backup_zip_rejects_excessive_total_uncompressed_size(tmp_path, monkeypatch):
    import fim_app.storage.database as database_module

    monkeypatch.setattr(database_module, "_BACKUP_MAX_TOTAL_UNCOMPRESSED", 10)
    archive_path = tmp_path / "oversized-total.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("one.bin", b"123456")
        archive.writestr("two.bin", b"abcdef")

    with zipfile.ZipFile(archive_path, "r") as archive:
        with pytest.raises(ValueError, match="jami ochiladigan hajmi"):
            _validate_backup_zip_members(archive)

@pytest.mark.parametrize("header_offset", [8, 24, 40])
def test_backup_rejects_modified_authenticated_header_without_plaintext(tmp_path, header_offset):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("item.txt", "secret payload")

    key_material = os.urandom(32)
    key_blob = _dpapi(key_material, protect=True) if os.name == "nt" else key_material
    encrypted = tmp_path / "encrypted.fimbackup"
    _encrypt_backup_file(source, encrypted, key_material, key_blob)

    damaged = bytearray(encrypted.read_bytes())
    damaged[header_offset] ^= 0x01
    tampered = tmp_path / f"tampered-{header_offset}.fimbackup"
    tampered.write_bytes(damaged)
    destination = tmp_path / f"opened-{header_offset}.zip"

    with pytest.raises(Exception):
        _materialize_backup_zip(tampered, destination)

    assert not destination.exists()
    assert not list(tmp_path.glob(f".{destination.name}.*.decrypting"))


def test_backup_decryption_does_not_overwrite_existing_destination(tmp_path):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("item.txt", "secret")

    key_material = os.urandom(32)
    key_blob = _dpapi(key_material, protect=True) if os.name == "nt" else key_material
    encrypted = tmp_path / "encrypted.fimbackup"
    _encrypt_backup_file(source, encrypted, key_material, key_blob)

    destination = tmp_path / "opened.zip"
    destination.write_bytes(b"do-not-overwrite")

    with pytest.raises(FileExistsError):
        _materialize_backup_zip(encrypted, destination)

    assert destination.read_bytes() == b"do-not-overwrite"
    assert not list(tmp_path.glob(f".{destination.name}.*.decrypting"))

def test_aes_256_key_derivation_rejects_invalid_key_or_salt():
    from fim_app.storage.database import _derive_backup_key

    with pytest.raises(ValueError, match="aynan 32 bayt"):
        _derive_backup_key(b"short", os.urandom(16))
    with pytest.raises(ValueError, match="salt uzunligi"):
        _derive_backup_key(os.urandom(32), b"short")


def test_aes_256_key_derivation_returns_exactly_32_bytes():
    from fim_app.storage.database import _derive_backup_key

    derived = _derive_backup_key(os.urandom(32), os.urandom(16))
    assert len(derived) == 32


@pytest.mark.parametrize("mutation", ["truncated-header", "truncated-tag", "oversized-key-blob"])
def test_malformed_encrypted_backup_is_rejected_without_plaintext(tmp_path, mutation):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("private.txt", b"must-not-be-published")

    key_material = os.urandom(32)
    key_blob = _dpapi(key_material, protect=True) if os.name == "nt" else key_material
    encrypted = tmp_path / "valid.fimbackup"
    _encrypt_backup_file(source, encrypted, key_material, key_blob)
    damaged = bytearray(encrypted.read_bytes())
    if mutation == "truncated-header":
        damaged = damaged[:20]
    elif mutation == "truncated-tag":
        damaged = damaged[:-8]
    else:
        damaged[36:40] = (65537).to_bytes(4, "big")
    tampered = tmp_path / f"{mutation}.fimbackup"
    tampered.write_bytes(damaged)

    destination = tmp_path / f"{mutation}.opened.zip"
    with pytest.raises((ValueError, PermissionError, OSError)):
        _materialize_backup_zip(tampered, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(f".{destination.name}.*.decrypting"))


def test_wrong_backup_key_cannot_decrypt_and_plaintext_is_not_stored(tmp_path):
    source = tmp_path / "source.zip"
    secret = b"PRIVATE-FIM-BACKUP-CONTENT"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("secret.txt", secret)

    encryption_key = os.urandom(32)
    wrong_key = os.urandom(32)
    encrypted = tmp_path / "encrypted.fimbackup"
    key_blob = _dpapi(wrong_key, protect=True) if os.name == "nt" else wrong_key
    _encrypt_backup_file(source, encrypted, encryption_key, key_blob)

    ciphertext = encrypted.read_bytes()
    assert secret not in ciphertext
    destination = tmp_path / "wrong-key-open.zip"
    with pytest.raises(Exception):
        _materialize_backup_zip(encrypted, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(f".{destination.name}.*.decrypting"))


def test_encryption_refuses_source_and_destination_alias(tmp_path):
    source = tmp_path / "same.zip"
    source.write_bytes(b"preserve-me")
    with pytest.raises(ValueError, match="bir xil"):
        _encrypt_backup_file(source, source, os.urandom(32), b"key-blob")
    assert source.read_bytes() == b"preserve-me"


def test_decryption_acl_failure_removes_published_and_temporary_plaintext(tmp_path, monkeypatch):
    import fim_app.storage.database as database_module

    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("secret.txt", b"ACL failure must not leave plaintext")
    key_material = os.urandom(32)
    key_blob = _dpapi(key_material, protect=True) if os.name == "nt" else key_material
    encrypted = tmp_path / "encrypted.fimbackup"
    _encrypt_backup_file(source, encrypted, key_material, key_blob)
    destination = tmp_path / "opened.zip"

    original_restrict = database_module._restrict_acl
    def fail_destination_acl(path):
        if os.fspath(path) == os.fspath(destination):
            raise PermissionError("injected ACL failure")
        return original_restrict(path)
    monkeypatch.setattr(database_module, "_restrict_acl", fail_destination_acl)

    with pytest.raises(PermissionError, match="injected ACL failure"):
        _materialize_backup_zip(encrypted, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(f".{destination.name}.*.decrypting"))
    assert not (tmp_path / (destination.name + ".key.dpapi")).exists()


def test_existing_decryption_key_sidecar_is_not_deleted(tmp_path):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("item.txt", b"data")
    key_material = os.urandom(32)
    key_blob = _dpapi(key_material, protect=True) if os.name == "nt" else key_material
    encrypted = tmp_path / "encrypted.fimbackup"
    _encrypt_backup_file(source, encrypted, key_material, key_blob)

    destination = tmp_path / "opened.zip"
    sidecar = tmp_path / (destination.name + ".key.dpapi")
    sidecar.write_bytes(b"pre-existing user data")
    with pytest.raises(FileExistsError):
        _materialize_backup_zip(encrypted, destination)
    assert sidecar.read_bytes() == b"pre-existing user data"
    assert not destination.exists()


def test_decryption_restricts_dpapi_key_file_before_writing(tmp_path, monkeypatch):
    import fim_app.storage.database as database_module

    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("item.txt", b"secret")
    key_material = os.urandom(32)
    key_blob = _dpapi(key_material, protect=True) if os.name == "nt" else key_material
    encrypted = tmp_path / "encrypted.fimbackup"
    _encrypt_backup_file(source, encrypted, key_material, key_blob)

    destination = tmp_path / "opened.zip"
    key_file = tmp_path / "opened.zip.key.dpapi"
    original_restrict = database_module._restrict_acl
    observations = []

    def observe_acl(path):
        path = Path(path)
        if path == key_file:
            observations.append((path.exists(), path.stat().st_size if path.exists() else None))
        return original_restrict(path)

    monkeypatch.setattr(database_module, "_restrict_acl", observe_acl)
    opened = _materialize_backup_zip(encrypted, destination)

    assert opened == destination
    assert observations == [(True, 0)]
    assert not key_file.exists()

def test_backup_zip_rejects_case_insensitive_member_collisions():
    from types import SimpleNamespace

    names = ["database/fim.db", "Database/FIM.DB"]
    members = [
        SimpleNamespace(
            filename=name,
            is_dir=lambda: False,
            external_attr=0,
            flag_bits=0,
            compress_type=zipfile.ZIP_STORED,
            file_size=1,
            compress_size=1,
        )
        for name in names
    ]
    archive = SimpleNamespace(infolist=lambda: members)
    with pytest.raises(ValueError, match="registr bo'yicha to'qnashadigan"):
        _validate_backup_zip_members(archive)

@pytest.mark.parametrize(
    "unsafe_name",
    [
        "CON",
        "folder/NUL.txt",
        "AUX.log",
        "COM1.data",
        "folder/name.",
        "folder/name ",
        "folder/bad?.txt",
        "folder/bad|name.txt",
        "folder/control\x01name.txt",
    ],
)
def test_backup_zip_rejects_windows_reserved_or_ambiguous_names(unsafe_name):
    from types import SimpleNamespace

    member = SimpleNamespace(
        filename=unsafe_name,
        is_dir=lambda: False,
        external_attr=0,
        flag_bits=0,
        compress_type=zipfile.ZIP_STORED,
        file_size=1,
        compress_size=1,
    )
    archive = SimpleNamespace(infolist=lambda: [member])
    with pytest.raises(ValueError, match="xavfsiz bo'lmagan fayl yo'li"):
        _validate_backup_zip_members(archive)




@pytest.mark.parametrize(
    "key_material,salt",
    [
        (None, os.urandom(16)),
        ("x" * 32, os.urandom(16)),
        (os.urandom(32), None),
        (os.urandom(32), "s" * 16),
        (bytearray(os.urandom(32)), os.urandom(16)),
    ],
)
def test_aes_256_key_derivation_rejects_non_bytes_inputs(key_material, salt):
    from fim_app.storage.database import _derive_backup_key

    with pytest.raises(ValueError):
        _derive_backup_key(key_material, salt)


@pytest.mark.parametrize(
    "key_material,key_blob",
    [
        (None, b"protected-key"),
        (b"x" * 31, b"protected-key"),
        (b"x" * 33, b"protected-key"),
        (b"x" * 32, None),
        (b"x" * 32, "protected-key"),
    ],
)
def test_backup_encryption_rejects_invalid_key_material_before_creating_output(
    tmp_path, key_material, key_blob
):
    source = tmp_path / "source.zip"
    source.write_bytes(b"source-data")
    destination = tmp_path / "invalid.fimbackup"

    with pytest.raises(ValueError):
        _encrypt_backup_file(source, destination, key_material, key_blob)

    assert source.read_bytes() == b"source-data"
    assert not destination.exists()



def test_encryption_does_not_overwrite_existing_destination(tmp_path):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("item.txt", b"new backup")
    key = os.urandom(32)
    blob = _dpapi(key, protect=True) if os.name == "nt" else key
    destination = tmp_path / "existing.fimbackup"
    destination.write_bytes(b"existing-user-data")

    with pytest.raises(FileExistsError):
        _encrypt_backup_file(source, destination, key, blob)

    assert destination.read_bytes() == b"existing-user-data"
    assert not list(tmp_path.glob(f".{destination.name}.*.encrypting"))


def test_encryption_failure_removes_temporary_ciphertext(tmp_path, monkeypatch):
    import fim_app.storage.database as database_module

    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("secret.txt", b"do not leave partial output")
    key = os.urandom(32)
    blob = _dpapi(key, protect=True) if os.name == "nt" else key
    destination = tmp_path / "failed.fimbackup"

    def fail_acl(_path):
        raise PermissionError("injected temporary ACL failure")

    monkeypatch.setattr(database_module, "_restrict_acl", fail_acl)
    with pytest.raises(PermissionError, match="injected temporary ACL failure"):
        _encrypt_backup_file(source, destination, key, blob)

    assert not destination.exists()
    assert not list(tmp_path.glob(f".{destination.name}.*.encrypting"))


def test_encryption_rejects_source_hardlink_and_symlink(tmp_path):
    source = tmp_path / "source.zip"
    source.write_bytes(b"source")
    link = tmp_path / "source-link.zip"
    try:
        link.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not permitted")

    key = os.urandom(32)
    with pytest.raises(PermissionError, match="reparse-point"):
        _encrypt_backup_file(link, tmp_path / "out.fimbackup", key, key)
    assert not (tmp_path / "out.fimbackup").exists()



def test_decryption_rejects_symlink_source_before_creating_sidecars(tmp_path):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("item.txt", b"secret")
    key = os.urandom(32)
    blob = _dpapi(key, protect=True) if os.name == "nt" else key
    encrypted = tmp_path / "encrypted.fimbackup"
    _encrypt_backup_file(source, encrypted, key, blob)

    alias = tmp_path / "alias.fimbackup"
    try:
        alias.symlink_to(encrypted)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not permitted")

    destination = tmp_path / "opened.zip"
    with pytest.raises(PermissionError, match="reparse-point"):
        _materialize_backup_zip(alias, destination)

    assert not destination.exists()
    assert not (tmp_path / "opened.zip.key.dpapi").exists()


def test_decryption_rejects_source_hardlink(tmp_path):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("item.txt", b"secret")
    key = os.urandom(32)
    blob = _dpapi(key, protect=True) if os.name == "nt" else key
    encrypted = tmp_path / "encrypted.fimbackup"
    _encrypt_backup_file(source, encrypted, key, blob)

    alias = tmp_path / "hardlink.fimbackup"
    try:
        os.link(encrypted, alias)
    except OSError:
        pytest.skip("Hard-link creation is not permitted")

    with pytest.raises(ValueError, match="bitta havolali"):
        _materialize_backup_zip(alias, tmp_path / "opened.zip")
    assert not (tmp_path / "opened.zip.key.dpapi").exists()



def test_authenticated_backup_rejects_zip_path_traversal_after_decryption(tmp_path):
    source = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("../outside.txt", b"must not be extracted")
    key = os.urandom(32)
    blob = _dpapi(key, protect=True) if os.name == "nt" else key
    encrypted = tmp_path / "unsafe.fimbackup"
    _encrypt_backup_file(source, encrypted, key, blob)

    destination = tmp_path / "unsafe-opened.zip"
    with pytest.raises(ValueError, match="xavfsiz bo'lmagan fayl yo'li"):
        _materialize_backup_zip(encrypted, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(f".{destination.name}.*.decrypting"))


def test_authenticated_backup_rejects_zip_crc_corruption(tmp_path):
    original = tmp_path / "original.zip"
    with zipfile.ZipFile(original, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("payload.txt", b"integrity-check-payload")
    damaged_bytes = bytearray(original.read_bytes())
    with zipfile.ZipFile(original, "r") as archive:
        info = archive.getinfo("payload.txt")
    data_offset = info.header_offset + 30 + len(info.filename.encode("utf-8")) + len(info.extra)
    damaged_bytes[data_offset] ^= 0x01
    damaged_zip = tmp_path / "damaged.zip"
    damaged_zip.write_bytes(damaged_bytes)

    key = os.urandom(32)
    blob = _dpapi(key, protect=True) if os.name == "nt" else key
    encrypted = tmp_path / "damaged.fimbackup"
    _encrypt_backup_file(damaged_zip, encrypted, key, blob)

    destination = tmp_path / "damaged-opened.zip"
    with pytest.raises(ValueError, match="CRC"):
        _materialize_backup_zip(encrypted, destination)
    assert not destination.exists()



def test_durable_copy_rejects_hardlinked_source_and_leaves_no_partial_file(tmp_path):
    from fim_app.storage.database import _copy_file_durable

    source = tmp_path / "source.bin"
    source.write_bytes(b"protected content")
    linked = tmp_path / "linked.bin"
    os.link(source, linked)
    destination = tmp_path / "copy.bin"

    with pytest.raises(PermissionError, match="bitta havolali"):
        _copy_file_durable(linked, destination)
    assert not destination.exists()


def test_durable_copy_removes_partial_destination_when_flush_fails(tmp_path, monkeypatch):
    import fim_app.storage.database as database_module

    source = tmp_path / "source.bin"
    source.write_bytes(b"rollback snapshot payload")
    destination = tmp_path / "snapshot.bin"

    def fail_fsync(_fd):
        raise OSError("injected disk flush failure")

    monkeypatch.setattr(database_module.os, "fsync", fail_fsync)
    with pytest.raises(OSError, match="injected disk flush failure"):
        database_module._copy_file_durable(source, destination)
    assert not destination.exists()



@pytest.mark.parametrize("tamper", ["ciphertext", "key-blob"])
def test_backup_rejects_ciphertext_or_wrapped_key_tampering(tmp_path, tamper):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("payload.txt", b"authenticated payload" * 32)
    key_material = os.urandom(32)
    key_blob = _dpapi(key_material, protect=True) if os.name == "nt" else key_material
    encrypted = tmp_path / "valid.fimbackup"
    _encrypt_backup_file(source, encrypted, key_material, key_blob)

    damaged = bytearray(encrypted.read_bytes())
    if tamper == "key-blob":
        damaged[40] ^= 0x01
    else:
        header_size = 8 + 16 + 12 + 4 + len(key_blob)
        damaged[header_size + 2] ^= 0x01
    tampered = tmp_path / f"{tamper}.fimbackup"
    tampered.write_bytes(damaged)

    destination = tmp_path / f"{tamper}.opened.zip"
    with pytest.raises(Exception):
        _materialize_backup_zip(tampered, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(f".{destination.name}.*.decrypting"))


def test_backup_encryption_rejects_redirected_output_directory(tmp_path):
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("item.txt", b"data")
    redirected = tmp_path / "redirected"
    redirected.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(redirected, target_is_directory=True)

    with pytest.raises(PermissionError, match="jild havola"):
        _encrypt_backup_file(source, alias / "backup.fimbackup", os.urandom(32), b"wrapped-key")
    assert not (redirected / "backup.fimbackup").exists()
