"""AES-256-GCM zaxira arxivi oqimini Windows'siz ham tekshiradi."""
from __future__ import annotations

import os
import zipfile

import pytest

from fim_app.storage.database import _encrypt_backup_file, _materialize_backup_zip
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
