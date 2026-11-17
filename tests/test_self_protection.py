"""Windows FIM self-protection regression tests."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from fim_app.security import baseline
from fim_app.storage.database import Database
from fim_app.storage import database as database_module


def test_hmac_key_read_rejects_symlink(tmp_path: Path):
    target = tmp_path / "real-key"
    target.write_bytes(b"x" * 32)
    link = tmp_path / "security.key"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available")
    with pytest.raises(PermissionError, match="reparse-point"):
        baseline.BaselineIntegrity(link)._load_existing_key()


def test_hmac_key_creation_rejects_symlink_parent(tmp_path: Path):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "linked"
    try:
        link_dir.symlink_to(real_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available")
    with pytest.raises(PermissionError, match="reparse-point"):
        baseline.BaselineIntegrity(link_dir / "security.key")._create_key()
    assert not (real_dir / "security.key").exists()


def test_key_acl_removes_broad_groups_and_grants_only_user_and_system(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(
        baseline, "os",
        SimpleNamespace(name="nt", environ={"USERNAME": "tester", "USERDOMAIN": "HOST"}),
    )
    monkeypatch.setattr(
        baseline.subprocess, "run",
        lambda command, **kwargs: calls.append(command),
    )
    key_path = tmp_path / "security.key"
    key_path.write_bytes(b"test-key")
    baseline._restrict_acl(key_path)
    command = calls[0]
    import base64
    script = base64.b64decode(command[-1]).decode("utf-16le")
    assert command[0] == "powershell.exe"
    assert "SetAccessRuleProtection($true, $false)" in script
    assert "RemoveAccessRuleAll" in script
    assert "$isDirectory = $false" in script
    assert "FullControl" in script
    assert "S-1-5-18" in script
    assert "WindowsIdentity]::GetCurrent()" in script
    assert "$user = $identity.User" in script


def test_database_acl_removes_broad_groups(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(
        "fim_app.storage.database.os",
        SimpleNamespace(name="nt", environ={"USERNAME": "tester", "USERDOMAIN": "HOST"}),
    )
    monkeypatch.setattr(
        database_module, "_restrict_directory_acl",
        lambda path: calls.append(("directory", Path(path))),
    )
    database = object.__new__(Database)
    database.database_path = tmp_path / "fim.db"
    database.integrity = baseline.BaselineIntegrity(tmp_path / "security.key")
    database.exclusions_path = tmp_path / "exclusions.json"
    database.signature_path = tmp_path / "fim.db.baseline.sig"
    database._secure_storage_acl()
    assert calls == [("directory", tmp_path)]


def test_database_refuses_reparse_sqlite_sidecar_before_open(tmp_path: Path):
    database_path = tmp_path / "fim.db"
    outside = tmp_path / "outside-wal"
    outside.write_bytes(b"not a sqlite sidecar")
    sidecar = Path(str(database_path) + "-wal")
    try:
        sidecar.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available")
    database = Database(
        database_path,
        integrity=baseline.BaselineIntegrity(tmp_path / "security.key"),
        exclusions_path=tmp_path / "exclusions.json",
    )
    with pytest.raises(PermissionError, match="himoyalangan saqlash fayli"):
        database._connect()
    assert outside.read_bytes() == b"not a sqlite sidecar"


def test_database_refuses_symlinked_exclusions_before_open(tmp_path: Path):
    outside = tmp_path / "outside-exclusions.json"
    outside.write_text("{}", encoding="utf-8")
    exclusions_link = tmp_path / "exclusions.json"
    try:
        exclusions_link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available")
    database = Database(
        tmp_path / "fim.db",
        integrity=baseline.BaselineIntegrity(tmp_path / "security.key"),
        exclusions_path=exclusions_link,
    )
    with pytest.raises(PermissionError, match="himoyalangan saqlash fayli"):
        database._connect()
    assert outside.read_text(encoding="utf-8") == "{}"


def test_hmac_key_directory_acl_removes_broad_groups(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(
        baseline, "os",
        SimpleNamespace(name="nt", environ={"USERNAME": "tester", "USERDOMAIN": "HOST"}),
    )
    monkeypatch.setattr(baseline, "has_reparse_component", lambda _path: False)
    monkeypatch.setattr(
        baseline.subprocess, "run",
        lambda command, **kwargs: calls.append(command),
    )
    baseline._restrict_directory_acl(tmp_path)
    command = calls[0]
    import base64
    script = base64.b64decode(command[-1]).decode("utf-16le")
    assert command[0] == "powershell.exe"
    assert "SetAccessRuleProtection($true, $false)" in script
    assert "RemoveAccessRuleAll" in script
    assert "$isDirectory = $true" in script
    assert "ContainerInherit" in script
    assert "ObjectInherit" in script
    assert "WindowsIdentity]::GetCurrent()" in script
    assert "$user = $identity.User" in script
    assert "S-1-5-18" in script


def test_key_creation_restricts_parent_before_writing(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(baseline, "_restrict_directory_acl", lambda path: calls.append(("directory", Path(path))))
    monkeypatch.setattr(baseline, "_restrict_acl", lambda path: calls.append(("file", Path(path))))
    key_path = tmp_path / "security.key"
    baseline.BaselineIntegrity(key_path)._create_key()
    assert calls[0] == ("directory", tmp_path)
    assert calls[1][0] == "file"
    staged_path = calls[1][1]
    assert staged_path.parent == tmp_path
    assert staged_path.name.startswith(".security.key.")
    assert staged_path.suffix == ".tmp"
    assert key_path.is_file()
    # Windows stores a DPAPI-protected blob, not the raw 32-byte HMAC key.
    assert len(baseline.BaselineIntegrity(key_path)._load_existing_key()) == 32


def test_database_refuses_reparse_remote_audit_cursor(tmp_path: Path):
    outside = tmp_path / "outside-cursor.json"
    outside.write_text("{}", encoding="utf-8")
    database_path = tmp_path / "fim.db"
    cursor = database_path.with_suffix(database_path.suffix + ".remote-audit.cursor")
    try:
        cursor.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available")
    database = Database(
        database_path,
        integrity=baseline.BaselineIntegrity(tmp_path / "security.key"),
        exclusions_path=tmp_path / "exclusions.json",
    )
    with pytest.raises(PermissionError, match="himoyalangan saqlash fayli"):
        database._connect()
    assert outside.read_text(encoding="utf-8") == "{}"


def test_database_secures_custom_key_directory(monkeypatch, tmp_path):
    calls = []
    database_dir = tmp_path / "database"
    key_dir = tmp_path / "separate-keys"
    database_dir.mkdir()
    monkeypatch.setattr(
        database_module, "os",
        SimpleNamespace(name="nt", environ={"USERNAME": "tester", "USERDOMAIN": "HOST"}),
    )
    monkeypatch.setattr(database_module, "_restrict_directory_acl", lambda path: calls.append(["DIR", str(path)]))
    database = object.__new__(Database)
    database.database_path = database_dir / "fim.db"
    database.integrity = baseline.BaselineIntegrity(key_dir / "security.key")
    database.exclusions_path = database_dir / "exclusions.json"
    database.signature_path = database_dir / "fim.db.baseline.sig"

    database._secure_storage_acl()

    assert key_dir.is_dir()
    assert ["DIR", str(key_dir)] in calls
    assert ["DIR", str(database_dir)] in calls


def test_database_refuses_reparse_remote_device_identity(tmp_path: Path):
    outside = tmp_path / "outside-device.json"
    outside.write_text("{}", encoding="utf-8")
    database = Database(
        tmp_path / "fim.db",
        integrity=baseline.BaselineIntegrity(tmp_path / "security.key"),
        exclusions_path=tmp_path / "exclusions.json",
    )
    try:
        database.remote_audit_device_path.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not available")
    with pytest.raises(PermissionError, match="himoyalangan saqlash fayli"):
        database._connect()
    assert outside.read_text(encoding="utf-8") == "{}"
