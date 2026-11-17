"""Permission policy tests: do not request elevation when access already exists."""
from __future__ import annotations

import pytest

from fim_app.security import windows


def test_protected_root_does_not_trigger_admin_prompt_when_access_is_checked_later(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(windows, "is_protected_path", lambda _path: True)
    monkeypatch.setattr(windows, "is_windows_admin", lambda: False)

    # The UI follows this with check_directory_access() and the real scan.
    # Protected location alone is not evidence that elevation is necessary.
    assert windows.protected_path_warning(tmp_path) is None


def test_non_admin_readable_protected_folder_is_not_blocked_by_policy(
    monkeypatch, tmp_path
):
    protected = tmp_path / "Windows"
    protected.mkdir()
    (protected / "readable.txt").write_text("sample", encoding="utf-8")
    monkeypatch.setattr(windows, "platform", type("Platform", (), {"system": lambda: "Windows"})())
    monkeypatch.setattr(windows, "is_windows_admin", lambda: False)

    # Actual access validation remains authoritative.
    assert windows.check_directory_access(protected) == (True, None)
    assert windows.protected_path_warning(protected) is None


def test_dpapi_protects_hmac_key_and_reloads_it_for_current_user(tmp_path) -> None:
    import os
    import pytest

    if os.name != "nt":
        pytest.skip("DPAPI and Windows ACL verification require Windows")

    from fim_app.security.baseline import BaselineIntegrity

    key_path = tmp_path / "security.key.dpapi"
    integrity = BaselineIntegrity(key_path)
    integrity.ensure_key()

    protected_blob = key_path.read_bytes()
    assert 1 <= len(protected_blob) <= 64 * 1024
    assert len(protected_blob) != 32
    assert len(integrity._load_existing_key()) == 32

    # Key file ACL is applied and re-read/verified by ensure_key() itself.
    # A second instance must be able to decrypt it under the same Windows user.
    assert len(BaselineIntegrity(key_path)._load_existing_key()) == 32


def test_windows_key_directory_and_file_acl_helpers_reject_reparse_paths(
    tmp_path, monkeypatch
) -> None:
    import os
    import pytest

    if os.name != "nt":
        pytest.skip("Windows ACL checks require Windows")

    from fim_app.security import baseline

    target = tmp_path / "target.key"
    target.write_bytes(b"x" * 32)
    link = tmp_path / "link.key"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is not permitted")
    with pytest.raises(PermissionError):
        baseline._restrict_acl(link)


def test_windows_restricted_acl_applies_to_key_directory_and_file(tmp_path) -> None:
    import os
    import pytest

    if os.name != "nt":
        pytest.skip("Windows ACL integration requires Windows")

    from fim_app.security.baseline import (
        _restrict_directory_acl,
        _restrict_acl,
        BaselineIntegrity,
    )

    key_directory = tmp_path / "private-keys"
    key_directory.mkdir()
    _restrict_directory_acl(key_directory)

    key_path = key_directory / "hmac.key.dpapi"
    integrity = BaselineIntegrity(key_path)
    integrity.ensure_key()
    _restrict_acl(key_path)
    assert len(integrity._load_existing_key()) == 32


def test_windows_dpapi_rejects_tampered_protected_blob(tmp_path) -> None:
    import os
    import pytest

    if os.name != "nt":
        pytest.skip("Windows DPAPI integration requires Windows")

    from fim_app.security.baseline import BaselineIntegrity

    key_path = tmp_path / "tampered.key.dpapi"
    integrity = BaselineIntegrity(key_path)
    integrity.ensure_key()
    protected = bytearray(key_path.read_bytes())
    protected[-1] ^= 0x01
    key_path.write_bytes(protected)

    with pytest.raises(OSError):
        integrity._load_existing_key()


def test_windows_acl_helpers_reject_wrong_target_types(tmp_path) -> None:
    import os
    import pytest

    if os.name != "nt":
        pytest.skip("Windows ACL validation requires Windows")

    from fim_app.security.baseline import _restrict_acl, _restrict_directory_acl

    directory = tmp_path / "not-a-file"
    directory.mkdir()
    regular_file = tmp_path / "not-a-directory"
    regular_file.write_text("data", encoding="utf-8")

    with pytest.raises(ValueError):
        _restrict_acl(directory)
    with pytest.raises(ValueError):
        _restrict_directory_acl(regular_file)


def test_windows_dpapi_does_not_recreate_missing_or_corrupt_key(tmp_path) -> None:
    import os
    import pytest

    if os.name != "nt":
        pytest.skip("Windows DPAPI behavior requires Windows")

    from fim_app.security.baseline import BaselineIntegrity

    key_path = tmp_path / "security.key.dpapi"
    integrity = BaselineIntegrity(key_path)
    integrity.ensure_key()
    key_path.write_bytes(b"corrupted DPAPI blob")

    with pytest.raises(OSError):
        integrity.ensure_key()
    assert key_path.read_bytes() == b"corrupted DPAPI blob"



def test_ensure_key_revalidates_directory_and_file_acl_on_each_initialization(
    tmp_path, monkeypatch
) -> None:
    import os
    import pytest

    if os.name != "nt":
        pytest.skip("Windows ACL revalidation requires Windows")

    import fim_app.security.baseline as baseline

    key_path = tmp_path / "security.key.dpapi"
    integrity = baseline.BaselineIntegrity(key_path)
    integrity.ensure_key()

    calls = {"directory": 0, "file": 0}
    real_directory = baseline._restrict_directory_acl
    real_file = baseline._restrict_acl

    def checked_directory(path):
        calls["directory"] += 1
        return real_directory(path)

    def checked_file(path):
        calls["file"] += 1
        return real_file(path)

    monkeypatch.setattr(baseline, "_restrict_directory_acl", checked_directory)
    monkeypatch.setattr(baseline, "_restrict_acl", checked_file)

    integrity.ensure_key()
    assert calls == {"directory": 1, "file": 1}
    assert len(integrity._load_existing_key()) == 32



@pytest.mark.parametrize("protect", [None, 0, 1, "yes"])
def test_dpapi_rejects_non_boolean_protection_mode(protect):
    import pytest
    from fim_app.security.baseline import _dpapi

    with pytest.raises(ValueError, match="mantiqiy"):
        _dpapi(b"secret", protect=protect)


@pytest.mark.parametrize("data", [
    None,
    b"",
    bytearray(b"secret"),
    "secret",
    pytest.param(b"x" * (64 * 1024 + 1), id="oversized"),
])
def test_dpapi_rejects_invalid_data_before_platform_call(data):
    import pytest
    from fim_app.security.baseline import _dpapi

    with pytest.raises(ValueError):
        _dpapi(data, protect=True)
