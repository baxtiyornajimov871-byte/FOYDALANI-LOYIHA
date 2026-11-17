"""Release SHA-256 manifest tests."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "create_release_manifest.py"
SPEC = importlib.util.spec_from_file_location("integrix_release_manifest", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
manifest_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(manifest_module)


def test_release_manifest_describes_and_verifies_artifact(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    exe = tmp_path / "INTEGRIX.exe"
    exe.write_bytes(b"A" * (5 * 1024 * 1024))
    output = tmp_path / "dist" / "RELEASE-MANIFEST.json"
    assert manifest_module.main.__name__ == "main"
    payload = {
        "product": "INTEGRIX",
        "version": manifest_module.VERSION,
        "architecture_bits": 64,
        "tests_passed": True,
        "artifacts": [{
            **manifest_module.describe(exe),
            "file": "INTEGRIX.exe",
        }],
    }
    output.parent.mkdir()
    (output.parent / exe.name).write_bytes(exe.read_bytes())
    output.write_text(json.dumps(payload), encoding="utf-8")
    import sys
    old_argv = sys.argv
    try:
        sys.argv = ["create_release_manifest.py", "--output", str(output), "--verify"]
        assert manifest_module.main() == 0
    finally:
        sys.argv = old_argv


def test_manifest_rejects_path_traversal(tmp_path, monkeypatch):
    output = tmp_path / "RELEASE-MANIFEST.json"
    output.write_text(json.dumps({
        "product": "INTEGRIX",
        "version": manifest_module.VERSION,
        "architecture_bits": 64,
        "tests_passed": True,
        "artifacts": [{"file": "../outside.exe", "sha256": "0" * 64, "size_bytes": 1}],
    }), encoding="utf-8")
    import sys
    old_argv = sys.argv
    try:
        sys.argv = ["create_release_manifest.py", "--output", str(output), "--verify"]
        assert manifest_module.main() == 2
    finally:
        sys.argv = old_argv


def test_describe_rejects_symlink_artifact(tmp_path):
    target = tmp_path / "real.exe"
    target.write_bytes(b"binary")
    link = tmp_path / "link.exe"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink unavailable: {exc}")
    with pytest.raises(ValueError):
        manifest_module.describe(link)

def test_manifest_generator_writes_atomic_release_metadata(tmp_path, monkeypatch):
    output = tmp_path / "dist" / "RELEASE-MANIFEST.json"
    output.parent.mkdir()
    exe = output.parent / "INTEGRIX.exe"
    exe.write_bytes(b"X" * (5 * 1024 * 1024))
    import sys
    old_argv = sys.argv
    try:
        sys.argv = [
            "create_release_manifest.py", "--exe", str(exe),
            "--output", str(output),
        ]
        assert manifest_module.main() == 0
    finally:
        sys.argv = old_argv
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["product"] == "INTEGRIX"
    assert payload["version"] == "0.7.0"
    assert payload["tests_passed"] is False
    assert payload["artifacts"][0]["sha256"] == manifest_module.sha256_file(exe)


def test_manifest_verification_rejects_non_object_json(tmp_path):
    output = tmp_path / "RELEASE-MANIFEST.json"
    output.write_text("[]", encoding="utf-8")
    import sys
    old_argv = sys.argv
    try:
        sys.argv = ["create_release_manifest.py", "--output", str(output), "--verify"]
        assert manifest_module.main() == 2
    finally:
        sys.argv = old_argv

def test_manifest_tracks_nested_installer_relative_path(tmp_path):
    dist = tmp_path / "dist"
    installer_dir = dist / "installer"
    installer_dir.mkdir(parents=True)
    exe = dist / "INTEGRIX.exe"
    installer = installer_dir / "INTEGRIX-Setup-0.7.0.exe"
    exe.write_bytes(b"E" * (5 * 1024 * 1024))
    installer.write_bytes(b"S" * (5 * 1024 * 1024))
    output = dist / "RELEASE-MANIFEST.json"
    import sys
    old_argv = sys.argv
    try:
        sys.argv = [
            "create_release_manifest.py", "--exe", str(exe),
            "--installer", str(installer), "--output", str(output),
        ]
        assert manifest_module.main() == 0
        sys.argv = [
            "create_release_manifest.py", "--output", str(output), "--verify",
        ]
        assert manifest_module.main() == 0
    finally:
        sys.argv = old_argv
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["artifacts"][1]["file"] == "installer/INTEGRIX-Setup-0.7.0.exe"

def test_manifest_verification_rejects_invalid_hash_and_size(tmp_path):
    output = tmp_path / "RELEASE-MANIFEST.json"
    output.write_text(json.dumps({
        "product": "INTEGRIX",
        "version": manifest_module.VERSION,
        "architecture_bits": 64,
        "tests_passed": True,
        "artifacts": [{"file": "missing.exe", "sha256": "invalid", "size_bytes": -1}],
    }), encoding="utf-8")
    import sys
    old_argv = sys.argv
    try:
        sys.argv = ["create_release_manifest.py", "--output", str(output), "--verify"]
        assert manifest_module.main() == 2
    finally:
        sys.argv = old_argv

def _verify_manifest(output):
    import sys
    old_argv = sys.argv
    try:
        sys.argv = ["create_release_manifest.py", "--output", str(output), "--verify"]
        return manifest_module.main()
    finally:
        sys.argv = old_argv


def _manifest_payload(artifacts):
    return {
        "product": "INTEGRIX",
        "version": manifest_module.VERSION,
        "architecture_bits": 64,
        "tests_passed": False,
        "artifacts": artifacts,
    }


def test_manifest_verification_rejects_duplicate_artifact_paths(tmp_path):
    artifact = tmp_path / "INTEGRIX.exe"
    artifact.write_bytes(b"A" * 128)
    described = manifest_module.describe(artifact)
    output = tmp_path / "RELEASE-MANIFEST.json"
    output.write_text(json.dumps(_manifest_payload([described, described])), encoding="utf-8")
    assert _verify_manifest(output) == 2


def test_manifest_verification_rejects_empty_artifact_list(tmp_path):
    output = tmp_path / "RELEASE-MANIFEST.json"
    output.write_text(json.dumps(_manifest_payload([])), encoding="utf-8")
    assert _verify_manifest(output) == 2


@pytest.mark.parametrize("field,value", [
    ("product", "OTHER"),
    ("version", "99.0"),
    ("architecture_bits", 32),
    ("tests_passed", "yes"),
])
def test_manifest_verification_rejects_invalid_metadata(tmp_path, field, value):
    output = tmp_path / "RELEASE-MANIFEST.json"
    payload = _manifest_payload([{"file": "INTEGRIX.exe", "sha256": "0" * 64, "size_bytes": 10}])
    payload[field] = value
    output.write_text(json.dumps(payload), encoding="utf-8")
    assert _verify_manifest(output) == 2


def test_manifest_verification_detects_artifact_tampering(tmp_path):
    artifact = tmp_path / "INTEGRIX.exe"
    artifact.write_bytes(b"trusted artifact")
    output = tmp_path / "RELEASE-MANIFEST.json"
    output.write_text(json.dumps(_manifest_payload([manifest_module.describe(artifact)])), encoding="utf-8")
    artifact.write_bytes(b"modified artifact")
    assert _verify_manifest(output) == 2


def test_manifest_verification_rejects_missing_artifact(tmp_path):
    output = tmp_path / "RELEASE-MANIFEST.json"
    output.write_text(json.dumps(_manifest_payload([{
        "file": "missing.exe", "sha256": "0" * 64, "size_bytes": 128,
    }])), encoding="utf-8")
    assert _verify_manifest(output) == 2


def test_manifest_verification_rejects_windows_drive_and_unc_paths(tmp_path):
    output = tmp_path / "RELEASE-MANIFEST.json"
    for unsafe in ("C:/Windows/system32.exe", "//server/share.exe", "folder\\file.exe"):
        output.write_text(json.dumps(_manifest_payload([{
            "file": unsafe, "sha256": "0" * 64, "size_bytes": 128,
        }])), encoding="utf-8")
        assert _verify_manifest(output) == 2
