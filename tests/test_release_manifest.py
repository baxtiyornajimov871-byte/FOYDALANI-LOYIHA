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
        "artifacts": [manifest_module.describe(exe)],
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
        "version": manifest_module.VERSION,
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
