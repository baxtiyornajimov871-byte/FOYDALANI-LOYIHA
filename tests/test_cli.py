"""INTEGRIX command-line interface smoke tests."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_cli_help_is_uzbek_and_uses_valid_option_names():
    result = subprocess.run(
        [sys.executable, str(ROOT / "run.py"), "--help"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"}, timeout=15,
    )
    assert result.returncode == 0
    assert "--fon-kuzatuvi" in result.stdout
    assert "--zaxirani-tekshir" in result.stdout
    assert "bo‘sh" not in result.stderr


def test_cli_version_reports_application_version():
    result = subprocess.run(
        [sys.executable, str(ROOT / "run.py"), "--versiya"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=15,
    )
    assert result.returncode == 0
    assert "INTEGRIX 0.7.0" in result.stdout
