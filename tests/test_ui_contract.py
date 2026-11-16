"""Shared desktop/web UI contract regression checks."""
import json
import re
from pathlib import Path


CONTRACT_PATH = Path(__file__).resolve().parents[1] / "static" / "ui_contract.json"


def test_shared_ui_contract_has_all_desktop_screens_once():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    screen_keys = [screen["key"] for screen in contract["screens"]]
    nav_keys = [
        item["key"]
        for group in contract["navigation"]
        for item in group["items"]
    ]
    assert contract["schema_version"] == 1
    assert len(screen_keys) == 9
    assert len(set(screen_keys)) == len(screen_keys)
    assert set(nav_keys) == set(screen_keys)


def test_shared_ui_contract_has_valid_theme_and_window_dimensions():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    for value in contract["theme"].values():
        assert re.fullmatch(r"#[0-9A-Fa-f]{6}", value)
    window = contract["layout"]["window"]
    assert window["min_width"] <= window["max_width"]
    assert window["min_height"] <= window["max_height"]
    assert contract["layout"]["sidebar_width"] > 0
