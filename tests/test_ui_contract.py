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



def test_every_screen_has_shared_panels_and_renderable_content():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    for screen in contract["screens"]:
        assert screen["eyebrow"]
        assert screen["title"]
        assert screen["description"]
        assert screen["panels"]
        for panel in screen["panels"]:
            assert panel["title"]
            assert "description" in panel
            for action in panel.get("actions", []) + panel.get("secondaryActions", []):
                assert len(action) == 2
                assert action[0] and action[1]
            if "table" in panel:
                assert panel["table"]
                assert all(isinstance(column, str) and column for column in panel["table"])


def test_desktop_and_ww_both_consume_the_shared_contract():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    website = (root / "templates" / "demo_workspace.html").read_text(encoding="utf-8")
    assert '_UI_SCREEN_BY_KEY = {screen["key"]: screen for screen in UI_CONTRACT["screens"]}' in desktop
    assert '_ui_action_text(' in desktop
    assert '{% for screen in ui_contract.screens %}' in website
    assert '{% for panel in screen.panels %}' in website


def test_ww_contract_actions_are_explicit_preview_buttons():
    root = CONTRACT_PATH.parents[1]
    website = (root / "templates" / "demo_workspace.html").read_text(encoding="utf-8")
    assert 'class="btnx preview-action' in website
    assert 'data-preview-action="{{ action[0] }}"' in website
    assert "Haqiqiy amal mahalliy Windows ilovasida bajariladi." in website
    assert '<span class="btnx{% if loop.first %}' not in website
