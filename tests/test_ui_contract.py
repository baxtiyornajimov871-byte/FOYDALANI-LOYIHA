"""Shared desktop/web UI contract regression checks."""
import ast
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


def test_desktop_panel_count_matches_shared_contract_per_screen():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    build_start = desktop.index("def _build_layout")
    build_end = desktop.index("def _show_page", build_start)
    layout = desktop[build_start:build_end]
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    page_positions = []
    for screen in contract["screens"]:
        match = re.search(rf'page\("{re.escape(screen["key"])}"', layout)
        assert match, f"Desktop screen missing: {screen['key']}"
        page_positions.append((match.start(), screen))
    page_positions.sort(key=lambda item: item[0])
    for index, (start, screen) in enumerate(page_positions):
        end = page_positions[index + 1][0] if index + 1 < len(page_positions) else len(layout)
        section = layout[start:end]
        panel_calls = len(re.findall(r"= panel\(", section))
        assert panel_calls == len(screen["panels"]), (
            f"{screen['key']}: desktop has {panel_calls} panels, "
            f"contract has {len(screen['panels'])}"
        )
        actual_titles = re.findall(r'panel\(\s*[^,]+,\s*"([^"]+)"', section)
        expected_titles = [panel["title"] for panel in screen["panels"]]
        assert actual_titles == expected_titles, (
            f"{screen['key']}: panel order differs from the shared UI contract"
        )


def test_first_run_guidance_explains_the_three_required_steps():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    assert "1) Jildni tanlang  2) Etalon yarating  3) Monitoringni boshlang." in desktop
    banner = contract["screens"][0]["banner"]["description"]
    assert "kuzatiladigan jildni tanlang" in banner
    assert "SHA-256 etalonini yarating" in banner
    assert "monitoringni boshlang" in banner

def test_every_contract_action_uses_a_shared_desktop_label_binding():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    bound_actions = set(re.findall(
        r'_ui_action_text\(\s*"([^"]+)"\s*,\s*"([^"]+)"',
        desktop,
    ))
    for screen in contract["screens"]:
        for panel in screen["panels"]:
            for action in panel.get("actions", []) + panel.get("secondaryActions", []):
                assert (screen["key"], action[0]) in bound_actions, (
                    f"Desktop action label is not bound to shared contract: "
                    f"{screen['key']}:{action[0]}"
                )

def test_ww_dashboard_never_fabricates_activity_when_no_data_exists():
    root = CONTRACT_PATH.parents[1]
    website = (root / "templates" / "demo_workspace.html").read_text(encoding="utf-8")
    assert "Hozircha faollik qayd etilmagan" in website
    assert "Monitoringni boshlaganingizdan so‘ng haqiqiy hodisalar" in website
    assert "MA’LUMOT KUTILMOQDA" in website
    assert "chart-empty" in website


def test_ww_preview_controls_are_keyboard_focusable():
    root = CONTRACT_PATH.parents[1]
    website = (root / "templates" / "demo_workspace.html").read_text(encoding="utf-8")
    assert ".navbtn:focus-visible,.btnx:focus-visible" in website


def test_desktop_risk_labels_are_consistent_uzbek():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert '"O‘RTA"' in desktop
    assert '"O\'RTA": "O‘RTA"' in desktop
    assert '"O‘RTA": "O\'RTA"' in desktop
    assert "Tovlamachi dastur hujumi alomati" in desktop
    assert "BOŞQA" not in desktop
    assert "Tölov" not in desktop


def test_core_security_diagnostics_use_consistent_uzbek_orthography():
    root = CONTRACT_PATH.parents[1]
    paths = (
        root / "src" / "fim_app" / "core" / "monitor.py",
        root / "src" / "fim_app" / "core" / "scanner.py",
        root / "src" / "fim_app" / "core" / "hash_engine.py",
        root / "src" / "fim_app" / "ui" / "app.py",
        root / "src" / "fim_app" / "reports" / "exporter.py",
    )
    for path in paths:
        source = path.read_text(encoding="utf-8")
        assert not any(letter in source for letter in "öşçğÖŞÇĞ"), path.name


def test_every_shared_desktop_action_has_a_real_button_callback():
    root = CONTRACT_PATH.parents[1]
    desktop_path = root / "src" / "fim_app" / "ui" / "app.py"
    source = desktop_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(desktop_path))
    dashboard = next(
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "FIMDashboard"
    )
    methods = {
        node.name for node in dashboard.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    callbacks_by_action = {}
    for node in ast.walk(dashboard):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Attribute) or node.func.attr != "Button":
            continue
        keywords = {item.arg: item.value for item in node.keywords if item.arg}
        label = keywords.get("text")
        command = keywords.get("command")
        if not isinstance(label, ast.Call):
            continue
        if not isinstance(label.func, ast.Name) or label.func.id != "_ui_action_text":
            continue
        if len(label.args) < 2:
            continue
        screen_key, action_key = label.args[:2]
        if not (
            isinstance(screen_key, ast.Constant)
            and isinstance(action_key, ast.Constant)
            and isinstance(screen_key.value, str)
            and isinstance(action_key.value, str)
        ):
            continue
        assert command is not None, f"Button has no callback: {screen_key.value}:{action_key.value}"
        if isinstance(command, ast.Attribute):
            assert isinstance(command.value, ast.Name) and command.value.id == "self", (
                f"Action must call a dashboard method: {screen_key.value}:{action_key.value}"
            )
            callback_methods = {command.attr}
        elif isinstance(command, ast.Lambda):
            callback_methods = {
                item.func.attr for item in ast.walk(command)
                if isinstance(item, ast.Call)
                and isinstance(item.func, ast.Attribute)
                and isinstance(item.func.value, ast.Name)
                and item.func.value.id == "self"
            }
            assert callback_methods, (
                f"Lambda must call a dashboard method: {screen_key.value}:{action_key.value}"
            )
        else:
            raise AssertionError(
                f"Unsupported callback expression: {screen_key.value}:{action_key.value}"
            )
        callbacks_by_action.setdefault((screen_key.value, action_key.value), set()).update(callback_methods)
        assert callback_methods <= methods, (
            f"Callback method does not exist: {screen_key.value}:{action_key.value} -> {callback_methods - methods}"
        )

    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    for screen in contract["screens"]:
        for panel in screen["panels"]:
            for action in panel.get("actions", []) + panel.get("secondaryActions", []):
                key = (screen["key"], action[0])
                assert key in callbacks_by_action, f"Action is not wired to a button: {key}"


def test_event_search_and_risk_filters_cover_all_journal_pages():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    start = desktop.index("def _refresh_events")
    end = desktop.index("def _clear_event_filters", start)
    refresh = desktop[start:end]
    assert "filters_active = bool(query) or selected_risk != \"Barcha darajalar\"" in refresh
    assert "if selected_risk_label != self._last_event_risk_filter:" in refresh
    assert "self._event_page = 0" in refresh
    assert "self.database.iter_events(limit=None)" in refresh
    assert "if not matches_filters(row):" in refresh
    assert "page_offset <= matched_total < page_offset + self._event_page_size" in refresh
    assert "Qidiruv yoki xavf filtri bo‘yicha mos hodisa topilmadi" in refresh


def test_backup_history_reads_recent_backup_records_from_full_journal():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    start = desktop.index("def _refresh_backup_history")
    end = desktop.index("def ", start + 8)
    refresh = desktop[start:end]
    assert "self.database.iter_events(limit=None, batch_size=512)" in refresh
    assert "if len(backups) == 30:" in refresh
    assert "self.database.get_events(500)" not in refresh


def test_offline_release_does_not_require_remote_server():
    root = CONTRACT_PATH.parents[1]
    checklist = (root / "docs" / "RELEASE_CHECKLIST.md").read_text(encoding="utf-8")
    assert "mahalliy ishlaydi" in checklist
    assert "server, internet, Render yoki masofaviy baza talab qilinmaydi" in checklist
    assert "ularni asosiy release mezoni deb hisoblamang" in checklist


def test_desktop_breadcrumb_titles_come_from_shared_contract():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    show_page_start = desktop.index("def _show_page")
    show_page_end = desktop.index("def _on_page_mousewheel", show_page_start)
    show_page = desktop[show_page_start:show_page_end]
    assert "self.page_crumb.config(text=_UI_SCREEN_TITLES[key])" in show_page
    assert 'labels = {' not in show_page



def test_selected_file_verification_requires_the_bound_baseline_root():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    start = desktop.index("def _verify_selected_file")
    end = desktop.index("def _finish_file_verification", start)
    verify = desktop[start:end]
    assert "folder = self.folder.get().strip()" in verify
    assert "self.database.verify_baseline_root(folder)" in verify
    assert "os.path.commonpath((root, target))" in verify
    assert "if common != root or target == root:" in verify
    assert verify.index("self.database.verify_baseline_root(folder)") < verify.index(
        "self.database.get_baseline_with_signature(path)"
    )



def test_local_and_background_monitoring_require_a_trusted_matching_baseline():
    root = CONTRACT_PATH.parents[1]
    desktop_path = root / "src" / "fim_app" / "ui" / "app.py"
    desktop = desktop_path.read_text(encoding="utf-8")
    tree = ast.parse(desktop, filename=str(desktop_path))
    dashboard = next(
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "FIMDashboard"
    )
    methods = {
        node.name: node for node in dashboard.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    helper = methods["_validate_monitor_baseline"]
    helper_source = ast.get_source_segment(desktop, helper)
    assert "self.database.get_baseline_root()" in helper_source
    assert "self.database.count_baseline()" in helper_source
    assert "self.database.verify_baseline_exclusions(current_exclusions)" in helper_source
    assert "self.database.verify_event_integrity()" in helper_source
    def validation_calls(method):
        return [
            node for node in ast.walk(method)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "_validate_monitor_baseline"
        ]

    for name in ("_start_monitor", "_start_background"):
        assert validation_calls(methods[name]), (
            f"{name} must validate the trusted baseline before startup"
        )
    assert not validation_calls(methods["_scan_baseline"]), (
        "Baseline creation must remain possible before a trusted baseline exists"
    )


def test_full_backup_restore_updates_the_desktop_to_the_restored_baseline_root():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    start = desktop.index("def _finish_secure_restore")
    end = desktop.index("def _finish_backup_export", start)
    finish = desktop[start:end]
    assert "restored_root = self.database.get_baseline_root() or \"\"" in finish
    assert "self.folder.set(restored_root)" in finish
    assert "self._refresh_files()" in finish



def test_report_exporter_uses_consistent_uzbek_event_and_risk_labels():
    root = CONTRACT_PATH.parents[1]
    exporter = (root / "src" / "fim_app" / "reports" / "exporter.py").read_text(encoding="utf-8")
    assert "To‘lov dasturi hujumi alomati" in exporter
    assert "BOSHQA HODISA" in exporter
    assert '"O\'RTA": "O‘RTA"' in exporter
    assert "ÖRTA" not in exporter
    assert "Tölov" not in exporter
    assert "BOŞQA" not in exporter


def test_event_restore_reloads_exact_verified_journal_row_before_restore():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    database = (root / "src" / "fim_app" / "storage" / "database.py").read_text(encoding="utf-8")
    start = desktop.index("def _restore_selected_event")
    end = desktop.index("def _finish_file_restore", start)
    restore = desktop[start:end]
    assert "self.database.get_verified_event(event_id)" in restore
    assert "verified_event.get(key) != event.get(key)" in restore
    assert "self.database.verify_event_integrity()" not in restore
    assert "def get_verified_event(self, event_id: int)" in database
    assert "self._verify_event_integrity_connection(connection)" in database


def test_full_backup_restore_preflights_archive_before_stopping_local_monitor():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    start = desktop.index("def _restore_secure_backup")
    end = desktop.index("def _finish_secure_restore", start)
    restore = desktop[start:end]
    assert "def preflight_worker" in restore
    assert "verify_secure_backup_bundle(source)" in restore
    assert "Mahalliy va fon kuzatuvi to‘xtatilmadi" in restore
    assert restore.index("verify_secure_backup_bundle(source)") < restore.index(
        "self._stop_monitor(require_drained=True)"
    )
    verification_calls = [
        index for index in range(len(restore))
        if restore.startswith("verify_secure_backup_bundle(source)", index)
    ]
    assert len(verification_calls) == 2
    assert verification_calls[0] < restore.index("self._stop_monitor(require_drained=True)")
    assert verification_calls[1] > restore.index("self._stop_monitor(require_drained=True)")
    assert verification_calls[1] < restore.index("restore_secure_backup_bundle(source)")
    assert restore.index("Tiklash tarkibini tasdiqlang") < restore.index(
        "self._stop_monitor(require_drained=True)"
    )
    assert "Tiklash tarkibini tasdiqlang" in restore


def test_autostart_partial_removal_is_not_presented_as_full_success():
    import ast
    from pathlib import Path

    source = Path("src/fim_app/ui/app.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    method = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "_remove_autostart"
    )
    rendered = ast.get_source_segment(source, method)
    assert "partial = ok and" in rendered
    assert "ayrim vazifalar o‘chirilmadi" in rendered
    assert "messagebox.showwarning if partial or not ok" in rendered

def test_desktop_ui_contract_loader_rejects_malformed_or_incomplete_contracts():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    start = desktop.index("def _load_ui_contract")
    end = desktop.index("\n\nUI_CONTRACT", start)
    loader = desktop[start:end]
    assert "except (OSError, UnicodeError, ValueError, TypeError, AttributeError)" in loader
    assert "len(set(screen_keys)) != len(screen_keys)" in loader
    assert "set(nav_keys) != set(screen_keys)" in loader
    assert "not isinstance(payload.get(\"theme\"), dict)" in loader
    assert "not isinstance(payload.get(\"layout\"), dict)" in loader




def test_ui_contract_exposes_nine_complete_screens_and_html_report_action():
    import json
    from pathlib import Path

    contract = json.loads(Path("static/ui_contract.json").read_text(encoding="utf-8"))
    expected = {
        "dashboard", "monitor", "files", "events", "security",
        "backup", "reports", "settings", "about",
    }
    assert {screen["key"] for screen in contract["screens"]} == expected
    navigation = {
        item["key"]
        for group in contract["navigation"]
        for item in group["items"]
    }
    assert navigation == expected
    report_screen = next(screen for screen in contract["screens"] if screen["key"] == "reports")
    report_actions = {
        action[0]
        for panel in report_screen["panels"]
        for action in panel.get("actions", []) + panel.get("secondaryActions", [])
    }
    assert {"export_csv", "export_json", "export_html", "export_baseline"} <= report_actions


def test_web_ui_has_keyboard_focus_and_reduced_motion_support():
    from pathlib import Path

    css = Path("static/integrix.css").read_text(encoding="utf-8")
    assert ":focus-visible" in css
    assert "prefers-reduced-motion:reduce" in css
    assert "[hidden]" in css



def test_report_screen_contract_includes_standalone_pdf_export():
    import json
    from pathlib import Path

    contract = json.loads(Path("static/ui_contract.json").read_text(encoding="utf-8"))
    screen = next(item for item in contract["screens"] if item["key"] == "reports")
    actions = {
        action[0]
        for panel in screen["panels"]
        for action in panel.get("actions", []) + panel.get("secondaryActions", [])
    }
    assert "export_pdf" in actions
    desktop = Path("src/fim_app/ui/app.py").read_text(encoding="utf-8")
    assert 'command=self._export_pdf' in desktop
    assert 'exporter.export_pdf(destination)' in desktop


def test_desktop_ui_binds_all_nine_screen_shortcuts():
    from pathlib import Path

    source = Path("src/fim_app/ui/app.py").read_text(encoding="utf-8")
    assert 'f"<Control-Key-{shortcut_index}>"' in source
    for page in ("dashboard", "monitor", "files", "events", "security", "backup", "reports", "settings", "about"):
        assert page in source
    assert "_shortcut_if_not_typing" in source


def test_web_navigation_updates_accessibility_state_and_supports_alt_number_shortcuts():
    from pathlib import Path

    script = Path("static/integrix.js").read_text(encoding="utf-8")
    template = Path("templates/index.html").read_text(encoding="utf-8")
    assert 'setAttribute("aria-hidden",String(!active))' in script
    assert 'setAttribute("aria-current","page")' in script
    assert 'event.altKey' in script
    assert 'target.isContentEditable' in script
    assert 'aria-label="Asosiy bo‘limlar"' in template
    assert 'id="updated" aria-live="polite"' in template
    assert 'set("updated","Yangilandi: "+new Date().toLocaleTimeString("uz-UZ"))' in script
    assert '$("refresh")?.addEventListener' not in script
    assert 'aria-current="page"' in template


def test_all_nine_screen_specs_have_titles_descriptions_and_panel_labels():
    import json
    from pathlib import Path

    contract = json.loads(Path("static/ui_contract.json").read_text(encoding="utf-8"))
    for screen in contract["screens"]:
        assert screen["title"].strip()
        assert screen["description"].strip()
        assert screen["layout"] in {"dashboard", "standard", "table"}
        assert isinstance(screen["panels"], list) and screen["panels"]
        for panel in screen["panels"]:
            assert panel["title"].strip()
            assert panel["description"].strip()


def test_web_shell_has_skip_navigation_dialog_semantics_and_mobile_menu_state():
    root = CONTRACT_PATH.parents[1]
    template = (root / "templates" / "index.html").read_text(encoding="utf-8")
    script = (root / "static" / "integrix.js").read_text(encoding="utf-8")
    css = (root / "static" / "integrix.css").read_text(encoding="utf-8")
    assert 'class="skip-link" href="#mainContent"' in template
    assert 'role="dialog" aria-modal="true"' in template
    assert 'aria-live="polite"' in template
    assert 'aria-expanded' in script
    assert 'function setMobileMenu(open)' in script
    assert 'document.body.classList.toggle("menu-open",open)' in script
    assert 'body.menu-open{overflow:hidden}' in css
    assert 'sidebarBackdrop' in script
    assert 'setMobileMenu(false);$("menuBtn")?.focus()' in script
    assert 'id="sidebarBackdrop"' in template
    assert ".sidebar-backdrop.show" in css
    assert 'e.key==="Escape"' in script
    assert ".skip-link:focus" in css
    assert "max-width:380px" in css


def test_auxiliary_windows_share_safe_centering_and_escape_behavior():
    root = CONTRACT_PATH.parents[1]
    source = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def _prepare_auxiliary_window(" in source
    assert 'window.bind("<Escape>"' in source
    assert 'window.protocol("WM_DELETE_WINDOW", window.destroy)' in source
    assert 'modal=True' in source
    assert "available_width = max(560, screen_width - 48)" in source
    assert "available_height = max(420, screen_height - 80)" in source
    assert "window.minsize(min(min_width, width), min(min_height, height))" in source
    assert "screen_width - width" in source
    assert "screen_height - height" in source


def test_settings_screen_exposes_real_local_background_log_action():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    screen = next(item for item in contract["screens"] if item["key"] == "settings")
    actions = {
        action[0]
        for panel in screen["panels"]
        for action in panel.get("actions", []) + panel.get("secondaryActions", [])
    }
    assert "worker_log" in actions
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "command=self._open_worker_log" in source


def test_all_nine_web_views_exist_and_modal_keyboard_focus_is_managed():
    root = CONTRACT_PATH.parents[1]
    template = (root / "templates" / "index.html").read_text(encoding="utf-8")
    script = (root / "static" / "integrix.js").read_text(encoding="utf-8")
    expected = ("dashboard", "monitor", "files", "events", "security", "backup", "reports", "settings", "about")
    for key in expected:
        assert f'id="view-{key}"' in template
    assert 'showView("dashboard")' in script
    assert 'e.key==="Tab"' in script
    assert 'e.shiftKey' in script
    assert 'modalReturnFocus.focus()' in script


def test_settings_has_refreshable_autostart_and_safe_worker_log_diagnostics():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    screen = next(item for item in contract["screens"] if item["key"] == "settings")
    actions = {action[0] for panel in screen["panels"] for action in panel.get("actions", []) + panel.get("secondaryActions", [])}
    assert {"refresh_autostart", "refresh_worker_log"} <= actions
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'self._refresh_autostart_status(force=True)' in source
    assert 'WORKER_LOG.is_symlink()' in source
    assert 'WORKER_LOG.stat()' in source
    assert 'command=self._refresh_worker_log_summary' in source


def test_settings_can_open_local_data_folder_with_reparse_protection():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    screen = next(item for item in contract["screens"] if item["key"] == "settings")
    actions = {action[0] for panel in screen["panels"] for action in panel.get("actions", []) + panel.get("secondaryActions", [])}
    assert "open_data_folder" in actions
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def _open_data_folder(self)" in source
    assert "has_reparse_component(APP_DATA_DIR)" in source
    assert "os.startfile(str(APP_DATA_DIR))" in source


def test_settings_can_open_application_log_with_reparse_protection():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    screen = next(item for item in contract["screens"] if item["key"] == "settings")
    actions = {action[0] for panel in screen["panels"] for action in panel.get("actions", []) + panel.get("secondaryActions", [])}
    assert "open_app_log" in actions
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def _open_application_log(self)" in source
    assert "has_reparse_component(LOG_PATH.parent)" in source
    assert "LOG_PATH.is_symlink()" in source


def test_about_screen_exposes_windows_compatibility_diagnostics():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    screen = next(item for item in contract["screens"] if item["key"] == "about")
    actions = {action[0] for panel in screen["panels"] for action in panel.get("actions", []) + panel.get("secondaryActions", [])}
    assert "windows_compatibility" in actions
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "inspect_windows_environment()" in source
    assert "def _show_windows_compatibility(self)" in source


def test_local_log_opening_checks_parent_reparse_points_and_regular_file():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def _safe_local_regular_file(path: str | Path) -> bool" in source
    assert "has_reparse_component(target.parent)" in source
    assert "stat.S_ISREG(info.st_mode)" in source
    assert "if self._autostart_check_active:" in source
    assert "def _open_application_log(self)" in source
    assert "def _open_worker_log(self)" in source


def test_about_screen_exposes_background_folder_permission_check():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    screen = next(item for item in contract["screens"] if item["key"] == "about")
    actions = {action[0] for panel in screen["panels"] for action in panel.get("actions", []) + panel.get("secondaryActions", [])}
    assert "folder_permissions" in actions
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def _check_selected_folder_access(self)" in source
    assert "def _finish_folder_access_check(" in source
    assert "name=\"fim-folder-access-check\"" in source

def test_desktop_sidebar_has_active_hover_and_keyboard_focus_states():
    from pathlib import Path

    source = (Path(__file__).resolve().parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'button.bind("<Enter>"' in source
    assert 'button.bind("<Leave>"' in source
    assert 'button.bind("<FocusIn>"' in source
    assert 'button.bind("<FocusOut>"' in source
    assert "def _set_nav_hover(self, key: str, hovered: bool)" in source
    assert 'marker.configure(bg=self.BLUE if active' in source
    assert 'self._show_page("dashboard")' in source


def test_desktop_panels_have_consistent_visual_hierarchy():
    from pathlib import Path

    source = (Path(__file__).resolve().parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'box = tk.Frame(parent, bg=self.BG)' in source
    assert "panel_background = tk.Canvas(" in source
    assert "def draw_rounded_panel(event) -> None:" in source
    assert "panel_background.create_polygon(" in source
    assert 'box.pack(fill="x", pady=(0, 16))' in source
    assert 'head.pack(fill="x", padx=18, pady=(16, 12))' in source
    assert 'justify="left", anchor="w"' in source
    assert 'font=(self.FONT, 13, "bold")' in source
    assert 'font=(self.FONT, 10), wraplength=1040' in source
    assert 'font=(self.FONT, 27, "bold"), anchor="w", justify="left"' in source
    assert "accent_rule = tk.Frame(box" not in source
    assert "divider = tk.Frame(box" not in source

def test_dashboard_metric_cards_use_compact_hierarchical_layout():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    metric = source[source.index("    def _metric("):source.index("    def _choose_folder(", source.index("    def _metric("))]
    assert 'font=(self.FONT, 10)' in metric
    assert "card_background = tk.Canvas(" in metric
    assert "def draw_metric_card(event) -> None:" in metric
    assert "card_background.create_polygon(" in metric
    assert "stripe = tk.Frame(card" not in metric
    assert 'font=(self.FONT, value_font_size, "bold")' in metric
    assert 'wraplength=175' in metric
    assert 'def fit_metric_text(event) -> None:' in metric
    assert 'available = max(90, event.width - 32)' in metric
    assert 'card.bind("<Configure>", fit_metric_text, add="+")' in metric
    assert "metric_cards.append(card)" in metric
    assert 'enumerate(getattr(stats, "_metric_cards", []))' in source
    assert "columns = 5 if event.width >= 945 else 3 if event.width >= 620 else 2" in source
    assert "1250 px five-to-three-column breakpoint" in source
    assert 'stats.bind("<Configure>", arrange_dashboard_metrics, add="+")' in source
    assert 'card.grid_configure(' in source
    assert 'indicator = tk.Frame(heading, bg=accent, width=7, height=7)' in metric
    assert 'padx=(0 if column == 0 else 6, 6 if column < 4 else 0)' in metric
    assert 'pady=(0, 8)' in metric

def test_desktop_tables_have_polished_rows_and_interactive_headers():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'rowheight=42' in source
    assert 'padding=(9, 6)' in source
    assert 'background=[("active", "#20314D")]' in source
    assert 'foreground=[("active", "#EAF0FF")]' in source
    assert 'background=[("selected", "#24476a")]' in source

def test_page_headings_use_shared_blue_eyebrow_accent():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'eyebrow_row = tk.Frame(copy, bg=self.BG)' in source
    assert 'tk.Frame(eyebrow_row, bg=self.BLUE, width=18, height=2)' in source
    assert 'text=screen_spec["eyebrow"]' in source
    assert 'font=(self.FONT, 20, "bold")' in source

def test_file_and_dashboard_tables_use_subtle_alternating_rows():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'self.file_table.tag_configure("row_even", background=_UI_THEME["panel_alt"])' in source
    assert 'self.file_table.tag_configure("row_odd", background=self.PANEL)' in source
    assert 'tags=("row_even" if row_index % 2 == 0 else "row_odd",)' in source
    assert 'table.tag_configure("row_even", background=_UI_THEME["panel_alt"])' in source
    assert 'table.tag_configure("row_odd", background=self.PANEL)' in source
    assert source.index("self.dashboard_event_table = ttk.Treeview(") < source.index(
        'for table in (self.dashboard_file_table, self.dashboard_event_table):'
    )

def test_dashboard_quick_actions_wrap_into_responsive_grid():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'quick_row.grid_columnconfigure(column, weight=1, uniform="quick-actions")' in source
    assert 'row=action_index // 3, column=action_index % 3' in source
    assert 'sticky="ew"' in source
    assert 'self.full_scan_buttons.append(dashboard_full_scan)' in source
    assert 'if action_key == "compare_files":' in source

def test_security_actions_share_a_responsive_two_column_layout():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'security_actions.grid_columnconfigure(0, weight=1, uniform="security-actions")' in source
    assert 'security_actions.grid_columnconfigure(1, weight=1, uniform="security-actions")' in source
    assert 'security_full_scan.grid(row=0, column=1, sticky="ew", padx=(5, 0))' in source


def test_backup_actions_share_a_three_column_layout():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'backup_header_actions.grid_columnconfigure(column, weight=1, uniform="backup-header-actions")' in source
    assert 'row=0, column=index, sticky="ew", padx=(0, 5) if index == 0 else (5, 0) if index == 2 else 5' in source
    assert 'style="Danger.TButton", command=self._restore_secure_backup' in source


def test_report_exports_use_a_responsive_two_column_grid():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'report_actions.grid_columnconfigure(column, weight=1, uniform="report-actions")' in source
    assert 'row=action_index // 2, column=action_index % 2, sticky="ew"' in source
    assert 'self._export_pdf' in source
    assert 'self._export_baseline' in source


def test_backup_history_uses_alternating_row_surfaces():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'self.backup_history_table.tag_configure("row_even", background=_UI_THEME["panel_alt"])' in source
    assert 'self.backup_history_table.tag_configure("row_odd", background=self.PANEL)' in source
    assert 'tags=("row_even" if row_index % 2 == 0 else "row_odd",)' in source



def test_event_journal_rows_use_alternating_surfaces_without_losing_risk_colors():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'self.table.tag_configure("row_even", background=_UI_THEME["panel_alt"])' in source
    assert 'self.table.tag_configure("row_odd", background=self.PANEL)' in source
    assert 'for row_index, event in enumerate(events):' in source
    assert 'risk_tag,' in source
    assert '"row_even" if row_index % 2 == 0 else "row_odd",' in source
    assert 'self.table.tag_configure("critical", foreground="#ff7188")' in source
    assert 'self.table.tag_configure("high", foreground="#ff9b72")' in source


def test_dashboard_tables_have_clear_empty_and_error_states():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'table.tag_configure("empty", foreground=self.MUTED)' in source
    assert 'values=(label, "—"), tags=("empty",)' in source
    assert 'values=("—", "Hozircha hodisa yo‘q", "—"), tags=("empty",)' in source
    assert 'values=("XATO", "Jurnal o‘qilmadi", str(exc)[:48]), tags=("empty",)' in source


def test_about_page_uses_compact_security_feature_chips():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'about_features = tk.Frame(about_box, bg=self.PANEL)' in source
    assert '("SHA-256", "HMAC himoyasi", "AES-256-GCM", "Windows DPAPI")' in source
    assert 'bg="#1A2B45", fg="#AFC5F5"' in source


def test_settings_status_summaries_use_distinct_inset_surfaces():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'bg=_UI_THEME["entry_background"], fg=self.MUTED, font=(self.FONT, 10, "bold")' in source
    assert 'anchor="w", padx=11, pady=8' in source


def test_dashboard_refresh_clears_table_rows_individually():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    marker = "def _refresh_dashboard_activity(self) -> None:"
    start = source.index(marker)
    end = source.find("\n    def ", start + len(marker))
    method = source[start:end if end >= 0 else len(source)]
    assert "for table in (self.dashboard_file_table, self.dashboard_event_table):" in method
    assert "for item_id in table.get_children():" in method
    assert "table.delete(item_id)" in method
    assert "table.delete(*table.get_children())" not in method


def test_watchdog_ui_callback_never_calls_tk_from_worker_thread():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    marker = "def _queue_event_ui_update(self, event: dict[str, str | None]) -> None:"
    start = source.index(marker)
    end = source.find("\n    def ", start + len(marker))
    callback = source[start:end]
    assert "self._pending_ui_events.put_nowait(dict(event))" in callback
    assert "self.root.after(" not in callback
    assert "self._pending_ui_events: queue.Queue" in source
    assert "self._ui_event_poll_after = self.root.after(100, self._poll_pending_ui_events)" in source
    assert "callback=self._queue_event_ui_update" in source


def test_watchdog_ui_queue_overflow_keeps_audit_journal_authoritative():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    marker = "def _queue_event_ui_update(self, event: dict[str, str | None]) -> None:"
    start = source.index(marker)
    end = source.find("\n    def ", start + len(marker))
    callback = source[start:end]
    assert "except queue.Full:" in callback
    assert "with self._ui_event_overflow_lock:" in callback
    assert "self._ui_event_overflow_count += 1" in callback
    assert "SQLite audit jurnalida saqlangan" in callback


def test_ui_event_overflow_replays_recent_verified_audit_events():
    source = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    marker = "def _poll_pending_ui_events(self) -> None:"
    start = source.index(marker)
    end = source.find("\n    def ", start + len(marker))
    poller = source[start:end]
    assert "self.database.get_events(limit=500)" in poller
    assert "reversed(self.database.get_events(limit=500))" in poller
    assert "self._on_event(stored_event, refresh=False)" in poller

def test_desktop_uses_installed_inter_font_with_windows_fallback():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "tkfont.families(self.root)" in desktop
    assert 'self.FONT = next((name for name in ("Inter", "Segoe UI Variable", "Segoe UI") if name in installed_fonts), "Segoe UI")' in desktop
    assert 'font=("Inter"' not in desktop
    assert "font=(self.FONT" in desktop

def test_desktop_page_and_panel_headings_adapt_to_available_width():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'heading.bind("<Configure>", fit_heading_text, add="+")' in desktop
    assert 'available = max(180, event.width - 44)' in desktop
    assert "panel_title_label.configure(wraplength=available)" in desktop
    assert "subtitle_label.configure(wraplength=available)" in desktop
    assert 'title_label.configure(wraplength=available)' in desktop
    assert 'description_label.configure(wraplength=available)' in desktop


def test_settings_and_about_long_descriptions_adapt_to_panel_width():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def fit_wrapping_label(label: tk.Label, parent: tk.Widget, inset: int = 34)" in desktop
    assert 'parent.bind("<Configure>", update_width, add="+")' in desktop
    assert "wraplength=max(220, event.width - inset)" in desktop
    for label in (
        "data_path_label", "data_files_label", "worker_log_info",
        "about_description", "about_license",
    ):
        assert f"fit_wrapping_label({label}," in desktop
    assert "fit_wrapping_label(self.folder_access_summary, compatibility_box)" in desktop
    assert "fit_wrapping_label(self.autostart_status_label, startup_box)" in desktop
    assert "fit_wrapping_label(self.worker_log_summary, worker_log_box)" in desktop
    assert "fit_wrapping_label(self.compatibility_summary, compatibility_box)" in desktop
    assert "fit_wrapping_label(self.dashboard_banner_message, banner_text, inset=12)" in desktop
    assert "fit_wrapping_label(tile_title, tile, inset=26)" in desktop
    assert "fit_wrapping_label(tile_detail, tile, inset=26)" in desktop


def test_desktop_window_geometry_respects_available_screen_bounds():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "available_width = max(640, screen_width - window_spec[\"screen_margin_width\"])" in desktop
    assert "available_height = max(480, screen_height - window_spec[\"screen_margin_height\"])" in desktop
    assert "window_width = min(window_spec[\"max_width\"], available_width)" in desktop
    assert "window_height = min(window_spec[\"max_height\"], available_height)" in desktop
    assert "self._sidebar_width = min(" in desktop
    assert '_UI_LAYOUT["sidebar_width"], max(180, window_width // 4)' in desktop
    assert "width=self._sidebar_width" in desktop
    assert 'self.root.minsize(min(window_spec["min_width"], window_width), min(window_spec["min_height"], window_height))' in desktop


def test_sidebar_navigation_scrolls_on_short_windows_displays():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'nav_canvas = tk.Canvas(' in desktop
    assert 'nav_window = nav_canvas.create_window(' in desktop
    assert 'nav_scroll = ttk.Scrollbar(' in desktop
    assert 'nav_canvas.configure(yscrollcommand=nav_scroll.set)' in desktop
    assert 'nav_canvas.configure(scrollregion=bounds)' in desktop
    assert 'nav_canvas.yview_scroll(direction, "units")' in desktop
    assert 'bind_navigation_scroll(group_label)' in desktop
    assert 'bind_navigation_scroll(button)' in desktop
    assert 'wraplength=max(118, self._sidebar_width - 58)' in desktop
    assert 'font=(self.FONT, 9), takefocus=True' in desktop
    assert 'wraplength=max(96, self._sidebar_width - 84)' in desktop
    assert 'wraplength=max(110, self._sidebar_width - 48)' in desktop


def test_exclusion_dialog_guidance_wraps_to_compact_window_width():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    for label in ("exclusion_description", "exclusion_examples", "exclusion_error"):
        assert f"{label}.bind(" in desktop
        assert f"{label}.configure(" in desktop
    assert "wraplength=max(240, event.width - 40)" in desktop


def test_security_layer_descriptions_wrap_inside_status_rows():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "detail_label = tk.Label(" in desktop
    assert 'text_block.bind(' in desktop
    assert 'wraplength=max(180, event.width - 8)' in desktop


def test_main_page_uses_single_mouse_wheel_handler_without_stealing_table_scroll():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def _on_page_mousewheel(self, event) -> str | None:" in desktop
    assert "isinstance(widget, (ttk.Treeview, tk.Text, tk.Entry, ttk.Entry, ttk.Combobox, ttk.Scrollbar))" in desktop
    assert "widget_path.startswith(host_path + \".\")" in desktop
    assert 'self.root.bind_all("<MouseWheel>", self._on_page_mousewheel, add="+")' in desktop
    assert "def scroll_page_with_wheel(" not in desktop


def test_browser_theme_tokens_match_shared_desktop_contract_palette():
    root = CONTRACT_PATH.parents[1]
    contract = json.loads((root / "static" / "ui_contract.json").read_text(encoding="utf-8"))
    css = (root / "static" / "integrix.css").read_text(encoding="utf-8")
    theme = contract["theme"]
    token_map = {
        "--bg": "background", "--panel": "panel", "--panel2": "panel_alt",
        "--text": "text", "--muted": "muted", "--blue": "blue",
        "--purple": "purple", "--red": "red", "--yellow": "yellow",
        "--green": "accent",
    }
    for css_token, contract_token in token_map.items():
        assert f"{css_token}:{theme[contract_token]}" in css


def test_help_window_header_text_adapts_to_available_dialog_width():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def fit_help_hero(event) -> None:" in desktop
    assert "available = max(220, event.width - 48)" in desktop
    assert "help_hero_title.configure(wraplength=available)" in desktop
    assert "help_hero_description.configure(wraplength=available)" in desktop
    assert 'hero.bind("<Configure>", fit_help_hero, add="+")' in desktop


def test_about_security_feature_chips_reflow_for_narrow_windows():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "feature_chips: list[tk.Label] = []" in desktop
    assert "columns = 4 if event.width >= 620 else 2 if event.width >= 360 else 1" in desktop
    assert "chip.grid(" in desktop
    assert 'about_features.bind("<Configure>", arrange_feature_chips, add="+")' in desktop


def test_dashboard_quick_actions_reflow_without_clipping_button_labels():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "quick_action_widgets: list[ttk.Button] = []" in desktop
    assert "columns = 3 if event.width >= 430 else 2 if event.width >= 280 else 1" in desktop
    assert "button.grid_configure(" in desktop
    assert 'quick_row.bind("<Configure>", arrange_quick_actions, add="+")' in desktop


def test_dashboard_protection_tiles_reflow_to_fit_narrow_content():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "module_tiles: list[tk.Frame] = []" in desktop
    assert "tile_background = tk.Canvas(" in desktop
    assert "def draw_module_tile(event, canvas=tile_background) -> None:" in desktop
    assert "canvas.create_polygon(" in desktop
    assert "columns = 4 if event.width >= 900 else 2 if event.width >= 420 else 1" in desktop
    assert "tile.grid(" in desktop
    assert 'modules.bind("<Configure>", arrange_module_tiles, add="+")' in desktop


def test_dashboard_recent_data_panels_stack_on_narrow_screens():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def arrange_recent_panels(event) -> None:" in desktop
    assert "if event.width >= 900:" in desktop
    assert 'side="top", fill="x", expand=False, padx=0' in desktop
    assert 'bottom_grid.bind("<Configure>", arrange_recent_panels, add="+")' in desktop


def test_security_actions_stack_when_two_long_buttons_do_not_fit():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "security_buttons = (security_verify_button, security_full_scan)" in desktop
    assert "columns = 2 if event.width >= 760 else 1" in desktop
    assert "button.grid_configure(" in desktop
    assert 'security_actions.bind("<Configure>", arrange_security_actions, add="+")' in desktop


def test_backup_actions_reflow_without_narrow_button_clipping():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "backup_action_buttons = (" in desktop
    assert "columns = 3 if event.width >= 430 else 2 if event.width >= 280 else 1" in desktop
    assert "button.grid_configure(" in desktop
    assert 'backup_header_actions.bind("<Configure>", arrange_backup_actions, add="+")' in desktop


def test_report_metrics_use_their_own_responsive_card_grid():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def arrange_report_metrics(event) -> None:" in desktop
    assert "enumerate(getattr(report_stats, \"_metric_cards\", []))" in desktop
    assert "columns = 4 if event.width >= 1100 else 2 if event.width >= 720 else 1" in desktop
    assert 'report_stats.bind("<Configure>", arrange_report_metrics, add="+")' in desktop


def test_report_export_actions_stack_on_narrow_screens():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def arrange_report_actions(event) -> None:" in desktop
    assert "columns = 2 if event.width >= 760 else 1" in desktop
    assert 'report_actions.bind("<Configure>", arrange_report_actions, add="+")' in desktop


def test_file_toolbar_and_pagination_reflow_on_narrow_screens():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "file_action_widgets = (file_refresh_button, self.file_verify_button, file_rebuild_button)" in desktop
    assert "columns = 3 if event.width >= 900 else 2 if event.width >= 560 else 1" in desktop
    assert 'side="right" if event.width >= 760 else "bottom"' in desktop
    assert 'file_actions.bind("<Configure>", arrange_file_actions, add="+")' in desktop


def test_event_filters_and_actions_reflow_for_compact_windows():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def arrange_event_filters(event) -> None:" in desktop
    assert "search.configure(width=27 if event.width >= 900 else 18 if event.width >= 560 else 12)" in desktop
    assert "self.event_summary.pack_configure(" in desktop
    assert "event_buttons = (" in desktop
    assert "columns = 4 if event.width >= 1050 else 2 if event.width >= 620 else 1" in desktop
    assert 'event_actions.bind("<Configure>", arrange_event_actions, add="+")' in desktop


def test_local_monitor_actions_reflow_for_narrow_content():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "local_action_buttons = (" in desktop
    assert "columns = 3 if event.width >= 900 else 2 if event.width >= 560 else 1" in desktop
    assert 'local_actions.bind("<Configure>", arrange_local_actions, add="+")' in desktop


def test_background_and_autostart_controls_reflow_for_narrow_windows():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "bg_monitor_buttons = (" in desktop
    assert "def arrange_background_monitor(event) -> None:" in desktop
    assert "bg_startup_buttons = (" in desktop
    assert "def arrange_background_startup(event) -> None:" in desktop
    assert 'bg_monitor_row.bind("<Configure>", arrange_background_monitor, add="+")' in desktop
    assert 'bg_startup_row.bind("<Configure>", arrange_background_startup, add="+")' in desktop


def test_desktop_sidebar_and_accent_colors_use_shared_theme_tokens():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert '_UI_THEME["sidebar_background"]' in desktop
    assert '_UI_THEME["sidebar_muted"]' in desktop
    assert '_UI_THEME["blue"]' in desktop
    assert '_UI_THEME["purple"]' in desktop
    assert '"#0A0F1C"' not in desktop
    assert '"#5B8DEF"' not in desktop
    assert '"#8B7CFF"' not in desktop


def test_desktop_panel_and_input_surfaces_use_shared_theme_tokens():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert '_UI_THEME["panel_alt"]' in desktop
    assert '_UI_THEME["border"]' in desktop
    assert '_UI_THEME["entry_background"]' in desktop
    assert '"#131D30"' not in desktop
    assert '"#29354B"' not in desktop
    assert '"#0C1422"' not in desktop


def test_file_search_and_result_summary_reflow_on_small_windows():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def arrange_file_search(event) -> None:" in desktop
    assert "file_search_entry.configure(width=36 if event.width >= 900 else 24 if event.width >= 560 else 14)" in desktop
    assert "self.file_summary.pack_configure(" in desktop
    assert 'file_search_row.bind("<Configure>", arrange_file_search, add="+")' in desktop


def test_main_content_margins_shrink_with_window_width():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def adapt_main_padding(event) -> None:" in desktop
    assert "if event.width >= 900:" in desktop
    assert "elif event.width >= 640:" in desktop
    assert "topbar.pack_configure(padx=inset)" in desktop
    assert "page_view.pack_configure(padx=(inset, max(10, inset - 8)))" in desktop
    assert 'main.bind("<Configure>", adapt_main_padding, add="+")' in desktop


def test_status_bar_wraps_long_paths_and_security_messages():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def fit_status_bar(event) -> None:" in desktop
    assert "wraplength=max(260, event.width - 28)" in desktop
    assert 'status_row.bind("<Configure>", fit_status_bar, add="+")' in desktop


def test_topbar_system_badge_compacts_on_narrow_windows():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def adapt_topbar(event) -> None:" in desktop
    assert 'notification_button = tk.Canvas(' in desktop
    assert 'notification_button.create_line(' in desktop
    assert 'notification_button.create_arc(' in desktop
    assert "takefocus=1" in desktop
    assert '"<Return>"' in desktop
    assert '"<space>"' in desktop
    assert '"<FocusIn>"' in desktop
    assert '"<FocusOut>"' in desktop
    assert 'text="♧"' not in desktop
    assert '"<Button-1>"' in desktop
    assert 'command=self._show_notifications' not in desktop
    assert 'text="●  WIN 11" if event.width < 520 else "●  WINDOWS 11"' in desktop
    assert 'avatar.create_oval(' in desktop
    assert 'avatar.create_text(' in desktop
    assert 'avatar_initials = (getpass.getuser().strip()[:2] or "IN").upper()' in desktop
    assert 'topbar.bind("<Configure>", adapt_topbar, add="+")' in desktop


def test_brand_typography_matches_html_pixel_sizing():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'font=(self.FONT, 16, "bold")).pack(expand=True)' in desktop
    assert 'font=(self.FONT, 12, "bold")).pack(anchor="w")' in desktop


def test_dashboard_activity_chart_uses_reference_height():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'activity_box = panel(\n            dash, "Monitoring faolligi",' in desktop
    assert 'activity_box, height=180, bg="#101625"' in desktop


def test_topbar_notifications_open_the_live_event_journal():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'def _show_notifications(self) -> None:' in desktop
    assert 'self._show_page("events")' in desktop
    assert "self._refresh_events()" in desktop
    assert "So‘nggi bildirishnomalar hodisalar jurnalida ko‘rsatilmoqda." in desktop


def test_sidebar_system_card_uses_rounded_html_style_surface():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "system_card_background = tk.Canvas(" in desktop
    assert "def draw_system_card(event) -> None:" in desktop
    assert 'fill="#151f33", outline=self.BORDER' in desktop
    assert "system_card_background.create_polygon(" in desktop


def test_dashboard_status_banner_uses_live_rounded_surface():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "dashboard_banner_background = tk.Canvas(" in desktop
    assert "def draw_dashboard_banner() -> None:" in desktop
    assert "dashboard_banner_background.create_polygon(" in desktop
    assert "self.dashboard_banner_fill = banner_bg" in desktop
    assert "self._draw_dashboard_banner()" in desktop


def test_settings_panels_follow_shared_contract_order():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    start = desktop.index('settings = page("settings"')
    end = desktop.index("# About", start)
    section = desktop[start:end]
    anchors = (
        'panel(settings, "Kuzatuv istisnolari"',
        'panel(settings, "Windows avtomatik ishga tushirish"',
        'panel(\n            settings, "Fon kuzatuvi qaydlari"',
        'panel(\n            settings, "Mahalliy ma’lumotlar joylashuvi"',
        'panel(\n            settings, "Dastur qaydlari"',
        'panel(\n            settings, "Kengaytirilgan himoya sozlamalari"',
    )
    positions = [section.index(anchor) for anchor in anchors]
    assert positions == sorted(positions)


def test_advanced_settings_show_mandatory_security_controls_and_open_security_center():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "advanced_settings = (" in desktop
    for value in ("SHA-256", "HMAC-SHA256", "AES-256-GCM", "Windows DPAPI"):
        assert value in desktop
    assert "def arrange_advanced_settings(event) -> None:" in desktop
    assert 'advanced_grid.bind("<Configure>", arrange_advanced_settings, add="+")' in desktop
    assert 'command=lambda: self._show_page("security")' in desktop
    assert '_ui_action_text("settings", "open_security_center"' in desktop


def test_sidebar_scrollbar_is_visible_only_when_navigation_overflows():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert "def update_navigation_region(_event=None) -> None:" in desktop
    assert "needs_scroll = content_height > viewport_height + 2" in desktop
    assert "nav_scroll.pack_forget()" in desktop
    assert "nav_scroll.pack(side=\"right\", fill=\"y\")" in desktop


def test_cyan_reference_accent_is_shared_by_contract_and_dashboard():
    root = CONTRACT_PATH.parents[1]
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert contract["theme"]["cyan"] == "#51D6E8"
    assert 'CYAN = _UI_THEME["cyan"]' in desktop
    assert "self.CYAN, 3)" in desktop

def test_web_file_search_debounces_agent_refresh_requests():
    root = CONTRACT_PATH.parents[1]
    script = (root / "static" / "integrix.js").read_text(encoding="utf-8")
    assert 'let fileSearchRefreshTimer=null;' in script
    assert 'fileSearchRefreshTimer=setTimeout(()=>{fileSearchRefreshTimer=null;refresh()},320)' in script
    assert '$("fileFilter")?.addEventListener("change",refresh)' in script


def test_desktop_navigation_preserves_responsive_type_scale_when_active():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    start = desktop.index("def _set_nav_hover")
    end = desktop.index("def _on_page_mousewheel", start)
    nav_style = desktop[start:end]
    assert 'font=(self.FONT, 8, "bold" if active or highlighted else "normal")' in nav_style
    assert '"bold" if active or highlighted else "normal"' in nav_style
    assert 'font=(self.FONT, 9), takefocus=True' in desktop


def test_web_compact_layout_wraps_headers_status_and_filters_without_page_overflow():
    root = CONTRACT_PATH.parents[1]
    css = (root / "static" / "integrix.css").read_text(encoding="utf-8")
    compact = css[css.index("@media(max-width:520px)"):]
    for rule in (
        ".topbar>div:first-child{min-width:0;flex:1}",
        ".crumb{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}",
        ".status-banner{align-items:flex-start;flex-wrap:wrap}",
        ".status-banner .right{margin-left:47px;white-space:normal;max-width:100%}",
        ".panel-head{align-items:flex-start;flex-wrap:wrap}",
        ".table-tools .search{flex:1;min-width:0;width:auto}",
        ".toast-wrap{left:12px;right:12px;bottom:max(12px,env(safe-area-inset-bottom))}",
    ):
        assert rule in compact
    assert "@media(max-width:360px)" in compact
    assert ".donut{width:96px;height:96px}" in compact


def test_web_branding_is_uzbek_first_and_icon_controls_have_accessible_names():
    root = CONTRACT_PATH.parents[1]
    html = (root / "templates" / "index.html").read_text(encoding="utf-8")
    assert "<html lang=\"uz\">" in html
    assert "<title>INTEGRIX · Fayllar yaxlitligini nazorat qilish</title>" in html
    assert "<small>FAYL YAXLITLIGI NAZORATI</small>" in html
    assert 'id="helpBtn" title="Yordam" aria-label="Yordamni ochish"' in html
    assert 'id="bellBtn" title="Bildirishnomalar" aria-label="Bildirishnomalarni ko‘rish"' in html
    assert 'type="submit" title="Chiqish" aria-label="Tizimdan chiqish"' in html


def test_web_controls_have_comfortable_touch_targets_and_visible_table_scrolling():
    root = CONTRACT_PATH.parents[1]
    css = (root / "static" / "integrix.css").read_text(encoding="utf-8")
    for rule in (
        ".nav button{min-height:42px}",
        ".icon-btn{min-width:38px;min-height:38px",
        ".link-btn{min-height:36px",
        ".row-action{min-width:36px;min-height:36px",
        ".table-wrap{-webkit-overflow-scrolling:touch",
        ".table-wrap::-webkit-scrollbar-thumb",
        ".search:focus-visible,.select:focus-visible",
        ".nav button{min-height:46px}",
    ):
        assert rule in css



def test_web_visual_finish_has_consistent_controls_tables_and_empty_states():
    root = CONTRACT_PATH.parents[1]
    css = (root / "static" / "integrix.css").read_text(encoding="utf-8")
    for rule in (
        ":root{color-scheme:dark;--focus-ring:",
        ".btn:focus-visible,.icon-btn:focus-visible,.link-btn:focus-visible",
        ".search::placeholder,.auth-card input::placeholder",
        ".table-wrap table{min-width:560px}",
        ".table-wrap th{position:sticky;top:0;z-index:1",
        ".table-wrap tbody tr:last-child td{border-bottom:0}",
        ".empty{min-height:112px;display:grid;place-items:center",
        "@media(hover:hover) and (pointer:fine)",
        "@media(prefers-reduced-motion:reduce){.modal-back.show{animation:none}}",
    ):
        assert rule in css


def test_desktop_topbar_matches_html_live_update_indicator():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    start = desktop.index("right = tk.Frame(topbar")
    end = desktop.index("topbar_rule =", start)
    topbar = desktop[start:end]
    assert "self.topbar_updated_label = tk.Label(" in topbar
    assert "Yangilandi · {datetime.now().astimezone().strftime('%H:%M:%S')}" in desktop
    assert "self.topbar_updated_label.pack_forget()" in topbar
    assert "event.width < 680" in topbar


def test_desktop_avatar_matches_round_html_profile_badge():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    html = (root / "templates" / "index.html").read_text(encoding="utf-8")
    assert 'class="avatar"' in html
    assert 'width=34, height=34' in desktop
    assert 'create_oval(' in desktop
    assert 'tags="avatar-initials"' in desktop



def test_desktop_window_minimum_matches_shared_html_layout_contract():
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'self.root.minsize(min(window_spec["min_width"], window_width), min(window_spec["min_height"], window_height))' in desktop
    assert 'window_spec["min_width"] + 40' not in desktop


def test_desktop_sidebar_background_matches_web_shell_palette():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    css = (CONTRACT_PATH.parents[1] / "static" / "integrix.css").read_text(encoding="utf-8")
    assert contract["theme"]["sidebar_background"] == "#0A0F1C"
    assert "background:rgba(10,15,28,.96)" in css


def test_web_shell_border_matches_shared_desktop_theme():
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    css = (CONTRACT_PATH.parents[1] / "static" / "integrix.css").read_text(encoding="utf-8")
    assert contract["theme"]["border"] == "#29354B"
    assert "--line:#29354B" in css


def test_web_brand_and_card_surfaces_match_desktop_tk_surfaces():
    css = (CONTRACT_PATH.parents[1] / "static" / "integrix.css").read_text(encoding="utf-8")
    assert ".brandmark{width:42px;height:42px;border-radius:14px;background:#6D8CFF" in css
    assert ".system-card{padding:14px;border:1px solid var(--line);border-radius:14px;background:#151f33}" in css
    assert ".panel{border:1px solid var(--line);background:#101625" in css


def test_desktop_typography_and_buttons_match_html_prototype_scale():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'font=(self.FONT, 27, "bold")' in desktop
    assert 'font=(self.FONT, 13, "bold")' in desktop
    assert 'font=(self.FONT, 12), anchor="w", justify="left"' in desktop
    assert 'font=(self.FONT, 12, "bold"), padding=(10, 14)' in desktop


def test_dashboard_metric_cards_match_html_stat_visual_scale():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'card = tk.Frame(parent, bg="#17243B", padx=0, pady=0)' in desktop
    assert 'content.pack(fill="both", expand=True, padx=17, pady=(15, 16))' in desktop
    assert 'font=(self.FONT, 11, "bold"), anchor="w", justify="left"' in desktop
    assert 'value_font_size = 19 if len(str(value)) > 11 else 27' in desktop
    assert 'font=(self.FONT, 10), anchor="w", justify="left"' in desktop


def test_dashboard_status_banner_matches_html_typography_and_palette():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'self.dashboard_banner_fill = "#142B35"' in desktop
    assert 'font=(self.FONT, 12, "bold")' in desktop
    assert 'fg=self.MUTED, font=(self.FONT, 11)' in desktop
    assert 'font=(self.FONT, 11, "bold")' in desktop


def test_dashboard_activity_chart_matches_html_panel_colors_and_type_scale():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'activity_box, height=180, bg="#101625"' in desktop
    assert 'fill=self.BORDER, width=1, dash=(2, 4)' in desktop
    assert 'fill="#6D8CFF", outline="", width=0' in desktop
    assert 'fill=self.MUTED, font=(self.FONT, 9)' in desktop
    assert 'text=str(value), fill=self.TEXT, font=(self.FONT, 9, "bold")' in desktop


def test_desktop_tables_match_html_row_density_and_typography():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'foreground="#C5D0E4", rowheight=42' in desktop
    assert 'font=(self.FONT, 11), padding=(9, 6)' in desktop
    assert 'foreground="#71809B"' in desktop
    assert 'font=(self.FONT, 9, "bold"), relief="flat", padding=(10, 9)' in desktop


def test_page_heading_eyebrow_and_description_spacing_match_html():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'fg="#8297FF", font=(self.FONT, 10, "bold")' in desktop
    assert 'description_label.pack(anchor="w", pady=(5, 0))' in desktop
    assert 'font=(self.FONT, 27, "bold")' in desktop


def test_sidebar_navigation_typography_matches_html_scale():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'font=(self.FONT, 10, "bold"),\n            )\n            group_label.pack(anchor="w", padx=10, pady=(5, 8))' in desktop
    assert 'font=(self.FONT, 9), takefocus=True' in desktop


def test_monitor_file_and_event_status_text_match_html_scale():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'fg=self.MUTED, font=(self.FONT, 10, "bold"),\n        )\n        self.local_monitor_status_label.pack' in desktop
    assert 'fg=self.MUTED, font=(self.FONT, 10),\n        )\n        self.file_summary.pack' in desktop
    assert 'fg=self.MUTED, font=(self.FONT, 10), justify="left"' in desktop


def test_sidebar_group_labels_use_html_font_size():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'font=(self.FONT, 10, "bold"),\n            )\n            group_label.pack(anchor="w", padx=10, pady=(5, 8))' in desktop


def test_settings_and_about_page_typography_matches_html_scale():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'font=(self.FONT, 10), justify="left", anchor="w",\n        )\n        self.exclusion_summary.pack' in desktop
    assert 'font=(self.FONT, 10, "bold"),\n            padx=11, pady=8, anchor="w",' in desktop
    assert 'padx=10, pady=5, font=(self.FONT, 9, "bold"),\n            )\n            feature_chips.append(chip)' in desktop


def test_security_layer_rows_use_html_typography_scale():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'font=(self.FONT, 10, "bold")).pack(anchor="w")\n            detail_label = tk.Label(' in desktop
    assert 'font=(self.FONT, 9), justify="left", anchor="w",\n                wraplength=640,' in desktop
    assert 'font=(self.FONT, 10, "bold"))\n            state.pack(side="right", padx=(8, 0))' in desktop


def test_desktop_button_palette_matches_html_prototype():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'background="#172137"' in desktop
    assert 'background=[("active", "#1C2A46"), ("disabled", "#172235")]' in desktop
    assert 'background="#6685FF"' in desktop
    assert 'background=[("active", "#8068E9")]' in desktop
    assert 'background="#2B1D2C", foreground="#FF9AAA"' in desktop
    assert 'background=[("active", "#3A2636")]' in desktop


def test_backup_and_report_layouts_follow_html_responsive_breakpoints():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    backup_layout = desktop.split("def arrange_backup_actions", 1)[1].split("\n        def ", 1)[0]
    report_metrics = desktop.split("def arrange_report_metrics", 1)[1].split("\n        def ", 1)[0]
    report_actions = desktop.split("def arrange_report_actions", 1)[1].split("\n        def ", 1)[0]
    assert "columns = 3 if event.width >= 430 else 2 if event.width >= 280 else 1" in backup_layout
    assert "columns = 4 if event.width >= 1100 else 2 if event.width >= 720 else 1" in report_metrics
    assert "columns = 3 if event.width >= 900 else 2 if event.width >= 560 else 1" in report_actions

def test_event_pagination_matches_html_secondary_text_scale():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert 'event_page_controls, text="1 / 1", bg=self.PANEL, fg=self.MUTED,\n            font=(self.FONT, 10, "bold"), padx=5,' in desktop

def test_event_table_headings_follow_html_uppercase_transform():
    desktop = (CONTRACT_PATH.parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    event_table = desktop.split('columns = ("event_id", "time", "type", "risk", "path", "hash")', 1)[1]
    assert "self.table.heading(col, text=label.upper())" in event_table

def test_settings_and_about_typography_matches_html_reference():
    source = (Path(__file__).resolve().parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    settings_start = source.index("# Settings")
    about_start = source.index("# About", settings_start)
    settings = source[settings_start:about_start]
    about = source[about_start:]

    assert 'font=(self.FONT, 9),' in settings
    assert 'font=(self.FONT, 10, "bold")' in settings
    assert 'font=(self.FONT, 9),' in about
    assert 'font=(self.FONT, 10, "bold")' in about
    assert "fit_wrapping_label(about_description, about_box)" in about
    assert "fit_wrapping_label(about_license, about_box)" in about

def test_backup_status_banner_matches_html_reference():
    source = (Path(__file__).resolve().parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    backup_start = source.index("# Backups")
    reports_start = source.index("# Reports", backup_start)
    backup = source[backup_start:reports_start]

    assert 'backup_status = tk.Frame(' in backup
    assert 'highlightbackground="#28534B"' in backup
    assert 'backup_status_panel = panel(\n            backup, "Himoyalangan zaxira",' in backup
    assert 'text="Shifrlash va tiklash holati"' in backup
    assert 'text="AES-256-GCM"' in backup
    assert "fit_wrapping_label(backup_status_description, backup_status_text, inset=10)" in backup


def test_three_column_action_grids_configure_all_html_columns():
    source = (Path(__file__).resolve().parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    security = source.split("def arrange_security_actions", 1)[1].split("\n        def ", 1)[0]
    backup = source.split("def arrange_backup_actions", 1)[1].split("\n        def ", 1)[0]
    reports = source.split("def arrange_report_actions", 1)[1].split("\n        # Settings", 1)[0]

    assert "for column in range(3):" in security
    assert "for column in range(3):" in backup
    assert "for column in range(3):" in reports


def test_dashboard_copy_matches_html_reference():
    source = (Path(__file__).resolve().parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    dashboard = source.split("# Dashboard", 1)[1].split("# Monitoring", 1)[0]

    assert '"Tizimingizdagi fayllar yaxlitligi va xavfsizlik holati."' in dashboard
    assert 'quick = panel(dash, "Tezkor amallar",\n                      "Windows ilovasidagi asosiy boshqaruvlar")' in dashboard


def test_security_status_banner_matches_html_reference():
    source = (Path(__file__).resolve().parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    security_start = source.index("# Security")
    backup_start = source.index("# Backups", security_start)
    security = source[security_start:backup_start]

    assert 'security_status_banner = tk.Frame(' in security
    assert 'highlightbackground="#28534B"' in security
    assert 'text="Himoya tekshiruvi agent ulangach bajariladi"' in security
    assert 'text="AGENT KUTILMOQDA"' in security
    assert "fit_wrapping_label(security_status_description, security_status_text, inset=10)" in security


def test_backup_actions_are_placed_in_the_page_header_like_html():
    source = (Path(__file__).resolve().parents[1] / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    backup_start = source.index("# Backups")
    reports_start = source.index("# Reports", backup_start)
    backup = source[backup_start:reports_start]

    assert 'backup_header_actions = tk.Frame(backup_heading, bg=self.BG)' in backup
    assert 'backup_header_actions.pack(side="right", anchor="e")' in backup
    assert 'backup_box = panel(backup, "Himoyalangan zaxira"' not in backup
    assert 'backup_header_actions.bind("<Configure>", arrange_backup_actions, add="+")' in backup

def test_canvas_background_widgets_do_not_call_canvas_tag_lower_without_a_tag():
    """Canvas.lower() is tag_lower(), not the widget stacking-order method."""
    root = CONTRACT_PATH.parents[1]
    desktop = (root / "src" / "fim_app" / "ui" / "app.py").read_text(encoding="utf-8")
    assert not re.search(
        r"(?:\\w+_background|self\\.dashboard_banner_background)\\.lower\\s*\\(\\s*\\)",
        desktop,
    )
