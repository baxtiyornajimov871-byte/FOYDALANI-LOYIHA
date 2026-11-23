"""Regression checks for the public Windows-design preview and protected admin route."""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_public_homepage_renders_the_shared_windows_design_contract():
    source = (ROOT / "app.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    routes = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        paths = [
            decorator.args[0].value
            for decorator in node.decorator_list
            if isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and isinstance(decorator.func.value, ast.Name)
            and decorator.func.value.id == "app"
            and decorator.func.attr == "get"
            and decorator.args
            and isinstance(decorator.args[0], ast.Constant)
        ]
        for path in paths:
            routes[path] = node

    assert "/" in routes
    assert routes["/"].name == "desktop_preview"
    assert not any(
        isinstance(item, ast.Name) and item.id == "_login_required"
        for item in routes["/"].decorator_list
    )
    preview_source = ast.get_source_segment(source, routes["/"])
    assert '"desktop_preview.html"' in preview_source
    assert "ui_contract=UI_CONTRACT" in preview_source


def test_live_admin_dashboard_remains_protected_at_admin_route():
    source = (ROOT / "app.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    admin = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "dashboard"
    )
    assert any(
        isinstance(item, ast.Call)
        and isinstance(item.func, ast.Attribute)
        and item.func.attr == "get"
        and item.args[0].value == "/admin"
        for item in admin.decorator_list
    )
    assert any(
        isinstance(item, ast.Name) and item.id == "_login_required"
        for item in admin.decorator_list
    )


def test_preview_template_renders_all_nine_contract_screens_and_shared_navigation():
    template = (ROOT / "templates" / "desktop_preview.html").read_text(encoding="utf-8")
    assert "{% for group in ui_contract.navigation %}" in template
    assert '{% for item in group["items"] %}' in template
    assert "{% for item in group.items %}" not in template
    assert "{% for screen in ui_contract.screens %}" in template
    assert 'data-screen="{{ item.key }}"' in template
    assert 'id="screen-{{ screen.key }}"' in template
    assert "ui_contract.theme.background" in template
    assert "ui_contract.layout.sidebar_width" in template


def test_preview_never_claims_that_browser_buttons_execute_windows_actions():
    template = (ROOT / "templates" / "desktop_preview.html").read_text(encoding="utf-8")
    script = (ROOT / "static" / "desktop_preview.js").read_text(encoding="utf-8")
    assert 'data-preview-action="{{ action[1] }}"' in template
    assert "faqat Windows ilovasida bajariladi" in script
    assert "Haqiqiy ma’lumotlar Windows ilovasida mavjud bo‘ladi." in template
    assert "Haqiqiy hodisalar Windows ilovasida monitoring ishga tushgach qayd etiladi." in template


def test_admin_login_still_redirects_to_protected_dashboard_endpoint():
    source = (ROOT / "app.py").read_text(encoding="utf-8")
    assert 'return redirect(url_for("dashboard"))' in source
    assert '@app.get("/admin")' in source


def test_preview_uses_current_windows_shell_geometry_and_navigation_style():
    template = (ROOT / "templates" / "desktop_preview.html").read_text(encoding="utf-8")
    assert "height: 64px; margin: 18px 8px 8px" in template
    assert "border-radius: 0; background: var(--blue); box-shadow: none" in template
    assert "background: #1b2942; box-shadow: none" in template
    assert "font-size: 27px" in template
    assert "padding: 0 24px 22px" in template
