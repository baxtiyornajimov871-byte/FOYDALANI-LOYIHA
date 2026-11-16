import re

import app as web_console


def test_dashboard_and_state_api_require_authentication():
    client = web_console.app.test_client()
    page = client.get("/")
    assert page.status_code == 302
    assert "/login" in page.headers["Location"]
    api = client.get("/api/state")
    assert api.status_code == 401
    assert api.get_json()["error"] == "authentication_required"


def test_login_page_uses_csrf_and_supabase_auth(monkeypatch):
    monkeypatch.setattr(web_console, "ADMIN_EMAILS", {"admin@example.com"})
    monkeypatch.setattr(
        web_console,
        "_auth_request",
        lambda path, payload, bearer=None: {
            "access_token": "x" * 80,
            "expires_in": 3600,
        },
    )
    monkeypatch.setattr(
        web_console,
        "_auth_user",
        lambda token: {
            "id": "8ecb2d6c-81a0-4eae-85ad-f1c54f5c06f1",
            "email": "admin@example.com",
            "app_metadata": {},
        },
    )
    client = web_console.app.test_client()
    page = client.get("/login", base_url="https://localhost")
    assert page.status_code == 200
    match = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))
    assert match
    csrf = match.group(1)

    bad = client.post("/login", base_url="https://localhost", data={
        "email": "admin@example.com", "password": "long-enough-password",
        "csrf_token": "incorrect",
    })
    assert bad.status_code == 200
    assert "Xavfsizlik tekshiruvi" in bad.get_data(as_text=True)

    good = client.post("/login", base_url="https://localhost", data={
        "email": "admin@example.com", "password": "long-enough-password",
        "csrf_token": csrf,
    })
    assert good.status_code == 302
    assert good.headers["Location"] == "/"
    protected = client.get("/", base_url="https://localhost")
    assert protected.status_code == 200


def test_authenticated_user_without_admin_role_is_rejected(monkeypatch):
    monkeypatch.setattr(web_console, "ADMIN_EMAILS", set())
    monkeypatch.setattr(
        web_console,
        "_auth_request",
        lambda path, payload, bearer=None: {"access_token": "x" * 80, "expires_in": 3600},
    )
    monkeypatch.setattr(
        web_console,
        "_auth_user",
        lambda token: {
            "id": "8ecb2d6c-81a0-4eae-85ad-f1c54f5c06f1",
            "email": "user@example.com",
            "app_metadata": {},
            "user_metadata": {"role": "admin"},
        },
    )
    client = web_console.app.test_client()
    page = client.get("/login", base_url="https://localhost")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
    denied = client.post("/login", base_url="https://localhost", data={
        "email": "user@example.com", "password": "long-enough-password",
        "csrf_token": csrf,
    })
    assert denied.status_code == 200
    assert "boshqaruvchisi sifatida ruxsat etilmagan" in denied.get_data(as_text=True)
    assert client.get("/", base_url="https://localhost").status_code == 302


def test_agent_report_requires_bearer_token(monkeypatch):
    monkeypatch.setattr(web_console, "AGENT_TOKEN", "test-agent-token-" + "x" * 40)
    client = web_console.app.test_client()
    unauthorized = client.post("/api/agent/report", json={"metrics": {}})
    assert unauthorized.status_code == 401
    assert unauthorized.get_json()["error"] == "unauthorized"


def test_health_does_not_expose_secrets():
    response = web_console.app.test_client().get("/health")
    body = response.get_json()
    assert "SUPABASE_SECRET_KEY" not in str(body)
    assert "agent_token" not in str(body)
    assert body["service"] == "INTEGRIX"
