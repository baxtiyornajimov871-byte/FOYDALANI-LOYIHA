"""INTEGRIX secure web console and persistent Windows-agent API."""
# D/D blueprint template is maintained separately from the W/W live-build view.
from __future__ import annotations

import hmac
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import timedelta
from functools import wraps
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, redirect, render_template, request, session, url_for

from supabase_store import StoreUnavailable, SupabaseStore

SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_PUBLISHABLE_KEY = os.environ.get("SUPABASE_PUBLISHABLE_KEY", "").strip()
SUPABASE_SERVER_KEY = (
    os.environ.get("SUPABASE_SECRET_KEY")
    or os.environ.get("SUPABASE_SERVICE_ROLE_KEY")
    or ""
).strip()
AGENT_TOKEN = os.environ.get("INTEGRIX_AGENT_TOKEN", "").strip()
ADMIN_EMAILS = {
    item.strip().lower()
    for item in os.environ.get("INTEGRIX_ADMIN_EMAILS", "").split(",")
    if item.strip()
}
STORE = SupabaseStore(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, SUPABASE_SERVER_KEY)

UI_CONTRACT_PATH = Path(__file__).resolve().parent / "static" / "ui_contract.json"
UI_CONTRACT = json.loads(UI_CONTRACT_PATH.read_text(encoding="utf-8"))

app = Flask(__name__)
app.secret_key = os.environ.get("INTEGRIX_SESSION_SECRET") or os.urandom(32)
app.config.update(
    SESSION_COOKIE_NAME="integrix_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=1_000_000,
)
ALLOWED_COMMANDS = {"refresh_state", "verify_integrity", "start_monitoring", "stop_monitoring"}


class AuthServiceError(RuntimeError):
    pass


def _auth_request(path: str, payload: dict[str, Any], bearer: str | None = None) -> dict[str, Any]:
    if not SUPABASE_URL or not SUPABASE_PUBLISHABLE_KEY:
        raise AuthServiceError("Kirish xizmati sozlanmagan")
    headers = {
        "apikey": SUPABASE_PUBLISHABLE_KEY,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    req = urllib.request.Request(
        SUPABASE_URL + "/auth/v1/" + path.lstrip("/"),
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            raw = response.read(256_001)
            if len(raw) > 256_000:
                raise AuthServiceError("Kirish javobi hajmi ruxsat etilgan chegaradan katta")
            result = json.loads(raw.decode("utf-8"))
            return result if isinstance(result, dict) else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read(2048).decode("utf-8", "replace")
        raise AuthServiceError(f"auth:{exc.code}:{detail[:300]}") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise AuthServiceError("Supabase Auth bilan aloqa o‘rnatilmadi") from exc


def _auth_user(access_token: str) -> dict[str, Any]:
    if not SUPABASE_URL or not SUPABASE_PUBLISHABLE_KEY:
        raise AuthServiceError("Kirish xizmati sozlanmagan")
    req = urllib.request.Request(
        SUPABASE_URL + "/auth/v1/user",
        headers={
            "apikey": SUPABASE_PUBLISHABLE_KEY,
            "Authorization": "Bearer " + access_token,
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            raw = response.read(256_001)
            if len(raw) > 256_000:
                raise AuthServiceError("Kirish javobi hajmi ruxsat etilgan chegaradan katta")
            result = json.loads(raw.decode("utf-8"))
            return result if isinstance(result, dict) else {}
    except urllib.error.HTTPError as exc:
        raise AuthServiceError(f"auth:{exc.code}:user_validation_failed") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise AuthServiceError("Supabase Auth bilan aloqa o‘rnatilmadi") from exc


def _csrf_token() -> str:
    token = session.get("csrf_token")
    if not isinstance(token, str) or len(token) < 32:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _csrf_valid() -> bool:
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    return bool(
        isinstance(supplied, str)
        and isinstance(expected, str)
        and expected
        and hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))
    )


def _is_authenticated() -> bool:
    user_id = session.get("user_id")
    expiry = session.get("session_expires_at")
    if not isinstance(user_id, str) or not user_id:
        return False
    try:
        return float(expiry) > time.time()
    except (TypeError, ValueError, OverflowError):
        return False


def _login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not _is_authenticated():
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"error": "authentication_required"}), 401
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapped


def _agent_token_from_request() -> str | None:
    supplied = request.headers.get("Authorization", "")
    prefix = "Bearer "
    if not supplied.startswith(prefix):
        return None
    token = supplied[len(prefix):].strip()
    if len(token) < 32 or len(token) > 512 or not token.isascii():
        return None
    return token


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    if request.is_secure or os.environ.get("VERCEL") == "1":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.before_request
def show_empty_website():
    """Hide all browser pages while preserving health and agent/API endpoints."""
    if request.path == "/health" or request.path.startswith("/api/"):
        return None
    if request.path.startswith("/static/"):
        return ("", 404)
    return (
        """<!doctype html>
<html lang="uz">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#080B14">
<title> </title>
<style>
*{box-sizing:border-box}
html,body{width:100%;height:100%;margin:0}
body{display:grid;place-items:center;background:#080B14;color:#8D9BB5;
font-family:Inter,"Segoe UI",Arial,sans-serif}
main{font-size:15px;font-weight:500;letter-spacing:.02em}
</style>
</head>
<body><main>Sayt bo‘sh</main></body>
</html>""",
        200,
        {"Content-Type": "text/html; charset=utf-8"},
    )


@app.get("/health")
def health():
    return jsonify({
        "service": "INTEGRIX",
        "status": "ok",
        "database_configured": STORE.configured,
        "authentication_configured": bool(SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY),
        "agent_bridge_configured": bool(AGENT_TOKEN and STORE.configured),
    }), 200


@app.route("/login", methods=["GET", "POST"])
def login():
    """Supabase Auth orqali boshqaruvchi uchun himoyalangan kirish."""
    error = None
    if request.method == "POST":
        if not _csrf_valid():
            error = "Xavfsizlik tekshiruvi muvaffaqiyatsiz. Sahifani yangilab qayta urinib ko‘ring."
        else:
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            if (
                not email or len(email) > 254 or not password
                or len(password) > 256
            ):
                error = "Elektron pochta yoki parol noto‘g‘ri."
            else:
                try:
                    auth = _auth_request(
                        "token?grant_type=password",
                        {"email": email, "password": password},
                    )
                    access_token = auth.get("access_token")
                    expires_in = auth.get("expires_in", 3600)
                    if not isinstance(access_token, str) or not 32 <= len(access_token) <= 8192:
                        raise AuthServiceError("Kirish xizmati yaroqsiz sessiya qaytardi.")
                    user = _auth_user(access_token)
                    verified_email = str(user.get("email") or "").strip().lower()
                    user_id = user.get("id")
                    # Faqat serverdagi aniq allowlist vakolat beradi.
                    # user_metadata ichidagi role foydalanuvchining o'zi
                    # tahrirlay oladigan maydon bo'lishi mumkin va ishonilmaydi.
                    if (
                        not isinstance(user_id, str) or not user_id
                        or verified_email != email
                        or email not in ADMIN_EMAILS
                    ):
                        error = "Ushbu hisobga tizim boshqaruvchisi sifatida ruxsat etilmagan."
                    else:
                        try:
                            lifetime = max(60, min(int(expires_in), 8 * 60 * 60))
                        except (TypeError, ValueError, OverflowError):
                            lifetime = 3600
                        session.clear()
                        session.permanent = True
                        session["user_id"] = user_id
                        session["email"] = verified_email
                        session["session_expires_at"] = time.time() + lifetime
                        _csrf_token()
                        return redirect(url_for("dashboard"))
                except AuthServiceError as exc:
                    # Maxfiy ma'lumotlar yoki tokenlar brauzerga chiqarilmaydi.
                    error = (
                        "Kirish xizmati sozlanmagan."
                        if "sozlanmagan" in str(exc).lower()
                        else "Elektron pochta yoki parol noto‘g‘ri."
                    )
    return render_template("login.html", error=error, csrf_token=_csrf_token())


@app.route("/demo-login", methods=["GET", "POST"])
def demo_login():
    """Isolated visual-preview accounts; never grants administrator/API access."""
    error = None
    if request.method == "POST":
        if not _csrf_valid():
            error = "Xavfsizlik tekshiruvi muddati tugadi. Sahifani yangilang."
        else:
            username = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            demo_accounts = {
                "w": os.environ.get("INTEGRIX_W_DEMO_PASSWORD", "w"),
                "d": os.environ.get("INTEGRIX_D_DEMO_PASSWORD", "d"),
            }
            if username in demo_accounts and hmac.compare_digest(password, demo_accounts[username]):
                session.clear()
                session.permanent = True
                session["demo_mode"] = username
                _csrf_token()
                return redirect(url_for("demo_workspace", mode=username))
            error = "Demo login yoki parol noto‘g‘ri."
    return render_template("demo_login.html", error=error, csrf_token=_csrf_token())


@app.get("/demo/<mode>")
def demo_workspace(mode: str):
    if mode not in {"w", "d"}:
        return redirect(url_for("demo_login"))
    # W va D faqat ko‘rgazmali rejimlar: to‘g‘ridan-to‘g‘ri havola
    # orqali ochilishi mumkin. Bu sessiya hech qanday API/admin huquqini bermaydi.
    session["demo_mode"] = mode
    if mode == "d":
        return render_template("demo_blueprint.html", version="1.0.0", ui_contract=UI_CONTRACT)
    return render_template(
        "demo_workspace.html",
        mode=mode,
        csrf_token=_csrf_token(),
        version=UI_CONTRACT["app"]["version"],
        ui_contract=UI_CONTRACT,
    )


@app.get("/demo/n")
def native_workspace():
    """Read-only browser replica of the actual INTEGRIX Windows desktop UI."""
    return render_template(
        "native_workspace.html",
        version=UI_CONTRACT["app"]["version"],
        ui_contract=UI_CONTRACT,
    )


@app.post("/demo-logout")
def demo_logout():
    if session.get("demo_mode") and _csrf_valid():
        session.clear()
    return redirect(url_for("demo_login"))


@app.post("/logout")
@_login_required
def logout():
    if not _csrf_valid():
        return jsonify({"error": "csrf_validation_failed"}), 400
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
def desktop_preview():
    """Public, read-only browser rendering of the current Windows app design."""
    return render_template(
        "desktop_preview.html",
        version=UI_CONTRACT["app"]["version"],
        ui_contract=UI_CONTRACT,
    )


@app.get("/admin")
@_login_required
def dashboard():
    """Protected live web console; Windows-agent data remains behind admin auth."""
    return render_template(
        "index.html",
        version=UI_CONTRACT["app"]["version"],
        user_email=session.get("email", ""),
        csrf_token=_csrf_token(),
    )


@app.get("/api/demo/w/state")
def demo_w_state():
    """Read-only live snapshot for the isolated W/W preview session."""
    if session.get("demo_mode") != "w":
        return jsonify({"error": "demo_session_required"}), 403
    if not STORE.configured:
        return jsonify({"connected": False, "reason": "database_not_configured"}), 503
    try:
        return jsonify(STORE.public_state())
    except StoreUnavailable:
        return jsonify({"connected": False, "reason": "database_unavailable"}), 503


@app.get("/api/state")
@_login_required
def api_state():
    if not STORE.configured:
        return jsonify({"error": "database_not_configured"}), 503
    try:
        return jsonify(STORE.public_state())
    except StoreUnavailable:
        return jsonify({"error": "database_unavailable"}), 503


@app.post("/api/commands")
@_login_required
def create_command():
    if not _csrf_valid():
        return jsonify({"error": "csrf_validation_failed"}), 400
    if not STORE.configured:
        return jsonify({"error": "database_not_configured"}), 503
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "invalid_json"}), 400
    command_type = str(body.get("command_type") or "")
    payload = body.get("payload") if isinstance(body.get("payload"), dict) else {}
    if command_type not in ALLOWED_COMMANDS or len(json.dumps(payload)) > 4000:
        return jsonify({"error": "invalid_command"}), 400
    try:
        state = STORE.public_state()
        # Only send remote commands when exactly one agent is online.
        if not state.get("connected"):
            return jsonify({"error": "agent_offline"}), 409
        agent_rows = STORE._request("integrix_agents", query={
            "select": "id,status,last_seen_at",
            "order": "last_seen_at.desc.nullslast",
            "limit": "1",
        })
        if not agent_rows:
            return jsonify({"error": "agent_not_found"}), 404
        key = secrets.token_urlsafe(24)
        row = STORE.enqueue_command(
            agent_rows[0]["id"], command_type, payload,
            session["user_id"], key,
        )
        if not row.get("id"):
            return jsonify({"error": "command_queue_unavailable"}), 503
        return jsonify({"accepted": True, "command_id": row["id"], "status": row.get("status", "queued")}), 202
    except (StoreUnavailable, ValueError):
        return jsonify({"error": "command_queue_unavailable"}), 503


@app.get("/api/commands/<command_id>")
@_login_required
def command_status(command_id: str):
    if not STORE.configured:
        return jsonify({"error": "database_not_configured"}), 503
    try:
        rows = STORE._request("integrix_agent_commands", query={
            "select": "id,status,result,error_code,created_at,completed_at",
            "id": "eq." + command_id,
            "created_by": "eq." + session["user_id"],
            "limit": "1",
        })
        if not rows:
            return jsonify({"error": "command_not_found"}), 404
        row = rows[0]
        return jsonify({
            "id": row.get("id"),
            "status": row.get("status"),
            "result": row.get("result") or {},
            "error_code": row.get("error_code") or "",
            "created_at": row.get("created_at"),
            "completed_at": row.get("completed_at"),
        })
    except StoreUnavailable:
        return jsonify({"error": "database_unavailable"}), 503


@app.post("/api/agent/report")
def agent_report():
    token = _agent_token_from_request()
    if not token or not AGENT_TOKEN or not hmac.compare_digest(token, AGENT_TOKEN):
        return jsonify({"error": "unauthorized"}), 401
    if not STORE.configured:
        return jsonify({"error": "database_not_configured"}), 503
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_json"}), 400
    if len(json.dumps(payload, ensure_ascii=False, default=str)) > 900_000:
        return jsonify({"error": "payload_too_large"}), 413
    try:
        result = STORE.ingest_report(token, payload)
        return jsonify(result), 202
    except StoreUnavailable:
        return jsonify({"error": "database_unavailable"}), 503


@app.get("/api/agent/commands")
def agent_commands():
    token = _agent_token_from_request()
    if not token or not AGENT_TOKEN or not hmac.compare_digest(token, AGENT_TOKEN):
        return jsonify({"error": "unauthorized"}), 401
    if not STORE.configured:
        return jsonify({"error": "database_not_configured"}), 503
    try:
        return jsonify({"commands": STORE.claim_commands(token)})
    except StoreUnavailable:
        return jsonify({"error": "database_unavailable"}), 503


@app.post("/api/agent/commands/<command_id>/result")
def agent_command_result(command_id: str):
    token = _agent_token_from_request()
    if not token or not AGENT_TOKEN or not hmac.compare_digest(token, AGENT_TOKEN):
        return jsonify({"error": "unauthorized"}), 401
    if not STORE.configured:
        return jsonify({"error": "database_not_configured"}), 503
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("success"), bool):
        return jsonify({"error": "invalid_result"}), 400
    result = {
        "success": body["success"],
        "message": str(body.get("message") or "")[:500],
        "error_code": str(body.get("error_code") or "")[:80],
    }
    try:
        updated = STORE.finish_command(token, command_id, result)
        return jsonify({"accepted": updated}), (200 if updated else 404)
    except StoreUnavailable:
        return jsonify({"error": "database_unavailable"}), 503


@app.get("/api/agent/health")
def agent_health():
    if not STORE.configured:
        return jsonify({"connected": False})
    try:
        return jsonify({"connected": bool(STORE.public_state().get("connected"))})
    except StoreUnavailable:
        return jsonify({"connected": False})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
