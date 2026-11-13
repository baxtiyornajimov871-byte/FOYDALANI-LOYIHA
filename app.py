"""INTEGRIX secure web console and Windows-agent bridge."""
from __future__ import annotations

import hmac
import os
import threading
import time
from datetime import datetime, timezone
from functools import wraps
from typing import Any

from flask import Flask, jsonify, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("INTEGRIX_SESSION_SECRET") or os.urandom(32)
WEB_PASSWORD = os.environ.get("INTEGRIX_WEB_PASSWORD", "")
AGENT_TOKEN = os.environ.get("INTEGRIX_AGENT_TOKEN", "")
STATE_LOCK = threading.Lock()
STATE: dict[str, Any] = {
    "agent_id": None,
    "host": None,
    "platform": None,
    "version": None,
    "received_at": None,
    "metrics": {},
    "monitoring": {},
    "events": [],
    "files": [],
    "integrity": {},
}

def _agent_online() -> bool:
    received = STATE.get("received_at")
    return bool(received and time.time() - received < 45)

def _login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("authenticated"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "authentication_required"}), 401
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response

@app.get("/health")
def health():
    return jsonify({"service": "INTEGRIX", "status": "ok"})

@app.route("/login", methods=["GET", "POST"])
def login():
    if not WEB_PASSWORD:
        return render_template("setup_required.html"), 503
    error = ""
    if request.method == "POST":
        candidate = request.form.get("password", "")
        if hmac.compare_digest(candidate.encode(), WEB_PASSWORD.encode()):
            session.clear()
            session["authenticated"] = True
            session.permanent = True
            return redirect(url_for("dashboard"))
        error = "Parol noto‘g‘ri. Qayta urinib ko‘ring."
    return render_template("login.html", error=error)

@app.post("/logout")
@_login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.get("/")
@_login_required
def dashboard():
    return render_template("index.html", version="0.6.0")

@app.get("/api/state")
@_login_required
def api_state():
    with STATE_LOCK:
        snapshot = dict(STATE)
        snapshot["events"] = list(STATE["events"][:100])
        snapshot["files"] = list(STATE["files"][:500])
        snapshot["integrity"] = dict(STATE["integrity"])
        snapshot["metrics"] = dict(STATE["metrics"])
        snapshot["monitoring"] = dict(STATE["monitoring"])
    snapshot["connected"] = _agent_online()
    if not snapshot["connected"]:
        snapshot["agent_status"] = "Windows agent ulanmagan"
    else:
        snapshot["agent_status"] = "Windows agent ulangan"
    if snapshot.get("received_at"):
        snapshot["last_seen"] = datetime.fromtimestamp(
            snapshot["received_at"], timezone.utc
        ).isoformat()
    return jsonify(snapshot)

@app.post("/api/agent/report")
def agent_report():
    if not AGENT_TOKEN:
        return jsonify({"error": "agent_bridge_not_configured"}), 503
    supplied = request.headers.get("Authorization", "")
    expected = "Bearer " + AGENT_TOKEN
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        return jsonify({"error": "unauthorized"}), 401
    if request.content_length and request.content_length > 1_000_000:
        return jsonify({"error": "payload_too_large"}), 413
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "invalid_json"}), 400
    with STATE_LOCK:
        STATE["agent_id"] = str(payload.get("agent_id", "windows-agent"))[:80]
        STATE["host"] = str(payload.get("host", ""))[:120]
        STATE["platform"] = str(payload.get("platform", ""))[:80]
        STATE["version"] = str(payload.get("version", ""))[:32]
        STATE["metrics"] = payload.get("metrics", {}) if isinstance(payload.get("metrics"), dict) else {}
        STATE["monitoring"] = payload.get("monitoring", {}) if isinstance(payload.get("monitoring"), dict) else {}
        STATE["integrity"] = payload.get("integrity", {}) if isinstance(payload.get("integrity"), dict) else {}
        events = payload.get("events", [])
        files = payload.get("files", [])
        if isinstance(events, list):
            STATE["events"] = [e for e in events[:100] if isinstance(e, dict)]
        if isinstance(files, list):
            STATE["files"] = [f for f in files[:500] if isinstance(f, dict)]
        STATE["received_at"] = time.time()
    return jsonify({"accepted": True, "received_at": STATE["received_at"]})

@app.get("/api/agent/health")
def agent_health():
    return jsonify({"connected": _agent_online(), "agent_id": STATE.get("agent_id")})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
