"""INTEGRIX secure web console and Windows-agent bridge."""
from __future__ import annotations

import hmac
import os
import copy
import re
import threading
import time
from datetime import datetime, timezone
from functools import wraps
from typing import Any

from flask import Flask, jsonify, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("INTEGRIX_SESSION_SECRET") or os.urandom(32)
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
    """Public preview mode: the user requested a password-free web console."""
    @wraps(fn)
    def wrapped(*args, **kwargs):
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
    return redirect(url_for("dashboard"))

@app.route("/logout", methods=["GET", "POST"])
def logout():
    return redirect(url_for("dashboard"))

@app.get("/")
@_login_required
def dashboard():
    return render_template("index.html", version="0.7.0")

def _public_state() -> dict[str, Any]:
    """Ommaviy ko‘rinish faqat umumiy raqamlarni beradi; maxfiy yo‘l va xeshlarni yashiradi."""
    with STATE_LOCK:
        raw = copy.deepcopy(STATE)

    def safe_count(value: Any) -> int:
        try:
            return max(0, int(value))
        except (TypeError, ValueError, OverflowError):
            return 0

    def safe_timestamp(value: Any) -> str:
        if not isinstance(value, str) or not re.fullmatch(r"[0-9TtZz:+.\\- ]{10,40}", value.strip()):
            return "—"
        return value.strip()[:40]

    raw_metrics = raw.get("metrics") if isinstance(raw.get("metrics"), dict) else {}
    raw_integrity = raw.get("integrity") if isinstance(raw.get("integrity"), dict) else {}
    raw_monitoring = raw.get("monitoring") if isinstance(raw.get("monitoring"), dict) else {}
    safe_statuses = {"SAFE", "OK", "NORMAL", "CHANGED", "MODIFIED", "NEW", "ADDED", "PENDING"}
    safe_risks = {"KRITIK", "JIDDIY", "YUQORI", "O'RTA", "O‘RTA", "PAST", "UNKNOWN"}
    safe_event_types = {
        "CREATED", "MODIFIED", "DELETED", "MOVED", "FILE_CREATED",
        "FILE_MODIFIED", "FILE_DELETED", "FILE_MOVED", "DIRECTORY_CREATED",
        "DIRECTORY_DELETED", "DIRECTORY_MOVED", "FILE_INTEGRITY_MISMATCH",
        "RANSOMWARE_ALERT", "RANSOMWARE_SUSPECTED", "SECURITY_ERROR",
        "JOURNAL_INTEGRITY_ERROR", "JOURNAL_WRITE_ERROR", "FULL_SCAN_COMPLETED",
        "MONITOR_STARTED", "MONITOR_STOPPED", "ROOT_UNAVAILABLE",
        "BASELINE_CREATED", "DATABASE_TAMPERED", "BACKUP_CREATED",
        "BACKUP_VERIFIED", "BACKUP_RESTORED", "REPORT_EXPORTED",
    }

    files = []
    raw_files = raw.get("files", [])
    for index, item in enumerate(raw_files[:100] if isinstance(raw_files, list) else []):
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "PENDING").strip().upper()
        files.append({
            "name": f"Himoyalangan fayl {index + 1:03d}",
            "path": "Himoyalangan manzil",
            "size": safe_count(item.get("size")),
            "sha256": "Maxfiy",
            "status": status if status in safe_statuses else "PENDING",
            "modified_at": safe_timestamp(item.get("modified_at")),
        })

    events = []
    raw_events = raw.get("events", [])
    for item in raw_events[:100] if isinstance(raw_events, list) else []:
        if not isinstance(item, dict):
            continue
        raw_type = str(item.get("event_type") or item.get("type") or item.get("event") or "HODISA")
        event_type = re.sub(r"[^A-Za-z0-9_]", "", raw_type).upper()[:48] or "HODISA"
        if event_type not in safe_event_types:
            event_type = "HODISA"
        risk = str(item.get("severity") or item.get("risk") or "UNKNOWN").strip().upper()
        risk = risk if risk in safe_risks else "UNKNOWN"
        events.append({
            "timestamp": safe_timestamp(item.get("timestamp") or item.get("time")),
            "title": event_type,
            "type": event_type,
            "event": event_type,
            "object": "Himoyalangan obyekt",
            "path": "Himoyalangan manzil",
            "detail": "Tafsilotlar maxfiy",
            "severity": risk,
            "risk": risk,
        })

    sources = []
    raw_sources = raw_monitoring.get("sources", [])
    for index, item in enumerate(raw_sources[:100] if isinstance(raw_sources, list) else []):
        if not isinstance(item, dict):
            continue
        sources.append({
            "name": f"Kuzatuv manbasi {index + 1:03d}",
            "path": "Himoyalangan jild",
            "type": str(item.get("type") or "Fayl").strip().upper()
            if str(item.get("type") or "FAYL").strip().upper() in {"FILE", "DIRECTORY", "FOLDER"}
            else "MANBA",
            "status": str(item.get("status") or "active").strip().lower()
            if str(item.get("status") or "active").strip().lower() in {"active", "inactive", "error", "pending"}
            else "unknown",
            "added_at": safe_timestamp(item.get("added_at")),
        })

    received_at = raw.get("received_at")
    try:
        age = time.time() - float(received_at) if received_at is not None else float("inf")
    except (TypeError, ValueError, OverflowError):
        age = float("inf")
    connected = 0 <= age < 45
    try:
        last_seen = datetime.fromtimestamp(float(received_at), timezone.utc).isoformat() if received_at is not None else ""
    except (TypeError, ValueError, OverflowError, OSError):
        last_seen = ""

    return {
        "connected": connected,
        "agent_status": "Windows agent ulangan" if connected else "Windows agent ulanmagan",
        "host": "Windows qurilma",
        "agent_id": "Maxfiy",
        "platform": "Windows",
        "version": str(raw.get("version") or "")[:32]
        if re.fullmatch(r"\\d+(?:\\.\\d+){1,3}", str(raw.get("version") or ""))
        else "—",
        "last_seen": last_seen,
        "metrics": {
            key: safe_count(raw_metrics.get(key))
            for key in ("files_count", "events_count", "scans_count", "backups_count")
        },
        "integrity": {
            "safe_count": safe_count(raw_integrity.get("safe_count")),
            "changed_count": safe_count(raw_integrity.get("changed_count")),
            "last_scan": safe_timestamp(raw_integrity.get("last_scan")),
        },
        "monitoring": {
            "active": bool(raw_monitoring.get("active")),
            "folder": "Himoyalangan jild" if raw_monitoring.get("folder") else "—",
            "sources_count": safe_count(raw_monitoring.get("sources_count")),
            "sources": sources,
        },
        "files": files,
        "events": events,
    }


@app.get("/api/state")
@_login_required
def api_state():
    return jsonify(_public_state())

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
    return jsonify({"connected": _agent_online()})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")))
