"""Privacy-minimized HTTPS heartbeat from the Windows desktop agent."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fim_app.background import background_worker_status
from fim_app.config.settings import APP_VERSION


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class WebAgentReporter:
    """Sends aggregate health and redacted inventory; never uploads file contents or SHA-256 hashes."""

    def __init__(self, database, *, interval_seconds: int = 60, monitor_active_provider=None):
        self.database = database
        self.monitor_active_provider = monitor_active_provider
        self.interval_seconds = max(30, min(int(interval_seconds), 180))
        raw_url = os.environ.get("INTEGRIX_WEB_API_URL", "https://integrix-pi.vercel.app").strip()
        token = os.environ.get("INTEGRIX_AGENT_TOKEN", "").strip()
        parsed = urllib.parse.urlsplit(raw_url)
        if (
            parsed.scheme.lower() != "https" or not parsed.hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment
        ):
            raise ValueError("INTEGRIX web API manzili faqat xavfsiz HTTPS bo‘lishi kerak")
        if token and (len(token) < 32 or not token.isascii() or not token.isprintable() or any(ch.isspace() for ch in token)):
            raise ValueError("INTEGRIX agent tokeni kamida 32 ta bosma ASCII belgidan iborat bo‘lishi kerak")
        self.endpoint = urllib.parse.urlunsplit(parsed).rstrip("/") + "/api/agent/report"
        self.token = token
        self.enabled = bool(token)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._opener = urllib.request.build_opener(_NoRedirect())
        self.last_error: str | None = None
        self.last_success: str | None = None

    def _snapshot(self) -> dict[str, Any]:
        try:
            baseline = self.database.get_all_baseline()
        except Exception:
            baseline = []
        try:
            events = self.database.get_events(limit=100)
        except Exception:
            events = []
        try:
            baseline_ok = bool(self.database.verify_baseline_integrity())
        except Exception:
            baseline_ok = False
        try:
            journal_ok = bool(self.database.verify_event_integrity())
        except Exception:
            journal_ok = False
        try:
            root = self.database.get_baseline_root() or ""
        except Exception:
            root = ""
        try:
            worker_active, _worker_pid = background_worker_status()
        except Exception:
            worker_active = False
        try:
            local_monitor_active = bool(self.monitor_active_provider()) if self.monitor_active_provider else False
        except Exception:
            local_monitor_active = False

        changed_types = {
            "FILE_INTEGRITY_MISMATCH", "FILE_MODIFIED", "FILE_DELETED",
            "FILE_MOVED", "DATABASE_TAMPERED", "RANSOMWARE_ALERT",
            "RANSOMWARE_SUSPECTED", "JOURNAL_INTEGRITY_ERROR",
        }
        changed_count = sum(
            1 for event in events
            if str(event.get("event_type") or "").upper() in changed_types
        )
        scan_events = [
            event for event in events
            if str(event.get("event_type") or "").upper() == "FULL_SCAN_COMPLETED"
        ]
        last_scan = scan_events[0].get("created_at") if scan_events else None

        safe_files = []
        for row in baseline[:500]:
            raw_path = str(row.get("path") or "")
            if not raw_path:
                continue
            fingerprint = hashlib.sha256(raw_path.encode("utf-8", "replace")).hexdigest()
            try:
                file_size = max(0, int(row.get("size") or 0))
            except (TypeError, ValueError, OverflowError):
                file_size = 0
            safe_files.append({
                "file_fingerprint": fingerprint,
                "size": file_size,
                "status": "PENDING",
                "modified_at": row.get("updated_at"),
            })

        safe_events = []
        for row in events[:100]:
            safe_events.append({
                "id": row.get("id"),
                "event_type": str(row.get("event_type") or "UNKNOWN")[:48],
                "timestamp": row.get("created_at"),
                "severity": "UNKNOWN",
            })

        try:
            event_count = self.database.count_events()
        except Exception:
            event_count = len(events)

        return {
            "host": "Windows qurilma",
            "platform": "Windows",
            "version": str(APP_VERSION),
            "metrics": {
                "files_count": len(baseline),
                "events_count": event_count,
                "scans_count": len(scan_events),
                "backups_count": sum(1 for event in events if str(event.get("event_type") or "").upper() == "BACKUP_CREATED"),
                "risks_count": changed_count,
            },
            "monitoring": {
                "active": bool(worker_active or local_monitor_active),
                "folder": bool(root),
                "sources_count": 1 if root else 0,
                "sources": ([{"type": "DIRECTORY", "status": "active"}] if root else []),
            },
            "integrity": {
                "verified": bool(baseline_ok and journal_ok),
                "safe_count": len(baseline) if baseline_ok else 0,
                "changed_count": changed_count,
                "last_scan": last_scan,
            },
            "files": safe_files,
            "events": safe_events,
            "reported_at": datetime.now(timezone.utc).isoformat(),
        }

    def send_once(self) -> bool:
        if not self.enabled:
            return False
        payload = json.dumps(self._snapshot(), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(payload) > 900_000:
            self.last_error = "Hisobot hajmi xavfsizlik chegarasidan katta"
            return False
        req = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={
                "Authorization": "Bearer " + self.token,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=7) as response:
                if response.status not in (200, 202):
                    self.last_error = f"Server javobi: {response.status}"
                    return False
                response.read(4096)
            self.last_success = datetime.now(timezone.utc).isoformat()
            self.last_error = None
            return True
        except urllib.error.HTTPError as exc:
            self.last_error = f"Server xatosi: {exc.code}"
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            self.last_error = type(exc).__name__
        return False

    def _run(self) -> None:
        while not self._stop.is_set():
            self.send_once()
            self._stop.wait(self.interval_seconds)

    def start(self) -> bool:
        if not self.enabled:
            return False
        if self._thread and self._thread.is_alive():
            return True
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="INTEGRIX-Web-Agent", daemon=True
        )
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
