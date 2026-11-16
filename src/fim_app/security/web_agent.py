"""Privacy-minimized HTTPS heartbeat from the Windows desktop agent."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fim_app.background import background_worker_status, start_background_worker, stop_background_worker
from fim_app.config.settings import APP_VERSION


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class WebAgentReporter:
    """Sends aggregate health and redacted inventory; never uploads file contents or SHA-256 hashes."""

    def __init__(self, database, *, interval_seconds: int = 60, monitor_active_provider=None,
                 background_worker_owner: bool = False):
        self.database = database
        self.monitor_active_provider = monitor_active_provider
        self.background_worker_owner = bool(background_worker_owner)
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
        self._last_inventory_signature: str | None = None
        self._pending_inventory_signature: str | None = None
        self._seen_event_ids: set[str] = set()
        self._pending_event_ids: set[str] = set()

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

        inventory_rows = []
        inventory_fingerprints = []
        for row in baseline[:500]:
            raw_path = str(row.get("path") or "")
            if not raw_path:
                continue
            fingerprint = hashlib.sha256(raw_path.encode("utf-8", "replace")).hexdigest()
            inventory_fingerprints.append(fingerprint)
            try:
                file_size = max(0, int(row.get("size") or 0))
            except (TypeError, ValueError, OverflowError):
                file_size = 0
            inventory_rows.append({
                "file_fingerprint": fingerprint,
                "size": file_size,
                "status": "PENDING",
                "modified_at": row.get("updated_at"),
            })
        inventory_signature = hashlib.sha256(
            "\n".join(sorted(inventory_fingerprints)).encode("ascii")
        ).hexdigest()
        include_inventory = inventory_signature != self._last_inventory_signature
        self._pending_inventory_signature = inventory_signature if include_inventory else None
        safe_files = inventory_rows if include_inventory else []

        safe_events = []
        pending_ids = set()
        for row in events[:100]:
            event_id = str(row.get("id") or hashlib.sha256(
                json.dumps(row, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
            ).hexdigest())
            if event_id in self._seen_event_ids:
                continue
            pending_ids.add(event_id)
            safe_events.append({
                "id": event_id,
                "event_type": str(row.get("event_type") or "UNKNOWN")[:48],
                "timestamp": row.get("created_at"),
                "severity": "UNKNOWN",
            })
        self._pending_event_ids = pending_ids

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
                "mode": "local" if local_monitor_active else ("background" if worker_active else "off"),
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
            if self._pending_inventory_signature is not None:
                self._last_inventory_signature = self._pending_inventory_signature
            self._pending_inventory_signature = None
            self._seen_event_ids.update(self._pending_event_ids)
            self._pending_event_ids.clear()
            if len(self._seen_event_ids) > 5000:
                self._seen_event_ids = set(list(self._seen_event_ids)[-2000:])
            return True
        except urllib.error.HTTPError as exc:
            self.last_error = f"Server xatosi: {exc.code}"
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            self.last_error = type(exc).__name__
        return False


    def _execute_command(self, command: dict[str, Any]) -> dict[str, Any]:
        command_type = str(command.get("command_type") or "")
        if command_type == "refresh_state":
            return {"success": True, "message": "Holat yangilandi."}
        if command_type == "verify_integrity":
            baseline_ok = bool(self.database.verify_baseline_integrity())
            journal_ok = bool(self.database.verify_event_integrity())
            root = self.database.get_baseline_root()
            root_ok = bool(root and self.database.verify_baseline_root(root))
            success = baseline_ok and journal_ok and root_ok
            return {
                "success": success,
                "message": "Etalon va jurnal yaxlitligi tasdiqlandi." if success
                           else "Etalon, jurnal yoki jild bog‘lanishi tekshiruvdan o‘tmadi.",
                "error_code": "" if success else "INTEGRITY_CHECK_FAILED",
            }
        if command_type == "start_monitoring":
            try:
                if self.monitor_active_provider and self.monitor_active_provider():
                    return {"success": False, "message": "Mahalliy monitoring faol. Avval Windows oynasidagi monitoringni to‘xtating.", "error_code": "LOCAL_MONITOR_ACTIVE"}
                root = self.database.get_baseline_root()
                if not root:
                    return {"success": False, "message": "Etalon jildi topilmadi.", "error_code": "BASELINE_NOT_FOUND"}
                if not self.database.verify_event_integrity():
                    return {"success": False, "message": "Audit jurnali yaxlitligi tasdiqlanmadi.", "error_code": "JOURNAL_INTEGRITY_FAILED"}
                ok, message = start_background_worker(root)
                if ok:
                    for _ in range(10):
                        time.sleep(0.25)
                        active, _pid = background_worker_status()
                        if active:
                            break
                    if not active:
                        return {"success": False, "message": "Fon jarayoni ishga tushmadi. Windows ilovasidagi holat jurnalini tekshiring.", "error_code": "MONITOR_START_TIMEOUT"}
                return {"success": bool(ok), "message": str(message)[:500],
                        "error_code": "" if ok else "MONITOR_START_FAILED"}
            except Exception as exc:
                return {"success": False, "message": str(exc)[:500], "error_code": "MONITOR_START_ERROR"}
        if command_type == "stop_monitoring":
            try:
                active, _pid = background_worker_status()
                if not active:
                    return {"success": False, "message": "Fon monitoringi faol emas.", "error_code": "MONITOR_NOT_ACTIVE"}
                ok, message = stop_background_worker()
                return {"success": bool(ok), "message": str(message)[:500],
                        "error_code": "" if ok else "MONITOR_STOP_FAILED"}
            except Exception as exc:
                return {"success": False, "message": str(exc)[:500], "error_code": "MONITOR_STOP_ERROR"}
        return {
            "success": False,
            "message": "Bu masofaviy amal hali Windows agentida yoqilmagan.",
            "error_code": "COMMAND_NOT_SUPPORTED",
        }

    def poll_commands(self) -> bool:
        if not self.enabled:
            return False
        url = self.endpoint.rsplit("/api/agent/report", 1)[0] + "/api/agent/commands"
        req = urllib.request.Request(
            url,
            headers={"Authorization": "Bearer " + self.token, "Accept": "application/json"},
            method="GET",
        )
        try:
            with self._opener.open(req, timeout=7) as response:
                raw = response.read(64_001)
            if len(raw) > 64_000:
                return False
            data = json.loads(raw.decode("utf-8"))
            commands = data.get("commands", []) if isinstance(data, dict) else []
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError, ValueError):
            return False
        handled = False
        for command in commands[:5]:
            if not isinstance(command, dict) or not command.get("id"):
                continue
            handled = True
            try:
                result = self._execute_command(command)
            except Exception:
                result = {"success": False, "message": "Windows agent amalni bajara olmadi.", "error_code": "AGENT_COMMAND_ERROR"}
            command_id = urllib.parse.quote(str(command["id"]), safe="")
            result_url = url.rsplit("/api/agent/commands", 1)[0] + "/api/agent/commands/" + command_id + "/result"
            body = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            result_req = urllib.request.Request(
                result_url,
                data=body,
                headers={
                    "Authorization": "Bearer " + self.token,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                method="POST",
            )
            try:
                with self._opener.open(result_req, timeout=7) as response:
                    response.read(4096)
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError):
                continue
        return handled

    def _run(self) -> None:
        last_report = 0.0
        while not self._stop.is_set():
            if not self.background_worker_owner:
                try:
                    worker_active, _worker_pid = background_worker_status()
                except Exception:
                    worker_active = False
                if worker_active:
                    self._stop.wait(15.0)
                    continue
            now = time.monotonic()
            if now - last_report >= self.interval_seconds:
                self.send_once()
                last_report = now
            if self.last_success and self.poll_commands():
                self.send_once()
            self._stop.wait(15.0)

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

    def stop(self, *, wait_timeout: float = 2.0) -> bool:
        """To‘xtashni so‘raydi; oqim tirik bo‘lsa, uni yashirmaydi."""
        self._stop.set()
        thread = self._thread
        if thread is None:
            return True
        if thread is not threading.current_thread() and thread.is_alive():
            thread.join(timeout=max(0.0, float(wait_timeout)))
        if thread.is_alive():
            return False
        self._thread = None
        return True
