"""Server-side Supabase persistence for INTEGRIX web and Windows-agent bridge."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any


class StoreUnavailable(RuntimeError):
    pass


class SupabaseStore:
    """Minimal PostgREST client. The privileged key is server-only and never returned."""

    EVENT_TYPES = {
        "CREATED", "MODIFIED", "DELETED", "MOVED", "FILE_CREATED",
        "FILE_MODIFIED", "FILE_DELETED", "FILE_MOVED", "DIRECTORY_CREATED",
        "DIRECTORY_DELETED", "DIRECTORY_MOVED", "FILE_INTEGRITY_MISMATCH",
        "RANSOMWARE_ALERT", "RANSOMWARE_SUSPECTED", "SECURITY_ERROR",
        "JOURNAL_INTEGRITY_ERROR", "JOURNAL_WRITE_ERROR", "FULL_SCAN_COMPLETED",
        "MONITOR_STARTED", "MONITOR_STOPPED", "ROOT_UNAVAILABLE",
        "BASELINE_CREATED", "DATABASE_TAMPERED", "BACKUP_CREATED",
        "BACKUP_VERIFIED", "BACKUP_RESTORED", "REPORT_EXPORTED",
    }
    SEVERITIES = {"KRITIK", "JIDDIY", "YUQORI", "O'RTA", "O‘RTA", "PAST", "UNKNOWN"}
    COMMANDS = {
        "refresh_state", "start_monitoring", "stop_monitoring", "create_baseline",
        "verify_integrity", "create_backup", "verify_backup", "restore_backup",
        "export_report", "add_watch_path", "remove_watch_path", "set_autostart",
        "get_worker_log",
    }

    def __init__(self, url: str, publishable_key: str, secret_key: str, timeout: float = 8.0):
        self.url = url.rstrip("/")
        self.publishable_key = publishable_key
        self.secret_key = secret_key
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.url.startswith("https://") and self.publishable_key and self.secret_key)

    def _request(self, table: str, *, method: str = "GET", query: dict[str, str] | None = None,
                 payload: Any = None, prefer: str | None = None) -> Any:
        if not self.configured:
            raise StoreUnavailable("Supabase server secret is not configured")
        suffix = "?" + urllib.parse.urlencode(query or {}) if query else ""
        url = f"{self.url}/rest/v1/{table}{suffix}"
        body = None if payload is None else json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
        headers = {
            "apikey": self.secret_key,
            "Authorization": "Bearer " + self.secret_key,
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        if prefer:
            headers["Prefer"] = prefer
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                raw = response.read(2_000_001)
                if len(raw) > 2_000_000:
                    raise StoreUnavailable("Supabase response exceeded the safety limit")
                if not raw:
                    return None
                return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read(2048).decode("utf-8", "replace")
            raise StoreUnavailable(f"Supabase request failed ({exc.code}): {detail[:500]}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise StoreUnavailable("Supabase could not be reached") from exc

    @staticmethod
    def _safe_count(value: Any) -> int:
        try:
            return max(0, min(int(value), 2_000_000_000))
        except (TypeError, ValueError, OverflowError):
            return 0

    @staticmethod
    def _safe_time(value: Any) -> str | None:
        if not isinstance(value, str) or len(value) > 48:
            return None
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
            return value
        except ValueError:
            return None

    @staticmethod
    def _stable_event_key(item: dict[str, Any]) -> str:
        stable = {
            "id": item.get("id"),
            "event_type": item.get("event_type") or item.get("type") or item.get("event"),
            "timestamp": item.get("timestamp") or item.get("time") or item.get("created_at"),
            "path": item.get("path"),
            "old_sha256": item.get("old_sha256"),
            "new_sha256": item.get("new_sha256"),
        }
        raw = json.dumps(stable, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def _agent_for_token(self, token: str) -> dict[str, Any] | None:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        rows = self._request("integrix_agents", query={
            "select": "id,device_id,display_name,platform,app_version,status,last_seen_at",
            "agent_token_hash": "eq." + digest,
            "limit": "1",
        })
        return rows[0] if rows else None

    def ingest_report(self, token: str, payload: dict[str, Any]) -> dict[str, Any]:
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        host = str(payload.get("host") or "Windows qurilma")[:120]
        platform = str(payload.get("platform") or "Windows")[:40]
        version = str(payload.get("version") or "")[:32]
        rows = self._request(
            "integrix_agents",
            method="POST",
            query={"on_conflict": "agent_token_hash"},
            payload={
                "agent_token_hash": digest,
                "display_name": host,
                "platform": platform,
                "app_version": version,
                "status": "online",
                "last_seen_at": datetime.now(timezone.utc).isoformat(),
            },
            prefer="resolution=merge-duplicates,return=representation",
        )
        if not rows:
            raise StoreUnavailable("Agent identity could not be persisted")
        agent_id = rows[0]["id"]

        metrics = payload.get("metrics") if isinstance(payload.get("metrics"), dict) else {}
        monitoring = payload.get("monitoring") if isinstance(payload.get("monitoring"), dict) else {}
        integrity = payload.get("integrity") if isinstance(payload.get("integrity"), dict) else {}
        safe_metrics = {
            key: self._safe_count(metrics.get(key))
            for key in ("files_count", "events_count", "scans_count", "backups_count", "risks_count")
        }
        mode = str(monitoring.get("mode") or "off").lower()
        if mode not in {"off", "local", "background"}:
            mode = "off"
        safe_monitoring = {
            "active": bool(monitoring.get("active")),
            "mode": mode,
            "sources_count": self._safe_count(monitoring.get("sources_count")),
            "folder_present": bool(monitoring.get("folder")),
            "sources": [],
        }
        sources = monitoring.get("sources")
        if isinstance(sources, list):
            for item in sources[:100]:
                if not isinstance(item, dict):
                    continue
                typ = str(item.get("type") or "FILE").upper()
                status = str(item.get("status") or "pending").lower()
                safe_monitoring["sources"].append({
                    "type": typ if typ in {"FILE", "DIRECTORY", "FOLDER"} else "FILE",
                    "status": status if status in {"active", "inactive", "error", "pending"} else "pending",
                })
        safe_integrity = {
            "safe_count": self._safe_count(integrity.get("safe_count")),
            "changed_count": self._safe_count(integrity.get("changed_count")),
            "verified": integrity.get("verified") if isinstance(integrity.get("verified"), bool) else None,
            "last_scan": self._safe_time(integrity.get("last_scan")),
        }
        self._request("integrix_agent_reports", method="POST", payload={
            "agent_id": agent_id,
            "metrics": safe_metrics,
            "monitoring": safe_monitoring,
            "integrity": safe_integrity,
            "payload_version": "1",
        }, prefer="return=minimal")

        events = payload.get("events") if isinstance(payload.get("events"), list) else []
        event_rows = []
        for item in events[:100]:
            if not isinstance(item, dict):
                continue
            raw_type = str(item.get("event_type") or item.get("type") or item.get("event") or "UNKNOWN")
            event_type = re.sub(r"[^A-Za-z0-9_]", "", raw_type).upper()[:48]
            if event_type not in self.EVENT_TYPES:
                event_type = "UNKNOWN"
            severity = str(item.get("severity") or item.get("risk") or "UNKNOWN").upper()
            if severity not in self.SEVERITIES:
                severity = "UNKNOWN"
            occurred = self._safe_time(item.get("timestamp") or item.get("time") or item.get("created_at"))
            event_rows.append({
                "agent_id": agent_id,
                "event_key": self._stable_event_key(item),
                "event_type": event_type,
                "severity": severity,
                "occurred_at": occurred,
                "object_label": "Himoyalangan obyekt",
                "safe_detail": "Tafsilotlar mahalliy Windows ilovasida saqlanadi",
                "metadata": {},
            })
        if event_rows:
            self._request("integrix_agent_events", method="POST",
                query={"on_conflict": "agent_id,event_key"},
                payload=event_rows,
                prefer="resolution=ignore-duplicates,return=minimal")

        files = payload.get("files") if isinstance(payload.get("files"), list) else []
        file_rows = []
        for item in files[:500]:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path") or item.get("name") or "")
            fingerprint = str(item.get("file_fingerprint") or "").lower()
            if not fingerprint and path:
                fingerprint = hashlib.sha256(path.encode("utf-8", "replace")).hexdigest()
            if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
                continue
            status = str(item.get("status") or "PENDING").upper()
            if status not in {"SAFE", "OK", "NORMAL", "CHANGED", "MODIFIED", "NEW", "ADDED", "PENDING"}:
                status = "PENDING"
            file_rows.append({
                "agent_id": agent_id,
                "file_fingerprint": fingerprint,
                "display_name": "Himoyalangan fayl",
                "size_bytes": self._safe_count(item.get("size")),
                "status": status,
                "modified_at": self._safe_time(item.get("modified_at")),
                "last_seen_at": datetime.now(timezone.utc).isoformat(),
            })
        if file_rows:
            self._request("integrix_protected_files", method="POST",
                query={"on_conflict": "agent_id,file_fingerprint"},
                payload=file_rows,
                prefer="resolution=merge-duplicates,return=minimal")
        return {"accepted": True, "agent_id": agent_id}

    def public_state(self) -> dict[str, Any]:
        agents = self._request("integrix_agents", query={
            "select": "id,display_name,platform,app_version,status,last_seen_at",
            "order": "last_seen_at.desc.nullslast",
            "limit": "1",
        })
        if not agents:
            return self._empty_state()
        agent = agents[0]
        agent_id = agent["id"]
        reports = self._request("integrix_agent_reports", query={
            "select": "received_at,metrics,monitoring,integrity",
            "agent_id": "eq." + agent_id,
            "order": "received_at.desc",
            "limit": "1",
        })
        report = reports[0] if reports else {}
        metrics = report.get("metrics") if isinstance(report.get("metrics"), dict) else {}
        monitoring = report.get("monitoring") if isinstance(report.get("monitoring"), dict) else {}
        integrity = report.get("integrity") if isinstance(report.get("integrity"), dict) else {}
        events = self._request("integrix_agent_events", query={
            "select": "event_type,severity,occurred_at,object_label,safe_detail",
            "agent_id": "eq." + agent_id,
            "order": "occurred_at.desc.nullslast",
            "limit": "100",
        })
        files = self._request("integrix_protected_files", query={
            "select": "display_name,size_bytes,status,modified_at",
            "agent_id": "eq." + agent_id,
            "order": "last_seen_at.desc",
            "limit": "100",
        })
        last_seen = agent.get("last_seen_at")
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(last_seen.replace("Z", "+00:00"))).total_seconds()
        except (AttributeError, TypeError, ValueError):
            age = float("inf")
        connected = 0 <= age < 150
        return {
            "connected": connected,
            "agent_status": "Windows agent ulangan" if connected else "Windows agent ulanmagan",
            "host": "Windows qurilma",
            "agent_id": "Maxfiy",
            "platform": "Windows",
            "version": str(agent.get("app_version") or "—")[:32],
            "last_seen": last_seen or "",
            "metrics": {key: self._safe_count(metrics.get(key)) for key in
                        ("files_count", "events_count", "scans_count", "backups_count", "risks_count")},
            "integrity": {
                "safe_count": self._safe_count(integrity.get("safe_count")),
                "changed_count": self._safe_count(integrity.get("changed_count")),
                "verified": integrity.get("verified"),
                "last_scan": integrity.get("last_scan") or "—",
            },
            "monitoring": {
                "active": bool(monitoring.get("active")),
                "mode": monitoring.get("mode") or "off",
                "folder": "Himoyalangan jild" if monitoring.get("folder_present") else "—",
                "sources_count": self._safe_count(monitoring.get("sources_count")),
                "sources": monitoring.get("sources") if isinstance(monitoring.get("sources"), list) else [],
            },
            "files": [{
                "name": "Himoyalangan fayl",
                "path": "Himoyalangan manzil",
                "size": self._safe_count(f.get("size_bytes")),
                "sha256": "Maxfiy",
                "status": f.get("status") or "PENDING",
                "modified_at": f.get("modified_at") or "—",
            } for f in files],
            "events": [{
                "timestamp": e.get("occurred_at") or "—",
                "title": e.get("event_type") or "UNKNOWN",
                "type": e.get("event_type") or "UNKNOWN",
                "object": "Himoyalangan obyekt",
                "path": "Himoyalangan manzil",
                "detail": "Tafsilotlar maxfiy",
                "severity": e.get("severity") or "UNKNOWN",
                "risk": e.get("severity") or "UNKNOWN",
            } for e in events],
        }

    @staticmethod
    def _empty_state() -> dict[str, Any]:
        return {
            "connected": False, "agent_status": "Windows agent ulanmagan",
            "host": "Windows qurilma", "agent_id": "Maxfiy", "platform": "Windows",
            "version": "—", "last_seen": "",
            "metrics": {key: 0 for key in ("files_count", "events_count", "scans_count", "backups_count", "risks_count")},
            "integrity": {"safe_count": 0, "changed_count": 0, "verified": None, "last_scan": "—"},
            "monitoring": {"active": False, "mode": "off", "folder": "—", "sources_count": 0, "sources": []},
            "files": [], "events": [],
        }

    def enqueue_command(self, agent_id: str, command_type: str, payload: dict[str, Any],
                        user_id: str, idempotency_key: str) -> dict[str, Any]:
        if command_type not in self.COMMANDS:
            raise ValueError("Unsupported command type")
        rows = self._request("integrix_agent_commands", method="POST", payload={
            "agent_id": agent_id, "command_type": command_type, "payload": payload,
            "created_by": user_id, "idempotency_key": idempotency_key,
        }, prefer="return=representation")
        return rows[0] if rows else {}

    def claim_commands(self, token: str) -> list[dict[str, Any]]:
        agent = self._agent_for_token(token)
        if not agent:
            return []
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        lease_cutoff = (now_dt - __import__("datetime").timedelta(minutes=2)).isoformat()
        self._request("integrix_agent_commands", method="PATCH", query={
            "agent_id": "eq." + agent["id"], "status": "eq.claimed",
            "claimed_at": "lt." + lease_cutoff, "expires_at": "gt." + now,
        }, payload={"status": "queued", "claimed_at": None}, prefer="return=minimal")
        self._request("integrix_agent_commands", method="PATCH", query={
            "agent_id": "eq." + agent["id"], "status": "eq.queued",
            "expires_at": "lt." + now,
        }, payload={"status": "expired"}, prefer="return=minimal")
        rows = self._request("integrix_agent_commands", query={
            "select": "id,command_type,payload,created_at,expires_at",
            "agent_id": "eq." + agent["id"], "status": "eq.queued",
            "expires_at": "gt." + now, "order": "created_at.asc", "limit": "5",
        })
        claimed = []
        for row in rows:
            result = self._request("integrix_agent_commands", method="PATCH",
                query={"id": "eq." + row["id"], "status": "eq.queued", "expires_at": "gt." + now},
                payload={"status": "claimed", "claimed_at": now},
                prefer="return=representation")
            if result:
                claimed.append(row)
        return claimed

    def finish_command(self, token: str, command_id: str, result: dict[str, Any]) -> bool:
        agent = self._agent_for_token(token)
        if not agent:
            return False
        status = "failed" if result.get("success") is False else "completed"
        rows = self._request("integrix_agent_commands", method="PATCH",
            query={"id": "eq." + command_id, "agent_id": "eq." + agent["id"], "status": "eq.claimed"},
            payload={"status": status, "result": result, "error_code": str(result.get("error_code") or "")[:80],
                     "completed_at": datetime.now(timezone.utc).isoformat()},
            prefer="return=representation")
        return bool(rows)
