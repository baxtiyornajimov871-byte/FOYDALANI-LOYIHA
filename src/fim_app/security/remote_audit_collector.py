"""TLS HTTPS collector for authenticated, idempotent FIM audit batches."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import ssl
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from fim_app.core.hash_engine import has_reparse_component
from fim_app.security.baseline import _restrict_acl, _restrict_directory_acl


_HEX_256 = re.compile(r"^[0-9a-f]{64}$")
_EVENT_KEYS = {
    "id", "event_type", "path", "old_sha256", "new_sha256",
    "details", "created_at", "previous_hmac", "event_hmac",
}


class RemoteAuditCollector:
    """Validates sender authentication and stores immutable, idempotent event IDs.

    The first received batch establishes a per-device checkpoint. Every later
    new event must continue the previously stored HMAC chain. The collector
    cannot independently verify the sender's DPAPI-backed local HMAC key; it
    verifies the shared-token signature over the complete HTTPS request body.
    """

    def __init__(self, database_path: str | Path, token: str, *, max_body_bytes: int = 1024 * 1024) -> None:
        if len(token) < 32 or not token.isascii() or not token.isprintable() or any(ch.isspace() for ch in token):
            raise ValueError("Collector token must contain at least 32 printable ASCII characters")
        self.database_path = Path(database_path)
        self.token = token.encode("ascii")
        self.max_body_bytes = min(1024 * 1024, max(1024, int(max_body_bytes)))
        if has_reparse_component(self.database_path.parent):
            raise PermissionError("Collector database directory cannot contain symlinks or reparse points")
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(self.database_path.parent) or has_reparse_component(self.database_path):
            raise PermissionError("Collector database path cannot contain symlinks or reparse points")
        if os.name == "nt":
            _restrict_directory_acl(self.database_path.parent)
        else:
            try:
                os.chmod(self.database_path.parent, 0o700)
            except OSError:
                pass
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        protected = (
            self.database_path,
            Path(str(self.database_path) + "-wal"),
            Path(str(self.database_path) + "-shm"),
            Path(str(self.database_path) + "-journal"),
        )
        if any(has_reparse_component(path) for path in protected):
            raise PermissionError("Collector SQLite file or sidecar cannot be a symlink/reparse point")
        connection = sqlite3.connect(self.database_path, timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout=15000")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("""
                CREATE TABLE IF NOT EXISTS remote_events (
                    device TEXT NOT NULL,
                    event_id INTEGER NOT NULL,
                    event_hmac TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    PRIMARY KEY(device, event_id)
                )
            """)
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_remote_events_received ON remote_events(received_at)"
            )
        if os.name == "nt":
            _restrict_acl(self.database_path)
        else:
            try:
                os.chmod(self.database_path, 0o600)
            except OSError:
                pass

    @staticmethod
    def _validate_event(event: Any) -> dict[str, Any]:
        if not isinstance(event, dict) or set(event) != _EVENT_KEYS:
            raise ValueError("Event object does not match fim.remote-audit.v1 schema")
        event_id = event["id"]
        if type(event_id) is not int or event_id < 1:
            raise ValueError("Event ID must be a positive integer")
        for field, maximum in (("event_type", 64), ("path", 32768), ("created_at", 64)):
            value = event[field]
            if not isinstance(value, str) or not value or len(value) > maximum or any(ord(ch) < 32 for ch in value):
                raise ValueError(f"Invalid {field} field")
        details = event["details"]
        if details is not None and (not isinstance(details, str) or len(details) > 16384):
            raise ValueError("Invalid details field")
        for field in ("old_sha256", "new_sha256"):
            value = event[field]
            if value is not None and (not isinstance(value, str) or not _HEX_256.fullmatch(value)):
                raise ValueError(f"Invalid {field} digest")
        for field in ("previous_hmac", "event_hmac"):
            value = event[field]
            if not isinstance(value, str):
                raise ValueError(f"Invalid {field} field")
            if field == "previous_hmac" and value == "GENESIS":
                continue
            if not _HEX_256.fullmatch(value):
                raise ValueError(f"Invalid {field} digest")
        return event

    def accept_batch(self, body: bytes, bearer_token: str, signature_header: str) -> dict[str, int]:
        """Authenticate, validate, and durably store one batch transactionally."""
        if not isinstance(body, bytes) or not body or len(body) > self.max_body_bytes:
            raise ValueError("Request body is empty or exceeds the configured limit")
        supplied_token = str(bearer_token).encode("utf-8")
        if not hmac.compare_digest(supplied_token, self.token):
            raise PermissionError("Bearer token is invalid")
        if not isinstance(signature_header, str) or not signature_header.startswith("sha256="):
            raise PermissionError("X-FIM-Signature header is missing or malformed")
        supplied_signature = signature_header[7:]
        expected_signature = hmac.new(self.token, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(supplied_signature, expected_signature):
            raise PermissionError("Request body HMAC signature is invalid")

        def reject_duplicate_keys(pairs):
            document_part = {}
            for key, value in pairs:
                if key in document_part:
                    raise ValueError("Duplicate JSON object key")
                document_part[key] = value
            return document_part

        try:
            document = json.loads(body.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Request body must be valid UTF-8 JSON") from exc
        if not isinstance(document, dict) or set(document) != {
            "schema", "device", "first_event_id", "last_event_id", "events"
        }:
            raise ValueError("Batch envelope does not match fim.remote-audit.v1 schema")
        if document["schema"] != "fim.remote-audit.v1":
            raise ValueError("Unsupported remote audit schema")
        device = document["device"]
        if (
            not isinstance(device, str) or not device or len(device) > 128
            or any(ord(ch) < 32 for ch in device)
        ):
            raise ValueError("Invalid device identifier")
        events_raw = document["events"]
        if not isinstance(events_raw, list) or not 1 <= len(events_raw) <= 100:
            raise ValueError("Batch must contain between 1 and 100 events")
        events = [self._validate_event(item) for item in events_raw]
        ids = [item["id"] for item in events]
        if ids != sorted(set(ids)):
            raise ValueError("Event IDs must be strictly increasing and unique")
        if type(document["first_event_id"]) is not int or document["first_event_id"] != ids[0]:
            raise ValueError("first_event_id does not match the first event")
        if type(document["last_event_id"]) is not int or document["last_event_id"] != ids[-1]:
            raise ValueError("last_event_id does not match the final event")
        for previous, current in zip(events, events[1:]):
            if current["previous_hmac"] != previous["event_hmac"]:
                raise ValueError("Event HMAC chain is discontinuous inside the batch")

        canonical = [
            json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            for event in events
        ]
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            head = connection.execute(
                "SELECT event_id, event_hmac FROM remote_events WHERE device=? ORDER BY event_id DESC LIMIT 1",
                (device,),
            ).fetchone()
            head_id = int(head["event_id"]) if head else 0
            head_hmac = str(head["event_hmac"]) if head else None

            for event, event_json in zip(events, canonical):
                event_id = event["id"]
                existing = connection.execute(
                    "SELECT event_hmac, event_json FROM remote_events WHERE device=? AND event_id=?",
                    (device, event_id),
                ).fetchone()
                if existing:
                    if existing["event_hmac"] != event["event_hmac"] or existing["event_json"] != event_json:
                        raise PermissionError("A previously received event ID was replayed with different content")
                    continue
                if event_id <= head_id:
                    raise PermissionError("An unknown historical event ID is older than the stored collector head")
                if head_hmac is not None and event["previous_hmac"] != head_hmac:
                    raise PermissionError("New event does not continue the stored collector HMAC chain")
                connection.execute(
                    "INSERT INTO remote_events(device,event_id,event_hmac,event_json,received_at) VALUES(?,?,?,?,?)",
                    (device, event_id, event["event_hmac"], event_json, now),
                )
                head_id, head_hmac = event_id, event["event_hmac"]

        return {"accepted_through": ids[-1]}

    def count_events(self, device: str | None = None) -> int:
        with self._connection() as connection:
            if device is None:
                row = connection.execute("SELECT COUNT(*) AS total FROM remote_events").fetchone()
            else:
                row = connection.execute(
                    "SELECT COUNT(*) AS total FROM remote_events WHERE device=?", (device,)
                ).fetchone()
            return int(row["total"])


def create_tls_collector_server(
    collector: RemoteAuditCollector,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    certificate: str | Path,
    private_key: str | Path,
    endpoint_path: str = "/api/audit",
) -> ThreadingHTTPServer:
    """Create a TLS 1.2+ HTTPS receiver; caller controls server lifetime."""
    if not endpoint_path.startswith("/") or "?" in endpoint_path or "#" in endpoint_path:
        raise ValueError("Collector endpoint path must be an absolute URL path")

    class Handler(BaseHTTPRequestHandler):
        server_version = "FIMRemoteAudit/1"
        sys_version = ""

        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(10.0)

        def log_message(self, _format: str, *_args: Any) -> None:
            # Do not log Authorization or other request metadata by default.
            return

        def _reply(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:
            if self.path != endpoint_path:
                self._reply(404, {"error": "not_found"})
                return
            if self.headers.get_content_type() != "application/json":
                self._reply(415, {"error": "application_json_required"})
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._reply(411, {"error": "content_length_required"})
                return
            if length < 1 or length > collector.max_body_bytes:
                self._reply(413, {"error": "body_too_large_or_empty"})
                return
            body = self.rfile.read(length)
            if len(body) != length:
                self._reply(400, {"error": "incomplete_body"})
                return
            authorization = self.headers.get("Authorization", "")
            token = authorization[7:] if authorization.startswith("Bearer ") else ""
            signature = self.headers.get("X-FIM-Signature", "")
            try:
                result = collector.accept_batch(body, token, signature)
            except PermissionError:
                self._reply(401, {"error": "authentication_or_integrity_failed"})
            except (ValueError, TypeError):
                self._reply(400, {"error": "invalid_batch"})
            except sqlite3.Error:
                self._reply(503, {"error": "storage_unavailable"})
            else:
                self._reply(200, result)

    server = ThreadingHTTPServer((host, int(port)), Handler)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=str(certificate), keyfile=str(private_key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def create_collector_from_environment() -> ThreadingHTTPServer:
    """Build a TLS receiver from FIM_REMOTE_COLLECTOR_* environment variables."""
    token = os.environ.get("FIM_REMOTE_COLLECTOR_TOKEN", "")
    certificate = os.environ.get("FIM_REMOTE_COLLECTOR_CERT", "")
    private_key = os.environ.get("FIM_REMOTE_COLLECTOR_KEY", "")
    if not token or not certificate or not private_key:
        raise ValueError(
            "FIM_REMOTE_COLLECTOR_TOKEN, FIM_REMOTE_COLLECTOR_CERT and FIM_REMOTE_COLLECTOR_KEY are required"
        )
    database = os.environ.get(
        "FIM_REMOTE_COLLECTOR_DB",
        str(Path.home() / ".fim-collector" / "remote-audit.sqlite3"),
    )
    host = os.environ.get("FIM_REMOTE_COLLECTOR_BIND", "127.0.0.1")
    port = int(os.environ.get("FIM_REMOTE_COLLECTOR_PORT", "8765"))
    endpoint = os.environ.get("FIM_REMOTE_COLLECTOR_PATH", "/api/audit")
    collector = RemoteAuditCollector(database, token)
    return create_tls_collector_server(
        collector, host=host, port=port, certificate=certificate,
        private_key=private_key, endpoint_path=endpoint,
    )


def main() -> None:
    """Run the standalone TLS collector until the service is stopped."""
    server = create_collector_from_environment()
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
