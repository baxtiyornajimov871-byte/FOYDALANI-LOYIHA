"""TLS HTTPS collector for authenticated, idempotent FIM audit batches."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import ssl
import threading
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
        self.database_path = Path(database_path).expanduser()
        if not self.database_path.is_absolute():
            raise ValueError("Collector database path must be absolute")
        self.key_path = Path(str(self.database_path) + ".hmac.key")
        self.token = token.encode("ascii")
        if type(max_body_bytes) is not int or not 1024 <= max_body_bytes <= 1024 * 1024:
            raise ValueError("Collector max_body_bytes must be an integer between 1 KiB and 1 MiB")
        self.max_body_bytes = max_body_bytes
        parent = self.database_path.parent
        if has_reparse_component(parent):
            raise PermissionError("Collector database directory cannot contain symlinks or reparse points")
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if any(has_reparse_component(path) for path in (parent, self.database_path, self.key_path)):
            raise PermissionError("Collector database and integrity-key paths cannot contain symlinks or reparse points")
        for protected_file in (self.database_path, self.key_path):
            if protected_file.exists() and not protected_file.is_file():
                raise PermissionError(f"Collector protected path must be a regular file: {protected_file}")
        for sidecar in (
            Path(str(self.database_path) + "-wal"),
            Path(str(self.database_path) + "-shm"),
            Path(str(self.database_path) + "-journal"),
        ):
            if has_reparse_component(sidecar):
                raise PermissionError(f"Collector SQLite sidecar cannot be a symlink or reparse point: {sidecar}")
            if sidecar.exists() and not sidecar.is_file():
                raise PermissionError(f"Collector SQLite sidecar must be a regular file: {sidecar}")
        if parent == Path(parent.anchor) or parent.is_mount():
            raise PermissionError("Collector storage must use a dedicated private directory, not a filesystem root or mount root")
        allowed_names = {
            self.database_path.name,
            self.key_path.name,
            self.database_path.name + "-wal",
            self.database_path.name + "-shm",
            self.database_path.name + "-journal",
        }
        unexpected = [entry.name for entry in parent.iterdir() if entry.name not in allowed_names]
        if unexpected:
            raise PermissionError(
                "Collector storage directory is not dedicated; move unrelated files elsewhere: "
                + ", ".join(sorted(unexpected)[:8])
            )
        if os.name == "nt":
            _restrict_directory_acl(parent)
        else:
            try:
                directory_stat = parent.stat()
                if hasattr(os, "getuid") and directory_stat.st_uid != os.getuid():
                    raise PermissionError("Collector storage directory must be owned by the service user")
                os.chmod(parent, 0o700)
            except OSError as exc:
                raise PermissionError("Collector data directory permissions could not be restricted to 0700") from exc
        self._integrity_key = self._load_or_create_integrity_key()
        self._initialize()

    def _load_or_create_integrity_key(self) -> bytes:
        if has_reparse_component(self.key_path):
            raise PermissionError("Collector integrity key cannot be a symlink or reparse point")
        try:
            key_stat = self.key_path.stat()
            if not stat.S_ISREG(key_stat.st_mode) or key_stat.st_size != 32:
                raise PermissionError("Collector integrity key must be a regular 32-byte file")
            key = self.key_path.read_bytes()
        except FileNotFoundError:
            if self.database_path.exists() and self.database_path.stat().st_size > 0:
                raise PermissionError("Collector integrity key is missing; refusing to create a replacement for existing audit history")
            key = secrets.token_bytes(32)
            try:
                fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                return self._load_or_create_integrity_key()
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(key)
                    stream.flush()
                    os.fsync(stream.fileno())
                if os.name == "nt":
                    _restrict_acl(self.key_path)
                else:
                    os.chmod(self.key_path, 0o600)
            except Exception:
                self.key_path.unlink(missing_ok=True)
                raise
            return key
        if len(key) != 32:
            raise PermissionError("Collector integrity key must be exactly 32 bytes")
        if os.name == "nt":
            _restrict_acl(self.key_path)
        else:
            os.chmod(self.key_path, 0o600)
        return key

    def _collector_hmac(self, device: str, event_id: int, event_json: str, previous: str) -> str:
        payload = json.dumps(
            {"device": device, "event_id": event_id, "event_json": event_json, "previous": previous},
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._integrity_key, b"FIM-COLLECTOR-LOG-v1\\0" + payload, hashlib.sha256).hexdigest()

    def _head_hmac(self, device: str, event_id: int, event_hmac: str, collector_hmac: str) -> str:
        payload = json.dumps(
            {
                "device": device,
                "event_id": event_id,
                "event_hmac": event_hmac,
                "collector_hmac": collector_hmac,
            },
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(
            self._integrity_key, b"FIM-COLLECTOR-HEAD-v1\\0" + payload, hashlib.sha256
        ).hexdigest()

    def _verify_device_chain(self, connection: sqlite3.Connection, device: str) -> tuple[int, str | None, str | None]:
        rows = connection.execute(
            "SELECT event_id,event_hmac,event_json,collector_previous_hmac,collector_hmac "
            "FROM remote_events WHERE device=? ORDER BY event_id",
            (device,),
        ).fetchall()
        previous_collector_hmac = "GENESIS"
        previous_event_id = 0
        previous_sender_hmac: str | None = None
        for row in rows:
            event_id = int(row["event_id"])
            if event_id <= previous_event_id or row["collector_previous_hmac"] != previous_collector_hmac:
                raise PermissionError("Collector audit storage chain is discontinuous")
            expected = self._collector_hmac(
                device, event_id, str(row["event_json"]), previous_collector_hmac
            )
            if not hmac.compare_digest(str(row["collector_hmac"]), expected):
                raise PermissionError("Collector audit storage HMAC verification failed")
            try:
                event = json.loads(row["event_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise PermissionError("Collector audit storage contains invalid event JSON") from exc
            if event.get("id") != event_id or event.get("event_hmac") != row["event_hmac"]:
                raise PermissionError("Collector audit storage row does not match its signed event")
            previous_event_id = event_id
            previous_sender_hmac = str(row["event_hmac"])
            previous_collector_hmac = str(row["collector_hmac"])
        head = connection.execute(
            "SELECT event_id,event_hmac,collector_hmac,head_hmac FROM remote_heads WHERE device=?",
            (device,),
        ).fetchone()
        if not rows:
            if head is not None:
                raise PermissionError("Collector signed head exists but its audit events are missing")
            return 0, None, None
        if head is None:
            raise PermissionError("Collector signed head checkpoint is missing")
        expected_head = self._head_hmac(
            device, previous_event_id, str(previous_sender_hmac), str(previous_collector_hmac)
        )
        if (
            int(head["event_id"]) != previous_event_id
            or str(head["event_hmac"]) != str(previous_sender_hmac)
            or str(head["collector_hmac"]) != str(previous_collector_hmac)
            or not hmac.compare_digest(str(head["head_hmac"]), expected_head)
        ):
            raise PermissionError("Collector signed head does not match stored audit events")
        return previous_event_id, previous_sender_hmac, previous_collector_hmac

    def verify_integrity(self) -> bool:
        with self._connection() as connection:
            devices = [
                str(row["device"])
                for row in connection.execute(
                    "SELECT device FROM remote_heads UNION SELECT DISTINCT device FROM remote_events"
                ).fetchall()
            ]
            for device in devices:
                self._verify_device_chain(connection, device)
        return True

    def _connect(self) -> sqlite3.Connection:
        protected = (
            self.database_path,
            self.key_path,
            Path(str(self.database_path) + "-wal"),
            Path(str(self.database_path) + "-shm"),
            Path(str(self.database_path) + "-journal"),
        )
        if any(has_reparse_component(path) for path in protected):
            raise PermissionError("Collector SQLite file or sidecar cannot be a symlink/reparse point")
        try:
            key_stat = self.key_path.stat()
            if not stat.S_ISREG(key_stat.st_mode) or key_stat.st_size != 32:
                raise PermissionError("Collector integrity key file is invalid")
            stored_key = self.key_path.read_bytes()
        except OSError as exc:
            raise PermissionError("Collector integrity key is unavailable") from exc
        if not hmac.compare_digest(stored_key, self._integrity_key):
            raise PermissionError("Collector integrity key changed while the service was running")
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
                    collector_previous_hmac TEXT NOT NULL,
                    collector_hmac TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    PRIMARY KEY(device, event_id)
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS remote_heads (
                    device TEXT PRIMARY KEY,
                    event_id INTEGER NOT NULL,
                    event_hmac TEXT NOT NULL,
                    collector_hmac TEXT NOT NULL,
                    head_hmac TEXT NOT NULL
                )
            """)
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(remote_events)")}
            if "collector_previous_hmac" not in columns or "collector_hmac" not in columns:
                count = int(connection.execute("SELECT COUNT(*) FROM remote_events").fetchone()[0])
                if count:
                    raise PermissionError("Existing collector events lack at-rest HMAC protection; export and reinitialize securely")
                if "collector_previous_hmac" not in columns:
                    connection.execute("ALTER TABLE remote_events ADD COLUMN collector_previous_hmac TEXT NOT NULL DEFAULT 'GENESIS'")
                if "collector_hmac" not in columns:
                    connection.execute("ALTER TABLE remote_events ADD COLUMN collector_hmac TEXT NOT NULL DEFAULT ''")
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_remote_events_received ON remote_events(received_at)"
            )
        if os.name == "nt":
            _restrict_acl(self.database_path)
        else:
            try:
                os.chmod(self.database_path, 0o600)
            except OSError as exc:
                raise PermissionError("Collector database permissions could not be restricted to 0600") from exc

    @staticmethod
    def _validate_event(event: Any) -> dict[str, Any]:
        if not isinstance(event, dict) or set(event) != _EVENT_KEYS:
            raise ValueError("Event object does not match fim.remote-audit.v1 schema")
        event_id = event["id"]
        if type(event_id) is not int or event_id < 1:
            raise ValueError("Event ID must be a positive integer")
        for field, maximum in (("event_type", 64), ("path", 32768), ("created_at", 64)):
            value = event[field]
            if not isinstance(value, str) or not value or len(value) > maximum or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
                raise ValueError(f"Invalid {field} field")
        try:
            event_time = datetime.fromisoformat(event["created_at"].replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("Invalid created_at timestamp") from exc
        if event_time.tzinfo is None or event_time.utcoffset() is None:
            # SQLite's legacy CURRENT_TIMESTAMP format is explicitly UTC but
            # carries no offset. Accept only that exact legacy representation;
            # all other naive timestamps remain invalid.
            try:
                legacy_time = datetime.strptime(event["created_at"], "%Y-%m-%d %H:%M:%S")
            except ValueError as exc:
                raise ValueError("created_at timestamp must include a timezone") from exc
            event_time = legacy_time.replace(tzinfo=timezone.utc)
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
            or len(device.encode("utf-8")) > 256
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in device)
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
            head_id, head_hmac, head_collector_hmac = self._verify_device_chain(connection, device)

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
                collector_previous = head_collector_hmac or "GENESIS"
                collector_signature = self._collector_hmac(
                    device, event_id, event_json, collector_previous
                )
                connection.execute(
                    "INSERT INTO remote_events(device,event_id,event_hmac,event_json,collector_previous_hmac,collector_hmac,received_at) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (
                        device, event_id, event["event_hmac"], event_json,
                        collector_previous, collector_signature, now,
                    ),
                )
                head_id, head_hmac, head_collector_hmac = (
                    event_id, event["event_hmac"], collector_signature
                )
                signed_head = self._head_hmac(
                    device, head_id, str(head_hmac), str(head_collector_hmac)
                )
                connection.execute(
                    "INSERT INTO remote_heads(device,event_id,event_hmac,collector_hmac,head_hmac) "
                    "VALUES(?,?,?,?,?) ON CONFLICT(device) DO UPDATE SET "
                    "event_id=excluded.event_id,event_hmac=excluded.event_hmac,"
                    "collector_hmac=excluded.collector_hmac,head_hmac=excluded.head_hmac",
                    (device, head_id, head_hmac, head_collector_hmac, signed_head),
                )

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


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Bound concurrent TLS request workers to prevent thread exhaustion."""
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, server_address, request_handler, *, max_workers: int = 16):
        if type(max_workers) is not int or not 1 <= max_workers <= 64:
            raise ValueError("Collector max_workers must be an integer between 1 and 64")
        self._request_slots = threading.BoundedSemaphore(max_workers)
        super().__init__(server_address, request_handler)

    def get_request(self):
        # Defer TLS handshake until after accept so an unauthenticated peer
        # cannot hold the accept loop indefinitely during ClientHello.
        request, client_address = super().get_request()
        if isinstance(request, ssl.SSLSocket):
            try:
                request.settimeout(10.0)
                request.do_handshake()
            except Exception:
                self.shutdown_request(request)
                raise
        return request, client_address

    def process_request(self, request, client_address):
        if not self._request_slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\\r\\n"
                    b"Connection: close\\r\\nContent-Length: 0\\r\\n\\r\\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()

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
    if (
        not isinstance(host, str) or not host.strip()
        or any(ord(char) < 32 or ord(char) == 127 for char in host)
        or type(port) is not int or not 0 <= port <= 65535
        or not isinstance(endpoint_path, str) or not endpoint_path.startswith("/")
        or "?" in endpoint_path or "#" in endpoint_path
        or any(ord(char) < 32 or ord(char) == 127 for char in endpoint_path)
        or len(endpoint_path) > 2048
    ):
        raise ValueError("Collector host, port or endpoint path is invalid")

    class Handler(BaseHTTPRequestHandler):
        server_version = "INTEGRIXRemoteAudit/1"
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
            # Reject ambiguous HTTP framing and compressed bodies. This endpoint
            # accepts one bounded JSON body with exactly one Content-Length.
            if self.headers.get_content_type() != "application/json":
                self._reply(415, {"error": "application_json_required"})
                return
            if (self.headers.get("Content-Encoding") or "identity").strip().lower() != "identity":
                self._reply(415, {"error": "content_encoding_not_supported"})
                return
            if self.headers.get("Transfer-Encoding") is not None:
                self._reply(400, {"error": "transfer_encoding_not_supported"})
                return
            content_lengths = self.headers.get_all("Content-Length", [])
            if len(content_lengths) != 1 or not content_lengths[0].isascii() or not content_lengths[0].isdigit():
                self._reply(411, {"error": "single_content_length_required"})
                return
            try:
                length = int(content_lengths[0])
            except ValueError:
                self._reply(411, {"error": "content_length_required"})
                return
            if length < 1 or length > collector.max_body_bytes:
                self._reply(413, {"error": "body_too_large_or_empty"})
                return
            try:
                body = self.rfile.read(length)
            except (TimeoutError, OSError, ssl.SSLError):
                self._reply(400, {"error": "incomplete_body"})
                return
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

    certificate_path = Path(certificate).expanduser()
    private_key_path = Path(private_key).expanduser()
    for tls_path in (certificate_path, private_key_path):
        if has_reparse_component(tls_path) or not tls_path.is_file():
            raise PermissionError(f"TLS certificate/key must be a regular non-reparse file: {tls_path}")
    if os.name == "nt":
        _restrict_acl(private_key_path)
    else:
        try:
            key_stat = private_key_path.stat()
            if hasattr(os, "getuid") and key_stat.st_uid != os.getuid():
                raise PermissionError("TLS private key must be owned by the collector service user")
            os.chmod(private_key_path, 0o600)
        except OSError as exc:
            raise PermissionError("TLS private key permissions could not be restricted to 0600") from exc

    server = _BoundedThreadingHTTPServer((host, int(port)), Handler)
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=str(certificate_path), keyfile=str(private_key_path))
        server.socket = context.wrap_socket(
            server.socket, server_side=True, do_handshake_on_connect=False
        )
        return server
    except Exception:
        server.server_close()
        raise


def create_collector_from_environment() -> ThreadingHTTPServer:
    """Build a TLS receiver from INTEGRIX_COLLECTOR_* (legacy FIM_*) environment variables."""
    def setting(name: str, legacy_name: str, default: str = "") -> str:
        return os.environ.get(name) or os.environ.get(legacy_name, default)

    token = setting("INTEGRIX_COLLECTOR_TOKEN", "FIM_REMOTE_COLLECTOR_TOKEN")
    certificate = setting("INTEGRIX_COLLECTOR_CERT", "FIM_REMOTE_COLLECTOR_CERT")
    private_key = setting("INTEGRIX_COLLECTOR_KEY", "FIM_REMOTE_COLLECTOR_KEY")
    if not token or not certificate or not private_key:
        raise ValueError(
            "INTEGRIX_COLLECTOR_TOKEN, INTEGRIX_COLLECTOR_CERT and INTEGRIX_COLLECTOR_KEY are required (legacy FIM_* names are also accepted)"
        )
    database = setting(
        "INTEGRIX_COLLECTOR_DB", "FIM_REMOTE_COLLECTOR_DB",
        str(Path.home() / ".integrix-collector" / "remote-audit.sqlite3"),
    )
    host = setting("INTEGRIX_COLLECTOR_BIND", "FIM_REMOTE_COLLECTOR_BIND", "127.0.0.1")
    port = int(setting("INTEGRIX_COLLECTOR_PORT", "FIM_REMOTE_COLLECTOR_PORT", "8765"))
    endpoint = setting("INTEGRIX_COLLECTOR_PATH", "FIM_REMOTE_COLLECTOR_PATH", "/api/audit")
    collector = RemoteAuditCollector(database, token)
    # Refuse to expose a collector whose previously stored audit history is
    # already inconsistent; do not wait for the next incoming batch.
    collector.verify_integrity()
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
