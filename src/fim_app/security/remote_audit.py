"""HTTPS orqali masofaviy, HMAC bilan tasdiqlanadigan audit jurnal uzatish."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import socket
import stat
import tempfile
import uuid
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from fim_app.core.hash_engine import has_reparse_component
from fim_app.security.baseline import _restrict_acl
from fim_app.storage.database import Database


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class RemoteAuditForwarder:
    """Local HMAC jurnalini HTTPS collector'ga idempotent partiyalarda yuboradi.

    Collector accepted_through maydonida aynan qabul qilgan oxirgi event ID'ni
    qaytarishi shart. Token bearer autentifikatsiyasi va request-body HMAC uchun ishlatiladi.
    """

    def __init__(
        self, database: Database, endpoint: str, token: str, *,
        timeout_seconds: float = 5.0, batch_size: int = 50,
    ) -> None:
        endpoint_text = str(endpoint).strip()
        if not endpoint_text or len(endpoint_text) > 2048 or any(ord(ch) < 32 or ord(ch) == 127 for ch in endpoint_text):
            raise ValueError("Masofaviy audit endpoint bo'sh, juda uzun yoki boshqaruv belgilariga ega")
        try:
            parsed = urllib.parse.urlsplit(endpoint_text)
            parsed_port = parsed.port
        except ValueError as exc:
            raise ValueError("Masofaviy audit HTTPS endpoint manzili noto'g'ri") from exc
        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or (parsed_port is not None and not 1 <= parsed_port <= 65535)
        ):
            raise ValueError("Masofaviy audit endpoint faqat query/userinfo/fragment bo'lmagan haqiqiy HTTPS manzili bo'lishi kerak")
        if len(token) < 32 or not token.isascii() or not token.isprintable() or any(ch.isspace() for ch in token):
            raise ValueError("Masofaviy audit tokeni kamida 32 ta bosma ASCII belgidan iborat bo'lishi kerak")
        if isinstance(timeout_seconds, bool):
            raise ValueError("Masofaviy audit timeout qiymati noto'g'ri")
        if isinstance(batch_size, bool):
            raise ValueError("Masofaviy audit batch hajmi butun son bo'lishi kerak")
        try:
            timeout_seconds = float(timeout_seconds)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("Masofaviy audit timeout yoki batch hajmi noto'g'ri") from exc
        if type(batch_size) is not int:
            raise ValueError("Masofaviy audit batch hajmi butun son bo'lishi kerak")
        if not math.isfinite(timeout_seconds):
            raise ValueError("Masofaviy audit timeout chekli son bo'lishi kerak")
        if not 0.0 < timeout_seconds <= 60.0:
            raise ValueError("Masofaviy audit timeout 0–60 soniya oralig'ida bo'lishi kerak")
        if not 1 <= batch_size <= 100:
            raise ValueError("Masofaviy audit batch hajmi butun son va 1–100 oralig'ida bo'lishi kerak")
        self.database = database
        self.endpoint = urllib.parse.urlunsplit(parsed)
        self.token = token.encode("utf-8")
        self.timeout_seconds = min(10.0, max(1.0, timeout_seconds))
        self.batch_size = batch_size
        self._opener = urllib.request.build_opener(_NoRedirect())

    @classmethod
    def from_environment(cls, database: Database) -> "RemoteAuditForwarder | None":
        endpoint = (
            os.environ.get("INTEGRIX_REMOTE_AUDIT_URL")
            or os.environ.get("FIM_REMOTE_AUDIT_URL", "")
        ).strip()
        token = (
            os.environ.get("INTEGRIX_REMOTE_AUDIT_TOKEN")
            or os.environ.get("FIM_REMOTE_AUDIT_TOKEN", "")
        )
        if not endpoint and not token:
            return None
        if not endpoint or not token:
            raise ValueError("Masofaviy audit uchun INTEGRIX_REMOTE_AUDIT_URL/INTEGRIX_REMOTE_AUDIT_TOKEN (legacy FIM_REMOTE_AUDIT_URL/FIM_REMOTE_AUDIT_TOKEN ham qabul qilinadi) ikkalasi ham kerak")
        return cls(database, endpoint, token)

    def _device_id(self) -> str:
        """Persist a signed per-database incarnation ID; restore rotates it."""
        path = self.database.remote_audit_device_path
        if has_reparse_component(path):
            raise PermissionError("Remote audit device identity cannot be a symlink/reparse point")
        try:
            info = path.stat()
        except FileNotFoundError:
            info = None
        if info is not None:
            if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
                raise PermissionError("Remote audit device identity file is invalid or oversized")
            raw = json.loads(path.read_text(encoding="utf-8"))
            expected_keys = {"version", "database", "device_uuid", "signature"}
            if not isinstance(raw, dict) or set(raw) != expected_keys:
                raise PermissionError("Remote audit device identity schema is invalid")
            payload = {key: raw[key] for key in ("version", "database", "device_uuid")}
            if (
                type(payload["version"]) is not int
                or payload["version"] != 1
                or payload["database"] != str(self.database.database_path)
                or not isinstance(payload["device_uuid"], str)
            ):
                raise PermissionError("Remote audit device identity does not match this database")
            try:
                parsed_uuid = uuid.UUID(payload["device_uuid"])
            except (ValueError, AttributeError) as exc:
                raise PermissionError("Remote audit device UUID is invalid") from exc
            if parsed_uuid.hex != payload["device_uuid"]:
                raise PermissionError("Remote audit device UUID is not canonical")
            if not self.database.integrity.verify_payload(payload, str(raw["signature"])):
                raise PermissionError("Remote audit device identity HMAC verification failed")
            hostname = socket.gethostname().replace("\n", " ").replace("\r", " ")[:95]
            return f"{hostname}:{parsed_uuid.hex}"

        path.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(path.parent) or has_reparse_component(path):
            raise PermissionError("Remote audit device identity path changed during creation")
        payload = {
            "version": 1,
            "database": str(self.database.database_path),
            "device_uuid": uuid.uuid4().hex,
        }
        document = {**payload, "signature": self.database.integrity.sign_payload(payload)}
        fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        temporary = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
                json.dump(document, stream, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            _restrict_acl(temporary)
            try:
                os.link(temporary, path)
            except FileExistsError:
                return self._device_id()
            try:
                _restrict_acl(path)
            except Exception:
                path.unlink(missing_ok=True)
                raise
        finally:
            temporary.unlink(missing_ok=True)
        hostname = socket.gethostname().replace("\n", " ").replace("\r", " ")[:95]
        device_id = f"{hostname}:{payload['device_uuid']}"
        if self._device_id() != device_id:
            path.unlink(missing_ok=True)
            raise PermissionError("Remote audit device identity changed during creation")
        return device_id

    def _cursor_payload(
        self, event_id: int, event_hmac: str, *, device_id: str | None = None
    ) -> dict[str, Any]:
        return {
            "version": 1,
            "database": str(self.database.database_path),
            "device_id": device_id or self._device_id(),
            "endpoint_sha256": hashlib.sha256(self.endpoint.encode("utf-8")).hexdigest(),
            "last_event_id": int(event_id),
            "last_event_hmac": str(event_hmac),
        }

    def _read_cursor(self) -> tuple[int, str]:
        path = self.database.remote_audit_cursor_path
        if has_reparse_component(path):
            raise PermissionError("Remote audit cursor symlink yoki reparse-point bo'lishi mumkin emas")
        try:
            cursor_stat = path.stat()
        except FileNotFoundError:
            return 0, "GENESIS"
        if not stat.S_ISREG(cursor_stat.st_mode) or cursor_stat.st_size > 16 * 1024:
            raise PermissionError("Remote audit cursor oddiy fayl bo'lishi va 16 KiB dan oshmasligi kerak")
        raw = json.loads(path.read_text(encoding="utf-8"))
        expected_keys = {"version", "database", "device_id", "endpoint_sha256", "last_event_id", "last_event_hmac", "signature"}
        if not isinstance(raw, dict) or set(raw) != expected_keys:
            raise PermissionError("Remote audit cursor tarkibi kutilgan formatga mos emas")
        payload = {key: raw[key] for key in (
            "version", "database", "device_id", "endpoint_sha256", "last_event_id", "last_event_hmac"
        )}
        signature = str(raw["signature"])
        if not self.database.integrity.verify_payload(payload, signature):
            raise PermissionError("Remote audit cursor HMAC tekshiruvidan o'tmadi")
        expected = self._cursor_payload(payload["last_event_id"], payload["last_event_hmac"])
        if type(payload["version"]) is not int or type(payload["last_event_id"]) is not int:
            raise PermissionError("Remote audit cursor maydonlari noto'g'ri turda")
        if payload != expected or payload["last_event_id"] < 0:
            raise PermissionError("Remote audit cursor boshqa baza yoki endpointga tegishli")
        event_id = int(payload["last_event_id"])
        event_hmac = str(payload["last_event_hmac"])
        if event_id == 0:
            if event_hmac != "GENESIS":
                raise PermissionError("Boshlang'ich remote audit cursor noto'g'ri")
        elif self.database.get_event_hmac(event_id) != event_hmac:
            raise PermissionError("Remote audit cursor joriy bazadagi hodisa zanjiriga mos emas")
        return event_id, event_hmac

    def _write_cursor(
        self, event_id: int, event_hmac: str, *, device_id: str | None = None
    ) -> None:
        path = self.database.remote_audit_cursor_path
        if has_reparse_component(path) or has_reparse_component(path.parent):
            raise PermissionError("Remote audit cursor xavfsiz oddiy fayl manzilida bo'lishi kerak")
        expected_device_id = device_id or self._device_id()
        if self._device_id() != expected_device_id:
            raise PermissionError("Remote audit device identity changed during batch delivery")
        payload = self._cursor_payload(event_id, event_hmac, device_id=expected_device_id)
        document = {**payload, "signature": self.database.integrity.sign_payload(payload)}
        path.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(path.parent) or has_reparse_component(path):
            raise PermissionError("Remote audit cursor katalogi tekshiruv vaqtida o'zgardi")
        fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        temporary = Path(name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
                json.dump(document, stream, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            _restrict_acl(temporary)
            os.replace(temporary, path)
            try:
                _restrict_acl(path)
                if self._device_id() != expected_device_id:
                    raise PermissionError("Remote audit device identity changed before cursor commit")
            except Exception:
                path.unlink(missing_ok=True)
                raise
        finally:
            temporary.unlink(missing_ok=True)

    def sync_once(self) -> dict[str, Any]:
        """Bitta cheklangan partiyani uzatadi; xatoda cursor siljimaydi."""
        last_id, last_hmac = self._read_cursor()
        head_id, head_hmac = self.database.get_event_head()
        if head_id < last_id:
            raise PermissionError("Remote audit cursor joriy bazadagi oxirgi hodisadan oldinga o'tib ketgan")
        if head_id == last_id:
            if head_hmac != last_hmac:
                raise PermissionError("Remote audit cursor oxirgi hodisa HMAC qiymatiga mos emas")
            return {"sent": 0, "last_event_id": last_id, "status": "up-to-date"}
        device_id = self._device_id()
        # Large paths/details can make a normal 50-event batch exceed the
        # collector's hard 1 MiB limit. Shrink the batch rather than retrying
        # the same permanently oversized payload forever.
        limit = self.batch_size
        while True:
            events = self.database.iter_events_after(last_id, limit=limit)
            if not events:
                raise PermissionError("Remote audit cursor bilan oxirgi hodisa orasida uzilish aniqlandi")
            exported = [{
                key: event.get(key) for key in (
                    "id", "event_type", "path", "old_sha256", "new_sha256",
                    "details", "created_at", "previous_hmac", "event_hmac",
                )
            } for event in events]
            document = {
                "schema": "fim.remote-audit.v1",
                "device": device_id,
                "first_event_id": int(exported[0]["id"]),
                "last_event_id": int(exported[-1]["id"]),
                "events": exported,
            }
            body = json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if len(body) <= 1024 * 1024:
                break
            if limit == 1:
                raise ValueError(
                    f"Masofaviy audit hodisasi {exported[0]['id']} collector 1 MiB limitidan katta; "
                    "hodisa tafsilotlarini yo'qotmasdan uzatib bo'lmaydi."
                )
            limit = max(1, limit // 2)
        signature = hmac.new(self.token, body, hashlib.sha256).hexdigest()
        request = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.token.decode("utf-8"),
                "X-FIM-Signature": "sha256=" + signature,
                "Idempotency-Key": f"fim-{exported[0]['id']}-{exported[-1]['id']}",
            },
            method="POST",
        )
        try:
            response = self._opener.open(request, timeout=self.timeout_seconds)
            with response:
                status = getattr(response, "status", getattr(response, "code", 200))
                if not 200 <= int(status) < 300:
                    raise OSError(f"Masofaviy audit serveri HTTP {status} qaytardi")
                raw_reply = response.read(65537)
        except urllib.error.HTTPError as exc:
            raise OSError(f"Masofaviy audit serveri HTTP {exc.code} qaytardi") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise OSError(f"Masofaviy audit uzatilmadi: {exc}") from exc
        if len(raw_reply) > 65536:
            raise OSError("Masofaviy audit serveri javobi ruxsat etilgan hajmdan katta")
        try:
            def reject_duplicate_keys(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("duplicate JSON response key")
                    result[key] = value
                return result

            reply = json.loads(
                raw_reply.decode("utf-8"),
                object_pairs_hook=reject_duplicate_keys,
            )
            if not isinstance(reply, dict) or set(reply) != {"accepted_through"}:
                raise ValueError("response schema mismatch")
            raw_accepted = reply["accepted_through"]
            if type(raw_accepted) is not int:
                raise TypeError("accepted_through integer bo'lishi kerak")
            accepted = raw_accepted
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise OSError("Masofaviy audit serverining tasdiq javobi noto'g'ri") from exc
        expected_last = int(exported[-1]["id"])
        if accepted != expected_last:
            raise OSError("Masofaviy audit serveri partiyaning aynan oxirgi ID'sini tasdiqlamadi")
        self._write_cursor(accepted, str(exported[-1]["event_hmac"] or ""), device_id=device_id)
        return {"sent": len(exported), "last_event_id": accepted, "status": "delivered"}
