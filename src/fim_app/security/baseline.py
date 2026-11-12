"""Etalon baseline HMAC-SHA256 va Windows DPAPI bilan himoyalangan kalit."""
from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import os
import secrets
import subprocess
from ctypes import wintypes
from pathlib import Path
from typing import Any, Iterable, Mapping


def default_key_path() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    return (Path(base) / "FIM" / "security.key.dpapi") if base else (Path.home() / ".fim" / "security.key")


def _dpapi(data: bytes, *, protect: bool) -> bytes:
    """Current Windows foydalanuvchisi DPAPI orqali ma'lumotni himoyalaydi."""
    if os.name != "nt":
        raise OSError("DPAPI faqat Windows tizimida ishlaydi")

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    raw = ctypes.create_string_buffer(data, len(data))
    source = DATA_BLOB(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_byte)))
    output = DATA_BLOB()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
        wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)
    ]
    crypt.CryptProtectData.restype = wintypes.BOOL
    crypt.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID,
        wintypes.DWORD, ctypes.POINTER(DATA_BLOB)
    ]
    crypt.CryptUnprotectData.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p

    if protect:
        ok = crypt.CryptProtectData(ctypes.byref(source), "FIM HMAC key", None, None, None, 0, ctypes.byref(output))
    else:
        ok = crypt.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 0, ctypes.byref(output))
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        kernel.LocalFree(ctypes.cast(output.pbData, ctypes.c_void_p))


def _restrict_acl(path: Path) -> None:
    """Kalit/imzo faylini joriy foydalanuvchi va SYSTEM bilan cheklaydi."""
    if os.name != "nt":
        return
    user = os.environ.get("USERNAME")
    domain = os.environ.get("USERDOMAIN")
    if not user:
        raise OSError("Windows foydalanuvchisi aniqlanmadi; ACL o'rnatilmadi")
    username = f"{domain}\\{user}" if domain else user
    subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r",
         f"{username}:(F)", "*S-1-5-18:(F)"],
        check=True, capture_output=True, text=True
    )


class BaselineIntegrity:
    """HMAC kalitini Windows'da DPAPI (current user) bilan shifrlab saqlaydi."""
    def __init__(self, key_path: str | Path | None = None) -> None:
        self.key_path = Path(key_path) if key_path else default_key_path()

    def _load_existing_key(self) -> bytes:
        """Faqat mavjud kalitni o'qiydi; tekshiruv paytida yangi kalit yaratmaydi."""
        stored = self.key_path.read_bytes()
        key = _dpapi(stored, protect=False) if os.name == "nt" else stored
        if len(key) != 32:
            raise ValueError("HMAC kaliti yaroqsiz: aynan 32 bayt bo'lishi kerak")
        return key

    def _create_key(self) -> bytes:
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        stored = _dpapi(key, protect=True) if os.name == "nt" else key
        fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(stored)
            stream.flush()
            os.fsync(stream.fileno())
        _restrict_acl(self.key_path)
        return key

    def _key_for_signing(self) -> bytes:
        try:
            return self._load_existing_key()
        except FileNotFoundError:
            return self._create_key()

    @staticmethod
    def _canonical_payload(payload: Mapping[str, Any]) -> bytes:
        return json.dumps(dict(payload), ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), default=str).encode("utf-8")

    def sign_payload(self, payload: Mapping[str, Any]) -> str:
        # Hodisa imzolash hech qachon yo'qolgan kalitni qayta yaratmasligi kerak.
        return hmac.new(self._load_existing_key(), self._canonical_payload(payload), hashlib.sha256).hexdigest()

    def verify_payloads(self, items: Iterable[tuple[Mapping[str, Any], str]]) -> bool:
        """Bir nechta hodisani bitta kalit o'qish/DPAPI ochish amali bilan tekshiradi."""
        try:
            key = self._load_existing_key()
        except (OSError, ValueError, subprocess.SubprocessError):
            return False
        for payload, signature in items:
            actual = hmac.new(key, self._canonical_payload(payload), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(signature, actual):
                return False
        return True

    def verify_payload(self, payload: Mapping[str, Any], signature: str) -> bool:
        return self.verify_payloads([(payload, signature)])

    def ensure_key(self) -> None:
        """Faqat yangi, ishonchli omborni boshlashda kalit yaratishga ruxsat beradi."""
        self._key_for_signing()

    def sign_value(self, records: Iterable[Mapping[str, Any]], context: Mapping[str, Any] | None = None) -> str:
        # Context (masalan, kuzatiladigan root katalog) ham baseline imzosiga kiradi.
        records = list(records)
        payload = {"records": json.loads(self._canonical_full(records)), "context": dict(context or {})}
        return hmac.new(self._load_existing_key(), self._canonical_payload(payload), hashlib.sha256).hexdigest()

    def verify_value(self, records: Iterable[Mapping[str, Any]], signature: str,
                     context: Mapping[str, Any] | None = None) -> bool:
        records = list(records)
        try:
            key = self._load_existing_key()
        except (OSError, ValueError, subprocess.SubprocessError):
            return False
        payload = {"records": json.loads(self._canonical_full(records)), "context": dict(context or {})}
        actual = hmac.new(key, self._canonical_payload(payload), hashlib.sha256).hexdigest()
        if hmac.compare_digest(signature, actual):
            return True
        if context is None:
            # Transitional format: wrapped HMAC covered path + SHA-256 only.
            transitional_payload = {
                "records": json.loads(self._canonical(records)),
                "context": {},
            }
            transitional = hmac.new(key, self._canonical_payload(transitional_payload), hashlib.sha256).hexdigest()
            if hmac.compare_digest(signature, transitional):
                return True
            # Oldest format: direct HMAC covered path + SHA-256 only.
            legacy = hmac.new(key, self._canonical(records), hashlib.sha256).hexdigest()
            return hmac.compare_digest(signature, legacy)
        return False

    @staticmethod
    def _canonical_full(records: Iterable[Mapping[str, Any]]) -> bytes:
        normalized = []
        for item in records:
            row = {"path": str(item["path"]), "sha256": str(item["sha256"])}
            for key in ("size", "mtime_ns", "updated_at"):
                if key in item:
                    row[key] = item[key]
            normalized.append(row)
        normalized.sort(key=lambda x: x["path"].casefold())
        return json.dumps(normalized, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), default=str).encode("utf-8")

    @staticmethod
    def _canonical(records: Iterable[Mapping[str, Any]]) -> bytes:
        normalized = [{"path": str(x["path"]), "sha256": str(x["sha256"])} for x in records]
        normalized.sort(key=lambda x: x["path"].casefold())
        return json.dumps(normalized, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")

    def sign(self, records: Iterable[Mapping[str, Any]], signature_path: str | Path) -> str:
        self.ensure_key()
        signature = self.sign_value(records)
        target = Path(signature_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        temp = target.with_suffix(target.suffix + ".tmp")
        try:
            temp.write_text(signature + "\n", encoding="ascii")
            os.replace(temp, target)
            _restrict_acl(target)
        finally:
            if temp.exists():
                temp.unlink()
        return signature

    def verify(self, records: Iterable[Mapping[str, Any]], signature_path: str | Path) -> bool:
        try:
            expected = Path(signature_path).read_text(encoding="ascii").strip()
        except (OSError, ValueError):
            return False
        return self.verify_value(records, expected)
