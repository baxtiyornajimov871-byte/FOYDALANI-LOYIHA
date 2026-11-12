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
    if os.name != "nt":
        raise OSError("DPAPI faqat Windows tizimida ishlaydi")
    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]
    raw = ctypes.create_string_buffer(data, len(data))
    source = DATA_BLOB(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_byte)))
    output = DATA_BLOB()
    crypt = ctypes.windll.crypt32
    kernel = ctypes.windll.kernel32
    if protect:
        ok = crypt.CryptProtectData(ctypes.byref(source), "FIM HMAC key", None, None, None, 0x1, ctypes.byref(output))
    else:
        ok = crypt.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 0x1, ctypes.byref(output))
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        kernel.LocalFree(output.pbData)


def _restrict_acl(path: Path) -> None:
    if os.name != "nt":
        return
    username = os.environ.get("USERNAME")
    if not username:
        return
    subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:(F)", "*S-1-5-18:(F)"],
        check=True, capture_output=True, text=True
    )


class BaselineIntegrity:
    """HMAC kalitini Windows'da DPAPI (current user) bilan shifrlab saqlaydi."""
    def __init__(self, key_path: str | Path | None = None) -> None:
        self.key_path = Path(key_path) if key_path else default_key_path()

    def _load_or_create_key(self) -> bytes:
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            stored = self.key_path.read_bytes()
            key = _dpapi(stored, protect=False) if os.name == "nt" else stored
        except FileNotFoundError:
            key = secrets.token_bytes(32)
            stored = _dpapi(key, protect=True) if os.name == "nt" else key
            try:
                fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(stored)
                _restrict_acl(self.key_path)
            except FileExistsError:
                stored = self.key_path.read_bytes()
                key = _dpapi(stored, protect=False) if os.name == "nt" else stored
        if len(key) < 32:
            raise ValueError("HMAC kaliti yaroqsiz: kamida 32 bayt bo'lishi kerak")
        return key

    @staticmethod
    def _canonical(records: Iterable[Mapping[str, Any]]) -> bytes:
        normalized = [{"path": str(x["path"]), "sha256": str(x["sha256"])} for x in records]
        normalized.sort(key=lambda x: x["path"].casefold())
        return json.dumps(normalized, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")

    def sign(self, records: Iterable[Mapping[str, Any]], signature_path: str | Path) -> str:
        signature = hmac.new(self._load_or_create_key(), self._canonical(records), hashlib.sha256).hexdigest()
        target = Path(signature_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        temp = target.with_suffix(target.suffix + ".tmp")
        temp.write_text(signature + "\n", encoding="ascii")
        os.replace(temp, target)
        _restrict_acl(target)
        return signature

    def verify(self, records: Iterable[Mapping[str, Any]], signature_path: str | Path) -> bool:
        try:
            expected = Path(signature_path).read_text(encoding="ascii").strip()
            key = self._load_or_create_key()
        except (OSError, ValueError):
            return False
        actual = hmac.new(key, self._canonical(records), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, actual)
