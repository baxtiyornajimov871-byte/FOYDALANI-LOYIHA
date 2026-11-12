"""Etalon ma'lumotlar uchun HMAC-SHA256 yaxlitlik nazorati."""
from __future__ import annotations
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Iterable, Mapping, Any

def default_key_path() -> Path:
    """Kalitni loyiha papkasidan tashqarida foydalanuvchi profilida saqlash."""
    base = os.environ.get("LOCALAPPDATA")
    return (Path(base) / "FIM" / "security.key") if base else (Path.home() / ".fim" / "security.key")

class BaselineIntegrity:
    """Baseline snapshot'ini alohida kalit bilan HMAC orqali imzolaydi.

    HMAC kalitini administrator huquqiga ega hujumchidan to'liq himoyalash uchun
    Windows ACL/DPAPI kabi OS darajasidagi himoya ham zarur.
    """
    def __init__(self, key_path: str | Path | None = None) -> None:
        self.key_path = Path(key_path) if key_path else default_key_path()

    def _load_or_create_key(self) -> bytes:
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            key = self.key_path.read_bytes()
        except FileNotFoundError:
            key = secrets.token_bytes(32)
            try:
                with self.key_path.open("xb") as stream:
                    stream.write(key)
            except FileExistsError:
                key = self.key_path.read_bytes()
        if len(key) < 32:
            raise ValueError("HMAC kaliti yaroqsiz: kamida 32 bayt bo'lishi kerak")
        return key

    @staticmethod
    def _canonical(records: Iterable[Mapping[str, Any]]) -> bytes:
        normalized = [
            {"path": str(item["path"]), "sha256": str(item["sha256"])}
            for item in records
        ]
        normalized.sort(key=lambda item: item["path"].casefold())
        return json.dumps(normalized, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")

    def sign(self, records: Iterable[Mapping[str, Any]], signature_path: str | Path) -> str:
        signature = hmac.new(self._load_or_create_key(), self._canonical(records),
                             hashlib.sha256).hexdigest()
        target = Path(signature_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(signature + "\n", encoding="ascii")
        return signature

    def verify(self, records: Iterable[Mapping[str, Any]], signature_path: str | Path) -> bool:
        try:
            expected = Path(signature_path).read_text(encoding="ascii").strip()
            key = self._load_or_create_key()
        except (OSError, ValueError):
            return False
        actual = hmac.new(key, self._canonical(records), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, actual)
