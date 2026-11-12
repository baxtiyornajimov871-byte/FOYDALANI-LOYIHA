"""Takroriy hodisalarni cheklovchi va xavfga mos ogohlantirish mexanizmi."""
from __future__ import annotations

from dataclasses import dataclass
import os
import threading
import time
from typing import Mapping, Any

from fim_app.core.risk import classify_event_risk


@dataclass(frozen=True)
class SecurityAlert:
    title: str
    message: str
    severity: str
    event_type: str
    path: str


class AlertManager:
    """Bir xil xavfsizlik hodisasi uchun cooldown qo'llaydi; past xavflarni bezovta qilmaydi."""

    def __init__(self, cooldown_seconds: float = 30.0, max_entries: int = 4096) -> None:
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds manfiy bo'lishi mumkin emas")
        if max_entries < 32:
            raise ValueError("max_entries kamida 32 bo'lishi kerak")
        self.cooldown_seconds = float(cooldown_seconds)
        self.max_entries = int(max_entries)
        self._recent: dict[tuple[str, str, str], float] = {}
        self._lock = threading.Lock()

    def evaluate(self, event: Mapping[str, Any]) -> SecurityAlert | None:
        event_type = str(event.get("event_type") or "UNKNOWN").strip().upper()
        severity = classify_event_risk(event_type)
        if severity not in {"KRITIK", "YUQORI"}:
            return None

        path = os.path.normcase(os.path.abspath(str(event.get("path") or "")))
        fingerprint = str(event.get("new_sha256") or event.get("old_sha256") or event.get("details") or "")[:128]
        key = (event_type, path, fingerprint)
        now = time.monotonic()
        with self._lock:
            previous = self._recent.get(key)
            if previous is not None and now - previous < self.cooldown_seconds:
                return None
            self._recent[key] = now
            if len(self._recent) > self.max_entries:
                cutoff = now - max(self.cooldown_seconds * 2, 60.0)
                self._recent = {
                    item: seen for item, seen in self._recent.items()
                    if seen >= cutoff
                }

        titles = {
            "SECURITY_ERROR": "Xavfsizlik nazorati xavfli holatni aniqladi",
            "BASELINE_TAMPERED": "Etalon ma'lumotlari o'zgartirilgan bo'lishi mumkin",
            "JOURNAL_INTEGRITY_ERROR": "Nazorat jurnali yaxlitligi buzilgan",
            "MODIFIED": "Kuzatilayotgan fayl o'zgartirildi",
            "DELETED": "Kuzatilayotgan fayl o'chirildi",
            "MOVED": "Kuzatilayotgan fayl joyi o'zgartirildi",
            "DIRECTORY_DELETED": "Ichki jild o'chirildi",
            "DIRECTORY_MOVED": "Jild joyi o'zgartirildi",
        }
        title = titles.get(event_type, "Muhim xavfsizlik hodisasi")
        details = str(event.get("details") or "").strip()
        message = f"Fayl yoki jild: {path}"
        if details:
            message += f"\n\nIzoh: {details[:700]}"
        return SecurityAlert(
            title=title,
            message=message,
            severity=severity,
            event_type=event_type,
            path=path,
        )
