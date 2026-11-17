"""Takroriy hodisalarni çeklovçi va xavfga mos ogohlantiriş mexanizmi."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import math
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
    """Bir xil xavfsizlik hodisasiga vaqtinçalik çeklov qöyadi va xotirani çegaralaydi."""

    def __init__(self, cooldown_seconds: float = 30.0, max_entries: int = 4096) -> None:
        if isinstance(cooldown_seconds, bool):
            raise ValueError("Takroriy ogohlantirish oralig'i son bo'lishi kerak")
        try:
            cooldown = float(cooldown_seconds)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("Takroriy ogohlantirish oralig'i son bo'lishi kerak") from exc
        if not math.isfinite(cooldown) or cooldown < 0:
            raise ValueError("Takroriy ogohlantirish oralig'i chekli va manfiy bo'lmagan son bo'lishi kerak")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int):
            raise ValueError("Ogohlantirish xotirasi chegarasi butun son bo'lishi kerak")
        if max_entries < 32 or max_entries > 65536:
            raise ValueError("Saqlanadigan hodisalar soni 32 dan 65536 gacha bo'lishi kerak")
        self.cooldown_seconds = cooldown
        self.max_entries = max_entries
        self._recent: OrderedDict[tuple[str, str, str], float] = OrderedDict()
        self._lock = threading.Lock()

    def evaluate(self, event: Mapping[str, Any]) -> SecurityAlert | None:
        event_type = str(event.get("event_type") or "UNKNOWN").strip().upper()
        severity = classify_event_risk(event_type)
        if severity not in {"KRITIK", "YUQORI"}:
            return None

        raw_path = str(event.get("path") or "").strip()
        path = os.path.normcase(os.path.abspath(raw_path)) if raw_path else ""
        old_digest = str(event.get("old_sha256") or "").strip().lower()
        new_digest = str(event.get("new_sha256") or "").strip().lower()
        fingerprint = f"{old_digest}:{new_digest}" if old_digest or new_digest else str(
            event.get("details") or ""
        )[:256]
        key = (event_type, path, fingerprint)
        now = time.monotonic()

        with self._lock:
            previous = self._recent.get(key)
            if previous is not None and now - previous < self.cooldown_seconds:
                self._recent.move_to_end(key)
                return None
            self._recent[key] = now
            self._recent.move_to_end(key)
            # Katta miqdordagi noyob hodisalar ham xotirani cheksiz oshirmaydi.
            while len(self._recent) > self.max_entries:
                self._recent.popitem(last=False)
            # Eski yozuvlarni ham navbat boshidan tozalaymiz.
            cutoff = now - max(self.cooldown_seconds * 2, 60.0)
            while self._recent:
                _old_key, seen = next(iter(self._recent.items()))
                if seen >= cutoff:
                    break
                self._recent.popitem(last=False)

        titles = {
            "SECURITY_ERROR": "Xavfsizlik nazorati xavfli holatni aniqladi",
            "BASELINE_TAMPERED": "Etalon ma'lumotlari özgartirilgan bölişi mumkin",
            "JOURNAL_INTEGRITY_ERROR": "Nazorat jurnali yaxlitligi buzilgan",
            "RANSOMWARE_SUSPECTED": "Köp fayl özgarishida tölov dasturi alomati aniqlandi",
            "FILE_INTEGRITY_MISMATCH": "Fayl yaxlitligi etalon bilan mos kelmadi",
            "MODIFIED": "Kuzatilayotgan fayl özgartirildi",
            "DELETED": "Kuzatilayotgan fayl öçirildi",
            "MOVED": "Kuzatilayotgan fayl joyi özgartirildi",
            "DIRECTORY_DELETED": "Içki jild öçirildi",
            "DIRECTORY_MOVED": "Jild joyi özgartirildi",
        }
        title = titles.get(event_type, "Muhim xavfsizlik hodisasi")
        details = str(event.get("details") or "").strip()
        message = f"Fayl yoki jild: {path or 'Manzil körsatilmagan'}"
        if details:
            message += f"\n\nIzoh: {details[:700]}"
        return SecurityAlert(
            title=title,
            message=message,
            severity=severity,
            event_type=event_type,
            path=path,
        )
