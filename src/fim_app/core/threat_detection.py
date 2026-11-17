"""Köp sonli fayl o'zgarishlari asosida tölov dasturi alomatlarini aniqlash."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from pathlib import Path
import math
import os
import threading
import time


def _is_finite_number(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except (OverflowError, ValueError):
        return False


@dataclass(frozen=True)
class ThreatSignal:
    event_count: int
    unique_paths: int
    window_seconds: float
    changed_extensions: tuple[str, ...]
    event_breakdown: tuple[tuple[str, int], ...]
    destructive_events: int
    severity: str


class RansomwareDetector:
    """Fayl hodisalaridagi keskin o'zgarish oqimini aniqlaydi; fayllarni bloklamaydi."""

    WATCHED_EVENTS = frozenset({
        "MODIFIED", "DELETED", "MOVED", "DIRECTORY_DELETED", "DIRECTORY_MOVED",
    })
    MAX_WINDOW_SECONDS = 3600.0
    MAX_COOLDOWN_SECONDS = 86400.0
    MAX_SAMPLES = 65536

    def __init__(
        self,
        *,
        window_seconds: float = 20.0,
        minimum_events: int = 25,
        minimum_unique_paths: int = 15,
        cooldown_seconds: float = 120.0,
        max_samples: int = 4096,
    ) -> None:
        numeric_limits = (window_seconds, cooldown_seconds)
        if any(not _is_finite_number(value) for value in numeric_limits):
            raise ValueError("Tahdid aniqlash vaqt chegaralari chekli son bo‘lishi kerak.")
        integer_limits = (minimum_events, minimum_unique_paths, max_samples)
        if any(type(value) is not int for value in integer_limits):
            raise ValueError("Tahdid aniqlash hodisa va xotira chegaralari butun son bo‘lishi kerak.")
        if (
            window_seconds <= 0
            or window_seconds > self.MAX_WINDOW_SECONDS
            or minimum_events < 2
            or minimum_unique_paths < 2
            or minimum_events > self.MAX_SAMPLES
            or minimum_unique_paths > self.MAX_SAMPLES
        ):
            raise ValueError("Tahdid aniqlash chegaralari noto‘g‘ri.")
        if (
            cooldown_seconds < 0
            or cooldown_seconds > self.MAX_COOLDOWN_SECONDS
            or max_samples < max(minimum_events, minimum_unique_paths)
            or max_samples > self.MAX_SAMPLES
        ):
            raise ValueError("Tahdid aniqlash xotira yoki vaqt chegarasi noto‘g‘ri.")
        self.window_seconds = float(window_seconds)
        self.minimum_events = int(minimum_events)
        self.minimum_unique_paths = int(minimum_unique_paths)
        self.cooldown_seconds = float(cooldown_seconds)
        self.max_samples = int(max_samples)
        self._samples: deque[tuple[float, str, str, str]] = deque()
        self._last_alert: float | None = None
        self._last_timestamp: float | None = None
        self._explicit_timestamp_mode: bool | None = None
        self._lock = threading.Lock()

    def observe(
        self,
        event_type: str,
        path: str | os.PathLike[str],
        *,
        now: float | None = None,
    ) -> ThreatSignal | None:
        if not isinstance(event_type, str):
            raise ValueError("Tahdid hodisasi turi matn bo'lishi kerak.")
        kind = event_type.strip().upper()
        if kind not in self.WATCHED_EVENTS:
            return None
        try:
            raw_path = os.fspath(path)
        except TypeError as exc:
            raise ValueError("Tahdid hodisasi yo'li matn bo'lishi kerak.") from exc
        if (
            not isinstance(raw_path, str)
            or not raw_path.strip()
            or "\x00" in raw_path
            or len(raw_path) > 32767
        ):
            raise ValueError("Tahdid hodisasi yo'li bo'sh, noto'g'ri yoki juda uzun.")
        normalized = os.path.normcase(os.path.abspath(raw_path))
        explicit_timestamp = now is not None
        timestamp = None
        if explicit_timestamp:
            if isinstance(now, bool):
                raise ValueError("Tahdid hodisasi vaqti chekli son bo‘lishi kerak.")
            try:
                timestamp = float(now)
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError("Tahdid hodisasi vaqti son bo‘lishi kerak.") from exc
            if not math.isfinite(timestamp):
                raise ValueError("Tahdid hodisasi vaqti chekli son bo‘lishi kerak.")
        extension = Path(normalized).suffix.lower()[:24] or "[kengaytmasiz]"
        with self._lock:
            if self._explicit_timestamp_mode is None:
                self._explicit_timestamp_mode = explicit_timestamp
            elif self._explicit_timestamp_mode != explicit_timestamp:
                raise ValueError(
                    "Tahdid aniqlashda aniq va avtomatik vaqt manbalarini bitta oqimda aralashtirib bo'lmaydi."
                )
            if timestamp is None:
                timestamp = time.monotonic()
            elif self._last_timestamp is not None and timestamp < self._last_timestamp:
                raise ValueError("Tahdid hodisalari vaqti oldingi hodisadan ortga qaytmasligi kerak.")
            self._last_timestamp = timestamp
            cutoff = timestamp - self.window_seconds
            while self._samples and self._samples[0][0] < cutoff:
                self._samples.popleft()
            self._samples.append((timestamp, normalized, kind, extension))
            while len(self._samples) > self.max_samples:
                self._samples.popleft()
            unique_paths = {sample[1] for sample in self._samples}
            event_count = len(self._samples)
            if event_count < self.minimum_events or len(unique_paths) < self.minimum_unique_paths:
                return None
            if self._last_alert is not None and timestamp - self._last_alert < self.cooldown_seconds:
                return None
            self._last_alert = timestamp
            extensions = tuple(sorted({sample[3] for sample in self._samples}))
            event_counts: dict[str, int] = {}
            for _sample_time, _sample_path, sample_kind, _sample_extension in self._samples:
                event_counts[sample_kind] = event_counts.get(sample_kind, 0) + 1
            breakdown = tuple(sorted(event_counts.items()))
            destructive_events = sum(
                count for kind, count in breakdown
                if kind in {"DELETED", "MOVED", "DIRECTORY_DELETED", "DIRECTORY_MOVED"}
            )
            # Ko'p o'chirish/ko'chirish hodisalari bo'lsa yuqori, aks holda kuzatuv darajasi.
            destructive_ratio = destructive_events / max(1, event_count)
            severity = "YUQORI" if destructive_events >= 3 and destructive_ratio >= 0.35 else "KUZATUV"
            return ThreatSignal(
                event_count=event_count,
                unique_paths=len(unique_paths),
                window_seconds=self.window_seconds,
                changed_extensions=extensions[:24],
                event_breakdown=breakdown,
                destructive_events=destructive_events,
                severity=severity,
            )

    def reset(self) -> None:
        with self._lock:
            self._samples.clear()
            self._last_alert = None
            self._last_timestamp = None
            self._explicit_timestamp_mode = None
