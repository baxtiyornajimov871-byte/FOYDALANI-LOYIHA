"""Köp sonli fayl o'zgarishlari asosida tölov dasturi alomatlarini aniqlash."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from pathlib import Path
import os
import threading
import time


@dataclass(frozen=True)
class ThreatSignal:
    event_count: int
    unique_paths: int
    window_seconds: float
    changed_extensions: tuple[str, ...]


class RansomwareDetector:
    """Fayl hodisalaridagi keskin o'zgarish oqimini aniqlaydi; fayllarni bloklamaydi."""

    WATCHED_EVENTS = frozenset({
        "MODIFIED", "DELETED", "MOVED", "DIRECTORY_DELETED", "DIRECTORY_MOVED",
    })

    def __init__(
        self,
        *,
        window_seconds: float = 20.0,
        minimum_events: int = 25,
        minimum_unique_paths: int = 15,
        cooldown_seconds: float = 120.0,
        max_samples: int = 4096,
    ) -> None:
        if window_seconds <= 0 or minimum_events < 2 or minimum_unique_paths < 2:
            raise ValueError("Tahdid aniqlash chegaralari nötöğri.")
        if cooldown_seconds < 0 or max_samples < minimum_events:
            raise ValueError("Tahdid aniqlash xotira yoki vaqt chegarasi nötöğri.")
        self.window_seconds = float(window_seconds)
        self.minimum_events = int(minimum_events)
        self.minimum_unique_paths = int(minimum_unique_paths)
        self.cooldown_seconds = float(cooldown_seconds)
        self.max_samples = int(max_samples)
        self._samples: deque[tuple[float, str, str, str]] = deque()
        self._last_alert: float | None = None
        self._lock = threading.Lock()

    def observe(
        self,
        event_type: str,
        path: str | os.PathLike[str],
        *,
        now: float | None = None,
    ) -> ThreatSignal | None:
        kind = str(event_type or "").upper()
        if kind not in self.WATCHED_EVENTS:
            return None
        normalized = os.path.normcase(os.path.abspath(os.fspath(path)))
        timestamp = time.monotonic() if now is None else float(now)
        extension = Path(normalized).suffix.lower()[:24] or "[kengaytmasiz]"
        with self._lock:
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
            return ThreatSignal(
                event_count=event_count,
                unique_paths=len(unique_paths),
                window_seconds=self.window_seconds,
                changed_extensions=extensions[:24],
            )

    def reset(self) -> None:
        with self._lock:
            self._samples.clear()
            self._last_alert = None
