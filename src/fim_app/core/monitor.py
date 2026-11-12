"""Watchdog asosida barqaror, takroriy hodisalarni kamaytiruvchi monitoring."""
from __future__ import annotations
import threading
import time
from pathlib import Path
from typing import Callable
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from fim_app.core.hash_engine import calculate_sha256
from fim_app.storage.database import Database

EventCallback = Callable[[dict[str, str | None]], None]

class _Handler(FileSystemEventHandler):
    def __init__(self, owner: "FileMonitor") -> None:
        self.owner = owner
    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.owner._queue("CREATED", event.src_path)
    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.owner._queue("MODIFIED", event.src_path)
    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.owner._record("DELETED", event.src_path, None)
            self.owner._last_seen_hashes.pop(str(Path(event.src_path).resolve()), None)
    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.owner._record("MOVED", event.src_path, None, destination=event.dest_path)
            self.owner._last_seen_hashes.pop(str(Path(event.src_path).resolve()), None)

class FileMonitor:
    """Katalogni kuzatadi; fayl yozilishi tugashini kutadi va takroriy xabarni kamaytiradi."""
    def __init__(self, directory: str | Path, database: Database | None = None,
                 callback: EventCallback | None = None, debounce_seconds: float = 0.5) -> None:
        self.directory = Path(directory).expanduser().resolve()
        self.database = database
        self.callback = callback
        self.debounce_seconds = max(0.1, debounce_seconds)
        self._observer: Observer | None = None
        self._timers: dict[str, threading.Timer] = {}
        self._lock = threading.RLock()
        self._closed = False
        self._last_seen_hashes: dict[str, str] = {}

    def start(self) -> None:
        if not self.directory.is_dir():
            raise NotADirectoryError(f"Kuzatiladigan katalog topilmadi: {self.directory}")
        with self._lock:
            if self._observer and self._observer.is_alive():
                return
            self._closed = False
            self._observer = Observer()
            self._observer.schedule(_Handler(self), str(self.directory), recursive=True)
            self._observer.start()

    def stop(self) -> None:
        with self._lock:
            self._closed = True
            timers = list(self._timers.values())
            self._timers.clear()
            observer = self._observer
            self._observer = None
        for timer in timers:
            timer.cancel()
        if observer:
            observer.stop()
            observer.join(timeout=5)

    def _queue(self, event_type: str, path: str) -> None:
        key = str(Path(path).resolve())
        with self._lock:
            if self._closed:
                return
            previous = self._timers.pop(key, None)
            if previous:
                previous.cancel()
            timer = threading.Timer(self.debounce_seconds, self._process_stable, args=(event_type, key))
            timer.daemon = True
            self._timers[key] = timer
            timer.start()

    def _process_stable(self, event_type: str, path: str) -> None:
        with self._lock:
            self._timers.pop(path, None)
            if self._closed:
                return
        target = Path(path)
        try:
            previous = None
            stable_checks = 0
            for _ in range(10):
                stat = target.stat()
                current = (stat.st_size, stat.st_mtime_ns)
                if current == previous:
                    stable_checks += 1
                    if stable_checks >= 2:
                        break
                else:
                    stable_checks = 0
                previous = current
                time.sleep(0.15)
            digest = calculate_sha256(target)
            baseline = self.database.get_baseline(path) if self.database else None
            trusted_hash = baseline["sha256"] if baseline else None
            last_hash = self._last_seen_hashes.get(path, trusted_hash)
            if last_hash == digest:
                return
            actual_type = "MODIFIED" if last_hash is not None else "CREATED"
            self._last_seen_hashes[path] = digest
            self._record(actual_type, path, digest, old_hash=last_hash)
        except FileNotFoundError:
            self._record("DELETED", path, None)
        except OSError as exc:
            self._record("ERROR", path, None, details=str(exc))

    def _record(self, event_type: str, path: str, new_hash: str | None,
                old_hash: str | None = None, destination: str | None = None,
                details: str | None = None) -> None:
        payload: dict[str, str | None] = {
            "event_type": event_type, "path": str(Path(path).resolve()),
            "old_sha256": old_hash, "new_sha256": new_hash,
            "details": details, "destination": destination,
        }
        if self.database:
            self.database.add_event(event_type, payload["path"], old_hash, new_hash,
                                    details or (f"Ko'chirildi: {destination}" if destination else None))
        if self.callback:
            try:
                self.callback(payload)
            except Exception:
                # UI callback xatosi monitoring oqimini to'xtatmasligi kerak.
                pass
