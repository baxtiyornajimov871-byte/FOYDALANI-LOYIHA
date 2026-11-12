"""Watchdog asosida fayl tizimi hodisalarini qayd etish."""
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
        if not event.is_directory: self.owner._queue("CREATED", event.src_path)
    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory: self.owner._queue("MODIFIED", event.src_path)
    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory: self.owner._deleted(event.src_path)
    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory: self.owner._moved(event.src_path, event.dest_path)

class FileMonitor:
    def __init__(self, directory: str | Path, database: Database | None = None,
                 callback: EventCallback | None = None, debounce_seconds: float = 0.5) -> None:
        self.directory = Path(directory).expanduser().resolve()
        self.database, self.callback = database, callback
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
            if self._observer and self._observer.is_alive(): return
            self._closed = False
            self._observer = Observer()
            self._observer.schedule(_Handler(self), str(self.directory), recursive=True)
            self._observer.start()

    def stop(self) -> None:
        with self._lock:
            self._closed = True
            timers, self._timers = list(self._timers.values()), {}
            observer, self._observer = self._observer, None
        for timer in timers: timer.cancel()
        if observer:
            observer.stop()
            observer.join(timeout=5)

    def _queue(self, event_type: str, path: str) -> None:
        key = str(Path(path).resolve())
        with self._lock:
            if self._closed: return
            old = self._timers.pop(key, None)
            if old: old.cancel()
            timer = threading.Timer(self.debounce_seconds, self._process, args=(event_type, key))
            timer.daemon = True
            self._timers[key] = timer
            timer.start()

    def _process(self, event_type: str, path: str) -> None:
        with self._lock:
            self._timers.pop(path, None)
            if self._closed: return
        target = Path(path)
        try:
            previous = None
            stable = 0
            for _ in range(12):
                stat = target.stat()
                current = (stat.st_size, stat.st_mtime_ns)
                stable = stable + 1 if current == previous else 0
                if stable >= 2: break
                previous = current
                time.sleep(0.15)
            digest = calculate_sha256(target)
            baseline = self.database.get_baseline(path) if self.database else None
            old_hash = self._last_seen_hashes.get(path, baseline["sha256"] if baseline else None)
            if old_hash == digest: return
            self._last_seen_hashes[path] = digest
            self._record("MODIFIED" if old_hash else "CREATED", path, digest, old_hash)
        except FileNotFoundError:
            self._deleted(path)
        except OSError as exc:
            self._record("ERROR", path, None, details=str(exc))

    def _deleted(self, path: str) -> None:
        resolved = str(Path(path).resolve())
        old = self._last_seen_hashes.pop(resolved, None)
        if self.database:
            baseline = self.database.get_baseline(resolved)
            old = old or (baseline["sha256"] if baseline else None)
            self.database.remove_baseline(resolved) if baseline and self.database.verify_baseline_integrity() else None
        self._record("DELETED", resolved, None, old)

    def _moved(self, source: str, destination: str) -> None:
        src, dst = str(Path(source).resolve()), str(Path(destination).resolve())
        old = self._last_seen_hashes.pop(src, None)
        baseline = self.database.get_baseline(src) if self.database else None
        old = old or (baseline["sha256"] if baseline else None)
        if self.database and baseline and self.database.verify_baseline_integrity():
            self.database.remove_baseline(src)
        self._record("MOVED", src, None, old, details=f"Yangi manzil: {dst}")
        self._queue("CREATED", dst)

    def _record(self, event_type: str, path: str, new_hash: str | None,
                old_hash: str | None = None, details: str | None = None) -> None:
        payload = {"event_type": event_type, "path": path, "old_sha256": old_hash,
                   "new_sha256": new_hash, "details": details}
        if self.database:
            self.database.add_event(event_type, path, old_hash, new_hash, details)
        if self.callback:
            try: self.callback(payload)
            except Exception: pass
