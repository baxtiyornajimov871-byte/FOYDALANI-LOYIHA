"""SQLite saqlash qatlami; baseline imzosi DB tranzaksiyasi bilan atomik saqlanadi."""
from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable, Mapping

from fim_app.security.baseline import BaselineIntegrity


class Database:
    def __init__(self, database_path: str | Path = "data/fim.db",
                 integrity: BaselineIntegrity | None = None) -> None:
        self.database_path = Path(database_path)
        self.integrity = integrity or BaselineIntegrity()
        # Eski versiyadagi tashqi imzo faylini migratsiya uchun saqlab qolamiz.
        self.signature_path = self.database_path.with_suffix(self.database_path.suffix + ".baseline.sig")
        self._lock = threading.RLock()

    def _connect(self) -> sqlite3.Connection:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.database_path, timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 15000")
        return connection

    @staticmethod
    def _records(connection: sqlite3.Connection) -> list[dict[str, Any]]:
        return [dict(row) for row in connection.execute(
            "SELECT path, sha256 FROM baseline ORDER BY path"
        ).fetchall()]

    def initialize(self) -> None:
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS baseline (
                    path TEXT PRIMARY KEY, sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL DEFAULT 0, mtime_ns INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL,
                    path TEXT NOT NULL, old_sha256 TEXT, new_sha256 TEXT,
                    details TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);
                CREATE INDEX IF NOT EXISTS idx_events_path ON events(path);
                CREATE TABLE IF NOT EXISTS security_metadata (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
            """)
            row = connection.execute(
                "SELECT value FROM security_metadata WHERE key='baseline_hmac'"
            ).fetchone()
            if row is None:
                records = self._records(connection)
                legacy_ok = bool(records) and self.integrity.verify(records, self.signature_path)
                if records and not legacy_ok:
                    # Eski baseline imzosiz yoki buzilgan: uni avtomatik qayta imzolamaymiz.
                    return
                signature = self.integrity.sign_value(records)
                connection.execute(
                    "INSERT INTO security_metadata(key,value) VALUES('baseline_hmac',?)",
                    (signature,),
                )

    def _signature(self, connection: sqlite3.Connection) -> str | None:
        row = connection.execute(
            "SELECT value FROM security_metadata WHERE key='baseline_hmac'"
        ).fetchone()
        return str(row["value"]) if row else None

    def verify_baseline_integrity(self) -> bool:
        try:
            with self._connect() as connection:
                signature = self._signature(connection)
                if not signature:
                    return False
                return self.integrity.verify_value(self._records(connection), signature)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            return False

    def _require_trusted_baseline(self) -> None:
        if not self.verify_baseline_integrity():
            raise PermissionError(
                "Etalon baza imzosi noto'g'ri yoki mavjud emas. "
                "Ma'lumotlarni avtomatik qayta imzolash xavfsizlik sababli bloklandi."
            )

    @staticmethod
    def _validate_digest(sha256: str) -> str:
        if len(sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in sha256):
            raise ValueError("SHA-256 qiymati 64 ta hexadecimal belgidan iborat bo'lishi kerak")
        return sha256.lower()

    def _write_signature(self, connection: sqlite3.Connection) -> None:
        signature = self.integrity.sign_value(self._records(connection))
        connection.execute(
            """INSERT INTO security_metadata(key,value) VALUES('baseline_hmac',?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
            (signature,),
        )

    def replace_baseline(self, records: Iterable[Mapping[str, Any]]) -> int:
        """Faqat to'liq skan natijasini bitta atomik tranzaksiyada almashtirish uchun."""
        normalized = []
        for item in records:
            path = str(item["path"])
            digest = self._validate_digest(str(item["sha256"]))
            size = int(item.get("size", 0))
            mtime_ns = int(item.get("mtime_ns", 0))
            if size < 0 or mtime_ns < 0:
                raise ValueError("Fayl hajmi va mtime manfiy bo'lishi mumkin emas")
            normalized.append((path, digest, size, mtime_ns))
        with self._lock, self._connect() as connection:
            if not self.verify_baseline_integrity():
                raise PermissionError("Etalon baza ishonchli emas; almashtirish bloklandi.")
            connection.execute("DELETE FROM baseline")
            connection.executemany("""
                INSERT INTO baseline(path, sha256, size, mtime_ns)
                VALUES (?, ?, ?, ?)
            """, normalized)
            self._write_signature(connection)
        return len(normalized)

    def set_baseline(self, path: str, sha256: str, size: int = 0, mtime_ns: int = 0) -> None:
        digest = self._validate_digest(sha256)
        if size < 0 or mtime_ns < 0:
            raise ValueError("Fayl hajmi va mtime manfiy bo'lishi mumkin emas")
        with self._lock, self._connect() as connection:
            if not self.verify_baseline_integrity():
                raise PermissionError("Etalon baza ishonchli emas; o'zgartirish bloklandi.")
            connection.execute("""
                INSERT INTO baseline(path, sha256, size, mtime_ns, updated_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256,
                size=excluded.size, mtime_ns=excluded.mtime_ns, updated_at=CURRENT_TIMESTAMP
            """, (path, digest, size, mtime_ns))
            self._write_signature(connection)

    def get_baseline(self, path: str) -> dict[str, Any] | None:
        self._require_trusted_baseline()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline WHERE path=?",
                (path,),
            ).fetchone()
            return dict(row) if row else None

    def get_all_baseline(self) -> list[dict[str, Any]]:
        self._require_trusted_baseline()
        with self._connect() as connection:
            return [dict(row) for row in connection.execute(
                "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline ORDER BY path"
            ).fetchall()]

    def remove_baseline(self, path: str) -> None:
        with self._lock, self._connect() as connection:
            if not self.verify_baseline_integrity():
                raise PermissionError("Etalon baza ishonchli emas; o'zgartirish bloklandi.")
            connection.execute("DELETE FROM baseline WHERE path=?", (path,))
            self._write_signature(connection)

    def add_event(self, event_type: str, path: str, old_sha256: str | None = None,
                  new_sha256: str | None = None, details: str | None = None) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO events(event_type,path,old_sha256,new_sha256,details) VALUES (?,?,?,?,?)",
                (event_type, path, old_sha256, new_sha256, details),
            )
            return int(cursor.lastrowid)

    def get_events(self, limit: int = 500) -> list[dict[str, Any]]:
        if limit < 1:
            raise ValueError("limit kamida 1 bo'lishi kerak")
        with self._connect() as connection:
            return [dict(row) for row in connection.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()]
