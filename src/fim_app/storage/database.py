"""SQLite saqlash qatlami va HMAC bilan baseline yaxlitligini nazorat qilish."""
from __future__ import annotations
import sqlite3
from pathlib import Path
from typing import Any
from fim_app.security.baseline import BaselineIntegrity

class Database:
    def __init__(self, database_path: str | Path = "data/fim.db",
                 integrity: BaselineIntegrity | None = None) -> None:
        self.database_path = Path(database_path)
        self.integrity = integrity or BaselineIntegrity()
        self.signature_path = self.database_path.with_suffix(self.database_path.suffix + ".baseline.sig")

    def _connect(self) -> sqlite3.Connection:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.database_path, timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 15000")
        return connection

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
            """)
        # Birinchi ishga tushishda bo'sh baseline imzolanadi. Imzo yo'qolgan
        # yoki buzilgan mavjud baseline avtomatik qayta imzolanmaydi.
        if not self.signature_path.exists() and not self.get_all_baseline():
            self._sign_baseline()

    def _sign_baseline(self) -> None:
        self.integrity.sign(self.get_all_baseline(), self.signature_path)

    def verify_baseline_integrity(self) -> bool:
        if not self.signature_path.is_file():
            return False
        return self.integrity.verify(self.get_all_baseline(), self.signature_path)

    def set_baseline(self, path: str, sha256: str, size: int = 0, mtime_ns: int = 0) -> None:
        with self._connect() as connection:
            connection.execute("""
                INSERT INTO baseline(path, sha256, size, mtime_ns, updated_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256,
                size=excluded.size, mtime_ns=excluded.mtime_ns, updated_at=CURRENT_TIMESTAMP
            """, (path, sha256, size, mtime_ns))
        self._sign_baseline()

    def get_baseline(self, path: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline WHERE path=?",
                (path,),
            ).fetchone()
            return dict(row) if row else None

    def get_all_baseline(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            return [dict(row) for row in connection.execute(
                "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline ORDER BY path"
            ).fetchall()]

    def remove_baseline(self, path: str) -> None:
        with self._connect() as connection:
            connection.execute("DELETE FROM baseline WHERE path=?", (path,))
        self._sign_baseline()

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
