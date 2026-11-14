"""INTEGRIX dasturining Windows foydalanuvchi profiliga mos sozlamalari."""
from __future__ import annotations
import os
from pathlib import Path

APP_NAME = "INTEGRIX — Fayl yaxlitligi va tahdidlar nazorati"
APP_VERSION = "0.7.0"
DEFAULT_HASH_ALGORITHM = "sha256"
DEFAULT_SCAN_CHUNK_SIZE = 1024 * 1024

def _data_home() -> Path:
    root = os.environ.get("LOCALAPPDATA")
    if root:
        # Legacy folder is retained: the event guard is bound to this DB path.
        return Path(root) / "FIM"
    return Path.home() / ".fim"

APP_DATA_DIR = _data_home()
DATABASE_PATH = APP_DATA_DIR / "fim.db"
EXCLUSIONS_PATH = APP_DATA_DIR / "exclusions.json"
LOG_PATH = APP_DATA_DIR / "logs" / "fim.log"
