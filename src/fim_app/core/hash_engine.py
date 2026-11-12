"""Fayllar uchun SHA-256 xesh hisoblash moduli."""

from pathlib import Path


def calculate_sha256(file_path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Fayl SHA-256 xeshini bo‘laklab hisoblaydi."""
    raise NotImplementedError("SHA-256 algoritmi keyingi bosqichda yoziladi.")
