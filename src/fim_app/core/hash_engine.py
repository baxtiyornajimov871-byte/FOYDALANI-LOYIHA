"""Katta fayllar uchun xotirani tejaydigan SHA-256 hisoblash."""
from __future__ import annotations
import hashlib
from pathlib import Path

def calculate_sha256(file_path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Fayl SHA-256 xeshini bo'laklab hisoblaydi."""
    path = Path(file_path)
    if chunk_size < 1:
        raise ValueError("chunk_size kamida 1 bayt bo'lishi kerak")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()
