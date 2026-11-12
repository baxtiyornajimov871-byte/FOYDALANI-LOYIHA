"""Kuzatiladigan kataloglarni dastlabki skanerlash."""

from pathlib import Path


def scan_directory(directory: str | Path) -> dict[str, str]:
    """Katalogdagi fayl yo‘llari va SHA-256 xeshlarini qaytaradi."""
    raise NotImplementedError("Dastlabki skanerlash keyingi bosqichda yoziladi.")
