"""Windows huquqlari va katalogga kirish imkoniyatini aniqlash."""
from __future__ import annotations
import os
import platform
from pathlib import Path

def is_windows_admin() -> bool:
    """Joriy jarayon administrator huquqida ishlayotganini tekshiradi."""
    if platform.system() != "Windows":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False

def check_directory_access(directory: str | Path) -> tuple[bool, str | None]:
    """Katalogni o'qish mumkinligini tekshiradi va tushunarli xato qaytaradi."""
    path = Path(directory).expanduser()
    if not path.exists():
        return False, f"Katalog topilmadi: {path}"
    if not path.is_dir():
        return False, f"Ko'rsatilgan yo'l katalog emas: {path}"
    try:
        with os.scandir(path) as entries:
            next(entries, None)
        return True, None
    except PermissionError:
        return False, "Ruxsat yetarli emas. Kerak bo'lsa dasturni administrator sifatida ishga tushiring."
    except OSError as exc:
        return False, f"Katalogni o'qishda xatolik: {exc}"
