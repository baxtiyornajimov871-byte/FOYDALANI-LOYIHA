"""FIM ilovasining ishga tushirish nuqtasi."""
from fim_app.config.settings import DATABASE_PATH
from fim_app.storage.database import Database
from fim_app.ui.app import FIMDashboard
from fim_app.security.instance_lock import SingleInstanceGuard


def main() -> None:
    instance_guard = SingleInstanceGuard()
    if not instance_guard.acquire():
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(
                None,
                "FIM grafik oynasi allaqaçon işlayapti. Yangi oyna oçilmadi.",
                "FIM — Fayl yaxlitligini nazorat qiliş",
                0x40,
            )
        except Exception:
            print("FIM grafik oynasi allaqaçon işlayapti.", flush=True)
        return
    try:
        database = Database(DATABASE_PATH)
        database.initialize()
        FIMDashboard(database).run()
    finally:
        instance_guard.release()
