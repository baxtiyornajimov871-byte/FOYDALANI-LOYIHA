"""INTEGRIX ilovasining ishga tushirish nuqtasi."""
from fim_app.config.settings import APP_NAME, APP_VERSION, DATABASE_PATH
from fim_app.storage.database import Database
from fim_app.ui.app import FIMDashboard
from fim_app.security.instance_lock import SingleInstanceGuard
from fim_app.security.web_agent import WebAgentReporter


def main() -> None:
    instance_guard = SingleInstanceGuard()
    if not instance_guard.acquire():
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(
                None,
                "INTEGRIX grafik oynasi allaqachon ishlayapti. Yangi oyna ochilmadi.",
                f"{APP_NAME}  ·  v{APP_VERSION}",
                0x40,
            )
        except Exception:
            print("INTEGRIX grafik oynasi allaqachon ishlayapti.", flush=True)
        return
    reporter = None
    try:
        database = Database(DATABASE_PATH)
        database.initialize()
        dashboard = FIMDashboard(database)
        try:
            reporter = WebAgentReporter(
                database,
                interval_seconds=60,
                monitor_active_provider=lambda: dashboard.monitor is not None,
            )
            reporter.start()
        except Exception as exc:
            reporter = None
            print(f"INTEGRIX veb agenti yoqilmadi: {exc}", flush=True)
        dashboard.run()
    finally:
        if reporter is not None:
            reporter.stop()
        instance_guard.release()
