"""Watchdog asosida real vaqt fayl monitoringi."""


class FileMonitor:
    """Fayl tizimi hodisalarini qabul qiluvchi monitoring xizmati."""

    def start(self) -> None:
        raise NotImplementedError("Monitoring keyingi bosqichda yoziladi.")

    def stop(self) -> None:
        raise NotImplementedError("Monitoringni to‘xtatish keyingi bosqichda yoziladi.")
