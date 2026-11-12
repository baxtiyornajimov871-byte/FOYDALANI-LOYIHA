"""Windows Task Scheduler orqali tizimga kirishda worker'ni ishga tushirish."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

TASK_NAME = "FIM Background Monitor"


def install_logon_task(directory: str | Path) -> tuple[bool, str]:
    """Joriy foydalanuvchi tizimga kirganda FIM worker'ini ishga tushiradi."""
    if os.name != "nt":
        return False, "Task Scheduler integratsiyasi faqat Windows'da mavjud."
    project_root = Path(__file__).resolve().parents[2]
    entry = project_root / "run.py"
    if getattr(sys, "frozen", False):
        action = f'"{sys.executable}" --worker "{Path(directory).resolve()}"'
    else:
        python = Path(sys.executable)
        pythonw = python.with_name("pythonw.exe")
        executable = pythonw if pythonw.exists() else python
        action = f'"{executable}" "{entry}" --worker "{Path(directory).resolve()}"'
    result = subprocess.run(
        ["schtasks", "/Create", "/TN", TASK_NAME, "/SC", "ONLOGON",
         "/TR", action, "/RL", "LIMITED", "/F"],
        capture_output=True, text=True, check=False
    )
    if result.returncode:
        return False, result.stderr.strip() or result.stdout.strip() or "Vazifa yaratilmadi."
    return True, "FIM fon monitoringi uchun tizimga kirish vazifasi yaratildi."


def remove_logon_task() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Task Scheduler integratsiyasi faqat Windows'da mavjud."
    result = subprocess.run(
        ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"],
        capture_output=True, text=True, check=False
    )
    if result.returncode:
        return False, result.stderr.strip() or "Vazifani o'chirib bo'lmadi."
    return True, "Avtomatik ishga tushish vazifasi o'chirildi."
