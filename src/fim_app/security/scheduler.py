"""Windows Task Scheduler orqali tizimga kirishda worker'ni ishga tushirish."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from fim_app.core.hash_engine import has_reparse_component
from fim_app.security.windows import is_windows_admin

TASK_NAME = "INTEGRIX Fon Kuzatuvi"
LEGACY_TASK_NAMES = ("FIM Fon Kuzatuvi", "FIM Background Monitor")


def _run_hidden(*args, **kwargs):
    """Windows konsol oynasini ko‘rsatmasdan yordamchi buyruqni bajaradi."""
    if os.name == "nt":
        # CREATE_NO_WINDOW: schtasks.exe uchun alohida qora terminal oynasi ochilmasin.
        kwargs["creationflags"] = (
            kwargs.get("creationflags", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
    return subprocess.run(*args, **kwargs)


def _validated_directory(directory: str | Path) -> Path:
    path = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
    if not path.is_dir():
        raise NotADirectoryError(f"Kuzatiladigan jild topilmadi: {path}")
    if has_reparse_component(path):
        raise PermissionError("Ramziy havola, ulanish jildi yoki maxsus yo‘naltirilgan jildni avtomatik kuzatish xavfsizlik sababli taqiqlangan.")
    return path


def install_logon_task(directory: str | Path) -> tuple[bool, str]:
    """Joriy foydalanuvchi tizimga kirganda INTEGRIX worker'ini ishga tushiradi."""
    if os.name != "nt":
        return False, "Windows vazifalar rejalashtirgichi bilan bog‘lanish faqat Windows tizimida mavjud."
    try:
        target = _validated_directory(directory)
        project_root = Path(__file__).resolve().parents[3]
        entry = project_root / "run.py"
        if getattr(sys, "frozen", False):
            action = f'"{sys.executable}" --fon-kuzatuvi "{target}"'
        else:
            python = Path(sys.executable)
            pythonw = python.with_name("pythonw.exe")
            executable = pythonw if pythonw.exists() else python
            action = f'"{executable}" "{entry}" --fon-kuzatuvi "{target}"'
        # Yangi vazifa muvaffaqiyatli yaratilmaguncha eski FIM vazifasini o'chirmaymiz.
        # Yangilash xatosi fon kuzatuvini tasodifan yo'qotmaydi.
        run_level = "HIGHEST" if is_windows_admin() else "LIMITED"
        result = _run_hidden(
            ["schtasks.exe", "/Create", "/TN", TASK_NAME, "/SC", "ONLOGON",
             "/TR", action, "/RL", run_level, "/F"],
            capture_output=True, text=True, check=False, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return False, "Windows vazifalar rejalashtirgichi 30 soniyada javob bermadi; vazifa holatini tekshiring."
    except (OSError, ValueError) as exc:
        return False, f"Avtomatik boshlashni sozlab bo‘lmadi: {exc}"
    if result.returncode:
        return False, result.stderr.strip() or result.stdout.strip() or "Vazifa yaratilmadi."
    cleanup_warnings = []
    for old_name in LEGACY_TASK_NAMES:
        try:
            cleanup = _run_hidden(
                ["schtasks.exe", "/Delete", "/TN", old_name, "/F"],
                capture_output=True, text=True, check=False, timeout=10,
            )
            if cleanup.returncode:
                cleanup_warnings.append(old_name)
        except (OSError, subprocess.TimeoutExpired):
            cleanup_warnings.append(old_name)
    if cleanup_warnings:
        return True, (
            "INTEGRIX avtomatik ishga tushirish vazifasi yaratildi. "
            "Eski vazifa(lar)ni qo'lda tekshiring: " + ", ".join(cleanup_warnings)
        )
    return True, "Windows tizimiga kirilganda INTEGRIX fon kuzatuvini boshlaydigan vazifa yaratildi."


def get_logon_task_status() -> tuple[bool | None, str]:
    """INTEGRIX yoki eski FIM avtomatik boshlash vazifasi borligini tekshiradi."""
    if os.name != "nt":
        return None, "Avtomatik boshlash holati faqat Windows tizimida tekshiriladi."
    try:
        result = _run_hidden(
            ["schtasks.exe", "/Query", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, check=False, timeout=15,
        )
    except subprocess.TimeoutExpired:
        return None, "Vazifalar rejalashtirgichi 15 soniyada javob bermadi."
    except OSError as exc:
        return None, f"Avtomatik boshlash holatini tekshirib bo‘lmadi: {exc}"
    if result.returncode:
        return None, result.stderr.strip() or result.stdout.strip() or "Vazifalar ro‘yxatini o‘qib bo‘lmadi."
    import csv
    import io
    try:
        task_names = {
            row[0].strip().lstrip("\ufeff\\")
            for row in csv.reader(io.StringIO(result.stdout))
            if row and row[0].strip()
        }
    except (csv.Error, UnicodeError) as exc:
        return None, f"Vazifalar ro‘yxati noto‘g‘ri o‘qildi: {exc}"
    for task_name in (TASK_NAME, *LEGACY_TASK_NAMES):
        if task_name in task_names:
            return True, task_name
    return False, "INTEGRIX avtomatik boshlash vazifasi o‘rnatilmagan."


def remove_logon_task() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Windows vazifalar rejalashtirgichi bilan bog‘lanish faqat Windows tizimida mavjud."
    try:
        results = []
        for task_name in (TASK_NAME, *LEGACY_TASK_NAMES):
            results.append(_run_hidden(
                ["schtasks.exe", "/Delete", "/TN", task_name, "/F"],
                capture_output=True, text=True, check=False, timeout=30,
            ))
    except subprocess.TimeoutExpired:
        return False, "Windows vazifalar rejalashtirgichi 30 soniyada javob bermadi; vazifa holatini tekshiring."
    except OSError as exc:
        return False, f"Avtomatik boshlash vazifasini o‘chirib bo‘lmadi: {exc}"
    removed = [
        name for name, result in zip((TASK_NAME, *LEGACY_TASK_NAMES), results)
        if result.returncode == 0
    ]
    failed = [
        name for name, result in zip((TASK_NAME, *LEGACY_TASK_NAMES), results)
        if result.returncode != 0
    ]
    if not removed:
        details = "; ".join(
            f"{name}: {(result.stderr or result.stdout or 'o‘chirilmadi').strip()[:240]}"
            for name, result in zip((TASK_NAME, *LEGACY_TASK_NAMES), results)
            if result.returncode != 0
        )
        return False, "Hech bir avtomatik boshlash vazifasi o‘chirilmadi. " + details
    if failed:
        return True, (
            "Quyidagi vazifalar o‘chirildi: " + ", ".join(removed)
            + ". Quyidagilarni o‘chirish amalga oshmadi: " + ", ".join(failed)
            + ". Ularning holatini alohida tekshiring."
        )
    return True, "INTEGRIX va eski avtomatik boshlash vazifalari o‘chirildi."
