"""Dastur oynasidan mustaqil ishlaydigan fon kuzatuvi."""
from __future__ import annotations

import os
import ctypes
import logging
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from fim_app.config.settings import APP_DATA_DIR, DATABASE_PATH
from fim_app.core.monitor import FileMonitor
from fim_app.core.hash_engine import has_reparse_component
from fim_app.security.baseline import _restrict_acl
from fim_app.storage.database import Database

STOP_FILE = APP_DATA_DIR / "fon jarayoni.stop"
PID_FILE = APP_DATA_DIR / "fon jarayoni.pid"
WORKER_LOG = APP_DATA_DIR / "fon jarayoni.log"
_WORKER_MUTEX_HANDLE = None


def _validate_control_path(path: Path) -> None:
    """Fon jarayonini boshqarish fayllari havola orqali boshqa manzilga yo'naltirilmasin."""
    if has_reparse_component(path):
        raise PermissionError(f"Fon jarayonini boshqarish yo'lida ramziy havola yoki maxsus yo'naltirish mavjud: {path}")


def _acquire_fon jarayoni_jarayonlararo qulf() -> bool:
    """Windows jarayonlararo qulf bir foydalanuvchi sessiyasida faqat bitta fon jarayoniga ruxsat beradi."""
    global _WORKER_MUTEX_HANDLE
    if os.name != "nt":
        return False
    ctypes.set_last_error(0)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool
    handle = kernel32.CreateMutexW(None, True, "Local\\FOYDALANISH_LOYIHA_FIM_WORKER")
    if not handle:
        raise OSError(ctypes.get_last_error(), "FIM fon jarayoni uchun qulf yaratilmadi")
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        kernel32.CloseHandle(handle)
        return False
    _WORKER_MUTEX_HANDLE = handle  # jarayon tugaguncha handle ochiq qoladi
    return True


def _fon jarayoni_jarayonlararo qulf_is_active() -> bool:
    """Jarayon raqami yozuvi eskirgan bo'lsa ham, haqiqiy fon jarayoni qulfini tekshiradi."""
    if os.name != "nt":
        return False
    ctypes.set_last_error(0)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool
    handle = kernel32.CreateMutexW(None, False, "Local\\FOYDALANISH_LOYIHA_FIM_WORKER")
    if not handle:
        raise OSError(ctypes.get_last_error(), "FIM fon jarayoni qulfini tekshirib bo'lmadi")
    already_exists = ctypes.get_last_error() == 183  # ERROR_ALREADY_EXISTS
    kernel32.CloseHandle(handle)
    return already_exists


def _read_fon jarayoni_pid() -> int | None:
    """Jarayon raqami faylini xavfsiz o'qiydi; noto'g'ri yoki manfiy qiymatni rad etadi."""
        _validate_control_path(PID_FILE)
        pid = int(PID_FILE.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None
    return pid if pid > 0 else None


def _fon jarayoni_logger() -> logging.Logger:
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    _validate_control_path(WORKER_LOG)
    logger = logging.getLogger("fim.fon jarayoni")
    if not logger.handlers:
        handler = logging.FileHandler(WORKER_LOG, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        logger.addHandler(handler)
        _restrict_acl(WORKER_LOG)
        logger.setLevel(logging.INFO)
    return logger


def _pid_is_running(pid: int) -> bool:
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


@contextmanager
def _fon jarayoni_control_lock():
    """Ishga tushirish va to'xtatish buyruqlarini jarayonlararo qulf bilan ketma-ket bajaradi."""
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    lock_path = APP_DATA_DIR / "fon jarayoni.control.lock"
    _validate_control_path(lock_path)
    with lock_path.open("a+b") as lock_file:
        lock_file.seek(0, os.SEEK_END)
        if lock_file.tell() == 0:
            lock_file.write(b"x")
            lock_file.flush()
        lock_file.seek(0)
        if os.name == "nt":
            import msvcrt
            acquired = False
            for _ in range(200):
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                    acquired = True
                    break
                except OSError:
                    time.sleep(0.05)
            if not acquired:
                raise TimeoutError("Fon jarayonini boshqarish qulfini 10 soniyada olib bo'lmadi")
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def start_background_fon jarayoni(directory: str | Path) -> tuple[bool, str]:
        """Fon kuzatuvini mustaqil jarayonda ishga tushiradi."""
        if os.name != "nt":
            return False, "Fon rejimi hozircha faqat Windows tizimida ishlaydi."
        try:
            with _fon jarayoni_control_lock():
                _validate_control_path(DATABASE_PATH)
                if not DATABASE_PATH.is_file():
                    return False, "Etalon bazasi topilmadi. Avval dasturda etalon yarating."
                database = Database(DATABASE_PATH)
                if not database.verify_baseline_integrity():
                    return False, "Etalon bazasining HMAC imzosi tekshiruvdan o'tmadi. Xavfsizlik sababli fon kuzatuvi to'xtatildi."
                if not database.verify_baseline_root(directory):
                    return False, "Tanlangan jild etalon yaratilgan jildga mos emas. To'g'ri jildni tanlang."
                pid = _read_fon jarayoni_pid()
                jarayonlararo qulf_active = _fon jarayoni_jarayonlararo qulf_is_active()
                if jarayonlararo qulf_active:
                    suffix = f" (jarayon raqami {pid})" if pid and _pid_is_running(pid) else ""
                    return False, f"Fon kuzatuvi allaqachon ishlayapti{suffix}."
                # PID qayta ishlatilgan bo'lishi mumkin; haqiqiy fon jarayoni jarayonlararo qulf bilan aniqlanadi.
                _validate_control_path(PID_FILE)
                PID_FILE.unlink(missing_ok=True)
                _validate_control_path(STOP_FILE)
                STOP_FILE.unlink(missing_ok=True)
                project_root = Path(__file__).resolve().parents[2]
                entry = project_root / "run.py"
                if getattr(sys, "frozen", False):
                    command = [sys.executable, "--fon jarayoni", str(Path(directory).resolve())]
                else:
                    python = Path(sys.executable)
                    pythonw = python.with_name("pythonw.exe")
                    executable = str(pythonw if pythonw.exists() else python)
                    command = [executable, str(entry), "--fon jarayoni", str(Path(directory).resolve())]
                flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
                process = subprocess.Popen(
                    command, cwd=str(project_root), creationflags=flags, close_fds=True
                )
                return True, f"Fon kuzatuvi ishga tushirildi (jarayon raqami {process.pid})."
        except Exception as exc:
            return False, f"Fon kuzatuvini ishga tushirib bo'lmadi: {exc}"


def stop_background_fon jarayoni() -> tuple[bool, str]:
    """Fon jarayoniga xavfsiz to'xtash signalini beradi."""
    if os.name != "nt":
        return False, "Fon rejimi hozircha faqat Windows tizimida ishlaydi."
    try:
        with _fon jarayoni_control_lock():
            _validate_control_path(STOP_FILE)
            STOP_FILE.write_text("stop", encoding="ascii")
            _restrict_acl(STOP_FILE)
        return True, "Fon kuzatuviga xavfsiz to'xtash buyrug'i yuborildi."
    except Exception as exc:
        return False, f"Fon kuzatuvini to'xtatib bo'lmadi: {exc}"


def run_background_fon jarayoni(directory: str | Path) -> int:
    """Fon jarayoni; to'xtash belgisi kelguncha kuzatuvni davom ettiradi."""
    logger = logging.getLogger("fim.fon jarayoni")
    database = Database(DATABASE_PATH)
    monitor = FileMonitor(directory, database)
    owns_fon jarayoni = False
    try:
        APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not _acquire_fon jarayoni_jarayonlararo qulf():
            logger.info("Ikkinchi fon jarayonining ishga tushishi to'xtatildi; boshqa jarayon allaqachon faol.")
            return 0
        owns_fon jarayoni = True
        # STOP_FILE launcher tomonidan tozalanadi. Bu yerda o'chirilmaydi:
        # stop signali fon jarayoni ishga tushishidan oldin yuborilgan bo'lishi mumkin.
        _validate_control_path(PID_FILE)
        PID_FILE.write_text(str(os.getpid()), encoding="ascii")
        _restrict_acl(PID_FILE)
        logger = _fon jarayoni_logger()
        if not DATABASE_PATH.is_file() or not database.verify_baseline_integrity():
            raise PermissionError("Etalon bazasi mavjud emas yoki HMAC imzosi tekshiruvdan o'tmadi.")
        if not database.verify_baseline_root(directory):
            raise PermissionError("Fon jarayoni uchun tanlangan jild etalon bilan mos emas.")
        logger.info("Fon kuzatuvi ishga tushmoqda: %s", directory)
        monitor.start()
        while True:
            _validate_control_path(STOP_FILE)
            if STOP_FILE.exists():
                break
            time.sleep(0.5)
        logger.info("Fon kuzatuvi foydalanuvchi buyrug'i bilan to'xtatildi.")
        return 0
    except Exception as exc:
        logger.exception("Fon jarayonida xatolik yuz berdi: %s", exc)
        try:
            database.add_event("ERROR", str(directory), details=f"Fon jarayonida xatolik yuz berdi: {exc}")
        except Exception:
            pass
        return 1
    finally:
        monitor.stop()
        # Mutex egasi bo'lmagan ikkinchi jarayon faol fon jarayoni fayllarini o'chirmasligi kerak.
        if owns_fon jarayoni:
            PID_FILE.unlink(missing_ok=True)
            STOP_FILE.unlink(missing_ok=True)
