"""Dastur oynasidan mustaqil ishlaydigan fon kuzatuvi."""
from __future__ import annotations

import ctypes
import getpass
import logging
import os
import socket
import subprocess
import sys
import time
from ctypes import wintypes
from contextlib import contextmanager
from pathlib import Path

from fim_app.config.settings import APP_DATA_DIR, DATABASE_PATH, EXCLUSIONS_PATH
from fim_app.core.exclusions import ExclusionPolicy
from fim_app.core.hash_engine import has_reparse_component
from fim_app.core.monitor import FileMonitor
from fim_app.security.baseline import _restrict_acl
from fim_app.storage.database import Database

STOP_FILE = APP_DATA_DIR / "worker.stop"
PID_FILE = APP_DATA_DIR / "worker.pid"
WORKER_LOG = APP_DATA_DIR / "worker.log"
_WORKER_MUTEX_HANDLE = None


def _validate_control_path(path: Path) -> None:
    """Fon jarayonini boshqarish fayllari havola orqali boshqa manzilga yo‘naltirilmasin."""
    if has_reparse_component(path):
        raise PermissionError(
            f"Fon jarayonini boshqarish yo‘lida ramziy havola yoki maxsus yo‘naltirish mavjud: {path}"
        )


def _acquire_worker_mutex() -> bool:
    """Bir foydalanuvchi sessiyasida faqat bitta fon jarayoniga ruxsat beradi."""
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
    if ctypes.get_last_error() == 183:
        kernel32.CloseHandle(handle)
        return False
    _WORKER_MUTEX_HANDLE = handle
    return True


def _release_worker_mutex() -> None:
    """Fon workeri to'xtaganda Windows mutex tutqichini aniq bo'shatadi."""
    global _WORKER_MUTEX_HANDLE
    handle = _WORKER_MUTEX_HANDLE
    if handle is None or os.name != "nt":
        return
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.ReleaseMutex.argtypes = [wintypes.HANDLE]
    kernel32.ReleaseMutex.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    try:
        kernel32.ReleaseMutex(handle)
    finally:
        kernel32.CloseHandle(handle)
        _WORKER_MUTEX_HANDLE = None


def _worker_mutex_is_active() -> bool:
    """Haqiqiy fon jarayoni qulfini tekshiradi."""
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
        raise OSError(ctypes.get_last_error(), "FIM fon jarayoni qulfini tekshirib bo‘lmadi")
    already_exists = ctypes.get_last_error() == 183
    kernel32.CloseHandle(handle)
    return already_exists


def background_worker_status() -> tuple[bool, int | None]:
    """Fon jarayoni haqiqatan ishlayotganini nomlangan qulf orqali tekshiradi."""
    if os.name != "nt":
        return False, None
    active = _worker_mutex_is_active()
    if not active:
        return False, None
    pid = _read_worker_pid()
    if pid is not None and not _pid_is_running(pid):
        # Mutex faol bo'lsa, PID fayli ishonchsiz yoki eskirgan bo'lishi mumkin.
        # Worker'ni to'xtagan deb noto'g'ri xulosa qilmaymiz.
        return True, None
    return True, pid


def _read_worker_pid() -> int | None:
    """Jarayon raqami faylini xavfsiz o‘qiydi."""
    try:
        _validate_control_path(PID_FILE)
        pid = int(PID_FILE.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None
    return pid if pid > 0 else None


def _worker_logger() -> logging.Logger:
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    _validate_control_path(WORKER_LOG)
    logger = logging.getLogger("fim.worker")
    if not logger.handlers:
        handler = logging.FileHandler(WORKER_LOG, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        logger.addHandler(handler)
        _restrict_acl(WORKER_LOG)
        logger.setLevel(logging.INFO)
    return logger


def _pid_is_running(pid: int) -> bool:
    """Windows'da PID holatini SYNCHRONIZE tutqichi bilan tekshiradi.

    Access denied bo'lsa ham jarayon faol deb hisoblanadi: noto'g'ri ravishda
    worker to'xtagan deb xulosa qilib, DB tiklashga ruxsat bermaslik kerak.
    """
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        handle = kernel32.OpenProcess(0x00100000, False, int(pid))  # SYNCHRONIZE
        if not handle:
            # Faqat ERROR_INVALID_PARAMETER PID mavjud emasligini bildiradi.
            # Access denied va boshqa noma'lum xatolar xavfsiz tomonga og'ib faol deb olinadi.
            return ctypes.get_last_error() != 87
        try:
            wait_result = kernel32.WaitForSingleObject(handle, 0)
            if wait_result == 0x00000000:  # WAIT_OBJECT_0: jarayon tugagan
                return False
            if wait_result == 0x00000102:  # WAIT_TIMEOUT: jarayon hali ishlayapti
                return True
            return True  # WAIT_FAILED yoki noma'lum holat — xavfsiz tomonga og'ish
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


@contextmanager
def _worker_control_lock():
    """Ishga tushirish va to‘xtatish buyruqlarini jarayonlararo qulf bilan ketma-ket bajaradi."""
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
    lock_path = APP_DATA_DIR / "worker.control.lock"
    _validate_control_path(lock_path)
    with lock_path.open("a+b") as lock_file:
        _restrict_acl(lock_path)
        lock_file.seek(0, os.SEEK_END)
        if lock_file.tell() == 0:
            lock_file.write(b"x")
            lock_file.flush()
        lock_file.seek(0)
        if os.name == "nt":
            import msvcrt
            acquired = False
            for _ in range(200):
                try:
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                    acquired = True
                    break
                except OSError:
                    time.sleep(0.05)
            if not acquired:
                raise TimeoutError("Fon jarayonini boshqarish qulfini 10 soniyada olib bo‘lmadi")
            try:
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def start_background_worker(directory: str | Path) -> tuple[bool, str]:
    """Fon kuzatuvini mustaqil jarayonda ishga tushiradi."""
    if os.name != "nt":
        return False, "Fon rejimi hozircha faqat Windows tizimida ishlaydi."
    try:
        with _worker_control_lock():
            _validate_control_path(DATABASE_PATH)
            if not DATABASE_PATH.is_file():
                return False, "Etalon bazasi topilmadi. Avval dasturda etalon yarating."
            database = Database(DATABASE_PATH)
            if not database.verify_baseline_integrity():
                return False, (
                    "Etalon bazasining HMAC imzosi tekshiruvdan o‘tmadi. "
                    "Xavfsizlik sababli fon kuzatuvi to‘xtatildi."
                )
            if not database.verify_baseline_root(directory):
                return False, "Tanlangan jild etalon yaratilgan jildga mos emas. To‘g‘ri jildni tanlang."
            exclusion_patterns = ExclusionPolicy(EXCLUSIONS_PATH).load()
            if not database.verify_baseline_exclusions(exclusion_patterns):
                return False, "Etalon istisno qoidalariga mos emas. Yangi istisnolar bilan qayta etalon yarating."
            pid = _read_worker_pid()
            if _worker_mutex_is_active():
                suffix = f" (jarayon raqami {pid})" if pid and _pid_is_running(pid) else ""
                return False, f"Fon kuzatuvi allaqachon ishlayapti{suffix}."

            _validate_control_path(PID_FILE)
            PID_FILE.unlink(missing_ok=True)
            _validate_control_path(STOP_FILE)
            STOP_FILE.unlink(missing_ok=True)
            project_root = Path(__file__).resolve().parents[2]
            entry = project_root / "run.py"
            if getattr(sys, "frozen", False):
                command = [sys.executable, "--fon-kuzatuvi", str(Path(directory).resolve())]
            else:
                python = Path(sys.executable)
                pythonw = python.with_name("pythonw.exe")
                executable = str(pythonw if pythonw.exists() else python)
                command = [executable, str(entry), "--fon-kuzatuvi", str(Path(directory).resolve())]
            flags = (
                getattr(subprocess, "CREATE_NO_WINDOW", 0)
                | getattr(subprocess, "DETACHED_PROCESS", 0)
            )
            process = subprocess.Popen(
                command, cwd=str(project_root), creationflags=flags, close_fds=True
            )
            return True, f"Fon kuzatuvini ishga tushirish buyrug‘i yuborildi (PID {process.pid}); pastdagi holat satrini tekshiring."
    except Exception as exc:
        return False, f"Fon kuzatuvini ishga tushirib bo‘lmadi: {exc}"


def stop_background_worker() -> tuple[bool, str]:
    """Fon jarayoniga xavfsiz to‘xtash signalini beradi."""
    if os.name != "nt":
        return False, "Fon rejimi hozircha faqat Windows tizimida ishlaydi."
    try:
        with _worker_control_lock():
            _validate_control_path(STOP_FILE)
            STOP_FILE.write_text("stop", encoding="ascii")
            _restrict_acl(STOP_FILE)
        return True, "Fon kuzatuviga xavfsiz to‘xtash buyrug‘i yuborildi."
    except Exception as exc:
        return False, f"Fon kuzatuvini to‘xtatib bo‘lmadi: {exc}"


def run_background_worker(directory: str | Path) -> int:
    """Fon jarayoni; to‘xtash belgisi kelguncha kuzatuvni davom ettiradi."""
    logger = logging.getLogger("fim.worker")
    database = Database(DATABASE_PATH)
    monitor: FileMonitor | None = None
    owns_worker = False
    web_reporter = None
    try:
        policy = ExclusionPolicy(EXCLUSIONS_PATH)
        monitor = FileMonitor(directory, database, exclude_patterns=policy.load())
        APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
        # Tiklash jarayoni bilan worker startini bitta OS qulfida ketma-ket bajaramiz.
        # Mutex olinmaguncha qulf bo'shatilmaydi: restore endi "worker yo'q" deb
        # tekshirib, ayni vaqtda yangi worker DBga kirib ketishiga yo'l qo'ymaydi.
        with _worker_control_lock():
            if not _acquire_worker_mutex():
                logger.info("Ikkinchi fon jarayonining ishga tushishi to‘xtatildi; boshqa jarayon allaqachon faol.")
                return 0
            owns_worker = True
            # To‘xtatish belgisi ishga tushirishdan oldin yuborilgan bo‘lishi mumkin.
            _validate_control_path(PID_FILE)
            PID_FILE.write_text(str(os.getpid()), encoding="ascii")
            _restrict_acl(PID_FILE)
            logger = _worker_logger()
            if not DATABASE_PATH.is_file() or not database.verify_baseline_integrity():
                raise PermissionError("Etalon bazasi mavjud emas yoki HMAC imzosi tekshiruvdan o‘tmadi.")
            if not database.verify_baseline_root(directory):
                raise PermissionError("Fon jarayoni uchun tanlangan jild etalon bilan mos emas.")
            logger.info("Fon kuzatuvi ishga tushmoqda: %s", directory)
            monitor.start()
            try:
                from fim_app.security.web_agent import WebAgentReporter
                web_reporter = WebAgentReporter(
                    database, interval_seconds=60, background_worker_owner=True
                )
                web_reporter.start()
            except Exception as web_exc:
                logger.warning("Veb agenti fon jarayonida yoqilmadi: %s", web_exc)
            try:
                user = getpass.getuser()
            except Exception:
                user = os.environ.get("USERNAME") or "noma'lum"
            try:
                host = socket.gethostname()
            except OSError:
                host = "noma'lum"
            database.add_event(
                "BACKGROUND_STARTED", str(directory),
                details=f"Fon kuzatuvi ishga tushdi; foydalanuvchi={user}; kompyuter={host}; PID={os.getpid()}",
            )
        while True:
            _validate_control_path(STOP_FILE)
            if STOP_FILE.exists():
                break
            observer = monitor._observer
            if monitor._closed or observer is None or not observer.is_alive():
                raise RuntimeError("Fon kuzatuvi ichki himoya yoki kuzatuv nosozligi sababli to‘xtadi.")
            time.sleep(0.5)
        logger.info("Fon kuzatuvi foydalanuvchi buyrug‘i bilan to‘xtatildi.")
        database.add_event(
            "BACKGROUND_STOPPED", str(directory),
            details=f"Fon kuzatuvi xavfsiz to‘xtatildi; PID={os.getpid()}",
        )
        return 0
    except Exception as exc:
        logger.exception("Fon jarayonida xatolik yuz berdi: %s", exc)
        try:
            database.add_event("ERROR", str(directory), details=f"Fon jarayonida xatolik yuz berdi: {exc}")
        except Exception:
            pass
        return 1
    finally:
        if web_reporter is not None:
            while True:
                try:
                    if web_reporter.stop(wait_timeout=10.0):
                        break
                    logger.warning(
                        "Masofaviy audit oqimi hali yakunlanmadi; DB xavfsizligi uchun "
                        "fon jarayoni himoya qulfini saqlab turibdi."
                    )
                except Exception as stop_exc:
                    logger.exception(
                        "Masofaviy audit oqimini to‘xtatish yakunlanmadi; "
                        "himoya qulfi saqlanadi: %s",
                        stop_exc,
                    )
                time.sleep(0.5)

        if monitor is not None:
            # DBga yozishi mumkin bo‘lgan barcha monitoring oqimlari to‘liq
            # tugamaguncha worker mutexini bo‘shatmaymiz. Aks holda tiklash
            # jarayoni worker yo‘q deb o‘ylab, ayni DBni almashtirishi mumkin.
            while True:
                try:
                    if monitor.stop(wait_timeout=10.0):
                        break
                    logger.warning(
                        "Monitoring oqimlari hali yakunlanmadi; DB xavfsizligi uchun "
                        "fon jarayoni himoya qulfini saqlab turibdi."
                    )
                except Exception as stop_exc:
                    logger.exception(
                        "Monitoringni to‘xtatish yakunlanmadi; himoya qulfi saqlanadi: %s",
                        stop_exc,
                    )
                time.sleep(0.5)

        if web_reporter is not None:
            try:
                web_reporter.send_once()
            except Exception:
                pass

        if owns_worker:
            try:
                PID_FILE.unlink(missing_ok=True)
                STOP_FILE.unlink(missing_ok=True)
            finally:
                _release_worker_mutex()
