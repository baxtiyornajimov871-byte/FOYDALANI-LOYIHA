"""Alohida jarayonda ishlaydigan fon monitoringi."""
    try:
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

    STOP_FILE = APP_DATA_DIR / "worker.stop"
    PID_FILE = APP_DATA_DIR / "worker.pid"
    WORKER_LOG = APP_DATA_DIR / "worker.log"
    _WORKER_MUTEX_HANDLE = None


    def _validate_control_path(path: Path) -> None:
        """Worker boshqaruv fayllari link orqali boshqa manzilga yo'naltirilmasin."""
        if has_reparse_component(path):
            raise PermissionError(f"Worker boshqaruv yo'li symlink/reparse-point: {path}")


    def _acquire_worker_mutex() -> bool:
        """Windows named mutex bir foydalanuvchi sessiyasida faqat bitta worker'ga ruxsat beradi."""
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
            raise OSError(ctypes.get_last_error(), "FIM worker mutex yaratilmadi")
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(handle)
            return False
        _WORKER_MUTEX_HANDLE = handle  # jarayon tugaguncha handle ochiq qoladi
        return True


    def _worker_mutex_is_active() -> bool:
        """PID fayli eskirgan bo'lsa ham, haqiqiy worker mutexini tekshiradi."""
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
            raise OSError(ctypes.get_last_error(), "FIM worker mutex holatini tekshirib bo'lmadi")
        already_exists = ctypes.get_last_error() == 183  # ERROR_ALREADY_EXISTS
        kernel32.CloseHandle(handle)
        return already_exists


    def _read_worker_pid() -> int | None:
        """PID faylini xavfsiz o'qiydi; noto'g'ri yoki manfiy qiymatni rad etadi."""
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
        try:
            os.kill(pid, 0)
            return True
        except (OSError, ValueError):
            return False


    @contextmanager
    def _worker_control_lock():
        """Launcher start/stop buyruqlarini jarayonlararo lock bilan ketma-ket bajaradi."""
        APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
        lock_path = APP_DATA_DIR / "worker.control.lock"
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
                    try:
                        msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                        acquired = True
                        break
                    except OSError:
                        time.sleep(0.05)
                if not acquired:
                    raise TimeoutError("Worker boshqaruv lock'ini 10 soniyada olib bo'lmadi")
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
        """Fon worker'ini mustaqil jarayonda ishga tushiradi."""
        if os.name != "nt":
        try:
                return False, "Fon rejimi hozircha faqat Windows uchun sozlangan."
            with _worker_control_lock():
                if not DATABASE_PATH.is_file():
                    return False, "Etalon baza topilmadi. Avval dasturda boshlang'ich skanerlashni bajaring."
                database = Database(DATABASE_PATH)
                if not database.verify_baseline_integrity():
                    return False, "Etalon baza HMAC tekshiruvidan o'tmadi. Fon monitoringi bloklandi."
                if not database.verify_baseline_root(directory):
                    return False, "Tanlangan katalog baseline bilan mos emas. Shu katalog uchun qayta skan qiling."
                pid = _read_worker_pid()
                mutex_active = _worker_mutex_is_active()
                if mutex_active:
                    suffix = f" (PID {pid})" if pid and _pid_is_running(pid) else ""
                    return False, f"Fon monitoringi allaqachon ishlayapti{suffix}."
                # PID qayta ishlatilgan bo'lishi mumkin. Worker mutexi mavjud bo'lmasa,
                # PIDning o'zi faol worker borligini isbotlamaydi.
                if PID_FILE.exists():
                    PID_FILE.unlink(missing_ok=True)
                # Start/stop amallari bir xil lock bilan ketma-ket bajariladi:
                # stop signali Popen oldidan tasodifan o'chirib yuborilmaydi.
                _validate_control_path(STOP_FILE)
                STOP_FILE.unlink(missing_ok=True)
                project_root = Path(__file__).resolve().parents[2]
                entry = project_root / "run.py"
                if getattr(sys, "frozen", False):
                    command = [sys.executable, "--worker", str(Path(directory).resolve())]
                else:
                    python = Path(sys.executable)
                    pythonw = python.with_name("pythonw.exe")
                    executable = str(pythonw if pythonw.exists() else python)
                    command = [executable, str(entry), "--worker", str(Path(directory).resolve())]
                flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
                try:
                    process = subprocess.Popen(command, cwd=str(project_root), creationflags=flags,
                                               close_fds=True)
                    return True, f"Fon monitoringi ishga tushirildi (PID {process.pid})."
                except OSError as exc:
                    return False, f"Fon jarayonini ishga tushirib bo'lmadi: {exc}"

        except Exception as exc:
            return False, f"Fon monitoringini ishga tushirib bo'lmadi: {exc}"

    def stop_background_worker() -> tuple[bool, str]:
        """Fon worker'iga xavfsiz to'xtash signalini beradi."""
        with _worker_control_lock():
            _validate_control_path(STOP_FILE)
            STOP_FILE.write_text("stop", encoding="ascii")
            _restrict_acl(STOP_FILE)
        return True, "Fon monitoringiga to'xtash buyrug'i yuborildi."

    except Exception as exc:
        return False, f"Fon monitoringini to'xtatib bo'lmadi: {exc}"

def run_background_worker(directory: str | Path) -> int:
    """Worker jarayoni; stop signali kelguncha monitoringni davom ettiradi."""
    logger = logging.getLogger("fim.worker")
    database = Database(DATABASE_PATH)
    monitor = FileMonitor(directory, database)
    owns_worker = False
    try:
        APP_DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not _acquire_worker_mutex():
            logger.info("Ikkinchi worker ishga tushishi bloklandi; faol worker mavjud.")
            return 0
        owns_worker = True
        # STOP_FILE launcher tomonidan tozalanadi. Bu yerda o'chirilmaydi:
        # stop signali worker ishga tushishidan oldin yuborilgan bo'lishi mumkin.
        _validate_control_path(PID_FILE)
        PID_FILE.write_text(str(os.getpid()), encoding="ascii")
        _restrict_acl(PID_FILE)
        logger = _worker_logger()
        if not DATABASE_PATH.is_file() or not database.verify_baseline_integrity():
            raise PermissionError("Etalon baza mavjud emas yoki HMAC tekshiruvidan o'tmadi.")
        if not database.verify_baseline_root(directory):
            raise PermissionError("Fon worker katalogi baseline bilan mos emas.")
        logger.info("Fon monitoringi ishga tushmoqda: %s", directory)
        monitor.start()
        while True:
            _validate_control_path(STOP_FILE)
            if STOP_FILE.exists():
                break
            time.sleep(0.5)
        logger.info("Fon monitoringi foydalanuvchi buyrug'i bilan to'xtadi.")
        return 0
    except Exception as exc:
        logger.exception("Fon worker xatosi: %s", exc)
        try:
            database.add_event("ERROR", str(directory), details=f"Fon worker xatosi: {exc}")
        except Exception:
            pass
        return 1
    finally:
        monitor.stop()
        # Mutex egasi bo'lmagan ikkinchi jarayon faol worker fayllarini o'chirmasligi kerak.
        if owns_worker:
            PID_FILE.unlink(missing_ok=True)
            STOP_FILE.unlink(missing_ok=True)
