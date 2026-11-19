"""Watchdog asosida fayl tizimi hodisalarini xavfsiz qayd etish."""
from __future__ import annotations

import getpass
import math
import socket
from collections import OrderedDict
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
from typing import Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from fim_app.core.hash_engine import calculate_sha256, has_reparse_component
from fim_app.core.exclusions import is_path_excluded
from fim_app.core.threat_detection import RansomwareDetector
from fim_app.storage.database import Database
from fim_app.security.process_attribution import WindowsAuditProcessResolver
from fim_app.security.remote_audit import RemoteAuditForwarder

EventCallback = Callable[[dict[str, str | None]], None]


class _Handler(FileSystemEventHandler):
    def __init__(self, owner: "FileMonitor") -> None:
        self.owner = owner

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            self.owner._queue_directory_created(event.src_path)
        else:
            self.owner._queue("CREATED", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.owner._queue("MODIFIED", event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            self.owner._queue_directory_deleted(event.src_path)
        else:
            # O'chirish hodisasi ham DB/HMAC yozuvini bajarishi mumkin; Watchdog
            # observer oqimini bloklamaslik uchun cheklangan workerga uzatiladi.
            self.owner._queue_background_job(
                "DELETED", event.src_path, self.owner._deleted, event.src_path
            )

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            self.owner._queue_directory_move(event.src_path, event.dest_path)
        else:
            # Faylni barqaror holatga kelishini kutish va xeshlash Watchdog
            # kuzatuvchi oqimini band qilmasligi uchun cheklangan workerga beriladi.
            self.owner._queue_move(event.src_path, event.dest_path)

    def on_events_lost(self, event) -> None:
        """Kuzatuvchi buferida yo‘qolgan hodisalar uchun to‘liq qayta solishtirishni boshlaydi.

        Watchdog versiyalarining hammasi EventsLostEvent turini bermaydi; shu sabab
        hodisa turi import qilinmaydi va faqat src_path maydoni talab qilinadi.
        """
        lost_path = getattr(event, "src_path", None)
        if lost_path:
            self.owner._events_lost(os.fspath(lost_path))

    def dispatch(self, event: FileSystemEvent) -> None:
        """Observer callbackidagi kutilmagan xato kuzatuvni jim to‘xtatib qo‘ymasligi kerak."""
        try:
            super().dispatch(event)
        except Exception as exc:
            self.owner._observer_callback_failed(event, exc)


class FileMonitor:
    """Fayl hodisalarini qayd etadi; etalon xeshlarni avtomatik o‘zgartirmaydi."""
    def __init__(self, directory: str | Path, database: Database | None = None,
                 callback: EventCallback | None = None, debounce_seconds: float = 0.5,
                 exclude_patterns: tuple[str, ...] = (),
                 reconcile_interval_seconds: float = 900.0) -> None:
        self.directory = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
        self.database, self.callback = database, callback
        self.exclude_patterns = tuple(exclude_patterns)
        if isinstance(reconcile_interval_seconds, bool) or isinstance(debounce_seconds, bool):
            raise ValueError("Monitoring interval sozlamalari noto'g'ri.")
        try:
            reconcile_interval_seconds = float(reconcile_interval_seconds)
            debounce_seconds = float(debounce_seconds)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("Monitoring interval sozlamalari noto'g'ri.") from exc
        if not math.isfinite(reconcile_interval_seconds) or not math.isfinite(debounce_seconds):
            raise ValueError("Monitoring interval qiymatlari chekli son bo'lishi kerak.")
        self.reconcile_interval_seconds = min(86400.0, max(30.0, reconcile_interval_seconds))
        self._threat_detector = RansomwareDetector()
        self._process_attribution = WindowsAuditProcessResolver()
        self.debounce_seconds = min(60.0, max(0.1, debounce_seconds))
        self._observer: Observer | None = None
        self._timers: dict[str, threading.Timer] = {}
        self._lock = threading.RLock()
        self._closed = False
        self._last_seen_hashes: dict[str, str] = {}
        self._retry_counts: dict[str, int] = {}
        # Startup reconciliation va Watchdog bir hodisani parallel yuborishi mumkin.
        # Qisqa deduplikatsiya oynasi aynan bir xil audit hodisasini takror yozishni to'xtatadi.
        self._recent_events: OrderedDict[tuple[str, str, str | None], float] = OrderedDict()
        self._event_dedupe_window = max(1.0, self.debounce_seconds * 2)
        self._observer_context = self._build_observer_context()
        self._reconcile_cancel = threading.Event()
        self._process_cancel = threading.Event()
        self._reconcile_thread: threading.Thread | None = None
        self._periodic_reconcile_thread: threading.Thread | None = None
        self._root_health_thread: threading.Thread | None = None
        self._root_failure_reported = False
        self._root_identity: tuple[int, int] | None = None
        self._remote_audit_thread: threading.Thread | None = None
        self._remote_audit_cancel = threading.Event()
        self._remote_audit_forwarder: RemoteAuditForwarder | None = None
        self._reconcile_lock = threading.Lock()
        self._max_pending_events = 256
        # Watchdog timer'lari faqat debounce qiladi; xeshlash cheklangan worker hovuzida.
        self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="fim-event")
        self._executor_shutdown = False
        self._processing_slots = threading.BoundedSemaphore(self._max_pending_events)
        self._active_jobs = 0
        self._jobs_drained = threading.Event()
        self._jobs_drained.set()
        self._overflow_reported = False
        self._recovery_thread: threading.Thread | None = None
        self._recovery_lock = threading.Lock()

    @staticmethod
    def _path_key(path: str | Path) -> str:
        """Windows'da registri farqlamaydigan yo'llar uchun yagona ichki kalit."""
        return os.path.normcase(os.path.abspath(os.fspath(path)))

    @staticmethod
    def _build_observer_context() -> str:
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USERNAME") or "noma'lum"
        try:
            host = socket.gethostname()
        except OSError:
            host = "noma'lum"
        user = str(user).replace("\n", " ").replace("\r", " ")[:128]
        host = str(host).replace("\n", " ").replace("\r", " ")[:128]
        return f"Kuzatuv muhiti: FIM jarayoni; foydalanuvchi={user}; kompyuter={host}; PID={os.getpid()}"

    def start(self) -> None:
        if not self.directory.is_dir():
            raise NotADirectoryError(f"Kuzatiladigan jild topilmadi: {self.directory}")
        if has_reparse_component(self.directory):
            raise PermissionError(
                f"Kuzatiladigan asosiy jild yoki uning ota jildi ramziy havola yoki maxsus yo‘naltirilgan manzil orqali o‘tadi: {self.directory}"
            )
        if self.database and not self.database.verify_baseline_integrity():
            raise PermissionError("Etalonning HMAC imzosi tekshiruvdan o‘tmadi. Kuzatuv ishga tushirilmadi.")
        if self.database and not self.database.verify_baseline_root(self.directory):
            raise PermissionError("Etalon boshqa jildga tegishli yoki jild bilan bog‘lanmagan. Shu jild uchun qayta etalon yarating.")
        if self.database and not self.database.verify_baseline_exclusions(self.exclude_patterns):
            raise PermissionError("Etalon istisno qoidalariga mos emas. Yangi istisnolar bilan qayta etalon yarating.")
        if self.database and not self.database.verify_event_integrity():
            raise PermissionError("Nazorat jurnali yaxlitligi tasdiqlanmadi. Xavfsizlik sababli kuzatuv ishga tushirilmadi.")
        with self._lock:
            if self._observer and self._observer.is_alive() and not self._closed:
                return
            lifecycle_threads = (
                self._reconcile_thread,
                self._periodic_reconcile_thread,
                self._root_health_thread,
                self._remote_audit_thread,
                self._recovery_thread,
            )
            if any(thread and thread.is_alive() for thread in lifecycle_threads):
                raise RuntimeError("Oldingi kuzatuv yoki qayta tiklash oqimi hali tugamagan; yangi kuzatuv xavfsiz emas.")
            if self._observer and self._observer.is_alive():
                raise RuntimeError("Oldingi fayl kuzatuvchisi hali to'xtamagan; yangi kuzatuv xavfsiz emas.")
            # Fail-closed yo'li observerni to'xtatishi mumkin, ammo avval yuborilgan
            # workerlar hali fayl/jurnal ustida ishlayotgan bo'lishi ehtimoli bor.
            # Eski ishlar tugamaguncha yangi sessiya cancel tokenini almashtirmaymiz.
            if self._active_jobs > 0 or not self._jobs_drained.is_set():
                raise RuntimeError(
                    "Oldingi fayl hodisalari hali yakunlanmagan; yangi kuzatuvni boshlash xavfsiz emas."
                )
            self._root_identity = self._directory_identity()
            self._observer = None
            self._reconcile_thread = None
            self._periodic_reconcile_thread = None
            self._root_health_thread = None
            self._root_failure_reported = False
            self._remote_audit_thread = None
            self._recovery_thread = None
            self._closed = False
            self._process_cancel = threading.Event()
            if self._executor_shutdown:
                self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="fim-event")
                self._executor_shutdown = False
                self._processing_slots = threading.BoundedSemaphore(self._max_pending_events)
                self._active_jobs = 0
                self._jobs_drained.set()
            observer = Observer()
            self._observer = observer
            try:
                observer.schedule(_Handler(self), str(self.directory), recursive=True)
                observer.start()
            except Exception:
                self._observer = None
                self._closed = True
                self._process_cancel.set()
                raise
        # Observer avval ishga tushadi, so'ng baseline bilan solishtiriladi:
        # skanerlash va kuzatuv orasidagi vaqt oralig'idagi o'zgarishlar ham topiladi.
        self._reconcile_cancel.clear()
        self._reconcile_thread = threading.Thread(target=self._reconcile_startup_state, name="fim-startup-reconcile", daemon=True)
        self._reconcile_thread.start()
        self._periodic_reconcile_thread = threading.Thread(
            target=self._periodic_reconciliation,
            name="fim-periodic-reconcile",
            daemon=True,
        )
        self._periodic_reconcile_thread.start()
        self._root_health_thread = threading.Thread(
            target=self._watch_root_health,
            name="fim-root-health",
            daemon=True,
        )
        self._root_health_thread.start()
        self._remote_audit_cancel.clear()
        try:
            self._remote_audit_forwarder = RemoteAuditForwarder.from_environment(self.database) if self.database else None
        except (ValueError, OSError) as exc:
            self._remote_audit_forwarder = None
            self._record("ERROR", str(self.directory), None, details=f"Masofaviy audit sozlamasi noto'g'ri: {exc}")
        if self._remote_audit_forwarder is not None:
            self._remote_audit_thread = threading.Thread(
                target=self._remote_audit_loop,
                name="fim-remote-audit",
                daemon=True,
            )
            self._remote_audit_thread.start()

    def _directory_identity(self) -> tuple[int, int] | None:
        """Return volume/device and directory file identity where the OS exposes it."""
        try:
            info = self.directory.stat()
        except OSError:
            return None
        inode = int(getattr(info, "st_ino", 0) or 0)
        if inode <= 0:
            return None
        return int(getattr(info, "st_dev", 0) or 0), inode
    def _watch_root_health(self) -> None:
        """Detect a removed/replaced watch root and stop instead of silently following it."""
        while not self._reconcile_cancel.wait(5.0):
            with self._lock:
                if self._closed:
                    return
            try:
                available = self.directory.is_dir() and not has_reparse_component(self.directory)
                current_identity = self._directory_identity() if available else None
                if (
                    available
                    and self._root_identity is not None
                    and current_identity is not None
                    and current_identity != self._root_identity
                ):
                    available = False
            except OSError:
                available = False
            if available:
                continue
            with self._lock:
                if self._closed or self._root_failure_reported:
                    return
                self._root_failure_reported = True
            self._record(
                "SECURITY_ERROR",
                str(self.directory),
                None,
                details=(
                    "Kuzatilayotgan asosiy jild yo'qoldi, reparse/mount yo'li bilan yoki boshqa katalog bilan almashtirildi. "
                    "Noto'g'ri yangi manzilni kuzatmaslik uchun monitor xavfsiz to'xtatildi; "
                    "jildni tekshirib, kuzatuvni qayta ishga tushiring."
                ),
            )
            self.stop(wait_timeout=10.0)
            return

    def _remote_audit_loop(self) -> None:
        """Remote auditni fon oqimida yuboradi; tarmoq xatosi fayl kuzatuvini to'xtatmaydi."""
        last_reported = 0.0
        while not self._remote_audit_cancel.is_set():
            forwarder = self._remote_audit_forwarder
            if forwarder is None:
                return
            try:
                result = forwarder.sync_once()
                if result["sent"]:
                    last_reported = 0.0
            except Exception as exc:
                now = time.monotonic()
                if now - last_reported >= 300.0:
                    last_reported = now
                    self._record(
                        "ERROR", str(self.directory), None,
                        details=f"Masofaviy audit vaqtincha yuborilmadi; keyingi urinishda qayta yuboriladi: {exc}",
                    )
            self._remote_audit_cancel.wait(15.0)

    def stop(self, *, wait_timeout: float = 10.0) -> bool:
        if isinstance(wait_timeout, bool):
            raise ValueError("Monitoringni to'xtatish kutish vaqti noto'g'ri.")
        try:
            timeout = float(wait_timeout)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("Monitoringni to'xtatish kutish vaqti son bo'lishi kerak.") from exc
        if not math.isfinite(timeout):
            raise ValueError("Monitoringni to'xtatish kutish vaqti chekli son bo'lishi kerak.")
        deadline = time.monotonic() + max(0.0, timeout)
        with self._lock:
            self._closed = True
            self._reconcile_cancel.set()
            self._remote_audit_cancel.set()
            self._process_cancel.set()
            timers, self._timers = list(self._timers.values()), {}
            observer = self._observer
            reconcile_thread = self._reconcile_thread
            periodic_thread = self._periodic_reconcile_thread
            root_health_thread = self._root_health_thread
            remote_audit_thread = self._remote_audit_thread
            recovery_thread = self._recovery_thread
        for timer in timers:
            timer.cancel()

        threads = (
            observer, reconcile_thread, periodic_thread, root_health_thread,
            remote_audit_thread, recovery_thread,
        )
        if observer:
            observer.stop()
        for thread in threads:
            if (
                thread is not None
                and thread is not threading.current_thread()
                and thread.is_alive()
            ):
                thread.join(timeout=max(0.0, deadline - time.monotonic()))

        with self._lock:
            if not self._executor_shutdown:
                self._executor_shutdown = True
                executor = self._executor
            else:
                executor = None
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)

        jobs_drained = self._jobs_drained.wait(
            timeout=max(0.0, deadline - time.monotonic())
        )
        threads_stopped = all(
            thread is None or not thread.is_alive()
            for thread in threads
        )
        with self._lock:
            if observer is self._observer and (observer is None or not observer.is_alive()):
                self._observer = None
            if reconcile_thread is self._reconcile_thread and (
                reconcile_thread is None or not reconcile_thread.is_alive()
            ):
                self._reconcile_thread = None
            if periodic_thread is self._periodic_reconcile_thread and (
                periodic_thread is None or not periodic_thread.is_alive()
            ):
                self._periodic_reconcile_thread = None
            if root_health_thread is self._root_health_thread and (
                root_health_thread is None or not root_health_thread.is_alive()
            ):
                self._root_health_thread = None
            if remote_audit_thread is self._remote_audit_thread and (
                remote_audit_thread is None or not remote_audit_thread.is_alive()
            ):
                self._remote_audit_thread = None
            if recovery_thread is self._recovery_thread and (
                recovery_thread is None or not recovery_thread.is_alive()
            ):
                self._recovery_thread = None
        return jobs_drained and threads_stopped

    def _is_excluded_path(self, path: str | Path, *, is_directory: bool = False) -> bool:
        absolute = os.path.abspath(os.fspath(path))
        root = os.path.abspath(str(self.directory))
        try:
            if os.path.normcase(os.path.commonpath((root, absolute))) != os.path.normcase(root):
                return True
            relative = os.path.relpath(absolute, root).replace(os.sep, "/")
        except ValueError:
            return True
        return is_path_excluded(relative, self.exclude_patterns, is_directory=is_directory)

    def _path_is_within_root(self, path: str | Path) -> bool:
        """Symlinklarni yechmasdan, hodisa yo‘li kuzatiladigan root ichida ekanini tekshiradi."""
        candidate = os.path.abspath(os.fspath(path))
        root = os.path.abspath(str(self.directory))
        try:
            return os.path.normcase(os.path.commonpath((root, candidate))) == os.path.normcase(root) and os.path.normcase(candidate) != os.path.normcase(root)
        except ValueError:
            return False


    def _is_reparse_or_symlink(self, path: str | Path) -> bool:
        """Compatibility helper: identify links/reparse points inside the watched root."""
        return self._path_has_reparse_component(path)

    def _path_has_reparse_component(self, path: str | Path) -> bool:
        """Butun yo‘l, jumladan root va uning ota kataloglari reparse emasligini tekshiradi."""
        candidate = Path(os.path.abspath(os.fspath(path)))
        if not self._path_is_within_root(candidate):
            return True
        return has_reparse_component(candidate)

    def _events_lost(self, watch_path: str) -> None:
        """Watchdog buferida yo'qolgan hodisalarni aniqlab, butun rootni qayta solishtiradi."""
        lost_path = os.path.abspath(os.fspath(watch_path))
        root = os.path.abspath(str(self.directory))
        try:
            common = os.path.normcase(os.path.commonpath((root, lost_path)))
            root_key = os.path.normcase(root)
        except ValueError:
            return
        if common != root_key:
            return
        with self._lock:
            if self._closed:
                return
            already_reported = self._overflow_reported
            self._overflow_reported = True
        if not already_reported:
            self._record(
                "ERROR",
                lost_path,
                None,
                details=(
                    "Windows fayl kuzatuvchisi buferi to‘lib, ayrim hodisalar yo‘qoldi. "
                    "Yo‘qolgan hodisalarni tiklash uchun kuzatilayotgan asosiy jild to‘liq qayta solishtiriladi."
                ),
            )
        if self.database is None:
            # Etalon bo'lmasa, yo'qolgan hodisalarni ishonchli tiklashning iloji yo'q.
            self._record(
                "SECURITY_ERROR",
                lost_path,
                None,
                details="Etalon bazasi mavjud emas; hodisalar yo‘qolgandan keyin kuzatuv ishonchli davom eta olmaydi va xavfsiz to‘xtatiladi.",
            )
            self.stop(wait_timeout=10.0)
            return
        # Recovery scheduler itself prevents parallel recovery threads; always call it
        # so a prior overflow flag cannot suppress a retry after an earlier worker exited.
        self._schedule_overflow_recovery()

    def _queue(self, event_type: str, path: str, delay: float | None = None) -> None:
        absolute_path = os.path.abspath(os.fspath(path))
        key = self._path_key(absolute_path)
        if (
            not self._path_is_within_root(absolute_path)
            or self._is_excluded_path(absolute_path)
            or self._path_has_reparse_component(absolute_path)
        ):
            return
        with self._lock:
            if self._closed:
                return
            old = self._timers.pop(key, None)
            if old:
                old.cancel()
            if len(self._timers) >= self._max_pending_events:
                first_overflow = not self._overflow_reported
                self._overflow_reported = True
                if first_overflow:
                    self._record(
                        "ERROR", str(self.directory), None,
                        details=(
                            f"Kuzatuv navbati {self._max_pending_events} ta hodisa chegarasiga yetdi; "
                            "navbat bo‘shagach avtomatik qayta solishtirish boshlanadi"
                        ),
                    )
                # Oldingi recovery oqimi tugab ulgurgan bo‘lishi mumkin. Har bir
                # overflow yangi urinishni so'raydi; scheduler parallel oqimni bloklaydi.
                self._schedule_overflow_recovery()
                return
            timer = threading.Timer(
                self.debounce_seconds if delay is None else max(0.1, delay),
                self._dispatch_process,
                args=(event_type, absolute_path),
            )
            timer.daemon = True
            self._timers[key] = timer
            timer.start()

    def _dispatch_process(self, event_type: str, path: str) -> None:
        """Hodisalarni cheklangan worker hovuziga uzatadi; thread bo‘roniga yo‘l qo‘ymaydi."""
        with self._lock:
            timer_key = self._path_key(path)
            # Bekor qilingan eski Timer callback'i yangi debounce Timer'ini
            # o'chirib yubormasligi uchun faqat o'z Timer'i joriy bo'lsa ishlaydi.
            if self._timers.get(timer_key) is not threading.current_thread():
                return
            self._timers.pop(timer_key, None)
            if self._closed:
                return
        slots = self._processing_slots
        if not slots.acquire(blocking=False):
            with self._lock:
                self._overflow_reported = True
            self._record(
                "ERROR", path, None,
                details="Xeshlash ishchi jarayon navbati to‘ldi; navbat bo‘shagach to‘liq qayta solishtirish bajariladi",
            )
            self._schedule_overflow_recovery()
            return
        try:
            with self._lock:
                if self._closed or self._executor_shutdown:
                    slots.release()
                    self._timers.pop(self._path_key(path), None)
                    return
                self._active_jobs += 1
                self._jobs_drained.clear()
                cancel_event = self._process_cancel
                future = self._executor.submit(self._process, event_type, path, cancel_event)
            future.add_done_callback(
                lambda completed, semaphore=slots, kind=event_type, target=path:
                    self._processing_finished(semaphore, completed, kind, target)
            )
        except RuntimeError:
            with self._lock:
                self._active_jobs = max(0, self._active_jobs - 1)
                if self._active_jobs == 0:
                    self._jobs_drained.set()
            slots.release()
            with self._lock:
                self._timers.pop(self._path_key(path), None)
                self._overflow_reported = True
            self._schedule_overflow_recovery()

    def _processing_finished(
        self,
        semaphore: threading.BoundedSemaphore,
        future=None,
        event_type: str = "UNKNOWN",
        path: str | None = None,
    ) -> None:
        with self._lock:
            self._active_jobs = max(0, self._active_jobs - 1)
            if self._active_jobs == 0:
                self._jobs_drained.set()
            monitor_open = not self._closed
        semaphore.release()

        # Future ichidagi kutilmagan istisnolar aks holda jim yutilardi:
        # bunday holatda hodisa qayd etilmay qolishi mumkin, shuning uchun
        # jurnalga xato yozib, ishonchli etalon bilan to'liq reconciliation qilamiz.
        if future is None or future.cancelled():
            return
        try:
            error = future.exception()
        except Exception as exc:
            error = exc
        if error is None or not monitor_open:
            return
        self._record(
            "ERROR",
            path or str(self.directory),
            None,
            details=(
                f"Fayl hodisasini qayta ishlovchi ishchi oqim kutilmagan xato bilan tugadi "
                f"({event_type}): {type(error).__name__}: {error}. "
                "O'tkazib yuborilgan o'zgarishlarni aniqlash uchun qayta solishtirish talab qilinadi."
            ),
        )
        try:
            # Avval recovery mexanizmini chaqiramiz: integratsiya/test muhitida
            # bu chaqiriq kuzatuv yo'qotishlarini aniqlash uchun kuzatiladi.
            self._schedule_overflow_recovery()
        except Exception as recovery_error:
            self._record(
                "SECURITY_ERROR",
                str(self.directory),
                None,
                details=(
                    "Ishchi oqim xatosidan keyin to‘liq qayta solishtirishni boshlash imkoni bo‘lmadi; "
                    "kuzatuv xavfsiz to‘xtatildi. "
                    f"Qayta tiklash xatosi: {type(recovery_error).__name__}: {recovery_error}"
                ),
            )
            self.stop(wait_timeout=10.0)
            return
        if self.database is None:
            self._record(
                "SECURITY_ERROR",
                str(self.directory),
                None,
                details="Ishchi oqim xatosidan keyin ishonchli etalon mavjud emas; kuzatuv xavfsiz to'xtatildi.",
            )
            self.stop(wait_timeout=10.0)

    def _observer_callback_failed(self, event: FileSystemEvent, error: Exception) -> None:
        """Watchdog observer threadidagi callback xatosini auditga yozib, recovery qiladi."""
        with self._lock:
            if self._closed:
                return
        event_path = getattr(event, "src_path", None) or str(self.directory)
        self._record(
            "ERROR",
            os.path.abspath(os.fspath(event_path)),
            None,
            details=(
                "Watchdog hodisasini qayta ishlashda kutilmagan xato yuz berdi: "
                f"{type(error).__name__}: {error}. "
                "O‘tkazib yuborilgan o‘zgarishlarni aniqlash uchun to‘liq qayta solishtirish talab qilinadi."
            ),
        )
        if self.database is not None:
            try:
                self._schedule_overflow_recovery()
                return
            except Exception as recovery_error:
                self._record(
                    "SECURITY_ERROR",
                    str(self.directory),
                    None,
                    details=(
                        "Watchdog xatosidan keyingi to‘liq qayta solishtirishni boshlash imkoni bo‘lmadi; "
                        "kuzatuv ishonchli davom eta olmaydi. "
                        f"Qayta tiklash xatosi: {type(recovery_error).__name__}: {recovery_error}"
                    ),
                )
                self.stop(wait_timeout=10.0)
                return
        self._record(
            "SECURITY_ERROR",
            str(self.directory),
            None,
            details=(
                "Watchdog hodisasi xatosidan keyin ishonchli etalon mavjud emas; "
                "kuzatuv xavfsizlik sababli to‘xtatildi."
            ),
        )
        self.stop(wait_timeout=10.0)

    def _reconcile_startup_state(self) -> bool:
        """Bir vaqtda faqat bitta to‘liq solishtirish bajarilishiga ruxsat beradi."""
        if not self._reconcile_lock.acquire(blocking=False):
            return False
        try:
            return self._reconcile_once()
        finally:
            self._reconcile_lock.release()

    def _periodic_reconciliation(self) -> None:
        """Watchdog o‘tkazib yuborgan hodisalarni davriy to‘liq solishtirish bilan qoplaydi."""
        while not self._reconcile_cancel.wait(self.reconcile_interval_seconds):
            with self._lock:
                if self._closed:
                    return
                startup = self._reconcile_thread
            if startup and startup.is_alive() and startup is not threading.current_thread():
                continue
            try:
                self._reconcile_startup_state()
            except Exception as exc:
                self._record(
                    "ERROR", str(self.directory), None,
                    details=f"Davriy yaxlitlik solishtiruvida kutilmagan xato: {exc}",
                )

    def _reconcile_once(self) -> bool:
        """To‘liq skan yakunlansa True; qisman natijada ham ko‘rinadigan fayllarni tekshiradi."""
        if not self.database or not self._trusted(str(self.directory)):
            return False
        try:
            from fim_app.core.scanner import scan_directory_detailed
            baseline_rows = self.database.get_all_baseline()
            current, errors = scan_directory_detailed(
                self.directory, excluded_patterns=self.exclude_patterns
            )
            complete_scan = not errors
            if errors:
                self._record("ERROR", str(self.directory), None,
                             details=f"Boshlang‘ich taqqoslash to‘liq bajarilmadi: {len(errors)} ta skan xatosi; ko‘rinadigan fayllar tekshiriladi, yo‘qolgan fayllar haqida xulosa chiqarilmaydi.")
            # Dastlabki baseline bilan birga joriy sessiyada kuzatilgan yangi
            # fayllar va hali debounce navbatida turgan yo'llar ham reconciliation
            # holatiga kiradi. Aks holda overflow Watchdog o'tkazgan yangi faylni
            # keyingi davriy tekshiruv ham ko'rmay qolishi mumkin.
            expected: dict[str, tuple[str, str | None]] = {}
            for row in baseline_rows:
                original = os.path.abspath(os.fspath(row["path"]))
                expected[os.path.normcase(original)] = (original, row["sha256"])
            with self._lock:
                observed = dict(self._last_seen_hashes)
                pending_paths = tuple(self._timers)
            for observed_path, digest in observed.items():
                original = os.path.abspath(os.fspath(observed_path))
                expected[os.path.normcase(original)] = (original, digest)
            pending_keys = set()
            for pending_path in pending_paths:
                original = os.path.abspath(os.fspath(pending_path))
                pending_key = os.path.normcase(original)
                pending_keys.add(pending_key)
                expected.setdefault(pending_key, (original, None))

            # Qisman skanda ko‘rinmay qolgan fayllarni o‘chirilgan deb belgilash xavfli.
            # Biroq skaner ko‘ra olgan fayllarning qo‘shilishi/o‘zgarishini baribir qayd etamiz.
            if complete_scan:
                for missing_key in sorted(expected.keys() - current.keys()):
                    if self._reconcile_cancel.is_set():
                        return False
                    self._deleted(expected[missing_key][0])
            for path, digest in current.items():
                if self._reconcile_cancel.is_set():
                    return False
                path_key = os.path.normcase(path)
                # Debounce timer allaqachon shu yo‘lni qayta ishlaydi; uni yangilab
                # turish workerning navbatdan chiqishiga to‘sqinlik qilishi mumkin.
                if path_key in pending_keys:
                    continue
                previous = expected.get(path_key)
                old_digest = previous[1] if previous else None
                if old_digest is None:
                    self._queue("CREATED", path)
                elif old_digest != digest:
                    self._queue("MODIFIED", path)
            return complete_scan
        except Exception as exc:
            self._record("ERROR", str(self.directory), None,
                         details=f"Boshlang‘ich holatni taqqoslashda xato: {exc}")
            return False

    def _schedule_overflow_recovery(self) -> None:
        """Navbat bo‘shagach baseline bilan qayta solishtirib, tushib qolgan hodisalarni topadi."""
        # Ishonchli etalon bo‘lmasa reconciliation hech narsani tasdiqlay olmaydi.
        # Bunday holatda chaqiruvchi SECURITY_ERROR qayd etib, kuzatuvni to‘xtatadi.
        if self.database is None:
            return
        with self._recovery_lock:
            if self._recovery_thread and self._recovery_thread.is_alive():
                return
            self._recovery_thread = threading.Thread(
                target=self._recover_after_overflow,
                name="fim-overflow-recovery",
                daemon=True,
            )
            self._recovery_thread.start()

    def _recover_after_overflow(self) -> None:
        # Har bir qayta solishtirishdan oldin navbatning bo'shashini kutamiz.
        # Doimiy ruxsat xatosi bo‘lsa, qayta urinishlar eksponensial kutish bilan cheklanadi.
        retry_attempt = 0
        while not self._reconcile_cancel.is_set():
            while not self._reconcile_cancel.is_set():
                with self._lock:
                    if self._closed:
                        return
                    pending = len(self._timers) + self._active_jobs
                    startup = self._reconcile_thread
                startup_running = bool(startup and startup.is_alive() and startup is not threading.current_thread())
                if pending == 0 and not startup_running:
                    break
                self._reconcile_cancel.wait(0.25)
            if self._reconcile_cancel.is_set():
                return
            with self._lock:
                self._overflow_reported = False
            self._record("INFO", str(self.directory), None,
                         details="Navbatdagi yuk kamaydi; o‘tkazib yuborilgan bo‘lishi mumkin bo‘lgan hodisalarni aniqlash uchun qayta taqqoslash boshlandi")
            reconciled = self._reconcile_startup_state()
            retry_busy_reconcile = False
            with self._lock:
                if self._closed:
                    return
                if reconciled is False:
                    self._overflow_reported = True
                    retry_busy_reconcile = True
                elif not self._overflow_reported:
                    return
            if retry_busy_reconcile:
                retry_attempt += 1
                retry_delay = min(30.0, 0.5 * (2 ** min(retry_attempt - 1, 6)))
                self._reconcile_cancel.wait(retry_delay)
                continue
            retry_attempt = 0
            # Yana overflow bo'lgan bo'lsa, navbat pasayishini kutib qayta urinadi.

    def _halt_for_exclusion_policy_mismatch(self, path: str) -> None:
        """Etalon istisno siyosati o'zgarsa, avval xavfsizlik hodisasini saqlab, so'ng to'xtaydi."""
        with self._lock:
            if self._closed:
                return
            # Avval jurnalga yozamiz: monitorni oldindan yopish yoki parallel stop()
            # hodisa qaydini yo'qotmasligi kerak. Cancel tokenlari yangi ishlarni cheklaydi.
            self._process_cancel.set()
            self._reconcile_cancel.set()
            timers, self._timers = list(self._timers.values()), {}
            observer = self._observer
        for timer in timers:
            timer.cancel()
        if observer:
            observer.stop()
        self._record(
            "SECURITY_ERROR", path, None,
            details="Etalon bilan bog'langan istisno siyosati o'zgargan. Eski kuzatuv xavfsizlik sababli to'xtatildi; yangi etalon yarating.",
        )
        with self._lock:
            self._closed = True

    def _halt_for_integrity_error(self, path: str) -> None:
        """Baseline buzilsa kuzatuvni to‘xtatadi; buzilgan etalondan foydalanmaydi."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._process_cancel.set()
            self._reconcile_cancel.set()
            timers, self._timers = list(self._timers.values()), {}
            observer = self._observer
        for timer in timers:
            timer.cancel()
        if observer:
            observer.stop()
        self._record("SECURITY_ERROR", path, None,
                     details="Etalonning HMAC imzosi tekshiruvdan o‘tmadi. Kuzatuv to‘xtatildi.")

    def _halt_for_journal_integrity_error(self) -> None:
        """Jurnal buzilsa yoki unga yozib bo‘lmasa, yangi fayl kuzatuvini to‘xtatadi."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._process_cancel.set()
            self._reconcile_cancel.set()
            timers, self._timers = list(self._timers.values()), {}
            observer = self._observer
        for timer in timers:
            timer.cancel()
        if observer:
            observer.stop()

    def _trusted(self, path: str) -> bool:
        if self.database and not self.database.verify_baseline_integrity():
            self._halt_for_integrity_error(path)
            return False
        if self.database and not self.database.verify_baseline_exclusions(self.exclude_patterns):
            self._halt_for_exclusion_policy_mismatch(path)
            return False
        return True

    def _report_unresolved_file_event(self, path: str, details: str) -> None:
        """Qayta urinishlar tugasa, hodisa yo‘qolib ketmasligi uchun reconciliation talab qiladi."""
        self._record("ERROR", path, None, details=details)
        if self.database is None:
            self._record(
                "SECURITY_ERROR",
                str(self.directory),
                None,
                details=(
                    "Fayl hodisasini ishonchli tiklash uchun etalon bazasi mavjud emas; "
                    "kuzatuv xavfsizlik sababli to‘xtatildi."
                ),
            )
            self.stop(wait_timeout=10.0)
            return
        try:
            self._schedule_overflow_recovery()
        except Exception as exc:
            self._record(
                "SECURITY_ERROR",
                str(self.directory),
                None,
                details=(
                    "Fayl hodisasidan keyingi to‘liq qayta solishtirishni boshlash imkoni bo‘lmadi; "
                    f"kuzatuv xavfsiz to‘xtatildi: {type(exc).__name__}: {exc}"
                ),
            )
            self.stop(wait_timeout=10.0)

    def _process(
        self, event_type: str, path: str,
        cancel_event: threading.Event | None = None,
    ) -> None:
        cancel_event = cancel_event or self._process_cancel
        if cancel_event.is_set():
            return
        with self._lock:
            self._timers.pop(self._path_key(path), None)
            if self._closed:
                return
        if not self._trusted(path):
            return
        target = Path(path)
        try:
            if self._path_has_reparse_component(target):
                self._record("SECURITY_ERROR", path, None,
                             details="Ramziy havola yoki Windows maxsus yo‘naltirilgan manzili aniqlandi; fayl mazmuni o‘qilmadi")
                return
            previous = None
            stable_checks = 0
            is_stable = False
            for _ in range(120):
                stat = target.stat()
                current = (stat.st_size, stat.st_mtime_ns)
                stable_checks = stable_checks + 1 if current == previous else 0
                if stable_checks >= 2:
                    is_stable = True
                    break
                previous = current
                if cancel_event.wait(0.25):
                    return
            if not is_stable:
                with self._lock:
                    path_key = self._path_key(path)
                    attempt = self._retry_counts.get(path_key, 0) + 1
                    self._retry_counts[path_key] = attempt
                if attempt <= 3:
                    self._record("RETRY", path, None, details=f"Fayl o‘zgarmas holatga kelmadi; {attempt}-marta qayta urinish rejalashtirildi")
                    self._queue(event_type, path, delay=min(2 ** attempt, 8))
                else:
                    with self._lock:
                        self._retry_counts.pop(self._path_key(path), None)
                    self._report_unresolved_file_event(
                        path,
                        "Fayl 4 marta urinishdan keyin ham 30 soniya ichida o‘zgarmas holatga kelmadi; to‘liq qayta solishtirish talab qilinadi.",
                    )
                return
            # Hashlashdan oldin va keyin ota kataloglarni qayta tekshirish
            # symlink/reparse almashtirish poygasi oynasini qisqartiradi.
            if self._path_has_reparse_component(target):
                self._record("SECURITY_ERROR", path, None,
                             details="Xeshlashdan oldin ramziy havola yoki maxsus yo‘naltirilgan manzil paydo bo‘ldi; mazmun o‘qilmadi")
                return
            before_hash = target.stat()
            digest = calculate_sha256(target)
            after_hash = target.stat()
            if self._path_has_reparse_component(target):
                self._record("SECURITY_ERROR", path, None,
                             details="Xeshlash davomida ramziy havola yoki maxsus yo‘naltirilgan manzil aniqlandi; natija qabul qilinmadi")
                return
            if (before_hash.st_dev, before_hash.st_ino, before_hash.st_size, before_hash.st_mtime_ns) != (after_hash.st_dev, after_hash.st_ino, after_hash.st_size, after_hash.st_mtime_ns):
                with self._lock:
                    path_key = self._path_key(path)
                    attempt = self._retry_counts.get(path_key, 0) + 1
                    self._retry_counts[path_key] = attempt
                if attempt <= 3:
                    self._queue(event_type, path, delay=min(2 ** attempt, 8))
                else:
                    with self._lock:
                        self._retry_counts.pop(self._path_key(path), None)
                    self._report_unresolved_file_event(
                        path,
                        "Fayl xeshlash vaqtida o‘zgardi; qayta urinishlar yakunlandi va to‘liq qayta solishtirish talab qilinadi.",
                    )
                return
            with self._lock:
                self._retry_counts.pop(self._path_key(path), None)
            baseline = None
            if self.database is not None:
                # Bitta fayl uchun exact SQL lookup bilan cheklanmaymiz:
                # Windows yo'llarining registri/normalizatsiyasi eski etalon
                # yozuvlarida farq qilishi mumkin. Tasdiqlangan snapshotdan
                # canonical manzil bo'yicha mos yozuvni tanlaymiz.
                canonical_path = self._path_key(path)
                baseline = next(
                    (
                        row for row in self.database.get_all_baseline()
                        if self._path_key(row["path"]) == canonical_path
                    ),
                    None,
                )
            with self._lock:
                path_key = self._path_key(path)
                old_hash = self._last_seen_hashes.get(path_key, baseline["sha256"] if baseline else None)
                if old_hash == digest:
                    return
                self._last_seen_hashes[path_key] = digest
            # Audit yo‘llari Windows registriga bog‘liq bo‘lmasligi uchun
            # bazaga va callback'ga bitta canonical ko‘rinishda uzatiladi.
            self._record(
                "MODIFIED" if old_hash else "CREATED",
                self._path_key(path),
                digest,
                old_hash,
            )
        except PermissionError as exc:
            if self.database and not self.database.verify_baseline_integrity():
                self._halt_for_integrity_error(path)
            else:
                self._record("ERROR", path, None, details=f"Faylga kirish ruxsati mavjud emas: {exc}")
        except FileNotFoundError:
            self._deleted(path)
        except OSError as exc:
            if isinstance(exc, FileNotFoundError):
                self._deleted(path)
                return
            with self._lock:
                path_key = self._path_key(path)
                attempt = self._retry_counts.get(path_key, 0) + 1
                self._retry_counts[path_key] = attempt
            if attempt <= 3 and Path(path).exists():
                self._record("RETRY", path, None,
                             details=f"Fayl xeshini hisoblashdagi vaqtinchalik xato; {attempt}-qayta urinish: {exc}")
                self._queue(event_type, path, delay=min(2 ** attempt, 8))
            else:
                with self._lock:
                    self._retry_counts.pop(self._path_key(path), None)
                self._report_unresolved_file_event(
                    path,
                    f"Fayl hodisasini qayta ishlash yakunlanmadi: {type(exc).__name__}: {exc}. To‘liq qayta solishtirish talab qilinadi.",
                )

    def _created_directory(self, directory: str) -> None:
        """Yangi katalogni alohida qayd etadi va ichidagi mavjud fayllarni navbatga qo'shadi."""
        normalized = os.path.abspath(os.fspath(directory))
        if not self._path_is_within_root(normalized) or self._is_excluded_path(normalized, is_directory=True):
            return
        if not self._trusted(normalized):
            return
        target = Path(normalized)
        if self._path_has_reparse_component(target):
            self._record(
                "SECURITY_ERROR", normalized, None,
                details="Yangi katalog ramziy havola yoki Windows reparse-point; ichki fayllar skanerlanmadi",
            )
            return
        try:
            from fim_app.core.scanner import scan_directory_detailed
            current, errors = scan_directory_detailed(
                target, excluded_patterns=self.exclude_patterns
            )
            for path in current:
                self._queue("CREATED", path)
            self._record(
                "DIRECTORY_CREATED", normalized, None,
                details=(
                    f"Yangi katalog aniqlandi; {len(current)} ta mavjud fayl tekshiruv navbatiga qo'shildi"
                    + (f"; {len(errors)} ta skan xatosi bor" if errors else "")
                ),
            )
            if errors:
                self._record(
                    "ERROR", normalized, None,
                    details=f"Yangi katalog ichini to'liq tekshirib bo'lmadi: {len(errors)} ta xato",
                )
        except (OSError, ValueError) as exc:
            self._record("ERROR", normalized, None, details=f"Yangi katalogni tekshirishda xato: {exc}")

    def _deleted(self, path: str) -> None:
        resolved = os.path.abspath(os.fspath(path))
        if not self._path_is_within_root(resolved) or self._is_excluded_path(resolved):
            return
        with self._lock:
            path_key = self._path_key(resolved)
            self._retry_counts.pop(path_key, None)
            pending_timer = self._timers.pop(path_key, None)
            if pending_timer is None:
                # Himoya: eski sessiya yoki tashqi integratsiya timer kalitini
                # normcase qilmagan bo'lsa ham o'chirilgan yo'l bilan tenglashtiramiz.
                for timer_key in tuple(self._timers):
                    if self._path_key(timer_key) == path_key:
                        pending_timer = self._timers.pop(timer_key)
                        break
            if pending_timer:
                pending_timer.cancel()
            old = self._last_seen_hashes.pop(path_key, None)
        if not self._trusted(resolved):
            return
        try:
            baseline = self.database.get_baseline(resolved) if self.database else None
        except PermissionError:
            self._halt_for_integrity_error(resolved)
            return
        old = old or (baseline["sha256"] if baseline else None)
        # Muhim: o‘chirilgan faylning baseline yozuvi saqlanadi.
        # Aks holda o'chirish hodisasi keyingi tekshiruvlardan yashirinib qoladi.
        self._record("DELETED", resolved, None, old)

    def _paths_under(self, directory: str) -> list[str]:
        root = os.path.normcase(os.path.abspath(os.fspath(directory)))
        candidates: set[str] = set()
        if self.database:
            candidates.update(
                os.path.abspath(os.fspath(row["path"]))
                for row in self.database.get_all_baseline()
            )
        # Baseline'dan keyin yaratilgan/ko'chirilgan fayllar ham joriy sessiyada
        # kuzatilgan bo'lishi mumkin; katalog o'chirilganda ularni yo'qotmaymiz.
        with self._lock:
            candidates.update(self._last_seen_hashes)
            candidates.update(self._timers)
        matches = []
        for stored_path in candidates:
            candidate = os.path.normcase(os.path.abspath(stored_path))
            try:
                common = os.path.normcase(os.path.commonpath((root, candidate)))
                if common == root and candidate != root and not self._is_excluded_path(stored_path):
                    matches.append(os.path.abspath(stored_path))
            except ValueError:
                continue
        return sorted(set(matches))

    def _deleted_directory(self, directory: str) -> None:
        normalized = os.path.abspath(os.fspath(directory))
        if not self._path_is_within_root(normalized) or self._is_excluded_path(normalized, is_directory=True) or not self._trusted(normalized):
            return
        for path in self._paths_under(normalized):
            self._deleted(path)
        self._record("DIRECTORY_DELETED", normalized, None,
                     details="Ichki jild va undagi etalon fayllari o‘chirilgan deb qayd etildi")

    def _moved_directory(self, source: str, destination: str) -> None:
        src_path = os.path.abspath(os.fspath(source))
        dst_root = Path(os.path.abspath(os.fspath(destination)))
        source_inside = self._path_is_within_root(src_path) and not self._is_excluded_path(src_path, is_directory=True)
        destination_inside = self._path_is_within_root(dst_root) and not self._is_excluded_path(dst_root, is_directory=True)

        # Tashqi katalog root ichiga ko‘chirilsa, OS faqat directory move hodisasini
        # yuborishi mumkin. Yangi subtree'ni skan qilib, har bir faylni navbatga qo'shamiz.
        if not source_inside and destination_inside:
            if not self._trusted(str(dst_root)):
                return
            try:
                if self._path_has_reparse_component(dst_root):
                    self._record("SECURITY_ERROR", str(dst_root), None,
                                 details="Asosiy jild ichiga ko‘chirilgan jild ramziy havola yoki maxsus yo‘naltirilgan manzil; tekshirish rad etildi")
                    return
                from fim_app.core.scanner import scan_directory_detailed
                current, errors = scan_directory_detailed(
                    dst_root, excluded_patterns=self.exclude_patterns
                )
                for path in current:
                    self._queue("CREATED", path)
                self._record(
                    "DIRECTORY_MOVED", str(dst_root), None,
                    details=(
                        f"Tashqi jild kuzatiladigan asosiy jild ichiga ko'chirildi: {src_path}; "
                        f"{len(current)} ta mavjud fayl navbatga qo'shildi"
                        + (f"; {len(errors)} ta skan xatosi bor" if errors else "")
                    ),
                )
                if errors:
                    self._record("ERROR", str(dst_root), None,
                                 details=f"Ko'chirilgan jildni to'liq tekshirib bo'lmadi: {len(errors)} ta xato")
            except (OSError, ValueError) as exc:
                self._record("ERROR", str(dst_root), None,
                             details=f"Ko‘chirilgan jildni tekshirishda xato: {exc}")
            return

        if not source_inside or not self._trusted(src_path):
            return
        src_root = Path(src_path)
        for old_path in self._paths_under(str(src_root)):
            try:
                relative = Path(old_path).relative_to(src_root)
                new_path = dst_root / relative
            except ValueError:
                continue
            self._moved(old_path, str(new_path))
        self._record("DIRECTORY_MOVED", str(src_root), None,
                     details=f"Yangi jild manzili: {dst_root}")

    def _queue_background_job(
        self, event_type: str, path: str, callback, *args,
    ) -> None:
        """Watchdog ishlarini cheklangan worker hovuziga xavfsiz uzatadi."""
        target = os.path.abspath(os.fspath(path))
        with self._lock:
            if self._closed or self._process_cancel.is_set() or self._executor_shutdown:
                return
        slots = self._processing_slots
        if not slots.acquire(blocking=False):
            with self._lock:
                self._overflow_reported = True
            self._record(
                "ERROR", target, None,
                details=(
                    f"{event_type} hodisasi uchun ishchi navbat to'ldi; "
                    "to'liq qayta solishtirish boshlanadi."
                ),
            )
            self._schedule_overflow_recovery()
            return
        try:
            with self._lock:
                if self._closed or self._process_cancel.is_set() or self._executor_shutdown:
                    slots.release()
                    return
                self._active_jobs += 1
                self._jobs_drained.clear()
                future = self._executor.submit(callback, *args)
            future.add_done_callback(
                lambda completed, semaphore=slots, kind=event_type, job_path=target:
                    self._processing_finished(semaphore, completed, kind, job_path)
            )
        except RuntimeError:
            with self._lock:
                self._active_jobs = max(0, self._active_jobs - 1)
                if self._active_jobs == 0:
                    self._jobs_drained.set()
                self._overflow_reported = True
            slots.release()
            self._schedule_overflow_recovery()

    def _queue_move(self, source: str, destination: str) -> None:
        """Fayl ko'chirishni Watchdog oqimini bloklamasdan workerga uzatadi."""
        src = os.path.abspath(os.fspath(source))
        dst = os.path.abspath(os.fspath(destination))
        self._queue_background_job("MOVED", src, self._moved, src, dst)

    def _queue_directory_move(self, source: str, destination: str) -> None:
        """Jildni ko'chirish va ichki fayllarni qayta ishlashni workerga uzatadi."""
        src = os.path.abspath(os.fspath(source))
        dst = os.path.abspath(os.fspath(destination))
        self._queue_background_job("DIRECTORY_MOVED", src, self._moved_directory, src, dst)

    def _queue_directory_created(self, path: str) -> None:
        """Yangi jildni skanerlashni Watchdog oqimidan tashqarida bajaradi."""
        target = os.path.abspath(os.fspath(path))
        self._queue_background_job("DIRECTORY_CREATED", target, self._created_directory, target)

    def _queue_directory_deleted(self, path: str) -> None:
        """O'chirilgan jildning ichki etalonlarini worker oqimida qayd etadi."""
        target = os.path.abspath(os.fspath(path))
        self._queue_background_job("DIRECTORY_DELETED", target, self._deleted_directory, target)

    def _moved(self, source: str, destination: str) -> None:
        cancel_event = self._process_cancel
        if cancel_event.is_set():
            return
        src = os.path.abspath(os.fspath(source))
        dst = os.path.abspath(os.fspath(destination))
        source_inside = self._path_is_within_root(src)
        destination_inside = self._path_is_within_root(dst)
        source_excluded = source_inside and self._is_excluded_path(src)
        destination_excluded = destination_inside and self._is_excluded_path(dst)
        if not source_inside or source_excluded:
            if destination_inside and not destination_excluded:
                self._queue("CREATED", dst)
            return
        with self._lock:
            source_key = self._path_key(src)
            self._retry_counts.pop(source_key, None)
            pending_timer = self._timers.pop(source_key, None)
            if pending_timer:
                pending_timer.cancel()
            old = self._last_seen_hashes.pop(source_key, None)
        if not self._trusted(src):
            return
        try:
            baseline = self.database.get_baseline(src) if self.database else None
        except PermissionError:
            self._halt_for_integrity_error(src)
            return
        old = old or (baseline["sha256"] if baseline else None)
        # Eski manzil baseline'da qoladi: ko'chirish ham yaxlitlik buzilishi hisoblanadi.
        new_hash = None
        try:
            destination = Path(dst)
            if destination_inside and not destination_excluded and destination.is_file():
                if self._path_has_reparse_component(destination):
                    self._record("SECURITY_ERROR", dst, None,
                                 details="Ko‘chirilgan fayl ramziy havola yoki maxsus yo‘naltirilgan manzil; mazmuni o‘qilmadi")
                    return
                previous_state = None
                stable = False
                for _ in range(120):
                    stat = destination.stat()
                    state = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
                    if state == previous_state:
                        stable = True
                        break
                    previous_state = state
                    if cancel_event.wait(0.25):
                        return
                if not stable:
                    self._queue("CREATED", dst, delay=2)
                    self._record("MOVED_PENDING", src, None, old,
                                 details=f"Ko‘chirilgan fayl hali o‘zgarmas holatga kelmagan: {dst}")
                    return
                # Destination yo'li xeshlashdan oldin ham, keyin ham tekshiriladi:
                # ko'chirish hodisasidan keyin symlink/junction bilan almashtirishni rad etamiz.
                if self._path_has_reparse_component(destination):
                    self._record("SECURITY_ERROR", dst, None,
                                 details="Xeshlashdan oldin ramziy havola yoki maxsus yo‘naltirilgan manzil aniqlandi; ko‘chirilgan fayl o‘qilmadi")
                    return
                before = destination.stat()
                new_hash = calculate_sha256(destination)
                after = destination.stat()
                if self._path_has_reparse_component(destination):
                    self._record("SECURITY_ERROR", dst, None,
                                 details="Xeshlash davomida ramziy havola yoki maxsus yo‘naltirilgan manzil aniqlandi; natija qabul qilinmadi")
                    return
                if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                    self._queue("CREATED", dst, delay=2)
                    self._record("MOVED_PENDING", src, None, old,
                                 details=f"Xeshlash vaqtida o‘zgardi; qayta tekshiriladi: {dst}")
                    return
                with self._lock:
                    self._last_seen_hashes[self._path_key(dst)] = new_hash
        except OSError as exc:
            self._record("ERROR", dst, None, old, details=f"Ko‘chirilgan fayl xeshini hisoblashda xato: {exc}")
        self._record("MOVED", src, new_hash, old, details=f"Yangi manzil: {dst}", process_path=dst)

    def _record(self, event_type: str, path: str, new_hash: str | None,
                old_hash: str | None = None, details: str | None = None,
                process_path: str | None = None) -> None:
        # Directory-level Watchdog events va reconciliation child events bir xil
        # fayl hodisasini alohida yuborishi mumkin. Faqat aynan bir xil operatsiyani
        # qisqa vaqt ichida bitta audit yozuviga birlashtiramiz.
        deduplicated_types = {"DELETED", "MOVED", "DIRECTORY_CREATED", "DIRECTORY_DELETED", "DIRECTORY_MOVED"}
        if event_type in deduplicated_types:
            normalized_path = os.path.normcase(os.path.abspath(os.fspath(path)))
            key = (event_type, normalized_path, details)
            now = time.monotonic()
            with self._lock:
                previous = self._recent_events.get(key)
                if previous is not None and now - previous < self._event_dedupe_window:
                    self._recent_events.move_to_end(key)
                    return
                self._recent_events[key] = now
                self._recent_events.move_to_end(key)
                while len(self._recent_events) > 2048:
                    self._recent_events.popitem(last=False)
                cutoff = now - self._event_dedupe_window
                while self._recent_events:
                    _old_key, seen = next(iter(self._recent_events.items()))
                    if seen >= cutoff:
                        break
                    self._recent_events.popitem(last=False)
        # Bu maydon hodisani kuzatgan dastur jarayonini qayd etadi; faylni o'zgartirgan
        # tashqi jarayonni Windows audit sozlamalarisiz ishonchli aniqlab bo'lmaydi.
        audit_details = (f"{details}\n" if details else "") + self._observer_context
        if event_type in {"CREATED", "MODIFIED", "DELETED", "MOVED"}:
            process_info = self._process_attribution.resolve(process_path or path)
            if process_info:
                audit_details += (
                    "\nFaylga yozish/o'chirish jarayoni: "
                    f"{process_info['process_name']}; PID={process_info['process_id']}; "
                    f"AccessMask={process_info['access_mask']}; "
                    f"manba={process_info['source']}; vaqt={process_info['event_time']}; "
                    f"audit yozuvi={process_info.get('event_record_id') or 'noma’lum'}"
                )
            elif os.name == "nt":
                audit_details += (
                    "\nFaylni o'zgartirgan jarayon: aniqlanmadi "
                    "(Windows Security 4663 hodisasi topilmadi yoki Audit File System/SACL sozlanmagan)."
                )
                audit_error = self._process_attribution.last_error
                if audit_error:
                    audit_details += f" Audit xabari: {audit_error}"
        payload = {"event_type": event_type, "path": path, "old_sha256": old_hash,
                   "new_sha256": new_hash, "details": audit_details}
        if self.database:
            try:
                self.database.add_event(event_type, path, old_hash, new_hash, audit_details)
            except Exception as exc:
                payload["details"] = f"{details or ''} | Jurnalga yozish xatosi: {exc}".strip()
                try:
                    journal_trusted = self.database.verify_event_integrity()
                except Exception:
                    journal_trusted = False
                if not journal_trusted:
                    payload["event_type"] = "JOURNAL_INTEGRITY_ERROR"
                    payload["details"] = (
                        "Nazorat jurnali yaxlitligi buzilgan yoki tekshiruvdan o‘tmadi. "
                        "Kuzatuv xavfsizlik sababli to‘xtatildi. " + payload["details"]
                    )
                else:
                    payload["event_type"] = "JOURNAL_WRITE_ERROR"
                    payload["details"] = (
                        "Hodisa nazorat jurnaliga yozilmadi. Auditda bo‘shliq yuzaga kelmasligi uchun "
                        "kuzatuv xavfsizlik sababli to‘xtatildi. " + payload["details"]
                    )
                self._halt_for_journal_integrity_error()
        if self.callback:
            try:
                self.callback(payload)
            except Exception:
                pass
        if event_type in RansomwareDetector.WATCHED_EVENTS:
            try:
                signal = self._threat_detector.observe(event_type, path)
            except Exception as exc:
                # Tahdid moduli xatosi asosiy FIM qaydini yo'qotmasligi yoki
                # Watchdog oqimini uzmasligi kerak; xato alohida audit qilinadi.
                self._record(
                    "ERROR",
                    str(self.directory),
                    None,
                    details=(
                        "Tahdid oqimini tahlil qilishda xato yuz berdi; fayl yaxlitligi kuzatuvi davom etadi. "
                        f"{type(exc).__name__}: {exc}"
                    ),
                )
                return
            if signal is not None:
                extension_text = ", ".join(signal.changed_extensions[:12]) or "aniqlanmadi"
                self._record(
                    "RANSOMWARE_SUSPECTED", str(self.directory), None, None,
                    details=(
                        f"Qisqa vaqt ichida {signal.event_count} ta fayl hodisasi, "
                        f"{signal.unique_paths} ta alohida manzil aniqlandi. "
                        f"Xavf bahosi: {signal.severity}. "
                        f"Shulardan {signal.destructive_events} tasi o'chirish yoki ko'chirish hodisasi. "
                        f"Hodisalar tarkibi: {', '.join(f'{kind}={count}' for kind, count in signal.event_breakdown)}. "
                        f"Vaqt oralig'i: {signal.window_seconds:g} soniya. "
                        f"Kengaytmalar: {extension_text}. "
                        "Bu to‘lov dasturi alomati bo‘lishi mumkin; avtomatik bloklash bajarilmadi. "
                        "Tarmoqdan uzish va muhim ma'lumotlarni tekshirishni ko‘rib chiqing."
                    ),
                )
