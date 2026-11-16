"""Windows Security 4663 audit hodisalaridan faylga yozgan jarayonni topish."""
from __future__ import annotations

import ctypes
import ntpath
import os
import re
import math
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any
from ctypes import wintypes


_EVENT_XML = re.compile(r"<Event\b.*?</Event>", re.DOTALL)



_DEVICE_MAP_CACHE: tuple[float, tuple[tuple[str, str], ...]] = (0.0, ())
_DEVICE_MAP_LOCK = threading.Lock()


def _windows_device_path_to_dos(path: str) -> str:
    """Windows 4663 ObjectName NT device yo'lini mavjud drive harfiga moslaydi."""
    global _DEVICE_MAP_CACHE
    if os.name != "nt" or not path.casefold().startswith("\\device\\"):
        return path
    now = time.monotonic()
    try:
        with _DEVICE_MAP_LOCK:
            cached_at, mappings = _DEVICE_MAP_CACHE
            if not mappings or now - cached_at > 30.0:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                query = kernel32.QueryDosDeviceW
                query.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
                query.restype = wintypes.DWORD
                found: list[tuple[str, str]] = []
                for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
                    buffer = ctypes.create_unicode_buffer(32768)
                    if query(f"{letter}:", buffer, len(buffer)):
                        device = buffer.value.rstrip("\\")
                        if device:
                            found.append((device.casefold(), f"{letter}:"))
                mappings = tuple(sorted(found, key=lambda item: len(item[0]), reverse=True))
                _DEVICE_MAP_CACHE = (now, mappings)
            folded = path.casefold()
            for device, drive in mappings:
                if folded == device or folded.startswith(device + "\\"):
                    return drive + path[len(device):]
    except (AttributeError, OSError, TypeError, ValueError):
        return path
    return path
_WRITE_ACCESS_MASK = (
    0x00000002  # FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x00000004  # FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x00010000  # DELETE
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_process_id(value: str) -> int | None:
    value = value.strip()
    try:
        parsed = int(value, 16) if value.lower().startswith("0x") else int(value, 10)
    except ValueError:
        return None
    # Windows process IDs are DWORD values; reject negative or out-of-range XML data.
    return parsed if 0 < parsed <= 0xFFFFFFFF else None


def _parse_access_mask(value: str) -> int | None:
    value = value.strip()
    try:
        parsed = int(value, 16) if value.lower().startswith("0x") else int(value, 10)
    except ValueError:
        return None
    # ACCESS_MASK is a 32-bit unsigned value, not an arbitrary Python integer.
    return parsed if 0 <= parsed <= 0xFFFFFFFF else None


def parse_security_4663_events(
    xml_text: str,
    *,
    now: datetime | None = None,
    max_age_seconds: float = 5.0,
) -> list[dict[str, Any]]:
    """wevtutil XML javobidan aniq faylga yozish/o'chirish audit hodisalarini ajratadi."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    try:
        max_age_seconds = float(max_age_seconds)
    except (TypeError, ValueError) as exc:
        raise ValueError("Audit hodisasi uchun vaqt oralig'i son bo'lishi kerak.") from exc
    if not math.isfinite(max_age_seconds) or not 0.0 <= max_age_seconds <= 300.0:
        raise ValueError("Audit hodisasi vaqt oralig'i 0–300 soniya chegarasida bo'lishi kerak.")
    # Security log javobi chegaralanmagan matn sifatida xotirani egallamasin.
    xml_text = xml_text or ""
    if len(xml_text) > 4 * 1024 * 1024:
        xml_text = xml_text[:4 * 1024 * 1024]
    results: list[dict[str, Any]] = []
    for raw_event in _EVENT_XML.findall(xml_text)[:512]:
        try:
            root = ET.fromstring(raw_event)
        except ET.ParseError:
            continue

        event_id = None
        event_time = None
        record_id = None
        data: dict[str, str] = {}
        for element in root.iter():
            name = _local_name(element.tag)
            if name == "EventID":
                try:
                    event_id = int((element.text or "").strip())
                except ValueError:
                    pass
            elif name == "TimeCreated":
                raw_time = element.attrib.get("SystemTime", "")
                try:
                    event_time = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
                    if event_time.tzinfo is None:
                        event_time = event_time.replace(tzinfo=timezone.utc)
                except ValueError:
                    pass
            elif name == "EventRecordID":
                try:
                    record_id = int((element.text or "").strip())
                except ValueError:
                    pass
            elif name == "Data":
                key = element.attrib.get("Name")
                if key:
                    data[key] = (element.text or "").strip()

        if event_id != 4663 or event_time is None:
            continue
        age = (now - event_time.astimezone(timezone.utc)).total_seconds()
        if age < -2.0 or age > max_age_seconds:
            continue

        object_name = data.get("ObjectName", "").replace("\r", " ").replace("\n", " ")[:2048]
        process_name = data.get("ProcessName", "").replace("\r", " ").replace("\n", " ")[:1024]
        process_id = _parse_process_id(data.get("ProcessId", ""))
        access_mask = _parse_access_mask(data.get("AccessMask", ""))
        if not object_name or not process_name or process_id is None or process_id <= 0 or access_mask is None:
            continue
        # Faqat aniq Windows fayl/manzil yo'llari qabul qilinadi; nisbiy yoki
        # buzilgan qiymatni kuzatilayotgan fayl bilan bog'lamaymiz.
        if not ntpath.isabs(object_name) or not ntpath.isabs(process_name):
            continue
        if not (access_mask & _WRITE_ACCESS_MASK):
            continue

        results.append({
            "object_name": object_name,
            "process_name": process_name,
            "process_id": process_id,
            "access_mask": f"0x{access_mask:08X}",
            "event_time": event_time.astimezone(timezone.utc).isoformat(timespec="milliseconds"),
            "event_record_id": record_id,
            "source": "Windows Security 4663",
        })

    results.sort(key=lambda item: item["event_time"], reverse=True)
    return results


class WindowsAuditProcessResolver:
    """Audit yoqilgan bo'lsa, yaqindagi 4663 yozuvlarini keshlab jarayonni bog'laydi.

    Resolver audit siyosati yoki SACL'larni o'zi o'zgartirmaydi. Ularni administrator
    alohida yoqmagan bo'lsa, None qaytaradi va jarayonni taxmin qilmaydi.
    """

    def __init__(
        self,
        *,
        refresh_interval: float = 0.75,
        max_age_seconds: float = 5.0,
        max_events: int = 128,
        timeout_seconds: float = 1.5,
    ) -> None:
        raw_time_limits = (refresh_interval, max_age_seconds, timeout_seconds)
        if any(
            isinstance(value, bool) or not isinstance(value, (int, float))
            for value in raw_time_limits
        ):
            raise ValueError("Windows audit resolver vaqt sozlamalari son bo‘lishi kerak.")
        if type(max_events) is not int:
            raise ValueError("Windows audit resolver hodisalar soni butun son bo‘lishi kerak.")
        try:
            refresh_interval = float(refresh_interval)
            max_age_seconds = float(max_age_seconds)
            timeout_seconds = float(timeout_seconds)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("Windows audit resolver sozlamalari noto'g'ri.") from exc
        if not all(math.isfinite(value) for value in (refresh_interval, max_age_seconds, timeout_seconds)):
            raise ValueError("Windows audit resolver vaqt chegaralari chekli son bo'lishi kerak.")
        self.refresh_interval = min(300.0, max(0.25, refresh_interval))
        self.max_age_seconds = min(30.0, max(1.0, max_age_seconds))
        self.max_events = max(16, min(512, max_events))
        self.timeout_seconds = min(10.0, max(0.25, timeout_seconds))
        self._lock = threading.Lock()
        self._scan_lock = threading.Lock()
        self._last_scan = 0.0
        self._cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._last_error: str | None = None

    @staticmethod
    def _normalize_path(path: str) -> str:
        value = _windows_device_path_to_dos(os.fspath(path).replace("/", "\\"))
        for prefix in ("\\\\?\\", "\\??\\"):
            if value.startswith(prefix):
                value = value[len(prefix):]
                break
        return ntpath.normcase(ntpath.normpath(value))

    @property
    def last_error(self) -> str | None:
        with self._lock:
            return self._last_error

    def _query_recent_events(self) -> list[dict[str, Any]]:
        if os.name != "nt":
            return []
        query = (
            "*[System[(EventID=4663) and "
            f"TimeCreated[timediff(@SystemTime) <= {int(self.max_age_seconds * 1000)}]]]"
        )
        command = [
            "wevtutil.exe", "qe", "Security",
            f"/q:{query}", "/rd:true", "/f:xml", f"/c:{self.max_events}",
        ]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                creationflags=flags,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            with self._lock:
                self._last_error = str(exc).replace("\r", " ").replace("\n", " ")[:500]
            return []
        if completed.returncode != 0:
            with self._lock:
                self._last_error = (completed.stderr or "Security audit jurnali o'qilmadi").replace("\r", " ").replace("\n", " ").strip()[:500]
            return []
        with self._lock:
            self._last_error = None
        return parse_security_4663_events(
            completed.stdout,
            max_age_seconds=self.max_age_seconds,
        )

    def resolve(self, path: str) -> dict[str, Any] | None:
        """Aynan mos yo'lga yozish/o'chirish huquqi ishlatilgan jarayonni qaytaradi."""
        if os.name != "nt":
            return None
        normalized = self._normalize_path(path)
        now = time.monotonic()
        cache_ttl = min(0.25, self.refresh_interval)
        with self._lock:
            cached = self._cache.get(normalized)
            if cached and now - cached[0] <= cache_ttl:
                self._cache.move_to_end(normalized)
                return dict(cached[1])
            if now - self._last_scan < self.refresh_interval:
                return None

        if not self._scan_lock.acquire(blocking=False):
            with self._lock:
                cached = self._cache.get(normalized)
                if cached and now - cached[0] <= cache_ttl:
                    return dict(cached[1])
                return None
        try:
            events = self._query_recent_events()
            scanned_at = time.monotonic()
            with self._lock:
                self._last_scan = scanned_at
                # Old path mappings are discarded on each poll so a previous
                # process is never attributed to a later write on the same file.
                self._cache.clear()
                for event in events:
                    key = self._normalize_path(event["object_name"])
                    # Parser eng yangi hodisalarni birinchi qaytaradi; bir yo'l
                    # uchun eski jarayon yangi hodisa ustidan yozib yubormasin.
                    if key not in self._cache:
                        self._cache[key] = (scanned_at, event)
                    self._cache.move_to_end(key)
                while len(self._cache) > 512:
                    self._cache.popitem(last=False)
                cached = self._cache.get(normalized)
                return dict(cached[1]) if cached else None
        finally:
            self._scan_lock.release()
