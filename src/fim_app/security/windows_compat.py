"""Windows versiyasi, arxitektura va ishga tushirish muhitini xavfsiz aniqlash."""
from __future__ import annotations

import ctypes
import platform
import struct
import sys
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class WindowsCompatibilityReport:
    """O'zgartirish kiritmaydigan Windows muhit diagnostikasi."""

    is_windows: bool
    windows_version: str
    build: int | None
    is_windows_11_or_newer: bool
    os_architecture: str
    process_bits: int
    python_supported: bool
    elevated: bool | None
    warnings: tuple[str, ...]

    @property
    def compatible(self) -> bool:
        return self.is_windows and self.python_supported and not self.warnings


def _admin_status() -> bool | None:
    """Administrator holatini so'raydi; huquqni oshirishga urinmaydi."""
    if sys.platform != "win32":
        return None
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError, ValueError):
        return None


def inspect_windows_environment() -> WindowsCompatibilityReport:
    """Windows 10/11 va Python muhitini tekshiradi; tizim sozlamalarini o'zgartirmaydi."""
    is_windows = sys.platform == "win32"
    process_bits = struct.calcsize("P") * 8
    architecture = (platform.machine() or "noma'lum").strip()[:64]
    warnings: list[str] = []
    if not is_windows:
        return WindowsCompatibilityReport(
            False, platform.system() or "Noma'lum", None, False,
            architecture, process_bits, sys.version_info >= (3, 11), None,
            ("INTEGRIX Windows uchun mo'ljallangan; Windows muhitida tekshiring.",),
        )

    try:
        version = sys.getwindowsversion()
        major, minor, build = int(version.major), int(version.minor), int(version.build)
        version_text = f"{major}.{minor}.{build}"
    except (AttributeError, OSError, TypeError, ValueError):
        major = minor = build = None
        version_text = "Aniqlanmadi"
        warnings.append("Windows versiyasini aniqlab bo'lmadi.")

    if major is not None and major < 10:
        warnings.append("Windows 10 yoki undan yangi tizim talab qilinadi.")
    if sys.version_info < (3, 11):
        warnings.append("Python 3.11 yoki undan yangi versiya talab qilinadi.")

    os_arch = architecture.upper()
    if os_arch in {"AMD64", "X86_64", "ARM64", "AARCH64"} and process_bits == 32:
        warnings.append("64-bit Windows muhitida 32-bit Python ishlayapti; 64-bit yig'ishni tavsiya qilamiz.")

    elevated = _admin_status()
    if elevated is True:
        warnings.append("Dastur administrator huquqida ishlayapti; odatiy foydalanishda standart foydalanuvchi huquqi afzal.")

    return WindowsCompatibilityReport(
        True, version_text, build,
        bool(major is not None and (major > 10 or (major == 10 and build is not None and build >= 22000))),
        architecture, process_bits, sys.version_info >= (3, 11), elevated,
        tuple(warnings),
    )
