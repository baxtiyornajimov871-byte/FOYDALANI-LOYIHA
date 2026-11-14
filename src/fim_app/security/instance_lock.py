"""GUI nusxalarini bitta foydalanuvchi sessiyasida cheklash."""
from __future__ import annotations

import ctypes
import os


class SingleInstanceGuard:
    """Windows named mutex orqali bitta grafik FIM oynasini ta'minlaydi."""

    def __init__(self, name: str = "Local\\FOYDALANISH_LOYIHA_FIM_GUI") -> None:
        self.name = name
        self._handle = None
        self._kernel32 = None

    def acquire(self) -> bool:
        if os.name != "nt":
            return True
        ctypes.set_last_error(0)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [
            ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p
        ]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_bool
        kernel32.ReleaseMutex.argtypes = [ctypes.c_void_p]
        kernel32.ReleaseMutex.restype = ctypes.c_bool

        handle = kernel32.CreateMutexW(None, True, self.name)
        if not handle:
            raise OSError(ctypes.get_last_error(), "FIM GUI uchun yagona nusxa qulfi yaratilmadi")
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(handle)
            return False
        self._handle = handle
        self._kernel32 = kernel32
        return True

    def release(self) -> None:
        if self._handle is None or self._kernel32 is None:
            return
        try:
            self._kernel32.ReleaseMutex(self._handle)
        finally:
            self._kernel32.CloseHandle(self._handle)
            self._handle = None
            self._kernel32 = None
