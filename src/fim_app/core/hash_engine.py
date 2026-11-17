"""Katta fayllar uchun xotirani tejaydigan va yo'l almashtirishni tekshiradigan SHA-256."""
from __future__ import annotations

import hashlib
import os
import stat
import ctypes
from pathlib import Path

_REPARSE_POINT = 0x400
_MAX_HASH_CHUNK_SIZE = 64 * 1024 * 1024


def has_reparse_component(file_path: str | Path) -> bool:
    """Yo'lning o'zi yoki ota kataloglaridan biri symlink/junction bo'lsa True."""
    path = Path(os.path.abspath(os.fspath(file_path)))
    for component in (path, *path.parents):
        try:
            info = component.lstat()
        except FileNotFoundError:
            # Yo'lning hali mavjud bo'lmagan oxirgi qismini tekshirishda
            # mavjud ota kataloglar ham baribir ko'rib chiqiladi.
            continue
        if stat.S_ISLNK(info.st_mode):
            return True
        if getattr(info, "st_file_attributes", 0) & _REPARSE_POINT:
            return True
        is_junction = getattr(component, "is_junction", None)
        if is_junction is not None and is_junction():
            return True
    return False


def _open_file_descriptor(path: Path, flags: int) -> int:
    """Windows'da CreateFileW handle atributi orqali leaf reparse-pointni tekshiradi."""
    if os.name != "nt":
        return os.open(path, flags)

    import msvcrt
    from ctypes import wintypes

    class _FileAttributeTagInfo(ctypes.Structure):
        _fields_ = [("FileAttributes", wintypes.DWORD), ("ReparseTag", wintypes.DWORD)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    create_file.restype = wintypes.HANDLE
    get_info = kernel32.GetFileInformationByHandleEx
    get_info.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    get_info.restype = wintypes.BOOL
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [wintypes.HANDLE]
    close_handle.restype = wintypes.BOOL

    # FILE_FLAG_OPEN_REPARSE_POINT leaf linkning targetini emas, o'zini ochadi.
    handle = create_file(
        str(path), 0x80000000, 0x1 | 0x2 | 0x4, None, 3,
        0x00200000 | 0x08000000, None,
    )
    handle_value = int(handle) if isinstance(handle, int) else handle.value
    if handle_value in (None, -1, ctypes.c_void_p(-1).value):
        error = ctypes.get_last_error()
        if error in (2, 3):
            raise FileNotFoundError(error, "Windows fayl yoki katalog topilmadi", str(path))
        raise ctypes.WinError(error)
    transferred = False
    try:
        info = _FileAttributeTagInfo()
        # FileAttributeTagInfo = 9
        if not get_info(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise OSError(ctypes.get_last_error(), "Faylning maxsus yo‘naltirish belgisini tekshirib bo‘lmadi", str(path))
        if info.FileAttributes & _REPARSE_POINT:
            raise OSError(f"Faylning o‘zi maxsus yo‘naltirilgan manzil: {path}")
        fd = msvcrt.open_osfhandle(handle_value, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        transferred = True
        return fd
    finally:
        if not transferred:
            close_handle(handle)


def _identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _handle_matches_path(handle_info: os.stat_result, path_info: os.stat_result) -> bool:
    """Ochilgan handle aynan shu yo'lga tegishli ekanini platformaga mos tekshiradi.

    Windows'da fstat(handle).st_ctime_ns va stat(path).st_ctime_ns turli
    vaqt atributlarini aks ettirishi mumkin. Shu sabab ctime faqat handle
    ichidagi oldin/keyin tekshiruvda solishtiriladi; handle va path orasida
    volume/file ID, hajm va oxirgi yozish vaqti solishtiriladi.
    """
    if os.name == "nt":
        return (
            handle_info.st_dev,
            handle_info.st_ino,
            handle_info.st_size,
            handle_info.st_mtime_ns,
        ) == (
            path_info.st_dev,
            path_info.st_ino,
            path_info.st_size,
            path_info.st_mtime_ns,
        )
    return _identity(handle_info) == _identity(path_info)


def calculate_sha256(file_path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Faylni bo'laklab xeshlaydi; yo'l linklari va xeshlash paytidagi o'zgarishni rad etadi."""
    if (
        isinstance(chunk_size, bool)
        or not isinstance(chunk_size, int)
        or not 1 <= chunk_size <= _MAX_HASH_CHUNK_SIZE
    ):
        raise ValueError(
            f"Bo‘lak hajmi 1 baytdan {_MAX_HASH_CHUNK_SIZE} baytgacha bo‘lgan butun son bo‘lishi kerak"
        )
    path = Path(os.path.abspath(os.fspath(file_path)))
    if has_reparse_component(path):
        raise OSError(f"Ramziy havola yoki maxsus yo‘naltirilgan manzil rad etildi: {path}")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = _open_file_descriptor(path, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise OSError(f"Bu oddiy fayl emas: {path}")
        if has_reparse_component(path):
            raise OSError(f"Fayl ochilgandan keyin manzil maxsus yo‘naltirilgan manzilga aylandi: {path}")

        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                digest.update(chunk)

        after = os.fstat(fd)
        if has_reparse_component(path):
            raise OSError(f"Xeshlash davomida manzil maxsus yo‘naltirilgan manzil bilan almashtirildi: {path}")
        current_path = path.stat()
        if _identity(before) != _identity(after) or not _handle_matches_path(after, current_path):
            raise OSError(f"Fayl xeshlash vaqtida o‘zgardi yoki boshqa fayl bilan almashtirildi: {path}")
        return digest.hexdigest()
    finally:
        os.close(fd)
