"""Windows administrator huquqi va himoyalangan kataloglarni tekshirish."""
from __future__ import annotations

import ctypes
import os
import platform
import stat
from pathlib import Path

from fim_app.core.hash_engine import has_reparse_component


def is_windows_admin() -> bool:
    if platform.system() != "Windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def is_protected_path(directory: str | Path) -> bool:
    if platform.system() != "Windows":
        return False
    target = Path(directory).expanduser().resolve()
    roots = [os.environ.get("WINDIR"), os.environ.get("ProgramFiles"),
             os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramData")]
    for value in roots:
        if not value:
            continue
        try:
            root = Path(value).resolve()
            if os.path.commonpath((str(target).casefold(), str(root).casefold())) == str(root).casefold():
                return True
        except (OSError, ValueError):
            continue
    return False


def check_directory_access(directory: str | Path) -> tuple[bool, str | None]:
    path = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
    if not path.exists():
        return False, f"Jild topilmadi: {path}"
    if not path.is_dir():
        return False, f"Ko‘rsatilgan manzil jild emas: {path}"
    try:
        if has_reparse_component(path):
            return False, (
                "Jild yoki unga olib boruvchi yo‘llardan birida ramziy havola yoki maxsus yo‘naltirish mavjud. "
                "Xavfsiz kuzatuv uchun oddiy jild tanlang."
            )
    except OSError as exc:
        return False, f"Jild yo‘lining xavfsizlik atributlarini tekshirib bo‘lmadi: {exc}"

    # Reparse nuqtalari xavfsizlik uchun qabul qilinmaydi; ruxsat xatosida qisman natija bermaymiz.
    stack = [path]
    while stack:
        current = stack.pop()
        # Reparse-point holatini har bir ichki katalog uchun qayta tekshiramiz:
        # katalog navbatga qo‘shilgandan keyin yo‘l almashtirilgan bo‘lishi mumkin.
        try:
            if has_reparse_component(current):
                return False, (
                    f"Ichki jild maxsus yo‘naltirilgan manzilga aylangan: {current}. "
                    "Xavfsiz tekshiruv davom ettirilmadi."
                )
        except OSError as exc:
            return False, f"Ichki jild yo‘lining xavfsizlik atributlarini tekshirib bo‘lmadi ({current}): {exc}"
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if stat.S_ISLNK(info.st_mode) or (
                            getattr(info, "st_file_attributes", 0) & 0x400
                        ):
                            # Reparse nuqtalari kuzatuv daraxtidan tashqariga olib chiqishi mumkin.
                            return False, (
                                f"Ichki fayl yoki jild maxsus yo‘naltirilgan manzil: {entry.path}. "
                                "Xavfsiz tekshiruv davom ettirilmadi."
                            )
                        if stat.S_ISDIR(info.st_mode):
                            stack.append(Path(entry.path))
                        elif stat.S_ISREG(info.st_mode):
                            # Faylni o‘qish handle'ini ochib, amaldagi ACL ruxsatini tekshiramiz.
                            # Faqat katalogni ro‘yxatlash imkoniyati yetarli deb hisoblanmaydi.
                            try:
                                descriptor = os.open(
                                    entry.path,
                                    os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
                                )
                                try:
                                    opened = os.fstat(descriptor)
                                    if not stat.S_ISREG(opened.st_mode) or (
                                        info.st_ino and opened.st_ino and info.st_ino != opened.st_ino
                                    ):
                                        return False, (
                                            f"Tekshiruv vaqtida fayl turi yoki identifikatori o‘zgardi: {entry.path}"
                                        )
                                finally:
                                    os.close(descriptor)
                            except OSError as exc:
                                return False, (
                                    f"Faylni o‘qish ruxsati yetarli emas ({entry.path}): {exc}"
                                )
                    except OSError as exc:
                        return False, (
                            f"Ichki fayl yoki jild ruxsatini tekshirishda xatolik "
                            f"({entry.path}): {exc}"
                        )
        except PermissionError:
            return False, f"Ichki jildga kirish ruxsati yetarli emas: {current}"
        except OSError as exc:
            return False, f"Jildni o‘qishda xatolik ({current}): {exc}"
    return True, None


def protected_path_warning(directory: str | Path) -> str | None:
    """Himoyalangan manzilning o‘zi administrator huquqini talab qilmaydi.

    Joriy foydalanuvchida kirish huquqi bo‘lsa, INTEGRIX fayllarni o‘qiydi va
    kuzatadi. Chaqiruvchi avval check_directory_access(), keyin haqiqiy
    tekshiruvni bajaradi; kirib bo‘lmaydigan tarkibda amal xavfsiz to‘xtaydi.
    Windows ACL va UAC qoidalari o‘zgartirilmaydi yoki chetlab o‘tilmaydi.
    """
    del directory  # Kept for API compatibility with existing UI call sites.
    return None
