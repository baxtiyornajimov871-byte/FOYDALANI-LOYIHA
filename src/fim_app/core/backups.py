"""SHA-256 bo'yicha nomlangan zaxira nusxalari va foydalanuvchi roziligi bilan tiklash."""
from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from pathlib import Path

from fim_app.config.settings import APP_DATA_DIR
from fim_app.core.hash_engine import has_reparse_component, _open_file_descriptor, calculate_sha256
from fim_app.security.baseline import _restrict_acl


def _valid_digest(value: str) -> str:
    digest = str(value or "").strip().lower()
    if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
        raise ValueError("Zaxira uchun SHA-256 qiymati noto'g'ri")
    return digest


def _copy_and_hash(source: Path, destination_stream, chunk_size: int = 1024 * 1024) -> str:
    """Manba faylni NOFOLLOW handle orqali nusxalaydi va descriptor identifikatorini tekshiradi."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = _open_file_descriptor(source, flags)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or has_reparse_component(source):
            raise OSError(f"Zaxira manbasi oddiy va maxsus yo'naltirilmagan fayl bo'lishi kerak: {source}")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while True:
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                destination_stream.write(chunk)
                digest.update(chunk)
        after = os.fstat(fd)
        current = source.stat()
        identity = lambda item: (
            item.st_dev, item.st_ino, item.st_size,
            item.st_mtime_ns, item.st_ctime_ns,
        )
        if identity(before) != identity(after) or identity(after) != identity(current):
            raise OSError(f"Fayl zaxiralash vaqtida o'zgardi yoki almashtirildi: {source}")
        if has_reparse_component(source):
            raise OSError(f"Zaxiralash vaqtida manba maxsus yo'naltirilgan manzil bilan almashtirildi: {source}")
        return digest.hexdigest()
    finally:
        os.close(fd)


class BackupStore:
    """Fayllarni SHA-256 nomi bilan saqlaydi; tiklashdan oldin nusxani qayta tekshiradi."""

    def __init__(self, directory: str | Path | None = None) -> None:
        self.directory = Path(os.path.abspath(os.fspath(
            directory if directory is not None else APP_DATA_DIR / "backups"
        )))

    def _prepare_directory(self, directory: Path) -> None:
        if has_reparse_component(self.directory):
            raise PermissionError(f"Zaxira jildi yoki ota yo'li maxsus yo'naltirilgan manzil: {self.directory}")
        self.directory.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(self.directory):
            raise PermissionError(f"Zaxira jildi maxsus yo'naltirilgan manzil bo'lishi mumkin emas: {self.directory}")
        _restrict_acl(self.directory)
        if has_reparse_component(directory.parent):
            raise PermissionError(f"Zaxira jildining ota yo'li maxsus yo'naltirilgan manzil: {directory.parent}")
        directory.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(directory):
            raise PermissionError(f"Zaxira jildi maxsus yo'naltirilgan manzil bo'lishi mumkin emas: {directory}")
        _restrict_acl(directory)

    def _snapshot_path(self, digest: str) -> Path:
        safe_digest = _valid_digest(digest)
        return self.directory / safe_digest[:2] / f"{safe_digest}.bin"

    def has_snapshot(self, digest: str) -> bool:
        try:
            snapshot = self._snapshot_path(digest)
            return (
                snapshot.is_file()
                and not has_reparse_component(snapshot)
                and _hash_file(snapshot) == _valid_digest(digest)
            )
        except (OSError, ValueError):
            return False

    def store_file(self, source: str | Path, expected_digest: str) -> Path:
        """Manba faylning tekshirilgan mazmunini o'zgarmas, atomik nusxa sifatida saqlaydi."""
        expected = _valid_digest(expected_digest)
        source_path = Path(os.path.abspath(os.fspath(source)))
        if has_reparse_component(source_path) or not source_path.is_file():
            raise OSError(f"Zaxiralanadigan manba oddiy, xavfsiz fayl bo'lishi kerak: {source_path}")
        target = self._snapshot_path(expected)
        self._prepare_directory(target.parent)

        if target.exists():
            if has_reparse_component(target) or _hash_file(target) != expected:
                raise OSError(f"Mavjud zaxira nusxasi buzilgan; ustidan yozish rad etildi: {target}")
            _restrict_acl(target)
            return target

        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{expected}.", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "wb") as output:
                actual = _copy_and_hash(source_path, output)
                output.flush()
                os.fsync(output.fileno())
            if actual != expected or has_reparse_component(source_path):
                raise OSError(f"Manba zaxiralash vaqtida o'zgardi yoki xesh mos emas: {source_path}")
            _restrict_acl(temporary)
            if has_reparse_component(target.parent):
                raise PermissionError("Zaxira jildi yozish vaqtida maxsus yo'naltirilgan manzil bilan almashtirildi")
            if target.exists():
                if has_reparse_component(target) or _hash_file(target) != expected:
                    raise OSError("Zaxira nusxasi bilan nomlangan SHA-256 mos kelmadi")
                _restrict_acl(target)
                return target
            os.replace(temporary, target)
            _restrict_acl(target)
            return target
        finally:
            temporary.unlink(missing_ok=True)

    def restore_file(
        self,
        destination: str | Path,
        expected_digest: str,
        monitored_root: str | Path,
    ) -> Path:
        """Faqat etalon asosiy jildi ichiga, tasdiqlangan SHA-256 nusxasini atomik tiklaydi."""
        expected = _valid_digest(expected_digest)
        root = Path(os.path.abspath(os.fspath(monitored_root)))
        target = Path(os.path.abspath(os.fspath(destination)))
        if has_reparse_component(root) or not root.is_dir():
            raise PermissionError("Kuzatiladigan asosiy jild xavfsiz yoki mavjud emas")
        try:
            common = os.path.normcase(os.path.commonpath((str(root), str(target))))
        except ValueError as exc:
            raise ValueError("Tiklash manzili kuzatiladigan jilddan tashqarida") from exc
        if common != os.path.normcase(str(root)) or os.path.normcase(str(target)) == os.path.normcase(str(root)):
            raise ValueError("Tiklash manzili kuzatiladigan jild ichida bo'lishi kerak")
        if has_reparse_component(target.parent) or has_reparse_component(target):
            raise PermissionError("Tiklash manzili ramziy havola, ulanish jildi yoki maxsus yo'naltirilgan manzil orqali o'tadi")
        target.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(target.parent):
            raise PermissionError("Tiklash jildi yaratish vaqtida maxsus yo'naltirilgan manzil bilan almashtirildi")

        snapshot = self._snapshot_path(expected)
        if has_reparse_component(snapshot) or not snapshot.is_file():
            raise FileNotFoundError(f"SHA-256 uchun zaxira nusxasi topilmadi: {expected}")
        if _hash_file(snapshot) != expected:
            raise OSError("Zaxira nusxasi SHA-256 tekshiruvidan o'tmadi; tiklash rad etildi")

        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.fim-restore-", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "wb") as output:
                restored_digest = _copy_and_hash(snapshot, output)
                output.flush()
                os.fsync(output.fileno())
            if restored_digest != expected:
                raise OSError("Tiklash vaqtida zaxira nusxasi o'zgardi")
            if has_reparse_component(target.parent) or has_reparse_component(target):
                raise PermissionError("Tiklashdan oldin manzil maxsus yo'naltirilgan manzil bilan almashtirildi")
            os.replace(temporary, target)
            return target
        finally:
            temporary.unlink(missing_ok=True)


def _hash_file(path: Path) -> str:
    """Zaxira faylini xesh hisoblash modulining havolani kuzatmasdan ochish va fayl aynanligini tekshirish bilan tekshiradi."""
    return calculate_sha256(path)
