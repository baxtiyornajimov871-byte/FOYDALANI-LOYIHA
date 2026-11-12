"""Content-addressed zaxira nusxalari va foydalanuvchi tasdiqlaydigan tiklash."""
from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

from fim_app.config.settings import APP_DATA_DIR
from fim_app.core.hash_engine import has_reparse_component
from fim_app.security.baseline import _restrict_acl


def _valid_digest(value: str) -> str:
    digest = str(value or "").strip().lower()
    if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
        raise ValueError("Zaxira uchun SHA-256 qiymati noto'g'ri")
    return digest


def _copy_and_hash(source: Path, destination_stream, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            destination_stream.write(chunk)
            digest.update(chunk)
    return digest.hexdigest()


class BackupStore:
    """Fayllarni SHA-256 nomi bilan saqlaydi; tiklashdan oldin nusxani qayta tekshiradi."""

    def __init__(self, directory: str | Path | None = None) -> None:
        self.directory = Path(os.path.abspath(os.fspath(
            directory if directory is not None else APP_DATA_DIR / "backups"
        )))

    def _prepare_directory(self, directory: Path) -> None:
        if has_reparse_component(self.directory):
            raise PermissionError(f"Zaxira katalogi yoki ota yo'li reparse-point: {self.directory}")
        self.directory.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(self.directory):
            raise PermissionError(f"Zaxira katalogi reparse-point bo'lishi mumkin emas: {self.directory}")
        _restrict_acl(self.directory)
        if has_reparse_component(directory.parent):
            raise PermissionError(f"Zaxira katalogining ota yo'li reparse-point: {directory.parent}")
        directory.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(directory):
            raise PermissionError(f"Zaxira katalogi reparse-point bo'lishi mumkin emas: {directory}")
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
        """Manba faylning tekshirilgan mazmunini immutable, atomik nusxa sifatida saqlaydi."""
        expected = _valid_digest(expected_digest)
        source_path = Path(os.path.abspath(os.fspath(source)))
        if has_reparse_component(source_path) or not source_path.is_file():
            raise OSError(f"Zaxiralanadigan manba oddiy, xavfsiz fayl bo'lishi kerak: {source_path}")
        target = self._snapshot_path(expected)
        self._prepare_directory(target.parent)

        if target.exists():
            if has_reparse_component(target) or _hash_file(target) != expected:
                raise OSError(f"Mavjud zaxira nusxasi buzilgan; ustidan yozish rad etildi: {target}")
            return target

        before = source_path.stat()
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{expected}.", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "wb") as output:
                actual = _copy_and_hash(source_path, output)
                output.flush()
                os.fsync(output.fileno())
            after = source_path.stat()
            identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            if actual != expected or identity_before != identity_after or has_reparse_component(source_path):
                raise OSError(f"Manba zaxiralash vaqtida o'zgardi yoki xesh mos emas: {source_path}")
            _restrict_acl(temporary)
            if has_reparse_component(target.parent):
                raise PermissionError("Zaxira katalogi yozish vaqtida reparse-point bilan almashtirildi")
            if target.exists():
                if _hash_file(target) != expected:
                    raise OSError("Zaxira nusxasi bilan nomlangan SHA-256 mos kelmadi")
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
        """Faqat baseline root ichiga, tasdiqlangan SHA-256 nusxasini atomik tiklaydi."""
        expected = _valid_digest(expected_digest)
        root = Path(os.path.abspath(os.fspath(monitored_root)))
        target = Path(os.path.abspath(os.fspath(destination)))
        if has_reparse_component(root) or not root.is_dir():
            raise PermissionError("Kuzatiladigan root katalogi xavfsiz yoki mavjud emas")
        try:
            common = os.path.normcase(os.path.commonpath((str(root), str(target))))
        except ValueError as exc:
            raise ValueError("Tiklash manzili kuzatiladigan katalogdan tashqarida") from exc
        if common != os.path.normcase(str(root)) or os.path.normcase(str(target)) == os.path.normcase(str(root)):
            raise ValueError("Tiklash manzili kuzatiladigan katalog ichida bo'lishi kerak")
        if has_reparse_component(target.parent) or has_reparse_component(target):
            raise PermissionError("Tiklash manzili symlink/junction/reparse-point orqali o'tadi")
        target.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(target.parent):
            raise PermissionError("Tiklash katalogi yaratish vaqtida reparse-point bilan almashtirildi")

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
                raise PermissionError("Tiklashdan oldin manzil reparse-point bilan almashtirildi")
            os.replace(temporary, target)
            return target
        finally:
            temporary.unlink(missing_ok=True)


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
