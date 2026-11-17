"""SQLite saqlash qatlami; baseline imzosi DB tranzaksiyasi bilan atomik saqlanadi."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import struct
import tempfile
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from fim_app.security.baseline import BaselineIntegrity, _restrict_directory_acl, _restrict_acl
from fim_app.config.settings import DATABASE_PATH, EXCLUSIONS_PATH
from fim_app.core.exclusions import ExclusionPolicy
from fim_app.core.hash_engine import has_reparse_component, _open_file_descriptor


_EVENT_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
_EVENT_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"JSON obyektida takroriy kalit mavjud: {key}")
        result[key] = value
    return result


def _sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _copy_file_durable(source: Path, destination: Path) -> str:
    """Manbani o'zgarish poygasidan himoyalab nusxalaydi va SHA-256 qaytaradi."""
    source = Path(source)
    destination = Path(destination)
    digest = hashlib.sha256()
    created = False
    try:
        with source.open("rb") as input_stream:
            opened = os.fstat(input_stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
                raise PermissionError("Nusxalash manbasi bitta havolali oddiy fayl bo'lishi kerak.")
            with destination.open("xb") as output_stream:
                created = True
                while True:
                    chunk = input_stream.read(1024 * 1024)
                    if not chunk:
                        break
                    output_stream.write(chunk)
                    digest.update(chunk)
                current = os.fstat(input_stream.fileno())
                path_info = source.lstat()
                identity = (opened.st_dev, opened.st_ino)
                if (
                    (current.st_dev, current.st_ino) != identity
                    or (path_info.st_dev, path_info.st_ino) != identity
                    or current.st_size != opened.st_size
                    or current.st_mtime_ns != opened.st_mtime_ns
                    or current.st_ctime_ns != opened.st_ctime_ns
                ):
                    raise RuntimeError("Nusxalash davomida manba fayl o'zgardi.")
                output_stream.flush()
                os.fsync(output_stream.fileno())
        return digest.hexdigest()
    except Exception:
        if created:
            destination.unlink(missing_ok=True)
        raise


_BACKUP_ENCRYPTED_MAGIC = b"FIMENC1\x00"
_BACKUP_SALT_SIZE = 16
_BACKUP_NONCE_SIZE = 12
_BACKUP_TAG_SIZE = 16
_BACKUP_MAX_KEY_BLOB = 64 * 1024
_BACKUP_MAX_TOTAL_UNCOMPRESSED = 8 * 1024 * 1024 * 1024 + 4 * 1024 * 1024
_BACKUP_MAX_COMPRESSION_RATIO = 1000


def _validate_backup_zip_members(archive: zipfile.ZipFile) -> None:
    """ZIP ichidagi yo'llar, fayl turlari va ochiladigan hajmni tekshiradi."""
    infos = archive.infolist()
    names = [info.filename for info in infos]
    if len(names) != len(set(names)):
        raise ValueError("Zaxira ZIP arxivida takroriy fayl nomlari mavjud.")
    # Windows fayl tizimlari odatda registrni farqlamaydi. Arxivda
    # "Database/fim.db" va "database/fim.db" kabi nomlar bo'lsa,
    # turli platformalarda turlicha fayl tanlanishi mumkin.
    portable_names = [name.casefold() for name in names]
    if len(portable_names) != len(set(portable_names)):
        raise ValueError("Zaxira ZIP arxivida Windows uchun registr bo'yicha to'qnashadigan fayl nomlari mavjud.")
    total_size = 0
    reserved_device_names = {
        "con", "prn", "aux", "nul",
        *(f"com{number}" for number in range(1, 10)),
        *(f"lpt{number}" for number in range(1, 10)),
        "com¹", "com²", "com³", "lpt¹", "lpt²", "lpt³",
    }
    for info in infos:
        name = info.filename
        parts = name.split("/")
        invalid_component = any(
            part.endswith((" ", "."))
            or any(ord(character) < 32 or character in '<>:"|?*' for character in part)
            or part.split(".", 1)[0].casefold() in reserved_device_names
            for part in parts
        )
        if (
            not name
            or name.startswith(("/", "\\"))
            or "\\" in name
            or any(part in {"", ".", ".."} for part in parts)
            or invalid_component
            or info.is_dir()
        ):
            raise ValueError(f"Zaxira ZIP arxivida xavfsiz bo'lmagan fayl yo'li mavjud: {name!r}")
        mode = (info.external_attr >> 16) & 0xFFFF
        file_type = stat.S_IFMT(mode)
        if file_type not in (0, stat.S_IFREG):
            raise ValueError(f"Zaxira ZIP arxivida oddiy fayl bo'lmagan obyekt mavjud: {name!r}")
        if info.flag_bits & 0x1:
            raise ValueError("Ichki ZIP shifrlashi qo'llab-quvvatlanmaydi.")
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ValueError(f"Zaxira ZIP arxivida qo'llab-quvvatlanmaydigan siqish turi bor: {name!r}")
        if info.file_size < 0 or info.compress_size < 0:
            raise ValueError("Zaxira ZIP arxivida noto'g'ri fayl hajmi mavjud.")
        total_size += info.file_size
        if total_size > _BACKUP_MAX_TOTAL_UNCOMPRESSED:
            raise ValueError("Zaxira ZIP arxivining jami ochiladigan hajmi 8 GiB chegarasidan katta.")
        if info.file_size:
            if info.compress_size == 0 or info.file_size / info.compress_size > _BACKUP_MAX_COMPRESSION_RATIO:
                raise ValueError(f"Zaxira ZIP arxivida haddan tashqari siqilgan fayl aniqlandi: {name!r}")



def _derive_backup_key(key_material: bytes, salt: bytes) -> bytes:
    """DPAPI bilan saqlangan 256-bit kalitdan arxiv uchun alohida AES-256 kalit hosil qiladi."""
    if not isinstance(key_material, bytes) or len(key_material) != 32:
        raise ValueError("AES-256 uchun asosiy kalit aynan 32 bayt bo'lishi kerak.")
    if not isinstance(salt, bytes) or len(salt) != _BACKUP_SALT_SIZE:
        raise ValueError("AES-GCM salt uzunligi aynan 16 bayt bo'lishi kerak.")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"FOYDALANISH-LOYIHA FIM secure backup AES-256-GCM v1",
    ).derive(key_material)


def _encrypt_backup_file(
    source: Path, destination: Path, key_material: bytes, key_blob: bytes
) -> None:
    """ZIP arxivini AES-256-GCM bilan shifrlab, faqat tayyor faylni atomik e'lon qiladi."""
    source = Path(source)
    destination = Path(destination)
    if not isinstance(key_material, bytes) or len(key_material) != 32:
        raise ValueError("AES-256 uchun asosiy kalit aynan 32 baytli bytes bo'lishi kerak.")
    if not isinstance(key_blob, bytes) or not key_blob or len(key_blob) > _BACKUP_MAX_KEY_BLOB:
        raise ValueError("DPAPI kalit bloki bytes ko'rinishida va ruxsat etilgan hajmda bo'lishi kerak.")
    if has_reparse_component(source):
        raise PermissionError("Shifrlash manbasi reparse-point orqali yo'naltirilgan bo'lishi mumkin emas.")
    if source.resolve(strict=False) == destination.resolve(strict=False):
        raise ValueError("Shifrlash manbasi va natija fayli bir xil bo'lishi mumkin emas.")
    if source.exists() and destination.exists():
        try:
            if os.path.samefile(source, destination):
                raise ValueError("Shifrlash manbasi va natijasi bir xil faylga ishora qilmoqda.")
        except OSError:
            pass
    source_info = source.lstat()
    if not stat.S_ISREG(source_info.st_mode) or source_info.st_nlink != 1:
        raise ValueError("Shifrlash manbasi bitta havolali oddiy fayl bo'lishi kerak.")
    if source_info.st_size > 9 * 1024 * 1024 * 1024:
        raise ValueError("Shifrlanadigan zaxira arxivi 9 GiB xavfsizlik chegarasidan katta.")
    if has_reparse_component(destination.parent):
        raise PermissionError("Shifrlangan zaxira joylashadigan jild havola yoki maxsus yo'naltirilgan manzil bo'lishi mumkin emas.")

    salt = os.urandom(_BACKUP_SALT_SIZE)
    nonce = os.urandom(_BACKUP_NONCE_SIZE)
    header = (
        _BACKUP_ENCRYPTED_MAGIC + salt + nonce
        + struct.pack(">I", len(key_blob)) + key_blob
    )
    encryptor = Cipher(
        algorithms.AES(_derive_backup_key(key_material, salt)),
        modes.GCM(nonce),
    ).encryptor()
    encryptor.authenticate_additional_data(header)

    destination.parent.mkdir(parents=True, exist_ok=True)
    if has_reparse_component(destination.parent):
        raise PermissionError("Zaxira jildi yaratilgandan keyin havola yoki maxsus yo'naltirilgan manzilga aylandi.")
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".encrypting", dir=destination.parent
    )
    temporary = Path(temporary_name)
    published = False
    try:
        # Vaqtinchalik shifrlangan faylga ham himoyalangan ACL qo'llanadi.
        try:
            _restrict_acl(temporary)
        except Exception:
            os.close(fd)
            raise
        # FD avval kontekstga olinadi: manba ochilmay qolsa ham descriptor yopiladi.
        with os.fdopen(fd, "wb") as output_stream:
            with source.open("rb") as input_stream:
                opened_info = os.fstat(input_stream.fileno())
                if (
                    not stat.S_ISREG(opened_info.st_mode)
                    or opened_info.st_nlink != 1
                    or (opened_info.st_dev, opened_info.st_ino)
                    != (source_info.st_dev, source_info.st_ino)
                ):
                    raise PermissionError("Shifrlash manbasi tekshiruv va ochish oralig'ida almashtirildi.")
                output_stream.write(header)
                while True:
                    chunk = input_stream.read(1024 * 1024)
                    if not chunk:
                        break
                    encrypted = encryptor.update(chunk)
                    if encrypted:
                        output_stream.write(encrypted)
                final = encryptor.finalize()
                if final:
                    output_stream.write(final)
                current_info = os.fstat(input_stream.fileno())
                path_info = source.lstat()
                identity = (opened_info.st_dev, opened_info.st_ino)
                if (
                    (current_info.st_dev, current_info.st_ino) != identity
                    or (path_info.st_dev, path_info.st_ino) != identity
                    or current_info.st_size != opened_info.st_size
                    or current_info.st_mtime_ns != opened_info.st_mtime_ns
                    or current_info.st_ctime_ns != opened_info.st_ctime_ns
                ):
                    raise RuntimeError("Shifrlash davomida manba fayl o'zgardi; zaxira e'lon qilinmadi.")
                output_stream.write(encryptor.tag)
                output_stream.flush()
                os.fsync(output_stream.fileno())
        # Yakuniy nom faqat to'liq autentifikatsiya tegi yozilgach paydo bo'ladi.
        # Hard-link mavjud zaxirani ustidan yozmaydi va bir fayl tizimida atomik.
        os.link(temporary, destination)
        published = True
        try:
            _restrict_acl(destination)
        except Exception:
            destination.unlink(missing_ok=True)
            published = False
            raise
    finally:
        temporary.unlink(missing_ok=True)


def _materialize_backup_zip(source: Path, destination: Path) -> Path:
    """Yangi AES-GCM arxivini vaqtinchalik ZIPga ochadi; eski ZIP formatini ham o'qiydi."""
    source = Path(source)
    destination = Path(destination)
    if has_reparse_component(source):
        raise PermissionError("Zaxira manbasi reparse-point orqali yo'naltirilgan bo'lishi mumkin emas.")
    if has_reparse_component(destination.parent):
        raise PermissionError("Ochilgan zaxira joylashadigan katalog reparse-point bo'lishi mumkin emas.")
    source_info = source.lstat()
    if not stat.S_ISREG(source_info.st_mode) or source_info.st_nlink != 1:
        raise ValueError("Zaxira manbasi bitta havolali oddiy fayl bo'lishi kerak.")
    if source.resolve(strict=False) == destination.resolve(strict=False):
        raise ValueError("Zaxira manbasi va ochish manzili bir xil bo'lishi mumkin emas.")
    if source_info.st_size > 9 * 1024 * 1024 * 1024:
        raise ValueError("Zaxira arxivi 9 GiB xavfsizlik chegarasidan katta.")
    with source.open("rb") as stream:
        prefix = stream.read(len(_BACKUP_ENCRYPTED_MAGIC))
    if prefix != _BACKUP_ENCRYPTED_MAGIC:
        # Avvalgi versiyadagi shifrlanmagan ZIP arxivlari bilan moslik saqlanadi.
        if zipfile.is_zipfile(source):
            return source
        raise ValueError("Zaxira arxivi tanilmagan yoki shifrlangan sarlavhasi buzilgan.")

    with source.open("rb") as stream:
        magic = stream.read(len(_BACKUP_ENCRYPTED_MAGIC))
        salt = stream.read(_BACKUP_SALT_SIZE)
        nonce = stream.read(_BACKUP_NONCE_SIZE)
        raw_length = stream.read(4)
        if len(magic) != len(_BACKUP_ENCRYPTED_MAGIC) or len(salt) != _BACKUP_SALT_SIZE \
                or len(nonce) != _BACKUP_NONCE_SIZE or len(raw_length) != 4:
            raise ValueError("AES-GCM zaxira sarlavhasi to'liq emas.")
        key_blob_length = struct.unpack(">I", raw_length)[0]
        if not 1 <= key_blob_length <= _BACKUP_MAX_KEY_BLOB:
            raise ValueError("AES-GCM zaxira sarlavhasidagi DPAPI kalit bloki noto'g'ri.")
        key_blob = stream.read(key_blob_length)
        if len(key_blob) != key_blob_length:
            raise ValueError("AES-GCM zaxira sarlavhasidagi DPAPI kaliti kesilgan.")
        header = magic + salt + nonce + raw_length + key_blob
        ciphertext_start = stream.tell()
        total_size = source.stat().st_size
        ciphertext_size = total_size - ciphertext_start - _BACKUP_TAG_SIZE
        if ciphertext_size < 0:
            raise ValueError("AES-GCM zaxira arxivi hajmi noto'g'ri.")
        stream.seek(total_size - _BACKUP_TAG_SIZE)
        tag = stream.read(_BACKUP_TAG_SIZE)
        if len(tag) != _BACKUP_TAG_SIZE:
            raise ValueError("AES-GCM autentifikatsiya belgisi topilmadi.")

    # DPAPI bloki faqat shu Windows foydalanuvchisi tomonidan ochilishi mumkin.
    key_file = destination.with_name(destination.name + ".key.dpapi")
    key_file_created = False
    temporary_plaintext: Path | None = None
    try:
        with key_file.open("xb") as key_stream:
            key_file_created = True
            # Fayl bo'sh turganida ACL'ni cheklaymiz; DPAPI kalit bloki
            # himoyalanmagan standart meros ruxsatlari ostida yozilmasin.
            _restrict_acl(key_file)
            key_stream.write(key_blob)
            key_stream.flush()
            os.fsync(key_stream.fileno())
        key_material = BaselineIntegrity(key_file)._load_existing_key()
        decryptor = Cipher(
            algorithms.AES(_derive_backup_key(key_material, salt)),
            modes.GCM(nonce, tag),
        ).decryptor()
        decryptor.authenticate_additional_data(header)
        # Faqat ochiladigan faylning o'ziga ACL qo'llanadi; foydalanuvchining
        # tanlagan ota jildi ruxsatsiz o'zgartirilmaydi.

        # Autentifikatsiya finalize() bilan tasdiqlanmaguncha ochilgan ZIP
        # yakuniy nomda ko'rinmasin. Jarayon majburan to'xtasa, faqat ACL bilan
        # himoyalangan vaqtinchalik fayl qoladi va keyingi ishga tushishda uni
        # yakuniy zaxira deb adashtirib bo'lmaydi.
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.", suffix=".decrypting", dir=destination.parent
        )
        temporary_plaintext = Path(temporary_name)
        try:
            _restrict_acl(temporary_plaintext)
            with source.open("rb") as input_stream, os.fdopen(fd, "wb") as output_stream:
                opened_info = os.fstat(input_stream.fileno())
                if (
                    (opened_info.st_dev, opened_info.st_ino)
                    != (source_info.st_dev, source_info.st_ino)
                    or opened_info.st_size != source_info.st_size
                    or opened_info.st_mtime_ns != source_info.st_mtime_ns
                    # Windows st_ctime_ns is not a portable path/handle identity
                    # field: lstat() and fstat() may expose different semantics.
                ):
                    raise RuntimeError("Ochishdan oldin zaxira fayli almashtirilgan yoki o'zgartirilgan.")
                input_stream.seek(ciphertext_start)
                remaining = ciphertext_size
                while remaining:
                    chunk = input_stream.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError("AES-GCM shifrlangan ma'lumotlar kutilmaganda tugadi.")
                    remaining -= len(chunk)
                    plain = decryptor.update(chunk)
                    if plain:
                        output_stream.write(plain)
                final = decryptor.finalize()
                if final:
                    output_stream.write(final)
                current_info = os.fstat(input_stream.fileno())
                path_info = source.lstat()
                identity = (opened_info.st_dev, opened_info.st_ino)
                if (
                    (current_info.st_dev, current_info.st_ino) != identity
                    or (path_info.st_dev, path_info.st_ino) != identity
                    or current_info.st_size != opened_info.st_size
                    or current_info.st_mtime_ns != opened_info.st_mtime_ns
                    or current_info.st_ctime_ns != opened_info.st_ctime_ns
                ):
                    raise RuntimeError("AES-GCM ochish davomida zaxira fayli o'zgardi.")
                output_stream.flush()
                os.fsync(output_stream.fileno())
            if not zipfile.is_zipfile(temporary_plaintext):
                raise ValueError("AES-GCM arxivi ochildi, ammo ichidagi ZIP tuzilmasi yaroqsiz.")
            # AES-GCM butun bayt oqimini tasdiqlaydi; ZIP CRC va a'zolar
            # siyosati esa arxiv ichidagi mantiqiy tuzilmani alohida tekshiradi.
            with zipfile.ZipFile(temporary_plaintext, "r") as verified_zip:
                _validate_backup_zip_members(verified_zip)
                damaged_member = verified_zip.testzip()
                if damaged_member is not None:
                    raise ValueError(
                        f"Zaxira ZIP arxivida buzilgan CRC yoki ma'lumot topildi: {damaged_member}"
                    )
            _restrict_acl(temporary_plaintext)
            # Hard-link yakuniy nomni atomik va mavjud faylni ustidan yozmasdan
            # yaratadi. Manba va manzil bir jildda, demak bir fayl tizimida.
            os.link(temporary_plaintext, destination)
            try:
                _restrict_acl(destination)
            except Exception:
                destination.unlink(missing_ok=True)
                raise
            temporary_plaintext.unlink(missing_ok=True)
            temporary_plaintext = None
            return destination
        except Exception:
            # mkstemp FDsi fdopen orqali yopilgan; ochilishdan oldin xato bo'lsa
            # descriptorni ham yopishga harakat qilamiz.
            try:
                os.close(fd)
            except OSError:
                pass
            raise
    except InvalidTag as exc:
        raise PermissionError("AES-GCM autentifikatsiyasi tasdiqlanmadi; arxiv o'zgartirilgan yoki kalit mos emas.") from exc
    finally:
        if temporary_plaintext is not None:
            temporary_plaintext.unlink(missing_ok=True)
        if key_file_created:
            key_file.unlink(missing_ok=True)


class _ClosingSQLiteConnection(sqlite3.Connection):
    """Close SQLite handles after a context block; sqlite3's default __exit__ only commits."""

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


class Database:
    def __init__(self, database_path: str | Path = "data/fim.db",
                 integrity: BaselineIntegrity | None = None,
                 exclusions_path: str | Path | None = None) -> None:
        self.database_path = Path(os.path.abspath(os.path.expanduser(os.fspath(database_path))))
        self.integrity = integrity or BaselineIntegrity()
        if exclusions_path is not None:
            self.exclusions_path = Path(os.path.abspath(os.path.expanduser(os.fspath(exclusions_path))))
        elif self.database_path == Path(DATABASE_PATH).resolve():
            self.exclusions_path = Path(
                os.path.abspath(os.path.expanduser(os.fspath(EXCLUSIONS_PATH)))
            )
        else:
            self.exclusions_path = self.database_path.parent / "exclusions.json"
        protected_paths = (
            self.database_path.resolve(),
            self.integrity.key_path.resolve(),
            self.database_path.with_suffix(self.database_path.suffix + ".event.guard").resolve(),
            self.database_path.with_suffix(self.database_path.suffix + ".remote-audit.cursor").resolve(),
            self.database_path.with_suffix(self.database_path.suffix + ".remote-audit.device").resolve(),
            self.exclusions_path.resolve(),
        )
        if len(set(protected_paths)) != len(protected_paths):
            raise ValueError("Ma'lumotlar bazasi, DPAPI kaliti, jurnal guardi va istisno fayli alohida manzillarda bo'lishi kerak.")
        self._storage_acl_ready = os.name != "nt"
        self._acl_lock = threading.Lock()
        # Eski versiyadagi tashqi imzo faylini migratsiya uchun saqlab qolamiz.
        self.signature_path = self.database_path.with_suffix(self.database_path.suffix + ".baseline.sig")
        self._lock = threading.RLock()

    def _connect(self) -> sqlite3.Connection:
        # DB fayli yoki uning ota kataloglari link bo'lsa SQLite targetga ergashmasin.
        if has_reparse_component(self.database_path.parent):
            raise PermissionError("Ma'lumotlar bazasi jildi ramziy havola yoki maxsus yönaltirilgan manzil bölişi mumkin emas.")
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        protected_files = (
            self.database_path,
            Path(str(self.database_path) + "-wal"),
            Path(str(self.database_path) + "-shm"),
            Path(str(self.database_path) + "-journal"),
            self.integrity.key_path,
            self.exclusions_path,
            self.database_path.with_suffix(self.database_path.suffix + ".event.guard"),
            self.database_path.with_suffix(self.database_path.suffix + ".remote-audit.cursor"),
            self.database_path.with_suffix(self.database_path.suffix + ".remote-audit.device"),
            self.signature_path,
        )
        for protected_file in protected_files:
            if has_reparse_component(protected_file):
                raise PermissionError(
                    f"FIM himoyalangan saqlash fayli symlink/junction/reparse-point bo'lishi mumkin emas: {protected_file}"
                )
        if not self._storage_acl_ready:
            with self._acl_lock:
                if not self._storage_acl_ready:
                    self._secure_storage_acl()
                    self._storage_acl_ready = True
        connection = sqlite3.connect(
            self.database_path, timeout=15, factory=_ClosingSQLiteConnection
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 15000")
        connection.execute("PRAGMA trusted_schema = OFF")
        return connection

    @staticmethod
    def _records(connection: sqlite3.Connection) -> list[dict[str, Any]]:
        return [dict(row) for row in connection.execute(
            "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline ORDER BY path"
        ).fetchall()]

    def _secure_storage_acl(self) -> None:
        """Windows'da FIM ma'lumotlar katalogi va DB faylini foydalanuvchi/SYSTEM bilan cheklaydi."""
        if os.name != "nt":
            return
        if self.integrity.key_path.parent != self.database_path.parent:
            self.integrity.key_path.parent.mkdir(parents=True, exist_ok=True)
            _restrict_directory_acl(self.integrity.key_path.parent)
        _restrict_directory_acl(self.database_path.parent)
        protected_files = (
            self.database_path,
            Path(str(self.database_path) + "-wal"),
            Path(str(self.database_path) + "-shm"),
            Path(str(self.database_path) + "-journal"),
            self.integrity.key_path,
            self.exclusions_path,
            self.database_path.with_suffix(self.database_path.suffix + ".event.guard"),
            self.database_path.with_suffix(self.database_path.suffix + ".remote-audit.cursor"),
            self.remote_audit_device_path,
            self.signature_path,
        )
        for protected_file in protected_files:
            if protected_file.exists():
                _restrict_acl(protected_file)

    def initialize(self) -> None:
        database_was_present = self.database_path.is_file()
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS baseline (
                    path TEXT PRIMARY KEY, sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL DEFAULT 0, mtime_ns INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL,
                    path TEXT NOT NULL, old_sha256 TEXT, new_sha256 TEXT,
                    details TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    previous_hmac TEXT, event_hmac TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);
                CREATE INDEX IF NOT EXISTS idx_events_path ON events(path);
                CREATE TABLE IF NOT EXISTS security_metadata (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
            """)
            event_columns = {row["name"] for row in connection.execute("PRAGMA table_info(events)")}
            if "previous_hmac" not in event_columns:
                connection.execute("ALTER TABLE events ADD COLUMN previous_hmac TEXT")
            if "event_hmac" not in event_columns:
                connection.execute("ALTER TABLE events ADD COLUMN event_hmac TEXT")
            row = connection.execute(
                "SELECT value FROM security_metadata WHERE key='baseline_hmac'"
            ).fetchone()
            if row is None:
                records = self._records(connection)
                if database_was_present and not self.integrity.verify(records, self.signature_path):
                    # Mavjud eski DB uchun ham bo'sh baseline'ni avtomatik qayta imzolamaymiz.
                    self._secure_storage_acl()
                    return
                if not database_was_present:
                    self.integrity.ensure_key()
                signature = self.integrity.sign_value(records)
                connection.execute(
                    "INSERT INTO security_metadata(key,value) VALUES('baseline_hmac',?)",
                    (signature,),
                )
        self._secure_storage_acl()
        self._ensure_event_anchor()

    def _baseline_root(self, connection: sqlite3.Connection) -> str | None:
        row = connection.execute(
            "SELECT value FROM security_metadata WHERE key='baseline_root'"
        ).fetchone()
        return str(row["value"]) if row and row["value"] else None

    @staticmethod
    def _normalize_root(directory: str | Path) -> str:
        raw_root = Path(os.path.abspath(os.path.expanduser(os.fspath(directory))))
        if has_reparse_component(raw_root):
            raise ValueError("Etalonning asosiy jildi ramziy havola yoki Windows maxsus yönaltirilgan manzili bölişi mumkin emas")
        root = raw_root.resolve(strict=False)
        if not root.is_dir():
            raise ValueError("Etalonning asosiy jildi mavjud jild bölişi kerak")
        return os.path.normcase(str(root))

    @staticmethod
    def _normalize_baseline_path(path: str | Path, root: str | Path | None) -> str:
        # Root bilan bog'lanmagan eski/test bazalarida mavjud yo'l formatini saqlaymiz.
        if root is None:
            return str(path)
        raw_candidate = Path(os.path.expanduser(os.fspath(path)))
        normalized_root = Path(os.path.abspath(os.fspath(root)))
        # Nisbiy baseline yo'llari tanlangan root ichiga nisbatan talqin qilinadi;
        # processning joriy ish katalogiga nisbatan emas.
        candidate = Path(os.path.abspath(
            os.fspath(raw_candidate if raw_candidate.is_absolute() else normalized_root / raw_candidate)
        ))
        if has_reparse_component(candidate):
            raise ValueError(f"Etalon fayli ramziy havola yoki maxsus yönaltirilgan manzil içida joylaşgan: {candidate}")
        try:
            common = Path(os.path.commonpath((str(normalized_root), str(candidate))))
        except ValueError as exc:
            raise ValueError("Etalon fayli asosiy jilddan taşqarida") from exc
        if os.path.normcase(str(common)) != os.path.normcase(str(normalized_root)) or candidate == normalized_root:
            raise ValueError(f"Etalon fayli asosiy jild içida bölişi kerak: {candidate}")
        return os.path.normcase(str(candidate))

    def has_baseline_root(self) -> bool:
        """HMAC bilan bog‘langan kuzatuv jildi belgilanganini tekshiradi.

        Saqlash qatlamidagi xatolar False sifatida yashirilmaydi: chaqiruvchi
        ularni tekshiruv xatosi sifatida ko‘rsatishi va xavfsiz to‘xtashi kerak.
        """
        with self._connect() as connection:
            return bool(self._baseline_root(connection))

    def get_baseline_root(self) -> str | None:
        """Bitta SQLite snapshot ichida HMAC bilan tasdiqlangan etalon jildini qaytaradi."""
        try:
            with self._connect() as connection:
                connection.execute("BEGIN")
                signature = self._signature(connection)
                if not signature:
                    return None
                context = self._baseline_signature_context(connection)
                if not self.integrity.verify_value(
                    self._records(connection), signature, context=context
                ):
                    return None
                return self._baseline_root(connection)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            return None

    def verify_baseline_root(self, directory: str | Path) -> bool:
        try:
            with self._connect() as connection:
                stored = self._baseline_root(connection)
                return bool(stored) and stored == self._normalize_root(directory)
        except (OSError, sqlite3.Error, ValueError):
            return False

    def _baseline_exclusions(self, connection: sqlite3.Connection) -> tuple[str, ...] | None:
        row = connection.execute(
            "SELECT value FROM security_metadata WHERE key='baseline_exclusions'"
        ).fetchone()
        if not row:
            return None
        values = json.loads(str(row["value"]))
        if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
            raise ValueError("Etalon istisnolari metama'lumoti noto'g'ri.")
        return tuple(values)

    def _baseline_signature_context(self, connection: sqlite3.Connection) -> dict[str, Any] | None:
        context: dict[str, Any] = {}
        root = self._baseline_root(connection)
        if root:
            context["root"] = root
        exclusions = self._baseline_exclusions(connection)
        if exclusions is not None:
            context["exclusions"] = list(exclusions)
        return context or None

    def verify_baseline_exclusions(self, patterns: Iterable[str]) -> bool:
        """Etalon va istisno siyosatini bitta SQLite snapshot ichida tekshiradi."""
        expected = tuple(str(item) for item in patterns)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN")
                signature = self._signature(connection)
                if not signature:
                    return False
                context = self._baseline_signature_context(connection)
                if not self.integrity.verify_value(self._records(connection), signature, context=context):
                    return False
                stored = self._baseline_exclusions(connection)
                return stored == expected if stored is not None else not expected
        except (OSError, ValueError, TypeError, sqlite3.Error):
            return False

    def _signature(self, connection: sqlite3.Connection) -> str | None:
        row = connection.execute(
            "SELECT value FROM security_metadata WHERE key='baseline_hmac'"
        ).fetchone()
        return str(row["value"]) if row else None

    def has_baseline_signature(self) -> bool:
        """Etalon imzosi mavjudligini tekshiradi; bo‘sh, ammo imzolangan etalonni ham taniydi."""
        with self._connect() as connection:
            return self._signature(connection) is not None

    def verify_baseline_integrity(self) -> bool:
        try:
            with self._connect() as connection:
                connection.execute("BEGIN")
                signature = self._signature(connection)
                if not signature:
                    return False
                context = self._baseline_signature_context(connection)
                return self.integrity.verify_value(self._records(connection), signature, context=context)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            return False

    def count_baseline(self) -> int:
        """Etalon imzosini ayni SQLite snapshot ichida tekshirib, fayllar sonini qaytaradi."""
        with self._connect() as connection:
            connection.execute("BEGIN")
            signature = self._signature(connection)
            if not signature:
                raise PermissionError("Etalon imzosi mavjud emas; fayllar sonini işonçli aniqlab bölmaydi.")
            context = self._baseline_signature_context(connection)
            if not self.integrity.verify_value(self._records(connection), signature, context=context):
                raise PermissionError("Etalon yaxlitligi tasdiqlanmadi; fayllar soni körsatilmaydi.")
            row = connection.execute("SELECT COUNT(*) AS total FROM baseline").fetchone()
            return int(row["total"])

    def _require_trusted_baseline(self) -> None:
        if not self.verify_baseline_integrity():
            raise PermissionError(
                "Etalon baza imzosi notöğri yoki mavjud emas. "
                "Ma'lumotlarni avtomatik qayta imzolaş xavfsizlik sababli bloklandi."
            )

    @staticmethod
    def _validate_digest(sha256: str) -> str:
        if len(sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in sha256):
            raise ValueError("SHA-256 qiymati 64 ta ön oltilik sanoq belgidan iborat bölişi kerak")
        return sha256.lower()

    def _write_signature(self, connection: sqlite3.Connection) -> None:
        context = self._baseline_signature_context(connection)
        signature = self.integrity.sign_value(self._records(connection), context=context)
        connection.execute(
            """INSERT INTO security_metadata(key,value) VALUES('baseline_hmac',?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
            (signature,),
        )

    def replace_baseline(
        self, records: Iterable[Mapping[str, Any]], root: str | Path | None = None,
        exclusions: Iterable[str] | None = None,
        audit_event: Mapping[str, Any] | None = None,
    ) -> int:
        """Etalonni, ixtiyoriy audit hodisasi bilan bir SQLite tranzaksiyasida almashtiradi."""
        normalized = []
        prepared_event = None
        if audit_event is not None:
            event_type = str(audit_event.get("event_type") or "").strip()
            event_path = str(audit_event.get("path") or "")
            if not event_type or not event_path:
                raise ValueError("Audit hodisasi turi va manzili bo‘sh bo‘lmasligi kerak.")
            prepared_event = {
                "event_type": event_type,
                "path": event_path,
                "old_sha256": audit_event.get("old_sha256"),
                "new_sha256": audit_event.get("new_sha256"),
                "details": audit_event.get("details"),
            }
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if not self.verify_baseline_integrity():
                raise PermissionError("Etalon bazasi işonçli emas; almaştiriş taqiqlandi.")
            if prepared_event is not None and (
                not self._verify_event_guard()
                or not self._verify_event_integrity_connection(connection)
            ):
                raise PermissionError(
                    "Nazorat jurnali ishonchsiz; audit hodisasi bilan atomik etalon almashtirish bloklandi."
                )
            current_root = self._baseline_root(connection)
            effective_root = self._normalize_root(root) if root is not None else current_root
            for item in records:
                path = self._normalize_baseline_path(str(item["path"]), effective_root)
                digest = self._validate_digest(str(item["sha256"]))
                size = int(item.get("size", 0))
                mtime_ns = int(item.get("mtime_ns", 0))
                if size < 0 or mtime_ns < 0:
                    raise ValueError("Fayl hajmi va özgartirilgan vaqt qiymati manfiy bölişi mumkin emas")
                normalized.append((path, digest, size, mtime_ns))
            if root is not None:
                connection.execute(
                    "INSERT INTO security_metadata(key,value) VALUES('baseline_root',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (effective_root,),
                )
            if exclusions is not None:
                exclusions_payload = json.dumps(
                    [str(item) for item in exclusions], ensure_ascii=False,
                    separators=(",", ":"),
                )
                connection.execute(
                    "INSERT INTO security_metadata(key,value) VALUES('baseline_exclusions',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (exclusions_payload,),
                )
            connection.execute("DELETE FROM baseline")
            connection.executemany("""
                INSERT INTO baseline(path, sha256, size, mtime_ns)
                VALUES (?, ?, ?, ?)
            """, normalized)
            self._write_signature(connection)
            if prepared_event is not None:
                previous = connection.execute(
                    "SELECT event_hmac FROM events WHERE event_hmac IS NOT NULL ORDER BY id DESC LIMIT 1"
                ).fetchone()
                previous_hmac = str(previous["event_hmac"]) if previous else "GENESIS"
                created_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
                cursor = connection.execute(
                    """INSERT INTO events(event_type,path,old_sha256,new_sha256,details,previous_hmac,created_at)
                       VALUES (?,?,?,?,?,?,?)""",
                    (
                        prepared_event["event_type"], prepared_event["path"],
                        prepared_event["old_sha256"], prepared_event["new_sha256"],
                        prepared_event["details"], previous_hmac, created_at,
                    ),
                )
                event_id = int(cursor.lastrowid)
                row = connection.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
                signature = self.integrity.sign_payload(self._event_payload(dict(row)))
                connection.execute("UPDATE events SET event_hmac=? WHERE id=?", (signature, event_id))
                self._write_event_anchor(connection, event_id, signature)
        return len(normalized)

    def set_baseline(self, path: str, sha256: str, size: int = 0, mtime_ns: int = 0) -> None:
        digest = self._validate_digest(sha256)
        if size < 0 or mtime_ns < 0:
            raise ValueError("Fayl hajmi va özgartirilgan vaqt qiymati manfiy bölişi mumkin emas")
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if not self.verify_baseline_integrity():
                raise PermissionError("Etalon bazasi işonçli emas; özgartiriş taqiqlandi.")
            path = self._normalize_baseline_path(path, self._baseline_root(connection))
            connection.execute("""
                INSERT INTO baseline(path, sha256, size, mtime_ns, updated_at)
                VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256,
                size=excluded.size, mtime_ns=excluded.mtime_ns, updated_at=CURRENT_TIMESTAMP
            """, (path, digest, size, mtime_ns))
            self._write_signature(connection)

    def get_baseline_with_signature(
        self, path: str,
    ) -> tuple[dict[str, Any] | None, str]:
        """Bitta SQLite snapshot ichida fayl etalonini va uning HMAC imzosini qaytaradi."""
        with self._connect() as connection:
            connection.execute("BEGIN")
            signature = self._signature(connection)
            if not signature:
                raise PermissionError("Etalon HMAC imzosi mavjud emas.")
            context = self._baseline_signature_context(connection)
            if not self.integrity.verify_value(self._records(connection), signature, context=context):
                raise PermissionError("Etalon HMAC imzosi tekshiruvdan o‘tmadi.")
            root = self._baseline_root(connection)
            normalized_path = self._normalize_baseline_path(path, root)
            row = connection.execute(
                "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline WHERE path=?",
                (normalized_path,),
            ).fetchone()
            return (dict(row) if row else None), signature

    def get_baseline(self, path: str) -> dict[str, Any] | None:
        record, _signature = self.get_baseline_with_signature(path)
        return record

    def get_all_baseline(self) -> list[dict[str, Any]]:
        self._require_trusted_baseline()
        with self._connect() as connection:
            rows = [dict(row) for row in connection.execute(
                "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline ORDER BY path"
            ).fetchall()]
            return rows

    def get_trusted_baseline_snapshot(
        self, directory: str | Path, patterns: Iterable[str], *,
        include_signature: bool = False,
    ) -> list[dict[str, Any]] | tuple[list[dict[str, Any]], str]:
        """Etalon yozuvlari, root va istisnolarni bitta SQLite snapshot ichida tasdiqlaydi.

        include_signature=True bo‘lsa, tekshirilgan HMAC imzosi ham qaytariladi;
        undan keyingi audit tranzaksiyasida aynan shu etalon o‘zgarmaganini kafolatlash mumkin.
        """
        expected_root = self._normalize_root(directory)
        expected_exclusions = tuple(str(item) for item in patterns)
        with self._connect() as connection:
            connection.execute("BEGIN")
            signature = self._signature(connection)
            if not signature:
                raise PermissionError("Etalon HMAC imzosi mavjud emas.")
            context = self._baseline_signature_context(connection)
            if not self.integrity.verify_value(self._records(connection), signature, context=context):
                raise PermissionError("Etalon HMAC imzosi tekshiruvdan o‘tmadi.")
            stored_root = self._baseline_root(connection)
            if not stored_root or stored_root != expected_root:
                raise PermissionError("Tanlangan jild etalon bilan kriptografik bog‘lanmagan.")
            stored_exclusions = self._baseline_exclusions(connection)
            if stored_exclusions is None:
                if expected_exclusions:
                    raise PermissionError("Joriy istisno qoidalari etalon bilan mos emas.")
            elif stored_exclusions != expected_exclusions:
                raise PermissionError("Joriy istisno qoidalari etalon bilan mos emas.")
            rows = [dict(row) for row in connection.execute(
                "SELECT path, sha256, size, mtime_ns, updated_at FROM baseline ORDER BY path"
            ).fetchall()]
            return (rows, signature) if include_signature else rows

    def remove_baseline(self, path: str) -> None:
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if not self.verify_baseline_integrity():
                raise PermissionError("Etalon bazasi işonçli emas; özgartiriş taqiqlandi.")
            path = self._normalize_baseline_path(path, self._baseline_root(connection))
            connection.execute("DELETE FROM baseline WHERE path=?", (path,))
            self._write_signature(connection)

    @staticmethod
    def _event_payload(row: Mapping[str, Any]) -> dict[str, Any]:
        """HMACga uzatiladigan jurnal yozuvining turlari va maydonlarini tekshiradi."""
        event_id = row.get("id")
        event_type = row.get("event_type")
        path = row.get("path")
        created_at = row.get("created_at")
        previous_hmac = row.get("previous_hmac")
        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id < 1:
            raise ValueError("Jurnal yozuvining ID qiymati noto‘g‘ri.")
        if not isinstance(event_type, str) or not event_type.strip() or "\x00" in event_type or len(event_type) > 128:
            raise ValueError("Jurnal hodisasi turi noto‘g‘ri yoki juda uzun.")
        if not isinstance(path, str) or not path.strip() or "\x00" in path or len(path) > 32768:
            raise ValueError("Jurnal fayl manzili noto‘g‘ri yoki juda uzun.")
        if not isinstance(created_at, str) or not created_at.strip() or len(created_at) > 128:
            raise ValueError("Jurnal vaqt belgisi noto‘g‘ri.")
        if previous_hmac != "GENESIS" and (
            not isinstance(previous_hmac, str)
            or not _EVENT_SIGNATURE_RE.fullmatch(previous_hmac)
        ):
            raise ValueError("Jurnal zanjiridagi oldingi HMAC qiymati noto‘g‘ri.")
        payload: dict[str, Any] = {
            "id": event_id, "event_type": event_type, "path": path,
            "old_sha256": row.get("old_sha256"),
            "new_sha256": row.get("new_sha256"),
            "details": row.get("details"),
            "created_at": created_at,
            "previous_hmac": previous_hmac,
        }
        for key in ("old_sha256", "new_sha256"):
            digest = payload[key]
            if digest is not None and (
                not isinstance(digest, str) or not _EVENT_SHA256_RE.fullmatch(digest)
            ):
                raise ValueError(f"Jurnal yozuvidagi {key} SHA-256 qiymati noto‘g‘ri.")
        if payload["details"] is not None and (
            not isinstance(payload["details"], str) or len(payload["details"]) > 64 * 1024
        ):
            raise ValueError("Jurnal tafsiloti matn ko‘rinishida va 64 KiB dan kichik bo‘lishi kerak.")
        return payload

    def add_events(
        self, events: Iterable[Mapping[str, Any]], *,
        expected_baseline_signature: str | None = None,
    ) -> list[int]:
        """Hodisalarni atomik qo‘shadi; berilgan etalon imzosini shu tranzaksiyada qayta tasdiqlaydi."""
        prepared: list[dict[str, Any]] = []
        for item in events:
            if not isinstance(item, Mapping):
                raise TypeError("Jurnal hodisasi lug‘at ko‘rinishida bo‘lishi kerak.")
            event_type = item.get("event_type")
            path = item.get("path")
            if (
                not isinstance(event_type, str) or not event_type.strip()
                or "\x00" in event_type or len(event_type) > 128
            ):
                raise ValueError("Hodisa turi noto‘g‘ri yoki juda uzun.")
            if (
                not isinstance(path, str) or not path.strip()
                or "\x00" in path or len(path) > 32768
            ):
                raise ValueError("Hodisa fayl/jild manzili noto‘g‘ri yoki juda uzun.")
            event_type = event_type.strip()
            for digest_name in ("old_sha256", "new_sha256"):
                digest = item.get(digest_name)
                if digest is not None and (
                    not isinstance(digest, str) or not _EVENT_SHA256_RE.fullmatch(digest)
                ):
                    raise ValueError(f"{digest_name} SHA-256 qiymati noto‘g‘ri.")
            details = item.get("details")
            if details is not None and (
                not isinstance(details, str) or len(details) > 64 * 1024
            ):
                raise ValueError("Jurnal tafsiloti matn ko‘rinishida va 64 KiB dan kichik bo‘lishi kerak.")
            created_at = item.get("created_at")
            if created_at is not None and (
                not isinstance(created_at, str) or not created_at.strip() or len(created_at) > 128
            ):
                raise ValueError("Jurnal vaqt belgisi noto‘g‘ri.")
            prepared.append({
                "event_type": event_type,
                "path": path,
                "old_sha256": item.get("old_sha256"),
                "new_sha256": item.get("new_sha256"),
                "details": details,
                "created_at": created_at,
            })
        if not prepared:
            return []

        event_ids: list[int] = []
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if expected_baseline_signature is not None:
                current_baseline_signature = self._signature(connection)
                if current_baseline_signature != expected_baseline_signature:
                    raise PermissionError("Tekshiruvdan keyin etalon imzosi o‘zgardi; hodisalar yozilmadi.")
                if not current_baseline_signature or not self.integrity.verify_value(
                    self._records(connection), current_baseline_signature,
                    context=self._baseline_signature_context(connection),
                ):
                    raise PermissionError("Hodisalarni yozishdan oldin etalon HMAC imzosi qayta tasdiqlanmadi.")
            if not self._verify_event_guard() or not self._verify_event_integrity_connection(connection):
                raise PermissionError(
                    "Nazorat jurnali yoki uning alohida himoya belgisi buzilgan; yangi yozuvlar qo‘shish taqiqlandi."
                )
            previous = connection.execute(
                "SELECT event_hmac FROM events WHERE event_hmac IS NOT NULL ORDER BY id DESC LIMIT 1"
            ).fetchone()
            previous_hmac = str(previous["event_hmac"]) if previous else "GENESIS"
            last_signature = previous_hmac
            last_id = 0
            for item in prepared:
                created_at = item["created_at"] or datetime.now(timezone.utc).isoformat(timespec="microseconds")
                cursor = connection.execute(
                    """INSERT INTO events(event_type,path,old_sha256,new_sha256,details,previous_hmac,created_at)
                       VALUES (?,?,?,?,?,?,?)""",
                    (
                        item["event_type"], item["path"], item["old_sha256"],
                        item["new_sha256"], item["details"], previous_hmac, created_at,
                    ),
                )
                event_id = int(cursor.lastrowid)
                row = connection.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
                signature = self.integrity.sign_payload(self._event_payload(dict(row)))
                connection.execute("UPDATE events SET event_hmac=? WHERE id=?", (signature, event_id))
                event_ids.append(event_id)
                last_id, last_signature = event_id, signature
                previous_hmac = signature
            # Anchor va alohida guard faqat yakuniy yozuv uchun yangilanadi.
            self._write_event_anchor(connection, last_id, last_signature)
        return event_ids

    def add_event(self, event_type: str, path: str, old_sha256: str | None = None,
                  new_sha256: str | None = None, details: str | None = None) -> int:
        """Bitta hodisani umumiy atomik HMAC yozuv mexanizmi orqali qo‘shadi."""
        event_ids = self.add_events([{
            "event_type": event_type,
            "path": path,
            "old_sha256": old_sha256,
            "new_sha256": new_sha256,
            "details": details,
        }])
        return event_ids[0]

    @staticmethod
    def _anchor_payload(last_id: int, last_hmac: str) -> dict[str, Any]:
        return {"last_id": int(last_id), "last_hmac": str(last_hmac)}

    @property
    def _event_guard_path(self) -> Path:
        return self.database_path.with_suffix(self.database_path.suffix + ".event.guard")

    def _write_event_guard(self) -> None:
        """DB ichidagi anchor o'chirilishini aniqlash uchun alohida guard fayl yaratadi."""
        import json
        path = self._event_guard_path
        if path.exists():
            return
        payload = {"version": 1, "database": str(self.database_path.resolve())}
        guard = {**payload, "signature": self.integrity.sign_payload(payload)}
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
                stream.write(json.dumps(guard, sort_keys=True, separators=(",", ":")))
                stream.flush()
                os.fsync(stream.fileno())
            # Himoyani atomik e'lon qilishdan oldin vaqtinchalik faylga qo'llaymiz.
            _restrict_acl(temporary)
            os.replace(temporary, path)
            # Guard DB bilan bir katalogda turgani uchun ACL alohida cheklanadi.
            _restrict_acl(path)
        finally:
            temporary.unlink(missing_ok=True)

    def _verify_event_guard(self) -> bool:
        import json
        try:
            path = self._event_guard_path
            if has_reparse_component(path):
                return False
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
            descriptor = _open_file_descriptor(path, flags)
            try:
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= 64 * 1024:
                    return False
                with os.fdopen(descriptor, "rb", closefd=False) as stream:
                    raw = stream.read(64 * 1024 + 1)
                if len(raw) != info.st_size or len(raw) > 64 * 1024:
                    return False
                if has_reparse_component(path):
                    return False
                current = path.stat()
                if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != (
                    info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns
                ):
                    return False
            finally:
                os.close(descriptor)
            guard = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_unique_json_object,
            )
            if not isinstance(guard, dict) or set(guard) != {"version", "database", "signature"}:
                return False
            if isinstance(guard["version"], bool) or guard["version"] != 1:
                return False
            if not isinstance(guard["database"], str) or not isinstance(guard["signature"], str):
                return False
            payload = {"version": guard["version"], "database": guard["database"]}
            expected = {"version": 1, "database": str(self.database_path.resolve())}
            return payload == expected and self.integrity.verify_payload(payload, guard["signature"])
        except (OSError, ValueError, KeyError, TypeError):
            return False

    def _write_event_anchor(self, connection: sqlite3.Connection, last_id: int, last_hmac: str) -> None:
        payload = self._anchor_payload(last_id, last_hmac)
        anchor = {**payload, "signature": self.integrity.sign_payload(payload)}
        import json
        connection.execute(
            "INSERT INTO security_metadata(key,value) VALUES('event_anchor',?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (json.dumps(anchor, sort_keys=True, separators=(",", ":")),),
        )
        connection.execute(
            "INSERT INTO security_metadata(key,value) VALUES('event_anchor_initialized','1') "
            "ON CONFLICT(key) DO UPDATE SET value='1'"
        )
        self._write_event_guard()

    def _verify_event_integrity_connection(self, connection: sqlite3.Connection) -> bool:
        """Jurnalni xotiraga to'liq yuklamasdan, oqim bo'yicha tekshiradi."""
        import json
        cursor = connection.execute("SELECT * FROM events ORDER BY id ASC")
        previous = "GENESIS"
        saw_signed_event = False
        last_signed = "GENESIS"
        current_last_id = 0
        previous_id = 0

        def signed_rows():
            nonlocal previous, saw_signed_event, last_signed, current_last_id, previous_id
            while True:
                batch = cursor.fetchmany(512)
                if not batch:
                    break
                for raw in batch:
                    row = dict(raw)
                    event_id = row.get("id")
                    if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id <= previous_id:
                        raise ValueError("Jurnal yozuvlari ID tartibi noto‘g‘ri.")
                    previous_id = event_id
                    current_last_id = event_id
                    signature = row.get("event_hmac")
                    if signature is None:
                        if saw_signed_event:
                            raise ValueError("Imzolangan nazorat jurnalida imzosiz uziliş mavjud")
                        continue
                    if not isinstance(signature, str) or not _EVENT_SIGNATURE_RE.fullmatch(signature):
                        raise ValueError("Nazorat jurnalidagi HMAC imzosi noto‘g‘ri formatda.")
                    if row.get("previous_hmac") != previous:
                        raise ValueError("Nazorat jurnalidagi HMAC zanjiri bo‘g‘lanishi noto‘g‘ri")
                    previous = signature
                    last_signed = previous
                    saw_signed_event = True
                    yield self._event_payload(row), previous

        try:
            if not self.integrity.verify_payloads(signed_rows()):
                return False
        except (ValueError, KeyError, TypeError):
            return False
        initialized = connection.execute(
            "SELECT value FROM security_metadata WHERE key='event_anchor_initialized'"
        ).fetchone()
        if not initialized or initialized["value"] != "1":
            return False
        anchor_row = connection.execute(
            "SELECT value FROM security_metadata WHERE key='event_anchor'"
        ).fetchone()
        if not anchor_row:
            return False
        try:
            anchor_text = anchor_row["value"]
            if not isinstance(anchor_text, str) or len(anchor_text) > 4096:
                return False
            anchor = json.loads(
                anchor_text, object_pairs_hook=_unique_json_object,
            )
            if not isinstance(anchor, dict) or set(anchor) != {"last_id", "last_hmac", "signature"}:
                return False
            last_id, last_hmac, signature = (
                anchor["last_id"], anchor["last_hmac"], anchor["signature"]
            )
            if isinstance(last_id, bool) or not isinstance(last_id, int) or last_id < 0:
                return False
            if not isinstance(last_hmac, str) or (
                last_hmac != "GENESIS" and not _EVENT_SIGNATURE_RE.fullmatch(last_hmac)
            ):
                return False
            if not isinstance(signature, str):
                return False
            payload = self._anchor_payload(last_id, last_hmac)
            if not self.integrity.verify_payload(payload, signature):
                return False
        except (ValueError, KeyError, TypeError):
            return False
        return payload["last_id"] == current_last_id and payload["last_hmac"] == last_signed

    def _ensure_event_anchor(self) -> None:
        """DB anchor bilan alohida guard faylini bog'laydi; guard bo'lsa anchor qayta yaratilmaydi."""
        import json
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            initialized = connection.execute(
                "SELECT 1 FROM security_metadata WHERE key='event_anchor_initialized'"
            ).fetchone()
            existing_anchor = connection.execute(
                "SELECT 1 FROM security_metadata WHERE key='event_anchor'"
            ).fetchone()
            if self._event_guard_path.exists():
                # Guard bor, lekin DB anchor/marker yo'qolgan bo'lsa, qayta yaratish taqiqlanadi.
                if not self._verify_event_guard() or not initialized or not existing_anchor:
                    return
                return
            if initialized and existing_anchor:
                # Avvaldan mavjud DB anchor uchun yo'qolgan tashqi guardni qayta
                # yaratish taqiqlanadi: bu jurnal tarixini orqaga qaytarish
                # urinishini yashirib yuborishi mumkin. Tekshiruv keyin fail-closed bo'ladi.
                return
            cursor = connection.execute("SELECT * FROM events ORDER BY id ASC")
            previous = "GENESIS"
            last_signed = "GENESIS"
            saw_signed = False
            last_id = 0
            previous_id = 0

            def signed_rows():
                nonlocal previous, last_signed, saw_signed, last_id, previous_id
                while True:
                    batch = cursor.fetchmany(512)
                    if not batch:
                        break
                    for raw in batch:
                        row = dict(raw)
                        event_id = row.get("id")
                        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id <= previous_id:
                            raise ValueError("Jurnal yozuvlari ID tartibi noto‘g‘ri.")
                        previous_id = event_id
                        last_id = event_id
                        signature = row.get("event_hmac")
                        if signature is None:
                            if saw_signed:
                                raise ValueError("Imzolangan nazorat jurnalida imzosiz uziliş mavjud")
                            continue
                        if not isinstance(signature, str) or not _EVENT_SIGNATURE_RE.fullmatch(signature):
                            raise ValueError("Nazorat jurnalidagi HMAC imzosi noto‘g‘ri formatda.")
                        if row.get("previous_hmac") != previous:
                            raise ValueError("Nazorat jurnalidagi HMAC zanjiri bo‘g‘lanishi noto‘g‘ri")
                        previous = signature
                        last_signed = previous
                        saw_signed = True
                        yield self._event_payload(row), previous

            try:
                trusted = self.integrity.verify_payloads(signed_rows())
            except (ValueError, KeyError, TypeError):
                return
            if not trusted:
                return
            self._write_event_anchor(connection, last_id, last_signed)

    def verify_event_integrity(self) -> bool:
        try:
            if not self._verify_event_guard():
                return False
            with self._connect() as connection:
                connection.execute("BEGIN")
                return self._verify_event_integrity_connection(connection)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            return False

    def iter_events(self, limit: int | None = None, batch_size: int = 512):
        """Jurnalni yaxlitligini tekshirgach, kichik partiyalarda o'qiydi."""
        if limit is not None and limit < 1:
            raise ValueError("Körsatiş çegarasi kamida 1 bölişi kerak")
        if batch_size < 1:
            raise ValueError("Öqiş bölagi hajmi kamida 1 bölişi kerak")
        with self._connect() as connection:
            # Bir xil SQLite read snapshot ichida tekshiruv va o'qish bajariladi.
            connection.execute("BEGIN")
            if not self._verify_event_guard() or not self._verify_event_integrity_connection(connection):
                raise PermissionError("Nazorat jurnalining HMAC zanjiri buzilgan. Jurnalni körsatiş taqiqlandi.")
            sql = "SELECT * FROM events ORDER BY id DESC"
            params: tuple[Any, ...] = ()
            if limit is not None:
                sql += " LIMIT ?"
                params = (limit,)
            cursor = connection.execute(sql, params)
            while True:
                batch = cursor.fetchmany(batch_size)
                if not batch:
                    break
                for raw in batch:
                    row = dict(raw)
                    row["integrity_status"] = "HMAC bilan tasdiqlangan" if row.get("event_hmac") else "Eski yozuv — imzosiz"
                    yield row

    @property
    def remote_audit_cursor_path(self) -> Path:
        return self.database_path.with_suffix(self.database_path.suffix + ".remote-audit.cursor")

    @property
    def remote_audit_device_path(self) -> Path:
        return self.database_path.with_suffix(self.database_path.suffix + ".remote-audit.device")

    def get_event_hmac(self, event_id: int) -> str | None:
        """Bitta event ID uchun HMAC qiymatini qaytaradi; to'liq tekshiruv uzatishdan oldin bajariladi."""
        if event_id < 1:
            return None
        with self._connect() as connection:
            row = connection.execute(
                "SELECT event_hmac FROM events WHERE id=?",
                (int(event_id),),
            ).fetchone()
            return str(row["event_hmac"] or "") if row else None

    def get_event_head(self) -> tuple[int, str]:
        """Oxirgi event ID/HMAC juftligini kichik so'rov bilan qaytaradi."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT id, event_hmac FROM events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return (int(row["id"]), str(row["event_hmac"] or "")) if row else (0, "GENESIS")

    def iter_events_after(self, event_id: int, *, limit: int = 50) -> list[dict[str, Any]]:
        """Remote uzatish uchun jurnal yaxlitligini tekshirib, keyingi kichik partiyani qaytaradi."""
        if event_id < 0 or not 1 <= limit <= 100:
            raise ValueError("Remote audit cursor yoki partiya hajmi yaroqsiz")
        with self._connect() as connection:
            connection.execute("BEGIN")
            if not self._verify_event_guard() or not self._verify_event_integrity_connection(connection):
                raise PermissionError("Remote auditdan oldin mahalliy jurnal yaxlitligi tasdiqlanmadi")
            rows = connection.execute(
                "SELECT * FROM events WHERE id>? ORDER BY id ASC LIMIT ?",
                (int(event_id), int(limit)),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_display_counts(self) -> tuple[int, int]:
        """UI son ko‘rsatkichlari uchun tezkor COUNT; bu metod yaxlitlikni tasdiqlamaydi.

        Xavfsizlik qarori yoki "Ishonchli" holatini belgilash uchun ishlatmang.
        Chaqiruvchi baseline/jurnal imzolarini alohida tekshirgan bo‘lishi kerak.
        """
        with self._connect() as connection:
            row = connection.execute(
                "SELECT (SELECT COUNT(*) FROM baseline) AS baseline_count, "
                "(SELECT COUNT(*) FROM events) AS event_count"
            ).fetchone()
            return int(row["baseline_count"]), int(row["event_count"])

    def count_events(self) -> int:
        """Jurnal yaxlitligini tekshirib, hodisalar sonini xotiraga yuklamasdan qaytaradi."""
        with self._connect() as connection:
            connection.execute("BEGIN")
            if not self._verify_event_guard() or not self._verify_event_integrity_connection(connection):
                raise PermissionError("Nazorat jurnali yaxlitligi tasdiqlanmadi.")
            row = connection.execute("SELECT COUNT(*) AS total FROM events").fetchone()
            return int(row["total"])

    def get_events(self, limit: int = 500) -> list[dict[str, Any]]:
        return list(self.iter_events(limit=limit))

    def get_events_page(
        self, limit: int = 500, offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Jurnalni bir snapshotda tekshiradi va sahifalangan hodisalar bilan jami sonni qaytaradi."""
        if limit < 1 or offset < 0:
            raise ValueError("Jurnal sahifasi uchun limit musbat, offset esa manfiy bo‘lmasligi kerak.")
        with self._connect() as connection:
            connection.execute("BEGIN")
            if not self._verify_event_guard() or not self._verify_event_integrity_connection(connection):
                raise PermissionError("Nazorat jurnalining HMAC zanjiri yoki himoya belgisi tasdiqlanmadi.")
            total_row = connection.execute("SELECT COUNT(*) AS total FROM events").fetchone()
            total = int(total_row["total"])
            rows = [dict(row) for row in connection.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ? OFFSET ?",
                (int(limit), int(offset)),
            ).fetchall()]
            for row in rows:
                row["integrity_status"] = (
                    "HMAC bilan tasdiqlangan" if row.get("event_hmac")
                    else "Eski yozuv — imzosiz"
                )
            return rows, total



    def get_verified_event(self, event_id: int) -> dict[str, Any] | None:
        """Bitta hodisani butun HMAC zanjiri va guard tekshiruvidan keyin qaytaradi."""
        if event_id < 1:
            return None
        with self._connect() as connection:
            connection.execute("BEGIN")
            if not self._verify_event_guard() or not self._verify_event_integrity_connection(connection):
                raise PermissionError("Nazorat jurnalining yaxlitligi tasdiqlanmadi; hodisa olinmadi.")
            raw = connection.execute(
                "SELECT * FROM events WHERE id=?", (int(event_id),)
            ).fetchone()
            if raw is None:
                return None
            row = dict(raw)
            row["integrity_status"] = (
                "HMAC bilan tasdiqlangan" if row.get("event_hmac")
                else "Eski yozuv — imzosiz"
            )
            return row


    def export_secure_backup(self, destination: str | Path) -> Path:
        """Ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisini imzolangan arxivga saqlaydi."""
        if os.name != "nt":
            raise OSError("Himoyalangan zaxira arxivi Windows DPAPI bilan işlaydigan tizimda yaratiladi.")
        target = Path(os.path.abspath(os.path.expanduser(os.fspath(destination))))
        if target.exists() and target.is_dir():
            raise IsADirectoryError(f"Zaxira manzili jild bölişi mumkin emas: {target}")
        if has_reparse_component(target) or has_reparse_component(target.parent):
            raise PermissionError("Zaxira manzili ramziy havola yoki maxsus yönaltirilgan jild orqali ötmasligi kerak.")
        protected_files = (self.database_path, self.integrity.key_path, self._event_guard_path, self.remote_audit_cursor_path, self.remote_audit_device_path, self.exclusions_path)
        normalized_target = os.path.normcase(os.path.abspath(str(target)))
        for protected in protected_files:
            normalized_protected = os.path.normcase(os.path.abspath(str(protected)))
            if normalized_target == normalized_protected:
                raise ValueError("Zaxira arxivini dastur ma'lumotlari fayli ustiga yozib bölmaydi.")
            if target.exists() and protected.exists():
                try:
                    if os.path.samefile(target, protected):
                        raise ValueError("Zaxira arxivini himoyalangan dastur faylining qattiq havolasi ustiga yozib bölmaydi.")
                except OSError:
                    pass
        if not self.verify_baseline_integrity():
            raise PermissionError("Etalon yaxlitligi tasdiqlanmadi; zaxira yaratiş rad etildi.")
        if not self.verify_event_integrity():
            raise PermissionError("Nazorat jurnali yaxlitligi tasdiqlanmadi; zaxira yaratiş rad etildi.")
        if has_reparse_component(self.integrity.key_path) or not self.integrity.key_path.is_file():
            raise PermissionError("DPAPI kalit fayli topilmadi yoki xavfsiz manzilda emas.")
        # Kalitni ochib ko'rish uning joriy Windows foydalanuvchisida ishlashini tekshiradi.
        key_material = self.integrity._load_existing_key()
        key_blob = self.integrity.key_path.read_bytes()
        if has_reparse_component(self._event_guard_path) or not self._event_guard_path.is_file():
            raise PermissionError("Nazorat jurnalining alohida himoya belgisi topilmadi.")
        exclusion_policy = ExclusionPolicy(self.exclusions_path, integrity=self.integrity)
        exclusion_patterns = exclusion_policy.load()
        if not self.verify_baseline_exclusions(exclusion_patterns):
            raise PermissionError("Zaxira paytida istisno siyosati etalon bilan mos emas.")

        target.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(target.parent):
            raise PermissionError("Zaxira saqlanadigan jild maxsus yönaltirilgan manzilga almaştirildi.")

        with tempfile.TemporaryDirectory(prefix=".fim-secure-backup-", dir=target.parent) as work_name:
            work = Path(work_name)
            _restrict_directory_acl(work)
            snapshot_db = work / "fim.db"
            snapshot_key = work / "security.key.dpapi"
            snapshot_guard = work / "fim.db.event.guard"
            snapshot_exclusions = work / "exclusions.json"

            # SQLite online backup WAL ichidagi tasdiqlangan tranzaksiyalarni ham oladi.
            source = self._connect()
            backup = sqlite3.connect(snapshot_db)
            try:
                source.backup(backup)
                check = backup.execute("PRAGMA integrity_check").fetchone()
                if not check or str(check[0]).lower() != "ok":
                    raise sqlite3.DatabaseError("Zaxira ma'lumotlar bazasi SQLite yaxlitlik tekşiruvidan ötmadi.")
                if snapshot_db.stat().st_size > 8 * 1024 * 1024 * 1024:
                    raise ValueError("Ma'lumotlar bazasi 8 GiB xavfsizlik chegarasidan katta; zaxira yaratilmadi.")
            finally:
                backup.close()
                source.close()

            _restrict_acl(snapshot_db)
            ExclusionPolicy(snapshot_exclusions, integrity=self.integrity).save(exclusion_patterns)
            snapshot_database = Database(
                snapshot_db, integrity=self.integrity, exclusions_path=snapshot_exclusions
            )
            snapshot_database._write_event_guard()
            if not snapshot_database.verify_baseline_integrity():
                raise PermissionError("Zaxira nusxasidagi etalon imzosi tasdiqlanmadi.")
            if not snapshot_database.verify_event_integrity():
                raise PermissionError("Zaxira nusxasidagi nazorat jurnali tasdiqlanmadi.")
            if not snapshot_database.verify_baseline_exclusions(exclusion_patterns):
                raise PermissionError("Zaxira nusxasidagi istisno siyosati etalon bilan mos emas.")

            shutil.copyfile(self.integrity.key_path, snapshot_key)
            shutil.copyfile(self._event_guard_path, snapshot_guard)
            _restrict_acl(snapshot_key)
            _restrict_acl(snapshot_guard)
            if snapshot_key.read_bytes() != key_blob:
                raise PermissionError("Zaxira vaqtida DPAPI kalit fayli özgardi; arxiv yaratiş bekor qilindi.")
            if BaselineIntegrity(snapshot_key)._load_existing_key() != key_material:
                raise PermissionError("Zaxiradagi DPAPI kaliti asl kalit bilan mos kelmadi.")
            if (
                not self.verify_baseline_integrity()
                or not self.verify_event_integrity()
                or not self.verify_baseline_exclusions(exclusion_patterns)
                or ExclusionPolicy(self.exclusions_path, integrity=self.integrity).load() != exclusion_patterns
            ):
                raise PermissionError("Zaxira tayyorlanayotgan vaqtda manba yaxlitligi yoki istisno siyosati özgardi.")

            entries = {
                "database/fim.db": snapshot_db,
                "security/security.key.dpapi": snapshot_key,
                "integrity/fim.db.event.guard": snapshot_guard,
                "settings/exclusions.json": snapshot_exclusions,
            }
            file_hashes = {
                archive_name: _sha256_file(file_path)
                for archive_name, file_path in entries.items()
            }
            payload = {
                "format": "FIM-SECURE-BACKUP",
                "version": 2,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "original_database_path": str(self.database_path.resolve()),
                "original_key_path": str(self.integrity.key_path.resolve()),
                "key_protection": "Windows DPAPI — joriy foydalanuvçi",
                "files": file_hashes,
            }
            manifest = {
                "payload": payload,
                "signature": self.integrity.sign_payload(payload),
            }
            if self.integrity._load_existing_key() != key_material:
                raise PermissionError("Zaxira imzolanayotgan vaqtda DPAPI kaliti almaştirildi.")
            if not self.integrity.verify_payload(payload, manifest["signature"]):
                raise PermissionError("Zaxira tavsifining HMAC imzosi tasdiqlanmadi.")

            fd, temporary_name = tempfile.mkstemp(
                prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
            )
            os.close(fd)
            temporary_archive = Path(temporary_name)
            _restrict_acl(temporary_archive)
            try:
                with zipfile.ZipFile(
                    temporary_archive, "w",
                    compression=zipfile.ZIP_DEFLATED,
                    compresslevel=6,
                ) as archive:
                    for archive_name, file_path in entries.items():
                        archive.write(file_path, arcname=archive_name)
                    archive.writestr(
                        "manifest.json",
                        json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2),
                    )

                # Arxivni yakuniy manzilga o'tkazishdan oldin imzo va har bir fayl xeshini qayta tekshiramiz.
                with zipfile.ZipFile(temporary_archive, "r") as archive:
                    loaded = json.loads(archive.read("manifest.json").decode("utf-8"))
                    loaded_payload = loaded["payload"]
                    if not self.integrity.verify_payload(loaded_payload, str(loaded["signature"])):
                        raise PermissionError("Zaxira arxivining manifest imzosi notöğri.")
                    for archive_name, expected_hash in loaded_payload["files"].items():
                        digest = hashlib.sha256()
                        with archive.open(archive_name, "r") as stream:
                            while True:
                                chunk = stream.read(1024 * 1024)
                                if not chunk:
                                    break
                                digest.update(chunk)
                        if digest.hexdigest() != expected_hash:
                            raise OSError(f"Zaxira arxivida fayl xeşi mos emas: {archive_name}")

                encrypted_fd, encrypted_name = tempfile.mkstemp(
                    prefix=f".{target.name}.", suffix=".enc.tmp", dir=target.parent
                )
                os.close(encrypted_fd)
                encrypted_archive = Path(encrypted_name)
                # mkstemp() band qilgan nomni bo'shatamiz: shifrlash funksiyasi
                # yakuniy vaqtinchalik natijani hard-link orqali faqat mavjud
                # bo'lmagan nomga atomik e'lon qiladi. Mavjud faylni o'chirib
                # yuborish yoki ustidan yozish xavfi tug'ilmasligi uchun bu
                # faqat biz yaratgan bo'sh placeholder fayliga qo'llanadi.
                encrypted_archive.unlink()
                try:
                    _encrypt_backup_file(temporary_archive, encrypted_archive, key_material, key_blob)
                    _restrict_acl(encrypted_archive)
                    os.replace(encrypted_archive, target)
                    return target
                finally:
                    encrypted_archive.unlink(missing_ok=True)
            finally:
                temporary_archive.unlink(missing_ok=True)


    def verify_secure_backup_bundle(self, source: str | Path) -> dict[str, Any]:
        """Tashqi zaxira arxivining imzosi, tarkibi, DPAPI kaliti va ichki bazasini tekshiradi."""
        if os.name != "nt":
            raise OSError("Himoyalangan zaxirani tekşiriş Windows DPAPI bilan işlaydigan tizimda bajariladi.")
        archive_path = Path(os.path.abspath(os.path.expanduser(os.fspath(source))))
        if has_reparse_component(archive_path) or not archive_path.is_file():
            raise PermissionError("Zaxira arxivi mavjud emas yoki xavfsiz manzilda emas.")
        before = archive_path.stat()
        legacy_entries = {
            "database/fim.db",
            "security/security.key.dpapi",
            "integrity/fim.db.event.guard",
            "manifest.json",
        }
        current_entries = legacy_entries | {"settings/exclusions.json"}

        # Kalitni arxivning o'zidan olamiz: joriy kalit yo'qolgan bo'lsa ham,
        # ayni Windows foydalanuvchisi DPAPI nusxasini tekshira oladi.
        with tempfile.TemporaryDirectory(prefix=".fim-verify-backup-") as work_name:
            work = Path(work_name)
            _restrict_directory_acl(work)
            snapshot_db = work / "fim.db"
            snapshot_key = work / "security.key.dpapi"
            snapshot_exclusions = work / "exclusions.json"
            plain_archive = work / "verified-backup.zip"
            archive_to_read = _materialize_backup_zip(archive_path, plain_archive)

            with zipfile.ZipFile(archive_to_read, "r") as archive:
                _validate_backup_zip_members(archive)
                names = archive.namelist()
                if set(names) not in (legacy_entries, current_entries):
                    raise ValueError("Zaxira arxivi tarkibi kutilgan tuzilişga mos emas.")
                manifest_info = archive.getinfo("manifest.json")
                key_info = archive.getinfo("security/security.key.dpapi")
                guard_info = archive.getinfo("integrity/fim.db.event.guard")
                database_info = archive.getinfo("database/fim.db")
                if database_info.file_size > 8 * 1024 * 1024 * 1024:
                    raise ValueError("Zaxira ma'lumotlar bazasi 8 GiB xavfsizlik chegarasidan katta.")
                if manifest_info.file_size > 1024 * 1024:
                    raise ValueError("Zaxira arxivi tavsifi ruxsat etilgan hajmdan katta.")
                if key_info.file_size > 64 * 1024 or guard_info.file_size > 1024 * 1024:
                    raise ValueError("Zaxira arxivining kalit yoki jurnal himoya fayli hajmi me'yordan katta.")
                if "settings/exclusions.json" in names and archive.getinfo("settings/exclusions.json").file_size > 1024 * 1024:
                    raise ValueError("Zaxira istisno sozlamalari ruxsat etilgan hajmdan katta.")
                with archive.open("security/security.key.dpapi", "r") as source_stream, snapshot_key.open("wb") as target_stream:
                    shutil.copyfileobj(source_stream, target_stream, length=64 * 1024)
                    target_stream.flush()
                    os.fsync(target_stream.fileno())
                _restrict_acl(snapshot_key)
                archived_integrity = BaselineIntegrity(snapshot_key)
                archived_integrity._load_existing_key()

                manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
                if not isinstance(manifest, dict) or set(manifest) != {"payload", "signature"}:
                    raise ValueError("Zaxira manifesti noto'g'ri tuzilgan.")
                payload = manifest.get("payload")
                signature = manifest.get("signature")
                if not isinstance(payload, dict) or not isinstance(signature, str):
                    raise ValueError("Zaxira manifestida payload yoki imzo turi noto'g'ri.")
                if len(signature) != 64 or any(char not in "0123456789abcdefABCDEF" for char in signature):
                    raise ValueError("Zaxira manifestining HMAC imzosi formati noto'g'ri.")
                version = payload.get("version")
                expected_entries = (
                    legacy_entries if version == 1 else current_entries
                    if version == 2 and type(version) is int else None
                )
                if type(version) is not int or payload.get("format") != "FIM-SECURE-BACKUP" or expected_entries is None:
                    raise ValueError("Zaxira arxivi formati yoki talqini qöllab-quvvatlanmaydi.")
                if set(names) != expected_entries:
                    raise ValueError("Zaxira arxivi versiyasiga mos tarkibga ega emas.")
                required_files = expected_entries - {"manifest.json"}
                file_hashes = payload.get("files")
                if not isinstance(file_hashes, dict) or set(file_hashes) != required_files:
                    raise ValueError("Zaxira tavsifida kerakli fayllar röyxati töliq emas.")
                for entry_name, expected_digest in file_hashes.items():
                    if (
                        not isinstance(expected_digest, str)
                        or len(expected_digest) != 64
                        or any(char not in "0123456789abcdefABCDEF" for char in expected_digest)
                    ):
                        raise ValueError(f"Zaxira tavsifida noto'g'ri SHA-256 qiymati bor: {entry_name}")
                if not isinstance(payload.get("original_database_path"), str) or not payload["original_database_path"]:
                    raise ValueError("Zaxira tavsifida asl ma'lumotlar bazasi manzili ko'rsatilmagan.")
                if not isinstance(payload.get("original_key_path"), str) or not payload["original_key_path"]:
                    raise ValueError("Zaxira tavsifida DPAPI kalit manzili ko'rsatilmagan.")
                if not isinstance(payload.get("created_at"), str) or not payload["created_at"]:
                    raise ValueError("Zaxira tavsifida yaratilgan vaqt ko'rsatilmagan.")
                if not archived_integrity.verify_payload(payload, signature):
                    raise PermissionError("Zaxira arxivining HMAC imzosi notöğri yoki boşqa kalit bilan yaratilgan.")

                for entry_name, expected_digest in payload["files"].items():
                    digest = hashlib.sha256()
                    with archive.open(entry_name, "r") as stream:
                        while True:
                            chunk = stream.read(1024 * 1024)
                            if not chunk:
                                break
                            digest.update(chunk)
                    if digest.hexdigest() != str(expected_digest):
                        raise PermissionError(f"Zaxira arxividagi fayl xeşi mos emas: {entry_name}")

                guard = json.loads(archive.read("integrity/fim.db.event.guard").decode("utf-8"))
                guard_payload = {
                    "version": int(guard["version"]),
                    "database": str(guard["database"]),
                }
                if guard_payload["version"] != 1:
                    raise ValueError("Zaxira jurnalining himoya belgisi talqini noma'lum.")
                if guard_payload["database"] != str(payload["original_database_path"]):
                    raise PermissionError("Zaxira jurnali himoya belgisi asl ma'lumotlar bazasi manziliga mos emas.")
                if not archived_integrity.verify_payload(guard_payload, str(guard["signature"])):
                    raise PermissionError("Zaxira jurnalining alohida himoya belgisi notöğri.")

                with archive.open("database/fim.db", "r") as source_stream, snapshot_db.open("wb") as target_stream:
                    shutil.copyfileobj(source_stream, target_stream, length=1024 * 1024)
                    target_stream.flush()
                    os.fsync(target_stream.fileno())
                _restrict_acl(snapshot_db)
                if version == 2:
                    with archive.open("settings/exclusions.json", "r") as source_stream, snapshot_exclusions.open("wb") as target_stream:
                        shutil.copyfileobj(source_stream, target_stream, length=64 * 1024)
                        target_stream.flush()
                        os.fsync(target_stream.fileno())
                    _restrict_acl(snapshot_exclusions)
                    exclusion_patterns = ExclusionPolicy(
                        snapshot_exclusions, integrity=archived_integrity
                    ).load()
                else:
                    # Eski V1 arxivlarida alohida sozlama fayli bo'lmagan.
                    # Baseline HMAC bilan himoyalangan siyosatni DBdan tiklaymiz.
                    legacy_database = Database(snapshot_db, integrity=archived_integrity)
                    with legacy_database._connect() as connection:
                        connection.execute("BEGIN")
                        exclusion_patterns = legacy_database._baseline_exclusions(connection) or ()
                    ExclusionPolicy(
                        snapshot_exclusions, integrity=archived_integrity
                    ).save(exclusion_patterns)
                snapshot_database = Database(
                    snapshot_db, integrity=archived_integrity,
                    exclusions_path=snapshot_exclusions,
                )
                snapshot_database._write_event_guard()
                if not snapshot_database.verify_baseline_integrity():
                    raise PermissionError("Arxivdagi ma'lumotlar bazasining etalon imzosi tasdiqlanmadi.")
                if not snapshot_database.verify_event_integrity():
                    raise PermissionError("Arxivdagi ma'lumotlar bazasining nazorat jurnali tasdiqlanmadi.")
                if not snapshot_database.verify_baseline_exclusions(exclusion_patterns):
                    raise PermissionError("Arxivdagi istisno sozlamalari baseline bilan mos emas.")

        after = archive_path.stat()
        before_state = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        after_state = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        if before_state != after_state:
            raise OSError("Tekşiriş vaqtida zaxira arxivi özgardi yoki almaştirildi.")
        return payload


    def restore_secure_backup_bundle(self, source: str | Path) -> dict[str, Any]:
        """Worker ishga tushishi va tiklash o'rtasida jarayonlararo qulfni saqlaydi."""
        if os.name != "nt":
            raise OSError("Himoyalangan zaxirani tiklash Windows DPAPI bilan bajariladi.")
        # Worker mutexini tekshirishning o'zi yetarli emas: tekshiruvdan keyin
        # yangi worker start bo'lishi mumkin. Start/restore bir xil OS qulfidan foydalanadi.
        from fim_app.background import _worker_control_lock, background_worker_status
        with _worker_control_lock():
            worker_active, worker_pid = background_worker_status()
            if worker_active:
                pid_label = worker_pid if worker_pid else "noma'lum"
                raise RuntimeError(
                    f"Fon kuzatuvi faol (PID {pid_label}); to'liq tiklashdan oldin uni to'xtating."
                )
            return self._restore_secure_backup_bundle_locked(source)

    def _restore_secure_backup_bundle_locked(self, source: str | Path) -> dict[str, Any]:
        """Tekshirilgan zaxirani DB, DPAPI kaliti va event guard bilan qaytaradi.

        Chaqiruvchi mahalliy watcher va worker oqimlarini to'xtatishi kerak.
        Fayllar staging orqali almashtiriladi va xatoda rollback qilinadi.
        """
        archive_path = Path(os.path.abspath(os.path.expanduser(os.fspath(source))))
        if has_reparse_component(archive_path) or not archive_path.is_file():
            raise PermissionError("Zaxira arxivi mavjud emas yoki xavfsiz manzilda emas.")
        for protected in (self.database_path, self.integrity.key_path, self._event_guard_path, self.remote_audit_cursor_path, self.remote_audit_device_path, self.exclusions_path, self.signature_path):
            if os.path.normcase(str(archive_path)) == os.path.normcase(str(protected)):
                raise ValueError("Zaxira arxivini tiklash manbasi himoyalangan faol fayllardan biri bo'lishi mumkin emas.")
            if protected.exists():
                try:
                    if os.path.samefile(archive_path, protected):
                        raise ValueError("Zaxira arxivi himoyalangan faol fayl bilan bir xil fayl.")
                except OSError:
                    pass
        archive_initial = archive_path.stat()

        # Boshqa tekshiruvlar ExclusionPolicy yoki baseline tekshiruvi orqali
        # SQLite ulanishini ochishi mumkin. Shu sabab stale rollback journal
        # barcha bunday amallardan oldin tekshirilishi shart.
        rollback_journal_path = Path(str(self.database_path) + "-journal")
        if rollback_journal_path.exists():
            raise RuntimeError(
                "SQLite rollback jurnal (journal) fayli hali mavjud; uni xavfsiz yakunlash mumkin bo'lmadi. Tiklash bekor qilindi."
            )

        # Arxivni almashtirishdan oldin uning imzosi, xeshlari, DPAPI kaliti,
        # SQLite bazasi va jurnal zanjiri to'liq tekshiriladi.
        payload = self.verify_secure_backup_bundle(archive_path)
        database_target = self.database_path
        key_target = self.integrity.key_path

        # Joriy baza va jurnal ishonchli bo'lsa, tiklashdan oldin alohida
        # AES-256-GCM favqulodda arxiv yaratamiz. Joriy holat buzilgan bo'lsa,
        # tiklashga to'sqinlik qilmaymiz: xatoda vaqtinchalik rollback nusxalari ishlatiladi.
        recovery_archive: Path | None = None
        exclusions_trusted = False
        try:
            current_patterns = ExclusionPolicy(
                self.exclusions_path, integrity=self.integrity
            ).load()
            exclusions_trusted = self.verify_baseline_exclusions(current_patterns)
        except (OSError, ValueError, TypeError):
            # Buzilgan sozlama tiklashni to'xtatmasin; faqat favqulodda arxivni o'tkazib yuboramiz.
            exclusions_trusted = False
        if (
            database_target.is_file()
            and self.verify_baseline_integrity()
            and self.verify_event_integrity()
            and exclusions_trusted
        ):
            recovery_dir = database_target.parent / "recovery"
            if has_reparse_component(recovery_dir):
                raise PermissionError("Favqulodda zaxira jildi havola yoki maxsus yo'naltirilgan manzil bo'lishi mumkin emas.")
            recovery_dir.mkdir(parents=True, exist_ok=True)
            if has_reparse_component(recovery_dir):
                raise PermissionError("Favqulodda zaxira jildi yaratilgandan keyin yo'naltirilgan manzilga aylandi.")
            # Zaxira shifrlangan bo'lsa ham, katalogning o'zini ACL bilan cheklaymiz:
            # faylni o'chirish yoki almashtirish huquqi ham himoyalangan bo'lishi kerak.
            _restrict_directory_acl(recovery_dir)
            if has_reparse_component(recovery_dir):
                raise PermissionError("Favqulodda zaxira jildi ACL o'rnatilayotganda o'zgardi.")
            recovery_name = datetime.now(timezone.utc).strftime("fim-pre-restore-%Y%m%dT%H%M%S%fZ.fimbackup")
            recovery_archive = recovery_dir / recovery_name
            # Joriy holat ishonchli bo'lsa-yu, favqulodda nusxa yaratilmasa, tiklashni boshlamaymiz.
            self.export_secure_backup(recovery_archive)
        guard_target = self._event_guard_path
        exclusions_target = self.exclusions_path
        remote_cursor_target = self.remote_audit_cursor_path
        remote_device_target = self.remote_audit_device_path
        legacy_signature_target = self.signature_path
        for target in (database_target, key_target, guard_target, exclusions_target, remote_cursor_target, remote_device_target, legacy_signature_target):
            if has_reparse_component(target) or has_reparse_component(target.parent):
                raise PermissionError(f"Tiklash manzili havola yoki maxsus yo'naltirilgan jild ichida: {target}")
            target.parent.mkdir(parents=True, exist_ok=True)
            if has_reparse_component(target.parent):
                raise PermissionError(f"Tiklash jildi tekshiruv vaqtida o'zgardi: {target.parent}")

        wal_path = Path(str(database_target) + "-wal")
        shm_path = Path(str(database_target) + "-shm")
        rollback_journal_path = Path(str(database_target) + "-journal")
        # Tekshiruv SQLite faylini ochishdan oldin bajarilishi shart:
        # sqlite3.connect stale journalni hot-journal deb hisoblab avtomatik
        # qayta qo'llashi yoki o'chirishi mumkin.
        if rollback_journal_path.exists():
            raise RuntimeError(
                "SQLite rollback jurnal (journal) fayli hali mavjud; uni xavfsiz yakunlash mumkin bo'lmadi. Tiklash bekor qilindi."
            )
        for sidecar in (wal_path, shm_path, rollback_journal_path):
            if has_reparse_component(sidecar):
                raise PermissionError(f"SQLite yordamchi fayli ramziy havola yoki maxsus yo'naltirilgan manzil: {sidecar}")
        with self._lock:
            # Mavjud DB bo'lsa WAL checkpoint qilamiz. Baza yo'q bo'lsa _connect()
            # orqali tasodifan bo'sh baza yaratmaymiz.
            if database_target.exists():
                connection = self._connect()
                try:
                    try:
                        checkpoint = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                    except sqlite3.DatabaseError as exc:
                        # Buzilgan DBni ham tiklash mumkin, ammo unda checkpoint qilinmagan
                        # WAL bo'lsa eski holatni xavfsiz saqlash kafolatlanmaydi.
                        if wal_path.exists() and wal_path.stat().st_size > 0:
                            raise RuntimeError("Baza buzilgan va WAL bo'sh emas; xavfsiz tiklash uchun avval alohida nusxa oling.") from exc
                    else:
                        if not checkpoint or int(checkpoint[0]) != 0:
                            raise RuntimeError("SQLite WAL checkpoint band: boshqa ulanishlar hali bazadan foydalanmoqda.")
                finally:
                    connection.close()
            elif wal_path.exists() or shm_path.exists() or rollback_journal_path.exists():
                raise RuntimeError("Ma'lumotlar bazasi yo'q, ammo SQLite WAL/SHM yoki rollback jurnal fayli qolgan; tiklash bekor qilindi.")
            if rollback_journal_path.exists():
                # Eski rollback journal yangi tiklangan DB bilan birga qolsa,
                # SQLite keyingi ochilishda undagi eski sahifalarni qayta qo'llashi mumkin.
                raise RuntimeError("SQLite rollback jurnal (journal) fayli hali mavjud; uni xavfsiz yakunlash mumkin bo'lmadi. Tiklash bekor qilindi.")

            # Har bir maqsad jildida staging ishlatiladi: os.replace bir disk ichida atomik.
            with tempfile.TemporaryDirectory(prefix=".fim-restore-db-", dir=database_target.parent) as db_work_name, \
                 tempfile.TemporaryDirectory(prefix=".fim-restore-key-", dir=key_target.parent) as key_work_name, \
                 tempfile.TemporaryDirectory(prefix=".fim-restore-exclusions-", dir=exclusions_target.parent) as exclusions_work_name:
                db_work = Path(db_work_name)
                key_work = Path(key_work_name)
                exclusions_work = Path(exclusions_work_name)
                staged_db = db_work / "fim.db"
                staged_key = key_work / "security.key.dpapi"
                staged_guard = db_work / "fim.db.event.guard"
                staged_exclusions = exclusions_work / "exclusions.json"
                plain_archive = db_work / "restore-source.zip"
                archive_to_read = _materialize_backup_zip(archive_path, plain_archive)

                # Tekshiruvdan keyin arxiv o'zgartirilmaganini qayta tekshirish uchun
                # boshlang'ich fayl holatini saqlaymiz.
                with zipfile.ZipFile(archive_to_read, "r") as archive:
                    with archive.open("database/fim.db", "r") as src, staged_db.open("wb") as dst:
                        shutil.copyfileobj(src, dst, length=1024 * 1024)
                        dst.flush()
                        os.fsync(dst.fileno())
                    with archive.open("security/security.key.dpapi", "r") as src, staged_key.open("wb") as dst:
                        shutil.copyfileobj(src, dst, length=64 * 1024)
                        dst.flush()
                        os.fsync(dst.fileno())

                _restrict_acl(staged_db)
                _restrict_acl(staged_key)
                restored_integrity = BaselineIntegrity(staged_key)
                restored_integrity._load_existing_key()

                # Event guard asl yo'lga bog'langan. Zaxira boshqa katalogdan
                # tiklanayotgan bo'lsa, shu kalit bilan joriy yo'l uchun qayta imzolanadi.
                guard_payload = {
                    "version": 1,
                    "database": str(database_target.resolve()),
                }
                guard_record = {
                    **guard_payload,
                    "signature": restored_integrity.sign_payload(guard_payload),
                }
                with staged_guard.open("w", encoding="utf-8", newline="") as stream:
                    stream.write(json.dumps(guard_record, sort_keys=True, separators=(",", ":")))
                    stream.flush()
                    os.fsync(stream.fileno())
                _restrict_acl(staged_guard)

                # Fayl tizimi darajasidagi va FIM darajasidagi tekshiruvlar.
                check_db = sqlite3.connect(staged_db)
                try:
                    integrity_result = check_db.execute("PRAGMA integrity_check").fetchone()
                    if not integrity_result or str(integrity_result[0]).lower() != "ok":
                        raise sqlite3.DatabaseError("Tiklanadigan SQLite bazasi integrity_check tekshiruvidan o'tmadi.")
                    foreign_key_errors = check_db.execute("PRAGMA foreign_key_check").fetchall()
                    if foreign_key_errors:
                        raise sqlite3.DatabaseError("Tiklanadigan bazada tashqi kalit bog'lanishlari buzilgan.")
                finally:
                    check_db.close()

                if payload.get("version") == 2:
                    with zipfile.ZipFile(archive_to_read, "r") as archive:
                        with archive.open("settings/exclusions.json", "r") as src, staged_exclusions.open("wb") as dst:
                            shutil.copyfileobj(src, dst, length=64 * 1024)
                            dst.flush()
                            os.fsync(dst.fileno())
                    _restrict_acl(staged_exclusions)
                else:
                    # V1 arxivida sozlama fayli bo'lmagan; baseline ichidagi
                    # HMAC bilan himoyalangan istisno ro'yxatini qayta imzolaymiz.
                    legacy_database = Database(staged_db, integrity=restored_integrity)
                    with legacy_database._connect() as connection:
                        connection.execute("BEGIN")
                        legacy_patterns = legacy_database._baseline_exclusions(connection) or ()
                    ExclusionPolicy(
                        staged_exclusions, integrity=restored_integrity
                    ).save(legacy_patterns)

                staged_policy = ExclusionPolicy(
                    staged_exclusions, integrity=restored_integrity
                )
                staged_patterns = staged_policy.load()
                staged_database = Database(
                    staged_db, integrity=restored_integrity,
                    exclusions_path=staged_exclusions,
                )
                # Guard staging yo'liga mos bo'lishi kerak; yuqoridagi guard maqsad yo'liga
                # bog'langan, shuning uchun baseline/jurnal tekshiruvi alohida bajariladi.
                if not staged_database.verify_baseline_integrity():
                    raise PermissionError("Tiklanadigan bazaning etalon HMAC imzosi tasdiqlanmadi.")
                if not staged_database._verify_event_integrity_connection_for_restore():
                    raise PermissionError("Tiklanadigan bazaning jurnal HMAC zanjiri tasdiqlanmadi.")
                if not staged_database.verify_baseline_exclusions(staged_patterns):
                    raise PermissionError("Tiklanadigan istisno sozlamalari baseline bilan mos emas.")

                archive_after = archive_path.stat()
                before_state = (
                    archive_initial.st_dev, archive_initial.st_ino, archive_initial.st_size,
                    archive_initial.st_mtime_ns, archive_initial.st_ctime_ns,
                )
                after_state = (
                    archive_after.st_dev, archive_after.st_ino, archive_after.st_size,
                    archive_after.st_mtime_ns, archive_after.st_ctime_ns,
                )
                if before_state != after_state:
                    raise OSError("Tiklash davomida zaxira arxivi o'zgardi.")

                # WAL checkpointdan keyin eski yordamchi fayllar qolmasligi kerak.
                for sidecar in (wal_path, shm_path):
                    if sidecar.exists():
                        try:
                            sidecar.unlink()
                        except OSError as exc:
                            raise RuntimeError(f"SQLite yordamchi faylini yopib bo'lmadi: {sidecar}") from exc

                # O'zgarishdan oldingi holatni rollback uchun saqlaymiz.
                rollback_dir = db_work / "rollback"
                rollback_dir.mkdir()
                old_paths = (database_target, key_target, guard_target, exclusions_target, remote_cursor_target, remote_device_target, legacy_signature_target)
                old_snapshots: dict[Path, Path | None] = {}
                old_snapshot_hashes: dict[Path, str | None] = {}
                for index, old_path in enumerate(old_paths):
                    if old_path.exists():
                        snapshot = (key_work if old_path == key_target else rollback_dir) / f"old-{index}.bin"
                        snapshot_digest = _copy_file_durable(old_path, snapshot)
                        _restrict_acl(snapshot)
                        if _sha256_file(snapshot) != snapshot_digest:
                            raise PermissionError(f"Rollback nusxasi yaratilgandan keyin o'zgardi: {old_path.name}")
                        old_snapshots[old_path] = snapshot
                        old_snapshot_hashes[old_path] = snapshot_digest
                    else:
                        old_snapshots[old_path] = None
                        old_snapshot_hashes[old_path] = None

                staged_targets = (
                    (staged_key, key_target),
                    (staged_db, database_target),
                    (staged_guard, guard_target),
                    (staged_exclusions, exclusions_target),
                )
                try:
                    # Kalit, DB, guard va istisno sozlamalari shu tartibda o'rnatiladi.
                    for staged, target in staged_targets:
                        os.replace(staged, target)
                    # Cursor eski bazaning event ID'lariga bog'langan. Tiklashdan so'ng
                    # uni olib tashlaymiz: remote collector eski hodisalarni idempotent qabul qiladi.
                    remote_cursor_target.unlink(missing_ok=True)
                    remote_device_target.unlink(missing_ok=True)
                    # Yangi DB baseline HMAC'ni security_metadata ichida saqlaydi;
                    # eski tashqi imzo fayli yangi bazaga tegishli emas.
                    legacy_signature_target.unlink(missing_ok=True)
                    self._storage_acl_ready = False
                    self._secure_storage_acl()
                    self._storage_acl_ready = True
                    _restrict_acl(key_target)
                    _restrict_acl(guard_target)
                    _restrict_acl(exclusions_target)
                    restored_patterns = ExclusionPolicy(exclusions_target, integrity=self.integrity).load()
                    if not self.verify_baseline_integrity() or not self.verify_event_integrity() or not self.verify_baseline_exclusions(restored_patterns):
                        raise PermissionError("O'rnatilgan tiklash nusxasining HMAC tekshiruvi muvaffaqiyatsiz.")
                    with self._connect() as restored_connection:
                        result = restored_connection.execute("PRAGMA integrity_check").fetchone()
                        if not result or str(result[0]).lower() != "ok":
                            raise sqlite3.DatabaseError("Tiklangan baza yakuniy SQLite tekshiruvidan o'tmadi.")
                except Exception as restore_error:
                    # Himoyalangan fayllarni birgalikda almashtirish OS darajasida atomik emas.
                    # Har bir rollback amali alohida himoyalanadi: bitta faylni qaytarish
                    # xatosi qolgan eski nusxalarni tiklashga urinishni to'xtatmasin.
                    rollback_errors: list[str] = []
                    for old_path in reversed(old_paths):
                        snapshot = old_snapshots[old_path]
                        try:
                            if snapshot is None:
                                old_path.unlink(missing_ok=True)
                                if old_path.exists():
                                    raise OSError(f"Rollback paytida yangi faylni olib tashlab bo'lmadi: {old_path.name}")
                            elif snapshot.exists():
                                expected_digest = old_snapshot_hashes.get(old_path)
                                if not expected_digest or _sha256_file(snapshot) != expected_digest:
                                    raise PermissionError(f"Rollback nusxasining SHA-256 qiymati mos emas: {old_path.name}")
                                rollback_fd, rollback_name = tempfile.mkstemp(
                                    prefix=f".{old_path.name}.", suffix=".rollback.tmp",
                                    dir=old_path.parent,
                                )
                                os.close(rollback_fd)
                                rollback_temp = Path(rollback_name)
                                try:
                                    # Tasodifiy, eksklyuziv nom mavjud foydalanuvchi
                                    # faylini o'chirib yuborish yoki ustidan yozishni oldini oladi.
                                    rollback_temp.unlink()
                                    restored_digest = _copy_file_durable(snapshot, rollback_temp)
                                    if restored_digest != expected_digest:
                                        raise PermissionError(f"Rollback ko'chirmasi SHA-256 tekshiruvidan o'tmadi: {old_path.name}")
                                    if old_path in (key_target, guard_target, exclusions_target, remote_cursor_target, remote_device_target, legacy_signature_target):
                                        _restrict_acl(rollback_temp)
                                    os.replace(rollback_temp, old_path)
                                    if _sha256_file(old_path) != expected_digest:
                                        raise PermissionError(f"Rollback fayli qayta o'rnatilgach o'zgardi: {old_path.name}")
                                finally:
                                    rollback_temp.unlink(missing_ok=True)
                        except Exception as rollback_error:
                            rollback_errors.append(f"{old_path}: {rollback_error}")
                    try:
                        self._storage_acl_ready = False
                        self._secure_storage_acl()
                        self._storage_acl_ready = True
                        for protected_path in (key_target, guard_target, exclusions_target, remote_cursor_target, remote_device_target, legacy_signature_target):
                            if protected_path.exists():
                                _restrict_acl(protected_path)
                    except Exception as acl_error:
                        rollback_errors.append(f"Windows ACL: {acl_error}")
                    if rollback_errors:
                        # TemporaryDirectory tugaganda staging snapshotlari o'chib ketmasligi
                        # kerak: rollback chala qolgan bo'lsa, eski fayllarning nusxasi
                        # foydalanuvchi qo'lda tiklay oladigan doimiy joyda saqlanadi.
                        recovery_root = database_target.parent / "recovery"
                        if has_reparse_component(recovery_root):
                            raise RuntimeError(
                                "Rollback to'liq bajarilmadi va favqulodda nusxa jildi xavfsiz emas. "
                                "Dastur katalogini o'zgartirmang; qo'lda tekshirish zarur."
                            ) from restore_error
                        recovery_root.mkdir(parents=True, exist_ok=True)
                        if has_reparse_component(recovery_root):
                            raise RuntimeError(
                                "Rollback to'liq bajarilmadi va favqulodda nusxa jildi yo'naltirilgan manzilga aylandi."
                            ) from restore_error
                        _restrict_directory_acl(recovery_root)
                        if has_reparse_component(recovery_root):
                            raise RuntimeError(
                                "Rollback favqulodda nusxasi ACL o'rnatilayotganda katalog o'zgardi."
                            ) from restore_error
                        recovery_dir = Path(tempfile.mkdtemp(
                            prefix="fim-rollback-failure-", dir=recovery_root
                        ))
                        try:
                            _restrict_directory_acl(recovery_dir)
                            recovery_manifest: dict[str, Any] = {
                                "format": "FIM-ROLLBACK-RECOVERY",
                                "created_at": datetime.now(timezone.utc).isoformat(),
                                "restore_error": str(restore_error),
                                "rollback_errors": rollback_errors,
                                "files": {},
                            }
                            for index, old_path in enumerate(old_paths):
                                snapshot = old_snapshots[old_path]
                                entry: dict[str, Any] = {
                                    "target": str(old_path),
                                    "existed_before_restore": snapshot is not None,
                                }
                                if snapshot is not None:
                                    if not snapshot.is_file():
                                        raise OSError(f"Rollback snapshoti topilmadi: {snapshot}")
                                    preserved = recovery_dir / f"old-{index}.bin"
                                    expected_digest = old_snapshot_hashes.get(old_path)
                                    if not expected_digest or _sha256_file(snapshot) != expected_digest:
                                        raise PermissionError(f"Doimiy qutqaruv nusxasi uchun rollback manbasi o'zgargan: {old_path.name}")
                                    snapshot_digest = _copy_file_durable(snapshot, preserved)
                                    _restrict_acl(preserved)
                                    if snapshot_digest != expected_digest or _sha256_file(preserved) != expected_digest:
                                        raise PermissionError(f"Doimiy qutqaruv nusxasi SHA-256 tekshiruvidan o'tmadi: {old_path.name}")
                                    entry["snapshot"] = preserved.name
                                    entry["sha256"] = snapshot_digest
                                    entry["size"] = preserved.stat().st_size
                                recovery_manifest["files"][old_path.name] = entry
                            manifest_path = recovery_dir / "recovery.json"
                            with manifest_path.open("x", encoding="utf-8") as manifest_stream:
                                json.dump(recovery_manifest, manifest_stream, ensure_ascii=False, indent=2)
                                manifest_stream.flush()
                                os.fsync(manifest_stream.fileno())
                            _restrict_acl(manifest_path)
                        except Exception as preserve_error:
                            raise RuntimeError(
                                "Rollback to'liq bajarilmadi; eski nusxalarni doimiy joyga saqlash ham "
                                f"muvaffaqiyatsiz bo'ldi: {preserve_error}. Tekshirish zarur: {recovery_dir}"
                            ) from restore_error
                        details = "; ".join(rollback_errors)
                        raise RuntimeError(
                            "Tiklash jarayonida xato yuz berdi va oldingi holatni to'liq qaytarish "
                            f"muvaffaqiyatsiz bo'ldi. Eski fayllarning qutqaruv nusxalari saqlandi: "
                            f"{recovery_dir}. Qo'lda tekshirish zarur: {details}"
                        ) from restore_error
                    raise

        result_payload = dict(payload)
        result_payload["pre_restore_recovery"] = str(recovery_archive) if recovery_archive else None
        return result_payload


    def _verify_event_integrity_connection_for_restore(self) -> bool:
        """Tiklash staging bazasida guard manzili vaqtinchalik bo'lgani uchun HMAC zanjirini tekshiradi."""
        try:
            with self._connect() as connection:
                connection.execute("BEGIN")
                return self._verify_event_integrity_connection(connection)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            return False