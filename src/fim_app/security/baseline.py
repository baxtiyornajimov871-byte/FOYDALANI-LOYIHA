"""Etalon baseline HMAC-SHA256 va Windows DPAPI bilan himoyalangan kalit."""
from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import subprocess
import tempfile
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any, Iterable, Mapping

from fim_app.core.hash_engine import has_reparse_component, _open_file_descriptor


def default_key_path() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    return (Path(base) / "FIM" / "security.key.dpapi") if base else (Path.home() / ".fim" / "security.key")


def _dpapi(data: bytes, *, protect: bool) -> bytes:
    """Current Windows foydalanuvchisi DPAPI orqali ma'lumotni himoyalaydi."""
    if not isinstance(protect, bool):
        raise ValueError("DPAPI protect parametri mantiqiy qiymat bo'lishi kerak.")
    if not isinstance(data, bytes) or not data or len(data) > 64 * 1024:
        raise ValueError("DPAPI ma'lumot bloki 1 baytdan 64 KiB gacha bo'lishi kerak.")
    if os.name != "nt":
        raise OSError("DPAPI faqat Windows tizimida ishlaydi")

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    raw = ctypes.create_string_buffer(data, len(data))
    source = DATA_BLOB(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_byte)))
    output = DATA_BLOB()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
        wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)
    ]
    crypt.CryptProtectData.restype = wintypes.BOOL
    crypt.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID,
        wintypes.DWORD, ctypes.POINTER(DATA_BLOB)
    ]
    crypt.CryptUnprotectData.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p

    # CRYPTPROTECT_UI_FORBIDDEN: DPAPI hech qachon interaktiv oynani chiqarmasin.
    ui_forbidden = 0x1
    try:
        if protect:
            ok = crypt.CryptProtectData(
                ctypes.byref(source), "INTEGRIX HMAC kaliti", None, None, None,
                ui_forbidden, ctypes.byref(output),
            )
        else:
            ok = crypt.CryptUnprotectData(
                ctypes.byref(source), None, None, None, None,
                ui_forbidden, ctypes.byref(output),
            )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        if not output.pbData or output.cbData == 0 or output.cbData > 64 * 1024:
            raise ValueError("DPAPI qaytargan ma'lumot bloki yaroqsiz.")
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        # DPAPI ajratgan xotira va manba buferidagi kalit nusxalarini tozalash.
        if output.pbData:
            ctypes.memset(output.pbData, 0, output.cbData)
            kernel.LocalFree(ctypes.cast(output.pbData, ctypes.c_void_p))
        ctypes.memset(raw, 0, len(data))


def _apply_restricted_acl(path: Path, *, directory: bool) -> None:
    """Build a fresh least-privilege DACL for the actual Windows token identity."""
    target_path = Path(path)
    if has_reparse_component(target_path):
        raise PermissionError(f"ACL qo'llanadigan manzil reparse-point bo'lishi mumkin emas: {target_path}")
    try:
        target_info = target_path.lstat()
    except OSError as exc:
        raise PermissionError(f"ACL qo'llanadigan manzilni tekshirib bo'lmadi: {target_path}") from exc
    expected_type = stat.S_ISDIR(target_info.st_mode) if directory else stat.S_ISREG(target_info.st_mode)
    if not expected_type:
        raise ValueError("ACL qo'llanadigan manzil kutilgan oddiy fayl yoki katalog emas.")
    target = str(target_path)
    quote = lambda value: "'" + str(value).replace("'", "''") + "'"
    script = f"""
$ErrorActionPreference = 'Stop'
$targetPath = {quote(target)}
$isDirectory = {"$true" if directory else "$false"}
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$user = $identity.User
if ($null -eq $user) {{ throw 'Current Windows token has no user SID.' }}
if (-not (Test-Path -LiteralPath $targetPath)) {{ throw 'Protected path does not exist.' }}
$attributes = [System.IO.File]::GetAttributes($targetPath)
$isReparse = (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
$isActualDirectory = (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0)
if ($isReparse) {{ throw 'Protected path is a reparse point.' }}
if ($isActualDirectory -ne $isDirectory) {{ throw 'Protected path type does not match the requested ACL mode.' }}
$acl = Get-Acl -LiteralPath $targetPath -ErrorAction Stop
$acl.SetAccessRuleProtection($true, $false)
foreach ($existingRule in @($acl.Access)) {{
    [void]$acl.RemoveAccessRuleAll($existingRule)
}}
$inheritance = [System.Security.AccessControl.InheritanceFlags]::None
if ($isDirectory) {{
    $inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
}}
$propagation = [System.Security.AccessControl.PropagationFlags]::None
$rights = [System.Security.AccessControl.FileSystemRights]::FullControl
$allow = [System.Security.AccessControl.AccessControlType]::Allow
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$userRule = [System.Security.AccessControl.FileSystemAccessRule]::new($user, $rights, $inheritance, $propagation, $allow)
$systemRule = [System.Security.AccessControl.FileSystemAccessRule]::new($system, $rights, $inheritance, $propagation, $allow)
[void]$acl.AddAccessRule($userRule)
[void]$acl.AddAccessRule($systemRule)
Set-Acl -LiteralPath $targetPath -AclObject $acl -ErrorAction Stop

# ACL qayta o'qilib tekshiriladi: Set-Acl muvaffaqiyatli qaytgani bilan
# kutilmagan qo'shimcha ACE yoki meros ruxsatlari qolib ketmasin.
$verified = Get-Acl -LiteralPath $targetPath -ErrorAction Stop
if (-not $verified.AreAccessRulesProtected) {{
    throw 'Protected DACL verification failed.'
}}
$rules = @($verified.Access)
if ($rules.Count -ne 2) {{
    throw 'Protected DACL contains unexpected access rules.'
}}
$allowedSids = @($user.Value, $system.Value) | Sort-Object -Unique
$actualSids = @($rules | ForEach-Object {{
    $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
}} | Sort-Object -Unique)
if ((Compare-Object $allowedSids $actualSids).Count -ne 0) {{
    throw 'Protected DACL identities do not exactly match the current user and SYSTEM.'
}}
$expectedInheritance = [System.Security.AccessControl.InheritanceFlags]::None
if ($isDirectory) {{
    $expectedInheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
}}
foreach ($rule in $rules) {{
    $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if ($sid -notin $allowedSids -or $rule.AccessControlType -ne $allow -or
        $rule.FileSystemRights -ne $rights -or
        $rule.InheritanceFlags -ne $expectedInheritance -or
        $rule.PropagationFlags -ne $propagation) {{
        throw 'Protected DACL contains an unexpected identity, right, or inheritance rule.'
    }}
}}
"""
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        # ACL skripti maxfiy ma'lumot chiqarmaydi. Pipe/capture_output Windows'da
        # subprocess reader-threadlarini ushlab qolishi mumkin; natijada PowerShell
        # tugagan bo'lsa ham communicate() timeout bilan yiqiladi. Oqimlarni
        # DEVNULL'ga yo'naltirib, faqat jarayonning exit-code'iga tayanamiz.
        subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded,
            ],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            creationflags=flags,
        )
    except subprocess.TimeoutExpired as exc:
        raise PermissionError(
            f"Windows ACL himoyasini qo'llash 30 soniyada yakunlanmadi: {target_path}"
        ) from exc
    except subprocess.CalledProcessError as exc:
        raise PermissionError(
            f"Windows ACL himoyasini qo'llash muvaffaqiyatsiz tugadi: {target_path}"
        ) from exc


def _restrict_acl(path: Path) -> None:
    """Kalit/imzo faylini joriy foydalanuvchi va SYSTEM bilan cheklaydi."""
    if os.name != "nt":
        return
    if has_reparse_component(path):
        raise PermissionError(f"Himoyalanadigan fayl reparse-point bo'lishi mumkin emas: {path}")
    _apply_restricted_acl(path, directory=False)


def _restrict_directory_acl(path: Path) -> None:
    """Kalit katalogini faqat joriy foydalanuvchi va SYSTEM bilan cheklaydi."""
    if os.name != "nt":
        return
    if has_reparse_component(path):
        raise PermissionError(f"Kalit katalogi reparse-point bo'lishi mumkin emas: {path}")
    _apply_restricted_acl(path, directory=True)


_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class BaselineIntegrity:
    """HMAC kalitini Windows'da DPAPI (current user) bilan shifrlab saqlaydi."""
    def __init__(self, key_path: str | Path | None = None) -> None:
        self.key_path = Path(key_path) if key_path else default_key_path()

    def _load_existing_key(self) -> bytes:
        """Faqat mavjud kalitni o'qiydi; tekshiruv paytida yangi kalit yaratmaydi."""
        if has_reparse_component(self.key_path):
            raise PermissionError(f"HMAC kalit fayli reparse-point bo'lishi mumkin emas: {self.key_path}")
        # Reparse-pointni handle orqali ham tekshiramiz: oddiy lstat/read_bytes
        # orasidagi almashtirish hujumini oldini oladi.
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = _open_file_descriptor(self.key_path, flags)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("HMAC kalit faylining turi, havolalar soni yoki hajmi yaroqsiz.")
            # Avval ochilgan handle hali ham aynan shu yo'lga tegishli ekanini
            # tekshiramiz. Windows'da yo'l unlink+replace qilinganda eski
            # handle'ning st_nlink qiymati 0 bo'lishi mumkin; buni oddiy
            # "noto'g'ri havola soni" emas, almashtirish poygasi deb qaytaramiz.
            try:
                current = self.key_path.stat()
            except FileNotFoundError as exc:
                raise PermissionError("HMAC kalit fayli ochilgandan keyin yo'qoldi yoki almashtirildi.") from exc
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise PermissionError("HMAC kalit fayli o'qish vaqtida almashtirilgan.")
            if info.st_nlink != 1 or not 1 <= info.st_size <= 64 * 1024:
                raise ValueError("HMAC kalit faylining turi, havolalar soni yoki hajmi yaroqsiz.")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                stored = stream.read(64 * 1024 + 1)
            if len(stored) != info.st_size or len(stored) > 64 * 1024:
                raise ValueError("HMAC kalit fayli o'qish vaqtida o'zgargan.")
            if has_reparse_component(self.key_path):
                raise PermissionError("HMAC kalit fayli o'qish vaqtida reparse-pointga aylangan.")
            current = self.key_path.stat()
            if (
                current.st_dev, current.st_ino, current.st_size,
                current.st_mtime_ns, current.st_nlink,
            ) != (
                info.st_dev, info.st_ino, info.st_size,
                info.st_mtime_ns, info.st_nlink,
            ):
                raise PermissionError("HMAC kalit fayli o'qish vaqtida almashtirilgan.")
        finally:
            os.close(descriptor)
        key = _dpapi(stored, protect=False) if os.name == "nt" else stored
        if len(key) != 32:
            raise ValueError("HMAC kaliti yaroqsiz: aynan 32 bayt bo'lishi kerak.")
        return key

    def _create_key(self) -> bytes:
        """Kalitni avval himoyalangan vaqtinchalik faylda tayyorlab, atomik e'lon qiladi."""
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        _restrict_directory_acl(self.key_path.parent)
        if has_reparse_component(self.key_path):
            raise PermissionError(f"HMAC kalit yo'li reparse-point bo'lishi mumkin emas: {self.key_path}")
        key = secrets.token_bytes(32)
        stored = _dpapi(key, protect=True) if os.name == "nt" else key

        # Kalitni yakuniy nomga to'g'ridan-to'g'ri yozish boshqa jarayonning
        # qisman yozilgan blobni o'qishiga olib kelishi mumkin. Avval ayni jildda
        # 0600/cheklangan ACL bilan to'liq yozamiz, so'ng hard-link orqali O_EXCL
        # kabi atomik va ustidan yozmaydigan e'lon qilamiz.
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{self.key_path.name}.", suffix=".tmp", dir=self.key_path.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(stored)
                stream.flush()
                os.fsync(stream.fileno())
            _restrict_acl(temporary)
            if has_reparse_component(self.key_path):
                raise PermissionError("HMAC kalit yo'li e'lon qilishdan oldin reparse-pointga aylandi.")
            try:
                os.link(temporary, self.key_path)
            except FileExistsError:
                # Boshqa jarayon g'olib bo'ldi; chaqiruvchi mavjud kalitni qayta o'qiydi.
                raise
            temporary_info = os.stat(temporary, follow_symlinks=False)
            published_info = os.stat(self.key_path, follow_symlinks=False)
            if (temporary_info.st_dev, temporary_info.st_ino) != (
                published_info.st_dev, published_info.st_ino
            ):
                raise PermissionError("E'lon qilingan HMAC kalit fayli atomik tekshiruvdan o'tmadi.")
            # Kalit yuklagichi hard-link soni aynan 1 bo'lishini talab qiladi.
            # Staging nomini olib tashlagach yakuniy fayl mustaqil bitta nomga ega bo'ladi.
            temporary.unlink(missing_ok=True)
            loaded = self._load_existing_key()
            if not hmac.compare_digest(loaded, key):
                raise PermissionError("E'lon qilingan HMAC kaliti qayta o'qilganda mos kelmadi.")
        finally:
            temporary.unlink(missing_ok=True)
        return key

    def _key_for_signing(self) -> bytes:
        """Parallel birinchi ishga tushishlarda bitta kalit yaratilishini ta'minlaydi."""
        try:
            return self._load_existing_key()
        except FileNotFoundError:
            pass

        try:
            return self._create_key()
        except FileExistsError:
            # Boshqa jarayon O_EXCL bilan kalit faylini yaratgan bo'lishi mumkin.
            # Yozish/ACL o'rnatish tugashini qisqa muddat kutamiz; boshqa kalit yaratmaymiz.
            for attempt in range(20):
                try:
                    return self._load_existing_key()
                except (FileNotFoundError, ValueError, PermissionError):
                    time.sleep(0.05 * (attempt + 1))
            raise OSError("Bir vaqtdagi kalit yaratiş yakunlanmadi; mavjud kalitni öqib bölmadi")

    @staticmethod
    def _canonical_payload(payload: Mapping[str, Any]) -> bytes:
        """Faqat JSON'da aniq ifodalanadigan qiymatlarni imzolaydi."""
        if not isinstance(payload, Mapping):
            raise TypeError("HMAC yuklamasi lug‘at ko‘rinishida bo‘lishi kerak.")
        return json.dumps(
            dict(payload), ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")

    @staticmethod
    def _valid_signature(signature: object) -> bool:
        return isinstance(signature, str) and bool(_SIGNATURE_RE.fullmatch(signature))

    def sign_payload(self, payload: Mapping[str, Any]) -> str:
        # Hodisa imzolash hech qachon yo'qolgan kalitni qayta yaratmasligi kerak.
        return hmac.new(self._load_existing_key(), self._canonical_payload(payload), hashlib.sha256).hexdigest()

    def verify_payloads(self, items: Iterable[tuple[Mapping[str, Any], str]]) -> bool:
        """Bir nechta hodisani bitta kalit o'qish/DPAPI ochish amali bilan tekshiradi."""
        try:
            key = self._load_existing_key()
        except (OSError, ValueError, subprocess.SubprocessError):
            return False
        try:
            for payload, signature in items:
                if not self._valid_signature(signature):
                    return False
                actual = hmac.new(key, self._canonical_payload(payload), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(signature, actual):
                    return False
            return True
        except (TypeError, ValueError, UnicodeError):
            return False

    def verify_payload(self, payload: Mapping[str, Any], signature: str) -> bool:
        return self.verify_payloads([(payload, signature)])

    def ensure_key(self) -> None:
        """Kalitni tekshiradi va Windows'da himoya ACL'larini qayta tasdiqlaydi.

        Mavjud DPAPI blob buzilgan yoki boshqa foydalanuvchiga tegishli bo'lsa,
        yangi kalit bilan almashtirilmaydi. ACL qayta qo'llanishi startup paytida
        meros yoki qo'shimcha ruxsatlar kiritilgan holatlarni yopadi.
        """
        self._key_for_signing()
        if os.name == "nt":
            # Faqat bir martalik boshlang'ich tekshiruv/sozlash; har bir HMAC
            # operatsiyasida PowerShell chaqirilmaydi.
            _restrict_directory_acl(self.key_path.parent)
            _restrict_acl(self.key_path)

    def sign_value(self, records: Iterable[Mapping[str, Any]], context: Mapping[str, Any] | None = None) -> str:
        # Context (masalan, kuzatiladigan root katalog) ham baseline imzosiga kiradi.
        records = list(records)
        if context is not None and not isinstance(context, Mapping):
            raise TypeError("HMAC konteksti lug‘at ko‘rinishida bo‘lishi kerak.")
        payload = {"records": json.loads(self._canonical_full(records)), "context": dict(context or {})}
        return hmac.new(self._load_existing_key(), self._canonical_payload(payload), hashlib.sha256).hexdigest()

    def verify_value(self, records: Iterable[Mapping[str, Any]], signature: str,
                     context: Mapping[str, Any] | None = None) -> bool:
        try:
            if not self._valid_signature(signature):
                return False
            records = list(records)
            if context is not None and not isinstance(context, Mapping):
                return False
            payload = {"records": json.loads(self._canonical_full(records)), "context": dict(context or {})}
            key = self._load_existing_key()
            actual = hmac.new(key, self._canonical_payload(payload), hashlib.sha256).hexdigest()
            if hmac.compare_digest(signature, actual):
                return True
            if context is None:
                # Transitional format: wrapped HMAC covered path + SHA-256 only.
                transitional_payload = {
                    "records": json.loads(self._canonical(records)),
                    "context": {},
                }
                transitional = hmac.new(
                    key, self._canonical_payload(transitional_payload), hashlib.sha256
                ).hexdigest()
                if hmac.compare_digest(signature, transitional):
                    return True
                # Oldest format: direct HMAC covered path + SHA-256 only.
                legacy = hmac.new(key, self._canonical(records), hashlib.sha256).hexdigest()
                return hmac.compare_digest(signature, legacy)
            return False
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            return False

    @staticmethod
    def _canonical_full(records: Iterable[Mapping[str, Any]]) -> bytes:
        normalized: list[dict[str, Any]] = []
        seen_paths: set[str] = set()
        for item in records:
            if not isinstance(item, Mapping):
                raise TypeError("HMAC etalon yozuvi lug‘at ko‘rinishida bo‘lishi kerak.")
            path, digest = item.get("path"), item.get("sha256")
            if not isinstance(path, str) or not path.strip() or "\x00" in path:
                raise ValueError("HMAC etalon fayl manzili bo‘sh yoki noto‘g‘ri.")
            if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
                raise ValueError("HMAC etalon SHA-256 qiymati noto‘g‘ri.")
            path_key = os.path.normcase(os.path.abspath(path))
            if path_key in seen_paths:
                raise ValueError(f"HMAC etalonida takroriy fayl manzili: {path}")
            seen_paths.add(path_key)
            row: dict[str, Any] = {"path": path, "sha256": digest.lower()}
            for key in ("size", "mtime_ns"):
                if key in item:
                    value = item[key]
                    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                        raise ValueError(f"HMAC etalonidagi {key} qiymati manfiy bo‘lmagan butun son bo‘lishi kerak.")
                    row[key] = value
            if "updated_at" in item:
                if not isinstance(item["updated_at"], str):
                    raise ValueError("HMAC etalonidagi updated_at matn bo‘lishi kerak.")
                row["updated_at"] = item["updated_at"]
            normalized.append(row)
        normalized.sort(key=lambda x: (os.path.normcase(os.path.abspath(x["path"])), x["path"]))
        return json.dumps(normalized, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")

    @staticmethod
    def _canonical(records: Iterable[Mapping[str, Any]]) -> bytes:
        normalized = []
        for item in records:
            if not isinstance(item, Mapping):
                raise TypeError("HMAC etalon yozuvi lug‘at ko‘rinishida bo‘lishi kerak.")
            path, digest = item.get("path"), item.get("sha256")
            if not isinstance(path, str) or not path.strip() or "\x00" in path:
                raise ValueError("HMAC etalon fayl manzili bo‘sh yoki noto‘g‘ri.")
            if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
                raise ValueError("HMAC etalon SHA-256 qiymati noto‘g‘ri.")
            normalized.append({"path": path, "sha256": digest.lower()})
        normalized.sort(key=lambda x: (os.path.normcase(os.path.abspath(x["path"])), x["path"]))
        return json.dumps(normalized, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")

    def sign(self, records: Iterable[Mapping[str, Any]], signature_path: str | Path) -> str:
        """Imzoni shu katalogdagi noyob vaqtinchalik fayldan atomik almashtiradi."""
        self.ensure_key()
        signature = self.sign_value(records)
        target = Path(signature_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
        temp = Path(temp_name)
        try:
            with os.fdopen(fd, "w", encoding="ascii", newline="\n") as stream:
                stream.write(signature + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            _restrict_acl(temp)
            os.replace(temp, target)
            _restrict_acl(target)
        finally:
            temp.unlink(missing_ok=True)
        return signature

    def verify(self, records: Iterable[Mapping[str, Any]], signature_path: str | Path) -> bool:
        try:
            expected = Path(signature_path).read_text(encoding="ascii").strip()
        except (OSError, ValueError):
            return False
        return self.verify_value(records, expected)
