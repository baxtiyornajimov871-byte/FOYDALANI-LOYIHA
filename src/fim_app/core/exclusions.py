"""Foydalanuvchi belgilagan fayl/jild istisnolarini xavfsiz saqlash va qo'llash."""
from __future__ import annotations

import fnmatch
import json
import os
import tempfile
from pathlib import Path
from typing import Iterable

from fim_app.security.baseline import BaselineIntegrity, _restrict_acl
from fim_app.core.hash_engine import has_reparse_component


class ExclusionPolicy:
    """Nisbiy yo'llar uchun cheklangan, tushunarli istisno qoidalari."""

    def __init__(self, path: str | Path, integrity: BaselineIntegrity | None = None) -> None:
        self.path = Path(os.path.abspath(os.path.expanduser(os.fspath(path))))
        self.integrity = integrity or BaselineIntegrity()
        self._patterns: tuple[str, ...] = ()

    @property
    def patterns(self) -> tuple[str, ...]:
        return self._patterns

    @staticmethod
    def validate(patterns: Iterable[str]) -> tuple[str, ...]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in patterns:
            if not isinstance(raw, str):
                raise TypeError("Istisno qoidasi matn ko‘rinishida bo‘lishi kerak.")
            value = raw.strip().replace("\\", "/")
            if "\\x00" in value or any(ord(character) < 32 for character in value):
                raise ValueError("Istisno qoidasida boshqaruv belgilariga ruxsat berilmaydi.")
            if not value or value.startswith("#"):
                continue
            directory_only = value.endswith("/")
            if len(value) > 240 or value.startswith("/") or ":" in value:
                raise ValueError(f"Istisno qoidasi nisbiy va 240 belgidan qisqa bölişi kerak: {value[:80]}")
            parts = [part for part in value.split("/") if part not in {"", "."}]
            if not parts or any(part == ".." for part in parts):
                raise ValueError(f"Istisno qoidasi tashqi jildga chiqmasligi kerak: {value}")
            normalized = "/".join(parts) + ("/" if directory_only else "")
            key = normalized.casefold()
            if key not in seen:
                seen.add(key)
                cleaned.append(normalized)
        if len(cleaned) > 256:
            raise ValueError("Bir vaqtda eng köpi bilan 256 ta istisno qoidasini saqlash mumkin.")
        return tuple(cleaned)

    def load(self) -> tuple[str, ...]:
        if has_reparse_component(self.path.parent) or has_reparse_component(self.path):
            raise PermissionError("Istisnolar fayli oddiy, havolasiz fayl bölişi kerak.")
        if not self.path.exists():
            self._patterns = ()
            return self._patterns
        if not self.path.is_file():
            raise PermissionError("Istisnolar manzili oddiy fayl bo'lishi kerak.")
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("version") != 1:
                raise ValueError("Istisnolar faylining versiyasi noma'lum.")
            values = data.get("patterns", [])
            signature = data.get("signature")
            if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
                raise ValueError("Istisno qoidalari ro'yxati nötöğri.")
            signed_payload = {"version": 1, "patterns": values}
            if not isinstance(signature, str) or not self.integrity.verify_payload(signed_payload, signature):
                raise PermissionError("Istisnolar HMAC imzosi tasdiqlanmadi; sozlamalar özgartirilgan bölişi mumkin.")
            self._patterns = self.validate(values)
            return self._patterns
        except PermissionError:
            raise
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Istisno qoidalarini öqib bölmadi: {exc}") from exc

    def save(self, patterns: Iterable[str]) -> tuple[str, ...]:
        validated = self.validate(patterns)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(self.path.parent) or has_reparse_component(self.path):
            raise PermissionError("Istisnolar saqlanadigan manzil ramziy havola bölişi mumkin emas.")
        signed_payload = {"version": 1, "patterns": list(validated)}
        signature = self.integrity.sign_payload(signed_payload)
        payload = json.dumps(
            {**signed_payload, "signature": signature},
            ensure_ascii=False, indent=2,
        ) + "\n"
        fd, temporary_name = tempfile.mkstemp(
            prefix=".exclusions-", suffix=".tmp", dir=self.path.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.chmod(temporary, 0o600)
            except OSError:
                pass
            _restrict_acl(temporary)
            os.replace(temporary, self.path)
            _restrict_acl(self.path)
        finally:
            temporary.unlink(missing_ok=True)
        self._patterns = validated
        return validated

    def is_excluded(self, relative_path: str | Path, *, is_directory: bool = False) -> bool:
        return is_path_excluded(relative_path, self._patterns, is_directory=is_directory)


def is_path_excluded(
    relative_path: str | Path,
    patterns: Iterable[str],
    *,
    is_directory: bool = False,
) -> bool:
    relative = str(relative_path).replace("\\", "/").strip("/")
    if not relative or relative == ".":
        return False
    parts = [part for part in relative.split("/") if part]
    directory_parts = parts if is_directory else parts[:-1]
    for raw_pattern in patterns:
        raw = str(raw_pattern).replace("\\", "/")
        directory_only = raw.endswith("/")
        pattern = raw.rstrip("/")
        if not pattern:
            continue
        if directory_only:
            candidates = ["/".join(directory_parts[:index]) for index in range(1, len(directory_parts) + 1)]
            if "/" not in pattern:
                candidates = directory_parts
            if any(fnmatch.fnmatchcase(candidate.casefold(), pattern.casefold()) for candidate in candidates):
                return True
            continue
        if "/" not in pattern:
            if any(fnmatch.fnmatchcase(part.casefold(), pattern.casefold()) for part in parts):
                return True
            continue
        if fnmatch.fnmatchcase(relative.casefold(), pattern.casefold()):
            return True
        if pattern.endswith("/**"):
            directory_prefix = pattern[:-3].rstrip("/").casefold()
            if relative.casefold() == directory_prefix and is_directory:
                return True
            if relative.casefold().startswith(directory_prefix + "/"):
                return True
    return False
