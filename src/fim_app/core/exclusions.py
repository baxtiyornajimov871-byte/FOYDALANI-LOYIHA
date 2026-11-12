"""Foydalanuvchi belgilagan fayl/jild istisnolarini xavfsiz saqlash va qo'llash."""
from __future__ import annotations

import fnmatch
import json
import os
import tempfile
from pathlib import Path
from typing import Iterable

from fim_app.security.baseline import _restrict_acl
from fim_app.core.hash_engine import has_reparse_component


class ExclusionPolicy:
    """Nisbiy yo'llar uchun cheklangan, tushunarli istisno qoidalari."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(os.path.abspath(os.path.expanduser(os.fspath(path))))
        self._patterns: tuple[str, ...] = ()

    @property
    def patterns(self) -> tuple[str, ...]:
        return self._patterns

    @staticmethod
    def validate(patterns: Iterable[str]) -> tuple[str, ...]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in patterns:
            value = str(raw).strip().replace("\\", "/")
            if not value or value.startswith("#"):
                continue
            if len(value) > 240 or value.startswith("/") or ":" in value:
                raise ValueError(f"Istisno qoidasi nisbiy va 240 belgidan qisqa bölişi kerak: {value[:80]}")
            parts = [part for part in value.split("/") if part not in {"", "."}]
            if not parts or any(part == ".." for part in parts):
                raise ValueError(f"Istisno qoidasi tashqi jildga chiqmasligi kerak: {value}")
            normalized = "/".join(parts)
            if normalized not in seen:
                seen.add(normalized)
                cleaned.append(normalized)
        if len(cleaned) > 256:
            raise ValueError("Bir vaqtda eng ko'pi bilan 256 ta istisno qoidasini saqlash mumkin.")
        return tuple(cleaned)

    def load(self) -> tuple[str, ...]:
        if not self.path.exists():
            self._patterns = ()
            return self._patterns
        if has_reparse_component(self.path.parent) or self.path.is_symlink() or not self.path.is_file():
            raise PermissionError("Istisnolar fayli oddiy, havolasiz fayl bölişi kerak.")
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("version") != 1:
                raise ValueError("Istisnolar faylining versiyasi noma'lum.")
            values = data.get("patterns", [])
            if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
                raise ValueError("Istisno qoidalari ro'yxati noto'g'ri.")
            self._patterns = self.validate(values)
            return self._patterns
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Istisno qoidalarini öqib bölmadi: {exc}") from exc

    def save(self, patterns: Iterable[str]) -> tuple[str, ...]:
        validated = self.validate(patterns)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(self.path.parent) or self.path.is_symlink():
            raise PermissionError("Istisnolar saqlanadigan manzil ramziy havola bölişi mumkin emas.")
        payload = json.dumps(
            {"version": 1, "patterns": list(validated)},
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
    relative = str(relative_path).replace("\\\\", "/").strip("/")
    if not relative or relative == ".":
        return False
    parts = [part for part in relative.split("/") if part]
    prefixes = ["/".join(parts[:index]) for index in range(1, len(parts) + 1)]
    for raw_pattern in patterns:
        directory_only = str(raw_pattern).endswith("/")
        pattern = str(raw_pattern).rstrip("/")
        if not pattern:
            continue
        if "/" in pattern:
            candidates = prefixes if directory_only or len(parts) > 1 else [relative]
            if any(fnmatch.fnmatchcase(candidate, pattern) for candidate in candidates):
                return True
            if pattern.endswith("/**") and relative.startswith(pattern[:-3].rstrip("/") + "/"):
                return True
        else:
            candidates = parts if directory_only or len(parts) > 1 else [relative]
            if any(fnmatch.fnmatchcase(part, pattern) for part in candidates):
                return True
    return False
