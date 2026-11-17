"""INTEGRIX Windows release artefaktlari uchun tekshiriladigan SHA-256 manifest."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

VERSION = "0.7.0"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def describe(path: Path, base: Path | None = None) -> dict[str, object]:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Release artefakti oddiy fayl emas: {path}")
    resolved = path.resolve(strict=True)
    if base is None:
        filename = path.name
    else:
        try:
            filename = resolved.relative_to(base.resolve(strict=True)).as_posix()
        except ValueError as exc:
            raise ValueError(f"Release artefakti manifest jildidan tashqarida: {path}") from exc
    return {
        "file": filename,
        "size_bytes": resolved.stat().st_size,
        "sha256": sha256_file(resolved),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="INTEGRIX release manifest yaratish va tekshirish")
    parser.add_argument("--exe", type=Path, default=Path("dist/INTEGRIX.exe"))
    parser.add_argument("--installer", type=Path)
    parser.add_argument("--output", type=Path, default=Path("dist/RELEASE-MANIFEST.json"))
    parser.add_argument("--verify", action="store_true", help="Mavjud manifestdagi xeshlarni qayta tekshirish")
    parser.add_argument("--tests-passed", action="store_true", help="To‘liq testlar muvaffaqiyatli yakunlanganini qayd etish")
    args = parser.parse_args()

    try:
        if args.verify:
            manifest = json.loads(args.output.read_text(encoding="utf-8"))
            if (
                not isinstance(manifest, dict)
                or manifest.get("product") != "INTEGRIX"
                or manifest.get("version") != VERSION
                or manifest.get("architecture_bits") != 64
                or not isinstance(manifest.get("tests_passed"), bool)
                or not isinstance(manifest.get("artifacts"), list)
            ):
                raise ValueError("Manifest mahsulot, versiya, arxitektura yoki artefaktlar ro‘yxati noto‘g‘ri.")
            checked = 0
            seen_files: set[str] = set()
            for item in manifest["artifacts"]:
                if not isinstance(item, dict) or not isinstance(item.get("file"), str):
                    raise ValueError("Manifest ichida noto‘g‘ri artefakt yozuvi mavjud.")
                filename = item["file"]
                digest = item.get("sha256")
                size_bytes = item.get("size_bytes")
                if (
                    not isinstance(digest, str) or len(digest) != 64
                    or any(character not in "0123456789abcdef" for character in digest.lower())
                    or not isinstance(size_bytes, int) or isinstance(size_bytes, bool) or size_bytes < 1
                ):
                    raise ValueError("Manifest artefaktining SHA-256 yoki hajm maydoni noto‘g‘ri.")
                relative = PurePosixPath(filename)
                if (
                    filename in {"", ".", ".."} or relative.is_absolute()
                    or "\\" in filename or ":" in filename or any(part in {"", ".", ".."} for part in relative.parts)
                ):
                    raise ValueError("Manifest ichida ruxsat etilmagan fayl yo‘li mavjud.")
                if filename in seen_files:
                    raise ValueError("Manifestda takrorlangan artefakt nomi mavjud.")
                seen_files.add(filename)
                target = args.output.parent.joinpath(*relative.parts)
                actual = describe(target, args.output.parent)
                if actual["sha256"] != item.get("sha256") or actual["size_bytes"] != item.get("size_bytes"):
                    raise ValueError(f"Xesh yoki hajm mos kelmadi: {target}")
                checked += 1
            if checked == 0:
                raise ValueError("Manifestda tekshiriladigan artefakt yo‘q.")
            print(f"Manifest ishonchli: {checked} ta artefakt SHA-256 bo‘yicha tekshirildi.")
            return 0

        args.output.parent.mkdir(parents=True, exist_ok=True)
        artifacts = [describe(args.exe, args.output.parent)]
        if args.installer is not None:
            artifacts.append(describe(args.installer, args.output.parent))
        for item in artifacts:
            if int(item["size_bytes"]) < 5 * 1024 * 1024:
                raise ValueError(f"Artefakt hajmi kutilganidan kichik: {item['file']}")
        payload = {
            "product": "INTEGRIX",
            "version": VERSION,
            "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "python": platform.python_version(),
            "architecture_bits": struct.calcsize("P") * 8,
            "tests_passed": bool(args.tests_passed),
            "platform": platform.platform(),
            "artifacts": artifacts,
        }
        temporary = args.output.with_name(args.output.name + ".tmp")
        temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporary.replace(args.output)
        print(f"Release manifest yaratildi: {args.output}")
        for item in artifacts:
            print(f"{item['file']}  {item['sha256']}")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Release manifest xatosi: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
