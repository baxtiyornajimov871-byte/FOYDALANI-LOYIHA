"""INTEGRIX Windows release artefaktlari uchun tekshiriladigan SHA-256 manifest."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.7.0"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def describe(path: Path) -> dict[str, object]:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Release artefakti oddiy fayl emas: {path}")
    return {
        "file": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": sha256_file(path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="INTEGRIX release manifest yaratish va tekshirish")
    parser.add_argument("--exe", type=Path, default=Path("dist/INTEGRIX.exe"))
    parser.add_argument("--installer", type=Path)
    parser.add_argument("--output", type=Path, default=Path("dist/RELEASE-MANIFEST.json"))
    parser.add_argument("--verify", action="store_true", help="Mavjud manifestdagi xeshlarni qayta tekshirish")
    args = parser.parse_args()

    try:
        if args.verify:
            manifest = json.loads(args.output.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict) or manifest.get("version") != VERSION or not isinstance(manifest.get("artifacts"), list):
                raise ValueError("Manifest versiyasi yoki artefaktlar ro‘yxati noto‘g‘ri.")
            checked = 0
            seen_files: set[str] = set()
            for item in manifest["artifacts"]:
                if not isinstance(item, dict) or not isinstance(item.get("file"), str):
                    raise ValueError("Manifest ichida noto‘g‘ri artefakt yozuvi mavjud.")
                filename = item["file"]
                if filename in {"", ".", ".."} or "/" in filename or "\\" in filename:
                    raise ValueError("Manifest ichida ruxsat etilmagan fayl nomi mavjud.")
                if filename in seen_files:
                    raise ValueError("Manifestda takrorlangan artefakt nomi mavjud.")
                seen_files.add(filename)
                target = args.output.parent / filename
                actual = describe(target)
                if actual["sha256"] != item.get("sha256") or actual["size_bytes"] != item.get("size_bytes"):
                    raise ValueError(f"Xesh yoki hajm mos kelmadi: {target}")
                checked += 1
            if checked == 0:
                raise ValueError("Manifestda tekshiriladigan artefakt yo‘q.")
            print(f"Manifest ishonchli: {checked} ta artefakt SHA-256 bo‘yicha tekshirildi.")
            return 0

        artifacts = [describe(args.exe)]
        if args.installer is not None:
            artifacts.append(describe(args.installer))
        for item in artifacts:
            if int(item["size_bytes"]) < 5 * 1024 * 1024:
                raise ValueError(f"Artefakt hajmi kutilganidan kichik: {item['file']}")
        payload = {
            "product": "INTEGRIX",
            "version": VERSION,
            "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "python": platform.python_version(),
            "architecture_bits": struct.calcsize("P") * 8,
            "platform": platform.platform(),
            "artifacts": artifacts,
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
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
