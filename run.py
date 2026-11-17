"""INTEGRIX ilovasini grafik oynada yoki fon kuzatuvi tartibida ishga tushirish."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from fim_app.config.settings import APP_VERSION


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="INTEGRIX — Xavfsiz fayl yaxlitligi va tahdidlar nazorati",
        epilog="Odatiy holatda INTEGRIX grafik boshqaruv oynasini ishga tushiradi.",
    )
    parser.add_argument(
        "--versiya", action="version", version=f"INTEGRIX {APP_VERSION}",
        help="Dastur versiyasini ko‘rsatish",
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--fon-kuzatuvi", metavar="JILD_MANZILI",
        help="Grafik oynasiz tanlangan jildni fonda kuzatish",
    )
    modes.add_argument(
        "--zaxirani-tekshir", dest="zaxirani_tekshir", metavar="ARXIV_MANZILI",
        help="DPAPI bilan himoyalangan zaxira arxivini tekshirish",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    if args.zaxirani_tekshir:
        from fim_app.config.settings import DATABASE_PATH
        from fim_app.storage.database import Database

        try:
            payload = Database(DATABASE_PATH).verify_secure_backup_bundle(args.zaxirani_tekshir)
        except Exception as exc:
            print(f"Zaxira arxivi tekshiruvdan o‘tmadi: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc
        created_at = str(payload.get("created_at") or "Noma'lum")
        original_path = str(payload.get("original_database_path") or "Manzil ko‘rsatilmagan")
        print("Zaxira arxivi ishonchli; barcha xeshlar va imzolar tasdiqlandi.")
        print(f"Yaratilgan vaqt: {created_at}")
        print(f"Asl ma'lumotlar bazasi: {original_path}")
        return
    if args.fon_kuzatuvi:
        from fim_app.background import run_background_worker
        raise SystemExit(run_background_worker(args.fon_kuzatuvi))
    from fim_app.main import main as run_gui
    run_gui()


if __name__ == "__main__":
    main()
