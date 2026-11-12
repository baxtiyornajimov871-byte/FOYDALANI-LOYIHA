"""FIM ilovasini GUI yoki fon worker rejimida ishga tushirish."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))


def main() -> None:
    parser = argparse.ArgumentParser(description="FIM — Fayl yaxlitligini nazorat qilish")
    parser.add_argument("--worker", metavar="JILD_MANZILI", help="Grafik oynasiz fon kuzatuvini boshlash")
    args = parser.parse_args()
    if args.worker:
        from fim_app.background import run_background_worker
        raise SystemExit(run_background_worker(args.worker))
    from fim_app.main import main as run_gui
    run_gui()


if __name__ == "__main__":
    main()
