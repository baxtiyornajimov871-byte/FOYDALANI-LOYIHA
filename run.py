"""FIM dasturining ishga tushirish nuqtasi."""

import sys
from pathlib import Path

# src-layout paketini o‘rnatmasdan ham loyiha ildizidan ishga tushirish.
SRC_DIR = Path(__file__).resolve().parent / "src"
sys.path.insert(0, str(SRC_DIR))

from fim_app.main import main


if __name__ == "__main__":
    main()
