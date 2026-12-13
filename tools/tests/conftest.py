"""Đưa tools/ và parser/ vào sys.path để test import build_engine_input và itable_parser."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT / "tools", ROOT / "parser"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
