"""Sinh file snapshot .txt nhỏ (dựa trên mini_snapshot của parser) cho test importer/corpus."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MINI = ROOT / "parser" / "tests" / "fixtures" / "mini_snapshot.txt"
FAILED = ROOT / "parser" / "tests" / "fixtures" / "failed_snapshot.txt"
MINI_IP = "10.211.157.19"
MINI_TIME = "2026-11-11T02:10:51Z"


# Ghi một snapshot từ mini_snapshot với IP/giờ thu thập/số rule khác nhau; trả đường dẫn.
def write_snapshot(folder: Path, ip: str, collected: str = MINI_TIME, extra_rules: int = 0) -> Path:
    text = MINI.read_text(encoding="utf-8").replace(MINI_IP, ip).replace(MINI_TIME, collected)
    extra = "".join(f"[0:0] -A INPUT -s 10.9.{i}.1/32 -p tcp -m tcp --dport {1000 + i} -j ACCEPT\n" for i in range(extra_rules))
    text = text.replace("[2:100] -A INPUT -j DROP\n", extra + "[2:100] -A INPUT -j DROP\n")
    path = folder / f"{ip}.txt"
    path.write_text(text, encoding="utf-8")
    return path


# Ghi một snapshot COLLECTION_FAILED cho `ip`.
def write_failed(folder: Path, ip: str) -> Path:
    path = folder / f"{ip}.txt"
    path.write_text(FAILED.read_text(encoding="utf-8").replace("10.58.100.82", ip), encoding="utf-8")
    return path
