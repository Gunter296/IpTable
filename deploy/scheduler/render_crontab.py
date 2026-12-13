"""Sinh crontab cho container scheduler từ config/ingest.v1.yaml (maintenance.daily_at), D-097 và D-251."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

_HHMM = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
COMMAND = "itable-ingest maintenance --scheduled"


# Kiểm "HH:MM" hợp lệ và trả (giờ, phút) dạng số; sai thì ValueError.
def parse_hhmm(text: str) -> tuple[int, int]:
    m = _HHMM.match(str(text))
    if not m:
        raise ValueError(f"giờ dọn dẹp phải dạng HH:MM (00:00-23:59), nhận {text!r}")
    return int(m.group(1)), int(m.group(2))


# Đọc maintenance.daily_at từ file cấu hình; thiếu thì ValueError.
def read_daily_at(config_path: Path) -> str:
    data = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
    value = (data.get("maintenance") or {}).get("daily_at")
    if value is None:
        raise ValueError(f"{config_path}: thiếu maintenance.daily_at")
    return str(value)


# Trả nội dung crontab một dòng; `at` (nếu có) ghi đè giá trị trong config (biến ITABLE_MAINT_DAILY_AT).
def render(config_path: Path, at: str | None = None) -> str:
    hour, minute = parse_hhmm(at if at else read_daily_at(config_path))
    return f"{minute} {hour} * * * {COMMAND}\n"


# CLI: render_crontab.py <config> [-o file] [--at HH:MM]; trả mã thoát.
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Sinh crontab dọn dẹp")
    ap.add_argument("config", type=Path)
    ap.add_argument("-o", "--output", type=Path)
    ap.add_argument("--at", default=None, help="HH:MM, ghi đè config")
    args = ap.parse_args(argv)
    try:
        text = render(args.config, args.at)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
