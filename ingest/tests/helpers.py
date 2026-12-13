"""Dựng file snapshot nhỏ (dựa trên mini_snapshot của parser) và đợt mẫu cho test Ingestion."""
from __future__ import annotations

from pathlib import Path

from txt import write_failed, write_snapshot  # noqa: F401  (từ loader/tests)


# Ghi một thư mục `n` snapshot hợp lệ (IP 10.0.x.y, collected_at tăng dần theo giây) + `failed` file COLLECTION_FAILED.
def make_folder(folder: Path, n: int, failed: int = 0, minute: str = "02:10", day: str = "2026-11-11") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    for i in range(n):
        write_snapshot(folder, f"10.0.{i // 250}.{i % 250 + 1}", f"{day}T{minute}:{i % 60:02d}Z", extra_rules=i % 7)
    for j in range(failed):
        write_failed(folder, f"10.0.9.{j + 1}")
    return folder
