"""Điểm nhập duy nhất tới thư viện parser (itable_parser) và đường dẫn config mặc định."""
from __future__ import annotations

from pathlib import Path

from itable_parser.registry import SectionRegistry  # noqa: F401  (re-export)

DEFAULT_SECTIONS = Path(__file__).resolve().parents[2] / "config" / "sections.v1.json"


# Nạp registry section từ file contract (mặc định config/sections.v1.json).
def load_registry(path: Path | None = None) -> SectionRegistry:
    return SectionRegistry.load(path or DEFAULT_SECTIONS)
