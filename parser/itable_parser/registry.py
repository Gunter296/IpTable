"""Đăng ký section theo config/sections.v1.json và quy tắc trạng thái section (D-014)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .reader import RawSection

# Trạng thái hợp lệ của một section.
SECTION_STATUSES = ("ok", "not_available", "empty", "truncated", "parse_error", "absent")


@dataclass
class SectionDef:
    """Một entry của section contract."""
    code: str
    title: str
    format: str
    record_prefix: str | None = None
    columns: list[str] | None = None
    target: str | None = None
    tier: str = "tier3"
    natural_key: list[str] = field(default_factory=list)
    hash_ignore: list[str] = field(default_factory=list)
    note: str | None = None


class SectionRegistry:
    """Tra section theo tiền tố tiêu đề dài nhất và tính trạng thái section."""

    def __init__(self, defs: list[SectionDef], status_rules: dict) -> None:
        self.defs = defs
        self._by_len = sorted(defs, key=lambda d: len(d.title), reverse=True)
        self._na = [re.compile(p) for p in status_rules.get("not_available", [])]
        self._markers: dict[str, str] = status_rules.get("truncated_markers", {})

    # Nạp registry từ file JSON contract.
    @classmethod
    def load(cls, path: Path) -> "SectionRegistry":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        names = SectionDef.__dataclass_fields__.keys()
        defs = [SectionDef(**{k: v for k, v in s.items() if k in names}) for s in data["sections"]]
        return cls(defs, data.get("status_rules", {}))

    # Khớp tiêu đề theo tiền tố dài nhất; không khớp -> None.
    def match(self, title: str) -> SectionDef | None:
        for d in self._by_len:
            if title.startswith(d.title):
                return d
        return None

    # Tính trạng thái của một section từ nội dung (empty / not_available / truncated / ok).
    def status(self, sdef: SectionDef, sec: RawSection) -> str:
        body = [l for l in sec.lines if l.strip()]
        if not body:
            return "empty"
        if any(p.search(body[0]) for p in self._na):
            return "not_available"
        return "truncated" if self._is_truncated(body) else "ok"

    # Section có dòng `*_TOTAL|n` lớn hơn số dòng bản ghi tương ứng thì bị cắt.
    def _is_truncated(self, body: list[str]) -> bool:
        for marker, prefix in self._markers.items():
            for line in body:
                if line.startswith(marker + "|"):
                    total = int(line.split("|")[1])
                    count = sum(1 for l in body if l.startswith(prefix + "|"))
                    return count < total
        return False
