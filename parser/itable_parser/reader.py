"""Đọc file snapshot và cắt section (một trách nhiệm: văn bản thô -> RawSnapshot)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

_HEADER_KEYS = {"ip": "ip", "dcim name": "dcim_name", "os (dcim)": "os_dcim",
                "manager": "manager", "status": "status", "error": "error"}


@dataclass
class SnapshotHeader:
    """Các dòng `# khoá : giá trị` đầu file."""
    ip: str
    dcim_name: str | None
    os_dcim: str | None
    manager: str | None
    status: str
    error: str | None


@dataclass
class RawSection:
    """Một section thô; `line_start` là số dòng (1-based) của dòng nội dung đầu, `lines` không gồm tiêu đề."""
    title: str
    lines: list[str]
    line_start: int
    line_end: int


@dataclass
class RawSnapshot:
    """Kết quả đọc file: header, section, sha256 bytes gốc và cờ file đầy đủ (có section END)."""
    header: SnapshotHeader
    sections: list[RawSection]
    file_sha256: str
    file_complete: bool
    registry: object | None = field(default=None, repr=False)

    # Tra section theo mã qua registry gắn sẵn (khớp đầu tiên trong file).
    def get(self, code: str) -> RawSection | None:
        registry = self.registry
        for sec in self.sections:
            sdef = registry.match(sec.title)
            if sdef is not None and sdef.code == code:
                return sec
        return None


# Trả về tiêu đề nếu cả dòng có dạng `===== X =====`, ngược lại None (không dùng regex trên cả file).
def _title_of(line: str) -> str | None:
    if line.startswith("===== ") and line.endswith(" =====") and len(line) > 12:
        return line[6:-6].strip()
    return None


# Đọc các dòng header `# khoá : giá trị` thành SnapshotHeader.
def _parse_header(lines: list[str]) -> SnapshotHeader:
    vals: dict[str, str | None] = {}
    for line in lines:
        if not line.startswith("#") or ":" not in line:
            continue
        key, _, val = line[1:].partition(":")
        name = _HEADER_KEYS.get(key.strip().lower())
        if name:
            vals[name] = val.strip() or None
    return SnapshotHeader(ip=vals.get("ip") or "", dcim_name=vals.get("dcim_name"),
                          os_dcim=vals.get("os_dcim"), manager=vals.get("manager"),
                          status=vals.get("status") or "", error=vals.get("error"))


class SnapshotReader:
    """Đọc một file snapshot thành RawSnapshot."""

    def __init__(self, registry=None) -> None:
        self.registry = registry

    # Đọc file, tính sha256 trên bytes gốc, cắt header và section.
    def read(self, path: Path) -> RawSnapshot:
        data = Path(path).read_bytes()
        text = data.decode("utf-8", errors="replace").replace("\r", "")
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        header_lines, sections = self._split(lines)
        header = _parse_header(header_lines)
        complete = bool(sections) and sections[-1].title == "END"
        return RawSnapshot(header, sections, hashlib.sha256(data).hexdigest(), complete, self.registry)

    # Tách header (trước tiêu đề đầu) và danh sách section.
    def _split(self, lines: list[str]) -> tuple[list[str], list[RawSection]]:
        header: list[str] = []
        sections: list[RawSection] = []
        cur: RawSection | None = None
        for no, line in enumerate(lines, start=1):
            title = _title_of(line)
            if title is not None:
                if cur is not None:
                    cur.line_end = no - 1
                cur = RawSection(title, [], no + 1, no)
                sections.append(cur)
            elif cur is None:
                header.append(line)
            else:
                cur.lines.append(line)
                cur.line_end = no
        return header, sections
