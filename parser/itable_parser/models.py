"""Mô hình SnapshotDoc (pydantic) và xuất JSON Schema (contract snapshot-doc/1.0)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from . import __version__


class Meta(BaseModel):
    """Thông tin file/server."""
    server_ip: str
    dcim_name: str | None = None
    manager: str | None = None
    os_dcim: str | None = None
    status: str
    error: str | None = None
    collected_at: str | None = None
    file_sha256: str
    file_complete: bool
    os_name: str | None = None
    os_version: str | None = None
    kernel_release: str | None = None
    arch: str | None = None


class SectionInfo(BaseModel):
    """Trạng thái và hash của một section."""
    code: str
    title: str | None = None
    status: str
    tier: str
    line_start: int | None = None
    line_end: int | None = None
    content_hash: str | None = None
    note: str | None = None


class Deferred(BaseModel):
    """Mục không parse được (unknown_section, parse_error...)."""
    section_code: str | None = None
    title: str
    file_line: int | None = None
    reason: str
    raw: str | None = None


class ParseWarning(BaseModel):
    """Cảnh báo dữ liệu thiếu; Loader đổi thành ops_event (listen_process_missing, os_from_header, timezone_assumed_utc)."""
    code: str
    section_code: str | None = None
    detail: str | None = None


class CaptureCheck(BaseModel):
    """Completeness theo (family, table): số rule kỳ vọng và thực có (D-034, D-047)."""
    family: str
    table: str
    expected_rules: int | None = None
    captured_rules: int


class SnapshotDoc(BaseModel):
    """Kết quả parse một file snapshot."""
    schema_version: Literal["snapshot-doc/1.0"] = "snapshot-doc/1.0"
    parser_version: str = __version__
    meta: Meta
    manifest_hash: str | None = None
    sections: list[SectionInfo] = Field(default_factory=list)
    rulesets: list[dict] = Field(default_factory=list)
    capture: list[CaptureCheck] = Field(default_factory=list)
    records: dict[str, Any] = Field(default_factory=dict)
    deferred: list[Deferred] = Field(default_factory=list)
    warnings: list[ParseWarning] = Field(default_factory=list)


# Ghi JSON Schema của SnapshotDoc ra file.
def export_schema(path: Path) -> None:
    schema = SnapshotDoc.model_json_schema()
    schema["title"] = "SnapshotDoc"
    Path(path).write_text(json.dumps(schema, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
