"""Nhật ký lỗi có cấu trúc (D-281): gắn bước vào exception, dựng báo cáo lỗi, ghi bảng `error_log` và log JSON ra stderr."""
from __future__ import annotations

import json
import logging
import os
import sys
import traceback
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterator

import psycopg
from psycopg.types.json import Jsonb

MAX_MESSAGE = 2000
MAX_TRACE = 16_000
STAGE_ATTR = "itable_stage"
SOURCES = ("ingest_file", "eval_queue", "worker", "web")
log = logging.getLogger("itable.errors")


# Gắn tên bước vào exception đi qua khối; bước trong cùng (cụ thể nhất) được giữ, exception vẫn ném tiếp nguyên kiểu.
@contextmanager
def stage(name: str) -> Iterator[None]:
    try:
        yield
    except BaseException as exc:
        if getattr(exc, STAGE_ATTR, None) is None:
            try:
                setattr(exc, STAGE_ATTR, name)
            except AttributeError:  # exception không cho gán thuộc tính: giữ bước mặc định của người gọi
                pass
        raise


# Bước đã gắn vào exception, hoặc `default` nếu chưa có.
def stage_of(exc: BaseException, default: str) -> str:
    return getattr(exc, STAGE_ATTR, None) or default


# Rút gọn chuỗi dài: giữ phần đầu và phần cuối (phần cuối của traceback là chỗ lỗi xảy ra).
def clip(text: str | None, limit: int) -> str | None:
    if text is None or len(text) <= limit:
        return text
    head = limit // 4
    return text[:head] + f"\n… (bỏ {len(text) - limit} ký tự) …\n" + text[-(limit - head):]


# Thay ký tự NUL trong chuỗi (kể cả lồng trong dict/list) để ghi được vào cột text/jsonb.
def scrub(value):
    if isinstance(value, str):
        return value.replace("\x00", "\\0")
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v) for v in value]
    return value


@dataclass
class ErrorReport:
    """Một lỗi đã phân tích: bước, loại, thông điệp, traceback và dữ liệu thêm (đuôi stderr, mã thoát, lệnh…)."""
    stage: str
    error_type: str
    message: str
    traceback: str | None = None
    extra: dict = field(default_factory=dict)

    # PostgreSQL không lưu được ký tự NUL trong text/jsonb (file nhị phân, chuỗi lạ): thay bằng "\\0" ngay khi dựng.
    def __post_init__(self) -> None:
        self.message = scrub(self.message)
        self.traceback = scrub(self.traceback)
        self.extra = scrub(self.extra)

    # Dựng từ exception: bước lấy từ `stage(...)` (hoặc mặc định), traceback đầy đủ đã rút gọn.
    @classmethod
    def from_exception(cls, exc: BaseException, default_stage: str, **extra) -> "ErrorReport":
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        return cls(stage=stage_of(exc, default_stage), error_type=type(exc).__name__,
                   message=(str(exc) or type(exc).__name__)[:MAX_MESSAGE], traceback=clip(tb, MAX_TRACE), extra=extra)

    # Dòng tóm tắt cho cột `error` của hàng đợi và payload ops_event.
    def summary(self) -> str:
        return f"[{self.stage}] {self.error_type}: {self.message}"[:MAX_MESSAGE]

    # Nội dung cột `detail` (jsonb).
    def detail(self) -> dict:
        out = {k: v for k, v in self.extra.items() if v is not None}
        if self.traceback:
            out["traceback"] = self.traceback
        return out


class ErrorLog:
    """Ghi một dòng `error_log` cho mỗi lần lỗi (không ghi đè khi thử lại) và một dòng log JSON tương ứng."""

    # Ghi trong transaction của người gọi; trả `error_id` để gắn vào ops_event. `dedupe_minutes`: lỗi lặp (cùng nguồn,
    # đợt, bước, thông điệp) trong khoảng đó thì không ghi thêm và trả None — dùng cho vòng lặp thử lại mỗi giây.
    @staticmethod
    def record(conn: psycopg.Connection, source: str, report: ErrorReport, *, job_id: int | None = None,
               batch_id: str | None = None, server_id: int | None = None, snapshot_id: int | None = None,
               file_name: str | None = None, attempt: int | None = None, error_kind: str | None = None,
               dedupe_minutes: int | None = None) -> int | None:
        if source not in SOURCES:
            raise ValueError(f"nguồn lỗi không hợp lệ: {source}")
        if dedupe_minutes and conn.execute(
                "SELECT 1 FROM error_log WHERE source = %s AND batch_id IS NOT DISTINCT FROM %s AND stage = %s AND message = %s "
                "AND created_at > now() - make_interval(mins => %s) LIMIT 1",
                (source, batch_id, report.stage, report.message, dedupe_minutes)).fetchone():
            return None
        error_id = conn.execute(
            "INSERT INTO error_log(source, job_id, batch_id, server_id, snapshot_id, file_name, attempt, stage, error_kind, "
            "error_type, message, detail) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING error_id",
            (source, job_id, batch_id, server_id, snapshot_id, file_name, attempt, report.stage, error_kind,
             report.error_type, report.message, Jsonb(report.detail()))).fetchone()[0]
        log.error("%s", report.summary(), extra={"ctx": {
            "error_id": error_id, "source": source, "stage": report.stage, "error_type": report.error_type,
            "job_id": job_id, "batch_id": batch_id, "server_id": server_id, "snapshot_id": snapshot_id,
            "file_name": file_name, "attempt": attempt, "error_kind": error_kind}})
        return error_id


class JsonLogFormatter(logging.Formatter):
    """Mỗi bản ghi log là một dòng JSON: giờ UTC, mức, thành phần, worker, thông điệp, ngữ cảnh `extra={"ctx": {...}}`."""

    def __init__(self, component: str, worker: str | None = None) -> None:
        super().__init__()
        self.component, self.worker = component, worker

    # Định dạng một bản ghi; trường None bị bỏ để dòng log gọn.
    def format(self, record: logging.LogRecord) -> str:
        data = {"ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec="milliseconds"),
                "level": record.levelname.lower(), "component": self.component, "worker": self.worker,
                "pid": record.process, "logger": record.name, "msg": record.getMessage()}
        ctx = getattr(record, "ctx", None)
        if isinstance(ctx, dict):
            data.update(ctx)
        if record.exc_info:
            data["traceback"] = clip(self.formatException(record.exc_info), MAX_TRACE)
        return json.dumps({k: v for k, v in data.items() if v is not None}, ensure_ascii=False, default=str)


# Cấu hình logging gốc của tiến trình: một handler stderr dạng JSON; mức lấy từ ITABLE_LOG_LEVEL (mặc định INFO).
def configure_logging(component: str, worker: str | None = None) -> None:
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonLogFormatter(component, worker))
    root.addHandler(handler)
    root.setLevel(os.environ.get("ITABLE_LOG_LEVEL", "INFO").upper())
