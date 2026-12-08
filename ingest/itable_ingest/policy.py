"""Hàm thuần của Ingestion: tên đợt, phân loại lỗi, backoff, cầu chì, số worker, điều kiện chốt (không cần DB)."""
from __future__ import annotations

import errno
from collections import deque
from datetime import datetime, timedelta
from enum import StrEnum

import psycopg

FINAL_FILE_STATUSES = frozenset({"loaded", "collection_failed", "skipped_duplicate", "rejected_stale", "failed"})
FINAL_EVAL_STATUSES = frozenset({"done", "failed"})
DB_BACKOFF_MIN = (1, 2, 4, 8, 16)
EVAL_BACKOFF_MIN = (1,)


class WorkerMemoryExceeded(Exception):
    """Worker vượt giới hạn RAM (D-071) — coi như lỗi tạm thời của tài nguyên."""


class ErrorKind(StrEnum):
    """Nhóm lỗi quyết định retry (D-069)."""
    PERMANENT = "permanent"
    TRANSIENT_DB = "transient_db"
    TRANSIENT_EVAL = "transient_eval"
    DISK_FULL = "disk_full"


# Tên đợt = `YYYY-MM-DDTHH:MM` của collected_at sớm nhất (D-073).
def batch_name(collected: list[datetime]) -> str:
    if not collected:
        raise ValueError("cần ít nhất một collected_at")
    return min(collected).strftime("%Y-%m-%dT%H:%M")


# Phân loại lỗi theo mã thoát Engine (nếu có) hoặc exception (spec mục 8).
def classify(exc: BaseException | None, engine_exit: int | None) -> ErrorKind:
    if engine_exit:
        return {2: ErrorKind.TRANSIENT_DB, 3: ErrorKind.TRANSIENT_EVAL}.get(engine_exit, ErrorKind.PERMANENT)
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return ErrorKind.DISK_FULL
    if isinstance(exc, (psycopg.OperationalError, MemoryError, WorkerMemoryExceeded)):
        return ErrorKind.TRANSIENT_DB
    return ErrorKind.PERMANENT


# Thời điểm thử lại kế tiếp; None = hết lượt/không retry -> `failed`. `attempts` = số lần đã thất bại.
def next_attempt(kind: ErrorKind, attempts: int, now: datetime,
                 db_backoff: tuple[int, ...] = DB_BACKOFF_MIN,
                 eval_backoff: tuple[int, ...] = EVAL_BACKOFF_MIN) -> datetime | None:
    schedule = {ErrorKind.TRANSIENT_DB: db_backoff, ErrorKind.TRANSIENT_EVAL: eval_backoff}.get(kind)
    if schedule is None or attempts >= len(schedule):
        return None
    return now + timedelta(minutes=schedule[attempts])


class CircuitBreaker:
    """Cầu chì: tỷ lệ lỗi tạm thời trong cửa sổ trượt > ngưỡng thì mở (D-069)."""

    def __init__(self, window_s: int, threshold: float = 0.2, min_samples: int = 5) -> None:
        self.window = timedelta(seconds=window_s)
        self.threshold = threshold
        self.min_samples = min_samples
        self._events: deque[tuple[datetime, bool]] = deque()

    # Ghi kết quả một việc (ok=False là lỗi tạm thời).
    def record(self, ok: bool, at: datetime) -> None:
        self._events.append((at, ok))
        self._trim(at)

    # True khi tỷ lệ lỗi trong cửa sổ vượt ngưỡng (và đủ mẫu tối thiểu).
    def is_open(self, at: datetime) -> bool:
        self._trim(at)
        total = len(self._events)
        if total < self.min_samples:
            return False
        bad = sum(1 for _, ok in self._events if not ok)
        return bad / total > self.threshold

    # Xoá lịch sử (khi DB đã ổn lại, cầu chì đóng).
    def reset(self) -> None:
        self._events.clear()

    # Bỏ sự kiện ngoài cửa sổ.
    def _trim(self, at: datetime) -> None:
        while self._events and at - self._events[0][0] > self.window:
            self._events.popleft()


# Số worker nên hoạt động: vượt RAM -> giảm 1 (không dưới tối thiểu); yên đủ lâu -> tăng 1 (tối đa cấu hình).
def scale_decision(active: int, configured: int, minimum: int, exceeded: bool, quiet_for: timedelta,
                   scale_up_after: timedelta = timedelta(minutes=10)) -> int:
    if exceeded:
        return max(minimum, active - 1)
    if active < configured and quiet_for >= scale_up_after:
        return active + 1
    return active


# Đợt đủ điều kiện chốt: mọi file ở trạng thái cuối và mọi việc đánh giá `done|failed` (spec mục 9).
def batch_closable(file_statuses: list[str], eval_statuses: list[str]) -> bool:
    return (all(s in FINAL_FILE_STATUSES for s in file_statuses)
            and all(s in FINAL_EVAL_STATUSES for s in eval_statuses))
