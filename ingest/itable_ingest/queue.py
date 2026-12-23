"""JobQueue: lấy việc (SKIP LOCKED), heartbeat, ghi lỗi/retry, trả việc bị bỏ rơi (spec mục 7, 8)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Literal

from itable_loader.db import Database
from itable_loader.errorlog import ErrorLog, ErrorReport
from itable_loader.repo import Repo

from .policy import ErrorKind, next_attempt

Table = Literal["ingest_file", "eval_queue"]
_SPEC = {  # bảng -> (cột khoá, trạng thái chờ, trạng thái đang xử lý, kind ops_event khi hết lượt)
    "ingest_file": ("file_id", "queued", "processing", "file_retry_exhausted"),
    "eval_queue": ("queue_id", "pending", "running", "eval_retry_exhausted"),
}


@dataclass(frozen=True)
class Job:
    """Một việc đã lấy: khoá, đợt, file nguồn (chỉ ingest_file), số lần đã thất bại."""
    job_id: int
    batch_id: str | None
    attempts: int
    file_name: str | None = None
    source_path: str | None = None


class JobQueue:
    """Thao tác hàng đợi trên một bảng (`ingest_file` hoặc `eval_queue`)."""

    def __init__(self, db: Database, table: Table, db_backoff: tuple[int, ...] | None = None,
                 eval_backoff: tuple[int, ...] | None = None) -> None:
        self.db = db
        self.table = table
        self.pk, self.waiting, self.running, self.exhausted_kind = _SPEC[table]
        self._backoff = {k: v for k, v in (("db_backoff", db_backoff), ("eval_backoff", eval_backoff)) if v}

    # Lấy một file `queued` của đợt `processing`, tới hạn thử lại, không bị worker khác khoá (chỉ ingest_file).
    def claim(self, worker_id: str) -> Job | None:
        if self.table != "ingest_file":
            raise ValueError("claim chỉ dùng cho ingest_file; eval dùng EvalWorker của Loader")
        with self.db.tx() as conn:
            row = conn.execute(
                "UPDATE ingest_file SET status = 'processing', claimed_at = now(), claimed_by = %s WHERE file_id = ("
                " SELECT f.file_id FROM ingest_file f JOIN ingest_batch b USING (batch_id) WHERE f.status = 'queued' "
                " AND b.status = 'processing' AND (f.next_attempt_at IS NULL OR f.next_attempt_at <= now()) "
                " ORDER BY f.file_id FOR UPDATE OF f SKIP LOCKED LIMIT 1) "
                "RETURNING file_id, batch_id, attempts, file_name, source_path", (worker_id,)).fetchone()
        return Job(*row) if row else None

    # Các việc ingest_file đang do `worker_id` giữ (để supervisor xử lý khi worker bị dừng/crash).
    def held_by(self, worker_id: str) -> list[Job]:
        if self.table != "ingest_file":
            return []
        with self.db.tx() as conn:
            rows = conn.execute("SELECT file_id, batch_id, attempts, file_name, source_path FROM ingest_file "
                                "WHERE status = 'processing' AND claimed_by = %s", (worker_id,)).fetchall()
        return [Job(*r) for r in rows]

    # Làm mới `claimed_at` của việc đang xử lý (gọi từ thread heartbeat).
    def heartbeat(self, job_id: int) -> None:
        with self.db.tx() as conn:
            conn.execute(f"UPDATE {self.table} SET claimed_at = now() WHERE {self.pk} = %s AND status = %s",
                         (job_id, self.running))

    # Ghi lỗi của một việc: còn lượt -> về hàng đợi kèm `next_attempt_at`; hết lượt -> `failed` (+ ops_event).
    # Mỗi lần lỗi ghi thêm một dòng `error_log` (bước, traceback) để không mất lịch sử khi thử lại (D-281).
    def fail(self, job: Job, kind: ErrorKind, error: str, now: datetime | None = None,
             report: ErrorReport | None = None) -> str:
        now = now or datetime.now(timezone.utc)
        report = report or ErrorReport(stage="unknown", error_type="Error", message=error)
        when = next_attempt(kind, job.attempts, now, **self._backoff_args())
        transient = kind in (ErrorKind.TRANSIENT_DB, ErrorKind.TRANSIENT_EVAL)
        with self.db.tx() as conn:
            error_id = ErrorLog.record(conn, self.table, report, job_id=job.job_id, batch_id=job.batch_id,
                                       file_name=job.file_name, attempt=job.attempts + 1, error_kind=kind.value)
            if when is not None:
                conn.execute(f"UPDATE {self.table} SET status = %s, attempts = attempts + 1, next_attempt_at = %s, "
                             f"error = %s, error_stage = %s, error_kind = 'transient', claimed_at = NULL, claimed_by = NULL "
                             f"WHERE {self.pk} = %s", (self.waiting, when, error[:2000], report.stage, job.job_id))
                return self.waiting
            conn.execute(f"UPDATE {self.table} SET status = 'failed', attempts = attempts + 1, error = %s, error_stage = %s, "
                         f"error_kind = %s, claimed_at = NULL WHERE {self.pk} = %s",
                         (error[:2000], report.stage, "transient" if transient else "permanent", job.job_id))
            self._log_final(conn, job, kind, error, {"error_id": error_id, "stage": report.stage})
        return "failed"

    # Tham số lịch giãn của `next_attempt` (rỗng -> dùng mặc định của policy).
    def _backoff_args(self) -> dict:
        return {k: v for k, v in self._backoff.items()}

    # ops_event khi hết lượt/không retry: `*_retry_exhausted` (tạm thời), `disk_full` (error), còn lại `file_failed`.
    # `ref` (error_id, stage) trỏ tới dòng `error_log` để màn Giám sát mở chi tiết lỗi.
    def _log_final(self, conn, job: Job, kind: ErrorKind, error: str, ref: dict | None = None) -> None:
        ref = ref or {}
        if kind == ErrorKind.DISK_FULL:
            Repo.ops_event(conn, "disk_full", "error", None, None, job.batch_id,
                           {"job_id": job.job_id, "error": error[:500], **ref})
        elif kind in (ErrorKind.TRANSIENT_DB, ErrorKind.TRANSIENT_EVAL):
            Repo.ops_event(conn, self.exhausted_kind, "error" if kind == ErrorKind.TRANSIENT_DB else "warning", None, None,
                           job.batch_id, {"job_id": job.job_id, "attempts": job.attempts + 1, "error": error[:500], **ref})
        elif self.table == "ingest_file":
            Repo.ops_event(conn, "file_failed", "error", None, None, job.batch_id,
                           {"file_name": job.file_name, "error": error[:500], **ref})

    # Trả về hàng đợi các việc `processing/running` không có heartbeat quá `older_than`; không trừ lượt (D-070).
    def reset_stale(self, older_than: timedelta) -> int:
        with self.db.tx() as conn:
            rows = conn.execute(
                f"UPDATE {self.table} SET status = %s, claimed_at = NULL, claimed_by = NULL WHERE status = %s "
                f"AND claimed_at < now() - %s RETURNING {self.pk}, batch_id", (self.waiting, self.running, older_than)).fetchall()
            for job_id, batch_id in rows:
                Repo.ops_event(conn, "stale_claim_reset", "warning", None, None, batch_id,
                               {"table": self.table, "job_id": job_id})
        return len(rows)

    # Trả một việc về hàng đợi không trừ lượt (cầu chì mở, worker bị dừng).
    def release(self, job: Job) -> None:
        with self.db.tx() as conn:
            conn.execute(f"UPDATE {self.table} SET status = %s, claimed_at = NULL, claimed_by = NULL WHERE {self.pk} = %s "
                         f"AND status = %s", (self.waiting, job.job_id, self.running))
