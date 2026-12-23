"""Đưa việc `failed` về hàng đợi (spec mục 8): đặt lại số lần thử, mở lại đợt đã chốt nếu cần."""
from __future__ import annotations

from dataclasses import dataclass

from itable_loader.db import Database

from .scan import NOT_SCANNED, BatchScanner


@dataclass(frozen=True)
class RequeueResult:
    """Số file và số việc đánh giá được đưa về hàng đợi, số đợt được mở lại."""
    files: int
    evals: int
    batches: list[str]


class FailedRequeuer:
    """Requeue file `failed` (quét lại header) và việc đánh giá `failed` của một đợt hoặc của mọi đợt."""

    def __init__(self, db: Database, scanner: BatchScanner | None = None) -> None:
        self.db = db
        self.scanner = scanner or BatchScanner(db)

    # Thực hiện requeue; đợt `completed` có việc được đưa lại -> `processing` (hoặc `waiting` nếu có đợt khác đang chạy).
    def run(self, batch_id: str | None = None) -> RequeueResult:
        with self.db.tx() as conn:
            files = conn.execute(
                f"UPDATE ingest_file SET status = 'queued', attempts = 0, error = NULL, error_stage = NULL, error_kind = NULL, fail_reason = NULL, "
                f"claimed_at = NULL, claimed_by = NULL, next_attempt_at = {NOT_SCANNED} "
                f"WHERE status = 'failed' AND batch_id IS NOT NULL AND (%(b)s::text IS NULL OR batch_id = %(b)s) "
                f"RETURNING batch_id", {"b": batch_id}).fetchall()
            evals = conn.execute(
                "UPDATE eval_queue SET status = 'pending', attempts = 0, error = NULL, error_stage = NULL, error_kind = NULL, next_attempt_at = NULL, "
                "claimed_at = NULL, finished_at = NULL WHERE status = 'failed' AND (%(b)s::text IS NULL OR batch_id = %(b)s) "
                "RETURNING batch_id", {"b": batch_id}).fetchall()
            touched = sorted({r[0] for r in files + evals if r[0]})
            reopened = [b for b in touched if self._reopen(conn, b)]
        for b in touched:
            self._rescan_if_processing(b)
        return RequeueResult(len(files), len(evals), reopened)

    # Mở lại đợt `completed`; trả True nếu đã mở.
    @staticmethod
    def _reopen(conn, batch_id: str) -> bool:
        conn.execute("SELECT pg_advisory_xact_lock(7401, 1)")
        if conn.execute("SELECT status FROM ingest_batch WHERE batch_id = %s", (batch_id,)).fetchone()[0] != "completed":
            return False
        busy = conn.execute("SELECT 1 FROM ingest_batch WHERE status <> 'completed' AND batch_id <> %s LIMIT 1", (batch_id,)).fetchone()
        conn.execute("UPDATE ingest_batch SET status = %s, completed_at = NULL, finished_at = NULL WHERE batch_id = %s",
                     ("waiting" if busy else "processing", batch_id))
        return True

    # Quét lại file vừa requeue nếu đợt đang `processing` (đợt `waiting` được quét khi kích hoạt).
    def _rescan_if_processing(self, batch_id: str) -> None:
        with self.db.tx() as conn:
            status = conn.execute("SELECT status FROM ingest_batch WHERE batch_id = %s", (batch_id,)).fetchone()[0]
        if status == "processing":
            self.scanner.scan(batch_id)
