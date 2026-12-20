"""BatchCloser: chốt đợt (ảnh đợt, server vắng mặt, tổng kết) và kích hoạt đợt `waiting` kế tiếp (spec mục 9)."""
from __future__ import annotations

import logging
import time
from typing import Protocol

from itable_loader.db import Database
from itable_loader.errorlog import ErrorLog, ErrorReport, stage
from itable_loader.importer import record_absent
from itable_loader.repo import Repo

from .batches import SUBMIT_LOCK
from .policy import batch_closable
from .scoring import HostScorer
from .scan import BatchScanner

CLOSE_LOCK = 7403
OPEN_STATES = "('new', 'open', 'reopened')"
log = logging.getLogger(__name__)


class AfterBatchHook(Protocol):
    """Việc chạy sau mỗi lần chốt đợt (dọn dẹp, Task 8)."""

    def after_batch(self, now) -> object: ...


# Đợt `completed` mới nhất (Web đọc "hiện tại" qua đây); None khi chưa có.
def current_batch(db: Database) -> str | None:
    with db.tx() as conn:
        row = conn.execute("SELECT batch_id FROM ingest_batch WHERE status = 'completed' "
                           "ORDER BY completed_at DESC, batch_id DESC LIMIT 1").fetchone()
    return row[0] if row else None


class BatchCloser:
    """Chốt một đợt đúng một lần (advisory lock theo đợt) rồi cho đợt kế tiếp chạy."""

    def __init__(self, db: Database, after_batch: AfterBatchHook | None = None, scanner: BatchScanner | None = None) -> None:
        self.db = db
        self.after_batch = after_batch
        self.scanner = scanner or BatchScanner(db)

    # Thử chốt; True khi chính lần gọi này chốt đợt. Sau khi chốt: dọn dẹp rồi kích hoạt đợt waiting.
    # Chốt lỗi: ghi nhật ký lỗi (D-281) rồi trả False để vòng sau thử lại, không chặn các đợt khác.
    def try_close(self, batch_id: str) -> bool:
        try:
            closed = self._close(batch_id)
        except Exception as exc:
            self._batch_failed(batch_id, exc, "batch.close", "batch_close_failed")
            return False
        if closed:
            self._run_after_batch()
            self.activate_next()
        return closed

    # Ghi error_log + ops_event (`event_kind`) cho lỗi chốt/quét đợt; cùng lỗi chỉ ghi lại sau 10 phút (vòng lặp mỗi giây).
    def _batch_failed(self, batch_id: str, exc: Exception, default_stage: str, event_kind: str) -> None:
        report = ErrorReport.from_exception(exc, default_stage)
        try:
            with self.db.tx() as conn:
                error_id = ErrorLog.record(conn, "worker", report, batch_id=batch_id, dedupe_minutes=10)
                if error_id is not None:
                    Repo.ops_event(conn, event_kind, "error", None, None, batch_id,
                                   {"error": report.summary()[:500], "error_id": error_id, "stage": report.stage})
        except Exception:
            log.exception("không ghi được nhật ký lỗi chốt đợt", extra={"ctx": {"batch_id": batch_id, "stage": report.stage}})

    # Một transaction: kiểm điều kiện -> ảnh đợt -> servers_absent -> batch_completed -> completed + NOTIFY.
    def _close(self, batch_id: str) -> bool:
        with self.db.tx() as conn:
            if not conn.execute("SELECT pg_try_advisory_xact_lock(%s, hashtext(%s))", (CLOSE_LOCK, batch_id)).fetchone()[0]:
                return False
            row = conn.execute("SELECT status FROM ingest_batch WHERE batch_id = %s", (batch_id,)).fetchone()
            if row is None or row[0] != "processing" or not self._closable(conn, batch_id):
                return False
            timings: dict[str, float] = {}
            with stage("batch.close.image"):
                self._timed(timings, "snapshot_image", self._write_image, conn, batch_id)
            with stage("batch.close.absent"):
                self._timed(timings, "servers_absent", self._absent, conn, batch_id)
            with stage("batch.close.summary"):
                summary = self._summary(conn, batch_id)
                Repo.ops_event(conn, "batch_completed", "info", None, None, batch_id, {**summary, "timings_s": timings})
            with stage("batch.close.complete"):
                self._complete(conn, batch_id, summary)
        return True

    # Mọi file ở trạng thái cuối và mọi việc đánh giá `done|failed` (D-063).
    @staticmethod
    def _closable(conn, batch_id: str) -> bool:
        files = [r[0] for r in conn.execute("SELECT status FROM ingest_file WHERE batch_id = %s", (batch_id,))]
        evals = [r[0] for r in conn.execute("SELECT status FROM eval_queue WHERE batch_id = %s", (batch_id,))]
        return bool(files) and batch_closable(files, evals)

    # Đo thời gian một bước và ghi vào `timings`.
    @staticmethod
    def _timed(timings: dict, name: str, fn, *args) -> None:
        t = time.perf_counter()
        fn(*args)
        timings[name] = round(time.perf_counter() - t, 4)

    # Ảnh đợt (D-075): ghi lại (thay ảnh cũ nếu đợt được mở lại) từ finding_state/edge_state của server `active`.
    @staticmethod
    def _write_image(conn, batch_id: str) -> None:
        for t in ("batch_server_summary", "batch_open_finding", "batch_open_edge"):
            conn.execute(f"DELETE FROM {t} WHERE batch_id = %s", (batch_id,))
        conn.execute(
            "INSERT INTO batch_server_summary(batch_id, server_id, snapshot_status, collected_at, open_by_severity, open_edges, "
            "config_version_id) "
            "SELECT %(b)s, sv.server_id, sn.status, sn.collected_at, "
            f"COALESCE((SELECT jsonb_object_agg(sev, n) FROM (SELECT COALESCE(last_severity, '?') AS sev, count(*) AS n "
            f"FROM finding_state f WHERE f.server_id = sv.server_id AND f.status IN {OPEN_STATES} GROUP BY 1) x), '{{}}'::jsonb), "
            f"(SELECT count(*) FROM edge_state e WHERE e.server_id = sv.server_id AND e.status IN {OPEN_STATES}), "
            "(SELECT q.config_version_id FROM eval_queue q WHERE q.snapshot_id = sn.snapshot_id ORDER BY q.queue_id DESC LIMIT 1) "
            "FROM server sv JOIN LATERAL (SELECT snapshot_id, status, collected_at FROM snapshot WHERE server_id = sv.server_id "
            "ORDER BY collected_at DESC, snapshot_id DESC LIMIT 1) sn ON true WHERE sv.status = 'active'", {"b": batch_id})
        with stage("batch.close.score"):
            BatchCloser._score_hosts(conn, batch_id)
        conn.execute(
            "INSERT INTO batch_open_finding(batch_id, server_id, finding_key, policy_code, severity, status, last_run_id) "
            f"SELECT %s, f.server_id, f.finding_key, f.policy_code, f.last_severity, f.status, f.last_run_id FROM finding_state f "
            f"JOIN server sv USING (server_id) WHERE sv.status = 'active' AND f.status IN {OPEN_STATES}", (batch_id,))
        conn.execute(
            "INSERT INTO batch_open_edge(batch_id, server_id, edge_key, last_run_id) "
            f"SELECT %s, e.server_id, e.edge_key, e.last_run_id FROM edge_state e JOIN server sv USING (server_id) "
            f"WHERE sv.status = 'active' AND e.status IN {OPEN_STATES}", (batch_id,))

    # Ghi host_score/host_band cho từng server của đợt từ open_by_severity, theo trọng số/mốc của cấu hình đã dùng khi đánh giá.
    @staticmethod
    def _score_hosts(conn, batch_id: str) -> None:
        scorers: dict = {}
        rows = conn.execute("SELECT server_id, open_by_severity, config_version_id FROM batch_server_summary "
                            "WHERE batch_id = %s", (batch_id,)).fetchall()
        for server_id, by_sev, cfg_id in rows:
            if cfg_id not in scorers:
                r = conn.execute("SELECT content FROM risk_config_version WHERE config_version_id = %s", (cfg_id,)).fetchone()
                scorers[cfg_id] = HostScorer.from_content(r[0] if r else None)
            score, band = scorers[cfg_id].evaluate(by_sev)
            conn.execute("UPDATE batch_server_summary SET host_score = %s, host_band = %s WHERE batch_id = %s AND server_id = %s",
                         (score, band, batch_id, server_id))

    # So với đợt `completed` liền trước (nếu có) -> ops_event(servers_absent) (D-053).
    @staticmethod
    def _absent(conn, batch_id: str) -> None:
        prev = conn.execute("SELECT batch_id FROM ingest_batch WHERE status = 'completed' AND batch_id <> %s "
                            "ORDER BY completed_at DESC, batch_id DESC LIMIT 1", (batch_id,)).fetchone()
        if prev:
            record_absent(conn, batch_id, prev[0])

    # Số file theo trạng thái, số việc đánh giá lỗi.
    @staticmethod
    def _summary(conn, batch_id: str) -> dict:
        files = dict(conn.execute("SELECT status, count(*) FROM ingest_file WHERE batch_id = %s GROUP BY 1", (batch_id,)).fetchall())
        failed_eval = conn.execute("SELECT count(*) FROM eval_queue WHERE batch_id = %s AND status = 'failed'", (batch_id,)).fetchone()[0]
        return {"files": files, "files_total": sum(files.values()), "eval_failed": failed_eval}

    # Đặt đợt `completed` + cộng số đếm; NOTIFY batch_completed (phát khi commit).
    @staticmethod
    def _complete(conn, batch_id: str, s: dict) -> None:
        f = s["files"]
        conn.execute(
            "UPDATE ingest_batch SET status = 'completed', completed_at = clock_timestamp(), finished_at = clock_timestamp(), "
            "files_total = %s, loaded = %s, duplicate = %s, rejected_stale = %s, failed = %s, collection_failed = %s, "
            "eval_failed = %s WHERE batch_id = %s",
            (s["files_total"], f.get("loaded", 0), f.get("skipped_duplicate", 0), f.get("rejected_stale", 0), f.get("failed", 0),
             f.get("collection_failed", 0), s["eval_failed"], batch_id))
        conn.execute("NOTIFY batch_completed")

    # Chạy dọn dẹp sau đợt; lỗi chỉ ghi log (không làm hỏng việc chốt).
    def _run_after_batch(self) -> None:
        if self.after_batch is None:
            return
        try:
            from datetime import datetime, timezone
            self.after_batch.after_batch(datetime.now(timezone.utc))
        except Exception as exc:
            report = ErrorReport.from_exception(exc, "batch.maintenance")
            try:
                with self.db.tx() as conn:
                    ErrorLog.record(conn, "worker", report, dedupe_minutes=10)
            except Exception:
                log.exception("dọn dẹp sau đợt lỗi")

    # Đợt `waiting` sớm nhất -> `processing` và quét, nếu không còn đợt nào đang `processing`. Trả đợt được kích hoạt.
    def activate_next(self) -> str | None:
        with self.db.tx() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s, %s)", SUBMIT_LOCK)
            if conn.execute("SELECT 1 FROM ingest_batch WHERE status = 'processing' LIMIT 1").fetchone():
                return None
            row = conn.execute("UPDATE ingest_batch SET status = 'processing', started_at = now() WHERE batch_id = ("
                               "SELECT batch_id FROM ingest_batch WHERE status = 'waiting' ORDER BY submitted_at, batch_id LIMIT 1) "
                               "RETURNING batch_id").fetchone()
        if row:
            self.scanner.scan(row[0])
        return row[0] if row else None

    # Thử chốt mọi đợt đang `processing`, quét file mới của đợt còn chạy và kích hoạt đợt kế tiếp; trả danh sách đợt vừa chốt.
    def tick(self) -> list[str]:
        with self.db.tx() as conn:
            ids = [r[0] for r in conn.execute("SELECT batch_id FROM ingest_batch WHERE status = 'processing' ORDER BY submitted_at")]
        closed = [b for b in ids if self.try_close(b)]
        for b in ids:  # file Web nộp/requeue vào đợt đang chạy chưa được quét (Web không quét header, D-238)
            if b not in closed:
                try:  # quét một đợt lỗi không chặn các đợt khác; lỗi vào error_log (D-281)
                    self.scanner.scan(b)
                except Exception as exc:
                    self._batch_failed(b, exc, "scan", "batch_scan_failed")
        self.activate_next()
        return closed
