"""LoadWorker (nạp một file/transaction) và RetryingEvalWorker (Engine + retry), kèm heartbeat nền."""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from itable_loader.db import Database
from itable_loader.engine_runner import EngineOutcome, EngineRunner
from itable_loader.errorlog import ErrorReport, stage
from itable_loader.ingest import SnapshotIngestor
from itable_loader.parser_bridge import load_registry
from itable_loader.repo import Repo
from itable_loader.worker import EvalWorker

from .policy import ErrorKind, classify, next_attempt
from .queue import Job, JobQueue

log = logging.getLogger(__name__)


class Heartbeat:
    """Thread nền gọi `queue.heartbeat` mỗi `interval_s` giây khi đang giữ một việc (context manager)."""

    def __init__(self, queue: JobQueue, job_id: int, interval_s: float) -> None:
        self._queue, self._job_id, self._interval = queue, job_id, interval_s
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    # Vòng lặp: đợi interval rồi cập nhật cho tới khi dừng.
    def _loop(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                self._queue.heartbeat(self._job_id)
            except Exception:  # DB tạm lỗi: lần sau thử lại; việc bị reset_stale nếu quá hạn
                log.warning("heartbeat lỗi", exc_info=True, extra={"ctx": {"job_id": self._job_id}})
                continue

    def __enter__(self) -> "Heartbeat":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._thread.join(timeout=5)


class LoadWorker:
    """Lấy một ingest_file, parse, nạp và cập nhật trạng thái trong cùng một transaction (spec 7.1)."""

    def __init__(self, db: Database, parser, worker_id: str, heartbeat_s: float = 30.0,
                 queue: JobQueue | None = None, ingestor: SnapshotIngestor | None = None) -> None:
        self.db = db
        self.parser = parser                        # SnapshotAssembler (có .build và .registry)
        self.worker_id = worker_id
        self.heartbeat_s = heartbeat_s
        self.queue = queue or JobQueue(db, "ingest_file")
        self.ingestor = ingestor or SnapshotIngestor(db, parser.registry)
        self._synced = False
        self.last_error: ErrorKind | None = None     # loại lỗi của việc vừa xử lý (None = thành công)

    # Xử lý một việc; False khi không có việc.
    def run_once(self) -> bool:
        job = self.queue.claim(self.worker_id)
        self.last_error = None
        if job is None:
            return False
        self._sync_sections()
        with Heartbeat(self.queue, job.job_id, self.heartbeat_s):
            self._process(job)
        return True

    # Parse (ngoài transaction) rồi nạp trong transaction; lỗi -> phân loại, ghi retry/failed kèm bước và traceback (D-281).
    def _process(self, job: Job) -> None:
        try:
            with stage("parse"):
                doc = self.parser.build(Path(job.source_path or ""))
            with stage("load.commit"):
                with self.db.tx() as conn:
                    with stage("load"):
                        self.ingestor.ingest_in(conn, doc, job.batch_id or "", job.file_name or "", job.job_id)
        except Exception as exc:
            self.last_error = classify(exc, None)
            report = ErrorReport.from_exception(exc, "load", worker=self.worker_id, source_path=job.source_path,
                                                retry_class=self.last_error.value)
            self.queue.fail(job, self.last_error, report.summary(), report=report)

    # Đồng bộ bảng section_def một lần mỗi tiến trình (FK của manifest_section).
    def _sync_sections(self) -> None:
        if not self._synced:
            with self.db.tx() as conn:
                Repo.sync_section_defs(conn, self.parser.registry)
            self._synced = True


class RetryingEvalWorker(EvalWorker):
    """EvalWorker của Loader + retry theo phân loại lỗi (Engine mã 2 -> DB 5 lần, mã 3 -> 1 lần, mã 1 -> không)."""

    def __init__(self, db: Database, engine: EngineRunner, db_backoff: tuple[int, ...] | None = None,
                 eval_backoff: tuple[int, ...] | None = None) -> None:
        super().__init__(db, engine)
        self.last_error: ErrorKind | None = None
        self._args = {k: v for k, v in (("db_backoff", db_backoff), ("eval_backoff", eval_backoff)) if v}

    # Xử lý một việc; `last_error` được đặt lại trước mỗi việc.
    def run_once(self) -> bool:
        self.last_error = None
        return super().run_once()

    # Engine lỗi: ghi error_log (bước, stack, đuôi stderr) rồi retry (pending + next_attempt_at) hoặc failed (D-281).
    def _engine_failed(self, conn, item: dict, outcome: EngineOutcome) -> None:
        kind = self.last_error = classify(None, outcome.exit_code)
        failures = conn.execute("SELECT attempts FROM eval_queue WHERE queue_id = %s", (item["queue_id"],)).fetchone()[0] - 1
        report = outcome.report(item["snapshot_id"])
        error_id = self._log_error(conn, item, report, kind.value)
        Repo.ops_event(conn, "engine_failed", "error", item["server_id"], item["snapshot_id"], item["batch_id"],
                       {"exit_code": outcome.exit_code, "error": outcome.error, "error_id": error_id, "stage": report.stage})
        self._settle(conn, item, kind, failures, report.summary(), {"error_id": error_id, "stage": report.stage})

    # Lỗi ngoài Engine (bug, DB): phân loại theo exception, ghi error_log có traceback ở transaction riêng;
    # lỗi cố định (không thử lại) sinh ops_event(eval_failed) để người vận hành thấy ngay.
    def _mark_failed(self, queue_id: int, error: str, kind: str, exc: BaseException | None = None,
                     report: ErrorReport | None = None) -> None:
        report = report or ErrorReport(stage="eval", error_type="Error", message=error)
        with self.db.tx() as conn:
            item = self._queue_item(conn, queue_id)
            self.last_error = classify(exc, None)
            error_id = self._log_error(conn, item, report, self.last_error.value)
            ref = {"error_id": error_id, "stage": report.stage}
            status = self._settle(conn, item, self.last_error, item["attempts"], error, ref)
            if status == "failed" and self.last_error == ErrorKind.PERMANENT:
                Repo.ops_event(conn, "eval_failed", "error", item["server_id"], item["snapshot_id"], item["batch_id"],
                               {"error": error[:500], **ref})

    # Đặt trạng thái việc theo lượt retry còn lại; trả 'pending' hoặc 'failed'. `ref` (error_id, stage) đi kèm ops_event.
    def _settle(self, conn, item: dict, kind: ErrorKind, failures: int, error: str, ref: dict | None = None) -> str:
        ref = ref or {}
        when = next_attempt(kind, failures, datetime.now(timezone.utc), **self._args)
        transient = kind in (ErrorKind.TRANSIENT_DB, ErrorKind.TRANSIENT_EVAL)
        if when is not None:
            conn.execute("UPDATE eval_queue SET status = 'pending', next_attempt_at = %s, error = %s, error_kind = 'transient', "
                         "claimed_at = NULL WHERE queue_id = %s", (when, error[:2000], item["queue_id"]))
            return "pending"
        conn.execute("UPDATE eval_queue SET status = 'failed', error = %s, error_kind = %s, finished_at = now(), "
                     "claimed_at = NULL, attempts = GREATEST(attempts, %s) WHERE queue_id = %s",
                     (error[:2000], "transient" if transient else "permanent", failures + 1, item["queue_id"]))
        if transient:
            Repo.ops_event(conn, "eval_retry_exhausted", "warning", item["server_id"], item["snapshot_id"],
                           item["batch_id"], {"attempts": failures + 1, "error": error[:500], **ref})
        elif kind == ErrorKind.DISK_FULL:
            Repo.ops_event(conn, "disk_full", "error", item["server_id"], item["snapshot_id"], item["batch_id"],
                           {"error": error[:500], **ref})
        return "failed"
