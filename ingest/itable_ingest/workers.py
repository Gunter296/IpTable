"""LoadWorker (nạp một file/transaction) và RetryingEvalWorker (Engine + retry), kèm heartbeat nền."""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from itable_loader.db import Database
from itable_loader.engine_runner import EngineOutcome, EngineRunner
from itable_loader.ingest import SnapshotIngestor
from itable_loader.parser_bridge import load_registry
from itable_loader.repo import Repo
from itable_loader.worker import EvalWorker

from .policy import ErrorKind, classify, next_attempt
from .queue import Job, JobQueue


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

    # Parse (ngoài transaction) rồi nạp trong transaction; lỗi -> phân loại và ghi retry/failed.
    def _process(self, job: Job) -> None:
        try:
            doc = self.parser.build(Path(job.source_path or ""))
            with self.db.tx() as conn:
                self.ingestor.ingest_in(conn, doc, job.batch_id or "", job.file_name or "", job.job_id)
        except Exception as exc:
            self.last_error = classify(exc, None)
            self.queue.fail(job, self.last_error, f"{type(exc).__name__}: {exc}")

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

    # Engine lỗi: ghi retry (pending + next_attempt_at) hoặc failed; attempts đã tăng khi bắt đầu xử lý.
    def _engine_failed(self, conn, item: dict, outcome: EngineOutcome) -> None:
        kind = self.last_error = classify(None, outcome.exit_code)
        failures = conn.execute("SELECT attempts FROM eval_queue WHERE queue_id = %s", (item["queue_id"],)).fetchone()[0] - 1
        Repo.ops_event(conn, "engine_failed", "error", item["server_id"], item["snapshot_id"], item["batch_id"],
                       {"exit_code": outcome.exit_code, "error": outcome.error})
        self._settle(conn, item, kind, failures, outcome.error or "engine failed")

    # Lỗi ngoài Engine (bug, DB): phân loại theo exception, ghi ở transaction riêng.
    def _mark_failed(self, queue_id: int, error: str, kind: str, exc: BaseException | None = None) -> None:
        with self.db.tx() as conn:
            item = dict(zip(("queue_id", "batch_id", "attempts"), conn.execute(
                "SELECT queue_id, batch_id, attempts FROM eval_queue WHERE queue_id = %s", (queue_id,)).fetchone()))
            item.update(server_id=None, snapshot_id=None)
            self.last_error = classify(exc, None)
            self._settle(conn, item, self.last_error, item["attempts"], error)

    # Đặt trạng thái việc theo lượt retry còn lại.
    def _settle(self, conn, item: dict, kind: ErrorKind, failures: int, error: str) -> None:
        when = next_attempt(kind, failures, datetime.now(timezone.utc), **self._args)
        transient = kind in (ErrorKind.TRANSIENT_DB, ErrorKind.TRANSIENT_EVAL)
        if when is not None:
            conn.execute("UPDATE eval_queue SET status = 'pending', next_attempt_at = %s, error = %s, error_kind = 'transient', "
                         "claimed_at = NULL WHERE queue_id = %s", (when, error[:2000], item["queue_id"]))
            return
        conn.execute("UPDATE eval_queue SET status = 'failed', error = %s, error_kind = %s, finished_at = now(), "
                     "claimed_at = NULL, attempts = GREATEST(attempts, %s) WHERE queue_id = %s",
                     (error[:2000], "transient" if transient else "permanent", failures + 1, item["queue_id"]))
        if transient:
            Repo.ops_event(conn, "eval_retry_exhausted", "warning", item["server_id"], item["snapshot_id"],
                           item["batch_id"], {"attempts": failures + 1, "error": error[:500]})
        elif kind == ErrorKind.DISK_FULL:
            Repo.ops_event(conn, "disk_full", "error", item["server_id"], item["snapshot_id"], item["batch_id"],
                           {"error": error[:500]})
