"""Tiến trình con của bench: worker có đo thời gian từng bước và RSS đỉnh (chạy bằng spawn)."""
from __future__ import annotations

import resource
import time
from pathlib import Path

from itable_loader.db import Database
from itable_loader.engine_runner import EngineOutcome, SubprocessEngine
from itable_loader.parser_bridge import load_registry

from itable_ingest.policy import classify
from itable_ingest.queue import Job
from itable_ingest.workers import LoadWorker, RetryingEvalWorker


class TimedLoadWorker(LoadWorker):
    """LoadWorker cộng dồn thời gian parse, ghi DB (chưa commit) và commit."""

    def __init__(self, *a, **kw) -> None:
        super().__init__(*a, **kw)
        self.stats = {"jobs": 0, "errors": 0, "parse_s": 0.0, "db_write_s": 0.0, "commit_s": 0.0}

    # Giống LoadWorker._process nhưng tách đo parse / ghi / commit.
    def _process(self, job: Job) -> None:
        t0 = time.perf_counter()
        conn = None
        try:
            doc = self.parser.build(Path(job.source_path or ""))
            t1 = time.perf_counter()
            conn = self.db.connect()
            self.ingestor.ingest_in(conn, doc, job.batch_id or "", job.file_name or "", job.job_id)
            t2 = time.perf_counter()
            conn.commit()
            t3 = time.perf_counter()
            self.stats["jobs"] += 1
            self.stats["parse_s"] += t1 - t0
            self.stats["db_write_s"] += t2 - t1
            self.stats["commit_s"] += t3 - t2
        except Exception as exc:
            self.stats["errors"] += 1
            if conn is not None:
                conn.rollback()
            self.last_error = classify(exc, None)
            self.queue.fail(job, self.last_error, f"{type(exc).__name__}: {exc}")
        finally:
            if conn is not None:
                conn.close()


class TimedEngine:
    """Bọc một EngineRunner, cộng dồn thời gian gọi Engine."""

    def __init__(self, inner) -> None:
        self.inner, self.seconds, self.calls = inner, 0.0, 0

    # Gọi Engine thật/giả và đo.
    def run(self, snapshot_id: int, config_version: int | None = None) -> EngineOutcome:
        t = time.perf_counter()
        try:
            return self.inner.run(snapshot_id, config_version)
        finally:
            self.seconds += time.perf_counter() - t
            self.calls += 1


# RSS đỉnh (MB) của tiến trình hiện tại và của các tiến trình con đã kết thúc (binary Engine).
def peak_rss_mb() -> tuple[float, float]:
    own = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    kids = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
    return round(own, 1), round(kids, 1)


# Thân tiến trình con: dựng worker theo `kind`, chạy tới hết việc, gửi thống kê về `out`.
def child_main(kind: str, wid: str, cfg: dict, out) -> None:
    db = Database(cfg["dsn"], cfg["schema"])
    t0 = time.perf_counter()
    if kind == "load":
        from itable_parser.assembler import SnapshotAssembler
        worker, engine = TimedLoadWorker(db, SnapshotAssembler(load_registry()), wid, heartbeat_s=30), None
    else:
        if cfg["engine"] == "real":
            inner = SubprocessEngine(cfg["engine_dsn"], cfg["engine_bin"], schemas=cfg["schemas"])
        else:
            from fake_engine import FakeEngine
            inner = FakeEngine(db)
        engine = TimedEngine(inner)
        worker = RetryingEvalWorker(db, engine)
    while worker.run_once():
        pass
    stats = dict(getattr(worker, "stats", {}))
    if engine is not None:
        stats.update(jobs=engine.calls, engine_s=engine.seconds)
    own, kids = peak_rss_mb()
    out.put({"kind": kind, "wid": wid, "busy_s": time.perf_counter() - t0, "peak_rss_mb": own, "child_rss_mb": kids, **stats})
