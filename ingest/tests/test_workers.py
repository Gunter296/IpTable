"""Task 5: hàng đợi và worker."""
from __future__ import annotations

import threading
import time
from datetime import timedelta

import psycopg
import pytest

from conftest import q
from fake_engine import FakeEngine
from helpers import make_folder
from itable_ingest.batches import BatchService
from itable_ingest.policy import ErrorKind
from itable_ingest.queue import JobQueue
from itable_ingest.workers import LoadWorker, RetryingEvalWorker
from itable_loader.parser_bridge import load_registry
from itable_parser.assembler import SnapshotAssembler

pytestmark = pytest.mark.db
BATCH = "2026-11-11T02:10"


@pytest.fixture(scope="module")
def parser():
    return SnapshotAssembler(load_registry())


# Nộp một thư mục `n` file thành đợt processing.
def submitted(db, tmp_path, n=3, **kw):
    BatchService(db).submit(make_folder(tmp_path / "f", n, **kw), n + kw.get("failed", 0), "local", "f")


def due(db, table="ingest_file"):
    with db.tx() as c:
        c.execute(f"UPDATE {table} SET next_attempt_at = now() - interval '1 second' WHERE next_attempt_at IS NOT NULL "
                  f"AND next_attempt_at <> 'infinity'")


def test_claim_skips_locked(db, tmp_path):
    submitted(db, tmp_path, 20)
    got: list[int] = []
    lock = threading.Lock()

    def run(name):
        queue = JobQueue(db, "ingest_file")
        while (job := queue.claim(name)):
            with lock:
                got.append(job.job_id)
            time.sleep(0.001)

    ts = [threading.Thread(target=run, args=(f"w{i}",)) for i in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(got) == 20 and len(set(got)) == 20


def test_claim_ignores_waiting_batch(db, tmp_path):
    svc = BatchService(db)
    svc.submit(make_folder(tmp_path / "a", 1, minute="02:10"), 1, "local", "a")
    svc.submit(make_folder(tmp_path / "b", 1, minute="03:10"), 1, "local", "b")
    queue = JobQueue(db, "ingest_file")
    assert queue.claim("w").batch_id == BATCH
    assert queue.claim("w") is None


def test_load_worker_loads_and_enqueues_eval(db, tmp_path, parser):
    submitted(db, tmp_path, 3, failed=1)
    w = LoadWorker(db, parser, "w1", heartbeat_s=1)
    while w.run_once():
        pass
    assert q(db, "SELECT status, count(*) FROM ingest_file GROUP BY 1 ORDER BY 1") == [("collection_failed", 1), ("loaded", 3)]
    assert q(db, "SELECT count(*), count(DISTINCT batch_id) FROM eval_queue") == [(4, 1)]
    assert q(db, "SELECT count(*) FROM ingest_file WHERE claimed_by IS NOT NULL") == [(0,)]


def test_transient_db_backoff_written(db, tmp_path, parser, monkeypatch):
    submitted(db, tmp_path, 1)
    w = LoadWorker(db, parser, "w1", heartbeat_s=1)
    monkeypatch.setattr(w.ingestor, "ingest_in", lambda *a, **k: (_ for _ in ()).throw(psycopg.OperationalError("lost")))
    assert w.run_once()
    row = q(db, "SELECT status, attempts, error_kind, next_attempt_at > now() + interval '30 seconds' FROM ingest_file")
    assert row == [("queued", 1, "transient", True)]
    assert w.run_once() is False                       # chưa tới hạn thử lại
    for _ in range(4):                                 # lần 2..5 thất bại tiếp
        due(db)
        assert w.run_once()
    assert q(db, "SELECT status, attempts FROM ingest_file") == [("queued", 5)]
    due(db)
    assert w.run_once()                                # hết lượt
    assert q(db, "SELECT status, error_kind FROM ingest_file") == [("failed", "transient")]
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'file_retry_exhausted'") == [(1,)]


def test_permanent_no_retry(db, tmp_path, parser):
    submitted(db, tmp_path, 1)
    with db.tx() as c:
        c.execute("UPDATE ingest_file SET source_path = '/nonexistent/x.txt'")
    LoadWorker(db, parser, "w1", heartbeat_s=1).run_once()
    assert q(db, "SELECT status, error_kind, attempts FROM ingest_file") == [("failed", "permanent", 1)]
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'file_failed'") == [(1,)]


def test_status_in_same_tx(db, tmp_path, parser, monkeypatch):
    submitted(db, tmp_path, 1)
    w = LoadWorker(db, parser, "w1", heartbeat_s=1)
    monkeypatch.setattr(w.ingestor, "_write_aux", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    w.run_once()
    assert q(db, "SELECT count(*) FROM snapshot") == [(0,)]
    assert q(db, "SELECT status, error_kind FROM ingest_file") == [("failed", "permanent")]


def test_killed_worker_reset_after_stale(db, tmp_path, parser):
    submitted(db, tmp_path, 1)
    queue = JobQueue(db, "ingest_file")
    job = queue.claim("dead-worker")                   # worker bị giết sau khi lấy việc: không bao giờ kết thúc
    assert job and q(db, "SELECT status FROM ingest_file") == [("processing",)]
    assert queue.reset_stale(timedelta(seconds=120)) == 0
    with db.tx() as c:
        c.execute("UPDATE ingest_file SET claimed_at = now() - interval '3 minutes'")
    assert queue.reset_stale(timedelta(seconds=120)) == 1
    assert q(db, "SELECT status, attempts FROM ingest_file") == [("queued", 0)]
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'stale_claim_reset'") == [(1,)]
    assert LoadWorker(db, parser, "w2", heartbeat_s=1).run_once()
    assert q(db, "SELECT status FROM ingest_file") == [("loaded",)]
    assert q(db, "SELECT count(*) FROM snapshot") == [(1,)]


def test_heartbeat_keeps_claim_fresh(db, tmp_path):
    from itable_ingest.workers import Heartbeat
    submitted(db, tmp_path, 1)
    queue = JobQueue(db, "ingest_file")
    job = queue.claim("w")
    with db.tx() as c:
        c.execute("UPDATE ingest_file SET claimed_at = now() - interval '3 minutes'")
    with Heartbeat(queue, job.job_id, 0.05):
        time.sleep(0.3)
    assert queue.reset_stale(timedelta(seconds=120)) == 0


def test_release_keeps_attempts(db, tmp_path):
    submitted(db, tmp_path, 1)
    queue = JobQueue(db, "ingest_file")
    job = queue.claim("w")
    queue.release(job)
    assert q(db, "SELECT status, attempts FROM ingest_file") == [("queued", 0)]


# Nạp một snapshot thật vào đợt rồi để eval_queue có việc `pending`.
def loaded_one(db, tmp_path, parser):
    submitted(db, tmp_path, 1)
    LoadWorker(db, parser, "w", heartbeat_s=1).run_once()


def test_engine_exit3_once(db, tmp_path, parser):
    loaded_one(db, tmp_path, parser)
    eng = FakeEngine(db).add(fail="boom", exit_code=3).add(fail="boom", exit_code=3)
    w = RetryingEvalWorker(db, eng)
    assert w.run_once()
    assert q(db, "SELECT status, attempts, error_kind FROM eval_queue") == [("pending", 1, "transient")]
    assert w.run_once() is False
    due(db, "eval_queue")
    assert w.run_once()
    assert q(db, "SELECT status, attempts FROM eval_queue") == [("failed", 2)]
    assert q(db, "SELECT severity FROM ops_event WHERE kind = 'eval_retry_exhausted'") == [("warning",)]


def test_engine_exit2_five_retries(db, tmp_path, parser):
    loaded_one(db, tmp_path, parser)
    w = RetryingEvalWorker(db, FakeEngine(db, [__import__("fake_engine").Scenario(fail="db", exit_code=2) for _ in range(6)]))
    for i in range(6):
        due(db, "eval_queue")
        assert w.run_once()
    assert q(db, "SELECT status, attempts, error_kind FROM eval_queue") == [("failed", 6, "transient")]


def test_eval_permanent_no_retry(db, tmp_path, parser):
    loaded_one(db, tmp_path, parser)
    w = RetryingEvalWorker(db, FakeEngine(db).add(fail="bad input", exit_code=1))
    w.run_once()
    assert q(db, "SELECT status, error_kind, attempts FROM eval_queue") == [("failed", "permanent", 1)]
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'eval_retry_exhausted'") == [(0,)]


def test_eval_success_unchanged(db, tmp_path, parser):
    loaded_one(db, tmp_path, parser)
    w = RetryingEvalWorker(db, FakeEngine(db))
    assert w.run_once() and q(db, "SELECT status FROM eval_queue") == [("done",)]


def test_error_kind_enum_values():
    assert ErrorKind.TRANSIENT_DB.value == "transient_db"
