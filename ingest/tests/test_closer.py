"""Task 7: chốt đợt và ảnh đợt."""
from __future__ import annotations

import threading

import pytest

from conftest import q
from fake_engine import FakeEngine
from helpers import make_folder, write_snapshot
from itable_ingest.batches import BatchService
from itable_ingest.closer import BatchCloser, current_batch
from itable_ingest.workers import LoadWorker, RetryingEvalWorker
from itable_loader.parser_bridge import load_registry
from itable_parser.assembler import SnapshotAssembler

pytestmark = pytest.mark.db


@pytest.fixture(scope="module")
def parser():
    return SnapshotAssembler(load_registry())


# Chạy load worker rồi eval worker tới hết việc.
def drain(db, parser, engine=None):
    lw = LoadWorker(db, parser, "lw", heartbeat_s=1)
    while lw.run_once():
        pass
    ew = RetryingEvalWorker(db, engine or FakeEngine(db))
    while ew.run_once():
        pass


def run_batch(db, parser, folder, n, engine=None):
    r = BatchService(db).submit(folder, n, "local", str(folder))
    drain(db, parser, engine)
    return r.batch_id


def test_sample_batch_completed(db, tmp_path, parser):
    eng = FakeEngine(db)
    for i in range(74):
        eng.add(findings=[(f"k{i}", "PUB-MGMT", "High")] if i % 2 == 0 else [], edges=[(f"e{i}", "ip")] if i % 3 == 0 else [])
    folder = make_folder(tmp_path / "c", 73, failed=1)
    b = run_batch(db, parser, folder, 74, eng)
    assert BatchCloser(db).try_close(b) is True
    assert q(db, "SELECT status, files_total, loaded, collection_failed, failed FROM ingest_batch") == [("completed", 74, 73, 1, 0)]
    assert q(db, "SELECT count(*) FROM batch_server_summary") == [(74,)]
    assert q(db, "SELECT count(*) FROM batch_open_finding")[0][0] > 0 and q(db, "SELECT count(*) FROM batch_open_edge")[0][0] > 0
    ev = q(db, "SELECT payload->'files', payload->'timings_s' ? 'snapshot_image' FROM ops_event WHERE kind = 'batch_completed'")
    assert len(ev) == 1 and ev[0][0]["loaded"] == 73 and ev[0][1] is True
    assert q(db, "SELECT open_by_severity->>'High' FROM batch_server_summary s JOIN server USING (server_id) "
                 "WHERE ip = '10.0.0.1'")[0][0] is not None
    assert current_batch(db) == b


def test_close_writes_host_score_and_band(db, tmp_path, parser):
    eng = FakeEngine(db)
    for i in range(3):
        eng.add(findings=[(f"c{i}", "PUB-MGMT", "Critical"), (f"h{i}", "BROAD-MGMT", "High")])
    b = run_batch(db, parser, make_folder(tmp_path / "c", 3), 3, eng)
    assert BatchCloser(db).try_close(b) is True
    # mỗi server: 1 Critical (20) + 1 High (10) = 30 → hạng medium
    assert q(db, "SELECT DISTINCT host_score, host_band FROM batch_server_summary") == [(30, "medium")]


def test_no_close_while_jobs_held(db, tmp_path, parser):
    b = BatchService(db).submit(make_folder(tmp_path / "c", 3), 3, "local", "c").batch_id
    closer = BatchCloser(db)
    assert closer.try_close(b) is False                         # file còn queued (ví dụ cầu chì đang mở)
    LoadWorker(db, parser, "lw", heartbeat_s=1).run_once()
    assert closer.try_close(b) is False
    drain(db, parser)
    with db.tx() as c:                                          # một việc đánh giá bị giữ lại chờ retry
        c.execute("UPDATE eval_queue SET status = 'pending', next_attempt_at = now() + interval '1 hour' "
                  "WHERE queue_id = (SELECT min(queue_id) FROM eval_queue)")
    assert closer.try_close(b) is False
    assert q(db, "SELECT status FROM ingest_batch") == [("processing",)]


def test_close_once_concurrent(db, tmp_path, parser):
    b = run_batch(db, parser, make_folder(tmp_path / "c", 5), 5)
    results: list[bool] = []
    barrier = threading.Barrier(4)

    def go():
        barrier.wait()
        results.append(BatchCloser(db).try_close(b))

    ts = [threading.Thread(target=go) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert results.count(True) == 1
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'batch_completed'") == [(1,)]


def test_snapshot_consistent_during_next_batch(db, tmp_path, parser):
    b1 = run_batch(db, parser, make_folder(tmp_path / "a", 3, minute="02:10"), 3,
                   FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High")]))
    closer = BatchCloser(db)
    assert closer.try_close(b1)
    image = q(db, "SELECT server_id, open_by_severity::text FROM batch_server_summary ORDER BY 1")
    d2 = tmp_path / "b"
    d2.mkdir()
    write_snapshot(d2, "10.0.0.1", "2026-11-11T03:10:00Z", extra_rules=2)
    r2 = BatchService(db).submit(d2, 1, "local", "b")
    assert r2.status == "processing"
    drain(db, parser, FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High"), ("k2", "DUPLICATE", "Low")]))
    assert current_batch(db) == b1
    assert q(db, "SELECT server_id, open_by_severity::text FROM batch_server_summary WHERE batch_id = %s ORDER BY 1", b1) == image


def test_absent_only_after_completed(db, tmp_path, parser):
    b1 = run_batch(db, parser, make_folder(tmp_path / "a", 2, minute="02:10"), 2)
    closer = BatchCloser(db)
    closer.try_close(b1)
    d2 = tmp_path / "b"
    d2.mkdir()
    write_snapshot(d2, "10.0.0.1", "2026-11-11T03:10:00Z", extra_rules=2)         # chỉ server 1; server 2 vắng
    b2 = run_batch(db, parser, d2, 1)
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'servers_absent'") == [(0,)]
    assert closer.try_close(b2)
    ev = q(db, "SELECT payload->'servers' FROM ops_event WHERE kind = 'servers_absent'")
    assert [s["ip"] for s in ev[0][0]] == ["10.0.0.2"]


def test_waiting_batch_starts_after_close(db, tmp_path, parser):
    svc = BatchService(db)
    b1 = svc.submit(make_folder(tmp_path / "a", 2, minute="02:10"), 2, "local", "a").batch_id
    d2 = tmp_path / "b"
    d2.mkdir()
    write_snapshot(d2, "10.0.0.1", "2026-11-11T03:10:00Z", extra_rules=2)
    r2 = svc.submit(d2, 1, "local", "b")
    assert r2.status == "waiting"
    drain(db, parser)                                  # chỉ đợt 1 được lấy việc
    assert q(db, "SELECT status FROM ingest_batch WHERE batch_id = %s", r2.batch_id) == [("waiting",)]
    assert BatchCloser(db).try_close(b1)
    assert q(db, "SELECT status FROM ingest_batch WHERE batch_id = %s", r2.batch_id) == [("processing",)]
    assert q(db, "SELECT count(*) FROM ingest_file WHERE batch_id = %s AND next_attempt_at IS NULL", r2.batch_id) == [(1,)]
    drain(db, parser)
    assert BatchCloser(db).try_close(r2.batch_id)


def test_reopened_batch_recloses_and_replaces_snapshot(db, tmp_path, parser):
    b = run_batch(db, parser, make_folder(tmp_path / "a", 2), 2, FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High")]))
    closer = BatchCloser(db)
    assert closer.try_close(b)
    n1 = q(db, "SELECT count(*) FROM batch_server_summary")[0][0]
    extra = tmp_path / "x"
    extra.mkdir()
    write_snapshot(extra, "10.7.7.7", "2026-11-11T02:10:30Z")
    r = BatchService(db).submit(extra, 1, "local", "x")
    assert (r.merged, r.status) == (True, "processing")
    drain(db, parser)
    assert closer.try_close(b)
    assert q(db, "SELECT count(*) FROM batch_server_summary")[0][0] == n1 + 1
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'batch_completed'") == [(2,)]
    assert q(db, "SELECT files_total FROM ingest_batch") == [(3,)]


def test_force_closed_batch_closes(db, tmp_path):
    svc = BatchService(db)
    b = svc.submit(make_folder(tmp_path / "a", 3), 3, "local", "a").batch_id
    svc.force_close(b, "admin")
    assert BatchCloser(db).try_close(b)
    assert q(db, "SELECT status, failed, force_closed_by FROM ingest_batch") == [("completed", 3, "admin")]


def test_tick_scans_files_added_by_web(db, tmp_path, parser):
    """File Web chèn vào đợt đang chạy (chưa quét) được tick quét và đưa vào hàng đợi (D-238)."""
    b = BatchService(db).submit(make_folder(tmp_path / "w", 2), 2, "local", "w").batch_id
    assert q(db, "SELECT count(*) FROM ingest_file WHERE next_attempt_at IS DISTINCT FROM 'infinity'") == [(2,)]
    with db.tx() as conn:
        conn.execute("INSERT INTO ingest_file(batch_id, file_name, source_path, file_sha256, status, next_attempt_at) "
                     "SELECT %s, file_name || '.web', source_path, file_sha256 || 'x', 'queued', 'infinity' FROM ingest_file LIMIT 1", (b,))
    assert q(db, "SELECT count(*) FROM ingest_file WHERE next_attempt_at = 'infinity'") == [(1,)]
    BatchCloser(db).tick()
    assert q(db, "SELECT count(*) FROM ingest_file WHERE next_attempt_at = 'infinity'") == [(0,)]
