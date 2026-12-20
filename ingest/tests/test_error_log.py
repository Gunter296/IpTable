"""D-281: mỗi lần nạp/đánh giá lỗi để lại một dòng error_log có bước, traceback và ngữ cảnh; ops_event trỏ tới dòng đó."""
from __future__ import annotations

import pytest

from conftest import q
from fake_engine import FakeEngine
from helpers import make_folder
from itable_ingest.batches import BatchService
from itable_ingest.closer import BatchCloser
from itable_ingest.workers import LoadWorker, RetryingEvalWorker
from itable_loader.parser_bridge import load_registry
from itable_parser.assembler import SnapshotAssembler

pytestmark = pytest.mark.db


@pytest.fixture(scope="module")
def parser():
    return SnapshotAssembler(load_registry())


# Nộp một thư mục `n` file thành đợt processing.
def submitted(db, tmp_path, n=1):
    BatchService(db).submit(make_folder(tmp_path / "f", n), n, "local", "f")


# Nộp và nạp xong một snapshot để eval_queue có việc.
def loaded_one(db, tmp_path, parser):
    submitted(db, tmp_path)
    LoadWorker(db, parser, "w", heartbeat_s=1).run_once()


def test_load_error_records_stage_and_traceback(db, tmp_path, parser, monkeypatch):
    submitted(db, tmp_path)
    w = LoadWorker(db, parser, "w1", heartbeat_s=1)
    monkeypatch.setattr(w.ingestor, "_write_tier3", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("tier3 hỏng")))
    w.run_once()
    assert q(db, "SELECT status, error, error_stage FROM ingest_file") == [
        ("failed", "[load.tier3] RuntimeError: tier3 hỏng", "load.tier3")]
    row = q(db, "SELECT source, stage, error_type, attempt, file_name IS NOT NULL, detail->>'traceback' FROM error_log")
    assert len(row) == 1 and row[0][:5] == ("ingest_file", "load.tier3", "RuntimeError", 1, True)
    assert "tier3 hỏng" in row[0][5] and "Traceback" in row[0][5]
    assert q(db, "SELECT payload->>'stage', (payload->>'error_id')::bigint = (SELECT error_id FROM error_log) "
                 "FROM ops_event WHERE kind = 'file_failed'") == [("load.tier3", True)]


def test_parse_error_stage(db, tmp_path, parser):
    submitted(db, tmp_path)
    with db.tx() as c:
        c.execute("UPDATE ingest_file SET source_path = '/nonexistent/x.txt'")
    LoadWorker(db, parser, "w1", heartbeat_s=1).run_once()
    assert q(db, "SELECT stage, error_type FROM error_log") == [("parse.read", "FileNotFoundError")]


def test_retry_keeps_one_row_per_attempt(db, tmp_path, parser, monkeypatch):
    import psycopg
    submitted(db, tmp_path)
    w = LoadWorker(db, parser, "w1", heartbeat_s=1)
    monkeypatch.setattr(w.ingestor, "ingest_in", lambda *a, **k: (_ for _ in ()).throw(psycopg.OperationalError("lost")))
    w.run_once()
    with db.tx() as c:
        c.execute("UPDATE ingest_file SET next_attempt_at = now() - interval '1 second'")
    w.run_once()
    assert q(db, "SELECT attempt, error_kind FROM error_log ORDER BY error_id") == [(1, "transient_db"), (2, "transient_db")]


def test_engine_failure_keeps_stage_and_stack(db, tmp_path, parser):
    loaded_one(db, tmp_path, parser)
    eng = FakeEngine(db).add(fail="panic: index out of range", exit_code=1)
    eng.scenarios[0].stage, eng.scenarios[0].stack = "engine.policy:SHADOWED", "goroutine 1 [running]:\nmain.go:42"
    RetryingEvalWorker(db, eng).run_once()
    assert q(db, "SELECT status, error_stage FROM eval_queue") == [("failed", "engine.policy:SHADOWED")]
    row = q(db, "SELECT source, stage, server_id IS NOT NULL, snapshot_id IS NOT NULL, detail->>'traceback' FROM error_log")
    assert row == [("eval_queue", "engine.policy:SHADOWED", True, True, "goroutine 1 [running]:\nmain.go:42")]


def test_unexpected_eval_bug_emits_event_with_server(db, tmp_path, parser, monkeypatch):
    loaded_one(db, tmp_path, parser)
    w = RetryingEvalWorker(db, FakeEngine(db))
    monkeypatch.setattr(w, "_lifecycle", lambda *a, **k: (_ for _ in ()).throw(KeyError("severity")))
    w.run_once()
    assert q(db, "SELECT status, error_stage FROM eval_queue") == [("failed", "eval.lifecycle.finding")]
    ev = q(db, "SELECT server_id IS NOT NULL, snapshot_id IS NOT NULL, payload->>'stage' FROM ops_event WHERE kind = 'eval_failed'")
    assert ev == [(True, True, "eval.lifecycle.finding")]
    assert "KeyError" in q(db, "SELECT detail->>'traceback' FROM error_log")[0][0]


def test_batch_close_failure_logged_once(db, tmp_path, parser, monkeypatch):
    loaded_one(db, tmp_path, parser)
    RetryingEvalWorker(db, FakeEngine(db)).run_once()
    closer = BatchCloser(db)
    monkeypatch.setattr(BatchCloser, "_score_hosts", staticmethod(lambda *a: (_ for _ in ()).throw(ValueError("cfg lỗi"))))
    batch = q(db, "SELECT batch_id FROM ingest_batch")[0][0]
    assert closer.try_close(batch) is False and closer.try_close(batch) is False
    assert q(db, "SELECT stage, batch_id FROM error_log") == [("batch.close.score", batch)]
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'batch_close_failed'") == [(1,)]
    assert q(db, "SELECT status FROM ingest_batch") == [("processing",)]


def test_scan_header_missing_logs_reason(db, tmp_path):
    folder = make_folder(tmp_path / "c", 1)
    (folder / "junk.txt").write_text("không có header\n")
    BatchService(db).submit(folder, 2, "local", "c")
    assert q(db, "SELECT error_stage, error FROM ingest_file WHERE file_name = 'junk.txt'") == [
        ("scan.header", "[scan.header] HeaderMissing: header thiếu IP, COLLECTED_AT trong 80 dòng đầu")]
    row = q(db, "SELECT source, stage, error_type, file_name, detail->>'head' FROM error_log")
    assert row == [("ingest_file", "scan.header", "HeaderMissing", "junk.txt", "không có header")]
    assert q(db, "SELECT payload->>'stage', payload ? 'error_id' FROM ops_event WHERE kind = 'file_failed'") == [
        ("scan.header", True)]


def test_scan_duplicate_logs_both_files(db, tmp_path):
    from helpers import write_snapshot
    folder = make_folder(tmp_path / "c", 1)
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    write_snapshot(tmp, "10.0.0.1", "2026-11-11T02:10:40Z", extra_rules=3).rename(folder / "dup.txt")
    BatchService(db).submit(folder, 2, "local", "c")
    rows = q(db, "SELECT stage, error_type, detail->>'ip' FROM error_log ORDER BY file_name")
    assert rows == [("scan.duplicate", "DuplicateServer", "10.0.0.1")] * 2


def test_scan_binary_file_with_nul_is_logged(db, tmp_path):
    folder = make_folder(tmp_path / "c", 1)
    (folder / "bin.txt").write_bytes(b"\x00\x01garbage\x00\xff" * 50)
    BatchService(db).submit(folder, 2, "local", "c")
    assert q(db, "SELECT status, error_stage FROM ingest_file WHERE file_name = 'bin.txt'") == [("failed", "scan.header")]
    assert q(db, "SELECT position('\\0' in detail->>'head') > 0 FROM error_log") == [(True,)]


def test_scan_crash_logged_once_and_other_batches_continue(db, tmp_path, monkeypatch):
    submitted(db, tmp_path)
    closer = BatchCloser(db)
    monkeypatch.setattr(closer.scanner, "scan", lambda b: (_ for _ in ()).throw(RuntimeError("quét hỏng")))
    closer.tick()
    closer.tick()
    assert q(db, "SELECT source, stage, message FROM error_log") == [("worker", "scan", "quét hỏng")]
    assert q(db, "SELECT payload->>'stage' FROM ops_event WHERE kind = 'batch_scan_failed'") == [("scan",)]
