"""Task 4: quét đợt — header, trùng server, file lạ, gộp."""
from __future__ import annotations

import pytest

from conftest import q
from helpers import make_folder, write_failed, write_snapshot
from itable_ingest.batches import BatchService
from itable_ingest.scan import BatchScanner, HeaderReader

pytestmark = pytest.mark.db
BATCH = "2026-11-11T02:10"


def test_header_reader_parses_head_only(tmp_path):
    p = write_snapshot(tmp_path, "10.1.1.1", "2026-11-11T02:10:05Z")
    h = HeaderReader().read(p)
    assert (h.ip, h.status) == ("10.1.1.1", "COLLECTED") and h.collected_at.minute == 10
    f = HeaderReader().read(write_failed(tmp_path, "10.1.1.2"))
    assert f.collected_at is None and f.status == "COLLECTION_FAILED"
    bad = tmp_path / "bad.txt"
    bad.write_text("hello\n")
    assert HeaderReader().read(bad) is None


def test_scan_74_samples_queued(db, tmp_path):
    folder = make_folder(tmp_path / "c", 73, failed=1)
    r = BatchService(db).submit(folder, 74, "local", "c")
    assert r.status == "processing"
    assert q(db, "SELECT status, count(*) FROM ingest_file GROUP BY 1") == [("queued", 74)]
    assert q(db, "SELECT count(*) FROM ingest_file WHERE server_ip IS NOT NULL AND next_attempt_at IS NULL") == [(74,)]
    assert q(db, "SELECT files_total FROM ingest_batch") == [(74,)]


def test_missing_header_failed_permanent(db, tmp_path):
    folder = make_folder(tmp_path / "c", 2)
    (folder / "junk.txt").write_text("không có header\n")
    BatchService(db).submit(folder, 3, "local", "c")
    assert q(db, "SELECT status, error_kind, fail_reason FROM ingest_file WHERE file_name = 'junk.txt'") == \
        [("failed", "permanent", "header_missing")]


def test_duplicate_ip_both_failed_and_warn(db, tmp_path):
    folder = make_folder(tmp_path / "c", 2)
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    write_snapshot(tmp, "10.0.0.1", "2026-11-11T02:10:40Z", extra_rules=3).rename(folder / "dup.txt")
    BatchService(db).submit(folder, 3, "local", "c")
    rows = q(db, "SELECT status, fail_reason FROM ingest_file WHERE server_ip = '10.0.0.1' ORDER BY file_name")
    assert rows == [("failed", "duplicate_server_in_batch")] * 2
    ev = q(db, "SELECT severity, payload->>'ip', jsonb_array_length(payload->'files') FROM ops_event "
               "WHERE kind = 'duplicate_server_in_batch'")
    assert ev == [("warning", "10.0.0.1", 2)]
    assert q(db, "SELECT count(*) FROM ingest_file WHERE status = 'queued'") == [(1,)]


def test_scan_ignores_non_snapshot(db, tmp_path):
    folder = make_folder(tmp_path / "c", 2)
    (folder / "READY").write_text("")
    (folder / ".hidden.txt").write_text("# IP : 10.5.5.5\n")
    (folder / "sub").mkdir()
    write_snapshot(folder / "sub", "10.6.6.6")
    (folder / "notes.md").write_text("x")
    r = BatchService(db).submit(folder, 2, "local", "c")
    assert r.files == 2 and q(db, "SELECT count(*) FROM ingest_file") == [(2,)]
    assert q(db, "SELECT count(*) FROM ingest_file WHERE status = 'failed'") == [(0,)]


def test_merge_same_server_new_sha_is_duplicate(db, tmp_path):
    svc = BatchService(db)
    svc.submit(make_folder(tmp_path / "a", 2), 2, "local", "a")
    with db.tx() as c:     # file 10.0.0.1 đã nạp xong, đợt completed
        c.execute("UPDATE ingest_file SET status = 'loaded' WHERE server_ip = '10.0.0.1'")
        c.execute("UPDATE ingest_batch SET status = 'completed'")
    extra = tmp_path / "b"
    extra.mkdir()
    write_snapshot(extra, "10.0.0.1", "2026-11-11T02:10:50Z", extra_rules=5)
    svc.submit(extra, 1, "local", "b")
    assert q(db, "SELECT status, fail_reason FROM ingest_file WHERE source_path LIKE %s", f"{extra}%") == \
        [("failed", "duplicate_server_in_batch")]
    assert q(db, "SELECT status FROM ingest_file WHERE server_ip = '10.0.0.1' AND source_path NOT LIKE %s", f"{extra}%") == [("loaded",)]
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'duplicate_server_in_batch'") == [(1,)]


def test_merge_same_sha_skipped(db, tmp_path):
    svc = BatchService(db)
    folder = make_folder(tmp_path / "a", 2)
    svc.submit(folder, 2, "local", "a")
    svc.submit(folder, 2, "local", "again")
    assert q(db, "SELECT count(*) FROM ingest_file") == [(2,)]
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'duplicate_server_in_batch'") == [(0,)]


def test_scan_idempotent(db, tmp_path):
    svc = BatchService(db)
    svc.submit(make_folder(tmp_path / "a", 2), 2, "local", "a")
    r = BatchScanner(db).scan(BATCH)
    assert (r.queued, r.failed) == (0, 0)
