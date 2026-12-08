"""Task 3: nguồn file, nộp đợt, gộp, xếp hàng, đóng cưỡng bức."""
from __future__ import annotations

import pytest

from conftest import q
from helpers import make_folder, write_snapshot
from itable_ingest.batches import BatchService, SubmitError
from itable_ingest.sources import LocalFolderSource, PullSource, UploadTooLarge, WebUploadSource

pytestmark = pytest.mark.db


def test_submit_count_mismatch_rejected(db, tmp_path):
    folder = make_folder(tmp_path / "a", 3)
    with pytest.raises(SubmitError):
        BatchService(db).submit(folder, 4, "local", str(folder))
    assert q(db, "SELECT count(*) FROM ingest_batch") == [(0,)] and q(db, "SELECT count(*) FROM ingest_file") == [(0,)]


def test_submit_creates_processing_batch_and_scans(db, tmp_path):
    folder = make_folder(tmp_path / "a", 3)
    r = BatchService(db).submit(folder, 3, "local", str(folder))
    assert (r.batch_id, r.status, r.merged, r.files) == ("2026-11-11T02:10", "processing", False, 3)
    assert q(db, "SELECT status, count(*) FROM ingest_file GROUP BY 1") == [("queued", 3)]
    assert q(db, "SELECT files_total, source_kind, files_expected FROM ingest_batch") == [(3, "local", 3)]


def test_second_batch_waits(db, tmp_path):
    svc = BatchService(db)
    a = make_folder(tmp_path / "a", 2, minute="02:10")
    b = make_folder(tmp_path / "b", 2, minute="03:10")
    assert svc.submit(a, 2, "local", "a").status == "processing"
    r = svc.submit(b, 2, "local", "b")
    assert r.status == "waiting" and r.batch_id == "2026-11-11T03:10"
    # đợt waiting đã ghi file nhưng chưa quét: chưa ai lấy được
    assert q(db, "SELECT count(*) FROM ingest_file WHERE batch_id = '2026-11-11T03:10' AND next_attempt_at IS NULL") == [(0,)]


def test_two_minutes_two_batches(db, tmp_path):
    svc = BatchService(db)
    svc.submit(make_folder(tmp_path / "a", 1, minute="02:10"), 1, "local", "a")
    svc.submit(make_folder(tmp_path / "b", 1, minute="02:11"), 1, "local", "b")
    assert q(db, "SELECT batch_id FROM ingest_batch ORDER BY 1") == [("2026-11-11T02:10",), ("2026-11-11T02:11",)]


def test_resubmit_merges_and_reopens(db, tmp_path):
    svc = BatchService(db)
    folder = make_folder(tmp_path / "a", 2)
    svc.submit(folder, 2, "local", "a")
    with db.tx() as c:
        c.execute("UPDATE ingest_batch SET status = 'completed', completed_at = now()")
    extra = tmp_path / "b"
    extra.mkdir()
    write_snapshot(extra, "10.7.7.7", "2026-11-11T02:10:30Z")
    r = svc.submit(extra, 1, "local", "b")
    assert (r.batch_id, r.merged, r.status, r.files) == ("2026-11-11T02:10", True, "processing", 1)
    assert q(db, "SELECT status, completed_at IS NULL FROM ingest_batch") == [("processing", True)]
    # nộp lại đúng thư mục cũ: sha256 trùng -> không thêm file
    r2 = svc.submit(folder, 2, "local", "a")
    assert r2.merged and r2.files == 0
    assert q(db, "SELECT count(*) FROM ingest_file") == [(3,)]


def test_pull_source_needs_ready(tmp_path):
    inbox = tmp_path / "inbox"
    d1, d2 = inbox / "r1", inbox / "r2"
    make_folder(d1, 1)
    make_folder(d2, 1)
    (d2 / "READY").write_text("")
    assert PullSource(inbox).ready_folders() == [d2]
    assert LocalFolderSource(d1).ready_folders() == [d1]


def test_force_close_fails_open_jobs(db, tmp_path):
    svc = BatchService(db)
    r = svc.submit(make_folder(tmp_path / "a", 3), 3, "local", "a")
    with db.tx() as c:
        c.execute("INSERT INTO server(ip) VALUES ('10.0.0.1')")
        c.execute("INSERT INTO snapshot(server_id, collected_at, status, batch_id) "
                  "VALUES (1, now(), 'ok', %s)", (r.batch_id,))
        c.execute("INSERT INTO eval_queue(server_id, snapshot_id, batch_id, status) VALUES (1, 1, %s, 'running')", (r.batch_id,))
    assert svc.force_close(r.batch_id, "admin") == 4
    assert q(db, "SELECT DISTINCT status FROM ingest_file") == [("failed",)]
    assert q(db, "SELECT status FROM eval_queue") == [("failed",)]
    assert q(db, "SELECT force_closed_by FROM ingest_batch") == [("admin",)]
    assert q(db, "SELECT severity, payload->>'by' FROM ops_event WHERE kind = 'batch_force_closed'") == [("warning", "admin")]


def test_web_upload_many_files_one_request(db, tmp_path):
    src = WebUploadSource(tmp_path / "up", max_files=10, max_bytes=10_000_000)
    ref = make_folder(tmp_path / "ref", 3)
    payload = [(p.name, p.read_bytes()) for p in sorted(ref.glob("*.txt"))]
    staged = src.stage(payload)
    assert staged.files == 3 and staged.folder.parent == tmp_path / "up"
    svc = BatchService(db)
    r = svc.submit(staged.folder, staged.files, src.kind, "upload-1")
    assert r.files == 3
    staged2 = src.stage(payload)                       # gửi lại cùng thư mục: sha256 trùng, không thêm file
    assert svc.submit(staged2.folder, staged2.files, "web", "upload-2").files == 0


def test_web_upload_over_limit_413_no_batch(db, tmp_path):
    src = WebUploadSource(tmp_path / "up", max_files=2, max_bytes=10_000_000)
    with pytest.raises(UploadTooLarge):
        src.stage([("a.txt", b"x"), ("b.txt", b"y"), ("c.txt", b"z")])
    assert not (tmp_path / "up").exists() or not list((tmp_path / "up").iterdir())
    assert q(db, "SELECT count(*) FROM ingest_batch") == [(0,)]
