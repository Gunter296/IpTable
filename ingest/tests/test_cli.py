"""Task 9: CLI itable-ingest."""
from __future__ import annotations

import pytest

from conftest import q
from helpers import make_folder
from itable_ingest.__main__ import build_parser, main
from itable_ingest.batches import BatchService
from itable_ingest.closer import BatchCloser
from itable_ingest.runner import IngestRunner

pytestmark = pytest.mark.db


def test_cli_submit_and_status(db, tmp_path, capsys):
    folder = make_folder(tmp_path / "a", 3)
    assert main(["submit", str(folder)], db=db) == 0
    out = capsys.readouterr().out
    assert "status=processing" in out and "files=3" in out
    assert q(db, "SELECT count(*) FROM ingest_file WHERE status = 'queued' AND next_attempt_at IS NULL") == [(3,)]
    assert main(["status"], db=db) == 0
    out = capsys.readouterr().out
    assert "processing" in out and "queued=3" in out
    batch = q(db, "SELECT batch_id FROM ingest_batch")[0][0]
    assert main(["status", "--batch", batch], db=db) == 0
    assert batch in capsys.readouterr().out


def test_cli_submit_count_mismatch_exit_1(db, tmp_path, capsys):
    folder = make_folder(tmp_path / "a", 3)
    assert main(["submit", str(folder), "--expected", "5"], db=db) == 1
    assert q(db, "SELECT count(*) FROM ingest_batch") == [(0,)]
    assert main(["submit", str(tmp_path / "missing")], db=db) == 1


def test_cli_requeue_failed_resets_attempts(db, tmp_path, capsys):
    b = BatchService(db).submit(make_folder(tmp_path / "a", 3), 3, "local", "a").batch_id
    with db.tx() as c:
        c.execute("UPDATE ingest_file SET status = 'failed', attempts = 3, error_kind = 'transient', error = 'boom', "
                  "fail_reason = 'retry_exhausted' WHERE file_id = (SELECT min(file_id) FROM ingest_file)")
    assert main(["requeue-failed", "--batch", b], db=db) == 0
    assert "requeued_files=1" in capsys.readouterr().out
    assert q(db, "SELECT status, attempts, error, fail_reason FROM ingest_file WHERE status <> 'queued'") == []
    assert q(db, "SELECT count(*) FROM ingest_file WHERE attempts = 0 AND error IS NULL AND next_attempt_at IS NULL") == [(3,)]


def test_cli_requeue_reopens_completed_batch(db, tmp_path):
    svc = BatchService(db)
    b = svc.submit(make_folder(tmp_path / "a", 2), 2, "local", "a").batch_id
    svc.force_close(b, "admin")
    assert BatchCloser(db).try_close(b)
    assert main(["requeue-failed", "--batch", b], db=db) == 0
    assert q(db, "SELECT status FROM ingest_batch") == [("processing",)]
    assert q(db, "SELECT count(*) FROM ingest_file WHERE status = 'queued' AND next_attempt_at IS NULL") == [(2,)]


def test_cli_force_close(db, tmp_path, capsys):
    b = BatchService(db).submit(make_folder(tmp_path / "a", 2), 2, "local", "a").batch_id
    assert main(["force-close", b, "--by", "admin"], db=db) == 0
    assert q(db, "SELECT force_closed_by FROM ingest_batch") == [("admin",)]
    assert main(["force-close", "nope", "--by", "admin"], db=db) == 1


def test_cli_maintenance(db, capsys):
    assert main(["maintenance", "--as-of", "2030-01-01T00:00:00+00:00"], db=db) == 0
    assert "maintenance deleted=" in capsys.readouterr().out
    assert main(["maintenance", "--scheduled"], db=db) == 0


def test_cli_has_no_schedule_toggle():
    sub = next(a for a in build_parser()._actions if a.dest == "cmd")
    assert set(sub.choices) == {"submit", "run", "status", "force-close", "requeue-failed", "maintenance"}
    help_text = build_parser().format_help() + sub.choices["maintenance"].format_help()
    assert "pause" not in help_text and "resume" not in help_text and "schedule-enabled" not in help_text


def test_runner_closes_ready_batch(db, tmp_path):
    svc = BatchService(db)
    b = svc.submit(make_folder(tmp_path / "a", 2), 2, "local", "a").batch_id
    svc.force_close(b, "admin")

    class OneTick:
        ticks = 0

        def tick(self, now):
            OneTick.ticks += 1

        def shutdown(self):
            pass

    IngestRunner(OneTick(), BatchCloser(db)).run(should_stop=lambda: OneTick.ticks >= 1, interval_s=0)
    assert q(db, "SELECT status FROM ingest_batch") == [("completed",)]


def test_cli_system_error_exit_2(capsys):
    from itable_loader.db import Database
    assert main(["status"], db=Database("postgresql://postgres@127.0.0.1:1/none?connect_timeout=2")) == 2
