"""Task 8: kích hoạt dọn dẹp (sau đợt, theo lịch), cờ lịch, khoá, kiểm đĩa, crontab."""
from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import q
from fake_engine import FakeEngine
from helpers import make_folder, write_snapshot
from itable_ingest.batches import BatchService
from itable_ingest.closer import BatchCloser
from itable_ingest.config import load_config
from itable_ingest.maintenance import MaintenanceTrigger, check_inbox_disk, set_schedule_enabled
from itable_ingest.workers import LoadWorker, RetryingEvalWorker
from itable_loader.parser_bridge import load_registry
from itable_parser.assembler import SnapshotAssembler

ROOT = Path(__file__).resolve().parents[2]
CFG = load_config(ROOT / "config" / "ingest.v1.yaml")


@pytest.fixture(scope="module")
def parser():
    return SnapshotAssembler(load_registry())


# Nộp, xử lý tới hết rồi chốt một đợt.
def closed_batch(db, parser, folder, n):
    b = BatchService(db).submit(folder, n, "local", str(folder)).batch_id
    lw = LoadWorker(db, parser, "lw", heartbeat_s=1)
    while lw.run_once():
        pass
    ew = RetryingEvalWorker(db, FakeEngine(db))
    while ew.run_once():
        pass
    assert BatchCloser(db).try_close(b)
    return b


# Hai đợt: đợt 1 có 2 server, đợt 2 chỉ server 1 (3 snapshot, 3 dòng ảnh đợt 1 + 1 ... theo thời gian).
@pytest.fixture
def two_batches(db, tmp_path, parser):
    closed_batch(db, parser, make_folder(tmp_path / "a", 2, minute="02:10"), 2)
    d2 = tmp_path / "b"
    d2.mkdir()
    write_snapshot(d2, "10.0.0.1", "2026-11-11T03:10:00Z", extra_rules=2)
    closed_batch(db, parser, d2, 1)
    return db


def now() -> datetime:
    return datetime.now(timezone.utc)


@pytest.mark.db
def test_as_of_plus_61_days_purges(two_batches):
    db = two_batches
    assert q(db, "SELECT count(*) FROM snapshot") == [(3,)]
    rep = MaintenanceTrigger(db, CFG).scheduled(now() + timedelta(days=61))
    assert rep.skipped is None
    assert q(db, "SELECT count(*) FROM snapshot") == [(2,)]                         # snapshot mới nhất của server active còn
    assert q(db, "SELECT count(*) FROM snapshot s JOIN server v USING (server_id) WHERE v.ip = '10.0.0.1' "
                 "AND s.collected_at = '2026-11-11T03:10:00Z'") == [(1,)]
    assert q(db, "SELECT count(*) FROM batch_server_summary") == [(0,)]             # ảnh đợt quá 60 ngày
    assert q(db, "SELECT count(*) FROM section_version") != [(0,)]
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'maintenance_done'") == [(1,)]


@pytest.mark.db
def test_as_of_past_deletes_nothing(two_batches):
    db = two_batches
    before = q(db, "SELECT (SELECT count(*) FROM snapshot), (SELECT count(*) FROM batch_server_summary), "
                   "(SELECT count(*) FROM ingest_file)")
    rep = MaintenanceTrigger(db, CFG).after_batch(now() - timedelta(days=400))
    assert sum(rep.deleted.values()) == 0
    assert q(db, "SELECT (SELECT count(*) FROM snapshot), (SELECT count(*) FROM batch_server_summary), "
                 "(SELECT count(*) FROM ingest_file)") == before


@pytest.mark.db
def test_schedule_paused_skips_scheduled_only(two_batches):
    db = two_batches
    set_schedule_enabled(db, False, "admin")
    trig = MaintenanceTrigger(db, CFG)
    later = now() + timedelta(days=61)
    assert trig.scheduled(later).skipped == "schedule_disabled"
    assert q(db, "SELECT count(*) FROM snapshot") == [(3,)]
    assert trig.after_batch(later).skipped is None                                  # sau đợt không bị cờ chặn
    assert q(db, "SELECT count(*) FROM snapshot") == [(2,)]
    assert q(db, "SELECT value, updated_by FROM ops_setting WHERE key = 'maintenance.schedule_enabled'") == [(False, "admin")]
    set_schedule_enabled(db, True, "admin")
    assert q(db, "SELECT kind FROM ops_event WHERE kind LIKE 'maintenance_schedule_%%' ORDER BY event_id") == [
        ("maintenance_schedule_paused",), ("maintenance_schedule_resumed",)]
    assert trig.scheduled(later).skipped is None


@pytest.mark.db
def test_concurrent_run_skipped(db):
    trig = MaintenanceTrigger(db, CFG)
    holder = db.connect()
    from itable_loader.maintenance import LOCK_KEY
    holder.execute("SELECT pg_advisory_lock(%s, %s)", LOCK_KEY)
    try:
        assert trig.after_batch(now()).skipped == "locked"
    finally:
        holder.close()
    assert trig.after_batch(now()).skipped is None


@pytest.mark.db
def test_inbox_disk_warning(db, tmp_path):
    assert check_inbox_disk(tmp_path, 0) is True
    assert check_inbox_disk(tmp_path, 101) is False
    cfg = CFG.model_copy(deep=True)
    cfg.inbox.path = str(tmp_path)
    cfg.inbox.disk_warn_percent = 0
    MaintenanceTrigger(db, cfg).after_batch(now())
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'inbox_disk_high'") == [(1,)]


@pytest.mark.db
def test_inbox_files_untouched(db, tmp_path):
    inbox = make_folder(tmp_path / "inbox", 3)
    names = sorted(p.name for p in inbox.iterdir())
    cfg = CFG.model_copy(deep=True)
    cfg.inbox.path = str(inbox)
    cfg.inbox.disk_warn_percent = 0
    MaintenanceTrigger(db, cfg).after_batch(now() + timedelta(days=400))
    assert sorted(p.name for p in inbox.iterdir()) == names


def test_crontab_runs_scheduled_command():
    text = (ROOT / "deploy" / "cron" / "maintenance.crontab").read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
    assert len(lines) == 1
    h, m = CFG.maintenance.daily_at.split(":")
    assert lines[0].split()[:5] == [str(int(m)), str(int(h)), "*", "*", "*"]
    assert lines[0].endswith("itable-ingest maintenance --scheduled")
