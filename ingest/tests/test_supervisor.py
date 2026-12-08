"""Task 6: Supervisor — số worker, RAM, cầu chì, crash (worker và đồng hồ giả)."""
from __future__ import annotations

import itertools
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import ROOT, q
from helpers import make_folder
from itable_ingest.batches import BatchService
from itable_ingest.config import load_config
from itable_ingest.queue import JobQueue
from itable_ingest.supervisor import Supervisor

pytestmark = pytest.mark.db
T0 = datetime(2026, 12, 4, 8, 0, tzinfo=timezone.utc)
_pid = itertools.count(1000)


class FakeHandle:
    """Worker giả: không có tiến trình thật."""

    def __init__(self, kind: str, worker_id: str) -> None:
        self.kind, self.worker_id, self.pid = kind, worker_id, next(_pid)
        self.alive, self.exitcode, self.paused = True, None, False

    def is_alive(self) -> bool:
        return self.alive

    def stop(self) -> None:
        self.alive = False

    def pause(self) -> None:
        self.paused = True

    def resume(self) -> None:
        self.paused = False


def cfg(**workers):
    c = load_config(ROOT / "config" / "ingest.v1.yaml")
    for k, v in workers.items():
        setattr(c.workers, k, v)
    return c


def make(db, config=None, rss=None, probe=None):
    handles: list[FakeHandle] = []

    def factory(kind, wid):
        handles.append(FakeHandle(kind, wid))
        return handles[-1]

    sup = Supervisor(db, config or cfg(), factory, mem_probe=lambda pid: (rss or {}).get(pid, 10), probe=probe)
    return sup, handles


def claim_one(db, tmp_path, worker_id):
    BatchService(db).submit(make_folder(tmp_path / "f", 3), 3, "local", "f")
    return JobQueue(db, "ingest_file").claim(worker_id)


def test_tick_spawns_configured_workers(db):
    sup, handles = make(db)
    sup.tick(T0)
    assert len(sup.alive("load")) == 4 and len(sup.alive("eval")) == 2


def test_memory_exceeded_scales_down(db, tmp_path):
    sup, handles = make(db)
    sup.tick(T0)
    victim = handles[0]
    job = claim_one(db, tmp_path, victim.worker_id)
    sup._mem = lambda pid: 900 if pid == victim.pid else 10
    sup.tick(T0 + timedelta(seconds=5))
    assert not victim.alive and len(sup.alive("load")) == 3 and sup.target["load"] == 3
    assert q(db, "SELECT status, attempts, error_kind FROM ingest_file WHERE file_id = %s", job.job_id) == [("queued", 1, "transient")]
    assert q(db, "SELECT severity FROM ops_event WHERE kind = 'worker_memory_exceeded'") == [("warning",)]
    assert q(db, "SELECT payload->>'from', payload->>'to' FROM ops_event WHERE kind = 'worker_scaled'") == [("4", "3")]


def test_min_level_fails_file(db, tmp_path):
    sup, handles = make(db, cfg(load=1, min_load=1))
    sup.tick(T0)
    victim = handles[0]
    job = claim_one(db, tmp_path, victim.worker_id)
    sup._mem = lambda pid: 900 if pid == victim.pid else 10
    sup.tick(T0 + timedelta(seconds=5))
    row = q(db, "SELECT status, error_kind, error FROM ingest_file WHERE file_id = %s", job.job_id)[0]
    assert row[:2] == ("failed", "permanent") and "bytes" in row[2] and "900 MB" in row[2]
    assert q(db, "SELECT severity FROM ops_event WHERE kind = 'worker_memory_exceeded'") == [("error",)]
    assert len(sup.alive("load")) == 1                     # worker mới thay thế, vẫn ở mức tối thiểu


def test_scale_up_after_10min(db):
    sup, handles = make(db)
    sup.tick(T0)
    sup._mem = lambda pid: 900 if pid == handles[0].pid else 10
    sup.tick(T0 + timedelta(seconds=1))
    sup._mem = lambda pid: 10
    assert sup.target["load"] == 3
    sup.tick(T0 + timedelta(minutes=9))
    assert sup.target["load"] == 3
    sup.tick(T0 + timedelta(minutes=11))
    assert sup.target["load"] == 4 and len(sup.alive("load")) == 4


def test_circuit_open_stops_claims_and_keeps_attempts(db, tmp_path):
    sup, handles = make(db)
    sup.tick(T0)
    job = claim_one(db, tmp_path, handles[0].worker_id)
    for _ in range(10):
        sup.events.put((False, T0))
    sup.tick(T0 + timedelta(seconds=1))
    assert sup.circuit_open and all(h.paused for h in handles)
    assert q(db, "SELECT severity FROM ops_event WHERE kind = 'circuit_open'") == [("error",)]
    assert q(db, "SELECT attempts FROM ingest_file WHERE file_id = %s", job.job_id) == [(0,)]


def test_circuit_closes_on_db_ok(db):
    answers = iter([False, True])
    sup, handles = make(db, probe=lambda: next(answers))
    sup.tick(T0)
    for _ in range(10):
        sup.events.put((False, T0))
    sup.tick(T0 + timedelta(seconds=1))
    sup.tick(T0 + timedelta(seconds=10))                   # chưa tới chu kỳ thăm dò
    assert sup.circuit_open
    sup.tick(T0 + timedelta(seconds=32))                   # thăm dò lần 1: DB còn lỗi
    assert sup.circuit_open
    sup.tick(T0 + timedelta(seconds=64))                   # thăm dò lần 2: DB ổn
    assert not sup.circuit_open and not any(h.paused for h in handles)
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'circuit_closed'") == [(1,)]


def test_worker_crash_logged_and_respawned(db, tmp_path):
    sup, handles = make(db)
    sup.tick(T0)
    dead = handles[0]
    job = claim_one(db, tmp_path, dead.worker_id)
    dead.alive, dead.exitcode = False, -9
    sup.tick(T0 + timedelta(seconds=2))
    ev = q(db, "SELECT severity, payload->>'exitcode', payload->'held_jobs' FROM ops_event WHERE kind = 'worker_crashed'")
    assert ev == [("error", "-9", [job.job_id])]
    assert len(sup.alive("load")) == 4 and dead not in sup.workers
    assert q(db, "SELECT status, attempts FROM ingest_file WHERE file_id = %s", job.job_id) == [("processing", 0)]


def test_stale_claims_reset_each_tick(db, tmp_path):
    sup, _ = make(db)
    job = claim_one(db, tmp_path, "ghost")
    with db.tx() as c:
        c.execute("UPDATE ingest_file SET claimed_at = now() - interval '5 minutes' WHERE file_id = %s", (job.job_id,))
    sup.tick(T0)
    assert q(db, "SELECT status, attempts FROM ingest_file WHERE file_id = %s", job.job_id) == [("queued", 0)]


def test_start_records_ingest_restarted(db):
    sup, _ = make(db)
    sup.run(should_stop=lambda: True)
    assert q(db, "SELECT severity FROM ops_event WHERE kind = 'ingest_restarted'") == [("warning",)]
