"""Task 8: server retired — đánh dấu, bỏ đánh dấu, tự kích hoạt lại."""
from __future__ import annotations

import pytest

from fake_engine import FakeEngine
from itable_loader.retired import retire_server, unretire_server
from itable_loader.worker import EvalWorker
from test_worker import load, q

pytestmark = pytest.mark.db


def seeded(db):
    eng = FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High"), ("k2", "DUPLICATE", "Low")], edges=[("e1", "ip")])
    load(db, 1)
    EvalWorker(db, eng).drain()
    return eng, q(db, "SELECT server_id FROM server")[0][0]


def test_retire_closes_open(db):
    _, sid = seeded(db)
    retire_server(db, sid, "admin")
    assert q(db, "SELECT status, retired_by, retired_at IS NOT NULL FROM server") == [("retired", "admin", True)]
    assert q(db, "SELECT DISTINCT status, close_reason, closed_at IS NOT NULL FROM finding_state") == [("closed", "server_retired", True)]
    assert q(db, "SELECT status, close_reason FROM edge_state") == [("closed", "server_retired")]


def test_unretire_reopens_only_server_retired_rows(db):
    _, sid = seeded(db)
    with db.tx() as c:   # k2 đã đóng vì lý do khác
        c.execute("UPDATE finding_state SET status = 'closed', close_reason = 'manual', closed_at = now() WHERE finding_key = 'k2'")
    retire_server(db, sid, "admin")
    unretire_server(db, sid)
    assert q(db, "SELECT status FROM server") == [("active",)]
    assert q(db, "SELECT finding_key, status, close_reason FROM finding_state ORDER BY 1") == [("k1", "open", None), ("k2", "closed", "manual")]
    assert q(db, "SELECT status, close_reason FROM edge_state") == [("open", None)]


def test_new_snapshot_reactivates(db):
    eng, sid = seeded(db)
    retire_server(db, sid, "admin")
    eng.add(findings=[("k1", "PUB-MGMT", "High")], edges=[("e1", "ip")])
    load(db, 2)
    EvalWorker(db, eng).drain()
    assert q(db, "SELECT status FROM server") == [("active",)]
    assert q(db, "SELECT kind FROM ops_event WHERE kind = 'server_reactivated'") == [("server_reactivated",)]
    assert q(db, "SELECT finding_key, status FROM finding_state ORDER BY 1") == [("k1", "open"), ("k2", "resolved")]
