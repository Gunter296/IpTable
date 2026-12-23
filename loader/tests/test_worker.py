"""Task 7: EvalWorker — lấy việc, vòng đời finding/edge, Engine lỗi (dùng FakeEngine)."""
from __future__ import annotations

import threading

import pytest

from docs import make_doc, rule, ruleset
from fake_engine import FakeEngine
from itable_loader.ingest import SnapshotIngestor
from itable_loader.worker import EvalWorker

pytestmark = pytest.mark.db
IP_ONLY = {"IPTABLES_SAVE": "ok"}


def q(db, sql, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()


def load(db, hour, ip="10.0.0.1", statuses=None, records=None, status="COLLECTED"):
    """Nạp một snapshot tổng hợp (có ruleset IPTABLES_SAVE) vào giờ `hour`."""
    doc = make_doc(ip=ip, collected=f"2026-11-11T{hour:02d}:00:00Z", status=status, statuses=statuses, records=records or {},
                   rulesets=[ruleset([rule(hour)])] if status == "COLLECTED" else None)
    return SnapshotIngestor(db).ingest(doc, "b", f"{ip}-{hour}.txt")


def state(db, table="finding_state"):
    return {r[0]: r[1:] for r in q(db, f"SELECT {'finding_key' if table == 'finding_state' else 'edge_key'}, status, reopen_count "
                                       f"FROM {table}")}


def worker(db, engine):
    return EvalWorker(db, engine)


def test_new_finding_then_open(db):
    eng = FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High")]).add(findings=[("k1", "PUB-MGMT", "High")])
    load(db, 1)
    w = worker(db, eng)
    assert w.drain() == 1 and state(db) == {"k1": ("new", 0)}
    load(db, 2)
    w.drain()
    assert state(db) == {"k1": ("open", 0)}


def test_rule_removed_resolved(db):
    eng = FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High")]).add(findings=[])
    load(db, 1); w = worker(db, eng); w.drain()
    load(db, 2); w.drain()
    assert q(db, "SELECT status, resolved_at IS NOT NULL FROM finding_state") == [("resolved", True)]


def test_reused_touches_last_seen(db):
    eng = FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High")], edges=[("e1", "ip")]).add(reuse=True)
    load(db, 1); w = worker(db, eng); w.drain()
    t1 = q(db, "SELECT last_seen FROM finding_state")[0][0]
    load(db, 2); w.drain()
    assert q(db, "SELECT status, last_seen > %s FROM finding_state", t1) == [("open", True)]
    assert q(db, "SELECT status, last_seen > first_seen FROM edge_state") == [("open", True)]


def test_reused_closes_collection_failed(db):
    eng = FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High")]).add(reuse=True)
    load(db, 1); w = worker(db, eng); w.drain()
    load(db, 2, status="COLLECTION_FAILED"); w.drain()
    assert {k: v[0] for k, v in state(db).items() if k != "k1"} == {q(db, "SELECT finding_key FROM finding_state WHERE policy_code = 'COLLECTION-FAILED'")[0][0]: "new"}
    load(db, 3); w.drain()
    assert q(db, "SELECT policy_code, status FROM finding_state ORDER BY policy_code") == [("COLLECTION-FAILED", "resolved"), ("PUB-MGMT", "open")]


def test_readded_reopened(db):
    eng = FakeEngine(db).add(findings=[("k1", "DUPLICATE", "Low")]).add(findings=[]).add(findings=[("k1", "DUPLICATE", "Low")])
    w = worker(db, eng)
    for h in (1, 2, 3):
        load(db, h); w.drain()
    assert state(db) == {"k1": ("reopened", 1)}


def test_routes_truncated_keeps_pub_open_and_logs(db):
    eng = FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High")]) \
        .add(findings=[], evaluated=["DUPLICATE"], skipped=[{"policy": "PUB-MGMT", "reason": "ROUTES truncated"}])
    w = worker(db, eng)
    load(db, 1); w.drain()
    load(db, 2, statuses={"ROUTES": "truncated"}, records={"ROUTES": []}); w.drain()
    assert state(db) == {"k1": ("new", 0)}
    ev = q(db, "SELECT severity, payload FROM ops_event WHERE kind = 'evaluation_incomplete'")
    assert len(ev) == 1
    assert ev[0][1]["unverified_open_findings"] == ["k1"] and ev[0][1]["skipped"][0]["policy"] == "PUB-MGMT"
    assert any(s["code"] == "ROUTES" and s["status"] == "truncated" for s in ev[0][1]["sections"])
    assert q(db, "SELECT issues->'unverified_open_findings' FROM engine_run ORDER BY run_id DESC LIMIT 1") == [(["k1"],)]


def test_collection_failed_then_ok(db):
    eng = FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High")]).add(findings=[("k1", "PUB-MGMT", "High")])
    w = worker(db, eng)
    load(db, 1); w.drain()
    load(db, 2, status="COLLECTION_FAILED"); w.drain()
    assert len(eng.calls) == 1                                    # snapshot lỗi không gọi Engine
    assert q(db, "SELECT run_kind, ruleset_version_id, input_hash FROM engine_run ORDER BY run_id DESC LIMIT 1") == [("loader", None, None)]
    rows = dict(q(db, "SELECT policy_code, status FROM finding_state"))
    assert rows == {"PUB-MGMT": "new", "COLLECTION-FAILED": "new"}   # finding khác giữ nguyên
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'collection_failed'") == [(1,)]
    load(db, 3); w.drain()
    assert dict(q(db, "SELECT policy_code, status FROM finding_state")) == {"PUB-MGMT": "open", "COLLECTION-FAILED": "resolved"}


def test_edge_family_not_evaluated_kept(db):
    eng = FakeEngine(db).add(edges=[("e4", "ip"), ("e6", "ip6")]).add(edges=[])
    w = worker(db, eng)
    # snapshot 1: cả ip và ip6; snapshot 2: chỉ có IPTABLES_SAVE, IP6TABLES_SAVE không dùng được
    SnapshotIngestor(db).ingest(make_doc(collected="2026-11-11T01:00:00Z", rulesets=[ruleset([rule(1)]), ruleset([rule(1)], code="IP6TABLES_SAVE")]), "b", "1")
    w.drain()
    SnapshotIngestor(db).ingest(make_doc(collected="2026-11-11T02:00:00Z", rulesets=[ruleset([rule(1)])],
                                         statuses={"IP6TABLES_SAVE": "not_available"}), "b", "2")
    w.drain()
    assert state(db, "edge_state") == {"e4": ("resolved", 0), "e6": ("new", 0)}


def test_engine_error_failed_then_requeue(db):
    eng = FakeEngine(db).add(fail="boom: db down", exit_code=2).add(findings=[("k1", "PUB-MGMT", "High")])
    w = worker(db, eng)
    load(db, 1)
    assert w.drain() == 1
    assert q(db, "SELECT status, attempts, error, error_kind, error_stage FROM eval_queue") == [
        ("failed", 1, "[engine] EngineExit2: boom: db down", "transient", "engine")]
    assert q(db, "SELECT kind, severity FROM ops_event WHERE kind = 'engine_failed'") == [("engine_failed", "error")]
    # D-281: mỗi lần lỗi một dòng error_log, ops_event trỏ tới nó
    assert q(db, "SELECT source, stage, error_type, message, attempt, detail->>'exit_code' FROM error_log") == [
        ("eval_queue", "engine", "EngineExit2", "boom: db down", 1, "2")]
    assert q(db, "SELECT (payload->>'error_id')::bigint = (SELECT error_id FROM error_log) FROM ops_event "
                 "WHERE kind = 'engine_failed'") == [(True,)]
    assert q(db, "SELECT count(*) FROM snapshot") == [(1,)] and state(db) == {}
    assert w.drain() == 0                                          # failed không tự chạy lại
    from itable_loader.queue_ops import requeue_failed
    assert requeue_failed(db) == 1
    assert w.drain() == 1 and state(db) == {"k1": ("new", 0)}
    assert q(db, "SELECT status FROM eval_queue") == [("done",)]


def test_process_in_collected_order(db):
    eng = FakeEngine(db)
    ids = [load(db, h).snapshot_id for h in (1, 2, 3)]
    with db.tx() as c:   # đảo thứ tự enqueue để chắc chắn worker sắp theo collected_at, không theo queue_id
        c.execute("UPDATE eval_queue SET queue_id = queue_id + 100 WHERE snapshot_id = %s", (ids[0],))
    worker(db, eng).drain()
    assert eng.calls == ids


def test_two_workers_one_server(db):
    eng = FakeEngine(db).add(delay=0.6).add(delay=0.0)
    load(db, 1); load(db, 2)
    results = []
    barrier = threading.Barrier(2)

    def go():
        barrier.wait()
        results.append(worker(db, eng).run_once())

    ts = [threading.Thread(target=go) for _ in range(2)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert sorted(results) == [False, True]    # một worker chạy, worker kia thấy server bị khoá
    assert eng.max_active == 1 and len(eng.calls) == 1
    assert q(db, "SELECT count(*) FROM eval_queue WHERE status = 'pending'") == [(1,)]
