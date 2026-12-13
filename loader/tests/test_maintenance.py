"""Task 10: assets load và maintenance (retention, bảo vệ, khoá, lịch)."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from docs import make_doc, rule, ruleset
from fake_engine import FakeEngine
from itable_loader.ingest import SnapshotIngestor
from itable_loader.maintenance import load_assets, run_maintenance
from itable_loader.retired import retire_server
from itable_loader.worker import EvalWorker

pytestmark = pytest.mark.db
NOW = datetime.now(timezone.utc)


def q(db, sql, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def ingest(db, ago_hours, ip="10.0.0.1", rules=1, records=None):
    doc = make_doc(ip=ip, collected=iso(NOW - timedelta(hours=ago_hours)), records=records or {},
                   rulesets=[ruleset([rule(i) for i in range(1, rules + 1)])])
    return SnapshotIngestor(db).ingest(doc, "b", f"{ip}-{ago_hours}")


def later(days=61):
    return NOW + timedelta(days=days)


def write_assets(path, n, prefix="10.1"):
    path.write_text(json.dumps({f"{prefix}.{i // 250}.{i % 250 + 1}": {"service_code": f"S{i}", "service_name": f"svc{i}"}
                                for i in range(n)}))


def test_load_assets_dict_and_list(db, tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"10.0.0.1": {"service_code": "A", "service_name": "Alpha", "purpose": "web"}, "10.0.0.2": "B"}))
    assert load_assets(db, p) == 2
    assert q(db, "SELECT host(ip), service_code, service_name FROM asset_service ORDER BY ip") == [("10.0.0.1", "A", "Alpha"), ("10.0.0.2", "B", None)]
    p.write_text(json.dumps([{"ip": "10.0.0.9", "service_code": "Z", "service_name": "Zed"}]))
    assert load_assets(db, p) == 1
    assert q(db, "SELECT host(ip) FROM asset_service") == [("10.0.0.9",)]      # ghi đè hoàn toàn


def test_assets_never_empty_during_load(db, tmp_path):
    seed, big = tmp_path / "seed.json", tmp_path / "big.json"
    write_assets(seed, 50, "10.2")
    write_assets(big, 6000, "10.3")
    load_assets(db, seed)
    stop, seen = threading.Event(), []

    def reader():
        while not stop.is_set():
            seen.append(q(db, "SELECT count(*) FROM asset_service")[0][0])

    t = threading.Thread(target=reader)
    t.start()
    time.sleep(0.2)
    for _ in range(3):
        load_assets(db, big)
        load_assets(db, seed)
    stop.set(); t.join()
    assert len(seen) > 5 and 0 not in seen and set(seen) <= {50, 6000}


def test_retention_keeps_referenced_run(db):
    eng = FakeEngine(db).add(findings=[("k1", "PUB-MGMT", "High")]).add(findings=[]).add(findings=[])
    w = EvalWorker(db, eng)
    for h in (30, 20, 10):
        ingest(db, h, rules=h)
        w.drain()
    runs = [r[0] for r in q(db, "SELECT run_id FROM engine_run ORDER BY run_id")]
    assert q(db, "SELECT last_run_id FROM finding_state") == [(runs[0],)]
    run_maintenance(db, later())
    assert [r[0] for r in q(db, "SELECT run_id FROM engine_run ORDER BY run_id")] == [runs[0], runs[2]]


def test_latest_snapshot_of_active_server_kept(db):
    for h, rules in ((30, 1), (20, 2), (10, 3)):
        ingest(db, h, rules=rules, records={"LISTENING_SOCKETS": [{"proto": "tcp", "bind_addr": "0.0.0.0", "family": "ip",
                                            "port": 20 + rules, "exe": "/x"}]})
    assert q(db, "SELECT count(*) FROM snapshot") == [(3,)]
    rep = run_maintenance(db, later())
    assert q(db, "SELECT collected_at = %s FROM snapshot", NOW.replace(microsecond=0) - timedelta(hours=10)) == [(True,)]
    assert q(db, "SELECT count(*) FROM listen_seen WHERE valid_to IS NULL") == [(1,)]      # dòng đang mở còn
    assert q(db, "SELECT count(*) FROM listen_seen WHERE valid_to IS NOT NULL") == [(0,)]  # dòng đóng quá hạn bị xoá
    assert q(db, "SELECT count(*) FROM section_version") == [(1,)]                          # chỉ version của snapshot mới nhất
    assert q(db, "SELECT count(*) FROM fw_rule") == [(3,)]
    assert rep.deleted["snapshot"] == 2


def test_retention_noop_when_young(db):
    ingest(db, 30)
    ingest(db, 10, rules=2)
    run_maintenance(db, NOW + timedelta(days=1))
    assert q(db, "SELECT count(*) FROM snapshot") == [(2,)]


def test_state_deleted_after_90d_last_seen(db):
    eng = FakeEngine(db).add(findings=[("k1", "A", "Low"), ("k2", "B", "Low")], edges=[("e1", "ip"), ("e2", "ip")])
    ingest(db, 5)
    EvalWorker(db, eng).drain()
    with db.tx() as c:
        c.execute("UPDATE finding_state SET last_seen = %s WHERE finding_key = 'k1'", (NOW - timedelta(days=91),))
        c.execute("UPDATE finding_state SET last_seen = %s WHERE finding_key = 'k2'", (NOW - timedelta(days=89),))
        c.execute("UPDATE edge_state SET last_seen = %s WHERE edge_key = 'e1'", (NOW - timedelta(days=91),))
    run_maintenance(db, NOW)
    assert q(db, "SELECT finding_key FROM finding_state") == [("k2",)]
    assert q(db, "SELECT edge_key FROM edge_state") == [("e2",)]


def test_retired_purged_after_90d(db):
    ingest(db, 5, ip="10.0.0.1"); ingest(db, 5, ip="10.0.0.2")
    ids = {ip: sid for sid, ip in q(db, "SELECT server_id, host(ip) FROM server")}
    for ip in ids:
        retire_server(db, ids[ip], "admin")
    with db.tx() as c:
        c.execute("UPDATE server SET retired_at = %s WHERE host(ip) = '10.0.0.1'", (NOW - timedelta(days=91),))
        c.execute("UPDATE server SET retired_at = %s WHERE host(ip) = '10.0.0.2'", (NOW - timedelta(days=89),))
    run_maintenance(db, NOW)
    assert q(db, "SELECT host(ip) FROM server") == [("10.0.0.2",)]
    assert q(db, "SELECT count(*) FROM snapshot") == [(1,)]
    assert q(db, "SELECT payload->>'ip' FROM ops_event WHERE kind = 'server_purged'") == [("10.0.0.1",)]


def test_stale_reminder_throttled(db, tmp_path):
    p = tmp_path / "a.json"
    write_assets(p, 3)
    load_assets(db, p)
    with db.tx() as c:
        c.execute("UPDATE asset_service SET loaded_at = %s", (NOW - timedelta(days=100),))
    n = lambda: q(db, "SELECT count(*) FROM ops_event WHERE kind = 'asset_service_stale'")[0][0]
    run_maintenance(db, NOW)
    assert n() == 1
    run_maintenance(db, NOW + timedelta(days=3))
    assert n() == 1
    run_maintenance(db, NOW + timedelta(days=8))
    assert n() == 2


def test_report_event_and_idempotent(db):
    ingest(db, 30); ingest(db, 10, rules=2)
    r1 = run_maintenance(db, later())
    r2 = run_maintenance(db, later())
    assert r1.deleted["snapshot"] == 1 and r2.deleted.get("snapshot", 0) == 0
    ev = q(db, "SELECT payload->'deleted'->>'snapshot' FROM ops_event WHERE kind = 'maintenance_done' ORDER BY event_id")
    assert ev == [("1",), ("0",)]


def test_schedule_flag_off_skips_scheduled_only(db):
    ingest(db, 30); ingest(db, 10, rules=2)
    with db.tx() as c:
        c.execute("INSERT INTO ops_setting(key, value) VALUES ('maintenance.schedule_enabled', 'false'::jsonb)")
    assert run_maintenance(db, later(), scheduled=True).skipped == "schedule_disabled"
    assert q(db, "SELECT count(*) FROM snapshot") == [(2,)]
    assert run_maintenance(db, later()).skipped is None        # chạy tay/sau đợt không bị cờ chặn
    assert q(db, "SELECT count(*) FROM snapshot") == [(1,)]


def test_concurrent_run_skipped(db):
    from itable_loader.maintenance import LOCK_KEY
    holder = db.connect()
    assert holder.execute("SELECT pg_try_advisory_lock(%s, %s)", LOCK_KEY).fetchone()[0]
    try:
        assert run_maintenance(db, later()).skipped == "locked"
    finally:
        holder.close()


def test_inbox_disk_warning(db, tmp_path, monkeypatch):
    import shutil
    monkeypatch.setattr(shutil, "disk_usage", lambda p: shutil._ntuple_diskusage(100, 95, 5))
    run_maintenance(db, NOW, inbox=tmp_path, disk_warn_percent=90)
    assert q(db, "SELECT severity FROM ops_event WHERE kind = 'inbox_disk_high'") == [("warning",)]
    run_maintenance(db, NOW, inbox=tmp_path, disk_warn_percent=99)
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'inbox_disk_high'") == [(1,)]
