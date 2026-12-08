"""Task 6: capture_check, fw_rule_activity và tính nguyên tử của một snapshot."""
from __future__ import annotations

import pytest

from docs import cap, make_doc, rule, ruleset
from itable_loader.ingest import SnapshotIngestor

pytestmark = pytest.mark.db


def q(db, sql, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()


def test_capture_check_rows(db):
    r = SnapshotIngestor(db).ingest(make_doc(capture=[cap("ip", "filter", 6, 6), cap("ip", "nat", 10, 4)]), "b", "1")
    assert q(db, "SELECT family, table_name, expected_rules, captured_rules FROM capture_check WHERE snapshot_id = %s "
                 "ORDER BY table_name", r.snapshot_id) == [("ip", "filter", 6, 6), ("ip", "nat", 10, 4)]


def test_activity_only_on_change(db):
    ing = SnapshotIngestor(db)
    rs = lambda p1, p2: [ruleset([rule(1, pkts=p1), rule(2, pkts=p2)])]
    ing.ingest(make_doc(collected="2026-11-11T01:00:00Z", rulesets=rs(5, 0)), "b", "1")
    assert q(db, "SELECT count(*) FROM fw_rule_activity") == [(2,)]
    ing.ingest(make_doc(collected="2026-11-11T02:00:00Z", rulesets=rs(9, 0)), "b", "2")   # chỉ đổi số gói, vẫn hit/zero
    assert q(db, "SELECT count(*) FROM fw_rule_activity") == [(2,)]
    ing.ingest(make_doc(collected="2026-11-11T03:00:00Z", rulesets=rs(9, 3)), "b", "3")   # rule 2: zero -> hit
    rows = q(db, "SELECT state, valid_to IS NULL FROM fw_rule_activity")
    assert sorted(rows) == [("hit", True), ("hit", True), ("zero", False)]


def test_activity_skips_rules_without_counters(db):
    SnapshotIngestor(db).ingest(make_doc(rulesets=[ruleset([rule(1)])]), "b", "1")
    assert q(db, "SELECT count(*) FROM fw_rule_activity") == [(0,)]


def test_failure_rolls_back_whole_snapshot(db, monkeypatch):
    ing = SnapshotIngestor(db)
    good = make_doc(ip="10.0.0.1", collected="2026-11-11T01:00:00Z", rulesets=[ruleset([rule(1)])])
    bad = make_doc(ip="10.0.0.2", collected="2026-11-11T01:00:00Z", rulesets=[ruleset([rule(7)])])

    def boom(*a, **k):
        raise RuntimeError("giả lỗi tầng 3")

    with monkeypatch.context() as m:
        m.setattr(ing, "_write_tier3", boom)
        r = ing.ingest(bad, "b", "bad.txt")
    assert r.status == "failed" and "giả lỗi" in r.error
    assert q(db, "SELECT count(*) FROM snapshot") == [(0,)]
    assert q(db, "SELECT count(*) FROM section_version") == [(0,)]
    assert q(db, "SELECT count(*) FROM fw_rule") == [(0,)]
    assert q(db, "SELECT status, error_kind FROM ingest_file") == [("failed", "permanent")]
    assert q(db, "SELECT kind FROM ops_event") == [("file_failed",)]
    assert ing.ingest(good, "b", "good.txt").status == "loaded"
    assert ing.ingest(bad, "b", "bad.txt").status == "loaded"     # file lỗi nạp lại được
