"""Task 4: manifest và tầng 2 (section_version)."""
from __future__ import annotations

import pytest

from docs import make_doc, rule, ruleset
from itable_loader.ingest import SnapshotIngestor
from itable_parser.models import Deferred

pytestmark = pytest.mark.db


def q(db, sql, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()


def version_of(db, snapshot_id, code):
    return q(db, "SELECT ms.version_id FROM snapshot s JOIN manifest_section ms USING (manifest_id) "
                 "WHERE s.snapshot_id = %s AND ms.section_code = %s", snapshot_id, code)[0][0]


def test_same_file_content_reuses_versions(db):
    ing = SnapshotIngestor(db)
    r1 = ing.ingest(make_doc(collected="2026-11-11T01:00:00Z", rulesets=[ruleset([rule(1, pkts=5), rule(2)])]), "b", "1.txt")
    r2 = ing.ingest(make_doc(collected="2026-11-11T02:00:00Z", rulesets=[ruleset([rule(1, pkts=99), rule(2)])]), "b", "2.txt")
    assert version_of(db, r1.snapshot_id, "IPTABLES_SAVE") == version_of(db, r2.snapshot_id, "IPTABLES_SAVE")
    assert q(db, "SELECT count(*) FROM fw_rule")[0][0] == 2
    assert q(db, "SELECT count(*) FROM snapshot_manifest")[0][0] == 1
    assert q(db, "SELECT count(DISTINCT manifest_id) FROM snapshot")[0][0] == 1


def test_rule_added_new_version(db):
    ing = SnapshotIngestor(db)
    r1 = ing.ingest(make_doc(collected="2026-11-11T01:00:00Z", rulesets=[ruleset([rule(1)])]), "b", "1.txt")
    r2 = ing.ingest(make_doc(collected="2026-11-11T02:00:00Z", rulesets=[ruleset([rule(1), rule(2)])]), "b", "2.txt")
    assert version_of(db, r1.snapshot_id, "IPTABLES_SAVE") != version_of(db, r2.snapshot_id, "IPTABLES_SAVE")
    assert q(db, "SELECT count(*) FROM fw_rule")[0][0] == 3
    assert q(db, "SELECT count(*) FROM snapshot_manifest")[0][0] == 2


def test_absent_recorded_in_manifest(db):
    r = SnapshotIngestor(db).ingest(make_doc(statuses={"SYSCTL": "absent", "ROUTES": "not_available"},
                                             records={"ROUTES": []}), "b", "1.txt")
    rows = q(db, "SELECT section_code, status, version_id FROM manifest_section WHERE manifest_id = "
                 "(SELECT manifest_id FROM snapshot WHERE snapshot_id = %s) ORDER BY 1", r.snapshot_id)
    assert rows == [("ROUTES", "not_available", None), ("SYSCTL", "absent", None)]


def test_parser_version_change_new_version(db):
    ing = SnapshotIngestor(db)
    rs = [ruleset([rule(1)])]
    r1 = ing.ingest(make_doc(collected="2026-11-11T01:00:00Z", rulesets=rs, parser_version="0.3.0"), "b", "1.txt")
    r2 = ing.ingest(make_doc(collected="2026-11-11T02:00:00Z", rulesets=rs, parser_version="0.4.0"), "b", "2.txt")
    assert version_of(db, r1.snapshot_id, "IPTABLES_SAVE") != version_of(db, r2.snapshot_id, "IPTABLES_SAVE")
    assert q(db, "SELECT parser_version FROM section_version ORDER BY version_id") == [("0.3.0",), ("0.4.0",)]


def test_only_ok_or_empty_tier2_sections_get_version(db):
    r = SnapshotIngestor(db).ingest(make_doc(records={"ROUTES": [], "NET_INTERFACES": []},
                                             statuses={"ROUTES": "truncated", "NET_INTERFACES": "empty"}), "b", "1.txt")
    assert version_of(db, r.snapshot_id, "ROUTES") is None
    assert version_of(db, r.snapshot_id, "NET_INTERFACES") is not None


def test_rule_chain_set_rows(db):
    sets = [{"name": "admins", "type": "hash:ip", "family": "inet", "members": ["10.1.1.1", "10.1.1.2"]}]
    r = rule(1, src=["10.0.0.0/8"], dport=[[22, 22], [8080, 8081]])
    SnapshotIngestor(db).ingest(make_doc(rulesets=[ruleset([r], sets=sets)], records={"IPSET": []}, extra_codes=("IPSET",)), "b", "1.txt")
    row = q(db, "SELECT proto, src::text, dport::text, verdict_kind, fingerprint, occurrence, position, "
                "match->>'proto', warnings::text FROM fw_rule")[0]
    assert row == ("tcp", "{10.0.0.0/8}", "{[22,23),[8080,8082)}", "accept", r["fingerprint"], 1, 1, "tcp", "[]")
    assert q(db, "SELECT source_origin, family, table_name, chain_name, builtin, hook, policy FROM fw_chain") == \
        [("runtime", "ip", "filter", "INPUT", True, "input", "drop")]
    assert q(db, "SELECT name, type FROM fw_set") == [("admins", "hash:ip")]
    assert q(db, "SELECT member FROM fw_set_member ORDER BY 1") == [("10.1.1.1",), ("10.1.1.2",)]


def test_network_rows(db):
    recs = {
        "NET_INTERFACES": [{"name": "eth0", "mac": "aa:bb", "state": "up", "kind": None,
                            "addrs": [{"family": "ip", "cidr": "10.0.0.1/24", "scope": "global"}]}],
        "ROUTES": [{"family": "ip", "table": "main", "type": "unicast", "dst": "default", "gateway": "10.0.0.254",
                    "dev": "eth0", "metric": 100, "proto": "static", "scope": None, "src": None}],
        "POLICY_ROUTING": {"ip_rules": [{"family": "ip", "priority": 100, "from": "10.0.0.0/8", "to": None,
                                         "fwmark": None, "iif": None, "table": "main"}],
                           "routes_v6": [{"family": "ip6", "table": "main", "type": "unicast", "dst": "::/0",
                                          "gateway": None, "dev": "eth0", "metric": None, "proto": None, "scope": None,
                                          "src": None}]},
    }
    SnapshotIngestor(db).ingest(make_doc(records=recs), "b", "1.txt")
    assert q(db, "SELECT name, state, addrs->0->>'cidr', mac FROM net_interface") == [("eth0", "up", "10.0.0.1/24", "aa:bb")]
    assert q(db, "SELECT family, dst, gateway, metric FROM route ORDER BY family") == \
        [("ip", "default", "10.0.0.254", 100), ("ip6", "::/0", None, None)]
    assert q(db, "SELECT family, priority, from_cidr, table_name FROM ip_rule") == [("ip", 100, "10.0.0.0/8", "main")]


# Tái hiện lỗi D-258: metric route uint32 max (4294967295) từng làm COPY tràn kiểu integer.
def test_route_metric_uint32_max(db):
    recs = {"ROUTES": [{"family": "ip", "table": "main", "type": "unreachable", "dst": "10.9.9.0/24",
                        "gateway": None, "dev": None, "metric": 4294967295, "proto": None, "scope": None,
                        "src": None}]}
    SnapshotIngestor(db).ingest(make_doc(records=recs), "b", "1.txt")
    assert q(db, "SELECT metric FROM route") == [(4294967295,)]


def test_parse_deferred_with_section_version(db):
    doc = make_doc(rulesets=[ruleset([rule(1)])])
    doc.deferred = [Deferred(section_code="IPTABLES_SAVE", title="IPTABLES-SAVE", file_line=7, reason="syntax_error", raw="-A X --bad")]
    SnapshotIngestor(db).ingest(doc, "b", "1.txt")
    assert q(db, "SELECT section_code, file_line, reason, raw FROM parse_deferred") == [("IPTABLES_SAVE", 7, "syntax_error", "-A X --bad")]


def test_snapshot_ruleset_meta_written(db):
    """D-231: nguồn + capture_quality của ruleset lưu theo snapshot (cần cho DbInputAdapter của Engine)."""
    rs = ruleset([rule(1)])
    rs["capture_quality"] = {"status": "incomplete", "expected_rules": 3, "captured_rules": 1, "note": None}
    r = SnapshotIngestor(db).ingest(make_doc(rulesets=[rs]), "b", "1.txt")
    rows = q(db, "SELECT ord, section_code, origin, source->>'backend', source->>'family_scope', "
                 "capture_quality->>'status', (capture_quality->>'captured_rules')::int, sets_section "
                 "FROM snapshot_ruleset WHERE snapshot_id = %s", r.snapshot_id)
    assert rows == [(0, "IPTABLES_SAVE", "runtime", "iptables-legacy", "ipv4", "incomplete", 1, None)]


def test_snapshot_ruleset_sets_section(db):
    """Set của iptables nằm ở section IPSET; ruleset nft mang set riêng."""
    rs = ruleset([rule(1)], sets=[{"name": "s1", "type": "hash:ip", "family": "ip", "members": ["1.1.1.1"]}])
    r = SnapshotIngestor(db).ingest(make_doc(rulesets=[rs], statuses={"IPSET": "ok"}, records={"IPSET": []}), "b", "1.txt")
    assert q(db, "SELECT sets_section FROM snapshot_ruleset WHERE snapshot_id = %s", r.snapshot_id) == [("IPSET",)]
