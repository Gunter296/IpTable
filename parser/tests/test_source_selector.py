import re
import pytest

from itable_parser.rules.source_selector import SourceSelector
from snapbuild import make_snapshot, save_block

SAVE = "IPTABLES-SAVE (backend mac dinh, filter/nat/mangle, co counter)"
NFC = "NF_TABLES VIA CONTAINER (iptables-save)"
CHECK = "IPTABLES COMPLETENESS CHECK (ipt|bang|chains|rules)"
BACKEND = "IPTABLES BACKEND (iptables --version)"


@pytest.fixture
def selector(registry):
    return SourceSelector(registry)


def test_complete_runtime(selector, tmp_path, registry):
    snap = make_snapshot(tmp_path, registry, [(BACKEND, ["iptables v1.4.21"]), (SAVE, save_block(6)),
                                              (CHECK, ["ipt|filter|chains=1|rules=6"])])
    rs = selector.build(snap)[0]
    assert rs["source"] == {"backend": "iptables-legacy", "tool_version": "1.4.21", "origin": "runtime",
                            "section_code": "IPTABLES_SAVE", "family_scope": "ipv4"}
    assert rs["capture_quality"]["status"] == "complete" and rs["capture_quality"]["captured_rules"] == 6
    assert rs["capture_quality"]["expected_rules"] == 6


def test_switches_to_nft_container_when_save_incomplete(selector, tmp_path, registry):
    snap = make_snapshot(tmp_path, registry, [(BACKEND, ["iptables v1.8.4 (nf_tables)"]), (SAVE, save_block(2)),
                                              (NFC, save_block(10)), (CHECK, ["ipt|filter|chains=1|rules=10"])])
    rs = selector.build(snap)[0]
    assert rs["source"]["section_code"] == "NF_TABLES_CONTAINER"
    assert rs["capture_quality"]["status"] == "complete" and rs["capture_quality"]["captured_rules"] == 10
    assert rs["capture_quality"]["note"]
    assert rs["source"]["backend"] == "iptables-nft"


def test_incomplete_without_alternative(selector, tmp_path, registry):
    snap = make_snapshot(tmp_path, registry, [(SAVE, save_block(2)), (CHECK, ["ipt|filter|chains=1|rules=10"])])
    rs = selector.build(snap)[0]
    assert rs["source"]["section_code"] == "IPTABLES_SAVE"
    assert (rs["capture_quality"]["status"], rs["capture_quality"]["captured_rules"]) == ("incomplete", 2)


def test_unknown_without_check_lines(selector, tmp_path, registry):
    snap = make_snapshot(tmp_path, registry, [(BACKEND, ["iptables v1.8.5 (nf_tables)"]), (SAVE, save_block(3))])
    rs = selector.build(snap)[0]
    assert rs["capture_quality"]["status"] == "unknown" and rs["capture_quality"]["expected_rules"] is None
    assert rs["source"]["backend"] == "iptables-nft"


def test_ipv6_and_persistent(selector, tmp_path, registry):
    v6 = ["*filter", ":INPUT DROP [0:0]", "-A INPUT -s ::/0 -j ACCEPT", "COMMIT"]
    pers = ["--- /etc/sysconfig/iptables ---", *save_block(2), "--- /etc/sysconfig/empty (khong co) ---"]
    snap = make_snapshot(tmp_path, registry, [(SAVE, save_block(1)), ("IP6TABLES (backend mac dinh)", v6),
                                              ("PERSISTENT IPTABLES (RHEL/CentOS)", pers)])
    kinds = [(r["source"]["origin"], r["source"]["family_scope"]) for r in selector.build(snap)]
    assert kinds == [("runtime", "ipv4"), ("runtime", "ipv6"), ("persistent", "ipv4")]
    persistent = selector.build(snap)[2]
    assert sum(len(c["rules"]) for c in persistent["chains"]) == 2
    assert persistent["source"]["section_code"] == "PERSISTENT_IPTABLES"


def test_sets_attached_to_runtime_v4(selector, tmp_path, registry, ipset_lines):
    snap = make_snapshot(tmp_path, registry, [(SAVE, save_block(1)), ("IPSET (ipset list)", ipset_lines)])
    rs = selector.build(snap)
    assert [s["name"] for s in rs[0]["sets"]] == ["cali40all-ipam-pools", "admins"]


def test_all_valid_schema(selector, tmp_path, registry, canonical_validator, mini_path):
    from itable_parser.reader import SnapshotReader
    for rs in selector.build(SnapshotReader(registry).read(mini_path)):
        assert list(canonical_validator.iter_errors(rs)) == []


def test_failed_snapshot_has_no_rulesets(selector, registry, failed_path):
    from itable_parser.reader import SnapshotReader
    assert selector.build(SnapshotReader(registry).read(failed_path)) == []


@pytest.mark.samples
def test_samples_total_rules(selector, samples_dir, registry):
    from itable_parser.reader import SnapshotReader
    total = 0
    for p in sorted(samples_dir.glob("*.txt")):
        for rs in selector.build(SnapshotReader(registry).read(p)):
            if rs["source"]["origin"] == "runtime" and rs["source"]["family_scope"] == "ipv4":
                total += sum(len(c["rules"]) for c in rs["chains"])
    assert total == 110810


from itable_parser.reader import SnapshotReader
from itable_parser.rules.source_selector import capture_by_table


def _mini_with(tmp_path, registry, mini_path, text):
    p = tmp_path / "m.txt"
    p.write_text(text)
    return SnapshotReader(registry).read(p)


def test_capture_incomplete_table(selector, tmp_path, registry):
    snap = make_snapshot(tmp_path, registry, [(SAVE, save_block(2)), (CHECK, ["ipt|filter|chains=1|rules=10", "ipt|nat|chains=3|rules=4"])])
    cap = {(c["family"], c["table"]): c for c in capture_by_table(snap, selector.build(snap))}
    assert cap[("ip", "filter")] == {"family": "ip", "table": "filter", "expected_rules": 10, "captured_rules": 2}
    assert cap[("ip", "nat")]["captured_rules"] == 0 and cap[("ip", "nat")]["expected_rules"] == 4


def test_capture_complete_table(selector, mini_path, registry):
    snap = SnapshotReader(registry).read(mini_path)
    cap = capture_by_table(snap, selector.build(snap))
    assert cap and all(c["captured_rules"] == c["expected_rules"] for c in cap)


def test_no_completeness_section(selector, mini_path, registry, tmp_path):  # Review Focus 4
    text = re.sub(r"===== IPTABLES COMPLETENESS CHECK[^\n]*=====\n(?:(?!=====)[^\n]*\n)*", "", mini_path.read_text())
    snap = _mini_with(tmp_path, registry, mini_path, text)
    cap = capture_by_table(snap, selector.build(snap))
    assert cap and all(c["expected_rules"] is None for c in cap)


def test_capture_ipv6_expected_none(selector, tmp_path, registry):
    v6 = ["*filter", ":INPUT DROP [0:0]", "-A INPUT -j ACCEPT", "COMMIT"]
    snap = make_snapshot(tmp_path, registry, [(SAVE, save_block(1)), ("IP6TABLES (backend mac dinh)", v6)])
    cap = {(c["family"], c["table"]): c for c in capture_by_table(snap, selector.build(snap))}
    assert cap[("ip6", "filter")]["expected_rules"] is None and cap[("ip6", "filter")]["captured_rules"] == 1
