import json

from itable_parser.rules.nft_adapter import NftJsonAdapter
from itable_parser.rules.source_selector import SourceSelector
from snapbuild import make_snapshot


def _text(mini_path):
    return (mini_path.parent / "nft_inet_filter.json").read_text()


def test_base_chain_and_rules(mini_path):
    chains = NftJsonAdapter().parse(_text(mini_path), skip_tables={("ip", "filter")})
    assert [(c["family"], c["table"], c["name"]) for c in chains] == [("inet", "filter", "input")]
    c = chains[0]
    assert (c["hook"], c["priority"], c["policy"], c["builtin"]) == ("input", 0, "drop", True)
    r1, r2, r3 = c["rules"]
    assert r1["match"]["state"] == ["ESTABLISHED", "RELATED"] and r1["verdict"]["kind"] == "accept"
    assert r2["match"]["src"] == ["10.0.0.0/8"] and r2["match"]["dport"] == [[22, 22], [8000, 9000]]
    assert r2["match"]["proto"] == "tcp"
    assert r3["match"]["src_set"] == "admins" and r3["match"]["src_set_neg"] is True
    assert r3["match_precision"] == "over_approx" and r3["verdict"]["kind"] == "drop"
    assert r3["file_line"] is None and json.loads(r1["raw"])[1] == {"accept": None}


def test_skip_tables_default_keeps_all(mini_path):
    names = [(c["family"], c["table"]) for c in NftJsonAdapter().parse(_text(mini_path))]
    assert names == [("inet", "filter"), ("ip", "filter")]


def test_sets(mini_path):
    assert NftJsonAdapter().parse_sets(_text(mini_path)) == [
        {"name": "admins", "type": "ipv4_addr", "family": "inet", "members": ["10.1.1.1"]}]


def test_valid_schema(mini_path, canonical_validator):
    rs = {"schema_version": "canonical-ruleset/1.0", "server_ip": "10.0.0.1", "collected_at": "2026-11-11T02:10:51Z",
          "source": {"backend": "nft", "origin": "runtime", "section_code": "NFTABLES_JSON"},
          "capture_quality": {"status": "unknown"}, "chains": NftJsonAdapter().parse(_text(mini_path)), "sets": []}
    assert list(canonical_validator.iter_errors(rs)) == []


def test_selector_uses_nft_for_pure_nftables(registry, tmp_path, mini_path):
    snap = make_snapshot(tmp_path, registry, [
        ("FIREWALL SERVICE STATUS", ["nftables: active", "firewalld: inactive"]),
        ("NFTABLES (nft -j list ruleset)", [_text(mini_path).replace("\n", " ")])])
    rs = SourceSelector(registry).build(snap)[0]
    assert rs["source"]["backend"] == "nft" and rs["source"]["section_code"] == "NFTABLES_JSON"
    assert sum(len(c["rules"]) for c in rs["chains"]) == 4
    assert rs["sets"][0]["name"] == "admins"
