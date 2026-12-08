"""Test tools/build_engine_input.py: SnapshotDoc -> engine-input/1.1 (plan engine-core Task 11)."""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

import build_engine_input as bei

ROOT = Path(__file__).resolve().parents[2]
SECTIONS = json.loads((ROOT / "config" / "sections.v1.json").read_text(encoding="utf-8"))
SNAPSHOTS = ROOT / "testdata" / "snapshots"


# Dựng SnapshotDoc tối thiểu với các section và record cho trước.
def make_doc(sections=None, records=None, rulesets=None, capture=None):
    return {
        "schema_version": "snapshot-doc/1.0",
        "meta": {"server_ip": "10.9.0.99", "dcim_name": "x", "manager": "m", "status": "COLLECTED",
                 "collected_at": "2026-11-11T02:10:51Z", "os_name": "CentOS", "os_version": "7.9",
                 "kernel_release": "3.10.0", "arch": "x86_64"},
        "sections": [{"code": c, "status": s} for c, s in (sections or {}).items()],
        "rulesets": rulesets or [], "capture": capture or [], "records": records or {},
    }


# Ruleset runtime rỗng của một section.
def ruleset(section, scope="ipv4", origin="runtime"):
    return {"schema_version": "canonical-ruleset/1.0", "server_ip": "10.9.0.99", "collected_at": "2026-11-11T02:10:51Z",
            "source": {"backend": "iptables-legacy", "origin": origin, "section_code": section, "family_scope": scope},
            "capture_quality": {"status": "complete"}, "chains": [], "sets": []}


# Validator cho schema engine-input với $ref tới canonical-ruleset.
def input_validator():
    resources = []
    for p in (ROOT / "schemas").glob("*.schema.json"):
        doc = json.loads(p.read_text(encoding="utf-8"))
        if "$id" in doc:
            resources.append((doc["$id"], Resource.from_contents(doc)))
    reg = Registry().with_resources(resources)
    schema = json.loads((ROOT / "schemas" / "engine-input.v1.schema.json").read_text(encoding="utf-8"))
    return Draft202012Validator(schema, registry=reg)


def test_section_status_maps_runtime():
    doc = make_doc({"IPTABLES_SAVE": "ok", "ROUTES": "truncated"}, rulesets=[ruleset("IPTABLES_SAVE")])
    out = bei.build(doc, SECTIONS)
    assert out["section_status"]["RULESET_RUNTIME_ip"] == "ok"
    assert out["section_status"]["ROUTES"] == "truncated"
    assert "RULESET_RUNTIME_ip6" not in out["section_status"]
    assert "DOCKER_INSPECT" not in out["section_status"]  # section không có -> không ghi khoá


def test_runtime_ip6_from_ip6tables_section():
    doc = make_doc({"IPTABLES_SAVE": "ok", "IP6TABLES_SAVE": "empty"},
                   rulesets=[ruleset("IPTABLES_SAVE"), ruleset("IP6TABLES_SAVE", "ipv6")])
    out = bei.build(doc, SECTIONS)
    assert out["section_status"]["RULESET_RUNTIME_ip6"] == "empty"


def test_both_scope_ruleset_feeds_both_families():
    doc = make_doc({"NFTABLES_JSON": "ok"}, rulesets=[ruleset("NFTABLES_JSON", "both")])
    out = bei.build(doc, SECTIONS)
    assert out["section_status"]["RULESET_RUNTIME_ip"] == "ok"
    assert out["section_status"]["RULESET_RUNTIME_ip6"] == "ok"


def test_listen_family_inferred():
    recs = {"LISTENING_SOCKETS": [
        {"proto": "tcp", "bind_addr": "::", "port": 22, "family": None, "v6only": None, "exe": "/usr/sbin/sshd", "user": "root"},
        {"proto": "tcp", "bind_addr": "*", "port": 80, "family": None, "v6only": None, "exe": None, "user": None}]}
    out = bei.build(make_doc({"LISTENING_SOCKETS": "ok"}, recs), SECTIONS)
    fams = {l["port"]: l["family"] for l in out["context"]["listens"]}
    assert fams == {22: "ip6", 80: "ip"}


def test_sysctl_bridge_nf_null_when_absent():
    out = bei.build(make_doc({"SYSCTL": "ok"}, {"SYSCTL": [{"key": "net.ipv4.ip_forward", "value": "1"}]}), SECTIONS)
    s = out["context"]["sysctl"]
    assert s["ip_forward"] == 1
    assert s["bridge_nf_call_iptables"] is None and s["bridge_nf_call_ip6tables"] is None
    recs = {"SYSCTL": [{"key": "net.bridge.bridge-nf-call-iptables", "value": "1"},
                       {"key": "net.bridge.bridge-nf-call-ip6tables", "value": "0"}]}
    s = bei.build(make_doc({"SYSCTL": "ok"}, recs), SECTIONS)["context"]["sysctl"]
    assert s["bridge_nf_call_iptables"] == 1 and s["bridge_nf_call_ip6tables"] == 0


def test_sysctl_from_forwarding_section():
    recs = {"FORWARDING": [{"key": "net.ipv6.conf.all.forwarding", "value": "1"},
                           {"key": "net.ipv6.conf.all.disable_ipv6", "value": "x"}]}
    s = bei.build(make_doc({"FORWARDING": "ok"}, recs), SECTIONS)["context"]["sysctl"]
    assert s["ipv6_forward"] == 1 and s["disable_ipv6"] is None


def test_routes_default_becomes_null_dst():
    recs = {"ROUTES": [
        {"family": "ip", "table": "main", "type": "unicast", "dst": "0.0.0.0/0", "gateway": "10.0.0.1", "dev": "eth0", "proto": "static", "scope": None},
        {"family": "ip", "table": "main", "type": "unicast", "dst": "198.51.100.0/23", "gateway": "10.0.0.1", "dev": "eth0", "proto": None, "scope": None},
        {"family": "ip", "table": "main", "type": "blackhole", "dst": "192.0.2.0/24", "gateway": None, "dev": None, "proto": None, "scope": None}]}
    routes = bei.build(make_doc({"ROUTES": "ok"}, recs), SECTIONS)["context"]["routes"]
    assert [r["dst"] for r in routes] == [None, "198.51.100.0/23"]


def test_docker_publish_from_bindings():
    recs = {"DOCKER_INSPECT": {"containers": [{"container_id": "aa11", "name": "/web", "network_mode": "bridge",
            "ips": [{"network": "bridge", "cidr": "172.17.0.2/16"}],
            "port_bindings": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}}], "networks": []}}
    dp = bei.build(make_doc({"DOCKER_INSPECT": "ok"}, recs), SECTIONS)["context"]["docker_publish"]
    assert dp == [{"container_id": "aa11", "container_name": "web", "host_ip": "0.0.0.0", "host_port": 8080,
                   "proto": "tcp", "container_ip": "172.17.0.2", "container_port": 80}]


def test_output_validates_schema():
    doc = make_doc({"IPTABLES_SAVE": "ok"}, {"NET_INTERFACES": [{"name": "eth0", "state": "up", "kind": None,
                   "addrs": [{"family": "ip", "cidr": "10.0.0.5/24", "scope": "global"}]}]},
                   rulesets=[ruleset("IPTABLES_SAVE")],
                   capture=[{"family": "ip", "table": "filter", "expected_rules": 3, "captured_rules": 3}])
    out = bei.build(doc, SECTIONS)
    errors = list(input_validator().iter_errors(out))
    assert errors == [], errors[:3]
    assert out["schema_version"] == "engine-input/1.1"
    assert out["context"]["capture"][0]["captured_rules"] == 3


def test_policy_sha256_is_canonical_of_body():
    import hashlib
    body = bei.load_policy(ROOT / "config" / "policy.v1.yaml")
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    out = bei.build(make_doc(), SECTIONS, policy_body=body)
    assert out["policy_config"]["sha256"] == hashlib.sha256(canon).hexdigest()
    assert out["policy_config"]["version"] == body["version"]


def test_parser_output_on_snapshots_validates():
    from itable_parser.assembler import SnapshotAssembler
    from itable_parser.registry import SectionRegistry
    asm = SnapshotAssembler(SectionRegistry.load(ROOT / "config" / "sections.v1.json"))
    files = sorted(SNAPSHOTS.glob("*.txt"))
    assert files, "thiếu snapshot fixture"
    v = input_validator()
    for f in files:
        doc = json.loads(asm.build(f).model_dump_json())
        out = bei.build(doc, SECTIONS, policy_body=bei.load_policy(ROOT / "config" / "policy.v1.yaml"))
        assert list(v.iter_errors(out)) == [], f.name


def test_ip_rules_from_policy_routing():
    """D-231: ip_rules = bản ghi `ip rule` của POLICY_ROUTING, selector = from/to/fwmark/iif nối bằng khoảng trắng."""
    records = {"POLICY_ROUTING": {"ip_rules": [
        {"family": "ip", "priority": 100, "from": "10.0.0.0/8", "to": None, "fwmark": "0x1", "iif": None, "table": "100"},
        {"family": "ip", "priority": 32766, "from": None, "to": None, "fwmark": None, "iif": None, "table": "main"}]}}
    out = bei.build(make_doc({"POLICY_ROUTING": "ok"}, records=records), SECTIONS)
    assert out["context"]["ip_rules"] == [
        {"family": "ip", "priority": 100, "selector": "from 10.0.0.0/8 fwmark 0x1", "table": "100"},
        {"family": "ip", "priority": 32766, "selector": None, "table": "main"}]
