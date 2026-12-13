from itable_parser.rules.canonical import hook_priority, origin_of
from itable_parser.rules.iptables_adapter import IptablesSaveAdapter


def test_chains_hook_priority_policy(mini_sections):
    chains = IptablesSaveAdapter("1.4.21", "ip").parse(*mini_sections["IPTABLES_SAVE"])
    inp = next(c for c in chains if c["table"] == "filter" and c["name"] == "INPUT")
    assert (inp["builtin"], inp["hook"], inp["priority"], inp["policy"]) == (True, "input", 0, "accept")
    docker = next(c for c in chains if c["name"] == "DOCKER")
    assert (docker["builtin"], docker["hook"], docker["origin_tag"]) == (False, None, "docker")
    assert len(inp["rules"]) == 6


def test_file_line_points_to_raw(mini_path, mini_sections):
    lines = mini_path.read_text().splitlines()
    for c in IptablesSaveAdapter("1.4.21", "ip").parse(*mini_sections["IPTABLES_SAVE"]):
        for r in c["rules"]:
            assert lines[r["file_line"] - 1].endswith(r["raw"])


def test_occurrence_and_fingerprint():
    body = [":INPUT ACCEPT [0:0]",
            "-A INPUT -s 10.254.139.0/24 -p tcp --dport 22 -j ACCEPT",
            "-A INPUT -s 10.254.139.0/24 -p tcp --dport 22 -m comment --comment other -j ACCEPT"]
    rules = IptablesSaveAdapter(None, "ip").parse(["*filter", *body, "COMMIT"], 1)[0]["rules"]
    assert rules[0]["fingerprint"] == rules[1]["fingerprint"]
    assert [r["occurrence"] for r in rules] == [1, 2]


def test_undeclared_chain_and_unknown_jump():  # Review Focus 4
    body = ["*filter", ":INPUT ACCEPT [0:0]", "-A INPUT -j MISSING", "-A GHOST -j ACCEPT", "COMMIT"]
    chains = IptablesSaveAdapter(None, "ip").parse(body, 1)
    assert {c["name"] for c in chains} == {"INPUT", "GHOST"}
    r = chains[0]["rules"][0]
    assert "unknown_jump_target" in [w["code"] for w in r["warnings"]]


def test_ip6_family():  # Review Focus 5
    chains = IptablesSaveAdapter(None, "ip6").parse(["*filter", ":INPUT DROP [0:0]", "-A INPUT -s ::/0 -j ACCEPT", "COMMIT"], 1)
    assert chains[0]["family"] == "ip6" and chains[0]["policy"] == "drop"
    assert chains[0]["rules"][0]["match"]["src"] is None


def test_auto_target_inherits_origin():
    chains = IptablesSaveAdapter(None, "ip").parse(["*nat", ":PREROUTING ACCEPT [0:0]", ":DOCKER - [0:0]",
                                                    "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER", "COMMIT"], 1)
    assert chains[0]["rules"][0]["origin_tag"] == "docker"


def test_forward_docker_iface_tagged_docker():  # Review Focus 8, D-145
    body = ["*filter", ":FORWARD DROP [0:0]",
            "-A FORWARD -i docker0 -o docker0 -j ACCEPT",
            "-A FORWARD -i br-3f2a1b4c5d6e -o br-3f2a1b4c5d6e -j ACCEPT",
            "-A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "-A FORWARD -i br0 -o br0 -j ACCEPT",
            "-A FORWARD ! -i docker0 -o eth1 -j ACCEPT", "COMMIT"]
    fwd = IptablesSaveAdapter(None, "ip").parse(body, 1)[0]
    assert fwd["origin_tag"] == "user"
    assert [r["origin_tag"] for r in fwd["rules"]] == ["docker", "docker", "docker", "user", "user"]


def test_docker_iface_outside_forward_unchanged():  # D-145
    body = ["*filter", ":INPUT ACCEPT [0:0]", "-A INPUT -i docker0 -j ACCEPT", "COMMIT"]
    assert IptablesSaveAdapter(None, "ip").parse(body, 1)[0]["rules"][0]["origin_tag"] == "user"


def test_precision_and_verdicts():
    body = ["*filter", ":INPUT ACCEPT [0:0]",
            "-A INPUT -m statistic --mode random --probability 0.5 -j DROP",
            "-A INPUT -s my-host -j ACCEPT",
            "-A INPUT -p tcp --dport 22 -j LOG --log-prefix x", "COMMIT"]
    r = IptablesSaveAdapter(None, "ip").parse(body, 1)[0]["rules"]
    assert [x["match_precision"] for x in r] == ["over_approx", "unknown", "exact"]
    assert r[2]["verdict"] == {"kind": "log", "target": None, "options": {"log-prefix": "x"}}


def test_hook_priority_and_origin():
    assert hook_priority("nat", "INPUT") == ("input", 100)
    assert hook_priority("raw", "PREROUTING") == ("prerouting", -300)
    assert hook_priority("filter", "MYCHAIN") == (None, None)
    assert [origin_of(n) for n in ("KUBE-SVC-X", "cali-fw", "DOCKER-USER", "ufw-user-input", "IN_public", "FW")] == [
        "k8s", "calico", "docker", "ufw", "firewalld", "user"]


def test_canonical_schema_valid(mini_sections, canonical_validator):
    chains = IptablesSaveAdapter("1.4.21", "ip").parse(*mini_sections["IPTABLES_SAVE"])
    rs = {"schema_version": "canonical-ruleset/1.0", "server_ip": "10.211.157.19", "collected_at": "2026-11-11T02:10:51Z",
          "source": {"backend": "iptables-legacy", "origin": "runtime", "section_code": "IPTABLES_SAVE"},
          "capture_quality": {"status": "unknown"}, "chains": chains, "sets": []}
    assert list(canonical_validator.iter_errors(rs)) == []


import pytest


@pytest.mark.samples
def test_forward_docker_tag_count_on_samples(samples_dir, registry):
    """Ghi số rule FORWARD đổi sang docker theo từng file (D-145); tổng số rule không đổi."""
    from itable_parser.reader import SnapshotReader
    for p in sorted(samples_dir.glob("*.txt")):
        sec = SnapshotReader(registry).read(p).get("IPTABLES_SAVE")
        if sec is None:
            continue
        chains = IptablesSaveAdapter(None, "ip").parse(sec.lines, sec.line_start)
        tagged = sum(r["origin_tag"] == "docker" for c in chains if c["name"] == "FORWARD" for r in c["rules"])
        print(p.name, tagged)
