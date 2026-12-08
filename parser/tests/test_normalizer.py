import pytest

from itable_parser.rules.normalizer import RuleNormalizer

N = RuleNormalizer(tool_version="1.4.21")


@pytest.mark.parametrize("opt", ["-s", "--source", "--src"])
def test_src_aliases(opt):
    assert N.parse(f"-A INPUT {opt} 10.1.1.5 -j ACCEPT").src == ["10.1.1.5/32"]


def test_tristate():
    r = N.parse("-A INPUT -p tcp -j ACCEPT")
    assert r.src is None and r.dport is None
    assert N.parse("-A INPUT -s 0.0.0.0/0 -j ACCEPT").src is None


def test_reversed_range():
    r = N.parse("-A INPUT -m iprange --src-range 10.255.62.162-10.155.62.163 -j ACCEPT")
    assert r.src == [] and r.effective_match == "none" and r.src_range_raw == "10.255.62.162-10.155.62.163"
    assert ("reversed_range",) == tuple(c for c, _ in r.warnings)


def test_range_minimal_cidrs():
    r = N.parse("-A INPUT -m iprange --src-range 10.254.139.100-10.254.139.109 -j ACCEPT")
    assert r.src == ["10.254.139.100/30", "10.254.139.104/30", "10.254.139.108/31"]


def test_ports():
    r = N.parse("-A INPUT -p tcp -m multiport --dports 8001:8003,8010,:1024,8080: -j ACCEPT")
    assert r.dport == [[8001, 8003], [8010, 8010], [0, 1024], [8080, 65535]]


def test_any_port_separate():
    r = N.parse("-A INPUT -p udp -m multiport --ports 161,162 -j ACCEPT")
    assert r.any_port == [[161, 161], [162, 162]] and r.dport is None and r.sport is None


def test_negation_new_and_legacy():
    assert N.parse("-A INPUT ! -s 10.0.0.0/8 -j DROP").neg == {"src": True}
    r = N.parse("-A INPUT -s ! 192.168.1.0/24 -j DROP")
    assert r.neg == {"src": True} and ("legacy_negation_syntax" in [c for c, _ in r.warnings])
    old = RuleNormalizer(tool_version="1.4.2").parse("-A INPUT -s ! 192.168.1.0/24 -j DROP")
    assert "legacy_negation_syntax" not in [c for c, _ in old.warnings]


def test_target_options_and_jump():
    r = N.parse('-A INPUT -j LOG --log-prefix "Dropped input by firewall: " --log-level 7')
    assert r.action == "LOG" and r.target_opts == {"log-prefix": "Dropped input by firewall: ", "log-level": "7"}
    j = N.parse("-A INPUT -s 10.1.5.0/24 -j FW-INPUT")
    assert j.action == "JUMP" and j.jump_target == "FW-INPUT"


def test_unmodeled_grouped():
    r = N.parse("-A KUBE-SVC-X -m statistic --mode random --probability 0.5 -j KUBE-SEP-Y")
    assert r.unmodeled == ["-m statistic --mode random --probability 0.5"]


def test_parse_error_and_hostname():
    assert N.parse('-A INPUT -m comment --comment "x -j ACCEPT').parse_error.startswith("shlex")
    h = N.parse("-A INPUT -s my-host.local -j ACCEPT")
    assert h.src is None and h.effective_match == "unknown"


def test_ipv6():  # Review Focus 5
    n6 = RuleNormalizer(tool_version="1.4.21", family="ip6")
    assert n6.parse("-A INPUT -s ::/0 -j ACCEPT").src is None
    assert n6.parse("-A INPUT -s 2402:800::1 -j ACCEPT").src == ["2402:800::1/128"]


def test_counters_stripped():
    r = N.parse("[5:300] -A INPUT -s 10.208.91.0/24 -p tcp --dport 22 -j ACCEPT")
    assert (r.pkts, r.bytes) == (5, 300) and not r.raw.startswith("[")


def test_state_comment_iface_set():
    r = N.parse('-A INPUT -i eth0 -m state --state NEW,ESTABLISHED -m comment --comment "web ok" '
                '-m set --match-set admins src -j ACCEPT')
    assert r.in_if == "eth0" and r.state == ["NEW", "ESTABLISHED"]
    assert r.comment == "web ok" and r.src_set == "admins" and r.unmodeled == []


def test_no_verdict_warning():
    assert "no_verdict" in [c for c, _ in N.parse("-A INPUT -s 10.0.0.1").warnings]


@pytest.mark.samples
def test_user_rules_all_exact(samples_dir, registry):
    """Hồi quy trên dữ liệu thật: mọi rule `-A` của chain người dùng khai báo đều exact (87.395 rule)."""
    from itable_parser.reader import SnapshotReader
    from itable_parser.rules.canonical import origin_of
    n = RuleNormalizer()
    bad = 0
    for p in sorted(samples_dir.glob("*.txt")):
        sec = SnapshotReader(registry).read(p).get("IPTABLES_SAVE")
        for line in (sec.lines if sec else []):
            r = n.parse(line) if "-A " in line else None
            if r and r.chain and origin_of(r.chain) == "user" and (r.unmodeled or r.parse_error):
                bad += 1
    assert bad == 0
