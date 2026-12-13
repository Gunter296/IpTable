from itable_parser.sections.network import (interface_addrs, parse_interfaces, parse_policy_routing, parse_routes)


def test_routes():
    r = parse_routes(["default via 10.221.169.1 dev bond0.1002 proto static metric 401",
                      "172.32.112.0/23 via 172.31.112.1 dev bond0.1005 proto static metric 402",
                      "local 10.211.157.19 dev eth0 table local proto kernel scope host src 10.211.157.19"])
    assert r[0]["dst"] == "0.0.0.0/0" and r[0]["gateway"] == "10.221.169.1" and r[0]["metric"] == 401
    assert r[1]["dev"] == "bond0.1005"
    assert (r[2]["type"], r[2]["table"], r[2]["dst"]) == ("local", "local", "10.211.157.19/32")
    assert r[0]["table"] == "main" and r[0]["type"] == "unicast" and r[0]["family"] == "ip"


def test_ip_rules():
    pr = parse_policy_routing(["## ip rule", "0:\tfrom all lookup local", "32766:\tfrom all lookup main",
                               "## ip -6 route table all", "default via fe80::1 dev eth0 metric 1024"])
    assert pr["ip_rules"][1] == {"family": "ip", "priority": 32766, "from": "0.0.0.0/0", "to": None,
                                 "fwmark": None, "iif": None, "table": "main"}
    assert pr["routes_v6"][0]["dst"] == "::/0" and pr["routes_v6"][0]["family"] == "ip6"


def test_ip_rule_fields():
    pr = parse_policy_routing(["## ip rule", "100:\tfrom 10.1.0.0/16 to 10.2.0.1 fwmark 0x1 iif eth1 lookup 200"])
    assert pr["ip_rules"][0] == {"family": "ip", "priority": 100, "from": "10.1.0.0/16", "to": "10.2.0.1",
                                 "fwmark": "0x1", "iif": "eth1", "table": "200"}


def test_interface_addrs():
    ifs = parse_interfaces(["IF|eth0|fa:16:3e:a1:4c:18|up||1|1500||1|10.254.146.131/24,10.254.146.133/32|fe80::f816:3eff:fea1:4c18/64"])
    assert interface_addrs(ifs) == {"10.254.146.131", "10.254.146.133", "fe80::f816:3eff:fea1:4c18"}
    assert ifs[0]["name"] == "eth0" and ifs[0]["ipv4"] == ["10.254.146.131/24", "10.254.146.133/32"]


import pytest

from itable_parser.sections.network import classify_scope, guess_kind


def test_addrs_with_scope():
    ifs = parse_interfaces(["IF|eth0|fa:16:3e:a1:4c:18|up||1|1500||1|10.254.146.131/24,10.254.146.133/32|fe80::f816:3eff:fea1:4c18/64"])
    assert ifs[0]["addrs"] == [
        {"family": "ip", "cidr": "10.254.146.131/24", "scope": "global"},
        {"family": "ip", "cidr": "10.254.146.133/32", "scope": "global"},
        {"family": "ip6", "cidr": "fe80::f816:3eff:fea1:4c18/64", "scope": "link"}]
    assert ifs[0]["state"] == "up" and ifs[0]["ipv4"] == ["10.254.146.131/24", "10.254.146.133/32"]


def test_link_local_only_and_no_addr():  # Review Focus 1
    a = parse_interfaces(["IF|eth1|aa:bb:cc:dd:ee:ff|up||1|1500||1||fe80::1/64"])[0]
    assert [x["scope"] for x in a["addrs"]] == ["link"]
    assert parse_interfaces(["IF|eth2|aa:bb:cc:dd:ee:00|down||1|1500||1||"])[0]["addrs"] == []


@pytest.mark.parametrize("raw,expected", [("up", "up"), ("down", "down"), ("UNKNOWN", "unknown"),
                                          ("lowerlayerdown", "unknown"), ("", "unknown"), ("UP", "up")])
def test_state_mapping(raw, expected):  # Review Focus 2
    assert parse_interfaces([f"IF|eth0|aa:bb:cc:dd:ee:ff|{raw}||1|1500||1||"])[0]["state"] == expected


def test_state_missing_column():  # Review Focus 2
    assert parse_interfaces(["IF|eth0|aa:bb:cc:dd:ee:ff"])[0]["state"] == "unknown"


@pytest.mark.parametrize("name,kind", [("lo", "loopback"), ("veth1a2b", "veth"), ("docker0", "bridge"), ("virbr0", "bridge"),
                                       ("br-3f2a1b4c5d6e", "bridge"), ("tun0", "tun"), ("bond0", "bond"),
                                       ("bond0.1002", "vlan"), ("eth0", None)])
def test_guess_kind(name, kind):
    assert guess_kind(name) == kind


@pytest.mark.parametrize("cidr,scope", [("127.0.0.1/8", "host"), ("::1/128", "host"), ("169.254.1.1/16", "link"),
                                        ("fe80::1/64", "link"), ("10.0.0.1/24", "global")])
def test_classify_scope(cidr, scope):
    assert classify_scope(cidr) == scope


def test_interface_addrs_unchanged():
    ifs = parse_interfaces(["IF|eth0|fa:16:3e:a1:4c:18|up||1|1500||1|10.254.146.131/24|fe80::1/64"])
    assert interface_addrs(ifs) == {"10.254.146.131", "fe80::1"}




# D-258: metric uint32 max phải giữ nguyên là số nguyên, không bị cắt hay đổi dấu.
def test_route_metric_uint32_max():
    r = parse_routes(["unreachable 10.9.9.0/24 metric 4294967295"])
    assert r[0]["metric"] == 4294967295
