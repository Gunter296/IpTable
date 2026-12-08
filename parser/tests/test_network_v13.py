from itable_parser.sections.network import parse_flows, parse_listen, parse_ss_users


def test_ss_users_both_formats():
    assert parse_ss_users('users:(("ntpd",pid=1566,fd=22))') == ("ntpd", 1566)
    assert parse_ss_users('users:(("ntpd",31959,28))') == ("ntpd", 31959)
    assert parse_ss_users("") is None


SS = ['tcp    LISTEN     0      30000  10.211.157.19:6379                  *:*                   users:(("redis-server",pid=21681,fd=6))']
PROC = ["PROC|tag=listen|pid=21681|ppid=1|user=os_sso|exe=/usr/local/bin/redis-server|unit=session-3617.scope|container=|pkg=|sha256=7ac3fdeba6570290|cmd=redis-server 10.211.157.19:6379"]


def test_listen_joined_without_pid():
    recs, warns = parse_listen(SS, PROC)
    expected = {"proto": "tcp", "bind_addr": "10.211.157.19", "family": "ip", "v6only": None, "port": 6379,
                "exe": "/usr/local/bin/redis-server", "user": "os_sso", "unit": "session-3617.scope", "pkg": None,
                "sha256": "7ac3fdeba6570290", "process": "redis-server"}
    assert recs == [expected] and warns == []


def test_listen_without_proc_warns():
    recs, warns = parse_listen(SS, [])
    assert recs[0]["exe"] is None and recs[0]["user"] is None and recs[0]["sha256"] is None
    assert warns == ["listen_process_missing"]


def test_listen_old_ss_format_no_netid():  # CentOS 6
    recs, _ = parse_listen(['LISTEN     0      128                       :::22                      :::*      users:(("sshd",1234,4))',
                            'LISTEN     0      128                        *:80                       *:*      users:(("nginx",55,6))'], [])
    assert [(r["proto"], r["bind_addr"], r["family"], r["port"], r["process"]) for r in recs] == [
        ("tcp", "::", "ip6", 22, "sshd"), ("tcp", "0.0.0.0", "ip", 80, "nginx")]


def test_listen_family_and_v6only():  # Review Focus 3 (D-034)
    ss = ['tcp    LISTEN     0      128    *:22                  *:*                   users:(("sshd",pid=1,fd=3))',
          'tcp    LISTEN     0      128    [::]:22               [::]:*                users:(("sshd",pid=1,fd=4))',
          'tcp    LISTEN     0      128    [::1]:25              [::]:*                v6only:1 users:(("master",pid=2,fd=13))']
    recs, _ = parse_listen(ss, PROC)
    assert [(r["bind_addr"], r["family"], r["v6only"]) for r in recs] == [("0.0.0.0", "ip", None), ("::", "ip6", None), ("::1", "ip6", True)]


LOCAL = {"10.60.101.210", "127.0.0.1"}
LISTEN = {("tcp", 20100)}


def _flow(conn, listen=LISTEN, local=LOCAL):
    return parse_flows([conn] if isinstance(conn, str) else conn, [], listen, local)


def test_flow_in_out():
    inbound = _flow("CONN|ESTAB 0 0 10.60.101.210:20100 10.254.139.46:51234")[0]
    assert (inbound["direction"], inbound["src"], inbound["dst"], inbound["dport"]) == ("in", "10.254.139.46", "10.60.101.210", 20100)
    out = _flow("CONN|ESTAB 0 0 10.60.101.210:49048 10.1.1.1:8080")[0]
    assert (out["direction"], out["src"], out["dst"], out["dport"]) == ("out", "10.60.101.210", "10.1.1.1", 8080)
    assert out["times_seen"] == 1 and out["source"] == "ss" and out["proto"] == "tcp"


def test_times_seen_merges_source_ports():
    rows = _flow(["CONN|ESTAB 0 0 10.60.101.210:20100 10.254.139.46:51234", "CONN|ESTAB 0 0 10.60.101.210:20100 10.254.139.46:51235"])
    assert len(rows) == 1 and rows[0]["times_seen"] == 2


def test_mapped_ipv4():
    f = _flow("CONN|ESTAB 0 0 [::ffff:10.60.101.210]:20100 [::ffff:10.254.139.46]:51234")[0]
    assert (f["src"], f["dst"]) == ("10.254.139.46", "10.60.101.210")


def test_loopback_pair_merged():  # Review Focus 4
    pair = ["CONN|ESTAB 0 0 127.0.0.1:31001 127.0.0.1:32000", "CONN|ESTAB 0 0 127.0.0.1:32000 127.0.0.1:31001"]
    rows = _flow(pair, listen={("tcp", 32000)})
    assert len(rows) == 1 and (rows[0]["direction"], rows[0]["dport"], rows[0]["dst"]) == ("in", 32000, "127.0.0.1")
    unk = _flow(pair, listen=set())
    assert len(unk) == 1 and (unk[0]["direction"], unk[0]["dport"]) == ("unknown", None)
    assert (unk[0]["src"], unk[0]["dst"]) == ("127.0.0.1", "127.0.0.1")


CT = "CT|ipv4     2 tcp      6 86106 ESTABLISHED src=172.31.114.14 dst=172.31.114.28 sport=63804 dport=9300 src=172.31.114.28 dst=172.31.114.14 sport=9300 dport=63804 [ASSURED] mark=0 zone=0 use=2"


def test_ct_direction_original():
    f = parse_flows([], [CT], set(), {"172.31.114.28"})[0]
    assert (f["source"], f["proto"], f["state"], f["src"], f["dst"], f["dport"], f["direction"]) == (
        "conntrack", "tcp", "ESTABLISHED", "172.31.114.14", "172.31.114.28", 9300, "in")
    assert parse_flows([], [CT], set(), {"172.31.114.14"})[0]["direction"] == "out"
    assert parse_flows([], [CT], set(), set())[0]["direction"] == "unknown"
