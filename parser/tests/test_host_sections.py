import pytest

from itable_parser.sections.host import (keepalived_gap, parse_groups, parse_keepalived,
                                         parse_logins, parse_os_kernel, parse_packages, parse_processes,
                                         parse_ssh_keys, parse_systemd, parse_users)


def test_os_kernel():
    d = parse_os_kernel(['NAME="CentOS Linux"', 'VERSION="7 (Core)"'],
                        ["Linux app-10-211-157-19 3.10.0-1160.95.1.el7.x86_64 #1 SMP Mon Jul 24 13:59:37 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"])
    assert d == {"os_name": "CentOS Linux", "os_version": "7 (Core)", "kernel_release": "3.10.0-1160.95.1.el7.x86_64", "arch": "x86_64"}


def test_systemd_variants():
    s = {r["unit"]: r for r in parse_systemd(["UF|sshd.service|enabled", "UN|sshd.service|loaded|active|running",
                                               "acpid          \t0:off\t1:off\t2:on\t3:on\t4:on\t5:on\t6:off"])}
    assert (s["sshd.service"]["enabled"], s["sshd.service"]["active"]) == ("enabled", "active")
    assert s["acpid"]["enabled"] == "enabled" and s["acpid"]["runlevels"].startswith("0:off")


def test_logins_dedupe():
    rows = parse_logins(["Username         Port     From             Latest",
                         "vt_admin         pts/1    10.240.178.13    Wed Nov 11 09:10:50 +0700 2026"],
                        ["vt_admin pts/1        10.240.178.13    Wed Nov 11 09:10:50 2026   still logged in", "wtmp begins Wed Nov 11 09:10:50 2026"],
                        [], [])
    assert len(rows) == 1 and rows[0]["from_ip"] == "10.240.178.13"


def test_logins_skips_never_and_who():
    rows = parse_logins(["bin                                **Never logged in**"], [], [],
                        ["root     pts/0        2026-11-11 09:10 (10.1.1.1)"])
    assert [(r["user"], r["from_ip"], r["source"]) for r in rows] == [("root", "10.1.1.1", "who")]


def test_simple_pipe_sections():
    assert parse_users(["USER|root|PS|20052|0|99999|7|||0|0|root|/root|/bin/bash|root|0"])[0]["name"] == "root"
    assert parse_groups(["GRP|wheel|10|a,b"])[0]["name"] == "wheel"
    assert parse_packages(["PKG|bash|4.2|x86_64|1600000000"])[0]["name"] == "bash"
    assert parse_ssh_keys(["AK|root|/root/.ssh/authorized_keys|2048 SHA256:abc me@x (RSA)"])[0]["user"] == "root"


MARIADB = ["--- /etc/keepalived/keepalived.conf ---",
           "vrrp_script check_alive {", "    script \"/etc/keepalived/is_maxscale_running.sh\"", "    interval 3", "}",
           "vrrp_instance Mariadb_cluster {", "    state BACKUP", "    nopreempt", "    interface bond0.2630",
           "    virtual_router_id 44", "    priority 44", "    advert_int 1", "    unicast_src_ip 10.254.130.44",
           "    unicast_peer {", "        10.254.130.41", "        10.254.130.45", "    }",
           "    virtual_ipaddress {", "        10.254.130.202 dev bond0.2630", "    }",
           "    track_interface {", "        bond0.2630", "    }",
           "    authentication {", "        auth_type PASS", "        auth_pass ***MASKED***", "    }",
           "    track_script {", "        check_alive", "    }", "}"]


def test_keepalived_real_vip_and_held():
    rec = parse_keepalived(MARIADB, held_addrs={"10.254.130.44", "10.254.130.202"})
    assert rec == [{"vip": "10.254.130.202", "prefix_len": 32, "dev": "bond0.2630", "instance_name": "Mariadb_cluster",
                    "virtual_router_id": 44, "state_cfg": "BACKUP", "priority": 44,
                    "unicast_peer": ["10.254.130.41", "10.254.130.45"], "held_at_scan": True, "sample_config": False}]
    assert parse_keepalived(MARIADB, held_addrs={"10.254.130.44"})[0]["held_at_scan"] is False


def test_keepalived_no_auth_pass():
    assert "auth_pass" not in str(parse_keepalived(MARIADB, held_addrs=None))


def test_keepalived_unknown_interfaces():  # Review Focus 7
    assert parse_keepalived(MARIADB, held_addrs=None)[0]["held_at_scan"] is None


def test_keepalived_two_instances_default_dev():
    lines = ["--- /etc/keepalived/keepalived.conf ---",
             "vrrp_instance VI_1 {", "    state MASTER", "    interface eth0", "    mcast_src_ip 10.254.146.131",
             "    virtual_router_id 57", "    priority 102", "    unicast_peer {", "        10.254.146.130", "    }",
             "    virtual_ipaddress {", "        10.254.146.133", "    }", "track_script       {", "        chk_nginx", "        }", "}",
             "vrrp_instance VI_2 {", "    state MASTER", "    interface eth1", "    virtual_router_id 58", "    priority 102",
             "    virtual_ipaddress {", "        117.5.230.229", "    }", "}"]
    r = parse_keepalived(lines, held_addrs=set())
    assert [(x["vip"], x["dev"], x["virtual_router_id"]) for x in r] == [("10.254.146.133", "eth0", 57), ("117.5.230.229", "eth1", 58)]
    assert r[1]["unicast_peer"] == []


def test_keepalived_vip_forms():
    lines = ["vrrp_instance X {", "interface eth0", "virtual_router_id 1", "virtual_ipaddress {",
             "10.0.0.5/24 dev eth1 label eth1:1 scope link", "2402:800::9/64", "}",
             "virtual_ipaddress_excluded {", "10.0.0.6", "}", "}"]
    r = parse_keepalived(lines, held_addrs=set())
    assert [(x["vip"], x["prefix_len"], x["dev"]) for x in r] == [("10.0.0.5", 24, "eth1"), ("2402:800::9", 64, "eth0"), ("10.0.0.6", 32, "eth0")]


def test_keepalived_sample_config_flagged():  # Review Focus 6
    lines = ["--- /etc/keepalived/keepalived.conf ---", "global_defs {", "   router_id LVS_DEVEL", "}",
             "vrrp_instance VI_1 {", "    state MASTER", "    interface eth0", "    virtual_router_id 51", "    priority 100",
             "    virtual_ipaddress {", "        192.168.200.16", "        192.168.200.17", "        192.168.200.18", "    }", "}",
             "virtual_server 192.168.200.100 443 {", "    real_server 192.168.201.100 443 {",
             "        HTTP_GET {", "            url {", "              path /", "            }", "        }",
             "    }", "}"]
    r = parse_keepalived(lines, held_addrs=set())
    assert [x["vip"] for x in r] == ["192.168.200.16", "192.168.200.17", "192.168.200.18"]
    assert all(x["sample_config"] for x in r)


def test_keepalived_truncated_raises():  # Review Focus 6
    with pytest.raises(ValueError):
        parse_keepalived(["vrrp_instance X {", "interface eth0", "virtual_ipaddress {", "10.0.0.5"], held_addrs=set())


def test_keepalived_gap():
    assert keepalived_gap("not_available", ["/usr/sbin/sshd", "/usr/sbin/keepalived"]) is True
    assert keepalived_gap("not_available", ["/usr/sbin/sshd"]) is False
    assert keepalived_gap("ok", ["/usr/sbin/keepalived"]) is False
