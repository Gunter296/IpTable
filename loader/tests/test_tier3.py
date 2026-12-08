"""Task 5: tầng 3 — diff thuần và ghi DB (spec Loader mục 6 bước 8)."""
from __future__ import annotations

import pytest

from docs import make_doc
from itable_loader.ingest import SnapshotIngestor
from itable_loader.tier3 import Tier3Plan, diff_tier3

KEY = ["name"]


def row(name, v=1, extra=None):
    return {"name": name, "v": v, **(extra or {})}


def test_unchanged_no_write():
    plan = diff_tier3({("a",): row("a")}, [row("a")], KEY, True)
    assert plan == Tier3Plan(insert=[], close_keys=[])


def test_changed_closes_and_inserts():
    plan = diff_tier3({("a",): row("a", 1)}, [row("a", 2)], KEY, True)
    assert plan.close_keys == [("a",)] and plan.insert == [row("a", 2)]


def test_new_row_inserted():
    plan = diff_tier3({}, [row("a")], KEY, True)
    assert plan.insert == [row("a")] and plan.close_keys == []


def test_missing_closed_only_if_ok():
    assert diff_tier3({("a",): row("a")}, [], KEY, True).close_keys == [("a",)]
    assert diff_tier3({("a",): row("a")}, [], KEY, False).close_keys == []


def test_ignore_cols_not_compared():
    plan = diff_tier3({("a",): row("a", 1)}, [row("a", 2)], KEY, True, ignore_cols=("v",))
    assert plan == Tier3Plan(insert=[], close_keys=[])


def test_duplicate_new_keys_merged():
    plan = diff_tier3({}, [row("a", extra={"x": None}), row("a", extra={"x": 5})], KEY, True)
    assert plan.insert == [row("a", extra={"x": 5})]


def test_canon_equates_db_and_doc_types():
    import ipaddress
    plan = diff_tier3({("1.1.1.1",): {"name": "1.1.1.1", "ip": ipaddress.ip_address("1.1.1.1"), "j": {"b": 1, "a": 2}}},
                      [{"name": "1.1.1.1", "ip": "1.1.1.1", "j": {"a": 2, "b": 1}}], KEY, True)
    assert plan == Tier3Plan(insert=[], close_keys=[])


# ---- DB ----
pytestmark_db = pytest.mark.db


def q(db, sql, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()


def listen(port, exe="/usr/sbin/sshd"):
    return {"proto": "tcp", "bind_addr": "0.0.0.0", "family": "ip", "v6only": None, "port": port, "exe": exe,
            "user": "root", "unit": None, "pkg": None, "sha256": None, "process": "x"}


@pytest.mark.db
def test_truncated_listen_not_closed(db):
    ing = SnapshotIngestor(db)
    ing.ingest(make_doc(collected="2026-11-11T01:00:00Z", records={"LISTENING_SOCKETS": [listen(22), listen(80)]}), "b", "1")
    ing.ingest(make_doc(collected="2026-11-11T02:00:00Z", records={"LISTENING_SOCKETS": [listen(22)]},
                        statuses={"LISTENING_SOCKETS": "truncated"}), "b", "2")
    assert q(db, "SELECT port, valid_to FROM listen_seen ORDER BY port") == [(22, None), (80, None)]


@pytest.mark.db
def test_ok_section_closes_missing_and_keeps_unchanged(db):
    ing = SnapshotIngestor(db)
    ing.ingest(make_doc(collected="2026-11-11T01:00:00Z", records={"LISTENING_SOCKETS": [listen(22), listen(80)]}), "b", "1")
    ing.ingest(make_doc(collected="2026-11-11T02:00:00Z", records={"LISTENING_SOCKETS": [listen(22)]}), "b", "2")
    rows = q(db, "SELECT port, valid_from::text, valid_to::text FROM listen_seen ORDER BY port")
    assert rows == [(22, "2026-11-11 01:00:00+00", None), (80, "2026-11-11 01:00:00+00", "2026-11-11 02:00:00+00")]


@pytest.mark.db
@pytest.mark.parametrize("status", ["not_available", "parse_error", "absent"])
def test_unusable_section_closes_nothing(db, status):
    ing = SnapshotIngestor(db)
    ing.ingest(make_doc(collected="2026-11-11T01:00:00Z", records={"LISTENING_SOCKETS": [listen(22)]}), "b", "1")
    ing.ingest(make_doc(collected="2026-11-11T02:00:00Z", records={"LISTENING_SOCKETS": []},
                        statuses={"LISTENING_SOCKETS": status}), "b", "2")
    assert q(db, "SELECT count(*) FROM listen_seen WHERE valid_to IS NULL") == [(1,)]


@pytest.mark.db
def test_volatile_diff_when_manifest_same(db):
    ing = SnapshotIngestor(db)
    p = lambda exe: {"exe": exe, "sha256": None, "user": "root", "cmdline": exe, "name": "x", "pkg": None, "unit": None}
    r1 = ing.ingest(make_doc(collected="2026-11-11T01:00:00Z", records={"PROCESSES": [p("/a")], "SYSCTL": []}), "b", "1")
    r2 = ing.ingest(make_doc(collected="2026-11-11T02:00:00Z", records={"PROCESSES": [p("/b")], "SYSCTL": []}), "b", "2")
    m = q(db, "SELECT DISTINCT manifest_id FROM snapshot")
    assert len(m) == 1   # manifest_hash không đổi (PROCESSES volatile) nên manifest dùng lại
    assert q(db, "SELECT exe, valid_to IS NULL FROM process_seen ORDER BY exe") == [("/a", False), ("/b", True)]


@pytest.mark.db
def test_vrrp_vip_held_flip_new_row(db):
    ing = SnapshotIngestor(db)
    vip = lambda held: {"vip": "10.0.0.100", "prefix_len": 24, "dev": "eth0", "instance_name": "VI_1",
                        "virtual_router_id": 51, "state_cfg": "MASTER", "priority": 100, "unicast_peer": ["10.0.0.2"],
                        "held_at_scan": held, "sample_config": False}
    ing.ingest(make_doc(collected="2026-11-11T01:00:00Z", records={"KEEPALIVED_CONFIG": [vip(False)]}), "b", "1")
    ing.ingest(make_doc(collected="2026-11-11T02:00:00Z", records={"KEEPALIVED_CONFIG": [vip(True)]}), "b", "2")
    assert q(db, "SELECT held_at_scan, valid_to IS NULL, unicast_peer FROM vrrp_vip ORDER BY row_id") == \
        [(False, False, ["10.0.0.2"]), (True, True, ["10.0.0.2"])]


@pytest.mark.db
def test_lastchg_ignored_in_diff(db):
    ing = SnapshotIngestor(db)
    u = lambda lc: {"name": "root", "pw_status": "PS", "lastchg": lc, "pw_min": 0, "pw_max": 99999, "pw_warn": 7,
                    "pw_inactive": None, "expire": None, "uid": 0, "gid": 0, "gecos": "root", "home": "/root",
                    "shell": "/bin/bash", "groups": ["root"], "authkeys": 1}
    ing.ingest(make_doc(collected="2026-11-11T01:00:00Z", records={"LOCAL_USERS": [u(1)]}), "b", "1")
    ing.ingest(make_doc(collected="2026-11-11T02:00:00Z", records={"LOCAL_USERS": [u(2)]}), "b", "2")
    assert q(db, "SELECT count(*) FROM local_user") == [(1,)]


@pytest.mark.db
def test_value_types_roundtrip(db):
    recs = {
        "LASTLOG": [{"user": "a", "tty": "pts/1", "from_ip": "10.1.1.1", "login_at": "2026-11-11T09:10:50+07:00",
                     "logout_at": None, "source": "lastlog"}],
        "LOGGED_IN_USERS": [{"user": "b", "tty": "pts/2", "from_ip": ":0", "login_at": "2026-11-11T09:10:50+07:00",
                             "logout_at": None, "source": "who"}],
        "PACKAGES": [{"name": "bash", "version": "4", "arch": "x86_64", "install_time": "2020-09-13T12:26:41Z"}],
        "ACTIVE_CONNECTIONS": [{"source": "ss", "proto": "tcp", "state": "ESTAB", "process": "x", "src": "::ffff:1.2.3.4",
                                "dst": "10.0.0.1", "dport": 22, "direction": "in", "times_seen": 3}],
        "DOCKER_INSPECT": {"containers": [{"container_id": "abc", "name": "web", "network_mode": "bridge",
                                          "ips": [{"network": "bridge", "cidr": "172.17.0.2/16"}], "port_bindings": None}],
                           "networks": [{"name": "bridge", "driver": "bridge", "subnets": "172.17.0.0/16", "bridge": "docker0"}]},
        "PERSISTENCE": [{"kind": "ld.so.preload", "path": None, "detail": "ABSENT", "attrs": {}}],
        "GROUPS": [{"name": "wheel", "gid": 10, "members": ["a", "b"]}],
    }
    SnapshotIngestor(db).ingest(make_doc(records=recs), "b", "1")
    assert q(db, "SELECT \"user\", host(from_ip), login_at AT TIME ZONE 'UTC' FROM login_event ORDER BY 1")[0][1] == "10.1.1.1"
    assert q(db, "SELECT from_ip FROM login_event WHERE \"user\" = 'b'") == [(None,)]
    assert q(db, "SELECT install_time IS NOT NULL FROM package") == [(True,)]
    assert q(db, "SELECT host(src), times_seen FROM flow_seen") == [("1.2.3.4", 3)]
    assert q(db, "SELECT ips->0->>'cidr' FROM docker_container") == [("172.17.0.2/16",)]
    assert q(db, "SELECT kind, name, attrs->>'bridge' FROM host_item") == [("docker_network", "bridge", "docker0")]
    assert q(db, "SELECT path FROM persistence_item") == [("",)]
    assert q(db, "SELECT members FROM local_group") == [(["a", "b"],)]
    assert q(db, "SELECT DISTINCT section_code FROM login_event ORDER BY 1") == [("LASTLOG",), ("LOGGED_IN_USERS",)]
