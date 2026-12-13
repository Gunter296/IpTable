"""Task 1: migration schema v1.4 và lớp Database."""
from __future__ import annotations

import psycopg
import pytest

from conftest import MIGRATIONS

pytestmark = pytest.mark.db

ALL_TABLES = """
server ingest_batch ingest_file snapshot snapshot_manifest manifest_section capture_check section_def section_version
parse_deferred fw_chain fw_rule fw_rule_activity fw_set fw_set_member exposure net_interface route ip_rule
effective_allow host_kv package systemd_unit local_user local_group ssh_key sudo_rule pam_rule cron_entry config_line
persistence_item docker_container host_item process_seen listen_seen flow_seen login_event recent_file vrrp_vip
policy_def engine_run finding finding_state edge edge_state eval_queue ops_event ops_setting batch_server_summary
batch_open_finding batch_open_edge asset_service web_user web_session audit_log finding_exception
risk_config_version host_reanalysis graph_layout schema_migration snapshot_ruleset
""".split()

# Cột inventory theo schema v1.4 (ngoài server_id, valid_from, valid_to, row_id, section_code).
INVENTORY = {
    "host_kv": "key value",
    "package": "name version arch install_time",
    "systemd_unit": "unit load active sub enabled runlevels",
    "local_user": "name pw_status lastchg pw_min pw_max pw_warn pw_inactive expire uid gid gecos home shell groups authkeys",
    "local_group": "name gid members",
    "ssh_key": "user file fingerprint bits key_type comment occurrences",
    "sudo_rule": "source principal rule run_as nopasswd commands",
    "pam_rule": "service file line_no type optional_dash control module args",
    "cron_entry": "source_file owner schedule command",
    "config_line": "kind file line_no text",
    "persistence_item": "kind path detail attrs",
    "docker_container": "container_id name network_mode ips port_bindings",
    "host_item": "kind name attrs",
    "process_seen": "exe sha256 user cmdline name pkg unit",
    "listen_seen": "proto family bind_addr port v6only exe user process unit pkg sha256",
    "flow_seen": "proto src dst dport state process source direction times_seen",
    "login_event": "user tty from_ip login_at logout_at source",
    "recent_file": "path mtime owner mode size",
    "vrrp_vip": "vip prefix_len dev instance_name virtual_router_id state_cfg priority unicast_peer held_at_scan sample_config",
}
HIDDEN = {"row_id", "server_id", "valid_from", "valid_to", "section_code"}


def test_all_tables_exist(db):
    with db.tx() as c:
        have = {r[0] for r in c.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()")}
    assert set(ALL_TABLES) <= have


@pytest.mark.parametrize("table", sorted(INVENTORY))
def test_inventory_columns(db, table):
    with db.tx() as c:
        cols = {r[0] for r in c.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = %s",
            (table,))}
    assert cols - HIDDEN == set(INVENTORY[table].split())
    assert HIDDEN <= cols


def test_process_seen_has_no_started_at(db):
    with db.tx() as c:
        cols = {r[0] for r in c.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'process_seen' AND table_schema = current_schema()")}
    assert "started_at" not in cols and "pid" not in cols


def test_package_key_has_version(db):
    with db.tx() as c:
        sid = c.execute("INSERT INTO server(ip) VALUES ('10.0.0.1') RETURNING server_id").fetchone()[0]
        for ver in ("1.0", "2.0"):
            c.execute("INSERT INTO package(server_id, valid_from, name, arch, version) VALUES (%s, now(), 'kernel', 'x86_64', %s)",
                      (sid, ver))
        assert c.execute("SELECT count(*) FROM package").fetchone()[0] == 2


def test_flow_direction_check_and_null_dport(db):
    with db.tx() as c:
        sid = c.execute("INSERT INTO server(ip) VALUES ('10.0.0.1') RETURNING server_id").fetchone()[0]
        c.execute("INSERT INTO flow_seen(server_id, valid_from, direction, dport) VALUES (%s, now(), 'unknown', NULL)", (sid,))
    with pytest.raises(psycopg.errors.CheckViolation):
        with db.tx() as c:
            c.execute("INSERT INTO flow_seen(server_id, valid_from, direction) VALUES (1, now(), 'sideways')")


def test_migrate_idempotent(empty_db):
    first = empty_db.migrate(MIGRATIONS)
    # Chỉ kiểm 3 file đầu cố định và file index phân trang; các migration xen giữa do luồng khác thêm.
    assert first[:3] == ["0001_schema_v1_4.sql", "0002_snapshot_ruleset.sql",
                         "0003_uint32_columns.sql"]
    assert "0005_paging_indexes.sql" in first and first == sorted(first)
    assert empty_db.migrate(MIGRATIONS) == []


def test_status_check(db):
    with pytest.raises(psycopg.errors.CheckViolation):
        with db.tx() as c:
            sid = c.execute("INSERT INTO server(ip) VALUES ('10.0.0.1') RETURNING server_id").fetchone()[0]
            c.execute("INSERT INTO finding_state(server_id, finding_key, policy_code, status, first_seen, last_seen) "
                      "VALUES (%s, 'k', 'P', 'bogus', now(), now())", (sid,))
