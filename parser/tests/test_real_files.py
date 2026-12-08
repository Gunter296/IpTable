"""Test trên 3 file mẫu dựng tay (mô phỏng RHEL 7.9, CentOS 7, CentOS 6). Không phải dữ liệu thật: xem real-data-todo.md."""
from pathlib import Path

import pytest

from itable_parser.assembler import SnapshotAssembler
from itable_parser.models import ParseWarning

REAL = Path(__file__).parent / "fixtures" / "real"
# Thư mục mẫu bị .gitignore (không push data): thiếu thì bỏ qua cả module.
pytestmark = pytest.mark.skipif(not REAL.is_dir(), reason="fixtures/real vắng (không push data)")
# bảng inventory (spec ánh xạ mục 2) -> section code cung cấp bản ghi; docker_container, vrrp_vip không có trong mẫu.
TABLES = {"host_kv": "SYSCTL", "package": "PACKAGES", "systemd_unit": "SYSTEMD_UNITS", "local_user": "LOCAL_USERS",
          "local_group": "GROUPS", "ssh_key": "SSH_KEY_FINGERPRINTS", "sudo_rule": "SUDO_PRIVILEGES",
          "pam_rule": "PAM_CONFIG", "cron_entry": "CRONTAB", "config_line": "SSHD_CONFIG",
          "persistence_item": "PERSISTENCE", "host_item": "KERNEL_MODULES", "process_seen": "PROCESSES",
          "listen_seen": "LISTENING_SOCKETS", "flow_seen": "ACTIVE_CONNECTIONS", "login_event": "LASTLOG",
          "recent_file": "RECENT_FILES"}


@pytest.fixture(scope="module")
def docs(registry):
    a = SnapshotAssembler(registry)
    return {p.stem: a.build(p) for p in sorted(REAL.glob("*.txt"))}


def test_all_three_parse(docs):
    assert len(docs) == 3
    for ip, d in docs.items():
        assert [s.code for s in d.sections if s.status == "parse_error"] == [], ip
        assert [x for x in d.deferred if x.reason in ("parse_error", "unknown_section")] == [], ip
    for table, code in TABLES.items():
        assert any(d.records.get(code) for d in docs.values()), f"{table} ({code}) không có bản ghi"


def test_centos6_file(docs):  # Review Focus 1
    d = docs["10.60.101.210"]
    assert sorted(w.code for w in d.warnings) == ["listen_process_missing", "os_from_header"]
    assert all(isinstance(w, ParseWarning) for w in d.warnings)
    assert (d.meta.os_name, d.meta.os_version) == ("CentOS", "6.6")
    units = {u["unit"]: u for u in d.records["SYSTEMD_UNITS"]}
    assert units["acpid"]["runlevels"].startswith("0:off") and units["acpid"]["enabled"] == "enabled"
    assert units["ntpd"]["enabled"] == "disabled"
    listen = {r["port"]: r for r in d.records["LISTENING_SOCKETS"]}
    assert listen[22]["bind_addr"] == "::" and listen[22]["exe"] is None
    assert d.meta.kernel_release == "2.6.32-504.el6.x86_64"


def test_centos6_flows(docs):  # Review Focus 4
    flows = docs["10.60.101.210"].records["ACTIVE_CONNECTIONS"]
    by_dir = {(f["direction"], f["dport"]): f for f in flows}
    assert ("in", 20100) in by_dir and by_dir[("in", 20100)]["src"] == "10.254.139.46"
    internal = [f for f in flows if f["src"] == "127.0.0.1"]
    assert len(internal) == 1 and internal[0]["direction"] == "unknown" and internal[0]["dport"] is None


def test_centos6_sudo_multi_runas(docs):  # Review Focus 3
    rules = docs["10.60.101.210"].records["SUDO_PRIVILEGES"]
    assert [(r["run_as"], r["nopasswd"]) for r in rules] == [("root", True), ("root", True)]


def test_rhel_file_details(docs):  # Review Focus 2, 5
    d = docs["10.59.145.154"]
    assert d.warnings == []
    kv = {r["key"]: r["value"] for r in d.records["SSHD_EFFECTIVE"]}
    assert kv["listenaddress"] == "0.0.0.0:22,[::]:22"
    procs = {p["exe"]: p for p in d.records["PROCESSES"]}
    assert procs["/opt/app/bin/app"]["user"] == "voffice2"
    assert d.records["SSH_KEY_FINGERPRINTS"][0]["occurrences"] == 4
    assert len([p for p in d.records["PACKAGES"] if p["name"] == "kernel"]) == 2
    items = {(i["kind"], i["name"]) for i in d.records["FAIL2BAN"]}
    assert items == {("fw_text", "FAIL2BAN")}
    login = d.records["LASTLOG"][0]
    assert login["login_at"] == "2026-11-11T09:10:50+07:00"


def test_os_from_header_not_used_when_os_release_present(docs):
    d = docs["10.60.102.146"]
    assert (d.meta.os_name, d.meta.os_version) == ("CentOS Linux", "7 (Core)") and d.warnings == []


def test_timezone_assumed_utc_warning(registry, tmp_path):
    txt = (REAL / "10.59.145.154.txt").read_text().replace("on Wed Nov 11 09:10:52 ICT 2026", "")
    p = tmp_path / "x.txt"
    p.write_text(txt)
    doc = SnapshotAssembler(registry).build(p)
    assert [w.code for w in doc.warnings] == ["timezone_assumed_utc"]
    assert doc.records["LASTLOG"][0]["login_at"] == "2026-11-11T09:10:50+07:00"  # lastlog có offset riêng
