import json
import re

import pytest

from itable_parser.assembler import SnapshotAssembler
from itable_parser.models import SnapshotDoc, export_schema
from snapbuild import write_snapshot

KA_TITLE = "KEEPALIVED CONFIG (auth_pass da che)"
IF_TITLE = "NET INTERFACES (IF|name|mac|state)"


@pytest.fixture
def assembler(registry):
    return SnapshotAssembler(registry)


def test_mini_doc(assembler, mini_path):
    doc = assembler.build(mini_path)
    assert doc.schema_version == "snapshot-doc/1.0"
    assert doc.meta.server_ip == "10.211.157.19" and doc.meta.collected_at == "2026-11-11T02:10:51Z"
    assert (doc.meta.os_name, doc.meta.arch) == ("CentOS Linux", "x86_64")
    assert doc.manifest_hash and doc.rulesets and doc.meta.file_complete
    st = {s.code: s.status for s in doc.sections}
    assert st["IPTABLES_SAVE"] == "ok" and st["SYSCTL"] == "not_available" and st["LAST_LOGINS_PREV"] == "empty"
    assert st["CONNTRACK_TABLE"] == "truncated"
    assert [s.code for s in doc.sections][:2] == ["COLLECTED_AT", "OS_RELEASE"]


def test_records_basic(assembler, mini_path):
    doc = assembler.build(mini_path)
    assert doc.records["PROCESSES"][1]["exe"] == "/usr/sbin/sshd"
    assert [i["name"] for i in doc.records["NET_INTERFACES"]] == ["lo", "eth0"]


def test_failed_snapshot_doc(assembler, failed_path):
    doc = assembler.build(failed_path)
    assert doc.meta.status == "COLLECTION_FAILED" and doc.rulesets == [] and doc.manifest_hash is None
    assert doc.sections == []


def test_section_error_isolated(assembler, mini_path, monkeypatch, tmp_path):
    p = write_snapshot(tmp_path / "p.txt", [("PACKAGES (PKG|name|version|arch|time)", ["PKG|bash|4.2|x86_64|1600000000"]),
                                            ("IPTABLES-SAVE (backend mac dinh)", ["*filter", ":INPUT ACCEPT [0:0]", "-A INPUT -j ACCEPT", "COMMIT"])])
    monkeypatch.setattr("itable_parser.sections.host.parse_packages", lambda *_: 1 / 0)
    doc = assembler.build(p)
    assert {s.code: s.status for s in doc.sections}["PACKAGES"] == "parse_error"
    assert doc.rulesets and any(d.reason == "parse_error" for d in doc.deferred)


def test_unknown_section_deferred(assembler, tmp_path):
    p = write_snapshot(tmp_path / "u.txt", [("SOMETHING NEW", ["x"])])
    doc = assembler.build(p)
    assert [(d.reason, d.title) for d in doc.deferred] == [("unknown_section", "SOMETHING NEW")]


def test_skip_sections_not_in_records(assembler, mini_path):
    doc = assembler.build(mini_path)
    assert not {"HOSTNAME", "WHOAMI", "UPTIME"} & set(doc.records)
    assert next(s for s in doc.sections if s.code == "HOSTNAME").content_hash is None


def test_truncated_file(assembler, tmp_path, mini_path):
    p = tmp_path / "cut.txt"
    p.write_text(mini_path.read_text().split("===== END =====")[0])
    doc = assembler.build(p)
    assert doc.meta.file_complete is False and doc.rulesets


def test_keepalived_truncated_isolated(assembler, tmp_path, mini_path):  # Review Focus 6
    txt = mini_path.read_text().replace("===== END =====", f"===== {KA_TITLE} =====\nvrrp_instance X {{\n===== END =====")
    p = tmp_path / "ka.txt"
    p.write_text(txt)
    doc = assembler.build(p)
    assert {s.code: s.status for s in doc.sections}["KEEPALIVED_CONFIG"] == "parse_error" and doc.rulesets


KA_BODY = ["vrrp_instance X {", "interface eth0", "virtual_router_id 1", "virtual_ipaddress {", "10.211.157.19", "}", "}"]


def _snapshot_with_ka(tmp_path, mini_path, first: bool):
    """Mini snapshot có KEEPALIVED CONFIG đứng trước hoặc sau NET INTERFACES."""
    txt = mini_path.read_text()
    ka = f"===== {KA_TITLE} =====\n" + "\n".join(KA_BODY) + "\n"
    if first:
        txt = txt.replace("===== COLLECTED_AT_UTC", ka + "===== COLLECTED_AT_UTC", 1)
    else:
        txt = txt.replace("===== END =====", ka + "===== END =====")
    p = tmp_path / f"ka_{first}.txt"
    p.write_text(txt)
    return p


def test_keepalived_independent_of_section_order(assembler, mini_path, tmp_path):  # Review Focus 7
    a = assembler.build(_snapshot_with_ka(tmp_path, mini_path, True))
    b = assembler.build(_snapshot_with_ka(tmp_path, mini_path, False))
    assert a.records["KEEPALIVED_CONFIG"] == b.records["KEEPALIVED_CONFIG"]
    assert b.records["KEEPALIVED_CONFIG"][0]["held_at_scan"] is True
    assert [s.code for s in a.sections][0] == "KEEPALIVED_CONFIG"  # giữ thứ tự trong file


def test_keepalived_without_interfaces_is_unknown(assembler, tmp_path, mini_path):  # Review Focus 7
    txt = mini_path.read_text().replace("===== END =====", f"===== {KA_TITLE} =====\n" + "\n".join(KA_BODY) + "\n===== END =====")
    txt = re.sub(r"(===== NET INTERFACES[^\n]*=====\n)(?:IF\|[^\n]*\n)+", r"\1NOT AVAILABLE\n", txt)
    p = tmp_path / "noif.txt"
    p.write_text(txt)
    assert assembler.build(p).records["KEEPALIVED_CONFIG"][0]["held_at_scan"] is None


def test_keepalived_gap_note(assembler, tmp_path, mini_path):
    txt = mini_path.read_text().replace("PS|4753|sshd|S|1|0|0|1|/usr/sbin/sshd|/usr/sbin/sshd -D|0",
                                        "PS|4753|keepalived|S|1|0|0|1|/usr/sbin/keepalived|/usr/sbin/keepalived -D|0")
    txt = txt.replace("===== END =====", f"===== {KA_TITLE} =====\nNOT AVAILABLE\n===== END =====")
    p = tmp_path / "gap.txt"
    p.write_text(txt)
    note = {s.code: s.note for s in assembler.build(p).sections}["KEEPALIVED_CONFIG"]
    assert note == "keepalived_running_without_config"


def test_same_file_same_hashes(assembler, mini_path):
    assert assembler.build(mini_path).manifest_hash == assembler.build(mini_path).manifest_hash


def test_counter_change_keeps_manifest(assembler, mini_path, tmp_path):
    p = tmp_path / "c.txt"
    p.write_text(mini_path.read_text().replace("[10:800]", "[99:1]"))
    assert assembler.build(p).manifest_hash == assembler.build(mini_path).manifest_hash


def test_json_roundtrip_and_schema(assembler, mini_path, tmp_path):
    doc = assembler.build(mini_path)
    assert SnapshotDoc.model_validate_json(doc.model_dump_json()) == doc
    out = tmp_path / "s.json"
    export_schema(out)
    assert json.loads(out.read_text())["title"] == "SnapshotDoc"


def test_missing_sections_are_absent(assembler, tmp_path, mini_path):  # Review Focus 5
    txt = re.sub(r"===== SYSCTL[^\n]*=====\n(?:(?!=====)[^\n]*\n)*", "", mini_path.read_text())
    p = tmp_path / "nok.txt"
    p.write_text(txt)
    doc = assembler.build(p)
    st = {s.code: s for s in doc.sections}
    assert st["SYSCTL"].status == "absent" and st["IPTABLES_SAVE"].status == "ok"
    assert (st["SYSCTL"].title, st["SYSCTL"].line_start, st["SYSCTL"].content_hash) == (None, None, None)
    assert "HOSTNAME" in st and st["HOSTNAME"].status == "ok"  # skip tier có trong file vẫn ghi
    assert "WHOAMI" not in st  # skip tier vắng mặt: không sinh absent


def test_failed_snapshot_has_no_absent(assembler, failed_path):  # Review Focus 5
    assert assembler.build(failed_path).sections == []


def test_absent_does_not_change_manifest_hash(assembler, mini_path):
    from itable_parser.hashing import manifest_hash
    doc = assembler.build(mini_path)
    present = {s.code: s.content_hash for s in doc.sections if s.status != "absent"}
    assert sum(s.status == "absent" for s in doc.sections) > 0
    assert manifest_hash(present) == doc.manifest_hash


def test_doc_has_new_fields(assembler, mini_path):
    doc = assembler.build(mini_path)
    assert doc.parser_version == "0.3.0"
    assert all({"state", "addrs"} <= set(i) for i in doc.records["NET_INTERFACES"])
    assert doc.capture and {"family", "table", "expected_rules", "captured_rules"} <= set(doc.capture[0].model_dump())


def test_host_kv_records_in_doc(assembler, mini_path):
    doc = assembler.build(mini_path)
    assert {r["key"] for r in doc.records["OS_RELEASE"]} == {"os.name", "os.version"}
    assert {r["key"] for r in doc.records["KERNEL"]} == {"kernel.release", "kernel.arch"}
