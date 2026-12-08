from itable_parser.sections.generic import KeyValueParser
from itable_parser.sections.host import parse_host_kv


def test_repeated_keys_joined():  # Review Focus 2
    assert KeyValueParser("kv_space").parse(["listenaddress 0.0.0.0:22", "listenaddress [::]:22"]) == [
        {"key": "listenaddress", "value": "0.0.0.0:22,[::]:22"}]


def test_repeated_keys_keep_first_position_and_order():
    out = KeyValueParser("kv_space").parse(["allowusers a", "port 22", "allowusers b", "allowusers c"])
    assert out == [{"key": "allowusers", "value": "a,b,c"}, {"key": "port", "value": "22"}]


def test_backends_and_status():
    assert parse_host_kv("BACKENDS_DETECTED", ["present: iptables", "absent: nft"]) == [
        {"section_code": "BACKENDS_DETECTED", "key": "iptables", "value": "present"},
        {"section_code": "BACKENDS_DETECTED", "key": "nft", "value": "absent"}]
    assert parse_host_kv("FIREWALL_SERVICE_STATUS", ["firewalld: unknown", "nftables: active"]) == [
        {"section_code": "FIREWALL_SERVICE_STATUS", "key": "firewalld", "value": "unknown"},
        {"section_code": "FIREWALL_SERVICE_STATUS", "key": "nftables", "value": "active"}]


def test_sysctl_and_conntrack_count_dropped():
    out = parse_host_kv("CONNTRACK_SETTINGS", ["nf_conntrack_max=1048576", "nf_conntrack_count=77"])
    assert [r["key"] for r in out] == ["nf_conntrack_max"]
    assert parse_host_kv("SYSCTL", ["net.ipv4.ip_forward = 1"])[0]["value"] == "1"


def test_sshd_effective_space():
    assert parse_host_kv("SSHD_EFFECTIVE", ["permitrootlogin no"])[0] == {
        "section_code": "SSHD_EFFECTIVE", "key": "permitrootlogin", "value": "no"}


def test_os_and_kernel_keys():
    assert {r["key"]: r["value"] for r in parse_host_kv("OS_RELEASE", ['NAME="CentOS Linux"', 'VERSION="7 (Core)"'])} == {
        "os.name": "CentOS Linux", "os.version": "7 (Core)"}
    uname = "Linux h 3.10.0-1160.el7.x86_64 #1 SMP Mon Jul 24 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"
    assert {r["key"]: r["value"] for r in parse_host_kv("KERNEL", [uname])} == {
        "kernel.release": "3.10.0-1160.el7.x86_64", "kernel.arch": "x86_64"}
