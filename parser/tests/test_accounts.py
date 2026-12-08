from itable_parser.sections.generic import MultiFileSplitter
from itable_parser.sections.host import parse_groups, parse_ssh_keys, parse_sudo, parse_users


def test_user_15_cols():
    r = parse_users(["USER|root|PS|20052|0|99999|7|||0|0|root|/root|/bin/bash|root|0"])[0]
    assert r["expire"] is None and r["groups"] == ["root"] and r["authkeys"] == 0
    assert (r["name"], r["lastchg"], r["pw_min"], r["pw_max"], r["pw_warn"], r["pw_inactive"]) == ("root", 20052, 0, 99999, 7, None)
    assert (r["uid"], r["gid"], r["home"], r["shell"], r["gecos"]) == (0, 0, "/root", "/bin/bash", "root")
    assert len(r) == 15


def test_user_groups_split_and_expire():
    r = parse_users(["USER|bob|LK|1|0|99999|7||19000|1001|1001||/home/bob|/bin/sh|bob,wheel|3"])[0]
    assert r["groups"] == ["bob", "wheel"] and r["expire"] == 19000 and r["authkeys"] == 3


def test_group_members():
    g = parse_groups(["GRP|wheel|10|phamvietdung,vt_admin", "GRP|mail|12|"])
    assert g == [{"name": "wheel", "gid": 10, "members": ["phamvietdung", "vt_admin"]},
                 {"name": "mail", "gid": 12, "members": []}]


def test_ssh_key_dedupe():
    line = "AK|vt_admin|/home/vt_admin/.ssh/authorized_keys|2048 SHA256:abcDEF123 vt_admin@host (RSA)"
    r = parse_ssh_keys([line] * 4 + ["AK|root|/root/.ssh/authorized_keys|256 SHA256:zzz  (ED25519)"])
    assert r[0] == {"user": "vt_admin", "file": "/home/vt_admin/.ssh/authorized_keys", "bits": 2048,
                    "fingerprint": "SHA256:abcDEF123", "comment": "vt_admin@host", "key_type": "RSA", "occurrences": 4}
    assert r[1]["comment"] == "" and r[1]["key_type"] == "ED25519" and r[1]["occurrences"] == 1


def test_sudo_blocks():
    r = parse_sudo(["### SUDO_USER root", "User root may run the following commands on h:", "    (ALL) ALL"], [])
    assert r == [{"source": "sudo -l", "principal": "root", "rule": "(ALL) ALL", "run_as": "ALL",
                  "nopasswd": False, "commands": "ALL"}]


def test_sudo_multi_runas():  # Review Focus 3
    r = parse_sudo(["### SUDO_USER monitor", "    (root) NOPASSWD: /usr/bin/tcptraceroute, (root) /bin/traceroute"], [])
    assert len(r) == 2
    assert (r[0]["run_as"], r[0]["nopasswd"], r[0]["commands"]) == ("root", True, "/usr/bin/tcptraceroute")
    assert (r[1]["run_as"], r[1]["nopasswd"], r[1]["commands"]) == ("root", True, "/bin/traceroute")
    assert r[1]["rule"] == "(root) /bin/traceroute"


def test_sudoers_grant_lines():
    parts = MultiFileSplitter().split(["--- /etc/sudoers ---", "Defaults requiretty", "%wheel ALL=(ALL) ALL",
                                       "Cmnd_Alias X = /bin/a", "deploy ALL=(root) NOPASSWD: /bin/systemctl"])
    r = parse_sudo([], parts)
    assert [(x["source"], x["principal"], x["rule"], x["nopasswd"]) for x in r] == [
        ("/etc/sudoers", "%wheel", "(ALL) ALL", False), ("/etc/sudoers", "deploy", "(root) NOPASSWD: /bin/systemctl", True)]
