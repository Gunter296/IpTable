from itable_parser.sections.host import parse_processes

PS = ["PS|4753|sshd|S|1|0|0|1|/usr/sbin/sshd|/usr/sbin/sshd -D|0", "PS|10|kworker|S|2|0|0|1|||0"]
PROC = ["PROC|tag=listen|pid=4753|ppid=1|user=root|exe=/usr/sbin/sshd|unit=sshd.service|container=|pkg=openssh-server-7.4p1|sha256=2c6bf828ee0b4e78|cmd=/usr/sbin/sshd -D"]


def test_processes_merged_no_pid():
    recs = parse_processes(PS, PROC, {})
    assert len(recs) == 1 and "pid" not in recs[0]
    assert (recs[0]["exe"], recs[0]["sha256"], recs[0]["unit"], recs[0]["pkg"]) == (
        "/usr/sbin/sshd", "2c6bf828ee0b4e78", "sshd.service", "openssh-server-7.4p1")


def test_uid_to_name():
    r = parse_processes(["PS|9|app|S|1|501|501|1|/opt/app|/opt/app -x|0"], [], {"501": "voffice2"})
    assert r[0]["user"] == "voffice2"


def test_uid_unknown_kept():  # Review Focus 5
    r = parse_processes(["PS|9|app|S|1|777|777|1|/opt/app|/opt/app -x|0"], [], {"501": "voffice2"})
    assert r[0]["user"] == "777"


def test_no_started_at():
    assert "started_at" not in parse_processes(PS, PROC, {})[0]


def test_dedupe_same_key():
    ps = ["PS|1|a|S|0|0|0|1|/bin/a|a x|0", "PS|2|a|S|0|0|0|1|/bin/a|a x|0"]
    assert len(parse_processes(ps, [], {})) == 1
