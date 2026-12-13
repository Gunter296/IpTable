from itable_parser.sections.host import parse_config_lines, parse_cron, parse_pam, parse_persistence


def test_pam_bracket_control():
    r = parse_pam(["--- /etc/pam.d/sshd ---", "auth [success=1 default=ignore] pam_succeed_if.so uid >= 1000"])[0]
    assert (r["control"], r["module"], r["args"], r["type"]) == ("[success=1 default=ignore]", "pam_succeed_if.so", "uid >= 1000", "auth")
    assert (r["file"], r["service"], r["line_no"], r["optional_dash"]) == ("/etc/pam.d/sshd", "sshd", 1, False)


def test_pam_dash_and_include():
    r = parse_pam(["--- /etc/pam.d/login ---", "-session optional pam_systemd.so", "auth include password-auth"])
    assert (r[0]["optional_dash"], r[0]["type"], r[0]["module"]) == (True, "session", "pam_systemd.so")
    assert (r[1]["control"], r[1]["module"], r[1]["line_no"]) == ("include", "password-auth", 2)


def test_pam_unmatched_line_goes_to_args():
    r = parse_pam(["--- /etc/pam.d/x ---", "@include common-auth"])[0]
    assert r["type"] is None and r["args"] == "@include common-auth"


def test_cron_owner():
    r = parse_cron(["--- /etc/crontab ---", "SHELL=/bin/bash", "*/5 * * * * root /x.sh",
                    "--- /var/spool/cron/vt_admin ---", "0 1 * * * /y.sh",
                    "--- /etc/cron.d/job ---", "@reboot nobody /z.sh"])
    assert [(x["source_file"], x["schedule"], x["owner"], x["command"]) for x in r] == [
        ("/etc/crontab", "*/5 * * * *", "root", "/x.sh"),
        ("/var/spool/cron/vt_admin", "0 1 * * *", "vt_admin", "/y.sh"),
        ("/etc/cron.d/job", "@reboot", "nobody", "/z.sh")]


def test_config_lines_kinds():
    lines = ["--- /etc/hosts.allow ---", "# comment", "sshd: 10.0.0.0/8", "", "ALL: ALL"]
    tcp = parse_config_lines("tcp_wrapper", lines)
    assert [(x["file"], x["line_no"], x["text"]) for x in tcp] == [("/etc/hosts.allow", 2, "sshd: 10.0.0.0/8"),
                                                                    ("/etc/hosts.allow", 4, "ALL: ALL")]
    keep = parse_config_lines("sshd_config", ["--- /etc/ssh/sshd_config ---", "Port 22", "#x"])
    assert [x["text"] for x in keep] == ["Port 22", "#x"] and keep[0]["kind"] == "sshd_config"


def test_persistence_variants():
    r = parse_persistence([
        "PST|rc.local|/etc/rc.d/rc.local|/opt/start.sh",
        "PST|ld.so.preload|ABSENT",
        "PST|authkeys|vt_admin|2026-11-01 10:00|vt_admin|600|/home/vt_admin/.ssh/authorized_keys",
        "PST|other|a|b"])
    assert r[0] == {"kind": "rc.local", "path": "/etc/rc.d/rc.local", "detail": "/opt/start.sh", "attrs": {}}
    assert r[1] == {"kind": "ld.so.preload", "path": "/etc/ld.so.preload", "detail": "ABSENT", "attrs": {}}
    assert r[2]["path"] == "/home/vt_admin/.ssh/authorized_keys" and r[2]["detail"] == "vt_admin"
    assert r[2]["attrs"] == {"mtime": "2026-11-01 10:00", "owner": "vt_admin", "mode": "600"}
    assert (r[3]["kind"], r[3]["path"], r[3]["detail"]) == ("other", None, "a|b")
