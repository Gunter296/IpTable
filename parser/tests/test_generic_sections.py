from itable_parser.sections.generic import KeyValueParser, MultiFileSplitter, PipeRecordParser, parse_pipe_kv

USER_COLS = ["name", "pw_status", "lastchg", "min", "max", "warn", "inactive", "expire",
             "uid", "gid", "gecos", "home", "shell", "groups", "authkeys"]
PS_COLS = ["pid", "name", "state", "ppid", "uid", "gid", "threads", "path", "cmdline", "tty_nr"]


def test_pipe_columns_from_contract():
    rec = PipeRecordParser(["USER"], USER_COLS).parse(
        ["USER|root|PS|20052|0|99999|7|||0|0|root|/root|/bin/bash|root|0"])
    assert rec[0]["name"] == "root" and rec[0]["shell"] == "/bin/bash" and rec[0]["authkeys"] == "0"
    assert rec[0]["_prefix"] == "USER"


def test_cmdline_keeps_pipes():
    rec = PipeRecordParser(["PS"], PS_COLS).parse(["PS|7|sh|S|1|0|0|1|/bin/sh|sh -c 'a|b'|0"])
    assert rec[0]["cmdline"] == "sh -c 'a|b'" and rec[0]["tty_nr"] == "0"


def test_last_column_keeps_pipes_and_total_skipped():
    p = PipeRecordParser(["IF"], ["a", "b"])
    assert p.parse(["IF_TOTAL|3", "garbage", "IF|x|y|z"]) == [{"_prefix": "IF", "a": "x", "b": "y|z"}]


def test_pipe_kv():
    r = parse_pipe_kv(["PROC|tag=listen|pid=669|user=rpc|exe=/usr/sbin/rpcbind|cmd=/sbin/rpcbind -w"], "PROC")[0]
    assert (r["pid"], r["exe"], r["cmd"]) == ("669", "/usr/sbin/rpcbind", "/sbin/rpcbind -w")


def test_kv_modes():
    assert KeyValueParser("kv").parse(["net.ipv4.ip_forward = 1", "nf_conntrack_max=1048576"]) == [
        {"key": "net.ipv4.ip_forward", "value": "1"}, {"key": "nf_conntrack_max", "value": "1048576"}]
    assert KeyValueParser("kv_space").parse(["PASS_MAX_DAYS\t90", "port 22"]) == [
        {"key": "PASS_MAX_DAYS", "value": "90"}, {"key": "port", "value": "22"}]


def test_multifile_split():
    parts = MultiFileSplitter().split(["--- /etc/crontab ---", "SHELL=/bin/bash", "--- /etc/x (khong co) ---"])
    assert parts == [("/etc/crontab", ["SHELL=/bin/bash"]), ("/etc/x", [])]


def test_multifile_leading_text_kept():
    assert MultiFileSplitter().split(["hello", "--- /a ---", "x"]) == [("", ["hello"]), ("/a", ["x"])]


def test_multifile_indexed_offsets():
    parts = MultiFileSplitter().split_indexed(["--- /a ---", "x", "y", "--- /b ---", "z"])
    assert parts == [("/a", ["x", "y"], 1), ("/b", ["z"], 4)]
