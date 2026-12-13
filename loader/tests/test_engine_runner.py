"""SubprocessEngine: đọc JSON một dòng / mã thoát (dùng script giả thay binary Engine)."""
from __future__ import annotations

import stat
import sys

from itable_loader.engine_runner import SubprocessEngine


def stub(tmp_path, body: str) -> str:
    path = tmp_path / "itable-engine"
    path.write_text(f"#!{sys.executable}\nimport sys, os, json\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


def test_success_parses_json(tmp_path):
    b = stub(tmp_path, 'print("log"); print(json.dumps({"run_id": 7, "reused": True, "reused_from_run_id": 3, '
                       '"evaluated_policies": ["A"], "skipped": [{"policy": "B"}], "args": sys.argv[1:], "dsn": os.environ["ITABLE_DSN"]}))')
    o = SubprocessEngine("postgresql://x", binary=b).run(5, config_version=2)
    assert (o.ok, o.run_id, o.reused, o.reused_from_run_id, o.evaluated_policies) == (True, 7, True, 3, ["A"])


def test_args_and_dsn_passed(tmp_path):
    out = tmp_path / "args.json"
    b = stub(tmp_path, f'open({str(out)!r}, "w").write(json.dumps([sys.argv[1:], os.environ["ITABLE_DSN"]]))\n'
                       'print(json.dumps({"run_id": 1}))')
    SubprocessEngine("postgresql://dsn", binary=b).run(5, config_version=2)
    import json
    assert json.loads(out.read_text()) == [["run", "--snapshot-id", "5", "--config-version", "2"], "postgresql://dsn"]


def test_nonzero_exit_is_failure(tmp_path):
    b = stub(tmp_path, 'sys.stderr.write("a\\nconnection refused\\n"); sys.exit(2)')
    o = SubprocessEngine("x", binary=b).run(1)
    assert (o.ok, o.exit_code, o.error) == (False, 2, "connection refused")


def test_bad_stdout_is_failure(tmp_path):
    o = SubprocessEngine("x", binary=stub(tmp_path, 'print("không phải json")')).run(1)
    assert not o.ok and o.exit_code == 3


def test_missing_binary_is_failure(tmp_path):
    o = SubprocessEngine("x", binary=str(tmp_path / "nope")).run(1)
    assert not o.ok


def test_schemas_env_passed(tmp_path):
    out = tmp_path / "env.json"
    b = stub(tmp_path, f'open({str(out)!r}, "w").write(os.environ.get("ITABLE_SCHEMAS", "-"))\nprint(json.dumps({{"run_id": 1}}))')
    SubprocessEngine("postgresql://dsn", binary=b, schemas="/x/schemas").run(5)
    assert out.read_text() == "/x/schemas"
    SubprocessEngine("postgresql://dsn", binary=b).run(5)
    assert out.read_text() in ("-", __import__("os").environ.get("ITABLE_SCHEMAS", "-"))
