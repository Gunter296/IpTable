import json
import subprocess
import sys
from pathlib import Path

PARSER_DIR = Path(__file__).resolve().parents[1]


def test_cli_parse_dir(tmp_path, mini_path, failed_path, capsys):
    from itable_parser.__main__ import main
    src = tmp_path / "in"
    src.mkdir()
    (src / "a.txt").write_bytes(mini_path.read_bytes())
    (src / "b.txt").write_bytes(failed_path.read_bytes())
    out = tmp_path / "out"
    assert main(["parse", str(src), "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "files=2, failed=1, rules=6, deferred=0" in text
    assert json.loads((out / "10.211.157.19.snapshot.json").read_text())["schema_version"] == "snapshot-doc/1.0"
