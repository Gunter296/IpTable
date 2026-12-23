"""Theo D-283. Test công cụ đánh giá Parser + Loader (tools/eval_pipeline) ở chế độ không DB."""
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "eval_pipeline"))

from pipeline import PipelineEvaluator, main  # noqa: E402


# Thư mục mẫu: 4 snapshot testdata + snapshot COLLECTION_FAILED + một file rác không có header.
@pytest.fixture
def folder(tmp_path: Path) -> Path:
    for p in (ROOT / "testdata" / "snapshots").glob("*.txt"):
        shutil.copy(p, tmp_path)
    shutil.copy(ROOT / "parser" / "tests" / "fixtures" / "failed_snapshot.txt", tmp_path)
    (tmp_path / "zz-garbage.txt").write_text("garbage\n", encoding="utf-8")
    return tmp_path


# Đánh giá thư mục mẫu không DB, trả {file: FileResult}.
def _evaluate(folder: Path) -> dict:
    report = PipelineEvaluator(ROOT / "config" / "sections.v1.json", None, False).run(folder)
    return {r.file: r for r in report.results}


def test_verdicts_and_issue_codes(folder):
    res = _evaluate(folder)
    assert res["app-b.txt"].verdict == "PASS"
    assert res["db-c.txt"].verdict == "WARN"
    assert any(i.code == "capture_mismatch" for i in res["db-c.txt"].issues)
    assert res["failed_snapshot.txt"].verdict == "SKIP"
    assert res["zz-garbage.txt"].verdict == "FAIL"
    assert any(i.code == "header_missing" for i in res["zz-garbage.txt"].issues)


def test_dry_run_expected_rows_match_parsed_rules(folder):
    res = _evaluate(folder)
    for name in ("app-b.txt", "gw-d.txt", "web-a.txt"):
        assert res[name].metrics["expected_rows"]["fw_rule"] == res[name].metrics["rules"]


def test_cli_writes_reports_and_exit_code(folder, tmp_path):
    out = tmp_path / "out"
    assert main([str(folder), "-o", str(out), "--dsn", ""]) == 1   # có file FAIL
    assert (out / "report.json").is_file() and "Điểm" in (out / "report.md").read_text(encoding="utf-8")
