"""D-281: hàm thuần của nhật ký lỗi — gắn bước, báo cáo lỗi, định dạng log JSON, đọc dòng lỗi cuối của Engine."""
from __future__ import annotations

import json
import logging

import pytest

from itable_loader.engine_runner import SubprocessEngine
from itable_loader.errorlog import ErrorReport, JsonLogFormatter, clip, stage, stage_of


def test_innermost_stage_wins():
    with pytest.raises(ValueError) as ei:
        with stage("load"):
            with stage("load.tier3"):
                raise ValueError("x")
    assert stage_of(ei.value, "?") == "load.tier3"


def test_report_from_exception_has_traceback_and_summary():
    try:
        with stage("parse.read"):
            raise FileNotFoundError("không có file")
    except FileNotFoundError as exc:
        r = ErrorReport.from_exception(exc, "parse", source_path="/x")
    assert (r.stage, r.error_type, r.message) == ("parse.read", "FileNotFoundError", "không có file")
    assert r.summary() == "[parse.read] FileNotFoundError: không có file"
    assert "Traceback" in r.detail()["traceback"] and r.detail()["source_path"] == "/x"


def test_clip_keeps_head_and_tail():
    s = "A" * 100 + "B" * 100
    out = clip(s, 40)
    assert out.startswith("A") and out.endswith("B" * 30) and "bỏ 160" in out


def test_json_formatter_one_line_with_context():
    rec = logging.LogRecord("x", logging.ERROR, __file__, 1, "lỗi %s", ("A",), None)
    rec.ctx = {"batch_id": "b1", "stage": "load", "none": None}
    data = json.loads(JsonLogFormatter("itable-ingest", "load-1").format(rec))
    assert data["msg"] == "lỗi A" and data["batch_id"] == "b1" and data["worker"] == "load-1" and "none" not in data


def test_engine_failure_json_line_parsed():
    err = '{"level":"INFO","msg":"input loaded"}\n{"level":"ERROR","msg":"run failed","stage":"policy:SHADOWED",' \
          '"error":"panic: boom","stack":"goroutine 1"}'
    out = SubprocessEngine._failure(3, err)
    assert (out.stage, out.error, out.stack, out.exit_code) == ("engine.policy:SHADOWED", "panic: boom", "goroutine 1", 3)
    assert "input loaded" in out.stderr_tail
    rep = out.report(7)
    assert rep.extra["snapshot_id"] == 7 and rep.traceback == "goroutine 1"


def test_engine_failure_plain_text_kept():
    out = SubprocessEngine._failure(2, "lỗi DB: connection refused\n")
    assert (out.stage, out.error) == ("engine", "lỗi DB: connection refused")
