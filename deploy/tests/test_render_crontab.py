"""Kiểm render_crontab.py (Task 2): giờ dọn dẹp sinh từ config/ingest.v1.yaml, có thể ghi đè bằng biến môi trường."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from conftest import DEPLOY, ROOT

sys.path.insert(0, str(DEPLOY / "scheduler"))
import render_crontab as rc  # noqa: E402

CONFIG = ROOT / "config" / "ingest.v1.yaml"


# Lệnh trong crontab mẫu (bỏ comment).
def _sample_line() -> str:
    lines = [x for x in (DEPLOY / "cron" / "maintenance.crontab").read_text(encoding="utf-8").splitlines() if x and not x.startswith("#")]
    return lines[0]


# config mặc định 03:00 trùng crontab mẫu.
def test_render_default_config_matches_sample_crontab():
    assert rc.render(CONFIG).strip() == _sample_line()


# ghi đè giờ.
def test_render_custom_time():
    assert rc.render(CONFIG, at="04:30").strip() == "30 4 * * * itable-ingest maintenance --scheduled"


# giờ sai bị từ chối.
@pytest.mark.parametrize("bad", ["25:00", "3:7", "03:60", "abc", ""])
def test_render_rejects_bad_time(bad):
    with pytest.raises(ValueError):
        rc.render(CONFIG, at=bad or "x")


# thiếu khoá maintenance.daily_at.
def test_render_missing_key(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("version: 1\n", encoding="utf-8")
    with pytest.raises(ValueError):
        rc.render(p)


# CLI ghi file.
def test_cli_writes_file(tmp_path):
    out = tmp_path / "crontab"
    assert rc.main([str(CONFIG), "-o", str(out)]) == 0
    assert out.read_text(encoding="utf-8").strip() == _sample_line()
