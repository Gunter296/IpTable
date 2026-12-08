"""Task 10: kịch bản đo hiệu năng chạy được trên fixture nhỏ và cho ra số đo đủ trường."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
from bench_samples import extrapolate, run_matrix, to_markdown  # noqa: E402

pytestmark = pytest.mark.db


def test_matrix_small_fake_engine(tmp_path):
    rows = run_matrix(count=6, workers=[1, 2], engine="fake", extra_rules=0, work_dir=tmp_path)
    assert [r["load_workers"] for r in rows] == [1, 2]
    for r in rows:
        assert r["files"] == 6 and r["loaded"] == 6 and r["batch_status"] == "completed"
        for k in ("submit_s", "parse_s", "db_write_s", "commit_s", "engine_s", "load_wall_s", "eval_wall_s", "peak_rss_mb_load"):
            assert r[k] >= 0
    assert "| 1 |" in to_markdown(rows)


def test_extrapolate_to_20k():
    est = extrapolate(files=74, load_wall_s=10.0, eval_wall_s=5.0, target=20000)
    assert est["hours"] == pytest.approx((10.0 + 5.0) / 74 * 20000 / 3600)
