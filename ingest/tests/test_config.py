"""Task 1: cấu hình Ingestion và JSON Schema."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from conftest import ROOT
from itable_ingest.config import ConfigError, load_config

DEFAULT = ROOT / "config" / "ingest.v1.yaml"


# Ghi bản sao cấu hình mặc định đã sửa bởi `mutate`.
def _write(tmp_path: Path, mutate) -> Path:
    data = yaml.safe_load(DEFAULT.read_text(encoding="utf-8"))
    mutate(data)
    path = tmp_path / "c.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_default_config_valid():
    cfg = load_config(DEFAULT)
    assert (cfg.workers.load, cfg.workers.eval, cfg.workers.min_load, cfg.workers.min_eval) == (4, 2, 1, 1)
    assert cfg.heartbeat.interval_s == 30 and cfg.heartbeat.stale_after_s == 120
    assert cfg.circuit.threshold == 0.2 and cfg.workers.scale_up_after_min == 10
    assert cfg.retry.db_backoff_min == [1, 2, 4, 8, 16] and cfg.workers.memory_limit_mb == 480


def test_bad_block_rejected(tmp_path):
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, lambda d: d["workers"].update(load="four")))
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, lambda d: d.pop("circuit")))
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, lambda d: d.update(extra=1)))


def test_retention_state_shorter_rejected(tmp_path):
    with pytest.raises(ConfigError, match="state_days"):
        load_config(_write(tmp_path, lambda d: d["retention"].update(state_days=30)))


def test_min_workers_above_configured_rejected(tmp_path):
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, lambda d: d["workers"].update(min_load=9)))
