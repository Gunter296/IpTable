"""IngestConfig: cấu hình Ingestion, kiểm JSON Schema + ràng buộc retention (spec mục 13)."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import yaml
from pydantic import BaseModel, ValidationError, model_validator

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "ingest-config.v1.schema.json"


class ConfigError(Exception):
    """Cấu hình không hợp lệ (sai schema hoặc sai quan hệ giữa các mốc)."""


class InboxConfig(BaseModel):
    """Thư mục nhận, thư mục tạm upload, ngưỡng đĩa và giới hạn một request upload (D-216)."""
    path: str
    upload_tmp: str
    disk_warn_percent: int
    max_upload_files: int
    max_upload_mb: int


class WorkersConfig(BaseModel):
    """Số worker mặc định/tối thiểu, giới hạn RAM mỗi worker, thời gian yên trước khi tăng lại."""
    load: int
    eval: int
    min_load: int
    min_eval: int
    memory_limit_mb: int
    scale_up_after_min: int

    # Mức tối thiểu không được vượt mức cấu hình.
    @model_validator(mode="after")
    def _min_le_configured(self) -> "WorkersConfig":
        if self.min_load > self.load or self.min_eval > self.eval:
            raise ValueError("min_load/min_eval không được lớn hơn load/eval")
        return self


class HeartbeatConfig(BaseModel):
    """Chu kỳ heartbeat và ngưỡng coi là bỏ rơi."""
    interval_s: int
    stale_after_s: int


class RetryConfig(BaseModel):
    """Lịch giãn retry (phút) cho lỗi DB/tài nguyên và lỗi đánh giá."""
    db_backoff_min: list[int]
    eval_backoff_min: list[int]


class CircuitConfig(BaseModel):
    """Cầu chì: ngưỡng tỷ lệ lỗi tạm thời, cửa sổ và chu kỳ thăm dò DB."""
    threshold: float
    window_s: int
    probe_interval_s: int


class RetentionConfig(BaseModel):
    """Mốc giữ dữ liệu (ngày); trùng tên với `itable_loader.maintenance.Retention`."""
    data_days: int
    state_days: int
    ops_days: int
    retired_days: int
    audit_days: int
    asset_stale_days: int
    stale_repeat_days: int

    # `*_state` phải ≥ dữ liệu chính (spec mục 11).
    @model_validator(mode="after")
    def _state_not_shorter(self) -> "RetentionConfig":
        if self.state_days < self.data_days:
            raise ValueError("state_days phải >= data_days")
        return self


class MaintenanceConfig(BaseModel):
    """Giờ chạy dọn dẹp hằng ngày (HH:MM)."""
    daily_at: str


class IngestConfig(BaseModel):
    """Toàn bộ cấu hình Ingestion."""
    version: int
    inbox: InboxConfig
    workers: WorkersConfig
    heartbeat: HeartbeatConfig
    retry: RetryConfig
    circuit: CircuitConfig
    retention: RetentionConfig
    maintenance: MaintenanceConfig


# Đọc YAML, kiểm JSON Schema rồi dựng IngestConfig; sai -> ConfigError.
def load_config(path: Path) -> IngestConfig:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    try:
        jsonschema.validate(data, schema)
        return IngestConfig.model_validate(data)
    except jsonschema.ValidationError as exc:
        raise ConfigError(f"{'/'.join(map(str, exc.absolute_path))}: {exc.message}") from exc
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc
