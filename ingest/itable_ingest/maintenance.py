"""MaintenanceTrigger: kích hoạt dọn dẹp của Loader (sau đợt, theo lịch), cờ lịch trong DB, kiểm đĩa (spec mục 11)."""
from __future__ import annotations

import logging
import shutil
from datetime import datetime
from pathlib import Path

from itable_loader.db import Database
from itable_loader.maintenance import MaintenanceReport, Maintainer, Retention
from itable_loader.repo import Repo

from .config import IngestConfig

log = logging.getLogger(__name__)
SCHEDULE_KEY = "maintenance.schedule_enabled"


# True khi phần trăm đã dùng của đĩa chứa `path` đạt hoặc vượt `warn_percent`.
def check_inbox_disk(path: Path, warn_percent: int) -> bool:
    usage = shutil.disk_usage(path)
    return round(100 * usage.used / usage.total, 1) >= warn_percent


# Bật/tắt lịch hằng ngày (Web gọi): ghi ops_setting + ops_event; không có lệnh CLI tương ứng.
def set_schedule_enabled(db: Database, enabled: bool, by: str) -> None:
    kind = "maintenance_schedule_resumed" if enabled else "maintenance_schedule_paused"
    with db.tx() as conn:
        conn.execute("INSERT INTO ops_setting(key, value, updated_at, updated_by) VALUES (%s, to_jsonb(%s::boolean), now(), %s) "
                     "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by",
                     (SCHEDULE_KEY, enabled, by))
        Repo.ops_event(conn, kind, "info", payload={"by": by})


class MaintenanceTrigger:
    """Gọi `Maintainer` của Loader với mốc retention và ngưỡng đĩa lấy từ cấu hình Ingestion."""

    def __init__(self, db: Database, cfg: IngestConfig) -> None:
        self.cfg = cfg
        self.maintainer = Maintainer(db, Retention(**cfg.retention.model_dump()))

    # Dọn dẹp sau một đợt completed: không bị cờ lịch chặn.
    def after_batch(self, now: datetime) -> MaintenanceReport:
        return self._run(now, scheduled=False)

    # Dọn dẹp theo lịch hằng ngày: bỏ qua khi cờ lịch tắt.
    def scheduled(self, now: datetime) -> MaintenanceReport:
        return self._run(now, scheduled=True)

    # Chạy một lần; khoá chống chạy song song nằm trong Maintainer.
    def _run(self, now: datetime, scheduled: bool) -> MaintenanceReport:
        inbox = Path(self.cfg.inbox.path)
        if not inbox.is_dir():
            log.warning("thư mục nhận %s không tồn tại, bỏ qua kiểm đĩa", inbox)
            inbox = None
        return self.maintainer.run(now, scheduled, inbox, self.cfg.inbox.disk_warn_percent)
