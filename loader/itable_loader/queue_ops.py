"""Lệnh thao tác hàng đợi đánh giá: `reeval` và `requeue-failed` (spec Loader mục 8)."""
from __future__ import annotations

from .db import Database


# Đưa mọi việc `failed` về `pending`; trả số dòng.
def requeue_failed(db: Database) -> int:
    with db.tx() as conn:
        return conn.execute("UPDATE eval_queue SET status = 'pending', error = NULL, error_stage = NULL, error_kind = NULL, next_attempt_at = NULL "
                            "WHERE status = 'failed'").rowcount


# Đưa snapshot mới nhất của server `active` (hoặc đúng một IP) vào eval_queue, ghim config `active` hiện tại (D-217).
def reeval(db: Database, ip: str | None = None) -> int:
    with db.tx() as conn:
        return conn.execute(
            "INSERT INTO eval_queue(server_id, snapshot_id, batch_id, config_version_id) "
            "SELECT s.server_id, sn.snapshot_id, sn.batch_id, (SELECT config_version_id FROM risk_config_version WHERE status = 'active') "
            "FROM server s JOIN LATERAL (SELECT snapshot_id, batch_id FROM snapshot WHERE server_id = s.server_id "
            "ORDER BY collected_at DESC, snapshot_id DESC LIMIT 1) sn ON true "
            "WHERE s.status = 'active' AND (%(ip)s::text IS NULL OR s.ip = %(ip)s::inet)", {"ip": ip}).rowcount
