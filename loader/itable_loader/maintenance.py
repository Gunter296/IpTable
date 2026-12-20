"""Dọn dẹp theo retention và nhắc việc (spec Loader mục 8; D-019, D-053, D-054, D-056, D-058, D-075, D-076)."""
from __future__ import annotations

import logging
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .assets import load_assets  # noqa: F401  (re-export cho CLI)
from .db import Database
from .repo import Repo

LOCK_KEY = (7302, 1)
BATCH_SIZE = 5000
log = logging.getLogger(__name__)

TIER3 = ("host_kv", "package", "systemd_unit", "local_user", "local_group", "ssh_key", "sudo_rule", "pam_rule", "cron_entry",
         "config_line", "persistence_item", "docker_container", "host_item", "process_seen", "listen_seen", "flow_seen",
         "login_event", "recent_file", "vrrp_vip", "fw_rule_activity")
_OLD_BATCH = "batch_id IN (SELECT batch_id FROM ingest_batch WHERE COALESCE(finished_at, completed_at, started_at) < %(c60)s)"
_LATEST_ACTIVE_SNAPSHOT = ("SELECT DISTINCT ON (sn.server_id) sn.snapshot_id FROM snapshot sn JOIN server sv USING (server_id) "
                           "WHERE sv.status = 'active' ORDER BY sn.server_id, sn.collected_at DESC")


@dataclass
class Retention:
    """Mốc giữ dữ liệu (ngày); mặc định theo schema v1.4 (demo = production, D-076)."""
    data_days: int = 60
    state_days: int = 90
    ops_days: int = 90
    retired_days: int = 90
    audit_days: int = 365
    asset_stale_days: int = 90
    stale_repeat_days: int = 7


@dataclass
class MaintenanceReport:
    """Kết quả một lần chạy: số dòng xoá theo bảng, hoặc lý do bỏ qua."""
    deleted: dict[str, int] = field(default_factory=dict)
    skipped: str | None = None

    # Dòng tổng kết cho CLI.
    def line(self) -> str:
        if self.skipped:
            return f"maintenance skipped={self.skipped}"
        total = sum(self.deleted.values())
        detail = ",".join(f"{k}={v}" for k, v in sorted(self.deleted.items()) if v)
        return f"maintenance deleted={total} {detail}".strip()


# Các quy tắc xoá theo thứ tự an toàn khoá ngoại: (tên, bảng, điều kiện SQL). Tham số: c60, c90, c365, now.
def purge_rules() -> list[tuple[str, str, str]]:
    rules = [("finding_state", "finding_state", "last_seen < %(c_state)s"),
             ("edge_state", "edge_state", "last_seen < %(c_state)s")]
    rules += [(t, t, _OLD_BATCH) for t in ("batch_server_summary", "batch_open_finding", "batch_open_edge", "graph_layout")]
    rules.append(("host_reanalysis", "host_reanalysis", _OLD_BATCH))
    rules.append(("engine_run", "engine_run",
                  "ran_at < %(c60)s AND run_id NOT IN (SELECT last_run_id FROM finding_state WHERE last_run_id IS NOT NULL) "
                  "AND run_id NOT IN (SELECT last_run_id FROM edge_state WHERE last_run_id IS NOT NULL) "
                  "AND run_id NOT IN (SELECT max(run_id) FROM engine_run WHERE run_kind = 'engine' GROUP BY server_id)"))
    rules += [(t, t, "valid_to < %(c60)s") for t in TIER3]
    rules.append(("snapshot", "snapshot",
                  "collected_at < %(c60)s AND snapshot_id NOT IN (" + _LATEST_ACTIVE_SNAPSHOT + ")"))
    rules.append(("snapshot_manifest", "snapshot_manifest",
                  "manifest_id NOT IN (SELECT manifest_id FROM snapshot WHERE manifest_id IS NOT NULL)"))
    rules.append(("section_version", "section_version",
                  "created_at < %(c60)s AND version_id NOT IN (SELECT version_id FROM manifest_section WHERE version_id IS NOT NULL) "
                  "AND version_id NOT IN (SELECT ruleset_version_id FROM engine_run WHERE ruleset_version_id IS NOT NULL)"))
    rules.append(("ingest_file", "ingest_file", "created_at < %(c_ops)s"))
    rules.append(("eval_queue", "eval_queue", "status IN ('done', 'failed') AND finished_at < %(c_ops)s"))
    rules.append(("ops_event", "ops_event", "created_at < %(c_ops)s"))
    rules.append(("error_log", "error_log", "created_at < %(c_ops)s"))  # D-281
    rules.append(("ingest_batch", "ingest_batch",
                  "COALESCE(finished_at, completed_at, started_at) < %(c_ops)s "
                  "AND NOT EXISTS (SELECT 1 FROM snapshot x WHERE x.batch_id = ingest_batch.batch_id) "
                  "AND NOT EXISTS (SELECT 1 FROM ingest_file x WHERE x.batch_id = ingest_batch.batch_id) "
                  "AND NOT EXISTS (SELECT 1 FROM eval_queue x WHERE x.batch_id = ingest_batch.batch_id) "
                  "AND NOT EXISTS (SELECT 1 FROM finding_exception x WHERE x.valid_from_batch = ingest_batch.batch_id)"))
    rules.append(("web_session", "web_session", "expires_at < %(now)s"))
    rules.append(("audit_log", "audit_log", "at < %(c_audit)s"))
    return rules


class Maintainer:
    """Chạy một lần dọn dẹp: khoá, xoá theo lô nhỏ, nhắc danh bạ, kiểm tra đĩa, ghi ops_event."""

    def __init__(self, db: Database, retention: Retention | None = None) -> None:
        self.db = db
        self.ret = retention or Retention()

    # Điểm vào: kiểm cờ lịch, giành advisory lock, chạy các bước.
    def run(self, now: datetime, scheduled: bool, inbox: Path | None, disk_warn_percent: int) -> MaintenanceReport:
        if scheduled and not self._schedule_enabled():
            log.info("maintenance: lịch đang tắt, bỏ qua")
            return MaintenanceReport(skipped="schedule_disabled")
        lock = self.db.connect()
        try:
            if not lock.execute("SELECT pg_try_advisory_lock(%s, %s)", LOCK_KEY).fetchone()[0]:
                log.info("maintenance: đang có lần chạy khác, bỏ qua")
                return MaintenanceReport(skipped="locked")
            report = MaintenanceReport(deleted=self._purge_all(now))
            report.deleted["server"] = self._purge_retired(now)
            self._remind_assets(now)
            self._check_inbox(now, inbox, disk_warn_percent)
            with self.db.tx() as conn:
                Repo.ops_event(conn, "maintenance_done", "info", payload={"deleted": report.deleted, "as_of": now.isoformat()},
                               created_at=now)
            return report
        finally:
            lock.close()

    # Cờ ops_setting['maintenance.schedule_enabled'] (thiếu = bật).
    def _schedule_enabled(self) -> bool:
        with self.db.tx() as conn:
            row = conn.execute("SELECT value FROM ops_setting WHERE key = 'maintenance.schedule_enabled'").fetchone()
        return True if row is None else bool(row[0])

    # Tham số mốc thời gian cho các điều kiện xoá.
    def _params(self, now: datetime) -> dict:
        d = lambda n: now - timedelta(days=n)
        return {"c60": d(self.ret.data_days), "c_state": d(self.ret.state_days), "c_ops": d(self.ret.ops_days),
                "c_audit": d(self.ret.audit_days), "now": now}

    # Áp mọi quy tắc xoá, mỗi quy tắc theo lô nhỏ; trả {tên: số dòng}.
    def _purge_all(self, now: datetime) -> dict[str, int]:
        params = self._params(now)
        return {name: self._purge(table, cond, params) for name, table, cond in purge_rules()}

    # Xoá theo lô BATCH_SIZE dòng (mỗi lô một transaction) tới khi hết.
    def _purge(self, table: str, cond: str, params: dict) -> int:
        total = 0
        sql = f"DELETE FROM {table} WHERE ctid IN (SELECT ctid FROM {table} WHERE {cond} LIMIT {BATCH_SIZE})"
        while True:
            with self.db.tx() as conn:
                n = conn.execute(sql, params).rowcount
            total += n
            if n < BATCH_SIZE:
                return total

    # Server retired quá hạn: xoá (cascade) và ghi ops_event(server_purged) kèm IP.
    def _purge_retired(self, now: datetime) -> int:
        cutoff = now - timedelta(days=self.ret.retired_days)
        with self.db.tx() as conn:
            rows = conn.execute("SELECT server_id, host(ip) FROM server WHERE status = 'retired' AND retired_at < %s", (cutoff,)).fetchall()
        for sid, ip in rows:
            with self.db.tx() as conn:
                conn.execute("DELETE FROM server WHERE server_id = %s", (sid,))
                Repo.ops_event(conn, "server_purged", "info", payload={"ip": ip, "server_id": sid}, created_at=now)
        return len(rows)

    # Danh bạ tài sản quá hạn -> ops_event(asset_service_stale), không lặp quá một lần mỗi 7 ngày (D-054, D-058).
    def _remind_assets(self, now: datetime) -> None:
        with self.db.tx() as conn:
            loaded = conn.execute("SELECT max(loaded_at) FROM asset_service").fetchone()[0]
            if loaded is None or loaded >= now - timedelta(days=self.ret.asset_stale_days):
                return
            recent = conn.execute("SELECT 1 FROM ops_event WHERE kind = 'asset_service_stale' AND created_at > %s",
                                  (now - timedelta(days=self.ret.stale_repeat_days),)).fetchone()
            if recent is None:
                Repo.ops_event(conn, "asset_service_stale", "warning", payload={"loaded_at": loaded.isoformat()}, created_at=now)

    # Thư mục nhận quá ngưỡng đĩa -> ops_event(inbox_disk_high); không xoá file nào (D-077).
    def _check_inbox(self, now: datetime, inbox: Path | None, warn_percent: int) -> None:
        if inbox is None:
            return
        usage = shutil.disk_usage(inbox)
        percent = round(100 * usage.used / usage.total, 1)
        if percent >= warn_percent:
            with self.db.tx() as conn:
                Repo.ops_event(conn, "inbox_disk_high", "warning", payload={"percent": percent, "path": str(inbox)}, created_at=now)


# Chạy dọn dẹp tại thời điểm `now` (giả lập ngày cho `--as-of`).
def run_maintenance(db: Database, now: datetime, scheduled: bool = False, inbox: Path | None = None,
                    disk_warn_percent: int = 90, retention: Retention | None = None) -> MaintenanceReport:
    return Maintainer(db, retention).run(now, scheduled, inbox, disk_warn_percent)
