"""EvalWorker: lấy việc từ eval_queue, gọi Engine, cập nhật vòng đời finding/edge (spec Loader mục 7)."""
from __future__ import annotations

import hashlib
from datetime import datetime

import psycopg
from psycopg.types.json import Jsonb

from .db import Database
from .engine_runner import EngineOutcome, EngineRunner
from .errorlog import ErrorLog, ErrorReport, stage
from .lifecycle import plan_transitions
from .repo import Repo
from .retired import reactivate_if_retired
from .state_store import StateStore

LOCK_CLASS = 7301
COLLECTION_FAILED = "COLLECTION-FAILED"
# Section ruleset runtime -> family mà nó phủ (để quyết định cạnh nào "đã được đánh giá", spec 7.5).
RULESET_FAMILIES = {"IPTABLES_SAVE": ("ip",), "IP6TABLES_SAVE": ("ip6",),
                    "NFTABLES_JSON": ("ip", "ip6", "inet"), "NF_TABLES_CONTAINER": ("ip", "ip6", "inet")}
_BAD_SECTION = ("not_available", "truncated", "parse_error")


# finding_key của COLLECTION-FAILED, cùng công thức canon.FindingKey của Engine: sha256(ip|policy|-)[:24].
def collection_failed_key(server_ip: str) -> str:
    return hashlib.sha256(f"{server_ip}|{COLLECTION_FAILED}|-".encode()).hexdigest()[:24]


class EvalWorker:
    """Một worker: `run_once` xử lý một việc của một server không bị worker khác khoá."""

    def __init__(self, db: Database, engine: EngineRunner) -> None:
        self.db = db
        self.engine = engine
        self.store = StateStore()

    # Xử lý một việc; False khi không có việc (hoặc mọi server có việc đang bị khoá).
    def run_once(self) -> bool:
        item: dict | None = None
        try:
            with self.db.tx() as conn:
                item = self._claim(conn)
                if item is None:
                    return False
                self._process(conn, item)
            return True
        except Exception as exc:  # lỗi ngoài Engine (bug, DB): ghi failed để không lặp vô hạn
            if item is not None:
                report = ErrorReport.from_exception(exc, "eval", snapshot_id=item["snapshot_id"], server_id=item["server_id"])
                self._mark_failed(item["queue_id"], report.summary(), "permanent", exc, report)
            return item is not None

    # Xử lý tới khi hết việc; trả số việc đã xử lý.
    def drain(self) -> int:
        n = 0
        while self.run_once():
            n += 1
        return n

    # Chọn server có việc và khoá được (advisory xact lock), lấy việc cũ nhất theo collected_at (7.1).
    def _claim(self, conn: psycopg.Connection) -> dict | None:
        servers = conn.execute("SELECT server_id FROM eval_queue WHERE status = 'pending' AND "
                               "(next_attempt_at IS NULL OR next_attempt_at <= now()) GROUP BY server_id "
                               "ORDER BY min(enqueued_at), server_id").fetchall()
        for (sid,) in servers:
            if not conn.execute("SELECT pg_try_advisory_xact_lock(%s, %s)", (LOCK_CLASS, sid)).fetchone()[0]:
                continue
            row = conn.execute(
                "SELECT q.queue_id, q.server_id, q.snapshot_id, q.batch_id, q.config_version_id, s.status "
                "FROM eval_queue q JOIN snapshot s USING (snapshot_id) WHERE q.server_id = %s AND q.status = 'pending' "
                "ORDER BY s.collected_at, q.queue_id LIMIT 1", (sid,)).fetchone()
            if row:
                keys = ("queue_id", "server_id", "snapshot_id", "batch_id", "config_version_id", "snap_status")
                return dict(zip(keys, row))
        return None

    # Xử lý một việc đã claim trong cùng transaction với khoá.
    def _process(self, conn: psycopg.Connection, item: dict) -> None:
        conn.execute("UPDATE eval_queue SET status = 'running', started_at = now(), claimed_at = now(), attempts = attempts + 1 "
                     "WHERE queue_id = %s", (item["queue_id"],))
        t = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        with stage("eval.reactivate"):
            reactivate_if_retired(conn, item["server_id"], item["snapshot_id"], item["batch_id"])
        if item["snap_status"] == "collection_failed":
            with stage("eval.collection_failed"):
                self._collection_failed(conn, item, t)
        else:
            with stage("eval.config_version"):
                version = self._config_version(conn, item["config_version_id"])
            outcome = self.engine.run(item["snapshot_id"], version)
            if not outcome.ok:
                self._engine_failed(conn, item, outcome)
                return
            self._apply_outcome(conn, item, outcome, t)
        with stage("eval.done"):
            conn.execute("UPDATE eval_queue SET status = 'done', finished_at = now() WHERE queue_id = %s", (item["queue_id"],))

    # Số phiên bản (`version`) của config đã ghim, hoặc None (Engine dùng bản active).
    @staticmethod
    def _config_version(conn, config_version_id: int | None) -> int | None:
        if config_version_id is None:
            return None
        row = conn.execute("SELECT version FROM risk_config_version WHERE config_version_id = %s", (config_version_id,)).fetchone()
        return row[0] if row else None

    # Engine lỗi: việc `failed`, attempts đã tăng, error_log + ops_event(engine_failed); dữ liệu đã nạp giữ nguyên (7.3).
    @classmethod
    def _engine_failed(cls, conn, item: dict, outcome: EngineOutcome) -> None:
        kind = "transient" if outcome.exit_code == 2 else "permanent"
        report = outcome.report(item["snapshot_id"])
        error_id = cls._log_error(conn, item, report, kind)
        conn.execute("UPDATE eval_queue SET status = 'failed', error = %s, error_kind = %s, finished_at = now() WHERE queue_id = %s",
                     (report.summary(), kind, item["queue_id"]))
        Repo.ops_event(conn, "engine_failed", "error", item["server_id"], item["snapshot_id"], item["batch_id"],
                       {"exit_code": outcome.exit_code, "error": outcome.error, "error_id": error_id, "stage": report.stage})

    # Ghi một dòng error_log cho việc đánh giá và đặt `eval_queue.error_stage`; trả error_id (D-281).
    @staticmethod
    def _log_error(conn, item: dict, report: ErrorReport, kind: str) -> int:
        attempt = conn.execute("SELECT attempts FROM eval_queue WHERE queue_id = %s", (item["queue_id"],)).fetchone()
        conn.execute("UPDATE eval_queue SET error_stage = %s WHERE queue_id = %s", (report.stage, item["queue_id"]))
        return ErrorLog.record(conn, "eval_queue", report, job_id=item["queue_id"], batch_id=item.get("batch_id"),
                               server_id=item.get("server_id"), snapshot_id=item.get("snapshot_id"),
                               attempt=attempt[0] if attempt else None, error_kind=kind)

    # Đọc lại server/snapshot/đợt của việc (transaction chính đã rollback nên phải đọc ở transaction mới).
    @staticmethod
    def _queue_item(conn, queue_id: int) -> dict:
        row = conn.execute("SELECT queue_id, batch_id, attempts, server_id, snapshot_id FROM eval_queue WHERE queue_id = %s",
                           (queue_id,)).fetchone()
        return dict(zip(("queue_id", "batch_id", "attempts", "server_id", "snapshot_id"), row))

    # Ghi failed ở transaction riêng sau lỗi bất ngờ trong worker: error_log (traceback) + ops_event(eval_failed).
    def _mark_failed(self, queue_id: int, error: str, kind: str, exc: BaseException | None = None,
                     report: ErrorReport | None = None) -> None:
        report = report or ErrorReport(stage="eval", error_type="Error", message=error)
        with self.db.tx() as conn:
            conn.execute("UPDATE eval_queue SET status = 'failed', error = %s, error_kind = %s, finished_at = now(), "
                         "attempts = attempts + 1 WHERE queue_id = %s", (error[:2000], kind, queue_id))
            item = self._queue_item(conn, queue_id)
            error_id = self._log_error(conn, item, report, kind)
            Repo.ops_event(conn, "eval_failed", "error", item["server_id"], item["snapshot_id"], item["batch_id"],
                           {"error": error[:500], "error_id": error_id, "stage": report.stage})

    # Snapshot COLLECTION_FAILED: engine_run(loader) + finding COLLECTION-FAILED; chỉ đổi state của nó (7.2).
    def _collection_failed(self, conn, item: dict, t: datetime) -> None:
        sid, snap = item["server_id"], item["snapshot_id"]
        ip, err = conn.execute("SELECT host(sv.ip), sn.error FROM server sv, snapshot sn "
                               "WHERE sv.server_id = %s AND sn.snapshot_id = %s", (sid, snap)).fetchone()
        key = collection_failed_key(ip)
        run_id = conn.execute("INSERT INTO engine_run(server_id, snapshot_id, run_kind, evaluated_policies, ran_at) "
                              "VALUES (%s, %s, 'loader', %s, %s) RETURNING run_id", (sid, snap, [COLLECTION_FAILED], t)).fetchone()[0]
        conn.execute("INSERT INTO finding(run_id, finding_key, policy_code, severity, confidence, subject, message, \"primary\") "
                     "VALUES (%s, %s, %s, 'Info', 'full', %s, %s, true)",
                     (run_id, key, COLLECTION_FAILED, Jsonb({"scope": "host", "subject_key": "-"}), err or "COLLECTION_FAILED"))
        self._lifecycle(conn, "finding", sid, {key: COLLECTION_FAILED}, {COLLECTION_FAILED}, run_id, t,
                        {key: ("Info", err or "COLLECTION_FAILED")})
        Repo.ops_event(conn, "collection_failed", "warning", sid, snap, item["batch_id"], {"error": err})

    # Áp vòng đời finding và edge cho kết quả Engine; ghi cảnh báo thiếu dữ liệu (7.3–7.5).
    def _apply_outcome(self, conn, item: dict, o: EngineOutcome, t: datetime) -> None:
        sid = item["server_id"]
        src = o.reused_from_run_id if o.reused and o.reused_from_run_id else o.run_id
        with stage("eval.lifecycle.finding"):
            findings = conn.execute("SELECT finding_key, policy_code, severity, message FROM finding WHERE run_id = %s",
                                    (src,)).fetchall()
            seen = {k: p for k, p, _, _ in findings}
            evaluated = set(o.evaluated_policies) | {COLLECTION_FAILED}
            self._lifecycle(conn, "finding", sid, seen, evaluated, src, t, {k: (s, m) for k, _, s, m in findings})
        with stage("eval.lifecycle.edge"):
            edges = conn.execute("SELECT edge_key, family FROM edge WHERE run_id = %s", (src,)).fetchall()
            edge_eval = self._evaluated_edge_policies(conn, item["snapshot_id"])
            self._lifecycle(conn, "edge", sid, {k: f"EDGE:{f}" for k, f in edges}, edge_eval, src, t)
        if o.skipped or "CAPTURE-INCOMPLETE" in seen.values():
            with stage("eval.incomplete"):
                self._log_incomplete(conn, item, o, evaluated, o.run_id)

    # Tính chuyển trạng thái rồi ghi (dùng chung cho finding và edge).
    def _lifecycle(self, conn, kind, sid, seen, evaluated, run_id, t, info=None) -> None:
        trs = plan_transitions(self.store.load(conn, kind, sid), seen, evaluated)
        self.store.apply(conn, kind, sid, trs, run_id, t, info, seen)

    # Policy cạnh đã được đánh giá: `EDGE:<family>` của family có section ruleset runtime ok/empty (D-058 điểm 5).
    @staticmethod
    def _evaluated_edge_policies(conn, snapshot_id: int) -> set[str]:
        rows = conn.execute("SELECT ms.section_code FROM snapshot s JOIN manifest_section ms USING (manifest_id) "
                            "WHERE s.snapshot_id = %s AND ms.status IN ('ok', 'empty')", (snapshot_id,)).fetchall()
        return {f"EDGE:{fam}" for (code,) in rows for fam in RULESET_FAMILIES.get(code, ())}

    # ops_event(evaluation_incomplete) + engine_run.issues liệt kê finding đang mở không kiểm lại được (7.4).
    def _log_incomplete(self, conn, item: dict, o: EngineOutcome, evaluated: set[str], run_id: int) -> None:
        secs = conn.execute("SELECT ms.section_code, ms.status FROM snapshot s JOIN manifest_section ms USING (manifest_id) "
                            "WHERE s.snapshot_id = %s AND ms.status = ANY(%s) ORDER BY 1", (item["snapshot_id"], list(_BAD_SECTION))).fetchall()
        payload = {"sections": [{"code": c, "status": s} for c, s in secs], "skipped": o.skipped,
                   "unverified_open_findings": self.store.unverified_open(conn, item["server_id"], evaluated)}
        old = conn.execute("SELECT issues FROM engine_run WHERE run_id = %s", (run_id,)).fetchone()[0]
        merged = {**(old if isinstance(old, dict) else {"engine": old} if old else {}), **payload}
        conn.execute("UPDATE engine_run SET issues = %s WHERE run_id = %s", (Jsonb(merged), run_id))
        Repo.ops_event(conn, "evaluation_incomplete", "warning", item["server_id"], item["snapshot_id"], item["batch_id"], payload)
