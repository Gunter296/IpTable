"""SnapshotIngestor: nạp một SnapshotDoc vào DB trong một transaction (spec Loader mục 6, D-055)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

import psycopg

from .db import Database
from .errorlog import ErrorLog, ErrorReport, stage
from .repo import Repo, bulk_copy
from .activity import ActivityWriter
from .parser_bridge import SectionRegistry, load_registry
from .ruleset_meta import RulesetMetaWriter
from .tier2 import Tier2Writer
from .tier3_writer import Tier3Writer


@dataclass
class IngestResult:
    """Kết quả nạp một file: status ∈ loaded|collection_failed|skipped_duplicate|rejected_stale|failed."""
    status: str
    snapshot_id: int | None = None
    error: str | None = None


class _Rejected(Exception):
    """Dừng sớm có chủ đích (trùng, đến trễ) — transaction vẫn commit để giữ ingest_file/ops_event."""

    def __init__(self, status: str) -> None:
        super().__init__(status)
        self.status = status


class SnapshotIngestor:
    """Nạp từng snapshot; lỗi bất kỳ -> rollback toàn bộ, ghi `ingest_file.failed` ở transaction riêng."""

    def __init__(self, db: Database, registry: SectionRegistry | None = None) -> None:
        self.db = db
        self._tier2 = Tier2Writer()
        self._ruleset_meta = RulesetMetaWriter()
        self._activity = ActivityWriter()
        self._tier3 = Tier3Writer(registry or load_registry())

    # Nạp một doc; không bao giờ ném lỗi ra ngoài (trả status failed).
    def ingest(self, doc, batch_id: str, file_name: str) -> IngestResult:
        try:
            with self.db.tx() as conn:
                return self._ingest_in_tx(conn, doc, batch_id, file_name)
        except Exception as exc:  # mọi lỗi -> failed, file khác vẫn nạp
            return self._record_failure(doc, batch_id, file_name, exc)

    # Nạp trong transaction của người gọi (Ingestion, D-237): cập nhật dòng ingest_file `file_id` đã xếp hàng,
    # lỗi ném ra để người gọi rollback và phân loại retry.
    def ingest_in(self, conn: psycopg.Connection, doc, batch_id: str, file_name: str, file_id: int) -> IngestResult:
        return self._ingest_in_tx(conn, doc, batch_id, file_name, file_id)

    # Toàn bộ các bước 1–10 của spec mục 6 trong một transaction.
    def _ingest_in_tx(self, conn: psycopg.Connection, doc, batch_id: str, file_name: str,
                      file_id: int | None = None) -> IngestResult:
        with stage("load.batch"):
            Repo.ensure_batch(conn, batch_id)
        with stage("load.collected_at"):
            collected = self._collected_at(doc)
        if Repo.sha_loaded(conn, doc.meta.file_sha256):
            Repo.insert_ingest_file(conn, batch_id, file_name, doc, "skipped_duplicate", collected, file_id=file_id)
            return IngestResult("skipped_duplicate")
        with stage("load.server"):
            server_id = Repo.upsert_server(conn, doc.meta)
        failed = doc.meta.status == "COLLECTION_FAILED"
        if not failed and self._is_stale(conn, server_id, collected):
            return self._reject_stale(conn, doc, batch_id, file_name, server_id, collected, file_id)
        status = "collection_failed" if failed else "loaded"
        snapshot_id = self._write_snapshot(conn, doc, server_id, collected, batch_id, failed)
        with stage("load.warnings"):
            self._write_warnings(conn, doc, server_id, snapshot_id, batch_id)
        with stage("load.ingest_file"):
            Repo.insert_ingest_file(conn, batch_id, file_name, doc, status, collected, snapshot_id, file_id=file_id)
        with stage("load.enqueue_eval"):
            Repo.enqueue_eval(conn, server_id, snapshot_id, batch_id)
        return IngestResult(status, snapshot_id)

    # Thời điểm thu thập; snapshot COLLECTION_FAILED không có -> dùng lúc nạp (D-227).
    @staticmethod
    def _collected_at(doc) -> datetime:
        raw = doc.meta.collected_at
        if not raw or doc.meta.status == "COLLECTION_FAILED":
            return datetime.now(timezone.utc)
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))

    # Đến trễ: collected_at ≤ snapshot mới nhất đã nạp của server (D-055).
    @staticmethod
    def _is_stale(conn: psycopg.Connection, server_id: int, collected: datetime) -> bool:
        latest = Repo.latest_collected(conn, server_id)
        return latest is not None and collected <= latest

    # Ghi rejected_stale + ops_event; transaction vẫn commit.
    @staticmethod
    def _reject_stale(conn, doc, batch_id, file_name, server_id, collected, file_id=None) -> IngestResult:
        Repo.insert_ingest_file(conn, batch_id, file_name, doc, "rejected_stale", collected, file_id=file_id)
        Repo.ops_event(conn, "file_rejected_stale", "warning", server_id, None, batch_id,
                       {"file_name": file_name, "collected_at": collected.isoformat()})
        return IngestResult("rejected_stale")

    # Ghi snapshot và (nếu không phải COLLECTION_FAILED) manifest, tầng 2, tầng 3, phụ; mỗi bước gắn tên vào lỗi (D-281).
    def _write_snapshot(self, conn, doc, server_id: int, collected: datetime, batch_id: str, failed: bool) -> int:
        if failed:
            with stage("load.snapshot"):
                return Repo.insert_snapshot(conn, server_id, doc, collected, "collection_failed", batch_id, None)
        with stage("load.tier2"):
            versions = self._write_tier2(conn, doc, server_id)
        with stage("load.manifest"):
            manifest_id = self._write_manifest(conn, doc, server_id, versions)
        with stage("load.snapshot"):
            snapshot_id = Repo.insert_snapshot(conn, server_id, doc, collected, "ok", batch_id, self._capture_quality(doc))
            conn.execute("UPDATE snapshot SET manifest_id = %s WHERE snapshot_id = %s", (manifest_id, snapshot_id))
        with stage("load.ruleset_meta"):
            self._ruleset_meta.write(conn, doc, snapshot_id)
        with stage("load.tier3"):
            self._write_tier3(conn, doc, server_id, collected)
        with stage("load.aux"):
            self._write_aux(conn, doc, server_id, snapshot_id, collected)
        return snapshot_id

    # Chất lượng capture tổng: complete nếu mọi ruleset complete; incomplete nếu có cái incomplete.
    @staticmethod
    def _capture_quality(doc) -> str | None:
        states = {r["capture_quality"]["status"] for r in doc.rulesets}
        if not states:
            return None
        return "incomplete" if "incomplete" in states else "complete" if states == {"complete"} else "unknown"

    # Mỗi cảnh báo parser -> một ops_event cùng transaction (D-172).
    @staticmethod
    def _write_warnings(conn, doc, server_id: int, snapshot_id: int, batch_id: str) -> None:
        for w in doc.warnings:
            Repo.ops_event(conn, w.code, "warning", server_id, snapshot_id, batch_id,
                           {"section_code": w.section_code, "detail": w.detail})

    # File không parse được: ghi `ingest_file.failed` + error_log + ops_event (không có doc).
    def record_unparsable(self, batch_id: str, file_name: str, file_sha: str, error: str,
                          report: ErrorReport | None = None) -> IngestResult:
        report = report or ErrorReport(stage="parse", error_type="Error", message=error)
        msg = report.summary() if report.traceback else error[:2000]
        with self.db.tx() as conn:
            Repo.ensure_batch(conn, batch_id)
            file_id = conn.execute("INSERT INTO ingest_file(batch_id, file_name, file_sha256, status, error, error_kind, error_stage) "
                                   "VALUES (%s, %s, %s, 'failed', %s, 'permanent', %s) RETURNING file_id",
                                   (batch_id, file_name, file_sha, msg, report.stage)).fetchone()[0]
            error_id = ErrorLog.record(conn, "ingest_file", report, job_id=file_id, batch_id=batch_id, file_name=file_name,
                                       attempt=1, error_kind="permanent")
            Repo.ops_event(conn, "file_failed", "error", None, None, batch_id,
                           {"file_name": file_name, "error": msg[:500], "error_id": error_id, "stage": report.stage})
        return IngestResult("failed", None, msg)

    # Ghi ingest_file.failed + error_log (bước, traceback) + ops_event sau khi transaction chính đã rollback.
    def _record_failure(self, doc, batch_id: str, file_name: str, exc: Exception) -> IngestResult:
        report = ErrorReport.from_exception(exc, "load", server_ip=getattr(doc.meta, "server_ip", None))
        msg = report.summary()
        with self.db.tx() as conn:
            Repo.ensure_batch(conn, batch_id)
            file_id = Repo.insert_ingest_file(conn, batch_id, file_name, doc, "failed", None, error=msg, error_kind="permanent")
            conn.execute("UPDATE ingest_file SET error_stage = %s WHERE file_id = %s", (report.stage, file_id))
            error_id = ErrorLog.record(conn, "ingest_file", report, job_id=file_id, batch_id=batch_id, file_name=file_name,
                                       attempt=1, error_kind="permanent")
            Repo.ops_event(conn, "file_failed", "error", None, None, batch_id,
                           {"file_name": file_name, "error": msg[:500], "error_id": error_id, "stage": report.stage})
        return IngestResult("failed", None, msg)

    # Tầng 2: ghi section_version mới khi hash đổi (Task 4).
    def _write_tier2(self, conn, doc, server_id: int) -> dict[str, int]:
        return self._tier2.write(conn, doc, server_id)

    # Manifest: dùng lại manifest_id khi hash và ánh xạ section->(status, version) trùng bản gần nhất (Task 4).
    def _write_manifest(self, conn, doc, server_id: int, versions: dict[str, int]) -> int:
        entries = {s.code: (s.status, versions.get(s.code)) for s in doc.sections}
        last = conn.execute("SELECT manifest_id FROM snapshot_manifest WHERE server_id = %s AND manifest_hash = %s "
                            "ORDER BY manifest_id DESC LIMIT 1", (server_id, doc.manifest_hash or "")).fetchone()
        if last and self._manifest_entries(conn, last[0]) == entries:
            return last[0]
        mid = conn.execute("INSERT INTO snapshot_manifest(server_id, manifest_hash) VALUES (%s, %s) RETURNING manifest_id",
                           (server_id, doc.manifest_hash or "")).fetchone()[0]
        bulk_copy(conn, "manifest_section", ("manifest_id", "section_code", "status", "version_id"),
                  ((mid, code, st, vid) for code, (st, vid) in entries.items()))
        return mid

    # Ánh xạ section->(status, version_id) của một manifest.
    @staticmethod
    def _manifest_entries(conn, manifest_id: int) -> dict[str, tuple]:
        return {r[0]: (r[1], r[2]) for r in conn.execute(
            "SELECT section_code, status, version_id FROM manifest_section WHERE manifest_id = %s", (manifest_id,))}

    # Tầng 3: diff theo khoá tự nhiên, đóng/chèn khoảng hiệu lực (Task 5).
    def _write_tier3(self, conn, doc, server_id: int, collected: datetime) -> None:
        self._tier3.write(conn, doc, server_id, collected)

    # Phụ: capture_check theo (family, table) và fw_rule_activity khi hit/zero đổi (Task 6).
    def _write_aux(self, conn, doc, server_id: int, snapshot_id: int, collected: datetime) -> None:
        checks = {(c.family, c.table): c for c in doc.capture}
        bulk_copy(conn, "capture_check", ("snapshot_id", "family", "table_name", "expected_rules", "captured_rules"),
                  ((snapshot_id, f, t, c.expected_rules, c.captured_rules) for (f, t), c in checks.items()))
        self._activity.write(conn, doc, server_id, collected)
