"""FolderImporter: nạp một folder snapshot thành một đợt (spec Loader mục 6 cuối, mục 8)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .db import Database
from .errorlog import ErrorReport
from .ingest import SnapshotIngestor
from .repo import Repo
from .worker import EvalWorker

_COUNTERS = {"loaded": "loaded", "collection_failed": "collection_failed", "skipped_duplicate": "duplicate",
             "rejected_stale": "rejected_stale", "failed": "failed"}


@dataclass
class BatchSummary:
    """Số đếm của một lần `import` (không cộng dồn với lần trước)."""
    batch_id: str
    files_total: int = 0
    loaded: int = 0
    collection_failed: int = 0
    duplicate: int = 0
    rejected_stale: int = 0
    failed: int = 0

    # Dòng tổng kết in ra CLI.
    def line(self) -> str:
        return (f"batch={self.batch_id} files={self.files_total} loaded={self.loaded} duplicate={self.duplicate} "
                f"rejected_stale={self.rejected_stale} failed={self.failed} collection_failed={self.collection_failed}")


# Thời điểm thu thập ghi ở đầu file (dòng sau `===== COLLECTED_AT...`); không có -> datetime.max để xếp cuối.
def peek_collected_at(path: Path) -> datetime:
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            want = False
            for i, line in enumerate(fh):
                if want:
                    return datetime.fromisoformat(line.strip().replace("Z", "+00:00"))
                want = line.startswith("===== COLLECTED_AT")
                if i > 60:
                    break
    except (OSError, ValueError):
        pass
    return datetime.max.replace(tzinfo=timezone.utc)


# Server `active` có snapshot ở đợt trước nhưng không có ở đợt này -> một ops_event(servers_absent) (D-053).
def record_absent(conn, batch: str, prev: str) -> None:
    absent = conn.execute(
        "SELECT s.server_id, host(s.ip) FROM server s WHERE s.status = 'active' "
        "AND EXISTS (SELECT 1 FROM snapshot x WHERE x.server_id = s.server_id AND x.batch_id = %s) "
        "AND NOT EXISTS (SELECT 1 FROM snapshot y WHERE y.server_id = s.server_id AND y.batch_id = %s) ORDER BY s.ip",
        (prev, batch)).fetchall()
    items = []
    for sid, ip in absent:
        at, done = conn.execute("SELECT sn.collected_at, b.finished_at FROM snapshot sn JOIN ingest_batch b USING (batch_id) "
                                "WHERE sn.server_id = %s ORDER BY sn.collected_at DESC LIMIT 1", (sid,)).fetchone()
        n = conn.execute("SELECT count(*) FROM ingest_batch WHERE finished_at > %s", (done,)).fetchone()[0]
        items.append({"ip": ip, "last_snapshot_at": at.isoformat(), "batches_absent": n})
    if items:
        Repo.ops_event(conn, "servers_absent", "warning", None, None, batch, {"servers": items})


class FolderImporter:
    """Đọc header, sắp theo collected_at, nạp tuần tự; `inline` gọi worker sau mỗi file."""

    def __init__(self, db: Database, parser, worker: EvalWorker | None = None) -> None:
        self.db = db
        self.parser = parser            # SnapshotAssembler
        self.worker = worker
        self.ingestor = SnapshotIngestor(db, parser.registry)

    # Nạp cả folder thành một đợt; trả tổng kết của lần chạy này.
    def run(self, folder: Path, batch_id: str | None = None, eval_mode: str = "inline") -> BatchSummary:
        batch = batch_id or Path(folder).resolve().name
        with self.db.tx() as conn:
            Repo.sync_section_defs(conn, self.parser.registry)
            Repo.ensure_batch(conn, batch)
            prev = self._previous_batch(conn, batch)
            conn.execute("UPDATE ingest_batch SET started_at = COALESCE(started_at, now()), source_ref = %s WHERE batch_id = %s",
                         (str(folder), batch))
        summary = BatchSummary(batch)
        for path in sorted(Path(folder).glob("*.txt"), key=lambda p: (peek_collected_at(p), p.name)):
            self._ingest_file(path, batch, summary)
            if eval_mode == "inline" and self.worker is not None:
                self.worker.drain()
        self._close_batch(batch, summary, prev)
        return summary

    # Parse + nạp một file; lỗi parse -> ingest_file.failed.
    def _ingest_file(self, path: Path, batch: str, summary: BatchSummary) -> None:
        summary.files_total += 1
        try:
            doc = self.parser.build(path)
        except Exception as exc:
            sha = hashlib.sha256(path.read_bytes()).hexdigest()
            report = ErrorReport.from_exception(exc, "parse", source_path=str(path))
            result = self.ingestor.record_unparsable(batch, path.name, sha, report.summary(), report)
        else:
            result = self.ingestor.ingest(doc, batch, path.name)
        setattr(summary, _COUNTERS[result.status], getattr(summary, _COUNTERS[result.status]) + 1)

    # Đợt trước = đợt khác có finished_at gần nhất (None nếu chưa có).
    @staticmethod
    def _previous_batch(conn, batch: str) -> str | None:
        row = conn.execute("SELECT batch_id FROM ingest_batch WHERE batch_id <> %s AND finished_at IS NOT NULL "
                           "ORDER BY finished_at DESC LIMIT 1", (batch,)).fetchone()
        return row[0] if row else None

    # Cộng dồn số đếm vào ingest_batch, đặt finished_at, ghi servers_absent.
    def _close_batch(self, batch: str, s: BatchSummary, prev: str | None) -> None:
        with self.db.tx() as conn:
            conn.execute(
                "UPDATE ingest_batch SET files_total = files_total + %s, loaded = loaded + %s, duplicate = duplicate + %s, "
                "rejected_stale = rejected_stale + %s, failed = failed + %s, collection_failed = collection_failed + %s, "
                "eval_failed = (SELECT count(*) FROM eval_queue WHERE batch_id = %s AND status = 'failed'), "
                "finished_at = clock_timestamp(), completed_at = clock_timestamp() WHERE batch_id = %s",
                (s.files_total, s.loaded, s.duplicate, s.rejected_stale, s.failed, s.collection_failed, batch, batch))
            if prev is not None:
                record_absent(conn, batch, prev)
