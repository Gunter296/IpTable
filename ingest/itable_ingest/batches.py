"""BatchService: nộp đợt (tên đợt, gộp, xếp hàng) và đóng cưỡng bức (spec mục 6.1, 6.2, 6.4)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from itable_loader.db import Database
from itable_loader.repo import Repo

from .policy import batch_name
from .scan import NOT_SCANNED, BatchScanner, HeaderReader
from .sources import file_sha256, list_snapshot_files

SUBMIT_LOCK = (7401, 1)


class SubmitError(Exception):
    """Không nộp được (số file khác số kỳ vọng...) — không ghi gì vào DB."""


@dataclass(frozen=True)
class SubmitResult:
    """Kết quả nộp: đợt, trạng thái đợt sau khi nộp, có gộp vào đợt đã có không, số file mới ghi hàng đợi."""
    batch_id: str
    status: str
    merged: bool
    files: int = 0


class BatchService:
    """Nộp thư mục thành đợt: tính tên, gộp theo tên, `waiting` nếu còn đợt chưa `completed`."""

    def __init__(self, db: Database, reader: HeaderReader | None = None, scanner: BatchScanner | None = None) -> None:
        self.db = db
        self.reader = reader or HeaderReader()
        self.scanner = scanner or BatchScanner(db, self.reader)

    # Nộp một thư mục đã đủ file; `expected` ≠ số file đọc được -> SubmitError, không ghi gì.
    def submit(self, folder: Path, expected: int, source_kind: str, source_ref: str) -> SubmitResult:
        files = list_snapshot_files(Path(folder))
        if len(files) != expected:
            raise SubmitError(f"số file đọc được {len(files)} khác số kỳ vọng {expected}")
        if not files:
            raise SubmitError("thư mục không có file snapshot")
        entries = [(p, file_sha256(p)) for p in files]
        name = self._name_for(files)
        with self.db.tx() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s, %s)", SUBMIT_LOCK)
            merged, status = self._upsert_batch(conn, name, expected, source_kind, source_ref)
            added = self._add_files(conn, name, entries)
        if status == "processing":
            self.scanner.scan(name)
        return SubmitResult(name, status, merged, added)

    # Tên đợt từ collected_at sớm nhất; không file nào có -> giờ hiện tại.
    def _name_for(self, files: list[Path]) -> str:
        collected = [h.collected_at for h in map(self.reader.read, files) if h and h.collected_at]
        return batch_name(collected or [datetime.now(timezone.utc)])

    # Tạo đợt mới hoặc gộp vào đợt trùng tên (đợt completed được mở lại). Trả (merged, status).
    def _upsert_batch(self, conn, name: str, expected: int, kind: str, ref: str) -> tuple[bool, str]:
        busy = conn.execute("SELECT count(*) FROM ingest_batch WHERE status <> 'completed' AND batch_id <> %s",
                            (name,)).fetchone()[0] > 0
        row = conn.execute("SELECT status FROM ingest_batch WHERE batch_id = %s", (name,)).fetchone()
        if row is None:
            status = "waiting" if busy else "processing"
            conn.execute("INSERT INTO ingest_batch(batch_id, status, submitted_at, started_at, source_kind, source_ref, "
                         "files_expected) VALUES (%s, %s, now(), CASE WHEN %s = 'processing' THEN now() END, %s, %s, %s)",
                         (name, status, status, kind, ref, expected))
            return False, status
        status = row[0]
        if status == "completed":
            status = "waiting" if busy else "processing"
            conn.execute("UPDATE ingest_batch SET status = %s, completed_at = NULL, finished_at = NULL WHERE batch_id = %s",
                         (status, name))
        conn.execute("UPDATE ingest_batch SET files_expected = COALESCE(files_expected, 0) + %s WHERE batch_id = %s",
                     (expected, name))
        return True, status

    # Ghi file mới ở trạng thái chưa quét; bỏ file có sha256 đã nằm trong đợt. Trả số file ghi.
    def _add_files(self, conn, name: str, entries: list[tuple[Path, str]]) -> int:
        known = {r[0] for r in conn.execute("SELECT file_sha256 FROM ingest_file WHERE batch_id = %s", (name,))}
        added = 0
        for path, sha in entries:
            if sha in known:
                continue
            known.add(sha)
            conn.execute(f"INSERT INTO ingest_file(batch_id, file_name, source_path, file_sha256, status, next_attempt_at) "
                         f"VALUES (%s, %s, %s, %s, 'queued', {NOT_SCANNED})", (name, path.name, str(path), sha))
            added += 1
        return added

    # Đóng cưỡng bức: việc dở -> failed, ghi người thao tác; trả số việc chuyển failed (spec 6.4).
    def force_close(self, batch_id: str, by: str) -> int:
        with self.db.tx() as conn:
            files = conn.execute("UPDATE ingest_file SET status = 'failed', error_kind = 'permanent', "
                                 "fail_reason = 'batch_force_closed', next_attempt_at = NULL, claimed_at = NULL "
                                 "WHERE batch_id = %s AND status IN ('queued', 'processing')", (batch_id,)).rowcount
            evals = conn.execute("UPDATE eval_queue SET status = 'failed', error = 'batch_force_closed', error_kind = 'permanent', "
                                 "finished_at = now(), claimed_at = NULL WHERE batch_id = %s "
                                 "AND status IN ('pending', 'running')", (batch_id,)).rowcount
            conn.execute("UPDATE ingest_batch SET force_closed_by = %s WHERE batch_id = %s", (by, batch_id))
            Repo.ops_event(conn, "batch_force_closed", "warning", None, None, batch_id,
                           {"by": by, "files_failed": files, "evals_failed": evals})
        return files + evals
