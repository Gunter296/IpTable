"""Quét đợt: đọc header từng file, phát hiện trùng server, đưa việc vào hàng đợi (spec mục 6.3)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from itable_loader.db import Database
from itable_loader.errorlog import ErrorLog, ErrorReport, clip
from itable_loader.repo import Repo

HEADER_LINES = 80
NOT_SCANNED = "'infinity'"      # next_attempt_at của file mới nộp: chưa quét -> chưa ai lấy được
_KV = re.compile(r"^#\s*([^:]+?)\s*:\s*(.*?)\s*$")


@dataclass(frozen=True)
class Header:
    """Các trường header cần cho đợt: IP, thời điểm thu thập (None với COLLECTION_FAILED), hostname, trạng thái."""
    ip: str
    collected_at: datetime | None
    hostname: str | None
    status: str


class HeaderReader:
    """Chỉ đọc vài dòng đầu file; không parse toàn bộ (spec 6.3)."""

    # Đọc header; None khi không đọc được hoặc thiếu IP (hoặc thiếu collected_at của file COLLECTED).
    def read(self, path: Path) -> Header | None:
        return self.diagnose(path)[0]

    # Như read nhưng kèm lý do khi hỏng (D-281): (Header, None) hoặc (None, ErrorReport) có bước `scan.header`.
    def diagnose(self, path: Path) -> tuple[Header | None, ErrorReport | None]:
        try:
            lines = self._head(path)
        except OSError as exc:
            return None, ErrorReport.from_exception(exc, "scan.header", source_path=str(path))
        kv = self._pairs(lines)
        ip, status = kv.get("ip", ""), kv.get("status", "COLLECTED") or "COLLECTED"
        collected = self._collected_at(lines)
        missing = [name for name, bad in (("IP", not ip),
                                          ("COLLECTED_AT", collected is None and status != "COLLECTION_FAILED")) if bad]
        if missing:
            head = clip("\n".join(lines[:15]), 1500)
            return None, ErrorReport("scan.header", "HeaderMissing",
                                     f"header thiếu {', '.join(missing)} trong {HEADER_LINES} dòng đầu",
                                     extra={"source_path": str(path), "status": status, "head": head})
        return Header(ip, collected, kv.get("dcim name") or None, status), None

    # HEADER_LINES dòng đầu.
    @staticmethod
    def _head(path: Path) -> list[str]:
        with Path(path).open(encoding="utf-8", errors="replace") as fh:
            return [line.rstrip("\n") for _, line in zip(range(HEADER_LINES), fh)]

    # Các dòng `# khoá : giá trị` (khoá chữ thường).
    @staticmethod
    def _pairs(lines: list[str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for line in lines:
            m = _KV.match(line)
            if m:
                out.setdefault(m.group(1).lower(), m.group(2))
        return out

    # Dòng ngay sau `===== COLLECTED_AT...`.
    @staticmethod
    def _collected_at(lines: list[str]) -> datetime | None:
        for i, line in enumerate(lines[:-1]):
            if line.startswith("===== COLLECTED_AT"):
                try:
                    return datetime.fromisoformat(lines[i + 1].strip().replace("Z", "+00:00"))
                except ValueError:
                    return None
        return None


@dataclass
class ScanResult:
    """Kết quả quét: số file vào hàng đợi, số file `failed`, danh sách IP trùng trong đợt."""
    queued: int = 0
    failed: int = 0
    duplicates: list[str] = field(default_factory=list)


class BatchScanner:
    """Quét các file chưa quét (next_attempt_at = infinity) của một đợt."""

    def __init__(self, db: Database, reader: HeaderReader | None = None) -> None:
        self.db = db
        self.reader = reader or HeaderReader()

    # Quét đợt: header -> trùng server -> queued/failed -> files_total -> NOTIFY ingest_ready.
    def scan(self, batch_id: str) -> ScanResult:
        result = ScanResult()
        with self.db.tx() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(7401, 2)")
            rows = conn.execute(f"SELECT file_id, source_path, file_name FROM ingest_file WHERE batch_id = %s "
                                f"AND status = 'queued' AND next_attempt_at = {NOT_SCANNED} ORDER BY file_name",
                                (batch_id,)).fetchall()
            good = self._read_headers(conn, batch_id, rows, result)
            self._store_headers(conn, good)
            self._fail_duplicates(conn, batch_id, good, result)
            conn.execute(f"UPDATE ingest_file SET next_attempt_at = NULL WHERE file_id = ANY(%s) AND status = 'queued' "
                         f"AND next_attempt_at = {NOT_SCANNED}", (list(good),))
            result.queued = conn.execute("SELECT count(*) FROM ingest_file WHERE batch_id = %s AND status = 'queued' "
                                         "AND next_attempt_at IS NULL AND file_id = ANY(%s)", (batch_id, list(good))).fetchone()[0]
            conn.execute("UPDATE ingest_batch SET files_total = (SELECT count(*) FROM ingest_file WHERE batch_id = %s) "
                         "WHERE batch_id = %s", (batch_id, batch_id))
            conn.execute("NOTIFY ingest_ready")
        return result

    # Ghi IP/collected_at/hostname của các file (kể cả file sắp bị đánh dấu trùng) nhưng chưa mở khoá lấy việc.
    @staticmethod
    def _store_headers(conn, good: dict[int, Header]) -> None:
        for file_id, h in good.items():
            conn.execute("UPDATE ingest_file SET server_ip = %s, collected_at = %s, header_hostname = %s WHERE file_id = %s",
                         (h.ip, h.collected_at, h.hostname, file_id))

    # Đọc header từng file; file không đọc được -> failed(header_missing) kèm lý do trong error_log (D-281).
    # Trả {file_id: Header} của file hợp lệ.
    def _read_headers(self, conn, batch_id: str, rows, result: ScanResult) -> dict[int, Header]:
        good: dict[int, Header] = {}
        for file_id, path, name in rows:
            if path:
                header, report = self.reader.diagnose(Path(path))
            else:
                header, report = None, ErrorReport("scan.header", "HeaderMissing", "file không có đường dẫn nguồn")
            if header is None:
                self._fail(conn, file_id, "header_missing", report)
                error_id = ErrorLog.record(conn, "ingest_file", report, job_id=file_id, batch_id=batch_id,
                                           file_name=name, attempt=1, error_kind="permanent")
                Repo.ops_event(conn, "file_failed", "error", None, None, batch_id,
                               {"file_name": name, "error": report.message, "error_id": error_id, "stage": report.stage})
                result.failed += 1
            else:
                good[file_id] = header
        return good

    # Phát hiện ≥ 2 file cùng IP trong đợt (kể cả file đã có từ trước) -> file chưa nạp `failed`, 1 ops_event mỗi IP (D-067).
    def _fail_duplicates(self, conn, batch_id: str, good: dict[int, Header], result: ScanResult) -> None:
        for ip in sorted({h.ip for h in good.values()}):
            files = conn.execute(
                "SELECT file_id, file_name, status, collected_at, header_hostname FROM ingest_file WHERE batch_id = %s "
                "AND server_ip = %s AND status <> 'failed' AND file_id <> ALL(%s)", (batch_id, ip, list(good))).fetchall()
            mine = [(fid, h) for fid, h in good.items() if h.ip == ip]
            names = {fid: self._name(conn, fid) for fid, _ in mine}
            if len(mine) + len(files) < 2:
                continue
            entries = [{"file": names[fid], "collected_at": h.collected_at.isoformat() if h.collected_at else None,
                        "hostname": h.hostname} for fid, h in mine]
            entries += [{"file": n, "collected_at": c.isoformat() if c else None, "hostname": hn}
                        for _, n, _, c, hn in files]
            report = ErrorReport("scan.duplicate", "DuplicateServer",
                                 f"{len(entries)} file cùng IP {ip} trong đợt: " + ", ".join(e["file"] for e in entries),
                                 extra={"ip": ip, "files": entries})
            for fid, _ in mine:
                self._fail(conn, fid, "duplicate_server_in_batch", report)
                ErrorLog.record(conn, "ingest_file", report, job_id=fid, batch_id=batch_id, file_name=names[fid],
                                attempt=1, error_kind="permanent")
                good.pop(fid)
                result.failed += 1
            for fid, name, status, _, _ in files:
                if status == "queued":
                    self._fail(conn, fid, "duplicate_server_in_batch", report)
                    ErrorLog.record(conn, "ingest_file", report, job_id=fid, batch_id=batch_id, file_name=name,
                                    attempt=1, error_kind="permanent")
                    result.failed += 1
            Repo.ops_event(conn, "duplicate_server_in_batch", "warning", None, None, batch_id, {"ip": ip, "files": entries})
            result.duplicates.append(ip)

    # Tên file theo file_id.
    @staticmethod
    def _name(conn, file_id: int) -> str:
        return conn.execute("SELECT file_name FROM ingest_file WHERE file_id = %s", (file_id,)).fetchone()[0]

    # Đặt file `failed` lỗi cố định với lý do; có report thì ghi cả thông điệp và bước lỗi (D-281).
    @staticmethod
    def _fail(conn, file_id: int, reason: str, report: ErrorReport | None = None) -> None:
        conn.execute("UPDATE ingest_file SET status = 'failed', error_kind = 'permanent', fail_reason = %s, "
                     "error = coalesce(%s, error), error_stage = coalesce(%s, error_stage), next_attempt_at = NULL "
                     "WHERE file_id = %s",
                     (reason, report.summary() if report else None, report.stage if report else None, file_id))
