"""Truy vấn SQL dùng chung (lớp repository): mỗi hàm nhận một connection đang trong transaction."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Iterable, Sequence

import psycopg
from psycopg.types.json import Jsonb


# Chuẩn hoá giá trị Python cho COPY text: dict/list-of-dict -> chuỗi JSON.
def _copy_value(v: Any) -> Any:
    if isinstance(v, (dict,)) or (isinstance(v, list) and v and isinstance(v[0], (dict, list))):
        return json.dumps(v, ensure_ascii=False, default=str)
    return v


# Ghi hàng loạt bằng COPY; trả số dòng.
def bulk_copy(conn: psycopg.Connection, table: str, columns: Sequence[str], rows: Iterable[Sequence[Any]]) -> int:
    cols = ", ".join(f'"{c}"' for c in columns)
    n = 0
    with conn.cursor() as cur, cur.copy(f"COPY {table} ({cols}) FROM STDIN") as cp:
        for row in rows:
            cp.write_row([_copy_value(v) for v in row])
            n += 1
    return n


class Repo:
    """Các truy vấn theo bảng; không giữ trạng thái."""

    # Tạo đợt nếu chưa có (cộng dồn số đếm ở importer).
    @staticmethod
    def ensure_batch(conn: psycopg.Connection, batch_id: str, source_kind: str = "local") -> None:
        conn.execute("INSERT INTO ingest_batch(batch_id, source_kind, status, started_at) VALUES (%s, %s, 'completed', now()) "
                     "ON CONFLICT DO NOTHING", (batch_id, source_kind))

    # True khi `file_sha256` đã nạp (loaded/collection_failed).
    @staticmethod
    def sha_loaded(conn: psycopg.Connection, sha: str) -> bool:
        row = conn.execute("SELECT 1 FROM ingest_file WHERE file_sha256 = %s AND status IN ('loaded','collection_failed') LIMIT 1",
                           (sha,)).fetchone()
        return row is not None

    # Upsert server theo IP, không đổi `status`; null không ghi đè giá trị đã có. Trả server_id.
    @staticmethod
    def upsert_server(conn: psycopg.Connection, meta) -> int:
        row = conn.execute(
            "INSERT INTO server(ip, dcim_name, manager, os_name, os_version, kernel_release, arch) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (ip) DO UPDATE SET "
            "dcim_name = COALESCE(EXCLUDED.dcim_name, server.dcim_name), manager = COALESCE(EXCLUDED.manager, server.manager), "
            "os_name = COALESCE(EXCLUDED.os_name, server.os_name), os_version = COALESCE(EXCLUDED.os_version, server.os_version), "
            "kernel_release = COALESCE(EXCLUDED.kernel_release, server.kernel_release), arch = COALESCE(EXCLUDED.arch, server.arch) "
            "RETURNING server_id",
            (meta.server_ip, meta.dcim_name, meta.manager, meta.os_name, meta.os_version, meta.kernel_release, meta.arch)).fetchone()
        return row[0]

    # `collected_at` mới nhất của snapshot `ok` của server (snapshot collection_failed không tính).
    @staticmethod
    def latest_collected(conn: psycopg.Connection, server_id: int) -> datetime | None:
        return conn.execute("SELECT max(collected_at) FROM snapshot WHERE server_id = %s AND status = 'ok'",
                            (server_id,)).fetchone()[0]

    # Ghi một dòng snapshot, trả snapshot_id.
    @staticmethod
    def insert_snapshot(conn: psycopg.Connection, server_id: int, doc, collected_at: datetime, status: str,
                        batch_id: str, capture_quality: str | None) -> int:
        return conn.execute(
            "INSERT INTO snapshot(server_id, collected_at, status, error, capture_quality, file_sha256, file_complete, batch_id) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING snapshot_id",
            (server_id, collected_at, status, doc.meta.error, capture_quality, doc.meta.file_sha256,
             doc.meta.file_complete, batch_id)).fetchone()[0]

    # Ghi dòng `ingest_file` (đúng một dòng mỗi file); có `file_id` (Ingestion, D-237) thì cập nhật dòng đã xếp hàng.
    @staticmethod
    def insert_ingest_file(conn: psycopg.Connection, batch_id: str, file_name: str, doc, status: str,
                           collected_at: datetime | None, snapshot_id: int | None = None, error: str | None = None,
                           error_kind: str | None = None, file_id: int | None = None) -> int:
        args = (doc.meta.file_sha256, doc.meta.server_ip or None, collected_at, doc.meta.dcim_name, status,
                snapshot_id, error, error_kind)
        if file_id is not None:
            conn.execute("UPDATE ingest_file SET file_sha256 = %s, server_ip = %s, collected_at = %s, header_hostname = %s, "
                         "status = %s, snapshot_id = %s, error = %s, error_kind = %s, claimed_at = NULL, claimed_by = NULL "
                         "WHERE file_id = %s", (*args, file_id))
            return file_id
        return conn.execute(
            "INSERT INTO ingest_file(batch_id, file_name, file_sha256, server_ip, collected_at, header_hostname, status, "
            "snapshot_id, error, error_kind) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING file_id",
            (batch_id, file_name, *args)).fetchone()[0]

    # Đưa snapshot vào hàng đợi đánh giá.
    @staticmethod
    def enqueue_eval(conn: psycopg.Connection, server_id: int, snapshot_id: int, batch_id: str | None) -> int:
        return conn.execute("INSERT INTO eval_queue(server_id, snapshot_id, batch_id, config_version_id) VALUES (%s, %s, %s, "
                            "(SELECT config_version_id FROM risk_config_version WHERE status = 'active')) RETURNING queue_id",
                            (server_id, snapshot_id, batch_id)).fetchone()[0]

    # Ghi một ops_event.
    @staticmethod
    def ops_event(conn: psycopg.Connection, kind: str, severity: str = "info", server_id: int | None = None,
                  snapshot_id: int | None = None, batch_id: str | None = None, payload: dict | None = None,
                  created_at: datetime | None = None) -> None:
        conn.execute("INSERT INTO ops_event(kind, severity, server_id, snapshot_id, batch_id, payload, created_at) "
                     "VALUES (%s, %s, %s, %s, %s, %s, COALESCE(%s, now()))",
                     (kind, severity, server_id, snapshot_id, batch_id, Jsonb(payload or {}), created_at))

    # Đồng bộ bảng `section_def` từ registry section (bản sao của config/sections.v1.json, D-014).
    @staticmethod
    def sync_section_defs(conn: psycopg.Connection, registry) -> None:
        for d in registry.defs:
            conn.execute("INSERT INTO section_def(section_code, title_prefix, format, tier, target, natural_key, hash_ignore) "
                         "VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (section_code) DO UPDATE SET title_prefix = EXCLUDED.title_prefix, "
                         "format = EXCLUDED.format, tier = EXCLUDED.tier, target = EXCLUDED.target, "
                         "natural_key = EXCLUDED.natural_key, hash_ignore = EXCLUDED.hash_ignore",
                         (d.code, d.title, d.format, d.tier, d.target, d.natural_key, Jsonb(d.hash_ignore)))
