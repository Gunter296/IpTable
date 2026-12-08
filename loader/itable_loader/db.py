"""Kết nối PostgreSQL, transaction và chạy migration (D-057: DDL ở db/migrations)."""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import psycopg


class Database:
    """Điểm truy cập DB duy nhất của Loader: mỗi `tx()` là một transaction."""

    def __init__(self, dsn: str, search_path: str | None = None) -> None:
        self.dsn = dsn
        self.search_path = search_path

    # Mở kết nối mới (autocommit tắt); search_path chỉ đặt khi test dùng schema tạm.
    def connect(self) -> psycopg.Connection:
        opts = f"-c search_path={self.search_path}" if self.search_path else None
        return psycopg.connect(self.dsn, options=opts, client_encoding="utf8")

    # Transaction: commit khi thoát bình thường, rollback khi có lỗi.
    @contextmanager
    def tx(self) -> Iterator[psycopg.Connection]:
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    # Chạy các file *.sql chưa chạy theo thứ tự tên; trả danh sách file vừa chạy.
    def migrate(self, directory: Path) -> list[str]:
        applied: list[str] = []
        with self.tx() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS schema_migration "
                         "(name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
            done = {r[0] for r in conn.execute("SELECT name FROM schema_migration")}
            for path in sorted(Path(directory).glob("*.sql")):
                if path.name in done:
                    continue
                conn.execute(path.read_text(encoding="utf-8"))
                conn.execute("INSERT INTO schema_migration(name) VALUES (%s)", (path.name,))
                applied.append(path.name)
        return applied
