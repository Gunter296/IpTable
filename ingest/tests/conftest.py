"""Fixture dùng chung: DB test (schema tạm trong ITABLE_TEST_DSN) và thư mục snapshot tổng hợp."""
from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "db" / "migrations"


# Skip test đánh dấu `db` khi không có ITABLE_TEST_DSN.
def pytest_collection_modifyitems(config, items):
    if os.environ.get("ITABLE_TEST_DSN"):
        return
    skip = pytest.mark.skip(reason="thiếu ITABLE_TEST_DSN (không có PostgreSQL test)")
    for item in items:
        if "db" in item.keywords:
            item.add_marker(skip)


# Tạo Database trỏ vào một schema tạm; `migrate=True` chạy migration.
def _make_db(migrate: bool):
    import psycopg

    from itable_loader.db import Database

    dsn = os.environ["ITABLE_TEST_DSN"]
    schema = "t_" + uuid.uuid4().hex[:10]
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")
    database = Database(dsn, search_path=schema)
    if migrate:
        database.migrate(MIGRATIONS)
    return database, dsn, schema


@pytest.fixture
def db():
    """Database trỏ vào schema tạm, đã migrate; xoá schema khi xong."""
    import psycopg

    database, dsn, schema = _make_db(True)
    yield database
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"DROP SCHEMA {schema} CASCADE")


@pytest.fixture
def empty_db():
    """Database trỏ vào schema tạm CHƯA migrate."""
    import psycopg

    database, dsn, schema = _make_db(False)
    yield database
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"DROP SCHEMA {schema} CASCADE")


# Truy vấn nhanh trả danh sách dòng (dùng trong test).
def q(db, sql: str, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()
