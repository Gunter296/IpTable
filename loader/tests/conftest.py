"""Fixture dùng chung: DB test (schema tạm trong ITABLE_TEST_DSN) và đường dẫn tài liệu."""
from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "db" / "migrations"
SECTIONS_JSON = ROOT / "config" / "sections.v1.json"


# Skip test đánh dấu `db` khi không có ITABLE_TEST_DSN.
def pytest_collection_modifyitems(config, items):
    if os.environ.get("ITABLE_TEST_DSN"):
        return
    skip = pytest.mark.skip(reason="thiếu ITABLE_TEST_DSN (không có PostgreSQL test)")
    for item in items:
        if "db" in item.keywords:
            item.add_marker(skip)


@pytest.fixture
def db():
    """Database trỏ vào schema tạm, đã migrate; xoá schema khi xong."""
    import psycopg

    from itable_loader.db import Database

    dsn = os.environ["ITABLE_TEST_DSN"]
    schema = "t_" + uuid.uuid4().hex[:10]
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")
    database = Database(dsn, search_path=schema)
    database.migrate(MIGRATIONS)
    yield database
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"DROP SCHEMA {schema} CASCADE")


@pytest.fixture
def empty_db():
    """Database trỏ vào schema tạm CHƯA migrate."""
    import psycopg

    from itable_loader.db import Database

    dsn = os.environ["ITABLE_TEST_DSN"]
    schema = "t_" + uuid.uuid4().hex[:10]
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")
    yield Database(dsn, search_path=schema)
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"DROP SCHEMA {schema} CASCADE")


# Skip test `samples` khi thiếu dữ liệu thật (data/result 1111 hoặc ITABLE_SAMPLES).
def samples_dir() -> Path | None:
    p = Path(os.environ.get("ITABLE_SAMPLES", ROOT / "data" / "result 1111"))
    return p if p.is_dir() and any(p.glob("*.txt")) else None


def pytest_runtest_setup(item):
    if "samples" in item.keywords and samples_dir() is None:
        pytest.skip("thiếu data/result 1111 (dữ liệu thật) - xem claude/real-data-todo.md")
