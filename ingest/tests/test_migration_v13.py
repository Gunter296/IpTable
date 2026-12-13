"""Task 1: các bảng/cột Ingestion đã có trong migration (schema v1.4 gộp v1.3, D-219)."""
from __future__ import annotations

import psycopg
import pytest

from conftest import q

pytestmark = pytest.mark.db


def test_v13_tables_exist(db):
    names = {r[0] for r in q(db, "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()")}
    assert {"ingest_batch", "ingest_file", "eval_queue", "batch_server_summary", "batch_open_finding",
            "batch_open_edge", "ops_setting", "ops_event"} <= names
    cols = {r[0] for r in q(db, "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() "
                                "AND table_name = 'ingest_file'")}
    assert {"attempts", "next_attempt_at", "claimed_at", "claimed_by", "error_kind", "fail_reason", "source_path",
            "header_hostname"} <= cols


def test_ingest_file_status_check(db):
    with db.tx() as c:
        c.execute("INSERT INTO ingest_batch(batch_id, status) VALUES ('b', 'processing')")
        for st in ("queued", "processing"):
            c.execute("INSERT INTO ingest_file(batch_id, file_name, status) VALUES ('b', 'f', %s)", (st,))
    with pytest.raises(psycopg.errors.CheckViolation):
        with db.tx() as c:
            c.execute("INSERT INTO ingest_file(batch_id, file_name, status) VALUES ('b', 'f', 'bogus')")


def test_ops_event_accepts_new_kinds(db):
    with db.tx() as c:
        for kind in ("worker_crashed", "ingest_restarted", "circuit_open", "batch_completed"):
            c.execute("INSERT INTO ops_event(kind, severity) VALUES (%s, 'info')", (kind,))
    assert q(db, "SELECT count(*) FROM ops_event") == [(4,)]
