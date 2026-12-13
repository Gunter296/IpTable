"""Task 3: kiểm tra file, server, đến trễ, COLLECTION_FAILED, cảnh báo parser."""
from __future__ import annotations

import pytest

from docs import make_doc, warn
from itable_loader.ingest import SnapshotIngestor

pytestmark = pytest.mark.db


def q(db, sql, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()


def count(db, table, where="true"):
    return q(db, f"SELECT count(*) FROM {table} WHERE {where}")[0][0]


def test_duplicate_sha_skipped(db):
    ing = SnapshotIngestor(db)
    d = make_doc()
    assert ing.ingest(d, "b1", "a.txt").status == "loaded"
    r = ing.ingest(d, "b1", "a.txt")
    assert (r.status, r.snapshot_id) == ("skipped_duplicate", None)
    assert count(db, "ingest_file") == 2 and count(db, "snapshot") == 1


def test_older_rejected_stale(db):
    ing = SnapshotIngestor(db)
    ing.ingest(make_doc(collected="2026-11-11T05:00:00Z"), "b1", "new.txt")
    r = ing.ingest(make_doc(collected="2026-11-11T01:00:00Z"), "b1", "old.txt")
    assert r.status == "rejected_stale"
    assert count(db, "snapshot") == 1
    assert count(db, "ops_event", "kind = 'file_rejected_stale'") == 1
    assert count(db, "ingest_file", "status = 'rejected_stale'") == 1


def test_same_time_other_sha_rejected(db):
    ing = SnapshotIngestor(db)
    ing.ingest(make_doc(file_sha="a" * 64), "b1", "a.txt")
    r = ing.ingest(make_doc(file_sha="b" * 64), "b1", "b.txt")
    assert r.status == "rejected_stale"           # không phải skipped_duplicate


def test_collection_failed_snapshot_no_manifest(db):
    r = SnapshotIngestor(db).ingest(make_doc(status="COLLECTION_FAILED", collected=None), "b1", "f.txt")
    assert (r.status, r.snapshot_id is not None) == ("collection_failed", True)
    row = q(db, "SELECT status, manifest_id FROM snapshot")[0]
    assert row == ("collection_failed", None)
    assert count(db, "snapshot_manifest") == 0 and count(db, "manifest_section") == 0
    assert count(db, "ingest_file", "status = 'collection_failed'") == 1
    assert count(db, "eval_queue", "status = 'pending'") == 1


def test_failed_then_ok_not_stale(db):
    ing = SnapshotIngestor(db)
    ing.ingest(make_doc(status="COLLECTION_FAILED", collected=None), "b1", "f.txt")
    assert ing.ingest(make_doc(collected="2026-01-01T00:00:00Z"), "b2", "ok.txt").status == "loaded"


def test_server_upsert_keeps_retired(db):
    ing = SnapshotIngestor(db)
    ing.ingest(make_doc(collected="2026-11-11T01:00:00Z"), "b1", "a.txt")
    with db.tx() as c:
        c.execute("UPDATE server SET status = 'retired', retired_at = now(), retired_by = 'x'")
    ing.ingest(make_doc(collected="2026-11-11T02:00:00Z"), "b2", "b.txt")
    assert q(db, "SELECT status FROM server") == [("retired",)]


def test_enqueues_eval(db):
    r = SnapshotIngestor(db).ingest(make_doc(), "b1", "a.txt")
    rows = q(db, "SELECT status, snapshot_id, batch_id FROM eval_queue")
    assert rows == [("pending", r.snapshot_id, "b1")]
    assert count(db, "ingest_file", "status = 'loaded'") == 1


def test_parser_warnings_to_ops_event(db):
    ws = [warn("listen_process_missing", "LISTEN_PROCESS_PATH", "thiếu"), warn("os_from_header", "OS_RELEASE"),
          warn("timezone_assumed_utc", "LAST_LOGINS", "d")]
    r = SnapshotIngestor(db).ingest(make_doc(warnings=ws), "b1", "a.txt")
    assert r.status == "loaded", r.error
    rows = q(db, "SELECT kind, severity, snapshot_id, payload->>'section_code', server_id IS NOT NULL FROM ops_event ORDER BY kind")
    assert rows == [("listen_process_missing", "warning", r.snapshot_id, "LISTEN_PROCESS_PATH", True),
                    ("os_from_header", "warning", r.snapshot_id, "OS_RELEASE", True),
                    ("timezone_assumed_utc", "warning", r.snapshot_id, "LAST_LOGINS", True)]
    assert q(db, "SELECT payload->>'detail' FROM ops_event WHERE kind = 'listen_process_missing'") == [("thiếu",)]


def test_os_from_header_stored(db):
    SnapshotIngestor(db).ingest(make_doc(os_name="CentOS release 6.6"), "b1", "a.txt")
    assert q(db, "SELECT os_name, os_version, kernel_release, arch FROM server") == [("CentOS release 6.6", "7 (Core)", "3.10", "x86_64")]
