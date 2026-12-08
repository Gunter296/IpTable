"""D-237: `ingest_in` cập nhật dòng ingest_file đã xếp hàng, cùng transaction của người gọi."""
from __future__ import annotations

import pytest

from docs import make_doc
from itable_loader.ingest import SnapshotIngestor

pytestmark = pytest.mark.db


def q(db, sql, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()


def test_ingest_in_updates_queued_row(db):
    with db.tx() as c:
        c.execute("INSERT INTO ingest_batch(batch_id, status) VALUES ('b', 'processing')")
        fid = c.execute("INSERT INTO ingest_file(batch_id, file_name, status) VALUES ('b', 'f.txt', 'processing') "
                        "RETURNING file_id").fetchone()[0]
    with db.tx() as c:
        r = SnapshotIngestor(db).ingest_in(c, make_doc(), "b", "f.txt", fid)
    assert r.status == "loaded"
    assert q(db, "SELECT count(*), min(status), min(snapshot_id) IS NOT NULL FROM ingest_file") == [(1, "loaded", True)]


def test_ingest_in_error_rolls_back_with_caller_tx(db, monkeypatch):
    with db.tx() as c:
        c.execute("INSERT INTO ingest_batch(batch_id, status) VALUES ('b', 'processing')")
        fid = c.execute("INSERT INTO ingest_file(batch_id, file_name, status) VALUES ('b', 'f.txt', 'processing') "
                        "RETURNING file_id").fetchone()[0]
    ing = SnapshotIngestor(db)
    monkeypatch.setattr(ing, "_write_aux", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        with db.tx() as c:
            ing.ingest_in(c, make_doc(), "b", "f.txt", fid)
    assert q(db, "SELECT count(*) FROM snapshot") == [(0,)]
    assert q(db, "SELECT status FROM ingest_file") == [("processing",)]
