"""Task 9: FolderImporter, đợt, server vắng mặt, reeval, requeue-failed, CLI."""
from __future__ import annotations

import pytest

from fake_engine import FakeEngine
from itable_loader.__main__ import main
from itable_loader.importer import FolderImporter
from itable_loader.parser_bridge import load_registry
from itable_loader.queue_ops import reeval
from itable_loader.retired import retire_server
from itable_loader.worker import EvalWorker
from itable_parser.assembler import SnapshotAssembler
from txt import write_failed, write_snapshot

pytestmark = pytest.mark.db
TABLES = ["snapshot", "snapshot_manifest", "section_version", "fw_rule", "fw_chain", "ingest_file", "eval_queue", "net_interface"]


def q(db, sql, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()


def counts(db):
    return {t: q(db, f"SELECT count(*) FROM {t}")[0][0] for t in TABLES}


def importer(db, engine=None):
    return FolderImporter(db, SnapshotAssembler(load_registry()), EvalWorker(db, engine or FakeEngine(db)))


def folder_with(tmp_path, name, ips, hour=2):
    d = tmp_path / name
    d.mkdir()
    for i, ip in enumerate(ips):
        write_snapshot(d, ip, f"2026-11-11T0{hour}:10:{i:02d}Z", extra_rules=i)
    return d


def test_import_summary_and_batch_row(db, tmp_path):
    d = folder_with(tmp_path, "b1", ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
    write_failed(d, "10.0.0.4")
    s = importer(db).run(d, None, "inline")
    assert (s.batch_id, s.files_total, s.loaded, s.collection_failed, s.failed) == ("b1", 4, 3, 1, 0)
    assert q(db, "SELECT files_total, loaded, collection_failed, finished_at IS NOT NULL FROM ingest_batch") == [(4, 3, 1, True)]
    assert q(db, "SELECT count(DISTINCT server_id) FROM engine_run") == [(4,)]        # inline: mọi server đã có run
    assert q(db, "SELECT count(*) FROM section_def")[0][0] > 50


def test_reimport_all_duplicate(db, tmp_path):
    d = folder_with(tmp_path, "b1", ["10.0.0.1", "10.0.0.2"])
    write_failed(d, "10.0.0.4")
    imp = importer(db)
    imp.run(d, None, "inline")
    before = counts(db)
    s2 = imp.run(d, None, "inline")
    assert (s2.duplicate, s2.loaded, s2.files_total) == (3, 0, 3)
    after = counts(db)
    after["ingest_file"] -= 3
    assert after == before
    assert q(db, "SELECT files_total, duplicate FROM ingest_batch") == [(6, 3)]        # cộng dồn trong cùng đợt


def test_unparsable_file_is_failed_and_others_load(db, tmp_path):
    d = folder_with(tmp_path, "b1", ["10.0.0.1"])
    (d / "bad.txt").write_text("không có header\n===== foo =====\n", encoding="utf-8")
    s = importer(db).run(d, None, "queue")
    assert (s.loaded, s.failed) == (1, 1)
    assert q(db, "SELECT status FROM ingest_file WHERE file_name = 'bad.txt'") == [("failed",)]


def test_files_sorted_by_collected_at(db, tmp_path):
    d = tmp_path / "b1"; d.mkdir()
    write_snapshot(d, "10.0.0.1", "2026-11-11T05:00:00Z")
    write_snapshot(d, "10.0.0.2", "2026-11-11T01:00:00Z")
    importer(db).run(d, None, "queue")
    assert q(db, "SELECT host(server_ip) FROM ingest_file ORDER BY file_id") == [("10.0.0.2",), ("10.0.0.1",)]


def test_absent_servers_event(db, tmp_path):
    imp = importer(db)
    imp.run(folder_with(tmp_path, "b1", ["10.0.0.1", "10.0.0.2"], hour=1), None, "queue")
    imp.run(folder_with(tmp_path, "b2", ["10.0.0.1"], hour=3), None, "queue")
    ev = q(db, "SELECT batch_id, payload->'servers' FROM ops_event WHERE kind = 'servers_absent'")
    assert len(ev) == 1 and ev[0][0] == "b2"
    assert [(s["ip"], s["batches_absent"]) for s in ev[0][1]] == [("10.0.0.2", 1)]


def test_first_import_no_absent_event(db, tmp_path):
    importer(db).run(folder_with(tmp_path, "b1", ["10.0.0.1", "10.0.0.2"]), None, "queue")
    assert q(db, "SELECT count(*) FROM ops_event WHERE kind = 'servers_absent'") == [(0,)]


def test_reeval_enqueues_active_only(db, tmp_path):
    imp = importer(db)
    imp.run(folder_with(tmp_path, "b1", ["10.0.0.1", "10.0.0.2"]), None, "inline")
    sid = q(db, "SELECT server_id FROM server WHERE ip = '10.0.0.2'")[0][0]
    retire_server(db, sid, "admin")
    assert reeval(db) == 1
    assert q(db, "SELECT count(*) FROM eval_queue WHERE status = 'pending'") == [(1,)]
    assert reeval(db, "10.0.0.1") == 1 and reeval(db, "10.0.0.2") == 0


def test_enqueue_pins_active_config(db, tmp_path):
    with db.tx() as c:
        c.execute("INSERT INTO risk_config_version(version, status, content, content_sha256) VALUES (1, 'active', '{}', %s)", ("0" * 64,))
    importer(db).run(folder_with(tmp_path, "b1", ["10.0.0.1"]), None, "queue")
    assert q(db, "SELECT config_version_id IS NOT NULL FROM eval_queue") == [(True,)]


def test_cli_summary_line(db, tmp_path, capsys):
    d = folder_with(tmp_path, "b1", ["10.0.0.1", "10.0.0.2"])
    assert main(["import", str(d), "--eval", "queue"], db=db) == 0
    out = capsys.readouterr().out.strip()
    assert out == "batch=b1 files=2 loaded=2 duplicate=0 rejected_stale=0 failed=0 collection_failed=0"
    assert main(["reeval", "--all"], db=db) == 0 and "enqueued=2" in capsys.readouterr().out
    assert main(["requeue-failed"], db=db) == 0 and "requeued=0" in capsys.readouterr().out
