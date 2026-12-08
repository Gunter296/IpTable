"""Task 11: nạp cả folder (corpus). Corpus tự dựng 73+1 file; folder thật chỉ chạy khi có `data/result 1111`."""
from __future__ import annotations

import pytest

from conftest import ROOT, samples_dir
from fake_engine import FakeEngine
from itable_loader.importer import FolderImporter
from itable_loader.parser_bridge import load_registry
from itable_loader.worker import EvalWorker
from itable_parser.assembler import SnapshotAssembler
from txt import write_failed, write_snapshot

pytestmark = pytest.mark.db
REAL_FIXTURES = ROOT / "parser" / "tests" / "fixtures" / "real"


def q(db, sql, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()


def importer(db):
    return FolderImporter(db, SnapshotAssembler(load_registry()), EvalWorker(db, FakeEngine(db)))


def row_counts(db) -> dict[str, int]:
    tables = [r[0] for r in q(db, "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() "
                                  "AND table_type = 'BASE TABLE' ORDER BY 1")]
    counts = {t: q(db, f"SELECT count(*) FROM {t}")[0][0] for t in tables}
    return {t: n for t, n in counts.items() if n}


def check_corpus(db, folder, loaded, failed):
    imp = importer(db)
    s = imp.run(folder, None, "inline")
    assert (s.loaded, s.collection_failed, s.failed) == (loaded, failed, 0)
    servers = q(db, "SELECT count(*) FROM server")[0][0]
    assert q(db, "SELECT count(DISTINCT server_id) FROM engine_run") == [(servers,)]      # mỗi server có engine_run
    before = row_counts(db)
    s2 = imp.run(folder, None, "inline")
    assert (s2.duplicate, s2.loaded, s2.collection_failed) == (loaded + failed, 0, 0)
    after = row_counts(db)
    for t in ("ingest_file",):
        after[t] -= loaded + failed
    after.pop("ops_event", None); before.pop("ops_event", None)
    assert after == {k: v for k, v in before.items()}
    return before


def test_generated_corpus_73_plus_1(db, tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    for i in range(73):
        write_snapshot(d, f"10.0.{i // 250}.{i % 250 + 1}", f"2026-11-11T02:{i // 60:02d}:{i % 60:02d}Z", extra_rules=i % 7)
    write_failed(d, "10.0.9.9")
    counts = check_corpus(db, d, 73, 1)
    # Số dòng đo được sau lần nạp đầu trên corpus tự dựng (mini_snapshot + 0..6 rule thêm; KHÔNG phải dữ liệu thật):
    # capture_check 73, engine_run 74, eval_queue 74, finding 1, finding_state 1, fw_chain 292, fw_rule 651,
    # fw_rule_activity 651, host_kv 292, manifest_section 5256, net_interface 146, process_seen 146, section_def 78,
    # section_version 146, server 74, snapshot 74, snapshot_manifest 73, ingest_file 74.
    print(counts)
    assert counts["server"] == 74 and counts["snapshot"] == 74


@pytest.mark.skipif(not REAL_FIXTURES.is_dir(), reason="fixture thật của parser (gitignored) không có")
def test_real_parser_fixtures_load(db):
    s = importer(db).run(REAL_FIXTURES, "real", "inline")
    assert s.failed == 0 and s.loaded == 3
    assert q(db, "SELECT count(*) FROM listen_seen")[0][0] > 0 and q(db, "SELECT count(*) FROM local_user")[0][0] > 0


@pytest.mark.samples
def test_import_sample_folder(db):
    folder = samples_dir()
    counts = check_corpus(db, folder, 73, 1)
    print(counts)   # ghi số dòng từng bảng vào claude/real-data-todo.md khi có dữ liệu thật
