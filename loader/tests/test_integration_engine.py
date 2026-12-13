"""M5 tích hợp: Loader + binary `itable-engine` thật (SubprocessEngine) nạp corpus fixture đầu-cuối trên PostgreSQL thật.

Cần ITABLE_TEST_DSN và binary Engine (ITABLE_ENGINE_BIN, hoặc tự build bằng `go build` nếu có Go); thiếu -> skip.
Fixture: testdata/snapshots (4 server giả 10.9.0.11…14), không phải dữ liệu thật.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import quote

import pytest

from conftest import ROOT
from itable_loader.engine_runner import SubprocessEngine
from itable_loader.importer import FolderImporter
from itable_loader.parser_bridge import load_registry
from itable_loader.worker import EvalWorker
from itable_parser.assembler import SnapshotAssembler

pytestmark = pytest.mark.db
SNAPSHOTS = ROOT / "testdata" / "snapshots"
GOLDEN = ROOT / "testdata" / "golden"
SCHEMAS = str(ROOT / "schemas")
IPS = {"web-a": "10.9.0.11", "app-b": "10.9.0.12", "db-c": "10.9.0.13", "gw-d": "10.9.0.14"}


# Đường dẫn binary Engine: ITABLE_ENGINE_BIN, hoặc build vào thư mục tạm bằng `go build` (binary của dự án); None nếu không có.
@pytest.fixture(scope="session")
def engine_bin(tmp_path_factory) -> str:
    env = os.environ.get("ITABLE_ENGINE_BIN")
    if env and Path(env).is_file():
        return env
    go = shutil.which("go") or ("/usr/local/go/bin/go" if Path("/usr/local/go/bin/go").exists() else None)
    if go is None:
        pytest.skip("thiếu binary Engine (ITABLE_ENGINE_BIN) và không có Go để build")
    out = tmp_path_factory.mktemp("bin") / "itable-engine"
    done = subprocess.run([go, "build", "-o", str(out), "./cmd/itable-engine"], cwd=ROOT / "engine",
                          capture_output=True, text=True, env={**os.environ, "GOTOOLCHAIN": "local"})
    if done.returncode != 0:
        pytest.fail(f"go build lỗi: {done.stderr}")
    return str(out)


# DSN dạng URL cho binary Engine (pgx) trỏ vào schema tạm của fixture `db`.
def engine_dsn(db) -> str:
    return f"{db.dsn}{'&' if '?' in db.dsn else '?'}search_path={quote(db.search_path)}"


# Chạy `itable-engine config import` với cấu hình mặc định của dự án.
def import_config(engine_bin: str, dsn: str) -> None:
    done = subprocess.run([engine_bin, "config", "import", "--file", str(ROOT / "config" / "policy.v1.yaml")],
                          capture_output=True, text=True, env={**os.environ, "ITABLE_DSN": dsn, "ITABLE_SCHEMAS": SCHEMAS})
    assert done.returncode == 0, done.stderr


# Sao folder snapshot, dời giờ thu thập sang ngày khác (nội dung rule giữ nguyên -> input_hash không đổi).
def shifted_copy(dst: Path, day: str) -> Path:
    dst.mkdir()
    for f in SNAPSHOTS.glob("*.txt"):
        text = re.sub(r"(===== COLLECTED_AT_UTC =====\n)2026-11-11", rf"\g<1>{day}", f.read_text(encoding="utf-8"))
        (dst / f.name).write_text(text, encoding="utf-8")
    return dst


def q(db, sql, *args):
    with db.tx() as c:
        return c.execute(sql, args).fetchall()


def importer(db, engine_bin) -> FolderImporter:
    engine = SubprocessEngine(engine_dsn(db), binary=engine_bin, schemas=SCHEMAS)
    return FolderImporter(db, SnapshotAssembler(load_registry()), EvalWorker(db, engine))


# Mốc M4/M5: nạp lần 1 -> engine_run + finding + cạnh thật; nạp lần 2 (snapshot mới, cùng nội dung) -> mọi run `reused`.
def test_end_to_end_real_engine(db, engine_bin, tmp_path):
    import_config(engine_bin, engine_dsn(db))
    imp = importer(db, engine_bin)
    s1 = imp.run(SNAPSHOTS, "first", "inline")
    assert (s1.loaded, s1.failed) == (4, 0)
    assert q(db, "SELECT count(*), count(*) FILTER (WHERE reused_from_run_id IS NOT NULL) FROM engine_run WHERE run_kind = 'engine'") == [(4, 0)]
    assert q(db, "SELECT status, count(*) FROM eval_queue GROUP BY 1") == [("done", 4)]
    assert q(db, "SELECT DISTINCT config_version_id FROM engine_run WHERE run_kind = 'engine'") == [(1,)]
    policies = dict(q(db, "SELECT policy_code, count(*) FROM finding GROUP BY 1"))
    # Nhóm policy M8 thêm finding mới; chỉ khẳng định bộ lõi của M5 vẫn có (PUB-MGMT tách theo phần nguồn nên >= 4).
    assert policies["DUPLICATE"] == 1 and policies["NO-FINAL-DROP"] == 3 and policies["PUB-MGMT"] >= 4
    assert q(db, "SELECT count(*) FROM edge")[0][0] == 14
    assert q(db, "SELECT count(*) FROM finding_state WHERE status IN ('new', 'open')")[0][0] == sum(policies.values())
    assert q(db, "SELECT count(*) FROM edge_state WHERE status IN ('new', 'open')")[0][0] == 14
    check_findings_match_golden(db)
    first = q(db, "SELECT count(*) FROM finding")[0][0]

    s2 = imp.run(shifted_copy(tmp_path / "second", "2026-11-12"), "second", "inline")
    assert (s2.loaded, s2.failed) == (4, 0)
    assert q(db, "SELECT count(*) FROM engine_run WHERE run_kind = 'engine' AND reused_from_run_id IS NOT NULL")[0][0] == 4
    assert q(db, "SELECT count(*) FROM finding")[0][0] == first          # run dùng lại không ghi finding mới
    assert q(db, "SELECT count(*) FROM finding_state WHERE status IN ('new', 'open')")[0][0] == sum(policies.values())
    assert q(db, "SELECT count(*) FROM finding_state WHERE status = 'open' AND last_seen > first_seen")[0][0] == sum(policies.values())
    assert q(db, "SELECT count(*) FROM eval_queue WHERE status <> 'done'")[0][0] == 0


# finding_key của mỗi server trong DB == finding_key trong golden JSON (cùng thuật toán, cùng input).
def check_findings_match_golden(db) -> None:
    for host, ip in IPS.items():
        golden = json.loads((GOLDEN / f"{ip}.result.json").read_text(encoding="utf-8"))
        want = sorted(f["finding_key"] for f in golden["findings"])
        got = sorted(r[0] for r in q(db, "SELECT f.finding_key FROM finding f JOIN engine_run r USING (run_id) "
                                         "JOIN server s USING (server_id) WHERE host(s.ip) = %s", ip))
        assert got == want, host
        want_edges = sorted(e["edge_key"] for e in golden["edges"])
        got_edges = sorted(r[0] for r in q(db, "SELECT e.edge_key FROM edge e JOIN engine_run r USING (run_id) "
                                               "JOIN server s USING (server_id) WHERE host(s.ip) = %s", ip))
        assert got_edges == want_edges, host
