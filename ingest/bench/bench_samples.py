"""Đo hiệu năng nạp N snapshot với 1/2/4 load worker (spec mục 10) trên fixture sinh tự động.

Dùng: ITABLE_TEST_DSN=... python bench_samples.py --count 74 --workers 1,2,4 --engine fake|real --extra-rules 0
Không ghi gì vào kho mã: fixture và schema DB tạm bị xoá khi xong.
"""
from __future__ import annotations

import argparse
import multiprocessing as mp
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in (HERE, ROOT / "ingest", ROOT / "ingest" / "tests", ROOT / "loader", ROOT / "loader" / "tests", ROOT / "parser"):
    sys.path.insert(0, str(p))

import psycopg  # noqa: E402

from bench_child import child_main  # noqa: E402
from itable_ingest.batches import BatchService  # noqa: E402
from itable_ingest.closer import BatchCloser  # noqa: E402
from itable_ingest.procs import WorkerSpec, engine_dsn  # noqa: E402
from itable_loader.db import Database  # noqa: E402
from txt import MINI, MINI_IP, MINI_TIME  # noqa: E402

MIGRATIONS = ROOT / "db" / "migrations"
EVAL_WORKERS = 2


# Sinh `count` snapshot (IP khác nhau, giờ thu thập khác nhau) với `extra_rules` dòng iptables thêm mỗi file.
def generate_folder(folder: Path, count: int, extra_rules: int) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    base = MINI.read_text(encoding="utf-8")
    extra = "".join(f"[0:0] -A INPUT -s 10.9.{i // 250}.{i % 250 + 1}/32 -p tcp -m tcp --dport {1000 + i % 60000} -j ACCEPT\n"
                    for i in range(extra_rules))
    for i in range(count):
        ip = f"10.0.{i // 250}.{i % 250 + 1}"
        text = base.replace(MINI_IP, ip).replace(MINI_TIME, f"2026-11-11T02:10:{i % 60:02d}Z")
        text = text.replace("[2:100] -A INPUT -j DROP\n", extra + "[2:100] -A INPUT -j DROP\n")
        (folder / f"{ip}.txt").write_text(text, encoding="utf-8")
    return folder


# Binary Engine: --engine-bin / ITABLE_ENGINE_BIN, hoặc `go build` vào thư mục tạm.
def resolve_engine_bin(work_dir: Path, given: str | None) -> str:
    path = given or os.environ.get("ITABLE_ENGINE_BIN")
    if path and Path(path).is_file():
        return path
    go = shutil.which("go") or "/usr/local/go/bin/go"
    out = work_dir / "itable-engine"
    done = subprocess.run([go, "build", "-o", str(out), "./cmd/itable-engine"], cwd=ROOT / "engine", capture_output=True,
                          text=True, env={**os.environ, "GOTOOLCHAIN": "local"})
    if done.returncode != 0:
        raise RuntimeError(f"go build lỗi: {done.stderr}")
    return str(out)


# Tạo schema tạm đã migrate; trả (Database, dsn, schema).
def make_db(dsn: str) -> tuple[Database, str]:
    schema = "b_" + uuid.uuid4().hex[:10]
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")
    db = Database(dsn, search_path=schema)
    db.migrate(MIGRATIONS)
    return db, schema


# Nhập cấu hình chính sách mặc định bằng binary Engine (cần cho Engine thật).
def import_policy(engine_bin: str, dsn: str) -> None:
    done = subprocess.run([engine_bin, "config", "import", "--file", str(ROOT / "config" / "policy.v1.yaml")], capture_output=True,
                          text=True, env={**os.environ, "ITABLE_DSN": dsn, "ITABLE_SCHEMAS": str(ROOT / "schemas")})
    if done.returncode != 0:
        raise RuntimeError(done.stderr)


# Chạy một pha: `n` tiến trình con cùng loại tới hết việc; trả (thời gian tường, danh sách thống kê).
def run_phase(kind: str, n: int, cfg: dict) -> tuple[float, list[dict]]:
    ctx = mp.get_context("spawn")
    out = ctx.Queue()
    procs = [ctx.Process(target=child_main, args=(kind, f"{kind}-{i}", cfg, out)) for i in range(n)]
    t = time.perf_counter()
    [p.start() for p in procs]
    stats = [out.get() for _ in procs]
    wall = time.perf_counter() - t
    [p.join() for p in procs]
    return wall, stats


# Một cấu hình `n_load` load worker trên DB sạch; trả một dòng số đo.
def run_one(dsn: str, folder: Path, count: int, n_load: int, engine: str, engine_bin: str | None) -> dict:
    db, schema = make_db(dsn)
    try:
        spec = WorkerSpec(dsn, schema, 30.0, engine_bin or "")
        cfg = {"dsn": dsn, "schema": schema, "engine": engine, "engine_bin": engine_bin,
               "engine_dsn": engine_dsn(spec), "schemas": str(ROOT / "schemas")}
        if engine == "real":
            import_policy(engine_bin, cfg["engine_dsn"])
        t = time.perf_counter()
        BatchService(db).submit(folder, count, "local", str(folder))
        submit_s = time.perf_counter() - t
        load_wall, load = run_phase("load", n_load, cfg)
        eval_wall, ev = run_phase("eval", EVAL_WORKERS, cfg)
        batch = BatchCloser(db).try_close(next(iter(_one(db, "SELECT batch_id FROM ingest_batch"))))
        return _row(db, count, n_load, submit_s, load_wall, eval_wall, load, ev, batch)
    finally:
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(f"DROP SCHEMA {schema} CASCADE")


# Một cột/ hàng truy vấn nhanh.
def _one(db: Database, sql: str) -> list:
    with db.tx() as conn:
        return [r[0] for r in conn.execute(sql).fetchall()]


# Gộp thống kê các tiến trình con thành một dòng kết quả.
def _row(db, count, n_load, submit_s, load_wall, eval_wall, load, ev, closed) -> dict:
    s = lambda rows, k: round(sum(r.get(k, 0.0) for r in rows), 3)
    return {"files": count, "load_workers": n_load, "eval_workers": EVAL_WORKERS, "submit_s": round(submit_s, 3),
            "parse_s": s(load, "parse_s"), "db_write_s": s(load, "db_write_s"), "commit_s": s(load, "commit_s"),
            "engine_s": s(ev, "engine_s"), "load_wall_s": round(load_wall, 3), "eval_wall_s": round(eval_wall, 3),
            "peak_rss_mb_load": max(r["peak_rss_mb"] for r in load), "peak_rss_mb_eval": max(r["peak_rss_mb"] for r in ev),
            "peak_rss_mb_engine": max(r["child_rss_mb"] for r in ev),
            "loaded": _one(db, "SELECT count(*) FROM ingest_file WHERE status = 'loaded'")[0],
            "load_errors": int(s(load, "errors")),
            "batch_status": _one(db, "SELECT status FROM ingest_batch")[0] if closed else "not_closed"}


# Chạy ma trận số load worker; fixture sinh vào `work_dir`.
def run_matrix(count: int, workers: list[int], engine: str, extra_rules: int, work_dir: Path, engine_bin: str | None = None,
               folder: Path | None = None) -> list[dict]:
    dsn = os.environ.get("ITABLE_BENCH_DSN") or os.environ["ITABLE_TEST_DSN"]
    folder = Path(folder) if folder else generate_folder(Path(work_dir) / "fixture", count, extra_rules)
    count = len(list(folder.glob("*.txt")))
    binary = resolve_engine_bin(Path(work_dir), engine_bin) if engine == "real" else None
    size_kb = round(sum(f.stat().st_size for f in folder.iterdir()) / count / 1024, 1)
    rows = [run_one(dsn, folder, count, n, engine, binary) for n in workers]
    for r in rows:
        r.update(engine=engine, extra_rules=extra_rules, avg_file_kb=size_kb)
    return rows


# Ngoại suy tuyến tính tới `target` server (một đợt, giả định thông lượng giữ nguyên) theo giờ.
def extrapolate(files: int, load_wall_s: float, eval_wall_s: float, target: int = 20000) -> dict:
    per_file = (load_wall_s + eval_wall_s) / files
    return {"per_file_s": per_file, "hours": per_file * target / 3600}


# Bảng Markdown tóm tắt.
def to_markdown(rows: list[dict]) -> str:
    head = ("| load workers | engine | KB/file | submit s | parse s | db write s | commit s | engine s | load wall s | eval wall s | "
            "RSS load MB | RSS eval MB | RSS engine MB | loaded/files | 20k server (giờ) |\n" + "|" + "---|" * 15 + "\n")
    body = ""
    for r in rows:
        est = extrapolate(r["files"], r["load_wall_s"], r["eval_wall_s"])
        body += (f"| {r['load_workers']} | {r['engine']} | {r['avg_file_kb']} | {r['submit_s']} | {r['parse_s']} | {r['db_write_s']} | "
                 f"{r['commit_s']} | {r['engine_s']} | {r['load_wall_s']} | {r['eval_wall_s']} | {r['peak_rss_mb_load']} | "
                 f"{r['peak_rss_mb_eval']} | {r['peak_rss_mb_engine']} | {r['loaded']}/{r['files']} {r['batch_status']} | {est['hours']:.2f} |\n")
    return head + body


# Điểm vào dòng lệnh.
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=74)
    ap.add_argument("--workers", default="1,2,4")
    ap.add_argument("--engine", choices=["fake", "real"], default="fake")
    ap.add_argument("--extra-rules", type=int, default=0)
    ap.add_argument("--engine-bin")
    ap.add_argument("--folder", type=Path, help="thư mục snapshot có sẵn (vd dữ liệu thật) thay cho fixture sinh")
    args = ap.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="itable-bench-") as tmp:
        rows = run_matrix(args.count, [int(x) for x in args.workers.split(",")], args.engine, args.extra_rules, Path(tmp), args.engine_bin, args.folder)
    print(to_markdown(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
