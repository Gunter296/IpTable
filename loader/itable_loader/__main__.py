"""CLI `itable-loader` (spec Loader mục 8): import, worker, reeval, requeue-failed, assets, maintenance, migrate."""
from __future__ import annotations

import argparse
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from .db import Database
from .engine_runner import SubprocessEngine
from .errorlog import configure_logging
from .importer import FolderImporter
from .parser_bridge import DEFAULT_SECTIONS, load_registry
from .queue_ops import reeval, requeue_failed
from .worker import EvalWorker

MIGRATIONS = Path(__file__).resolve().parents[2] / "db" / "migrations"


# Bộ phân tích tham số dòng lệnh.
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="itable-loader")
    ap.add_argument("--dsn", default=os.environ.get("ITABLE_DSN"))
    ap.add_argument("--engine", default=os.environ.get("ITABLE_ENGINE", "itable-engine"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("import")
    p.add_argument("folder", type=Path)
    p.add_argument("--batch-id")
    p.add_argument("--eval", choices=["inline", "queue"], default="inline", dest="eval_mode")
    w = sub.add_parser("worker")
    w.add_argument("--concurrency", type=int, default=1)
    w.add_argument("--once", action="store_true", help="xử lý hết việc rồi thoát")
    r = sub.add_parser("reeval")
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--all", action="store_true")
    g.add_argument("--server")
    sub.add_parser("requeue-failed")
    a = sub.add_parser("assets")
    a.add_argument("action", choices=["load"])
    a.add_argument("path", type=Path)
    m = sub.add_parser("maintenance")
    m.add_argument("--as-of", type=datetime.fromisoformat)
    sub.add_parser("migrate")
    return ap


# Lệnh `import`: nạp folder, in dòng tổng kết.
def _cmd_import(args, db: Database) -> int:
    from itable_parser.assembler import SnapshotAssembler
    assembler = SnapshotAssembler(load_registry(DEFAULT_SECTIONS))
    worker = EvalWorker(db, SubprocessEngine(db.dsn, args.engine)) if args.eval_mode == "inline" else None
    summary = FolderImporter(db, assembler, worker).run(args.folder, args.batch_id, args.eval_mode)
    print(summary.line())
    return 1 if summary.failed else 0


# Lệnh `worker`: vòng lặp xử lý eval_queue (một luồng mỗi concurrency).
def _cmd_worker(args, db: Database) -> int:
    # Vòng lặp của một luồng worker.
    def loop() -> None:
        w = EvalWorker(db, SubprocessEngine(db.dsn, args.engine))
        while True:
            if not w.run_once():
                if args.once:
                    return
                time.sleep(2)

    threads = [threading.Thread(target=loop) for _ in range(max(1, args.concurrency))]
    [t.start() for t in threads]
    [t.join() for t in threads]
    return 0


# Lệnh `assets load` và `maintenance` (Task 10).
def _cmd_maintenance(args, db: Database) -> int:
    from .maintenance import load_assets, run_maintenance
    if args.cmd == "assets":
        print(f"assets loaded={load_assets(db, args.path)}")
        return 0
    report = run_maintenance(db, args.as_of or datetime.now(timezone.utc))
    print(report.line())
    return 0


# Điểm vào CLI; `db` cho phép test truyền Database có sẵn.
def main(argv: list[str] | None = None, db: Database | None = None) -> int:
    args = build_parser().parse_args(argv)
    if argv is None:  # chạy thật từ dòng lệnh: log JSON ra stderr (D-281); test giữ logging của pytest
        configure_logging("itable-loader", args.cmd)
    db = db or Database(args.dsn or "")
    if args.cmd == "migrate":
        print("applied=" + ",".join(db.migrate(MIGRATIONS)))
        return 0
    if args.cmd == "import":
        return _cmd_import(args, db)
    if args.cmd == "worker":
        return _cmd_worker(args, db)
    if args.cmd == "reeval":
        print(f"enqueued={reeval(db, args.server)}")
        return 0
    if args.cmd == "requeue-failed":
        print(f"requeued={requeue_failed(db)}")
        return 0
    return _cmd_maintenance(args, db)


if __name__ == "__main__":
    raise SystemExit(main())
