"""CLI `itable-ingest` (spec mục 12): submit, run, status, force-close, requeue-failed, maintenance. Thoát: 0 ok, 1 đầu vào, 2 hệ thống."""
from __future__ import annotations

import argparse
import multiprocessing as mp
import os
import signal
from datetime import datetime, timezone
from pathlib import Path

import psycopg

from itable_loader.db import Database
from itable_loader.errorlog import configure_logging

from .batches import BatchService, SubmitError
from .closer import BatchCloser
from .config import ConfigError, IngestConfig, load_config
from .maintenance import MaintenanceTrigger
from .requeue import FailedRequeuer
from .sources import list_snapshot_files

DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config" / "ingest.v1.yaml"
EXIT_OK, EXIT_INPUT, EXIT_SYSTEM = 0, 1, 2


# Bộ phân tích tham số dòng lệnh (không có lệnh bật/tắt lịch dọn dẹp: việc đó chỉ làm trên Web, D-076).
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="itable-ingest")
    ap.add_argument("--dsn", default=os.environ.get("ITABLE_DSN"))
    ap.add_argument("--config", type=Path, default=Path(os.environ.get("ITABLE_INGEST_CONFIG", DEFAULT_CONFIG)))
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("submit", help="nộp một thư mục thành đợt")
    s.add_argument("folder", type=Path)
    s.add_argument("--expected", type=int)
    sub.add_parser("run", help="chạy Supervisor và bộ chốt đợt tới khi dừng")
    st = sub.add_parser("status", help="trạng thái đợt")
    st.add_argument("--batch")
    f = sub.add_parser("force-close", help="đóng cưỡng bức một đợt")
    f.add_argument("batch")
    f.add_argument("--by", required=True)
    r = sub.add_parser("requeue-failed", help="đưa việc failed về hàng đợi")
    r.add_argument("--batch")
    m = sub.add_parser("maintenance", help="dọn dẹp theo retention")
    m.add_argument("--as-of", type=datetime.fromisoformat)
    m.add_argument("--scheduled", action="store_true", help="chạy theo lịch (bỏ qua nếu lịch đang tắt)")
    return ap


# Lệnh `submit`: kỳ vọng mặc định = số file snapshot đọc được.
def _cmd_submit(args, db: Database) -> int:
    if not args.folder.is_dir():
        print(f"error: không phải thư mục: {args.folder}")
        return EXIT_INPUT
    expected = args.expected if args.expected is not None else len(list_snapshot_files(args.folder))
    try:
        r = BatchService(db).submit(args.folder, expected, "local", str(args.folder))
    except SubmitError as exc:
        print(f"error: {exc}")
        return EXIT_INPUT
    print(f"batch={r.batch_id} status={r.status} merged={str(r.merged).lower()} files={r.files}")
    return EXIT_OK


# Lệnh `status`: mỗi đợt một dòng kèm số file theo trạng thái và số việc đánh giá theo trạng thái.
def _cmd_status(args, db: Database) -> int:
    with db.tx() as conn:
        batches = conn.execute("SELECT batch_id, status FROM ingest_batch WHERE (%(b)s::text IS NULL OR batch_id = %(b)s) "
                               "ORDER BY submitted_at, batch_id", {"b": args.batch}).fetchall()
        for bid, status in batches:
            files = conn.execute("SELECT status, count(*) FROM ingest_file WHERE batch_id = %s GROUP BY 1 ORDER BY 1", (bid,)).fetchall()
            evals = conn.execute("SELECT status, count(*) FROM eval_queue WHERE batch_id = %s GROUP BY 1 ORDER BY 1", (bid,)).fetchall()
            print(f"{bid} {status} " + " ".join(f"{k}={v}" for k, v in files) + (" | eval " + " ".join(f"{k}={v}" for k, v in evals) if evals else ""))
    if args.batch and not batches:
        print(f"error: không có đợt {args.batch}")
        return EXIT_INPUT
    return EXIT_OK


# Lệnh `force-close`.
def _cmd_force_close(args, db: Database) -> int:
    with db.tx() as conn:
        found = conn.execute("SELECT 1 FROM ingest_batch WHERE batch_id = %s", (args.batch,)).fetchone()
    if not found:
        print(f"error: không có đợt {args.batch}")
        return EXIT_INPUT
    print(f"force_closed={BatchService(db).force_close(args.batch, args.by)}")
    return EXIT_OK


# Lệnh `requeue-failed`.
def _cmd_requeue(args, db: Database) -> int:
    r = FailedRequeuer(db).run(args.batch)
    print(f"requeued_files={r.files} requeued_evals={r.evals} reopened={','.join(r.batches)}")
    return EXIT_OK


# Lệnh `maintenance`.
def _cmd_maintenance(args, db: Database, cfg: IngestConfig) -> int:
    trigger = MaintenanceTrigger(db, cfg)
    now = args.as_of or datetime.now(timezone.utc)
    print(trigger.scheduled(now).line() if args.scheduled else trigger.after_batch(now).line())
    return EXIT_OK


# Lệnh `run`: Supervisor (worker là tiến trình con) + bộ chốt đợt; dừng khi nhận SIGINT/SIGTERM.
def _cmd_run(args, db: Database, cfg: IngestConfig) -> int:
    from .procs import ProcessFactory, WorkerSpec
    from .runner import IngestRunner
    from .supervisor import Supervisor
    configure_logging("itable-ingest", "supervisor")
    events = mp.get_context("spawn").Queue()
    spec = WorkerSpec(db.dsn, db.search_path, cfg.heartbeat.interval_s, os.environ.get("ITABLE_ENGINE", "itable-engine"),
                      db_backoff=tuple(cfg.retry.db_backoff_min), eval_backoff=tuple(cfg.retry.eval_backoff_min))
    stop = {"flag": False}
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.update(flag=True))
    supervisor = Supervisor(db, cfg, ProcessFactory(spec, events), events=events)
    closer = BatchCloser(db, after_batch=MaintenanceTrigger(db, cfg))
    IngestRunner(supervisor, closer).run(lambda: stop["flag"])
    return EXIT_OK


# Điểm vào CLI; `db`/`cfg` cho phép test truyền sẵn.
def main(argv: list[str] | None = None, db: Database | None = None, cfg: IngestConfig | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = cfg or load_config(args.config)
        db = db or Database(args.dsn or "")
        handlers = {"submit": _cmd_submit, "status": _cmd_status, "force-close": _cmd_force_close, "requeue-failed": _cmd_requeue}
        if args.cmd in handlers:
            return handlers[args.cmd](args, db)
        return (_cmd_maintenance if args.cmd == "maintenance" else _cmd_run)(args, db, cfg)
    except (ConfigError, FileNotFoundError) as exc:
        print(f"error: {exc}")
        return EXIT_INPUT
    except (psycopg.Error, OSError) as exc:
        print(f"error: hệ thống: {exc}")
        return EXIT_SYSTEM


if __name__ == "__main__":
    raise SystemExit(main())
