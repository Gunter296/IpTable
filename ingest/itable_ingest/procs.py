"""Worker dạng tiến trình con (multiprocessing) cho Supervisor: vòng lặp, handle, factory."""
from __future__ import annotations

import logging
import multiprocessing as mp
import time
from dataclasses import dataclass
from urllib.parse import quote

from itable_loader.db import Database
from itable_loader.engine_runner import SubprocessEngine
from itable_loader.errorlog import configure_logging
from itable_loader.parser_bridge import load_registry

from .policy import ErrorKind
from .workers import LoadWorker, RetryingEvalWorker

IDLE_SLEEP_S = 0.5
log = logging.getLogger(__name__)


@dataclass(frozen=True)
class WorkerSpec:
    """Tham số dựng worker trong tiến trình con (chỉ dữ liệu đơn giản để pickle được)."""
    dsn: str
    search_path: str | None
    heartbeat_s: float
    engine_bin: str = "itable-engine"
    schemas: str | None = None
    db_backoff: tuple[int, ...] | None = None
    eval_backoff: tuple[int, ...] | None = None


# DSN cho binary Engine: thêm `search_path` khi DB trỏ vào schema riêng (test/bench).
def engine_dsn(spec: WorkerSpec) -> str:
    if not spec.search_path:
        return spec.dsn
    return f"{spec.dsn}{'&' if '?' in spec.dsn else '?'}search_path={quote(spec.search_path)}"


# Dựng worker thật cho một loại ('load' | 'eval') trong tiến trình hiện tại.
def build_worker(kind: str, worker_id: str, spec: WorkerSpec):
    db = Database(spec.dsn, spec.search_path)
    if kind == "load":
        from itable_parser.assembler import SnapshotAssembler
        return LoadWorker(db, SnapshotAssembler(load_registry()), worker_id, spec.heartbeat_s)
    engine = SubprocessEngine(engine_dsn(spec), spec.engine_bin, schemas=spec.schemas)
    return RetryingEvalWorker(db, engine, spec.db_backoff, spec.eval_backoff)


# Thân tiến trình con: lấy việc liên tục, báo kết quả (ok, thời điểm) cho cầu chì, tôn trọng cờ dừng/tạm dừng.
def worker_main(kind: str, worker_id: str, spec: WorkerSpec, events, stop, hold) -> None:
    from datetime import datetime, timezone
    configure_logging("itable-ingest", worker_id)
    try:
        worker = build_worker(kind, worker_id, spec)
    except Exception:
        log.exception("không dựng được worker", extra={"ctx": {"kind": kind}})
        raise
    log.info("worker bắt đầu", extra={"ctx": {"kind": kind}})
    while not stop.is_set():
        if hold.is_set():
            time.sleep(IDLE_SLEEP_S)
            continue
        try:
            busy = worker.run_once()
            kind_err = getattr(worker, "last_error", None)
        except Exception:  # DB/mạng lỗi giữa chừng: coi là lỗi tạm thời, nghỉ rồi thử lại
            log.exception("vòng worker lỗi, coi là lỗi DB tạm thời", extra={"ctx": {"kind": kind}})
            busy, kind_err = True, ErrorKind.TRANSIENT_DB
            time.sleep(IDLE_SLEEP_S)
        if busy:
            events.put((kind_err not in (ErrorKind.TRANSIENT_DB, ErrorKind.TRANSIENT_EVAL), datetime.now(timezone.utc)))
        else:
            time.sleep(IDLE_SLEEP_S)


class ProcessHandle:
    """Điều khiển một tiến trình worker qua hai cờ dùng chung (dừng, tạm dừng)."""

    def __init__(self, ctx, kind: str, worker_id: str, spec: WorkerSpec, events) -> None:
        self.kind, self.worker_id = kind, worker_id
        self._stop, self._hold = ctx.Event(), ctx.Event()
        self._proc = ctx.Process(target=worker_main, args=(kind, worker_id, spec, events, self._stop, self._hold), daemon=True)
        self._proc.start()

    @property
    def pid(self) -> int:
        return self._proc.pid or 0

    @property
    def exitcode(self) -> int | None:
        return self._proc.exitcode

    # Tiến trình còn chạy.
    def is_alive(self) -> bool:
        return self._proc.is_alive()

    # Yêu cầu dừng, đợi ngắn rồi ép dừng nếu cần (việc dở trả lại theo heartbeat).
    def stop(self) -> None:
        self._stop.set()
        self._proc.terminate()
        self._proc.join(timeout=5)

    def pause(self) -> None:
        self._hold.set()

    def resume(self) -> None:
        self._hold.clear()


class ProcessFactory:
    """Sinh ProcessHandle cho Supervisor (`factory(kind, worker_id)`)."""

    def __init__(self, spec: WorkerSpec, events) -> None:
        self.spec, self.events = spec, events
        self._ctx = mp.get_context("spawn")

    def __call__(self, kind: str, worker_id: str) -> ProcessHandle:
        return ProcessHandle(self._ctx, kind, worker_id, self.spec, self.events)
