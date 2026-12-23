"""Supervisor: số worker, giới hạn RAM, cầu chì, worker crash (spec mục 7.4, 8; D-069, D-071, D-098, D-100)."""
from __future__ import annotations

import logging
import os
import queue as stdqueue
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Protocol

import psutil

from itable_loader.db import Database
from itable_loader.errorlog import ErrorLog, ErrorReport
from itable_loader.repo import Repo

from .config import IngestConfig
from .policy import CircuitBreaker, ErrorKind, scale_decision
from .queue import JobQueue

KINDS = ("load", "eval")
log = logging.getLogger(__name__)


class WorkerHandle(Protocol):
    """Điều khiển một worker (tiến trình thật hoặc giả lập trong test)."""
    worker_id: str
    kind: str
    pid: int
    exitcode: int | None

    def is_alive(self) -> bool: ...
    def stop(self) -> None: ...
    def pause(self) -> None: ...
    def resume(self) -> None: ...


# RSS (MB) của tiến trình và các tiến trình con (Engine do eval worker gọi); 0 nếu tiến trình đã mất.
def psutil_rss_mb(pid: int) -> int:
    try:
        proc = psutil.Process(pid)
        total = proc.memory_info().rss + sum(c.memory_info().rss for c in proc.children(recursive=True))
    except psutil.Error:
        return 0
    return total // (1024 * 1024)


class Supervisor:
    """Giữ đủ số worker, đo RAM, giảm/tăng mức, mở/đóng cầu chì, ghi worker crash."""

    def __init__(self, db: Database, cfg: IngestConfig, worker_factory: Callable[[str, str], WorkerHandle],
                 mem_probe: Callable[[int], int] = psutil_rss_mb, events: stdqueue.Queue | None = None,
                 probe: Callable[[], bool] | None = None) -> None:
        self.db, self.cfg, self._factory, self._mem = db, cfg, worker_factory, mem_probe
        self.events = events if events is not None else stdqueue.Queue()
        self._probe = probe or self._probe_db
        self.workers: list[WorkerHandle] = []
        self.target = {"load": cfg.workers.load, "eval": cfg.workers.eval}
        self.breaker = CircuitBreaker(cfg.circuit.window_s, cfg.circuit.threshold)
        self.circuit_open = False
        self._quiet_since: datetime | None = None
        self._last_probe: datetime | None = None
        self._seq = 0
        self.queues = {"load": JobQueue(db, "ingest_file"), "eval": JobQueue(db, "eval_queue")}

    # Một nhịp điều phối: crash -> RAM -> stale -> cầu chì -> số worker.
    def tick(self, now: datetime) -> None:
        self._quiet_since = self._quiet_since or now
        self._reap_crashed()
        self._check_memory(now)
        self._reset_stale()
        self._update_circuit(now)
        self._rebalance(now)

    # Chạy tới khi `should_stop()`; ghi ops_event(ingest_restarted) khi khởi động (D-098, D-100).
    def run(self, should_stop: Callable[[], bool] = lambda: False, interval_s: float = 1.0) -> None:
        self._event("ingest_restarted", "warning", {"pid": os.getpid()})
        try:
            while not should_stop():
                self.tick(datetime.now(timezone.utc))
                if not should_stop():
                    time.sleep(interval_s)
        finally:
            self.shutdown()

    # Dừng mọi worker.
    def shutdown(self) -> None:
        for h in self.workers:
            h.stop()
        self.workers.clear()

    # Số worker đang sống theo loại.
    def alive(self, kind: str) -> list[WorkerHandle]:
        return [h for h in self.workers if h.kind == kind and h.is_alive()]

    # Worker thoát bất thường (không do supervisor dừng): ghi log + ops_event(worker_crashed); việc dở để heartbeat trả lại.
    def _reap_crashed(self) -> None:
        for h in [w for w in self.workers if not w.is_alive()]:
            held = [j.job_id for j in self.queues["load"].held_by(h.worker_id)] if h.kind == "load" else []
            info = {"worker_id": h.worker_id, "kind": h.kind, "exitcode": h.exitcode, "pid": h.pid, "held_jobs": held}
            error_id = self._error(ErrorReport(
                stage="worker.crash", error_type="WorkerCrashed", extra=info,
                message=f"worker {h.worker_id} ({h.kind}, pid {h.pid}) thoát bất thường, mã {h.exitcode}; "
                        f"traceback nằm trong log stderr của itable-ingest (tìm theo worker/pid)"))
            self._event("worker_crashed", "error", {**info, "error_id": error_id})
            self.workers.remove(h)

    # Đo RSS từng worker; vượt giới hạn -> dừng, xử lý việc đang giữ, giảm mức (D-071).
    def _check_memory(self, now: datetime) -> None:
        limit = self.cfg.workers.memory_limit_mb
        exceeded = {k: [] for k in KINDS}
        for h in self.workers:
            rss = self._mem(h.pid)
            if rss > limit:
                exceeded[h.kind].append((h, rss))
        for kind in KINDS:
            if exceeded[kind]:
                self._handle_exceeded(kind, exceeded[kind], now)
            else:
                self._maybe_scale_up(kind, now)

    # Xử lý các worker cùng loại vượt RAM: dừng, trả/đánh hỏng việc, giảm mức.
    def _handle_exceeded(self, kind: str, items: list, now: datetime) -> None:
        active = len(self.alive(kind))
        minimum = getattr(self.cfg.workers, f"min_{kind}")
        at_min = active <= minimum
        for h, rss in items:
            h.stop()
            self.workers.remove(h)
            self._settle_held(h, rss, at_min)
        new = scale_decision(active, getattr(self.cfg.workers, kind), minimum, True, timedelta(0))
        if new != self.target[kind]:
            self._event("worker_scaled", "warning", {"kind": kind, "from": self.target[kind], "to": new, "reason": "memory"})
            self.target[kind] = new
        self._quiet_since = now

    # Việc đang giữ của worker vượt RAM: mức tối thiểu -> failed cố định kèm kích thước file/RAM; ngược lại retry tính 1 lượt.
    def _settle_held(self, h: WorkerHandle, rss: int, at_min: bool) -> None:
        jobs = self.queues["load"].held_by(h.worker_id) if h.kind == "load" else []
        for job in jobs:
            if at_min:
                size = os.path.getsize(job.source_path) if job.source_path and os.path.exists(job.source_path) else None
                msg = f"vượt RAM ở mức worker tối thiểu: file {size} bytes, RSS {rss} MB (giới hạn {self.cfg.workers.memory_limit_mb} MB)"
                self.queues["load"].fail(job, ErrorKind.PERMANENT, msg, report=ErrorReport(
                    stage="worker.memory", error_type="WorkerMemoryExceeded", message=msg,
                    extra={"worker_id": h.worker_id, "rss_mb": rss, "size_bytes": size, "at_min": True}))
                self._event("worker_memory_exceeded", "error", {"file": job.file_name, "size_bytes": size, "rss_mb": rss},
                            batch_id=job.batch_id)
            else:
                self.queues["load"].fail(job, ErrorKind.TRANSIENT_DB, "worker_memory_exceeded", report=ErrorReport(
                    stage="worker.memory", error_type="WorkerMemoryExceeded", message=f"RSS {rss} MB vượt giới hạn",
                    extra={"worker_id": h.worker_id, "rss_mb": rss, "at_min": False}))
                self._event("worker_memory_exceeded", "warning", {"file": job.file_name, "rss_mb": rss}, batch_id=job.batch_id)
        if not jobs:
            self._event("worker_memory_exceeded", "error" if at_min else "warning",
                        {"worker_id": h.worker_id, "kind": h.kind, "rss_mb": rss})

    # Yên đủ lâu -> tăng 1 worker mỗi loại (tối đa mức cấu hình).
    def _maybe_scale_up(self, kind: str, now: datetime) -> None:
        quiet = now - (self._quiet_since or now)
        new = scale_decision(self.target[kind], getattr(self.cfg.workers, kind), getattr(self.cfg.workers, f"min_{kind}"),
                             False, quiet, timedelta(minutes=self.cfg.workers.scale_up_after_min))
        if new != self.target[kind]:
            self._event("worker_scaled", "info", {"kind": kind, "from": self.target[kind], "to": new, "reason": "quiet"})
            self.target[kind] = new
            self._quiet_since = now

    # Trả các việc mất heartbeat quá ngưỡng (không trừ lượt, D-070).
    def _reset_stale(self) -> None:
        older = timedelta(seconds=self.cfg.heartbeat.stale_after_s)
        for q in self.queues.values():
            try:
                q.reset_stale(older)
            except Exception:  # DB đang lỗi: cầu chì xử lý, lần tick sau thử lại
                log.warning("không trả lại được việc mất heartbeat", exc_info=True, extra={"ctx": {"table": q.table}})
                continue

    # Nạp kết quả việc vào cầu chì; mở khi vượt ngưỡng, thăm dò DB để đóng lại (D-069).
    def _update_circuit(self, now: datetime) -> None:
        while True:
            try:
                ok, at = self.events.get_nowait()
            except stdqueue.Empty:
                break
            self.breaker.record(ok, at)
        if not self.circuit_open and self.breaker.is_open(now):
            self.circuit_open, self._last_probe = True, now
            [h.pause() for h in self.workers]
            self._event("circuit_open", "error", {"threshold": self.cfg.circuit.threshold})
        elif self.circuit_open and self._probe_due(now) and self._probe():
            self.circuit_open = False
            self.breaker.reset()
            [h.resume() for h in self.workers]
            self._event("circuit_closed", "info", {})

    # Đã tới lúc thăm dò DB (và ghi nhận lần thăm dò).
    def _probe_due(self, now: datetime) -> bool:
        if self._last_probe is not None and now - self._last_probe < timedelta(seconds=self.cfg.circuit.probe_interval_s):
            return False
        self._last_probe = now
        return True

    # Thăm dò mặc định: `SELECT 1`.
    def _probe_db(self) -> bool:
        try:
            with self.db.tx() as conn:
                conn.execute("SELECT 1")
            return True
        except Exception as exc:
            log.warning("thăm dò DB lỗi: %s", exc)
            return False

    # Sinh/dừng worker cho khớp mức mục tiêu mỗi loại.
    def _rebalance(self, now: datetime) -> None:
        for kind in KINDS:
            live = self.alive(kind)
            for h in live[self.target[kind]:]:
                h.stop()
                self.workers.remove(h)
            for _ in range(self.target[kind] - len(live)):
                self._seq += 1
                h = self._factory(kind, f"{kind}-{self._seq}")
                if self.circuit_open:
                    h.pause()
                self.workers.append(h)

    # Ghi ops_event; DB lỗi thì chỉ ghi log stderr (không làm supervisor chết).
    def _event(self, kind: str, severity: str, payload: dict, batch_id: str | None = None) -> None:
        try:
            with self.db.tx() as conn:
                Repo.ops_event(conn, kind, severity, None, None, batch_id, payload)
        except Exception:
            log.warning("không ghi được ops_event %s", kind, exc_info=True, extra={"ctx": {"payload": payload}})

    # Ghi error_log nguồn `worker`; trả error_id, hoặc None khi DB lỗi (đã ghi log stderr).
    def _error(self, report: ErrorReport, batch_id: str | None = None) -> int | None:
        try:
            with self.db.tx() as conn:
                return ErrorLog.record(conn, "worker", report, batch_id=batch_id)
        except Exception:
            log.error("không ghi được error_log: %s", report.summary(), exc_info=True)
            return None
