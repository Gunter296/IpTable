"""IngestRunner: vòng lặp `itable-ingest run` — nhịp Supervisor rồi nhịp chốt đợt (spec mục 9)."""
from __future__ import annotations

import logging
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Protocol

from .closer import BatchCloser

log = logging.getLogger(__name__)


class Ticker(Protocol):
    """Thành phần có nhịp điều phối (Supervisor)."""

    def tick(self, now: datetime) -> None: ...
    def shutdown(self) -> None: ...


class IngestRunner:
    """Chạy Supervisor và BatchCloser xen kẽ tới khi được yêu cầu dừng."""

    def __init__(self, supervisor: Ticker, closer: BatchCloser) -> None:
        self.supervisor = supervisor
        self.closer = closer

    # Mỗi vòng: tick Supervisor, chốt đợt đủ điều kiện; lỗi một vòng chỉ ghi log.
    def run(self, should_stop: Callable[[], bool] = lambda: False, interval_s: float = 1.0) -> None:
        try:
            while not should_stop():
                self._once()
                if not should_stop():
                    time.sleep(interval_s)
        finally:
            self.supervisor.shutdown()

    # Một vòng điều phối.
    def _once(self) -> None:
        try:
            self.supervisor.tick(datetime.now(timezone.utc))
            self.closer.tick()
        except Exception:
            log.exception("vòng điều phối lỗi")
