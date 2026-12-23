"""Engine giả (spec Loader 3.1): ghi engine_run/finding/edge theo kịch bản của test, không chạy Engine thật."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from psycopg.types.json import Jsonb

from itable_loader.engine_runner import EngineOutcome


@dataclass
class Scenario:
    """Một lần chạy: finding = [(key, policy, severity)], edges = [(key, family)]."""
    findings: list[tuple] = field(default_factory=list)
    edges: list[tuple] = field(default_factory=list)
    evaluated: list[str] = field(default_factory=lambda: ["PUB-MGMT", "DUPLICATE", "CAPTURE-INCOMPLETE"])
    skipped: list[dict] = field(default_factory=list)
    reuse: bool = False
    fail: str | None = None
    exit_code: int = 3
    delay: float = 0.0
    stage: str | None = None     # bước Engine báo lỗi (D-281)
    stack: str | None = None


class FakeEngine:
    """Lấy kịch bản kế tiếp từ hàng đợi (hoặc kịch bản mặc định rỗng) cho mỗi lần gọi."""

    def __init__(self, db, scenarios: list[Scenario] | None = None) -> None:
        self.db = db
        self.scenarios = list(scenarios or [])
        self.calls: list[int] = []
        self._lock = threading.Lock()
        self.active = 0
        self.max_active = 0

    # Thêm kịch bản vào cuối hàng đợi.
    def add(self, **kw) -> "FakeEngine":
        self.scenarios.append(Scenario(**kw))
        return self

    # Giả lập `itable-engine run`: ghi DB trong transaction riêng và trả EngineOutcome.
    def run(self, snapshot_id: int, config_version: int | None = None) -> EngineOutcome:
        with self._lock:
            self.calls.append(snapshot_id)
            sc = self.scenarios.pop(0) if self.scenarios else Scenario()
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if sc.delay:
                time.sleep(sc.delay)
            if sc.fail:
                return EngineOutcome(ok=False, exit_code=sc.exit_code, error=sc.fail, stage=sc.stage, stack=sc.stack)
            return self._write(snapshot_id, sc)
        finally:
            with self._lock:
                self.active -= 1

    # Ghi engine_run (+ finding, edge nếu chạy mới).
    def _write(self, snapshot_id: int, sc: Scenario) -> EngineOutcome:
        with self.db.tx() as c:
            server_id = c.execute("SELECT server_id FROM snapshot WHERE snapshot_id = %s", (snapshot_id,)).fetchone()[0]
            prev = c.execute("SELECT run_id FROM engine_run WHERE server_id = %s AND run_kind = 'engine' "
                             "AND reused_from_run_id IS NULL ORDER BY run_id DESC LIMIT 1", (server_id,)).fetchone()
            src = prev[0] if (sc.reuse and prev) else None
            run_id = c.execute(
                "INSERT INTO engine_run(server_id, snapshot_id, input_hash, engine_version, policy_set_version, run_kind, "
                "reused_from_run_id, skipped, evaluated_policies) VALUES (%s,%s,%s,'fake','v1','engine',%s,%s,%s) RETURNING run_id",
                (server_id, snapshot_id, "h", src, Jsonb(sc.skipped), sc.evaluated)).fetchone()[0]
            if src is None:
                for key, policy, sev in sc.findings:
                    c.execute("INSERT INTO finding(run_id, finding_key, policy_code, severity, confidence, message, \"primary\") "
                              "VALUES (%s,%s,%s,%s,'full',%s,true)", (run_id, key, policy, sev, f"msg {key}"))
                for key, family in sc.edges:
                    c.execute("INSERT INTO edge(run_id, edge_key, kind, family, effectiveness) VALUES (%s,%s,'input',%s,'effective')",
                              (run_id, key, family))
        return EngineOutcome(ok=True, run_id=run_id, reused=src is not None, reused_from_run_id=src,
                             evaluated_policies=sc.evaluated, skipped=sc.skipped)
