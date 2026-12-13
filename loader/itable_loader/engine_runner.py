"""Giao diện gọi Engine: EngineRunner (Protocol), EngineOutcome và SubprocessEngine (binary `itable-engine`)."""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class EngineOutcome:
    """Kết quả một lần gọi Engine (spec Loader 7.3)."""
    ok: bool
    run_id: int | None = None
    reused: bool = False
    reused_from_run_id: int | None = None
    evaluated_policies: list[str] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    exit_code: int = 0
    error: str | None = None


class EngineRunner(Protocol):
    """Worker chỉ phụ thuộc giao diện này; Engine giả ở test, SubprocessEngine ở vận hành."""

    # Chạy Engine cho một snapshot (config_version = số phiên bản đã ghim, hoặc None = bản active).
    def run(self, snapshot_id: int, config_version: int | None = None) -> EngineOutcome: ...


class SubprocessEngine:
    """Gọi `itable-engine run --snapshot-id N [--config-version V]` và đọc JSON một dòng ở stdout.

    Đây là binary của dự án (không phải công cụ mạng, D-002); DSN truyền qua biến môi trường ITABLE_DSN.
    """

    def __init__(self, dsn: str, binary: str = "itable-engine", timeout: int = 900, schemas: str | None = None) -> None:
        self.dsn, self.binary, self.timeout, self.schemas = dsn, binary, timeout, schemas

    # Chạy Engine cho một snapshot; mã thoát ≠ 0 -> ok=False kèm dòng stderr cuối.
    def run(self, snapshot_id: int, config_version: int | None = None) -> EngineOutcome:
        cmd = [self.binary, "run", "--snapshot-id", str(snapshot_id)]
        if config_version is not None:
            cmd += ["--config-version", str(config_version)]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, env=self._env())
        except (OSError, subprocess.TimeoutExpired) as exc:
            return EngineOutcome(ok=False, exit_code=3, error=f"{type(exc).__name__}: {exc}"[:500])
        if p.returncode != 0:
            return EngineOutcome(ok=False, exit_code=p.returncode, error=self._last_line(p.stderr))
        return self._parse(p.stdout)

    # Môi trường của tiến trình con: ITABLE_DSN, và ITABLE_SCHEMAS khi chỉ định thư mục schemas.
    def _env(self) -> dict[str, str]:
        env = {**os.environ, "ITABLE_DSN": self.dsn}
        if self.schemas:
            env["ITABLE_SCHEMAS"] = self.schemas
        return env

    # Dòng không rỗng cuối của stderr (rút gọn).
    @staticmethod
    def _last_line(text: str) -> str:
        lines = [l for l in text.splitlines() if l.strip()]
        return (lines[-1] if lines else "engine failed")[:500]

    # Parse JSON một dòng cuối của stdout.
    @staticmethod
    def _parse(stdout: str) -> EngineOutcome:
        try:
            data = json.loads([l for l in stdout.splitlines() if l.strip()][-1])
            return EngineOutcome(ok=True, run_id=data["run_id"], reused=bool(data.get("reused")),
                                 reused_from_run_id=data.get("reused_from_run_id"),
                                 evaluated_policies=list(data.get("evaluated_policies") or []),
                                 skipped=list(data.get("skipped") or []))
        except (IndexError, KeyError, ValueError) as exc:
            return EngineOutcome(ok=False, exit_code=3, error=f"stdout không hợp lệ: {exc}"[:500])
