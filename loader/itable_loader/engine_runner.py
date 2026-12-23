"""Giao diện gọi Engine: EngineRunner (Protocol), EngineOutcome và SubprocessEngine (binary `itable-engine`)."""
from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass, field
from typing import Protocol

from .errorlog import MAX_TRACE, ErrorReport, clip

STDERR_TAIL_LINES = 40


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
    stage: str | None = None             # bước Engine báo lỗi (vd engine.config, engine.policy:SHADOWED) — D-281
    stack: str | None = None             # stack Go khi panic
    stderr_tail: str | None = None       # các dòng log cuối của Engine
    command: list[str] | None = None
    duration_ms: int | None = None

    # Báo cáo lỗi cho error_log (chỉ dùng khi ok=False).
    def report(self, snapshot_id: int | None = None) -> ErrorReport:
        return ErrorReport(stage=self.stage or "engine", error_type=f"EngineExit{self.exit_code}",
                           message=self.error or "engine failed", traceback=self.stack,
                           extra={"exit_code": self.exit_code, "stderr_tail": self.stderr_tail, "command": self.command,
                                  "duration_ms": self.duration_ms, "snapshot_id": snapshot_id})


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

    # Chạy Engine cho một snapshot; mã thoát ≠ 0 -> ok=False kèm bước lỗi, stack và đuôi stderr (D-281).
    def run(self, snapshot_id: int, config_version: int | None = None) -> EngineOutcome:
        cmd = [self.binary, "run", "--snapshot-id", str(snapshot_id)]
        if config_version is not None:
            cmd += ["--config-version", str(config_version)]
        started = time.monotonic()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout, env=self._env())
        except subprocess.TimeoutExpired as exc:
            return EngineOutcome(ok=False, exit_code=3, error=f"quá {self.timeout} giây", stage="engine.timeout", command=cmd,
                                 stderr_tail=self._tail(exc.stderr), duration_ms=self._ms(started))
        except OSError as exc:
            return EngineOutcome(ok=False, exit_code=3, error=f"{type(exc).__name__}: {exc}"[:500], stage="engine.start",
                                 command=cmd, duration_ms=self._ms(started))
        if p.returncode != 0:
            out = self._failure(p.returncode, p.stderr)
        else:
            out = self._parse(p.stdout)
            if not out.ok:
                out.stderr_tail = self._tail(p.stderr)
        out.command, out.duration_ms = cmd, self._ms(started)
        return out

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

    # Engine thoát mã ≠ 0: dòng cuối là JSON `{"msg":"run failed","stage","error","stack"}` (Engine mới) hoặc văn bản (cũ).
    @classmethod
    def _failure(cls, code: int, stderr: str) -> EngineOutcome:
        last = cls._last_line(stderr or "")
        out = EngineOutcome(ok=False, exit_code=code, error=last, stage="engine", stderr_tail=cls._tail(stderr))
        try:
            data = json.loads(last if last.startswith("{") else "null")
        except ValueError:
            data = None
        if isinstance(data, dict) and data.get("error"):
            out.error = str(data["error"])[:2000]
            out.stage = "engine." + str(data.get("stage") or "unknown")
            out.stack = clip(data.get("stack"), MAX_TRACE)
        return out

    # 40 dòng stderr cuối (đã rút gọn) để biết Engine đang làm gì trước khi lỗi.
    @staticmethod
    def _tail(text: str | bytes | None) -> str | None:
        if not text:
            return None
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
        return clip("\n".join(text.splitlines()[-STDERR_TAIL_LINES:]), MAX_TRACE)

    # Số mili-giây từ mốc `started`.
    @staticmethod
    def _ms(started: float) -> int:
        return int((time.monotonic() - started) * 1000)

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
            return EngineOutcome(ok=False, exit_code=3, error=f"stdout không hợp lệ: {exc}"[:500], stage="engine.output")
