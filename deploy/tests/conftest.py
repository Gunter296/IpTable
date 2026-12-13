"""Fixture kiểm tĩnh compose: đọc YAML bằng PyYAML và nội suy biến kiểu Docker Compose (không cần Docker daemon)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

DEPLOY = Path(__file__).resolve().parents[1]
ROOT = DEPLOY.parent
RUN_FILE = DEPLOY / "docker-compose.yml"
BUILD_FILE = DEPLOY / "docker-compose.build.yml"
ENV_EXAMPLE = ROOT / ".env.example"
_VAR = re.compile(r"\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(?::([-?])([^}]*))?\}")


class ComposeError(Exception):
    """Lỗi cấu hình compose (vd thiếu biến bắt buộc `${VAR:?msg}`)."""


# Nội suy một chuỗi theo cú pháp ${VAR}, ${VAR:-d}, ${VAR:?msg} và $$ (dấu $ nguyên văn).
def interpolate(text: str, env: dict[str, str]) -> str:
    def sub(m: re.Match) -> str:
        if m.group(0) == "$$":
            return "$"
        name, op, arg = m.group(1), m.group(2), m.group(3)
        val = env.get(name, "")
        if op == "?" and not val:
            raise ComposeError(f"{name}: {arg}")
        if op == "-" and not val:
            return arg
        return val
    return _VAR.sub(sub, text)


# Nội suy đệ quy mọi chuỗi trong cấu trúc YAML đã nạp.
def _walk(node: Any, env: dict[str, str]) -> Any:
    if isinstance(node, str):
        return interpolate(node, env)
    if isinstance(node, list):
        return [_walk(x, env) for x in node]
    if isinstance(node, dict):
        return {k: _walk(v, env) for k, v in node.items()}
    return node


# Gộp sâu b vào a (b thắng), danh sách bị thay, như `-f a -f b` của compose cho các khoá đơn giản.
def _merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


# Đọc các file compose, gộp, bật service theo profile, nội suy biến; trả dict compose đầy đủ.
def compose(*files: Path, profiles: tuple[str, ...] = (), env: dict[str, str] | None = None) -> dict:
    files = files or (RUN_FILE,)
    merged: dict = {}
    for f in files:
        merged = _merge(merged, yaml.safe_load(f.read_text(encoding="utf-8")) or {})
    merged.pop("x-env", None)
    merged = _walk(merged, {"POSTGRES_PASSWORD": "pw", **(env or {})})
    svcs = {n: s for n, s in (merged.get("services") or {}).items()
            if not s.get("profiles") or set(s["profiles"]) & set(profiles)}
    merged["services"] = svcs
    return merged


# Đọc compose chạy nhưng KHÔNG tự thêm mật khẩu (để thử lỗi thiếu biến bắt buộc).
def compose_raw(*files: Path, env: dict[str, str] | None = None) -> dict:
    merged: dict = {}
    for f in files or (RUN_FILE,):
        merged = _merge(merged, yaml.safe_load(f.read_text(encoding="utf-8")) or {})
    return _walk(merged, env or {})


# Trả dict service của compose.
def services(c: dict) -> dict:
    return c["services"]


# Đổi chuỗi dung lượng (512m, 2.5g, 2560m) ra byte.
def mem_bytes(s: str | int) -> int:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([kmg]?)b?", str(s).lower())
    if not m:
        raise ValueError(s)
    return int(float(m.group(1)) * {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}[m.group(2)])


# Đọc `.env.example` thành dict (bỏ comment).
def env_example() -> dict[str, str]:
    out: dict[str, str] = {}
    for line in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


@pytest.fixture
def run_compose() -> dict:
    """Compose chạy với mật khẩu thử."""
    return compose(env={"POSTGRES_PASSWORD": "pw"})
