"""Kiểm tĩnh script deploy/scripts (Task 6): không chạy Docker."""
from __future__ import annotations

import subprocess

import pytest

from conftest import DEPLOY

SCRIPTS = ["build.sh", "export.sh", "load.sh", "smoke.sh"]


# đọc nội dung script.
def _t(name: str) -> str:
    return (DEPLOY / "scripts" / name).read_text(encoding="utf-8")


# mọi script ở chế độ nghiêm ngặt.
@pytest.mark.parametrize("name", SCRIPTS)
def test_scripts_have_strict_mode(name):
    assert "set -euo pipefail" in _t(name)


# cú pháp bash đúng.
@pytest.mark.parametrize("name", SCRIPTS)
def test_scripts_pass_bash_n(name):
    subprocess.run(["bash", "-n", str(DEPLOY / "scripts" / name)], check=True)


# load/smoke không build, không pull (VM không build/cài).
@pytest.mark.parametrize("name", ["load.sh", "smoke.sh"])
def test_load_script_never_builds_or_pulls(name):
    t = _t(name)
    for bad in ("docker build", "docker pull", "compose build", "--build", "compose pull", "apt", "pip install"):
        assert bad not in t, (name, bad)


# load.sh dùng docker load, kiểm SHA256SUMS, thiếu .env thì thoát 2.
def test_load_script_checks_sums_and_env():
    t = _t("load.sh")
    assert "docker load" in t and "sha256sum -c" in t and "exit 2" in t and "--pull never" in t


# export.sh ghi SHA256SUMS và dùng docker save.
def test_export_script_writes_checksums():
    t = _t("export.sh")
    assert "docker save" in t and "SHA256SUMS" in t and "itable/web" in t and "itable/ingest" in t


# không đụng netfilter.
@pytest.mark.parametrize("name", SCRIPTS)
def test_scripts_do_not_touch_netfilter(name):
    t = _t(name)
    for bad in ("iptables", "nft ", "nftables", "ufw", "sudo"):
        assert bad not in t, (name, bad)


# build.sh dùng override build.
def test_build_script_uses_override_file():
    t = _t("build.sh")
    assert "docker-compose.build.yml" in t and "vendor" in t


# smoke.sh gọi /healthz và docker stats.
def test_smoke_script_checks_health_and_memory():
    t = _t("smoke.sh")
    assert "healthz" in t and "docker stats" in t


# thiếu tham số: in hướng dẫn và thoát khác 0 (không chạm docker).
@pytest.mark.parametrize("name", ["export.sh", "load.sh"])
def test_scripts_require_directory_argument(name):
    r = subprocess.run(["bash", str(DEPLOY / "scripts" / name)], capture_output=True, text=True)
    assert r.returncode != 0 and "dùng:" in r.stderr
