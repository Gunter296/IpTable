"""Kiểm tĩnh compose chạy (Task 1…5, 7 của plan M10)."""
from __future__ import annotations

import re

import pytest
from conftest import (ENV_EXAMPLE, RUN_FILE, ComposeError, compose, compose_raw, env_example, mem_bytes, services)

PW = {"POSTGRES_PASSWORD": "pw"}


# postgres không publish cổng (D-095).
def test_postgres_has_no_published_ports():
    assert "ports" not in services(compose(env=PW))["postgres"]


# postgres mem_limit 2,5 GB (D-099).
def test_postgres_mem_limit_is_2_5g():
    assert mem_bytes(services(compose(env=PW))["postgres"]["mem_limit"]) == mem_bytes("2.5g")


# postgres có healthcheck pg_isready.
def test_postgres_has_healthcheck():
    hc = services(compose(env=PW))["postgres"]["healthcheck"]
    assert "pg_isready" in " ".join(hc["test"])


# compose chạy không có build: (VM không build).
def test_run_compose_has_no_build_section():
    for name, s in services(compose(env=PW, profiles=("proxy",))).items():
        assert "build" not in s, name


# mọi image không tự pull.
def test_every_image_pull_policy_never():
    for name, s in services(compose(env=PW, profiles=("proxy",))).items():
        assert s.get("pull_policy") == "never", name


# thiếu mật khẩu DB: lỗi ngay, không chạy với mật khẩu rỗng (Review Focus 2).
def test_missing_postgres_password_fails():
    with pytest.raises(ComposeError):
        compose_raw(env={})


# migrate chờ postgres healthy, chạy một lần.
def test_migrate_waits_for_healthy_postgres():
    m = services(compose(env=PW))["migrate"]
    assert m["depends_on"]["postgres"]["condition"] == "service_healthy"
    assert m["command"] == ["migrate"]


# .env.example liệt kê mọi biến bắt buộc ${VAR:?}.
def test_env_example_lists_every_required_var():
    required = set(re.findall(r"\$\{([A-Z_]+):\?", RUN_FILE.read_text(encoding="utf-8")))
    assert required and required <= set(env_example())


# .env.example không chứa secret thật.
def test_env_example_has_no_real_secret():
    e = env_example()
    assert e["POSTGRES_PASSWORD"] == "" and e["ITABLE_WEB_ADMIN_PASSWORD"] == ""
    assert ".env.example" in str(ENV_EXAMPLE)


# ---- Task 2: ingest, scheduler, image ----
from conftest import DEPLOY  # noqa: E402


# ingest chỉ chạy sau migrate thành công.
def test_ingest_waits_for_migrate_success():
    s = services(compose(env=PW))
    assert s["ingest"]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    assert s["scheduler"]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"


# ingest 3 GB (D-099).
def test_ingest_mem_limit_3g():
    assert mem_bytes(services(compose(env=PW))["ingest"]["mem_limit"]) == mem_bytes("3g")


# scheduler dùng chung image với ingest.
def test_scheduler_shares_ingest_image():
    s = services(compose(env=PW))
    assert s["scheduler"]["image"] == s["ingest"]["image"] == s["migrate"]["image"]
    assert s["scheduler"]["command"] == ["scheduler"] and s["ingest"]["command"] == ["ingest"]


# volume inbox dùng chung web và ingest (Review Focus 5).
def test_inbox_volume_shared_by_web_and_ingest():
    s = services(compose(env=PW))
    for n in ("web", "ingest"):
        assert "inbox:/data/inbox" in s[n]["volumes"], n
    assert not any(v.startswith("inbox") for v in s["scheduler"].get("volumes", []))


# D-098/D-100: ingest tự khởi động lại.
def test_ingest_restart_unless_stopped():
    assert services(compose(env=PW))["ingest"]["restart"] == "unless-stopped"


# ingest cho phép dừng êm 60 giây.
def test_ingest_stop_grace_period():
    assert services(compose(env=PW))["ingest"]["stop_grace_period"] == "60s"


# Dockerfile chép migrations, đặt ITABLE_ENGINE, chạy không root.
def test_dockerfile_entrypoint_copies_migrations():
    t = (DEPLOY / "ingest.Dockerfile").read_text(encoding="utf-8")
    assert "COPY db/migrations" in t and "ITABLE_ENGINE=" in t and re.search(r"^USER\s+65532", t, re.M)
    assert "supercronic" in t


# entrypoint không cài gói lúc chạy.
def test_dockerfile_no_pip_install_at_runtime():
    t = (DEPLOY / "ingest-entrypoint.sh").read_text(encoding="utf-8")
    assert "pip install" not in t and "apt" not in t and "curl" not in t


# ---- Task 3: web ----
from conftest import BUILD_FILE  # noqa: E402


# web 512 MB.
def test_web_mem_limit_512m():
    assert mem_bytes(services(compose(env=PW))["web"]["mem_limit"]) == mem_bytes("512m")


# web chờ migrate xong.
def test_web_waits_for_migrate():
    assert services(compose(env=PW))["web"]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"


# web và ingest dùng cùng DB (host postgres, cùng dbname).
def test_web_dsn_matches_ingest_dsn():
    s = services(compose(env=PW))
    assert s["web"]["environment"]["ITABLE_WEB_DSN"] == s["ingest"]["environment"]["ITABLE_DSN"]
    assert "host=postgres" in s["web"]["environment"]["ITABLE_WEB_DSN"]


# giờ dọn dẹp chung một biến cho web và scheduler (M3), mặc định 03:00.
def test_web_maint_time_matches_scheduler_time():
    s = services(compose(env=PW))
    assert s["web"]["environment"]["ITABLE_WEB_MAINT_DAILY_AT"] == s["scheduler"]["environment"]["ITABLE_MAINT_DAILY_AT"] == "03:00"
    s2 = services(compose(env={**PW, "ITABLE_MAINT_DAILY_AT": "04:15"}))
    assert s2["web"]["environment"]["ITABLE_WEB_MAINT_DAILY_AT"] == s2["scheduler"]["environment"]["ITABLE_MAINT_DAILY_AT"] == "04:15"


# mặc định HTTP trực tiếp: hai cờ proxy = 0, base path rỗng.
def test_web_default_flags_http():
    e = services(compose(env=PW))["web"]["environment"]
    assert e["ITABLE_WEB_TLS"] == "0" and e["ITABLE_WEB_TRUST_PROXY"] == "0" and e["ITABLE_WEB_BASE_PATH"] == ""


# web có healthcheck gọi lệnh con healthcheck (distroless không có curl) và image tự kiểm /healthz.
def test_web_healthcheck_uses_binary():
    hc = services(compose(env=PW))["web"]["healthcheck"]
    assert hc["test"] == ["CMD", "/itable-web", "healthcheck"]


# cổng Web đặt bằng ITABLE_WEB_PUBLISH, mặc định 8080:8080.
def test_web_publish_default_and_override():
    assert services(compose(env=PW))["web"]["ports"] == ["8080:8080"]
    assert services(compose(env={**PW, "ITABLE_WEB_PUBLISH": "9000:8080"}))["web"]["ports"] == ["9000:8080"]


# override build chỉ thêm build: không đổi image, mem_limit, ports.
def test_build_override_only_adds_build():
    run = services(compose(env=PW))
    both = services(compose(RUN_FILE, BUILD_FILE, env=PW))
    for name in ("web", "migrate", "ingest", "scheduler"):
        assert "build" in both[name], name
        stripped = {k: v for k, v in both[name].items() if k != "build"}
        assert stripped == run[name], name
    assert "build" not in both["postgres"]


# Dockerfile web không chứa mật khẩu.
def test_web_admin_password_not_in_image():
    assert "PASSWORD" not in (DEPLOY / "web.Dockerfile").read_text(encoding="utf-8").upper()
