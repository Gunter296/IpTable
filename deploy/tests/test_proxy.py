"""Kiểm profile proxy (Task 4): HTTPS tự ký, cờ TLS/TRUST_PROXY, Postgres không lộ cổng."""
from __future__ import annotations

from conftest import DEPLOY, compose, env_example, services

PW = {"POSTGRES_PASSWORD": "pw"}


# proxy tắt mặc định, bật khi chọn profile.
def test_proxy_service_is_profiled_off_by_default():
    assert "proxy" not in services(compose(env=PW))
    assert "proxy" in services(compose(env=PW, profiles=("proxy",)))


# proxy chỉ công bố 80 và 443.
def test_proxy_publishes_only_80_443():
    assert services(compose(env=PW, profiles=("proxy",)))["proxy"]["ports"] == ["80:80", "443:443"]


# postgres vẫn không công bố cổng khi bật proxy.
def test_postgres_still_unpublished_with_proxy():
    assert "ports" not in services(compose(env=PW, profiles=("proxy",)))["postgres"]


# bật proxy qua .env: web nhận TLS/TRUST_PROXY và chỉ bind loopback (Review Focus 4).
def test_proxy_with_env_sets_tls_and_trust():
    env = {**PW, "ITABLE_WEB_TLS": "1", "ITABLE_WEB_TRUST_PROXY": "1", "ITABLE_WEB_PUBLISH": "127.0.0.1:18080:8080"}
    web = services(compose(env=env, profiles=("proxy",)))["web"]
    assert web["environment"]["ITABLE_WEB_TLS"] == "1" and web["environment"]["ITABLE_WEB_TRUST_PROXY"] == "1"
    assert web["ports"] == ["127.0.0.1:18080:8080"]


# proxy đợi web khoẻ, mount Caddyfile chỉ đọc, giữ dữ liệu chứng chỉ.
def test_proxy_depends_on_healthy_web_and_mounts():
    p = services(compose(env=PW, profiles=("proxy",)))["proxy"]
    assert p["depends_on"]["web"]["condition"] == "service_healthy"
    assert "./proxy/Caddyfile:/etc/caddy/Caddyfile:ro" in p["volumes"] and "caddydata:/data" in p["volumes"]


# Caddyfile: TLS nội bộ, header chuyển tiếp, chuyển hướng 80→443.
def test_caddyfile_forwards_headers_and_redirects():
    t = (DEPLOY / "proxy" / "Caddyfile").read_text(encoding="utf-8")
    assert "tls internal" in t and "X-Forwarded-Proto" in t and "X-Forwarded-For" in t
    assert "redir https://{host}{uri}" in t and "reverse_proxy web:8080" in t


# .env.example ghi chú cách chuyển HTTP/HTTPS.
def test_env_example_documents_proxy_switch():
    e = env_example()
    for k in ("ITABLE_WEB_TLS", "ITABLE_WEB_TRUST_PROXY", "ITABLE_PUBLIC_HOST", "ITABLE_WEB_BASE_PATH"):
        assert k in e, k
    assert "ITABLE_WEB_PUBLISH" in e
