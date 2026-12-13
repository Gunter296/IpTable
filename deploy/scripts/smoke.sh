#!/usr/bin/env bash
# Kiểm nhanh thủ công sau khi up: Postgres khoẻ, Web trả /healthz và trang đăng nhập, in RAM từng container (D-251).
# Dùng: smoke.sh [thư_mục_compose]   (mặc định thư mục hiện tại); PORT mặc định 8080, BASE_PATH mặc định rỗng.
set -euo pipefail
DIR="${1:-.}"
PORT="${PORT:-8080}"
BASE_PATH="${BASE_PATH:-}"
cd "$DIR"
COMPOSE=(docker compose --env-file .env -f docker-compose.yml)

echo "== chờ postgres healthy =="
for _ in $(seq 1 30); do
  [ "$("${COMPOSE[@]}" ps --format '{{.Health}}' postgres)" = "healthy" ] && break
  sleep 2
done
echo "== /healthz =="
curl -fsS "http://127.0.0.1:${PORT}/healthz"; echo
echo "== trang đăng nhập =="
curl -fsS -o /dev/null -w 'HTTP %{http_code}\n' "http://127.0.0.1:${PORT}${BASE_PATH}/"
echo "== compose ps =="
"${COMPOSE[@]}" ps
echo "== RAM từng container =="
docker stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}'
