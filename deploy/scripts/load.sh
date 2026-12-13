#!/usr/bin/env bash
# Chạy trên VM: kiểm SHA256SUMS, docker load rồi docker compose up. KHÔNG build, KHÔNG pull (D-102, D-251).
# Dùng: ./load.sh <thư_mục_đã_chép>   (thư mục chứa images-*.tar, docker-compose.yml, SHA256SUMS và .env)
set -euo pipefail
DIR="${1:-}"
[ -n "$DIR" ] && [ -d "$DIR" ] || { echo "dùng: load.sh <thư_mục_đã_chép>" >&2; exit 64; }
cd "$DIR"

sha256sum -c SHA256SUMS
if [ ! -f .env ]; then
  echo "thiếu .env: chạy 'cp .env.example .env' rồi điền POSTGRES_PASSWORD (và các biến khác) trước khi chạy lại" >&2
  exit 2
fi
for f in images-*.tar; do docker load -i "$f"; done
docker compose --env-file .env -f docker-compose.yml up -d --pull never --no-build
docker compose --env-file .env -f docker-compose.yml ps
