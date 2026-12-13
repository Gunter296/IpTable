#!/usr/bin/env bash
# Build image demo ở MÁY DEV có mạng (không chạy trên VM): itable/web và itable/ingest (D-102, D-251).
# Dùng: ITABLE_TAG=demo deploy/scripts/build.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export ITABLE_TAG="${ITABLE_TAG:-demo}"
# POSTGRES_PASSWORD chỉ cần để compose nội suy được khi build; giá trị không vào image.
export POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-build-only}"

# Frontend tĩnh phải có sẵn (web/static do tools/build_static.sh dựng); thiếu vendor/ thì tải bản ghim.
[ -f "$ROOT/web/static/index.html" ] || { echo "thiếu web/static/index.html: chạy tools/build_static.sh <prototype> trước" >&2; exit 1; }
[ -d "$ROOT/web/static/vendor" ] || "$ROOT/tools/vendor.sh"

cd "$ROOT/deploy"
docker compose -f docker-compose.yml -f docker-compose.build.yml build
echo "build xong: itable/web:$ITABLE_TAG, itable/ingest:$ITABLE_TAG (chạy deploy/scripts/export.sh <thư_mục> để đóng gói)"
