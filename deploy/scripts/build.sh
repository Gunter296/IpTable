#!/usr/bin/env bash
# Build image demo ở MÁY DEV có mạng (không chạy trên VM): itable/web và itable/ingest (D-102, D-251).
# Dùng: ITABLE_TAG=demo deploy/scripts/build.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
export ITABLE_TAG="${ITABLE_TAG:-demo}"
# POSTGRES_PASSWORD chỉ cần để compose nội suy được khi build; giá trị không vào image.
export POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-build-only}"

# Frontend được dựng trong Dockerfile (stage static: vendor.sh + build_static.sh từ web/frontend, D-257); máy build cần mạng.

cd "$ROOT/deploy"
docker compose -f docker-compose.yml -f docker-compose.build.yml build
echo "build xong: itable/web:$ITABLE_TAG, itable/ingest:$ITABLE_TAG (chạy deploy/scripts/export.sh <thư_mục> để đóng gói)"
