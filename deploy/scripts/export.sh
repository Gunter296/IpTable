#!/usr/bin/env bash
# Đóng gói demo để chép sang VM: docker save các image + compose + proxy + .env.example + SHA256SUMS (D-102, D-251).
# Dùng: deploy/scripts/export.sh <thư_mục_đích>
set -euo pipefail
OUT="${1:-}"
[ -n "$OUT" ] || { echo "dùng: export.sh <thư_mục_đích>" >&2; exit 64; }
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TAG="${ITABLE_TAG:-demo}"
mkdir -p "$OUT/proxy"

docker save -o "$OUT/images-$TAG.tar" "itable/web:$TAG" "itable/ingest:$TAG" postgres:16 caddy:2
cp "$ROOT/deploy/docker-compose.yml" "$OUT/docker-compose.yml"
cp "$ROOT/deploy/proxy/Caddyfile" "$OUT/proxy/Caddyfile"
cp "$ROOT/.env.example" "$OUT/.env.example"
cp "$ROOT/deploy/scripts/load.sh" "$ROOT/deploy/scripts/smoke.sh" "$OUT/"
(cd "$OUT" && sha256sum "images-$TAG.tar" docker-compose.yml proxy/Caddyfile .env.example load.sh smoke.sh > SHA256SUMS)
echo "đã xuất vào $OUT: chép cả thư mục sang VM, tạo .env từ .env.example rồi chạy ./load.sh ."
