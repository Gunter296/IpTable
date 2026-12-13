#!/bin/sh
# Entrypoint image itable/ingest: chọn một trong migrate | ingest | scheduler (cùng image, khác command).
# Không cài gói, không tải gì lúc chạy (D-102). Cấu hình qua biến môi trường (ITABLE_DSN, ITABLE_MAINT_DAILY_AT...).
set -eu

CMD="${1:-}"
case "$CMD" in
  migrate)
    exec itable-loader migrate
    ;;
  ingest)
    exec itable-ingest run
    ;;
  scheduler)
    # Sinh crontab từ config; ITABLE_MAINT_DAILY_AT (nếu có) ghi đè giờ trong config rồi giao cho supercronic.
    python /app/deploy/scheduler/render_crontab.py "${ITABLE_INGEST_CONFIG:-/app/config/ingest.v1.yaml}" \
      -o /tmp/crontab ${ITABLE_MAINT_DAILY_AT:+--at "$ITABLE_MAINT_DAILY_AT"}
    echo "scheduler: $(cat /tmp/crontab)"
    exec supercronic /tmp/crontab
    ;;
  *)
    echo "dùng: migrate | ingest | scheduler (nhận '$CMD')" >&2
    exit 64
    ;;
esac
