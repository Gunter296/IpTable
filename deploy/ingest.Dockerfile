# Image itable/ingest: Engine (Go) + Loader + Ingest + Parser (Python) + supercronic; dùng cho migrate / ingest / scheduler.
# Build ở máy dev có mạng (docker compose -f docker-compose.yml -f docker-compose.build.yml build); VM chỉ docker load.
# Dựng từ thư mục gốc kho mã. Mã Python chạy từ nguồn (PYTHONPATH) để Loader tìm db/migrations và config đúng chỗ.
FROM golang:1.24 AS build
WORKDIR /src/engine
COPY engine/go.mod engine/go.sum ./
RUN go mod download
COPY engine/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/itable-engine ./cmd/itable-engine

# Stage lấy supercronic: dùng deploy/vendor/supercronic-linux-amd64 nếu có, không thì tải có retry. Luôn kiểm SHA256 (D-252).
FROM python:3.12-slim AS supercronic
ARG SUPERCRONIC_VERSION=v0.2.33
ARG SUPERCRONIC_SHA256=feefa310da569c81b99e1027b86b27b51e6ee9ab647747b49099645120cfc671
COPY deploy/vendor/ /vendor/
COPY deploy/scripts/fetch_supercronic.py /fetch_supercronic.py
RUN python /fetch_supercronic.py \
    "https://github.com/aptible/supercronic/releases/download/${SUPERCRONIC_VERSION}/supercronic-linux-amd64" \
    "${SUPERCRONIC_SHA256}" /vendor/supercronic-linux-amd64 /supercronic

FROM python:3.12-slim
COPY --from=supercronic /supercronic /usr/local/bin/supercronic
RUN pip install --no-cache-dir "psycopg[binary]>=3.1" "pydantic>=2" "jsonschema>=4" "PyYAML>=6" "psutil>=5"
COPY --from=build /out/itable-engine /usr/local/bin/itable-engine
WORKDIR /app
COPY loader/itable_loader /app/loader/itable_loader
COPY parser/itable_parser /app/parser/itable_parser
COPY ingest/itable_ingest /app/ingest/itable_ingest
COPY schemas /app/schemas
COPY config/ingest.v1.yaml config/policy.v1.yaml config/sections.v1.json /app/config/
COPY db/migrations /app/db/migrations
COPY deploy/scheduler/render_crontab.py /app/deploy/scheduler/render_crontab.py
COPY deploy/ingest-entrypoint.sh /ingest-entrypoint.sh
RUN printf '#!/bin/sh\nexec python -m itable_loader "$@"\n' > /usr/local/bin/itable-loader \
 && printf '#!/bin/sh\nexec python -m itable_ingest "$@"\n' > /usr/local/bin/itable-ingest \
 && chmod 0755 /usr/local/bin/itable-loader /usr/local/bin/itable-ingest /ingest-entrypoint.sh
ENV PYTHONPATH=/app/loader:/app/parser:/app/ingest PYTHONUNBUFFERED=1 \
    ITABLE_ENGINE=/usr/local/bin/itable-engine ITABLE_SCHEMAS=/app/schemas ITABLE_INGEST_CONFIG=/app/config/ingest.v1.yaml
# Thư mục inbox thuộc 65532 để volume mới kế thừa quyền ghi (cùng uid với image web).
RUN mkdir -p /data/inbox && chown 65532:65532 /data/inbox
USER 65532
ENTRYPOINT ["/ingest-entrypoint.sh"]
