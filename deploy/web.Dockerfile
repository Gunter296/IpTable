# Image Web: dựng frontend (vendor.sh + build_static.sh: v1 từ web/frontend-v1 ở gốc /, prototype từ web/frontend ở /proto/; D-261) và Go tĩnh, chạy trong distroless (D-257).
# Dựng từ thư mục gốc kho mã: docker build -f deploy/web.Dockerfile -t itable-web .
# Stage frontend: tải thư viện ghim (cần mạng khi build) rồi dựng web/static từ web/frontend; không cần chạy tay trên máy host.
FROM debian:12-slim AS static
RUN apt-get update && apt-get install -y --no-install-recommends bash curl ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY tools/vendor.sh tools/build_static.sh tools/
RUN tools/vendor.sh
COPY web/frontend web/frontend
COPY web/frontend-v1 web/frontend-v1
COPY web/static/js/api-client.js web/static/js/api-client.js
# v1 ở gốc (/ và /v1/), prototype ở /proto/ (vendor + api-client chép kèm vì đường dẫn tương đối).
RUN tools/build_static.sh \
    && tools/build_static.sh web/frontend web/static/proto \
    && cp web/static/js/api-client.js web/static/proto/js/ \
    && cp -r web/static/vendor web/static/proto/vendor

FROM golang:1.24 AS build
WORKDIR /src/engine
COPY engine/go.mod engine/go.sum ./
RUN go mod download
COPY engine/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/itable-web ./cmd/itable-web

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/itable-web /itable-web
COPY schemas /schemas
COPY config/policy.v1.yaml /config/policy.v1.yaml
COPY --from=static /src/web/static /static
# Thư mục inbox thuộc nonroot để volume mới kế thừa quyền ghi.
COPY --from=build --chown=65532:65532 /tmp /data/inbox
ENV ITABLE_WEB_STATIC=/static ITABLE_WEB_LISTEN=0.0.0.0:8080 ITABLE_SCHEMAS=/schemas \
    ITABLE_POLICY_YAML=/config/policy.v1.yaml ITABLE_WEB_INBOX=/data/inbox ITABLE_WEB_UPLOAD_DIR=/data/inbox/_upload
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/itable-web"]
