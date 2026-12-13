# Image Web: build Go tĩnh rồi chạy trong distroless; web/static (đã chạy tools/build_static.sh + vendor.sh) được chép vào /static.
# Dựng từ thư mục gốc kho mã: docker build -f deploy/web.Dockerfile -t itable-web .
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
COPY web/static /static
# Thư mục inbox thuộc nonroot để volume mới kế thừa quyền ghi.
COPY --from=build --chown=65532:65532 /tmp /data/inbox
ENV ITABLE_WEB_STATIC=/static ITABLE_WEB_LISTEN=0.0.0.0:8080 ITABLE_SCHEMAS=/schemas \
    ITABLE_POLICY_YAML=/config/policy.v1.yaml ITABLE_WEB_INBOX=/data/inbox ITABLE_WEB_UPLOAD_DIR=/data/inbox/_upload
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/itable-web"]
