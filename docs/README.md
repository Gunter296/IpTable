# Tài liệu ItableV2

| Tài liệu | Nội dung |
|---|---|
| [../README.md](../README.md) | Giới thiệu, kiến trúc tóm tắt, quick start dev và demo |
| [architecture.md](architecture.md) | Thành phần, luồng dữ liệu, 3 tầng dữ liệu, `input_hash`, tái dùng run |
| [development.md](development.md) | Dựng môi trường, chạy test từng gói, PostgreSQL test, quy ước code |
| [deployment.md](deployment.md) | Demo Docker Compose từng bước, biến `.env`, proxy HTTPS, base path, troubleshooting |
| [policies.md](policies.md) | Các policy đã cài trong Engine: mã, nhóm, severity mặc định, mô tả |
| [security.md](security.md) | Mật khẩu argon2id, phiên, CSRF, RBAC, upload, header an toàn |
| [api.md](api.md) | Giới thiệu API, cookie/CSRF, quy ước lỗi, phân trang |
| [api/openapi.yaml](api/openapi.yaml) | Đặc tả OpenAPI 3.0.3 của `itable-web` (42 endpoint + `/healthz`) |
| [api/index.html](api/index.html) | Swagger UI nạp `openapi.yaml` (chỉ để xem; cần Internet để tải swagger-ui-dist từ CDN) |
| [diagrams/overview.architecture.html](diagrams/overview.architecture.html) | Kiến trúc tổng quát (tương tác; bấm node để sang sơ đồ con) |
| [diagrams/dataflow.html](diagrams/dataflow.html) | Đường đi dữ liệu từ snapshot đến finding/edge |
| [diagrams/ingest-sequence.html](diagrams/ingest-sequence.html) | Trình tự nạp một đợt |
| [diagrams/graph.html](diagrams/graph.html) | Đồ thị mã dựng bằng graphify (nặng ~6 MB) |

Xem Swagger UI cục bộ: `cd docs/api && python3 -m http.server 8000` rồi mở `http://127.0.0.1:8000/`.
