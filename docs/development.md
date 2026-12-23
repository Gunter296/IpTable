# Phát triển

## Yêu cầu

Go 1.24, Python >= 3.11, PostgreSQL 16 (cho test DB), `git`. Docker chỉ cần khi build/chạy demo.

## Môi trường Python

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
```

`requirements.txt` gộp phụ thuộc chạy (`pydantic`, `jsonschema`, `psycopg[binary]`, `PyYAML`, `psutil`) và cài ba gói của repo ở chế độ editable (`-e ./parser -e ./loader -e ./ingest`). `requirements-dev.txt` thêm `pytest`.

## Chạy test từng gói

Chạy trong thư mục của gói (mỗi gói có `pythonpath` riêng trong `pyproject.toml`):

```bash
(cd parser && python -m pytest -q)     # không cần DB
(cd loader && python -m pytest -q)     # test cần DB tự skip nếu thiếu ITABLE_TEST_DSN
(cd ingest && python -m pytest -q)
(cd deploy && python -m pytest -q)     # kiểm tĩnh compose, script, proxy, crontab
(cd tools  && python -m pytest -q)
(cd engine && go vet ./... && go test ./...)
```

Marker: `db` (cần PostgreSQL qua `ITABLE_TEST_DSN`), `samples` (cần dữ liệu thật trong `data/`, bị bỏ qua nếu thiếu; thư mục `data/` không được commit).

## Đánh giá Parser + Loader trên một thư mục snapshot (D-283)

`tools/eval_pipeline` chạy Parser trên mọi `*.txt` của một thư mục, dựng khô các dòng Loader sẽ ghi, và (khi có `--dsn`) nạp thật vào một schema PostgreSQL tạm để đối chiếu số dòng. Kết quả: bảng trên console, `report.json`, `report.md`, điểm 0–100; mã thoát 1 khi có file FAIL. Tiêu chí chấm: [docs/diagrams/eval-pipeline-flow.html](diagrams/eval-pipeline-flow.html).

```bash
python tools/eval_pipeline "data/result 1111" -o out/eval                          # không DB
python tools/eval_pipeline "data/result 1111" -o out/eval --dsn "$ITABLE_TEST_DSN"  # có DB, schema tạm tự xoá
```

## PostgreSQL cho test

Test DB tạo **schema tạm** trong database bạn cung cấp, chạy `db/migrations/*.sql` rồi xoá schema khi xong, nên chỉ cần một database trống:

```bash
# Ví dụ: cụm PostgreSQL 16 cục bộ (dev) hoặc container
docker run -d --name itable-pg -e POSTGRES_PASSWORD=dev -e POSTGRES_DB=itable_test -p 55432:5432 postgres:16

export ITABLE_TEST_DSN='postgres://postgres:dev@127.0.0.1:55432/itable_test?sslmode=disable'
```

Dùng DSN dạng **URL** (test Go gắn thêm `search_path` vào query). Khi không đặt biến này, test DB của Go và các test đánh dấu `db` của Python được skip.

Test tích hợp của `loader` dùng binary Engine: đặt `ITABLE_ENGINE_BIN=/đường/dẫn/itable-engine` hoặc để test tự `go build` khi có Go.

## Lưu ý khi chạy test với PostgreSQL

- DSN test của Go và `loader` phải ở dạng URL (`postgres://user@host:port/db?sslmode=disable`); dạng `key=value` không chạy được.
- Test cố định số lượng finding (ví dụ `loader/tests/test_integration_engine.py`) chỉ khẳng định bộ policy lõi; khi thêm policy mới, finding tổng sẽ tăng.

## Quy ước code

- **OOP và trách nhiệm đơn:** mỗi lớp một việc (ví dụ `SnapshotReader` chỉ đọc, `SectionHasher` chỉ băm). Logic thuần đặt trong hàm/lớp không phụ thuộc DB để test nhanh.
- **Comment trên mỗi hàm/lớp:** Go có comment `// Tên ...` ngay trên từng hàm; Python có docstring cho lớp và hàm công khai. Comment viết tiếng Việt, thuật ngữ mạng giữ tiếng Anh.
- **TDD:** viết test đỏ trước (có lý do thất bại rõ), rồi mới viết code cho xanh. Test đối chiếu tài liệu (ví dụ `engine/internal/web/contract/openapi_test.go`) cũng theo cách này.
- **Không gọi iptables/nft/ssh thật:** không dùng `os/exec` (Go) hay `subprocess` (Python) tới công cụ mạng. Ngoại lệ duy nhất hợp lệ là Loader gọi binary `itable-engine` của chính dự án.
- **Format và lint:** Go phải qua `gofmt` và `go vet ./...` sạch; thêm test cho hành vi mới.
- **Không commit dữ liệu, kết quả hay secret:** `data/`, `result*/`, `*.tar`, `.env` đã nằm trong `.gitignore`; chỉ `.env.example` được commit. Fixture chỉ dùng dữ liệu tổng hợp (IP tài liệu 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, dải private).
- **Commit theo nhóm thay đổi** có mô tả rõ ràng.

## Test đối chiếu tài liệu API

`engine/internal/web/contract/openapi_test.go` đọc `docs/api/openapi.yaml` và so tập "METHOD path" với `contract.Endpoints()` (cộng `GET /healthz`). Thêm hoặc đổi endpoint thì phải cập nhật cả `contract.json`, `openapi.yaml` và test sẽ báo thiếu/thừa. Validate cú pháp OpenAPI: `pip install openapi-spec-validator` rồi `openapi-spec-validator docs/api/openapi.yaml`.
