# ItableV2

ItableV2 là hệ thống **quản lý tài sản mạng** và **phân tích rule iptables/nftables** từ các bản snapshot do script thu thập trên từng máy chủ. Hệ thống hỗ trợ rà soát cấu hình tường lửa (policy), theo dõi thay đổi giữa các lần thu thập và hỗ trợ **forensic** (truy vết một luồng gói qua rule đã lưu).

Nguyên tắc cốt lõi: ItableV2 **chỉ đọc snapshot** (file `.txt`). Không thành phần nào chạy `iptables`, `nft`, `ssh` hay bất kỳ công cụ mạng nào trên máy thật; Web chỉ *sinh văn bản* script thu thập để người vận hành tự chạy.

## Kiến trúc

```text
 Snapshot .txt ──► Ingestion ──► Parser ──► Loader ──► PostgreSQL ◄──► Engine ──► Web (API + UI)
 (máy chủ thu)     (hàng đợi,    (txt →     (3 tầng     (nguồn dữ     (policy,    (itable-web,
                    đợt, retry)   JSON)      dữ liệu)    liệu duy      trace,      session, RBAC)
                                                         nhất)         input_hash)
```

| Thành phần | Công nghệ | Vai trò |
|---|---|---|
| `parser/` | Python | Đọc file snapshot, cắt section, dựng rule canonical, tính hash. Không DB, không gọi lệnh hệ thống. |
| `loader/` | Python | Nạp vào PostgreSQL theo 3 tầng, vòng đời finding/edge, gọi Engine, dọn dẹp theo retention. |
| `ingest/` | Python | Điều phối: quét đợt, hàng đợi việc, worker/retry, chốt đợt, lịch dọn dẹp. |
| `engine/` | Go | `itable-engine` (đánh giá policy, `run` theo snapshot trong DB, `eval` trên JSON, trace) và `itable-web` (API + file tĩnh). |
| `db/migrations/` | SQL | Schema PostgreSQL (migration tuần tự). |
| `deploy/` | Docker/Compose | Compose demo, Dockerfile, script build/xuất/nạp/smoke. |

Chi tiết: [docs/architecture.md](docs/architecture.md) (sơ đồ tương tác: [kiến trúc tổng quát](docs/diagrams/overview.architecture.html), [đường đi dữ liệu](docs/diagrams/dataflow.html), [trình tự nạp một đợt](docs/diagrams/ingest-sequence.html), [đồ thị mã](docs/diagrams/graph.html)).

## Cấu trúc thư mục

```text
ItableV2/
├── parser/        gói Python itable_parser (+ tests)
├── loader/        gói Python itable_loader (+ tests)
├── ingest/        gói Python itable_ingest (+ tests, bench)
├── engine/        module Go: cmd/itable-engine, cmd/itable-web, internal/*
│   └── internal/  policy, evaluator, walk, reach, trace, adapter, writer, web/* ...
├── db/migrations/ schema PostgreSQL
├── schemas/       JSON Schema của các contract (engine-input, finding, edge, ...), web-api.v1.yaml
├── config/        policy.v1.yaml, ingest.v1.yaml, sections.v1.json
├── deploy/        docker-compose*.yml, Dockerfile, proxy/, scheduler/, scripts/, tests/
├── tools/         script phụ trợ (dựng static, vendor, sinh fixture)
├── testdata/      snapshot/golden/SQL mẫu tổng hợp (không phải dữ liệu thật)
├── web/static/    frontend tĩnh (api-client.js; phần còn lại dựng từ prototype)
├── docs/          tài liệu (mục lục: docs/README.md), docs/api/openapi.yaml
├── requirements.txt, requirements-dev.txt
└── .env.example   mẫu biến môi trường cho Compose
```

## Yêu cầu

| Hạng mục | Yêu cầu |
|---|---|
| Go | 1.24 (build/test `engine/`) |
| Python | >= 3.11 (parser, loader, ingest) |
| PostgreSQL | 16 (test DB và chạy thật) |
| Docker | Docker Engine + Compose v2 (chỉ cho demo; máy VM chạy demo không cần build) |
| RAM | Demo Compose đặt giới hạn bộ nhớ tổng khoảng 6,4 GiB cho các service (xem [docs/deployment.md](docs/deployment.md)); nên dùng VM từ 8 GiB. Dev thuần test: vài trăm MiB. |
| Đĩa | Vài GiB cho image và volume PostgreSQL; volume `inbox` tăng theo lượng snapshot (chưa đo trên dữ liệu thật). |

## Quick start cho dev

```bash
# 1) Python: môi trường ảo và phụ thuộc (parser, loader, ingest ở chế độ editable)
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt

# 2) Test không cần DB
(cd parser && python -m pytest -q)
(cd engine && go vet ./... && go test ./...)

# 3) Test cần PostgreSQL 16: đặt DSN dạng URL tới một database trống dành cho test
export ITABLE_TEST_DSN='postgres://USER:PASS@127.0.0.1:5432/itable_test?sslmode=disable'
(cd loader && python -m pytest -q)
(cd ingest && python -m pytest -q)
(cd engine && go test ./...)
```

Khi không đặt `ITABLE_TEST_DSN`, test cần DB tự động bị bỏ qua (skip); mỗi test tạo schema tạm rồi xoá. Test tích hợp của `loader` dùng binary `itable-engine`: đặt `ITABLE_ENGINE_BIN`, hoặc để test tự `go build` khi có Go. Xem [docs/development.md](docs/development.md).

## Quick start demo bằng Docker

Quy trình tách làm hai máy: **máy dev có mạng** build image và đóng gói; **VM demo** chỉ `docker load` rồi chạy (không build, không pull).

```bash
# Máy dev (có mạng)
# Frontend tĩnh được dựng trong Dockerfile từ web/frontend-v1 (v1) và web/frontend (prototype ở /proto/) (D-257, D-261), máy build cần mạng
ITABLE_TAG=demo deploy/scripts/build.sh            # build itable/web:demo và itable/ingest:demo
deploy/scripts/export.sh /tmp/itable-demo          # docker save + compose + proxy + .env.example + SHA256SUMS

# Chép thư mục /tmp/itable-demo sang VM, rồi trên VM:
cd /đường/dẫn/itable-demo
cp .env.example .env && nano .env                  # bắt buộc điền POSTGRES_PASSWORD (chỉ chữ và số)
./load.sh .                                        # kiểm SHA256SUMS, docker load, docker compose up -d
PORT=8080 ./smoke.sh .                             # kiểm Postgres, /healthz, trang đăng nhập, RAM
```

Web mặc định ở `http://<VM>:8080/`. Tài khoản admin đầu tiên lấy từ `ITABLE_WEB_ADMIN_USER` / `ITABLE_WEB_ADMIN_PASSWORD`; để trống mật khẩu thì Web sinh ngẫu nhiên, in vào log đúng một lần và bắt đổi khi đăng nhập. Bật HTTPS tự ký bằng profile `proxy`, đặt base path, xử lý sự cố: xem [docs/deployment.md](docs/deployment.md).

Build lỗi mạng (`unexpected EOF`, timeout github.com/gcr.io): đặt `COMPOSE_PARALLEL_LIMIT=1`, build từng service, hoặc đặt sẵn `supercronic-linux-amd64` vào `deploy/vendor/`; chi tiết ở mục "Build lỗi do mạng" trong [docs/deployment.md](docs/deployment.md).

## Lưu ý: những điều chưa kiểm chứng

- **Docker chưa được chạy thật.** Compose, Dockerfile và các script chỉ được kiểm tĩnh (test pytest/Go); chưa build image và chưa `docker compose up` trên máy thật.
- **Chưa có dữ liệu thật.** Mọi fixture/golden đều là dữ liệu tổng hợp; hành vi trên snapshot thật, hiệu năng và dung lượng chưa đo.
- **Frontend chưa kiểm tra đủ trên backend thật.** Giao diện v1 ở `web/frontend-v1/` và prototype ở `web/frontend/` đã nối API (D-253, D-254) và được dựng trong Dockerfile (D-257); mới chạy thử với server giả theo `contract.json`.
- Một số test hiện đỏ khi chạy với PostgreSQL thật trên nhánh main (xem [docs/development.md](docs/development.md), mục "Test đang đỏ đã biết").

## Tài liệu

- [docs/README.md](docs/README.md): mục lục
- [docs/architecture.md](docs/architecture.md): kiến trúc, luồng dữ liệu, 3 tầng dữ liệu, `input_hash`
- [docs/development.md](docs/development.md): môi trường dev, test, quy ước code
- [docs/deployment.md](docs/deployment.md): triển khai demo bằng Docker Compose
- [docs/policies.md](docs/policies.md): danh sách policy
- [docs/security.md](docs/security.md): xác thực, CSRF, RBAC, upload
- [docs/api.md](docs/api.md) và [docs/api/openapi.yaml](docs/api/openapi.yaml): API (xem bằng Swagger UI: [docs/api/index.html](docs/api/index.html))
