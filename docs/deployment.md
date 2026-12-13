# Triển khai demo bằng Docker Compose

Phạm vi: **môi trường demo** (một VM). Production chưa được thiết kế. Toàn bộ quy trình dưới đây **chưa được chạy thật trên Docker**; Compose, Dockerfile và script mới được kiểm tĩnh bằng test (`deploy/tests`).

## Mô hình hai máy

- **Máy dev (có mạng):** build image, đóng gói thành một thư mục.
- **VM demo:** chỉ `docker load` và `docker compose up`. Compose dùng `pull_policy: never`, nên VM không build, không pull; thiếu image thì báo lỗi rõ ràng.

## Các service

| Service | Image | Vai trò | `mem_limit` |
|---|---|---|---|
| `postgres` | `postgres:16` | CSDL (volume `pgdata`) | 2560m |
| `migrate` | `itable/ingest:<tag>` | Chạy migration một lần rồi thoát | 128m |
| `ingest` | `itable/ingest:<tag>` | `itable-ingest run`: Supervisor và chốt đợt | 3072m |
| `web` | `itable/web:<tag>` | API + giao diện (cổng 8080) | 512m |
| `scheduler` | `itable/ingest:<tag>` | Lịch dọn dẹp bằng supercronic | 192m |
| `proxy` (profile `proxy`) | `caddy:2` | Reverse proxy HTTPS tự ký | 192m |

Tổng giới hạn không kể proxy khoảng 6,4 GiB; nên dùng VM từ 8 GiB RAM. `web` và `ingest` dùng chung volume `inbox` (`/data/inbox`).

## Bước 1: build (máy dev)

```bash
ITABLE_TAG=demo deploy/scripts/build.sh
```

Script yêu cầu `web/static/index.html` đã có (dựng bằng `tools/build_static.sh <thư_mục_prototype>`); thiếu `web/static/vendor/` thì tự gọi `tools/vendor.sh` để tải thư viện frontend đã ghim. Sau đó chạy `docker compose -f docker-compose.yml -f docker-compose.build.yml build` trong `deploy/`.

## Bước 2: đóng gói

```bash
deploy/scripts/export.sh /tmp/itable-demo
```

Kết quả trong thư mục đích: `images-<tag>.tar` (web, ingest, `postgres:16`, `caddy:2`), `docker-compose.yml`, `proxy/Caddyfile`, `.env.example`, `load.sh`, `smoke.sh` và `SHA256SUMS`. Tệp `*.tar` bị `.gitignore`, không commit.

## Bước 3: chạy trên VM

```bash
cd /đường/dẫn/itable-demo
cp .env.example .env
# sửa .env: bắt buộc điền POSTGRES_PASSWORD; xem bảng biến bên dưới
./load.sh .
```

`load.sh` kiểm `SHA256SUMS`, `docker load` mọi `images-*.tar`, rồi `docker compose up -d --pull never --no-build`. Thiếu `.env` thì thoát với mã 2 và nhắc tạo.

## Bước 4: kiểm tra nhanh

```bash
PORT=8080 BASE_PATH= ./smoke.sh .
```

`smoke.sh` chờ Postgres `healthy`, gọi `GET /healthz`, kiểm trang đăng nhập (HTTP 200), in `docker compose ps` và RAM từng container (`docker stats`).

`/healthz` trả `{"ok":true}` khi DB phản hồi trong 2 giây (503 `db_down` nếu không). Container `web` dùng `/itable-web healthcheck` (image distroless không có curl).

## Biến môi trường (`.env`)

Sao chép từ `.env.example`; **không commit `.env`**.

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `POSTGRES_PASSWORD` | (bắt buộc) | Mật khẩu PostgreSQL. Chỉ dùng chữ và số vì DSN dạng `key=value`. |
| `POSTGRES_USER` / `POSTGRES_DB` | `itable` / `itable` | Tài khoản và tên database. |
| `ITABLE_TAG` | `demo` | Thẻ image `itable/web`, `itable/ingest`. |
| `TZ` | `Asia/Ho_Chi_Minh` | Múi giờ container (giờ dọn dẹp hiểu theo múi này). |
| `ITABLE_WEB_ADMIN_USER` | `admin` | Tên admin đầu tiên. |
| `ITABLE_WEB_ADMIN_PASSWORD` | (trống) | Trống: Web sinh mật khẩu ngẫu nhiên, in log một lần (`docker compose logs web`); luôn bắt đổi khi đăng nhập lần đầu. |
| `ITABLE_WEB_PUBLISH` | `8080:8080` | Cổng Web công bố ra máy chủ. |
| `ITABLE_MAINT_DAILY_AT` | `03:00` | Giờ dọn dẹp hằng ngày (HH:MM), dùng cho Web và scheduler. |
| `ITABLE_WEB_BASE_PATH` | (trống) | Tiền tố khi đặt sau proxy, ví dụ `/itable`. |
| `ITABLE_WEB_TLS` | `0` | `1` khi có HTTPS: cookie phiên thêm `Secure`. |
| `ITABLE_WEB_TRUST_PROXY` | `0` | `1` để tin `X-Forwarded-For` từ proxy (IP client trong audit, khoá đăng nhập). |
| `ITABLE_PUBLIC_HOST` | `localhost` | Tên miền hoặc IP trình duyệt dùng để vào proxy (chứng chỉ tự ký cấp cho tên này). |

Giới hạn upload của Web đặt bằng `ITABLE_WEB_MAX_UPLOAD_FILES` (mặc định 25000) và `ITABLE_WEB_MAX_UPLOAD_MB` (mặc định 512) nếu cần.

## HTTPS bằng profile `proxy`

Trong `.env`:

```text
ITABLE_WEB_TLS=1
ITABLE_WEB_TRUST_PROXY=1
ITABLE_WEB_PUBLISH=127.0.0.1:18080:8080
ITABLE_PUBLIC_HOST=<tên hoặc IP>
```

Rồi: `docker compose --env-file .env -f docker-compose.yml --profile proxy up -d`. Caddy dùng chứng chỉ tự ký (`tls internal`) ở cổng 443, chuyển HTTP 80 sang HTTPS và `reverse_proxy` tới `web:8080` kèm `X-Forwarded-Proto`, `X-Forwarded-For`. Trình duyệt sẽ cảnh báo chứng chỉ tự ký.

## Base path

Đặt `ITABLE_WEB_BASE_PATH=/itable` để phục vụ dưới tiền tố. Web tự bỏ tiền tố khỏi đường dẫn, cookie phiên có `Path` là tiền tố; `/healthz` luôn ở gốc (healthcheck không phụ thuộc cấu hình). Proxy phải giữ nguyên đường dẫn. Khi chạy `smoke.sh`, đặt `BASE_PATH=/itable`.

## Troubleshooting

| Triệu chứng | Nguyên nhân thường gặp | Cách xử lý |
|---|---|---|
| `docker compose` báo `đặt POSTGRES_PASSWORD trong .env` | `.env` thiếu hoặc rỗng | Điền `POSTGRES_PASSWORD`. |
| `load.sh`: `sha256sum` báo FAILED | File chép sang VM bị hỏng/thiếu | Chép lại thư mục đóng gói. |
| Lỗi image not found khi `up` | Chưa `docker load` hoặc sai `ITABLE_TAG` | Chạy `load.sh`; kiểm `docker images | grep itable`. |
| Service `migrate` exit khác 0, `web`/`ingest` không khởi động | DSN sai hoặc Postgres chưa healthy | `docker compose logs migrate postgres`; mật khẩu chứa ký tự đặc biệt thì đổi sang chữ và số. |
| Không biết mật khẩu admin | Để trống `ITABLE_WEB_ADMIN_PASSWORD` | `docker compose logs web` lần đầu khởi động; sau đó admin khác có thể cấp lại. |
| Đăng nhập xong bị đăng xuất ngay sau proxy HTTPS | Thiếu `ITABLE_WEB_TLS=1` (cookie không `Secure`) hoặc sai `BASE_PATH` | Kiểm hai biến này. |
| IP trong audit luôn là IP proxy | Thiếu `ITABLE_WEB_TRUST_PROXY=1` | Bật khi có proxy. |
| Container bị OOM-kill | Vượt `mem_limit` | Xem `docker stats`; giảm số worker (`config/ingest.v1.yaml`) hoặc tăng RAM VM. |
| Web trả 404 ở đường dẫn gốc | Đang đặt `ITABLE_WEB_BASE_PATH` | Truy cập `http://host:8080/<base_path>/`. |
| Trang trắng | `web/static` thiếu khi build | Dựng static bằng `tools/build_static.sh` rồi build lại. |

## Lưu ý

Image chưa được build và chưa được chạy trên Docker thật; kích thước image, thời gian khởi động và mức RAM thực tế là chưa đo. Backup/khôi phục volume PostgreSQL, giám sát và kênh cảnh báo ngoài hệ thống chưa có.
