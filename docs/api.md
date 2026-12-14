# API của itable-web

Đặc tả đầy đủ: [api/openapi.yaml](api/openapi.yaml) (OpenAPI 3.0.3, 42 endpoint trong contract cộng `GET /healthz`). Xem bằng Swagger UI: [api/index.html](api/index.html) (mở qua `python3 -m http.server` trong `docs/api`; trang tải swagger-ui-dist 5.17.14 từ CDN và chỉ để đọc tài liệu).

Tài liệu được test Go (`engine/internal/web/contract/openapi_test.go`) đối chiếu với danh sách endpoint của contract `engine/internal/web/contract/fixtures/contract.json`, nên không lệch về tập "METHOD path".

## Nhóm endpoint

| Tag | Nội dung | Vai trò tối thiểu |
|---|---|---|
| Health | `GET /healthz` | không cần đăng nhập |
| Auth | login, logout, `me`, đổi mật khẩu | public / viewer |
| Users, Audit | quản lý tài khoản, nhật ký | admin |
| Batches | danh sách và tổng quan đợt | viewer |
| Hosts, Rules, Findings, Graph | dữ liệu phân tích | viewer (một số thao tác operator/admin) |
| Forensic | `POST /api/trace` | viewer |
| Ops | upload, hàng đợi, sự kiện, sinh script | operator |
| RiskConfig | cấu hình rủi ro (nháp, áp dụng) | viewer đọc, admin ghi |
| Reanalyze | phân tích lại host | operator |

## Xác thực, cookie và CSRF

1. `POST /api/login` với `{username, password}`. Thành công: server đặt cookie `itable_session` (HttpOnly, SameSite=Strict) và trả `{user, csrf}`.
2. Mọi request sau gửi cookie. Request ghi (POST/PUT/PATCH) phải thêm header `X-CSRF-Token: <csrf>`. Lấy lại token bằng `GET /api/me`.
3. `POST /api/logout` xoá phiên.

Ví dụ với `curl` (chạy trên máy của bạn tới Web đang chạy; thay tên và mật khẩu):

```bash
curl -s -c cj.txt -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<mật khẩu>"}' http://127.0.0.1:8080/api/login
CSRF=$(curl -s -b cj.txt http://127.0.0.1:8080/api/me | python3 -c 'import sys,json;print(json.load(sys.stdin)["csrf"])')
curl -s -b cj.txt -H "X-CSRF-Token: $CSRF" -H 'Content-Type: application/json' \
  -d '{"q":"src=198.51.100.7 AND dst=10.9.0.11 AND proto=tcp AND dport=22"}' http://127.0.0.1:8080/api/trace
```

Dưới base path, thêm tiền tố vào mọi đường dẫn (trừ `/healthz`). Chi tiết bảo mật: [security.md](security.md).

## Quy ước chung

- **Đợt:** nhiều endpoint nhận `?batch=<id>`; bỏ trống là đợt mới nhất.
- **Phân trang:** `page` (từ 1), `page_size` (kẹp 1..200); phản hồi `{items, total, page, page_size}`. Mặc định mỗi trang khác nhau theo endpoint (ví dụ hosts 10, findings 50, audit 15). `GET /api/rules/search` cố định 15 dòng. Frontend luôn gửi `page_size=15` cho mọi bảng.
- **Thời gian:** chuỗi hiển thị theo giờ Sài Gòn (`dd/mm/yyyy hh:mm`); ngày lọc dạng `YYYY-MM-DD`.
- **Mã định danh dạng chuỗi có tiền tố:** `u<số>` (user), `EX-<số>` (ngoại lệ), `EV-<số>` (sự kiện), `BF-<số>` (file của đợt), `AU-<số>` (audit).
- **Ngôn ngữ truy vấn** (`q` của rules/search và trace): điều kiện `trường op giá trị` nối bằng AND/OR (trace chỉ AND). Lỗi cú pháp trả `400 query_syntax` kèm `field` và `pos` (vị trí ký tự).
- **Thời gian chờ:** truy vấn rule quá 10 giây trả `504 query_timeout`; trace có hạn 60 giây.

## Quy ước lỗi

Mọi lỗi có dạng:

```json
{"error": {"code": "validation_error", "message": "Thông báo tiếng Việt", "field": "tên_trường", "pos": 12}}
```

`field` và `pos` chỉ có khi áp dụng. Mã thường gặp:

| HTTP | `code` | Ý nghĩa |
|---|---|---|
| 400 | `validation_error`, `query_syntax`, `weak_password`, `invalid_user`, `too_many_hosts`, `too_many_rows` | Dữ liệu gửi lên sai |
| 401 | `unauthorized`, `bad_credentials`, `temp_expired` | Chưa đăng nhập, phiên hết hạn, sai thông tin |
| 403 | `forbidden`, `csrf_invalid`, `must_change_password` | Thiếu quyền, sai CSRF, phải đổi mật khẩu |
| 404 | `not_found` | Không có đối tượng |
| 409 | `last_admin`, `username_taken`, `already_revoked`, `no_draft`, `batch_completed`, `latest_batch_only`, `not_ackable` | Xung đột trạng thái |
| 413 | `too_large` | Upload vượt giới hạn |
| 423 | `account_locked` | Tài khoản tạm khoá |
| 500 / 503 / 504 | `internal`, `db_down`, `query_timeout` | Lỗi hệ thống |

## Cập nhật tài liệu

Thêm hoặc đổi endpoint: cập nhật handler, `fixtures/contract.json`, `docs/api/openapi.yaml`; chạy `cd engine && go test ./internal/web/contract/` (test báo endpoint thiếu/thừa). Kiểm cú pháp OpenAPI bằng `openapi-spec-validator`.
