# Ghi chú ghép frontend (Task 14, cập nhật theo D-254)

Frontend dựng từ prototype `prototype/` (hợp đồng API = mock-api.js, D-214), đã nối API thật; nguồn commit ở `web/frontend/` (thay bản trước ở D-253).

## Cấu trúc
- `web/frontend/index.html`, `css/ui-kit.css`, `js/{app,components,query-parser}.js`: giao diện Vue 3; `app.js` gọi `FWA_API.request(...)` theo hợp đồng.
- `web/static/js/api-client.js`: `window.FWA_API` (fetch cookie + CSRF, `form` cho upload multipart). Thay `mock-api.js`/`mock-data.js` (không đưa vào bản build).
- `prototype/`: bản gốc do người dùng cung cấp, giữ nguyên; `web/frontend/` là bản đã sửa.
- Sơ đồ luồng chạy: `docs/diagrams/frontend-flow.html`.

## Dựng bản chạy
Stage `static` trong `deploy/web.Dockerfile` chạy `tools/vendor.sh` (cần mạng) rồi `tools/build_static.sh` (nguồn `web/frontend`), D-257; không cần chạy tay trước `up -d --build`. `web/static/` và `vendor/` không commit.

## Khác prototype
- Bỏ khung thử vai trò/500, tài khoản mẫu; thay `DB.*` bằng API; đợt nạp từ `GET /api/batches`; chưa có đợt thì hiện banner "Chưa có đợt dữ liệu nào".
- Phiên: khôi phục bằng `GET /api/me`; mật khẩu tạm (must_change) bị đưa về trang `#/change-password` (D-255), không gọi API nào khác; đổi xong mới nạp đợt rồi vào Tổng quan.
- Sửa 3 chỗ D-215: `exportAuditCSV` (CSV từ server), `onFolderSelect` (`POST /api/uploads` nhiều file), nút "Đóng cưỡng bức" (`POST .../force-close`).
- Host mặc định cho Chi tiết/So sánh/Graph = host đầu tiên của đợt.

## Kiểm tra
Đã chạy Chromium với server giả theo `engine/internal/web/contract/fixtures/contract.json`: đăng nhập rồi mở 19 route, không có lỗi Vue/JS (trừ cạnh fixture graph trỏ nút không tồn tại). `node --test web/static/js/api-client.test.mjs`. Chưa chạy walk-through trên backend thật.

## Hai giao diện cạnh nhau (D-261, thay phần cấu trúc của D-260)
| Phiên bản | Nguồn | URL giao diện | URL API |
|---|---|---|---|
| v1 | `web/frontend-v1/` | `/v1/` (và `/` mặc định) | `/v1/api/...` (`/api/...` ở gốc vẫn chạy) |
| prototype (đã nối API) | `web/frontend/` | `/proto/` | `/proto/api/...` |

Hai bản dùng chung một backend và một router: Server bỏ tiền tố `/v1` hoặc `/proto` trước khi vào router (`engine/internal/web/server/version.go`), nên nghiệp vụ không đổi. `api-client.js` suy tiền tố từ URL script nên mỗi UI tự gọi đúng API của nó; cookie phiên dùng chung. v1 chỉ đổi lớp trình bày (D-260): sidebar cố định, xám lạnh + teal, font IBM Plex. Đã chụp màn hình v1 trên harness mock và chạy `go test ./internal/web/server` (có test định tuyến phiên bản); chưa chạy docker build và backend thật.
