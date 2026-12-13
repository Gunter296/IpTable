# Ghi chú ghép frontend (Task 14, cập nhật theo D-253)

Theo D-253: frontend đã nối API thật. Nguồn nằm ở `web/frontend/` (đã commit); không còn dùng `js/data.js` hay `mock-api.js`.

## Cấu trúc
- `web/frontend/index.html`, `css/ui-kit.css`: giao diện (Vue 3 template, Tailwind, ECharts, Cytoscape).
- `web/frontend/js/store.js`: lớp `Mapper` (đổi phản hồi API sang hình dạng giao diện, hàm thuần) và `DataService` (gọi `FWA_API.request`).
- `web/frontend/js/app.js`: đăng nhập, router băm, trạng thái từng màn; `components.js`: AppIcon, StatusPill, biểu đồ, CytoGraph.
- `web/static/js/api-client.js`: `window.FWA_API` (fetch có cookie + CSRF, `form` cho upload multipart).
- Sơ đồ luồng chạy: `docs/diagrams/frontend-flow.html`.

## Dựng bản chạy
1. `tools/vendor.sh` (cần mạng) tạo `web/static/vendor/`.
2. `tools/build_static.sh` chép `web/frontend` vào `web/static/` (đổi CDN thành `vendor/...`). Bản chép và `vendor/` không commit (xem `web/static/.gitignore`).
3. Image Web (`deploy/web.Dockerfile`) nhúng `web/static`.

## Kiểm tra
- `node --test web/static/js/api-client.test.mjs web/frontend/js/store.test.mjs` (Mapper đối chiếu `contract.json`).
- Đã chạy trình duyệt (Chromium, Playwright) với server giả theo `engine/internal/web/contract/fixtures/contract.json`: đăng nhập rồi mở 20 route, không có lỗi Vue/JS. Chưa chạy walk-through 17 màn trên backend thật.

## Đợt nối theo màn
0. Hạ tầng: đăng nhập, phiên, chọn đợt, xử lý lỗi (401, `must_change_password`).
1. Tổng quan, Danh sách host, Chi tiết host (9 tab).
2. Findings, Anomaly, Whitelist, Chi tiết rule, Tìm rule.
3. Forensic, Graph (Lân cận), So sánh snapshot.
4. Nạp dữ liệu (upload, requeue, force-close, script thu thập), Cấu hình rủi ro, Người dùng, Giám sát, Tài khoản, Audit.

## Khác biệt so với prototype (API không có dữ liệu tương ứng)
- "Cluster" = nhãn đầu tiên của host; "Vai trò" = các nhãn còn lại.
- Xu hướng theo đợt (không phải 24h/7d/30d); bỏ cột xu hướng từng host và số Low của host; thêm điểm và hạng.
- Anomaly: chỉ có finding che rule và chain không tới được; tab Diagnostic dựa trên mã policy.
- Route host dùng tên host (`#/host/<tên>`); chi tiết rule `#/rule/<host>/<fp>`; so sánh `#/diff/<host>`.

## Việc còn lại
- Graph Toàn cảnh (WebGL, `GET /api/graph/overview`, D-211) chưa làm.
- Danh sách host/finding tải tối đa 1.000 dòng mỗi lần (`MAX_ROWS` trong `store.js`); cần phân trang phía server nếu hơn.
- Walk-through 17 màn trên backend thật sau khi triển khai.
