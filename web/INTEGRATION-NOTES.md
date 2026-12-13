# Ghi chú ghép frontend (Task 14)

- `tools/build_static.sh <prototype> [đích]` chép prototype vào `web/static/`, thay thẻ CDN bằng `/vendor/...`, nạp `js/api-client.js` thay `data.js`/`mock-api.js`. Bản chép và `vendor/` không được commit (xem `web/static/.gitignore`).
- `tools/vendor.sh` cần mạng; chưa chạy ở môi trường này (không có mạng ra ngoài) nên `web/static/vendor/` chưa có.
- Prototype hiện có (`claude/web/mockup/test3.1-original`) dùng dữ liệu giả `js/data.js` trực tiếp, KHÔNG gọi `window.FWA_API`; không có `mock-api.js`, `query-parser.js`. Vì vậy `app.js` phải được sửa để gọi `FWA_API.request(...)` theo bảng hợp đồng; việc này chưa làm (xem D-244).
- Frontend cần sửa: `exportAuditCSV` (tải phản hồi `POST /api/audit/export`), `onFolderSelect` (gọi `POST /api/uploads`), nút "Đóng cưỡng bức" (`POST /api/batches/{id}/force-close`).
- Chưa chạy được walk-through 17 màn trên backend thật (cần frontend đã nối API và vendor/). Việc cần làm khi có.
