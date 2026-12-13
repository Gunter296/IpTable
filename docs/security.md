# Bảo mật của Web

Tài liệu mô tả hành vi của `itable-web` theo code hiện tại (`engine/internal/web/auth`, `server`, `ops`). Đây là mô hình cho demo; production chưa được rà soát.

## Mật khẩu

- Băm bằng **argon2id**, tham số `m=64 MiB, t=3, p=2`, salt ngẫu nhiên 16 byte, lưu dạng chuỗi PHC (`$argon2id$v=19$...`). So sánh theo thời gian hằng.
- Giới hạn 4 lần băm đồng thời để container 512 MiB không cạn RAM.
- Khi tên đăng nhập không tồn tại vẫn băm một giá trị giả để cân bằng thời gian (chống dò tên).
- Mật khẩu mới tối thiểu **12 ký tự** và khác mật khẩu cũ.
- Mật khẩu tạm (tạo tài khoản, cấp lại) dài 16 ký tự từ `crypto/rand`, bỏ ký tự dễ nhầm, hiển thị một lần, hết hạn sau 72 giờ; tài khoản phải đổi mật khẩu ở lần đăng nhập đầu (`must_change`).
- Admin đầu tiên được tạo khi chưa có user (`ITABLE_WEB_ADMIN_USER`, `ITABLE_WEB_ADMIN_PASSWORD`); để trống mật khẩu thì sinh ngẫu nhiên, in ra stderr đúng một lần và luôn bắt đổi.

## Đăng nhập, khoá tài khoản, phiên

- Sau **10** lần sai liên tiếp, tài khoản bị khoá tạm **15 phút** (`423 account_locked`); admin có thể mở khoá. Các mức này cấu hình được qua `ITABLE_WEB_LOCK_THRESHOLD`, `ITABLE_WEB_LOCK_MINUTES`.
- Token phiên là 32 byte ngẫu nhiên; DB chỉ lưu **SHA-256** của token. Phiên hết hạn trượt (mặc định **8 giờ**, `ITABLE_WEB_SESSION_HOURS`); khoá tài khoản thu hồi mọi phiên của nó.
- Cookie `itable_session`: `HttpOnly`, `SameSite=Strict`, `Secure` khi `ITABLE_WEB_TLS=1`, `Path` là base path (hoặc `/`).
- IP client chỉ lấy từ `X-Forwarded-For` khi `ITABLE_WEB_TRUST_PROXY=1`; mặc định dùng địa chỉ kết nối.
- Tài khoản `must_change` chỉ được gọi `logout`, `GET /api/me`, `POST /api/me/password`; endpoint khác trả `403 must_change_password`.

## CSRF

Mọi request ghi (không phải GET/HEAD/OPTIONS), trừ `POST /api/login`, phải có header `X-CSRF-Token`. Token được suy từ token phiên bằng SHA-256 (`itable-csrf:` + token) nên gắn chặt với phiên, không lưu thêm; client lấy từ phản hồi `login` hoặc `GET /api/me`. Sai/thiếu: `403 csrf_invalid` (so sánh theo thời gian hằng). Cookie `SameSite=Strict` là lớp bảo vệ bổ sung.

## RBAC

Ba vai trò xếp bậc `viewer` < `operator` < `admin`; mỗi endpoint có vai trò tối thiểu (ghi trong `x-min-role` của [openapi.yaml](api/openapi.yaml)). Thứ tự middleware: phiên, `must_change`, vai trò, CSRF, audit.

| Vai trò | Quyền |
|---|---|
| `viewer` | Xem đợt, host, rule, finding, đồ thị, cấu hình rủi ro, ngoại lệ; Forensic trace; đổi mật khẩu của mình. |
| `operator` | Thêm: upload snapshot, sinh script thu thập, requeue/đóng cưỡng bức đợt, trạng thái và sự kiện vận hành, bật/tắt dọn dẹp, phân tích lại host, tính lại bố cục đồ thị, hiện giá trị secret. |
| `admin` | Thêm: quản lý tài khoản (tạo, đổi vai trò, khoá, cấp lại mật khẩu, mở khoá), xem/xuất audit, tạo/thu hồi ngoại lệ, sửa và áp dụng cấu hình rủi ro. |

Không thể hạ vai trò hoặc khoá admin hoạt động cuối cùng (`409 last_admin`). Bản nháp cấu hình rủi ro chỉ hiện cho admin.

## Audit

Các thao tác ghi (và truy vết, hiện secret) ghi một dòng audit: người thực hiện, vai trò, hành động, đối tượng, kết quả (`ok`, `denied`, `error`), IP. Từ chối vì thiếu quyền cũng được ghi (`denied`). Nội dung nhạy cảm (mật khẩu) không vào audit. Admin xem bằng `GET /api/audit` và xuất CSV (tối đa 100.000 dòng). Giữ audit theo retention (mặc định 365 ngày, `config/ingest.v1.yaml`).

## Che secret

Giá trị nhạy cảm (ví dụ fingerprint khoá SSH ở tab truy cập) bị che trong phản hồi tab; response ghi cột bị che (`masked_cols`). Chỉ `operator` trở lên gọi `POST /api/hosts/{h}/reveal` để xem giá trị, và mỗi lần xem được ghi audit.

## Upload

`POST /api/uploads` (operator, CSRF):

- Đọc multipart theo luồng, ghi vào **thư mục tạm riêng** (tên ngẫu nhiên, quyền `0700`; file `0600`) trước khi xếp hàng.
- Chỉ nhận file `.txt`; tên file bị chuẩn hoá (bỏ mọi thành phần thư mục kể cả `\`), loại tên bắt đầu bằng `.`, tên có ký tự điều khiển hoặc tên `READY`. Trùng tên trong một lần tải bị từ chối.
- Giới hạn số file và dung lượng (`ITABLE_WEB_MAX_UPLOAD_FILES`, `ITABLE_WEB_MAX_UPLOAD_MB`); vượt thì `413 too_large` và dọn thư mục tạm.
- Tính SHA-256 từng file, bỏ qua file đã biết.
- Web **không thực thi** nội dung file; Parser chỉ đọc văn bản.

Thân JSON bị giới hạn 1 MiB mặc định (`http.MaxBytesReader`). Script thu thập chỉ được sinh thành văn bản (`POST /api/collect-script`), không chạy và không SSH.

## Header an toàn

Mọi phản hồi gắn: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, và `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'`. (`'unsafe-eval'` và `'unsafe-inline'` còn cần cho frontend hiện tại; nên siết lại khi đổi frontend.) Phản hồi API đặt `Cache-Control: no-store`. File mock của frontend bị chặn không phục vụ. Lỗi 500 không lộ chi tiết nội bộ.

## Việc chưa làm

Kiểm thử xâm nhập, giới hạn tốc độ theo IP ngoài cơ chế khoá tài khoản, xoay khoá phiên, 2FA và rà soát cho production chưa thực hiện.
