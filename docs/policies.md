# Policy

Danh sách policy đã cài trong `engine/internal/policy` (đăng ký ở `policy.Registry()`), cấu hình mặc định ở `config/policy.v1.yaml`. Chi tiết kỹ thuật (điều kiện, evidence) nằm trong code từng policy.

**Cách đọc:**

- *Nhóm* (`group`): `exposure` (phơi lộ), `chain_host` (cấu trúc chain/host), `anomaly` (bất thường quan hệ rule), `ops` (vận hành).
- *Severity mặc định* là mức Engine gán khi cấu hình không ghi đè; nhiều policy chọn mức theo ngữ cảnh nên ghi cả khoảng. Mức hiển thị trong Web có thể đổi bằng cấu hình rủi ro (`/api/risk-config`).
- Nhiều policy phơi lộ **dùng chung một bộ phân loại nguồn** (nguồn public, mọi nguồn, private rộng, dải giả private...) trên tập nguồn *tới được* sau khi đi qua chain; vì vậy cùng một rule có thể sinh nhiều mã tuỳ phần nguồn.
- *Partial*: khi dữ liệu đầu vào thiếu (ví dụ thiếu routes, bảng capture không đầy đủ), finding mang `confidence = partial` hoặc policy bị bỏ qua (`skipped`).
- Chỉ policy `enabled: true` trong cấu hình mới chạy.

## Nhóm exposure

| Mã | Severity mặc định | Mô tả ngắn |
|---|---|---|
| `PUB-MGMT` | Critical | IP public được ACCEPT vào port quản trị/nhạy cảm (`sensitive_ports`). |
| `ANY-MGMT` | Critical | Mọi nguồn được ACCEPT vào port quản trị/nhạy cảm. |
| `ALL-PORTS` | Critical (nguồn public hoặc mọi nguồn); High (nguồn private) | Nguồn được ACCEPT vào mọi port. |
| `PUB-WIDE` | High | Khối public rộng (prefix ngắn hơn `pub_wide_prefix`) hoặc không giới hạn port được ACCEPT. |
| `PUB-SVC` | Medium | Khối public hẹp được ACCEPT vào dịch vụ. |
| `BROAD-MGMT` | High | Khối private rộng (vượt `broad_prefix`) vào port quản trị/nhạy cảm; chỉ áp rule do user tạo. |
| `BROAD` | Medium | Khối private rộng vào dịch vụ thường; chỉ áp rule do user tạo. |
| `FAKE-PRIVATE` | High | Dải public thực chất là mạng nội bộ (đã có route tới) được ACCEPT. Cần section ROUTES. |
| `TUNNEL` | Medium hoặc High; hạ một bậc phần thuộc VPN đã kiểm soát | ACCEPT từ nguồn thuộc interface/dải tunnel (`tun*`, `wg*`, ...); High khi port quản trị hoặc khối rộng hơn `broad_prefix`. |
| `MANY-PORTS` | High hoặc Medium | Một khối nguồn được mở quá nhiều port (vượt `max_ports_per_source`); High khi khối có phần public hoặc giao `sensitive_ports`. |
| `BAD-RANGE` | High | Dải `-m iprange` khai sai (đảo ngược hoặc lệch octet không phải octet cuối); chỉ áp rule user. |
| `DOCKER-EXPOSED` | High; Critical nếu port quản trị | Cổng container Docker được publish ra mọi nguồn (đường publish còn mở). |
| `K8S-NODEPORT-EXPOSED` | High; Critical nếu port quản trị | NodePort Kubernetes được mở cho mọi nguồn. |

## Nhóm chain_host

| Mã | Severity mặc định | Mô tả ngắn |
|---|---|---|
| `NO-FINAL-DROP` | High | Chain INPUT không có DROP/REJECT tổng quát ở cuối. |
| `IPV6-BYPASS` | Low; High nếu host có địa chỉ IPv6 global | IPv6 không có tường lửa trong khi có dịch vụ nghe IPv6. |
| `FORWARD-OPEN` | Medium; Low khi `ip_forward` tắt | Host chuyển tiếp gói mà không lọc: chain FORWARD không có DROP/REJECT tổng quát ở cuối, hoặc có rule ACCEPT không giới hạn nguồn/đích. |
| `FORWARD-LATERAL` | High; Low khi `bridge_nf_call_*` = 0 | Rule ACCEPT `-i X -o X`: máy cùng interface nói chuyện tự do qua host. |

## Nhóm anomaly (quan hệ giữa các rule)

| Mã | Severity mặc định | Mô tả ngắn |
|---|---|---|
| `SHADOWED` | High (rule chặn bị vô hiệu); Medium (rule cho phép bị vô hiệu) | Rule bị rule đứng trước có action ngược che kín. |
| `DEAD-AFTER-DROP` | Medium | Rule nằm sau một DROP/REJECT tổng quát nên không tới được. |
| `REDUNDANT` | Low | Rule thừa: bỏ đi không đổi hành vi. |
| `DUPLICATE` | Low | Rule trùng y hệt rule gốc. |

Ba policy đầu chỉ xét rule do user tạo (`origin_scope: user`), bỏ qua rule tự sinh của Docker/Kubernetes.

## Nhóm ops

| Mã | Severity mặc định | Mô tả ngắn |
|---|---|---|
| `DRIFT` | Low; Medium nếu cấu hình đang chạy lỏng hơn cấu hình lưu | Rule đang chạy khác cấu hình lưu (persistent): reboot sẽ đổi hành vi. Đổi thứ tự không có ý nghĩa thì không báo. |
| `CAPTURE-INCOMPLETE` | Info | Dữ liệu thu thập thiếu rule ở một family/table (số rule thu được ít hơn kỳ vọng). Policy khác phụ thuộc bảng đó gắn partial. |
| `COLLECTION-FAILED` | (do Loader tạo) | Snapshot thu thập thất bại; finding này do Loader ghi, không do Engine sinh. |

## Đã khai báo nhưng chưa cài đặt

| Mã | Ghi chú |
|---|---|
| `STALE` | Snapshot quá cũ (ngưỡng `stale_snapshot_hours`); tắt mặc định, chưa có cài đặt. |
| `K8S-CONTROL-PLANE` | Tạm hoãn; tắt mặc định, chưa có cài đặt. |

## Cấu hình

`config/policy.v1.yaml` gồm: `sensitive_ports` (theo proto), `policies` (bật/tắt, nhóm, `origin_scope`, severity), `virtual_ifaces` (interface ảo không tính là biên mạng), `tunnel` (interface/dải tunnel và phần đã kiểm soát), `thresholds` (`pub_wide_prefix`, `broad_prefix`, `broad_iprange`, `max_ports_per_source`, `stale_snapshot_hours`). File được kiểm theo `schemas/policy-config.v1.schema.json`; sau khi `config import` nó trở thành phiên bản cấu hình trong DB và sửa tiếp qua Web (bản nháp, áp dụng).

Thứ tự ưu tiên khi chọn finding chính cho cùng một subject (phơi lộ nặng trước, rồi chain-host, quan hệ rule, vận hành) nằm trong code (`policyconfig.DefaultOrder`).
