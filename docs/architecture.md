# Kiến trúc

## Tổng quan

```mermaid
flowchart LR
  S[Snapshot .txt<br/>script thu thập] --> I[Ingestion<br/>itable-ingest]
  I --> P[Parser<br/>itable_parser]
  P --> L[Loader<br/>itable_loader]
  L --> DB[(PostgreSQL 16)]
  DB <--> E[Engine<br/>itable-engine]
  DB <--> W[Web<br/>itable-web]
  W --> U[Trình duyệt]
```

Nguyên tắc chung:

- **Chỉ đọc snapshot.** Không thành phần nào chạy `iptables`/`nft`/`ssh` trên máy thật. Web chỉ *sinh văn bản* script thu thập.
- **PostgreSQL là nguồn dữ liệu duy nhất.** Parser không chạm DB; Engine đọc và ghi kết quả qua DB; Web đọc DB và ghi những thao tác quản trị (tài khoản, ngoại lệ, cấu hình rủi ro, hàng đợi).
- Giao tiếp giữa các thành phần qua **contract** JSON Schema trong `schemas/` (snapshot-doc, canonical-ruleset, engine-input, engine-result, finding, edge, ...).

## Thành phần

| Thành phần | Vị trí | Trách nhiệm |
|---|---|---|
| Parser | `parser/itable_parser` | `SnapshotReader` đọc file và cắt section theo `config/sections.v1.json`; `SnapshotAssembler` ghép thành `SnapshotDoc` (rule canonical, fingerprint, hash section). Thuần hàm, không DB, không gọi lệnh hệ thống. |
| Loader | `loader/itable_loader` | Nạp `SnapshotDoc` vào DB theo 3 tầng; `EvalWorker` gọi Engine (qua `SubprocessEngine`) rồi cập nhật vòng đời finding/edge (`lifecycle.py`); dọn dẹp theo retention; migration (`itable-loader migrate`). |
| Ingestion | `ingest/itable_ingest` | Nhận thư mục snapshot thành một **đợt** (batch): quét header, đưa vào hàng đợi (`SKIP LOCKED`), `Supervisor` giữ số worker và giới hạn RAM, retry theo loại lỗi, `BatchCloser` chốt đợt, lịch dọn dẹp. |
| Engine | `engine/cmd/itable-engine`, `engine/internal/*` | `run` (đọc snapshot từ DB, đánh giá, ghi kết quả), `eval` (trên file JSON, dùng cho test/golden), `config import` (nạp cấu hình policy ban đầu). Gồm `walk` (đi qua chain), `reach` (tập nguồn tới được), `policy`, `evaluator`, `trace`. |
| Web | `engine/cmd/itable-web`, `engine/internal/web/*` | HTTP server: API JSON (xem [api.md](api.md)), phục vụ file tĩnh, phiên đăng nhập/RBAC/audit. Không build lại dữ liệu, chỉ đọc kết quả đã phân tích (trace chạy trên dữ liệu snapshot). |
| Scheduler | `deploy/scheduler`, `config/ingest.v1.yaml` | Sinh crontab từ cấu hình, chạy bằng supercronic để kích hoạt dọn dẹp hằng ngày. |

## Luồng dữ liệu

1. **Thu thập (ngoài hệ thống):** script chạy trên máy chủ, tạo file `.txt` (header `# khoá : giá trị` rồi các section). Web có thể sinh script này (`POST /api/collect-script`) nhưng không chạy nó.
2. **Nộp đợt:** tải thư mục lên Web (`POST /api/uploads`) hoặc `itable-ingest submit <folder>`. Mỗi lần nộp là một đợt; file được ghi vào thư mục tạm riêng và xếp hàng.
3. **Quét:** Ingestion đọc vài dòng header mỗi file (IP, thời điểm thu thập, trạng thái), phát hiện trùng server trong đợt.
4. **Parse + nạp:** worker parse file thành `SnapshotDoc` rồi Loader ghi trong một transaction (tầng 1, 2, 3 bên dưới).
5. **Đánh giá:** `eval_queue` giao việc cho worker gọi `itable-engine run --snapshot-id N`. Engine dựng `EngineInput` từ DB, đánh giá policy và ghi `engine_run`, finding, edge.
6. **Vòng đời:** Loader so finding/edge của run mới với trạng thái hiện có (mới, còn mở, đã đóng...).
7. **Chốt đợt:** `BatchCloser` tạo ảnh đợt, đánh dấu server vắng mặt, tổng kết, kích hoạt đợt đang chờ kế tiếp.
8. **Xem:** Web đọc kết quả theo đợt (host, rule, finding, đồ thị, forensic trace).

## Ba tầng dữ liệu

| Tầng | Nội dung | Khi nào ghi |
|---|---|---|
| Tầng 1 | Bản ghi snapshot: header, trạng thái từng section, hash gốc của file. | Mỗi snapshot. |
| Tầng 2 | Phiên bản section (`section_version`) và các dòng nội dung section. | Chỉ khi **hash section đổi** so với phiên bản trước; section không đổi thì tái dùng. |
| Tầng 3 | Inventory có khoá tự nhiên (rule, interface, socket, service, container, tài khoản...), mỗi dòng có khoảng hiệu lực. | Diff theo khoá: đổi thì đóng dòng cũ rồi chèn dòng mới; vắng mặt thì đóng nếu section đủ dữ liệu. |

Nhờ vậy lịch sử thay đổi (diff giữa hai snapshot, "mở/đóng" của finding) có sẵn mà không phải lưu toàn bộ nội dung lặp lại.

## `input_hash` và tái dùng run

Engine tính `input_hash` từ `EngineInput` đã chuẩn hoá (canonical JSON) cùng phiên bản Engine; phần chỉ mang tính thông tin (thông tin snapshot, bộ đếm gói/byte) **không** vào hash. Khi chạy `itable-engine run` cho một snapshot:

- Nếu `input_hash` trùng run engine gần nhất của cùng server (và không có `--force`), Engine **không đánh giá lại** mà ghi một run đánh dấu *dùng lại* trỏ về run gốc (`reused_from_run_id`).
- Nếu khác, Engine đánh giá và ghi run mới.

Cấu hình policy được lưu theo **phiên bản** trong DB (`risk_config_version`); hash của cấu hình là SHA-256 của canonical JSON, nên đổi cấu hình tạo ra input khác và buộc đánh giá lại. `config import` nạp phiên bản đầu tiên từ `config/policy.v1.yaml`.

## Finding và edge

- **Finding** có `finding_key` ổn định (tính từ IP server, mã policy, subject) nên so sánh được giữa các đợt; `severity` theo cấu hình, kèm `confidence` và `evidence`.
- **Edge** là cạnh quan hệ giữa host (nguồn, đích, dịch vụ, NAT) dùng cho đồ thị.
- Mã policy và mức mặc định: [policies.md](policies.md).

## Vận hành

- Đợt đang chạy có thể bị **đóng cưỡng bức** (việc dở dang chuyển `failed`); file lỗi có thể **requeue**.
- Dọn dẹp theo retention chạy hằng ngày (giờ cấu hình bằng `ITABLE_MAINT_DAILY_AT`) và có thể tạm dừng/tiếp tục qua Web.
- Web hiển thị trạng thái worker, đĩa inbox và sự kiện vận hành (`/api/ops/*`).
