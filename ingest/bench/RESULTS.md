# Kết quả đo hiệu năng Ingestion (Task 10, spec mục 10)

**Đây là số đo trên fixture sinh tự động, KHÔNG phải dữ liệu thật.** Fixture = `parser/tests/fixtures/mini_snapshot.txt` nhân 74 bản (IP/giờ khác nhau) cộng thêm N rule iptables mỗi file. Chưa có số trên `data/result 1111/` (xem `claude/real-data-todo.md`, mục Ingestion M6).

- Ngày đo: 2026-12-08. Máy: 4 nhân, 16 GB RAM, PostgreSQL 16 cục bộ (cổng 5544, mặc định `synchronous_commit = on`, D-074), Python 3.13, Engine Go dựng bằng `go build`.
- Lệnh: `ITABLE_TEST_DSN=… python ingest/bench/bench_samples.py --engine fake|real --extra-rules N` (mỗi cấu hình một DB/schema sạch; 74 file; 1, 2, 4 load worker; 2 eval worker; mỗi worker là một tiến trình `spawn`).
- Cột thời gian thành phần (parse, ghi DB, commit, Engine) là **tổng cộng dồn của mọi worker** (giây CPU/IO, không phải thời gian tường). `load wall` / `eval wall` là thời gian tường của từng pha (hai pha chạy nối tiếp trong bench; thực tế chạy chồng lên nhau nên ước lượng bên dưới thiên cao). `submit` = sha256 + đọc header + quét 74 file. RSS = đỉnh của một tiến trình worker; "RSS engine" = đỉnh của binary `itable-engine` do eval worker gọi.
- Cột cuối: ngoại suy tuyến tính (load wall + eval wall)/74 × 20.000 (giờ), giả định thông lượng không đổi theo kích thước DB.

## 1. Fixture nhỏ (2,2 KB/file, không rule thêm)
| load | engine | submit s | parse s | db write s | commit s | engine s | load wall s | eval wall s | RSS load MB | RSS eval MB | RSS engine MB | 20k (giờ) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | fake | 0.048 | 0.089 | 0.845 | 0.017 | 0.27 | 1.392 | 0.509 | 45.1 | 37.4 | - | 0.14 |
| 2 | fake | 0.045 | 0.096 | 0.943 | 0.016 | 0.272 | 0.875 | 0.51 | 45.0 | 37.5 | - | 0.10 |
| 4 | fake | 0.056 | 0.127 | 1.309 | 0.035 | 0.26 | 0.681 | 0.491 | 45.0 | 37.5 | - | 0.09 |
| 1 | real | 0.043 | 0.085 | 0.804 | 0.015 | 1.495 | 1.339 | 1.197 | 45.1 | 37.4 | 37.0 | 0.19 |
| 2 | real | 0.042 | 0.093 | 0.942 | 0.033 | 1.524 | 0.867 | 1.223 | 45.1 | 37.5 | 36.9 | 0.16 |
| 4 | real | 0.04 | 0.105 | 0.963 | 0.029 | 1.581 | 0.585 | 1.254 | 45.2 | 37.6 | 36.8 | 0.14 |

## 2. Fixture vừa (136 KB/file, +2.000 rule/file; gần mật độ trung bình dữ liệu thật 110.810 rule/74 file ≈ 1.500 rule/file)
| load | engine | submit s | parse s | db write s | commit s | engine s | load wall s | eval wall s | RSS load MB | RSS eval MB | RSS engine MB | 20k (giờ) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | fake | 0.055 | 11.195 | 5.452 | 0.181 | 0.255 | 17.471 | 0.488 | 51.5 | 37.9 | - | 1.35 |
| 2 | fake | 0.055 | 11.501 | 5.804 | 0.172 | 0.264 | 9.214 | 0.553 | 51.3 | 37.9 | - | 0.73 |
| 4 | fake | 0.056 | 11.775 | 8.431 | 0.139 | 0.258 | 5.601 | 0.497 | 51.3 | 38.0 | - | 0.46 |
| 1 | real | 0.051 | 11.252 | 5.479 | 0.101 | 16.13 | 17.46 | 15.076 | 51.5 | 37.9 | 38.6 | 2.44 |
| 2 | real | 0.05 | 11.481 | 5.531 | 0.154 | 16.164 | 9.044 | 14.972 | 50.7 | 37.9 | 40.0 | 1.80 |
| 4 | real | 0.072 | 11.604 | 8.306 | 0.109 | 16.323 | 5.616 | 15.034 | 51.0 | 37.9 | 40.8 | 1.55 |

## 3. Fixture lớn (1,37 MB/file, +20.000 rule/file; nặng hơn trung bình thật, gần file lớn nhất 16.054 rule)
| load | engine | submit s | parse s | db write s | commit s | engine s | load wall s | eval wall s | RSS load MB | RSS eval MB | RSS engine MB | 20k (giờ) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | fake | 0.115 | 116.555 | 54.551 | 0.129 | 0.294 | 172.777 | 0.58 | 107.1 | 42.4 | - | 13.01 |
| 2 | fake | 0.152 | 118.188 | 53.591 | 0.22 | 0.267 | 87.24 | 0.534 | 107.1 | 42.4 | - | 6.59 |
| 4 | fake | 0.176 | 118.773 | 79.57 | 0.148 | 0.249 | 51.455 | 0.518 | 107.2 | 42.4 | - | 3.90 |
| 1 | real | 0.118 | 118.573 | 56.776 | 0.153 | 156.283 | 177.125 | 142.979 | 107.0 | 46.2 | 261.3 | 24.03 |
| 2 | real | 0.167 | 118.023 | 54.406 | 0.298 | 163.521 | 87.4 | 149.392 | 107.0 | 46.2 | 251.5 | 17.78 |
| 4 | real | 0.189 | 119.618 | 79.748 | 0.295 | 157.792 | 51.827 | 144.145 | 107.0 | 46.2 | 256.5 | 14.71 |

Mọi cấu hình: 74/74 file `loaded`, đợt `completed`.

## Nhận xét
1. **Nút thắt là parse (CPU), rồi ghi DB; chờ commit không đáng kể.** Tổng thời gian commit ≤ 0,3 giây cho 74 file ở mọi cỡ (≈ 2–4 ms/file) so với parse ≈ 1,5 s/file và ghi DB ≈ 0,7 s/file ở cỡ lớn. **Không đề xuất đổi D-074** (`synchronous_commit = on` giữ nguyên).
2. **Mở rộng theo số worker:** load wall giảm gần tuyến tính từ 1 → 2 worker (17,5 → 9,2 s ở cỡ vừa; 173 → 87 s ở cỡ lớn) và còn ~3,3× ở 4 worker (51 s). Ghi DB cộng dồn tăng ~45% ở 4 worker (tranh nhân/khoá với PostgreSQL trên cùng máy 4 nhân), không phải do commit.
3. **Engine thật:** ~0,2 s/file ở cỡ vừa (16 s/74 file), ~2,1 s/file ở cỡ lớn; ở cỡ nhỏ chủ yếu là chi phí khởi động tiến trình (~20 ms/file).
4. **RAM (D-099, ngân sách demo ~480 MB/worker):** load worker 45–107 MB; eval worker 37–46 MB; binary Engine đỉnh 261 MB ở cỡ lớn. Tổng một worker eval + Engine ≈ 310 MB. **Không worker nào vượt 480 MB → không cần entry Change cho D-099.** (Supervisor đã có giảm mức khi vượt `memory_limit_mb`.)
5. **Mục tiêu ≤ 6 giờ cho 20.000 server (ngoại suy):** cỡ vừa đạt với mọi cấu hình (0,46–2,44 giờ; 4 load worker + Engine thật 1,55 giờ). Cỡ lớn (mọi file ~1,4 MB) **không đạt** với Engine thật (14,7 giờ ở 4 load worker; 6,6 giờ chỉ riêng với Engine giả), nên nếu dữ liệu thật nặng cỡ đó cần **thêm máy (nhiều worker hơn trên nhiều nhân) hoặc tối ưu parse/Engine**; ước lượng trên thiên cao vì bench chạy hai pha nối tiếp còn thực tế chạy chồng. Kết luận chính thức chờ số trên dữ liệu thật.

## Hạn chế của phép đo
- Fixture lặp một cấu trúc (mini_snapshot) nên không phản ánh đa dạng section của dữ liệu thật (tầng 3, docker, nft...).
- DB sạch mỗi cấu hình; chưa đo ghi khi DB đã chứa nhiều đợt/state (20.000 server).
- PostgreSQL, worker và Engine chung một máy 4 nhân; máy đích (VM demo 7,5 GB, D-099) có thể khác.
- Một lần chạy mỗi cấu hình, chưa lặp để lấy độ lệch.
