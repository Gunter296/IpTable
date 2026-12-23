"""Theo D-283. CLI đánh giá Parser + Loader trên một thư mục snapshot .txt.

Cách chạy (từ gốc repo, đã `pip install -r requirements.txt`):
    python tools/eval_pipeline <thư_mục> [-o out/eval] [--dsn postgres://...] [--keep-schema]

- Không có `--dsn` (và không có biến ITABLE_DSN): chỉ chạy Parser + Loader chạy khô (không DB).
- Có `--dsn`: nạp thêm vào một schema PostgreSQL tạm (tự xoá sau khi xong) và đối chiếu số dòng.
Không gọi iptables/nft hay lệnh hệ thống nào (D-001, D-002). Mã thoát 1 khi có file FAIL.
"""
from __future__ import annotations

from pipeline import main

if __name__ == "__main__":
    raise SystemExit(main())
