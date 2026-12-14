"""Nạp danh bạ tài sản `asset_service` từ instance_services.json: ghi đè trong một transaction (D-054, D-055)."""
from __future__ import annotations

import json
from pathlib import Path

from .db import Database
from .repo import bulk_copy
from .tier3_spec import to_inet


# Chuẩn hoá nội dung file (dict ip->bản ghi/chuỗi hoặc list bản ghi có `ip`) thành các dòng (ip, code, name, purpose, source).
def parse_assets(data, source: str) -> list[tuple]:
    items = data.items() if isinstance(data, dict) else ((d.get("ip") or d.get("instance_ip"), d) for d in data)
    rows: dict[str, tuple] = {}
    for ip, rec in items:
        addr = to_inet(ip)
        if addr is None:
            continue
        if not isinstance(rec, dict):
            rec = {"service_code": rec}
        rows[addr] = (addr, rec.get("service_code"), rec.get("service_name"), rec.get("purpose"), source)
    return list(rows.values())


# Ghi đè toàn bộ `asset_service`: bảng tạm + DELETE/INSERT trong một transaction nên truy vấn song song luôn thấy bản đủ.
def load_assets(db: Database, path: Path) -> int:
    rows = parse_assets(json.loads(Path(path).read_text(encoding="utf-8")), Path(path).name)
    with db.tx() as conn:
        conn.execute("CREATE TEMP TABLE asset_new (LIKE asset_service INCLUDING DEFAULTS) ON COMMIT DROP")
        bulk_copy(conn, "asset_new", ("ip", "service_code", "service_name", "purpose", "source"), rows)
        conn.execute("DELETE FROM asset_service")
        conn.execute("INSERT INTO asset_service(ip, service_code, service_name, purpose, source, loaded_at) "
                     "SELECT ip, service_code, service_name, purpose, source, now() FROM asset_new")
    return len(rows)
