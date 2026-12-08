"""Diff tầng 3 theo khoá tự nhiên (hàm thuần, không DB): đổi = đóng + chèn, vắng = đóng nếu section đủ dữ liệu."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable


@dataclass
class Tier3Plan:
    """Kết quả diff: dòng cần chèn và khoá của dòng đang mở cần đóng."""
    insert: list[dict] = field(default_factory=list)
    close_keys: list[tuple] = field(default_factory=list)


# Dạng chuẩn để so sánh giá trị từ DB (ipaddress, datetime, jsonb) với giá trị từ doc (chuỗi, dict).
def canon(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, str)):
        return v
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()
    if isinstance(v, (dict, list, tuple)):
        return json.dumps(v, sort_keys=True, default=str, separators=(",", ":"))
    return str(v)


# Khoá tự nhiên (đã chuẩn hoá) của một dòng.
def key_of(row: dict, key_cols: Iterable[str]) -> tuple:
    return tuple(canon(row.get(c)) for c in key_cols)


# Gộp các dòng cùng khoá: giữ dòng đầu, điền trường rỗng bằng giá trị của dòng sau.
def _merge_duplicates(new_rows: list[dict], key_cols: list[str]) -> dict[tuple, dict]:
    merged: dict[tuple, dict] = {}
    for row in new_rows:
        k = key_of(row, key_cols)
        if k not in merged:
            merged[k] = dict(row)
            continue
        for col, val in row.items():
            if merged[k].get(col) is None and val is not None:
                merged[k][col] = val
    return merged


# True khi giá trị (ngoài khoá và cột bỏ qua) của hai dòng khác nhau.
def _changed(old: dict, new: dict, skip: set[str]) -> bool:
    return any(canon(old.get(c)) != canon(v) for c, v in new.items() if c not in skip)


# So dòng đang mở với dòng mới của một (bảng, section).
def diff_tier3(open_rows: dict[tuple, dict], new_rows: list[dict], key_cols: list[str], section_ok: bool,
               ignore_cols: tuple[str, ...] = ()) -> Tier3Plan:
    plan = Tier3Plan()
    skip = set(key_cols) | set(ignore_cols)
    merged = _merge_duplicates(new_rows, key_cols)
    for k, new in merged.items():
        old = open_rows.get(k)
        if old is None:
            plan.insert.append(new)
        elif _changed(old, new, skip):
            plan.close_keys.append(k)
            plan.insert.append(new)
    if section_ok:
        plan.close_keys += [k for k in open_rows if k not in merged]
    return plan
