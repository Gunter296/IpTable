"""Tier3Writer: áp diff tầng 3 cho mọi section vào DB (spec Loader 6 bước 8, D-052, D-058 điểm 4)."""
from __future__ import annotations

import json
from datetime import datetime

import psycopg

from .parser_bridge import SectionRegistry
from .repo import bulk_copy
from .tier3 import diff_tier3, key_of
from .tier3_spec import TABLES, to_row

_USABLE = ("ok", "empty", "truncated")


class Tier3Writer:
    """Ghi tầng 3 theo từng (bảng, section): section ok/empty được đóng dòng vắng; truncated chỉ chèn/đổi."""

    def __init__(self, registry: SectionRegistry) -> None:
        self._defs = {d.code: d for d in registry.defs}

    # Ghi toàn bộ section tầng 3 của doc.
    def write(self, conn: psycopg.Connection, doc, server_id: int, collected: datetime) -> None:
        for sec in doc.sections:
            sdef = self._defs.get(sec.code)
            if sdef is None or sdef.tier != "tier3" or sec.status not in _USABLE:
                continue
            records = doc.records.get(sec.code)
            if records is None and sec.status != "empty":
                continue
            ignore = tuple(i[4:] for i in sdef.hash_ignore if i.startswith("col:"))
            for table, recs in self._groups(sdef.target, sec.code, records):
                self._apply(conn, server_id, table, sec.code, recs, sec.status != "truncated", ignore, collected)

    # Chia bản ghi của section thành các (bảng, danh sách bản ghi); DOCKER_INSPECT ghi cả mạng docker vào host_item.
    @staticmethod
    def _groups(target: str | None, code: str, records) -> list[tuple[str, list[dict]]]:
        if code == "DOCKER_INSPECT":
            recs = records or {}
            nets = [{"kind": "docker_network", "name": n.get("name"), "attrs": {k: v for k, v in n.items() if k != "name"}}
                    for n in recs.get("networks", [])]
            return [("docker_container", recs.get("containers", [])), ("host_item", nets)]
        if target not in TABLES:
            return []
        return [(target, records or [])]

    # Diff và ghi một (bảng, section).
    def _apply(self, conn, server_id, table, code, recs, section_ok, ignore, collected) -> None:
        spec = TABLES[table]
        rows = [r for r in (to_row(table, rec, code) for rec in recs) if r is not None]
        open_rows = self._load_open(conn, server_id, table, code, spec)
        plan = diff_tier3(open_rows, rows, list(spec.key), section_ok, ignore)
        ids = [open_rows[k]["_row_id"] for k in plan.close_keys]
        if ids:
            conn.execute(f"UPDATE {table} SET valid_to = %s WHERE row_id = ANY(%s)", (collected, ids))
        if plan.insert:
            self._insert(conn, server_id, table, spec, plan.insert, collected)

    # Dòng đang mở của (server, section), khoá theo khoá tự nhiên chuẩn hoá.
    @staticmethod
    def _load_open(conn, server_id, table, code, spec) -> dict[tuple, dict]:
        names = [c for c, _ in spec.columns]
        cols = ", ".join(f'"{c}"' for c in names)
        cur = conn.execute(f"SELECT row_id, {cols} FROM {table} WHERE server_id = %s AND section_code = %s AND valid_to IS NULL",
                           (server_id, code))
        out: dict[tuple, dict] = {}
        for r in cur.fetchall():
            row = dict(zip(names, r[1:]))
            row["_row_id"], row["section_code"] = r[0], code
            out[key_of(row, spec.key)] = row
        return out

    # COPY dòng mới; cột json được serialize tường minh.
    @staticmethod
    def _insert(conn, server_id, table, spec, rows, collected) -> None:
        names = [c for c, _ in spec.columns if c != "section_code" or table == "host_kv"]
        kinds = dict(spec.columns)

        # Giá trị cột; cột json được serialize tường minh.
        def val(row, c):
            v = row.get(c)
            return json.dumps(v) if kinds.get(c) == "json" and v is not None else v

        data = ((server_id, collected, row["section_code"], *[val(row, c) for c in names if c != "section_code"])
                for row in rows)
        bulk_copy(conn, table, ["server_id", "valid_from", "section_code", *[c for c in names if c != "section_code"]], data)
