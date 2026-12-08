"""ActivityWriter: ghi `fw_rule_activity` (tầng 3) chỉ khi trạng thái hit/zero của rule đổi (D-021)."""
from __future__ import annotations

from datetime import datetime

import psycopg

from .repo import bulk_copy
from .tier3 import diff_tier3, key_of

_COLS = ("server_id", "rule_key", "state", "state_since", "last_pkts", "valid_from")


# Khoá ổn định của rule qua các version: family|table|chain|fingerprint|occurrence.
def rule_key(chain: dict, rule: dict) -> str:
    return f"{chain['family']}|{chain['table']}|{chain['name']}|{rule['fingerprint']}|{rule['occurrence']}"


# Trạng thái hoạt động của mọi rule runtime có counter: {rule_key: dòng}; tập family đã được phủ.
def collect_activity(doc) -> tuple[list[dict], set[str]]:
    rows, families = [], set()
    for rs in doc.rulesets:
        if rs["source"]["origin"] != "runtime":
            continue
        for chain in rs["chains"]:
            families.add(chain["family"])
            for r in chain["rules"]:
                if r.get("counters") is not None:
                    pkts = r["counters"]["pkts"]
                    rows.append({"rule_key": rule_key(chain, r), "state": "hit" if pkts > 0 else "zero", "last_pkts": pkts})
    return rows, families


class ActivityWriter:
    """Ghi hoạt động rule cho một snapshot."""

    # Diff với dòng đang mở; chỉ đóng dòng của family có ruleset runtime trong snapshot này.
    def write(self, conn: psycopg.Connection, doc, server_id: int, collected: datetime) -> None:
        rows, families = collect_activity(doc)
        if not families:
            return
        open_rows = {key_of(r, ["rule_key"]): r for r in self._load_open(conn, server_id)
                     if r["rule_key"].split("|", 1)[0] in families}
        plan = diff_tier3(open_rows, rows, ["rule_key"], True, ignore_cols=("last_pkts",))
        ids = [open_rows[k]["_row_id"] for k in plan.close_keys]
        if ids:
            conn.execute("UPDATE fw_rule_activity SET valid_to = %s WHERE ctid = ANY(%s::tid[])", (collected, ids))
        bulk_copy(conn, "fw_rule_activity", _COLS,
                  ((server_id, r["rule_key"], r["state"], collected, r["last_pkts"], collected) for r in plan.insert))

    # Dòng đang mở của server (kèm ctid làm định danh dòng).
    @staticmethod
    def _load_open(conn, server_id: int) -> list[dict]:
        cur = conn.execute("SELECT ctid::text, rule_key, state FROM fw_rule_activity WHERE server_id = %s AND valid_to IS NULL",
                           (server_id,))
        return [{"_row_id": c, "rule_key": k, "state": s} for c, k, s in cur.fetchall()]
