"""Chuyển bản ghi SnapshotDoc thành dòng bảng tầng 2 (hàm thuần, không DB)."""
from __future__ import annotations

import json
from typing import Any

RULE_COLUMNS = (
    "chain_id", "version_id", "position", "file_line", "raw", "fingerprint", "occurrence", "origin_tag", "verdict_kind",
    "verdict_target", "verdict_options", "proto", "src", "dst", "src_neg", "dst_neg", "src_set", "dst_set",
    "src_range_raw", "dst_range_raw", "sport", "dport", "any_port", "in_if", "out_if", "physdev_in", "physdev_out",
    "state", "comment", "match", "unmodeled_matches", "match_precision", "effective_match", "warnings")
CHAIN_COLUMNS = ("version_id", "source_origin", "family", "table_name", "chain_name", "builtin", "hook", "priority",
                 "policy", "origin_tag")


# Danh sách [lo, hi] -> literal int4multirange; None giữ None.
def multirange(ranges: list | None) -> str | None:
    if ranges is None:
        return None
    return "{" + ",".join(f"[{lo},{hi}]" for lo, hi in ranges) + "}"


# Một chain của ruleset -> dòng fw_chain.
def chain_row(version_id: int, origin: str, chain: dict) -> tuple:
    return (version_id, origin, chain["family"], chain["table"], chain["name"], chain["builtin"], chain["hook"],
            chain["priority"], chain["policy"], chain.get("origin_tag"))


# Một rule canonical -> dòng fw_rule (đúng thứ tự RULE_COLUMNS).
def rule_row(chain_id: int, version_id: int, r: dict) -> tuple:
    m, v = r["match"], r["verdict"]
    return (chain_id, version_id, r["position"], r.get("file_line"), r["raw"], r["fingerprint"], r["occurrence"],
            r.get("origin_tag"), v["kind"], v.get("target"), json.dumps(v.get("options") or {}), m.get("proto"),
            m.get("src"), m.get("dst"), m.get("src_neg"), m.get("dst_neg"), m.get("src_set"), m.get("dst_set"),
            m.get("src_range_raw"), m.get("dst_range_raw"), multirange(m.get("sport")), multirange(m.get("dport")),
            multirange(m.get("any_port")), m.get("in_if"), m.get("out_if"), m.get("physdev_in"), m.get("physdev_out"),
            m.get("state"), r.get("comment"), json.dumps(m), m.get("unmodeled_matches") or [], r.get("match_precision"),
            r.get("effective_match"), json.dumps(r.get("warnings") or []))


# Dòng net_interface từ bản ghi interface của parser.
def interface_row(version_id: int, rec: dict) -> tuple:
    return (version_id, rec["name"], rec.get("state"), rec.get("kind"), json.dumps(rec.get("addrs") or []),
            rec.get("mac"), rec.get("master"), rec.get("mtu"))


# Dòng route từ bản ghi route.
def route_row(version_id: int, rec: dict) -> tuple:
    return (version_id, rec.get("family"), rec.get("table"), rec.get("type"), rec.get("dst"), rec.get("gateway"),
            rec.get("dev"), rec.get("metric"), rec.get("scope"), rec.get("src"), rec.get("proto"))


# Dòng ip_rule từ bản ghi `ip rule` (khoá `from`/`to`/`table`).
def ip_rule_row(version_id: int, rec: dict) -> tuple:
    return (version_id, rec.get("family"), rec.get("priority"), rec.get("from"), rec.get("to"), rec.get("fwmark"),
            rec.get("iif"), rec.get("table"))


# Gom route/ip_rule/interface của một section tầng 2 mạng: trả {bảng: [dòng]}.
def network_rows(code: str, version_id: int, records: Any) -> dict[str, list[tuple]]:
    out: dict[str, list[tuple]] = {"net_interface": [], "route": [], "ip_rule": []}
    if code in ("NET_INTERFACES", "LINK_DETAIL"):
        out["net_interface"] = [interface_row(version_id, r) for r in records or []]
    elif code in ("ROUTES", "IPV6"):
        out["route"] = [route_row(version_id, r) for r in records or []]
    elif code == "POLICY_ROUTING":
        out["ip_rule"] = [ip_rule_row(version_id, r) for r in (records or {}).get("ip_rules", [])]
        out["route"] = [route_row(version_id, r) for r in (records or {}).get("routes_v6", [])]
    return out
