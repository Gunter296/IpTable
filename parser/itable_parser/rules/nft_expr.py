"""Ánh xạ biểu thức nftables JSON (`expr`) sang NormalizedRule (parser-spec A3/A4)."""
from __future__ import annotations

import json
from collections.abc import Callable

from . import values
from .normalizer import NormalizedRule

_VERDICTS = {"accept": "ACCEPT", "drop": "DROP", "reject": "REJECT", "return": "RETURN", "log": "LOG",
             "snat": "SNAT", "dnat": "DNAT", "masquerade": "MASQUERADE", "redirect": "REDIRECT"}
_STATES = {"new", "established", "related", "invalid", "untracked", "snat", "dnat"}


# Rút gọn một biểu thức thành chuỗi JSON compact (dùng cho raw và unmodeled).
def compact(obj: object) -> str:
    return json.dumps(obj, separators=(",", ":"))


# Danh sách giá trị của vế phải: set ẩn danh -> các phần tử, giá trị đơn -> [giá trị].
def _items(right: object) -> list:
    if isinstance(right, dict) and "set" in right:
        return list(right["set"])
    return list(right) if isinstance(right, list) else [right]


# Một phần tử địa chỉ (chuỗi / prefix / range) -> list CIDR.
def _addr_cidrs(item: object) -> list[str]:
    if isinstance(item, dict) and "prefix" in item:
        p = item["prefix"]
        return [values.to_cidr(f"{p['addr']}/{p['len']}")]
    if isinstance(item, dict) and "range" in item:
        return values.range_to_cidrs(f"{item['range'][0]}-{item['range'][1]}")[0]
    return [values.to_cidr(str(item))]


# Một phần tử port (số / range) -> [lo, hi].
def _port_range(item: object) -> list[int]:
    if isinstance(item, dict) and "range" in item:
        return [int(item["range"][0]), int(item["range"][1])]
    return [int(item), int(item)]


class NftExprMapper:
    """Biến list `expr` của một rule nft thành NormalizedRule."""

    # Ánh xạ toàn bộ expr; biểu thức không hiểu vào `unmodeled`.
    def map(self, expr: list[dict], comment: str | None) -> NormalizedRule:
        n = NormalizedRule(raw=compact(expr), comment=comment)
        for e in expr:
            key = next(iter(e))
            if key == "match":
                self._match(n, e["match"], e)
            elif key in _VERDICTS:
                n.action = _VERDICTS[key]
            elif key in ("jump", "goto"):
                n.action, n.jump_target = key.upper(), e[key]["target"]
            elif key == "counter":
                n.pkts, n.bytes = e[key].get("packets"), e[key].get("bytes")
            else:
                n.unmodeled.append(compact(e))
        if n.action is None:
            n.warnings.append(("no_verdict", "rule không có verdict"))
        return n

    # Một biểu thức `match`: thử từng bộ ánh xạ, không khớp thì unmodeled.
    def _match(self, n: NormalizedRule, m: dict, whole: dict) -> None:
        left = m.get("left", {})
        handlers: list[Callable[[NormalizedRule, dict, dict], bool]] = [
            self._addr, self._port, self._proto, self._ct_state, self._iface]
        if not any(h(n, m, left) for h in handlers):
            n.unmodeled.append(compact(whole))

    # `ip saddr/daddr` và `@set`.
    def _addr(self, n: NormalizedRule, m: dict, left: dict) -> bool:
        pl = left.get("payload")
        if not pl or pl.get("protocol") not in ("ip", "ip6") or pl.get("field") not in ("saddr", "daddr"):
            return False
        key = "src" if pl["field"] == "saddr" else "dst"
        neg = m["op"] == "!="
        right = m["right"]
        if isinstance(right, str) and right.startswith("@"):
            setattr(n, key + "_set", right[1:])
        else:
            setattr(n, key, [c for it in _items(right) for c in _addr_cidrs(it)])
        if neg:
            n.neg[key + ("_set" if isinstance(right, str) and right.startswith("@") else "")] = True
        return True

    # `tcp|udp dport/sport`.
    def _port(self, n: NormalizedRule, m: dict, left: dict) -> bool:
        pl = left.get("payload")
        if not pl or pl.get("protocol") not in ("tcp", "udp") or pl.get("field") not in ("dport", "sport"):
            return False
        n.proto = pl["protocol"]
        setattr(n, pl["field"], [_port_range(i) for i in _items(m["right"])])
        if m["op"] == "!=":
            n.neg["port"] = True
        return True

    # `meta l4proto` và `ip protocol`.
    def _proto(self, n: NormalizedRule, m: dict, left: dict) -> bool:
        is_meta = left.get("meta", {}).get("key") == "l4proto"
        pl = left.get("payload", {})
        if not is_meta and not (pl.get("protocol") in ("ip", "ip6") and pl.get("field") == "protocol"):
            return False
        items = _items(m["right"])
        if len(items) != 1:
            return False
        n.proto = str(items[0])
        if m["op"] == "!=":
            n.neg["proto"] = True
        return True

    # `ct state`.
    def _ct_state(self, n: NormalizedRule, m: dict, left: dict) -> bool:
        if left.get("ct", {}).get("key") != "state":
            return False
        states = [str(s) for s in _items(m["right"])]
        if not all(s in _STATES for s in states):
            return False
        n.state = [s.upper() for s in states]
        if m["op"] == "!=":
            n.neg["state"] = True
        return True

    # `iifname` / `oifname`.
    def _iface(self, n: NormalizedRule, m: dict, left: dict) -> bool:
        key = left.get("meta", {}).get("key")
        if key not in ("iifname", "oifname") or not isinstance(m["right"], str):
            return False
        attr = "in_if" if key == "iifname" else "out_if"
        setattr(n, attr, m["right"])
        if m["op"] == "!=":
            n.neg[attr] = True
        return True
