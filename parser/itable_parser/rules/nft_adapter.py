"""NftJsonAdapter: đầu ra `nft -j list ruleset` -> list chain canonical (không áp D-145)."""
from __future__ import annotations

import json
from collections import Counter

from .canonical import fingerprint, origin_of, to_canonical_rule
from .nft_expr import NftExprMapper

_FAMILY_SET = {"inet": "inet", "ip": "inet", "ip6": "inet6"}


class NftJsonAdapter:
    """Parse JSON nftables thành chain canonical; `file_line` luôn null."""

    # Parse chain + rule; bỏ các bảng `(family, table)` trong skip_tables (trùng với iptables).
    def parse(self, json_text: str, skip_tables: frozenset | set = frozenset()) -> list[dict]:
        objs = json.loads(json_text).get("nftables", [])
        chains: dict[tuple[str, str, str], dict] = {}
        for o in objs:
            if "chain" in o and (o["chain"]["family"], o["chain"]["table"]) not in skip_tables:
                c = o["chain"]
                chains[(c["family"], c["table"], c["name"])] = self._chain(c)
        mapper = NftExprMapper()
        seen: dict[tuple, Counter] = {}
        for o in objs:
            r = o.get("rule")
            key = (r["family"], r["table"], r["chain"]) if r else None
            if key in chains:
                self._add_rule(chains[key], mapper, seen.setdefault(key, Counter()), r)
        return list(chains.values())

    # Chain canonical từ khai báo `chain` (base chain có hook/prio/policy).
    def _chain(self, c: dict) -> dict:
        hook = c.get("hook")
        tag = "firewalld" if c["table"] == "firewalld" else origin_of(c["name"])
        policy = c.get("policy")
        return {"family": c["family"], "table": c["table"], "name": c["name"], "builtin": hook is not None,
                "hook": hook, "priority": c.get("prio") if hook else None,
                "policy": policy if policy in ("accept", "drop") else None, "origin_tag": tag, "rules": []}

    # Thêm một rule vào chain với position và occurrence.
    def _add_rule(self, chain: dict, mapper: NftExprMapper, counts: Counter, r: dict) -> None:
        n = mapper.map(r.get("expr", []), r.get("comment"))
        draft = to_canonical_rule(n, chain, 1, None, 1)
        counts[draft["fingerprint"]] += 1
        chain["rules"].append(to_canonical_rule(n, chain, len(chain["rules"]) + 1, None, counts[draft["fingerprint"]]))

    # Các set có tên của nft -> list set canonical.
    def parse_sets(self, json_text: str) -> list[dict]:
        out = []
        for o in json.loads(json_text).get("nftables", []):
            s = o.get("set")
            if s:
                members = [str(e) for e in s.get("elem", []) if not isinstance(e, dict)]
                out.append({"name": s["name"], "type": str(s.get("type", "")),
                            "family": _FAMILY_SET.get(s["family"]), "members": members})
        return out
