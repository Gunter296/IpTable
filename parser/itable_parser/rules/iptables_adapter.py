"""IptablesSaveAdapter: nội dung iptables-save -> list chain canonical."""
from __future__ import annotations

from collections import Counter

from .canonical import hook_priority, origin_of, origin_of_rule, to_canonical_rule
from .normalizer import RuleNormalizer

_POLICY = {"ACCEPT": "accept", "DROP": "drop"}


class IptablesSaveAdapter:
    """Parse một khối iptables-save (một hoặc nhiều `*table`) cho một family."""

    def __init__(self, tool_version: str | None, family: str) -> None:
        self.family = family
        self.norm = RuleNormalizer(tool_version, family)

    # Parse các dòng; `line_start` là số dòng file của lines[0]. Trả list chain canonical.
    def parse(self, lines: list[str], line_start: int) -> list[dict]:
        chains: dict[tuple[str, str], dict] = {}
        seen: dict[tuple[str, str], Counter] = {}
        table: str | None = None
        for idx, line in enumerate(lines):
            line = line.strip()
            if line.startswith("*"):
                table = line[1:]
            elif line.startswith(":") and table:
                self._declare(chains, table, line)
            elif table and (line.startswith("-A ") or (line.startswith("[") and "-A " in line)):
                self._add_rule(chains, seen, table, line, line_start + idx)
        self._finalize(chains)
        return list(chains.values())

    # Khai báo chain từ dòng `:NAME POLICY [p:b]`.
    def _declare(self, chains: dict, table: str, line: str) -> None:
        name, policy = line[1:].split()[:2]
        chain = self._chain(chains, table, name)
        chain["policy"] = _POLICY.get(policy)

    # Lấy chain theo (table, name), tạo mới nếu chưa có (kể cả chain chưa khai báo).
    def _chain(self, chains: dict, table: str, name: str) -> dict:
        key = (table, name)
        if key not in chains:
            hook, prio = hook_priority(table, name)
            chains[key] = {"family": self.family, "table": table, "name": name, "builtin": hook is not None,
                           "hook": hook, "priority": prio, "policy": None, "origin_tag": origin_of(name), "rules": []}
        return chains[key]

    # Parse một dòng rule rồi thêm vào chain tương ứng.
    def _add_rule(self, chains: dict, seen: dict, table: str, line: str, file_line: int) -> None:
        n = self.norm.parse(line)
        if n.chain is None:
            return
        chain = self._chain(chains, table, n.chain)
        draft = to_canonical_rule(n, chain, 1, file_line, 1)
        counts = seen.setdefault((table, n.chain), Counter())
        counts[draft["fingerprint"]] += 1
        rule = to_canonical_rule(n, chain, len(chain["rules"]) + 1, file_line, counts[draft["fingerprint"]])
        rule["_in"], rule["_neg"] = (n.in_if, n.out_if), dict(n.neg)
        chain["rules"].append(rule)

    # Sau khi biết hết chain: cảnh báo jump lạ, kế thừa tag từ chain đích, tag docker FORWARD (D-145).
    def _finalize(self, chains: dict) -> None:
        for (table, _), chain in chains.items():
            for rule in chain["rules"]:
                in_if, out_if = rule.pop("_in")
                neg = rule.pop("_neg")
                self._inherit(chains, table, chain, rule)
                tag = origin_of_rule(table, chain, in_if, out_if, neg)
                if tag is not None:
                    rule["origin_tag"] = tag

    # Xử lý jump/goto: chain đích không tồn tại -> cảnh báo; chain user jump tới chain tự sinh -> lấy tag đích.
    def _inherit(self, chains: dict, table: str, chain: dict, rule: dict) -> None:
        v = rule["verdict"]
        if v["kind"] not in ("jump", "goto"):
            return
        target = chains.get((table, v["target"]))
        if target is None:
            rule["warnings"].append({"code": "unknown_jump_target", "detail": v["target"]})
        elif chain["origin_tag"] == "user" and target["origin_tag"] != "user":
            rule["origin_tag"] = target["origin_tag"]
