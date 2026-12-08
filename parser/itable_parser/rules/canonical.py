"""Chuyển NormalizedRule sang rule canonical (contract 2): fingerprint, origin_tag, hook/priority."""
from __future__ import annotations

import hashlib
import json
import re

from .normalizer import NormalizedRule

_HOOK_CHAINS = {
    "filter": {"INPUT", "FORWARD", "OUTPUT"},
    "nat": {"PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"},
    "mangle": {"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"},
    "raw": {"PREROUTING", "OUTPUT"},
    "security": {"INPUT", "FORWARD", "OUTPUT"},
}
_TABLE_PRIO = {"raw": -300, "mangle": -150, "filter": 0, "security": 50}
_NAT_PRIO = {"PREROUTING": -100, "OUTPUT": -100, "INPUT": 100, "POSTROUTING": 100}
_ORIGIN_PREFIX = [("DOCKER", "docker"), ("KUBE-", "k8s"), ("cali-", "calico"), ("neutron-", "neutron"),
                  ("CNI-", "cni"), ("ufw-", "ufw"), ("ufw6-", "ufw"), ("f2b-", "fail2ban"),
                  ("IN_", "firewalld"), ("FWDI_", "firewalld"), ("FWDO_", "firewalld")]
_DOCKER_IF = re.compile(r"^(docker0|br-[0-9a-f]{12})$")
_VERDICT = {"ACCEPT": "accept", "DROP": "drop", "REJECT": "reject", "RETURN": "return", "LOG": "log",
            "DNAT": "nat", "SNAT": "nat", "MASQUERADE": "nat", "REDIRECT": "nat",
            "MARK": "mark", "CONNMARK": "mark", "JUMP": "jump", "GOTO": "goto"}


# Tag nguồn gốc của một chain theo tiền tố tên.
def origin_of(chain_name: str) -> str:
    for prefix, tag in _ORIGIN_PREFIX:
        if chain_name.startswith(prefix):
            return tag
    return "user"


# D-145: rule trong FORWARD (filter, built-in) có -i/-o không phủ định là docker0 / br-<12 hex> -> "docker".
def origin_of_rule(table: str, chain: dict, in_if: str | None, out_if: str | None, neg: dict[str, bool]) -> str | None:
    if table != "filter" or chain["name"] != "FORWARD" or not chain["builtin"]:
        return None
    for name, key in ((in_if, "in_if"), (out_if, "out_if")):
        if name and not neg.get(key) and _DOCKER_IF.match(name):
            return "docker"
    return None


# Hook và priority của chain iptables: (hook, priority); chain thường -> (None, None).
def hook_priority(table: str, chain: str) -> tuple[str | None, int | None]:
    if chain not in _HOOK_CHAINS.get(table, set()):
        return None, None
    prio = _NAT_PRIO[chain] if table == "nat" else _TABLE_PRIO.get(table)
    return chain.lower(), prio


# fingerprint = sha256(family, table, chain, match, verdict{kind,target})[:16] (không gồm position/counter/comment).
def fingerprint(chain: dict, match: dict, verdict: dict) -> str:
    payload = {"f": chain["family"], "t": chain["table"], "c": chain["name"], "m": match,
               "v": {"kind": verdict["kind"], "target": verdict.get("target")}}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]


# Dựng dict `match` đầy đủ trường từ NormalizedRule.
def _match_of(n: NormalizedRule) -> dict:
    x, neg = n.extra, n.neg
    return {
        "src": n.src, "dst": n.dst, "src_neg": neg.get("src", False), "dst_neg": neg.get("dst", False),
        "src_set": n.src_set, "dst_set": n.dst_set,
        "src_set_neg": neg.get("src_set", False), "dst_set_neg": neg.get("dst_set", False),
        "src_range_raw": n.src_range_raw, "dst_range_raw": n.dst_range_raw,
        "proto": n.proto, "proto_neg": neg.get("proto", False),
        "sport": n.sport, "dport": n.dport, "any_port": n.any_port, "port_neg": neg.get("port", False),
        "icmp_type": n.icmp_type, "tcp_flags": x.get("tcp_flags"),
        "in_if": n.in_if, "out_if": n.out_if,
        "in_if_neg": neg.get("in_if", False), "out_if_neg": neg.get("out_if", False),
        "physdev_in": n.physdev_in, "physdev_out": n.physdev_out, "physdev_is_bridged": n.physdev_is_bridged,
        "state": n.state, "state_neg": neg.get("state", False),
        "src_type": x.get("src_type"), "dst_type": x.get("dst_type"), "addrtype_neg": neg.get("addrtype", False),
        "mac_source": x.get("mac_source"), "pkt_type": x.get("pkt_type"), "limit": x.get("limit"),
        "unmodeled_matches": list(n.unmodeled),
    }


# Dựng verdict canonical: kind map theo bảng D-013, target = chain đích hoặc tên target gốc.
def _verdict_of(n: NormalizedRule) -> dict:
    if n.action is None:
        return {"kind": "none", "target": None, "options": {}}
    kind = _VERDICT.get(n.action, "other")
    target = n.jump_target if kind in ("jump", "goto") else (n.action if kind in ("nat", "mark", "other") else None)
    return {"kind": kind, "target": target, "options": dict(n.target_opts)}


# Độ chính xác khớp: unknown / over_approx / exact.
def _precision(n: NormalizedRule) -> str:
    if n.effective_match == "unknown" or n.parse_error:
        return "unknown"
    return "over_approx" if n.unmodeled else "exact"


# Dựng rule canonical (origin_tag tạm theo chain; adapter tinh chỉnh sau).
def to_canonical_rule(n: NormalizedRule, chain: dict, position: int, file_line: int | None, occurrence: int) -> dict:
    match, verdict = _match_of(n), _verdict_of(n)
    warnings = [{"code": c, "detail": d} for c, d in n.warnings]
    if n.any_port is not None:
        warnings.append({"code": "any_port", "detail": None})
    counters = None if n.pkts is None else {"pkts": n.pkts, "bytes": n.bytes}
    return {"position": position, "file_line": file_line, "raw": n.raw, "origin_tag": chain["origin_tag"],
            "match": match, "verdict": verdict, "counters": counters, "comment": n.comment,
            "match_precision": _precision(n), "effective_match": n.effective_match,
            "fingerprint": fingerprint(chain, match, verdict), "occurrence": occurrence, "warnings": warnings}
