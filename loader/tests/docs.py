"""Dựng SnapshotDoc tổng hợp cho test (không cần file txt, không cần parser)."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from itable_parser.models import CaptureCheck, Meta, ParseWarning, SectionInfo, SnapshotDoc
from itable_parser.hashing import manifest_hash

TIER2 = {"IPTABLES_SAVE", "IPSET", "NET_INTERFACES", "ROUTES", "POLICY_ROUTING", "IPV6", "LINK_DETAIL",
         "IP6TABLES_SAVE", "NFTABLES_JSON"}
EMPTY_MATCH = {k: None for k in (
    "src", "dst", "src_set", "dst_set", "src_range_raw", "dst_range_raw", "proto", "sport", "dport", "any_port",
    "icmp_type", "tcp_flags", "in_if", "out_if", "physdev_in", "physdev_out", "physdev_is_bridged", "state",
    "src_type", "dst_type", "mac_source", "pkt_type", "limit")}
EMPTY_MATCH.update(src_neg=False, dst_neg=False, src_set_neg=False, dst_set_neg=False, proto_neg=False, port_neg=False,
                   in_if_neg=False, out_if_neg=False, state_neg=False, addrtype_neg=False, unmodeled_matches=[])


# SHA-256 hex của chuỗi bất kỳ.
def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# Một rule canonical (cùng cấu trúc output parser); `pkts` chỉ ở counters, không vào hash.
def rule(pos: int, src: list[str] | None = None, dport: list | None = None, kind: str = "accept", pkts: int | None = None,
         fingerprint: str | None = None, occurrence: int = 1) -> dict:
    match = dict(EMPTY_MATCH, src=src, dport=dport, proto="tcp" if dport else None)
    return {"position": pos, "file_line": 10 + pos, "raw": f"-A INPUT #{pos}", "origin_tag": "user", "match": match,
            "verdict": {"kind": kind, "target": None, "options": {}},
            "counters": None if pkts is None else {"pkts": pkts, "bytes": pkts * 10},
            "comment": None, "match_precision": "exact", "effective_match": "normal",
            "fingerprint": fingerprint or sha(f"{pos}{src}{dport}{kind}")[:16], "occurrence": occurrence, "warnings": []}


# Một ruleset runtime với một chain INPUT.
def ruleset(rules: list[dict], code: str = "IPTABLES_SAVE", policy: str = "drop", sets: list | None = None,
            family_scope: str = "ipv4") -> dict:
    chain = {"family": "ip", "table": "filter", "name": "INPUT", "builtin": True, "hook": "input", "priority": 0,
             "policy": policy, "origin_tag": "user", "rules": rules}
    return {"schema_version": "canonical-ruleset/1.0", "server_ip": "x", "collected_at": None,
            "source": {"backend": "iptables-legacy", "tool_version": "1.4.21", "origin": "runtime",
                       "section_code": code, "family_scope": family_scope},
            "capture_quality": {"status": "complete", "expected_rules": len(rules), "captured_rules": len(rules), "note": None},
            "chains": [chain], "sets": sets or []}


# Hash nội dung một section: bỏ `counters` (giống hash_ignore thật).
def _content_hash(data: Any) -> str:
    text = json.dumps(data, sort_keys=True, default=str)
    return sha(text.replace('"counters"', '"c"'))


def _strip_counters(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_counters(v) for k, v in obj.items() if k != "counters"}
    if isinstance(obj, list):
        return [_strip_counters(v) for v in obj]
    return obj


# Dựng SnapshotDoc: `records` {code: dữ liệu}, `statuses` {code: status} (mặc định ok), `rulesets` danh sách ruleset.
def make_doc(ip: str = "10.0.0.1", collected: str = "2026-11-11T02:10:51Z", file_sha: str | None = None, *,
             records: dict | None = None, statuses: dict | None = None, rulesets: list | None = None,
             hashes: dict | None = None, status: str = "COLLECTED", warnings: list | None = None,
             capture: list | None = None, os_name: str | None = "CentOS Linux", parser_version: str = "0.3.0",
             extra_codes: tuple = ()) -> SnapshotDoc:
    records, statuses, rulesets = records or {}, statuses or {}, rulesets or []
    codes = list(dict.fromkeys([*records, *(r["source"]["section_code"] for r in rulesets), *statuses, *extra_codes]))
    secs, hs = [], {}
    for code in codes:
        st = statuses.get(code, "ok")
        data = [_strip_counters(r) for r in rulesets if r["source"]["section_code"] == code] or records.get(code)
        h = (hashes or {}).get(code) or (_content_hash(_strip_counters(data)) if st != "absent" else None)
        hs[code] = h
        secs.append(SectionInfo(code=code, status=st, tier="tier2" if code in TIER2 else "tier3", content_hash=h))
    meta = Meta(server_ip=ip, dcim_name=f"host-{ip}", manager="m", status=status, collected_at=collected,
                file_sha256=file_sha or sha(f"{ip}{collected}{sorted(hs.items())}"), file_complete=True, os_name=os_name,
                os_version="7 (Core)", kernel_release="3.10", arch="x86_64")
    if status == "COLLECTION_FAILED":
        return SnapshotDoc(meta=meta, parser_version=parser_version)
    return SnapshotDoc(meta=meta, parser_version=parser_version, manifest_hash=manifest_hash(hs), sections=secs,
                       rulesets=rulesets, records=records, warnings=warnings or [], capture=capture or [])


# Cảnh báo parser.
def warn(code: str, section: str | None = None, detail: str | None = None) -> ParseWarning:
    return ParseWarning(code=code, section_code=section, detail=detail)


def cap(family: str, table: str, expected: int | None, captured: int) -> CaptureCheck:
    return CaptureCheck(family=family, table=table, expected_rules=expected, captured_rules=captured)
