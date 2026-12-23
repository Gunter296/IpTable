"""SourceSelector: chọn nguồn rule (runtime v4/v6, persistent) và dựng ruleset canonical (D-006, D-013)."""
from __future__ import annotations

import re

from ..reader import RawSection, RawSnapshot
from ..registry import SectionRegistry
from ..sections.generic import MultiFileSplitter
from ..stages import stage
from .iptables_adapter import IptablesSaveAdapter
from .ipset import parse_ipset
from .nft_adapter import NftJsonAdapter

_VERSION = re.compile(r"iptables v([0-9][0-9.]*)(\s*\((nf_tables|legacy)\))?")
_IPT_LINE = re.compile(r"^ipt\|([^|]+)\|chains=\d+\|rules=(\d+)")
_ALT_MIN_RATIO = 0.9
# Bảng nft trùng với iptables (iptables-nft ghi vào nftables): bỏ khi gộp NFT JSON.
_IPT_TABLES = frozenset((fam, t) for fam in ("ip", "ip6") for t in ("filter", "nat", "mangle", "raw", "security"))
EPOCH = "1970-01-01T00:00:00Z"


# Đếm rule trong list chain canonical.
def count_rules(chains: list[dict]) -> int:
    return sum(len(c["rules"]) for c in chains)


# Số rule kỳ vọng theo bảng từ section IPTABLES COMPLETENESS CHECK (family ip); không có -> {}.
def expected_by_table(snap: RawSnapshot) -> dict[str, int]:
    sec = snap.get("IPTABLES_COMPLETENESS")
    out: dict[str, int] = {}
    for line in (sec.lines if sec else []):
        m = _IPT_LINE.match(line.strip())
        if m:
            out[m.group(1)] = out.get(m.group(1), 0) + int(m.group(2))
    return out


# Completeness theo (family, table): expected từ `ipt|...` (chỉ family ip), captured đếm trong ruleset runtime đã chọn.
def capture_by_table(snap: RawSnapshot, rulesets: list[dict]) -> list[dict]:
    expected = expected_by_table(snap)
    captured: dict[tuple[str, str], int] = {}
    for rs in rulesets:
        if rs["source"]["origin"] != "runtime":
            continue
        for c in rs["chains"]:
            key = (c["family"], c["table"])
            captured[key] = captured.get(key, 0) + len(c["rules"])
    for table in expected:
        captured.setdefault(("ip", table), 0)
    return [{"family": fam, "table": table, "expected_rules": expected.get(table) if fam == "ip" else None,
             "captured_rules": n} for (fam, table), n in sorted(captured.items())]


class SourceSelector:
    """Từ một RawSnapshot dựng danh sách ruleset canonical."""

    def __init__(self, registry: SectionRegistry) -> None:
        self.registry = registry

    # Dựng ruleset theo thứ tự: runtime IPv4, runtime IPv6, persistent IPv4. Snapshot lỗi -> [].
    def build(self, snap: RawSnapshot) -> list[dict]:
        if snap.header.status == "COLLECTION_FAILED":
            return []
        ctx = _Context(self.registry, snap)
        with stage("parse.rulesets:IPTABLES_SAVE"):
            v4 = self._runtime_v4(ctx)
        if not v4:
            with stage("parse.rulesets:NFTABLES"):
                v4 = self._runtime_nft(ctx)
        with stage("parse.rulesets:IP6TABLES_SAVE"):
            v6 = self._runtime_v6(ctx)
        out = [r for r in (v4, v6) if r]
        with stage("parse.rulesets:PERSISTENT"):
            out += self._persistent(ctx)
        return out

    # Lấy section usable (ok hoặc truncated) theo mã, ngược lại None.
    def _usable(self, ctx: "_Context", code: str) -> RawSection | None:
        sec = ctx.snap.get(code)
        if sec is None:
            return None
        sdef = self.registry.match(sec.title)
        return sec if self.registry.status(sdef, sec) in ("ok", "truncated") else None

    # Runtime IPv4: IPTABLES_SAVE, hoặc NF_TABLES_CONTAINER nếu bản save thiếu rule (D-006).
    def _runtime_v4(self, ctx: "_Context") -> dict | None:
        primary = self._usable(ctx, "IPTABLES_SAVE")
        alt = self._usable(ctx, "NF_TABLES_CONTAINER")
        adapter = IptablesSaveAdapter(ctx.tool_version, "ip")
        code, chains = None, []
        if primary is not None:
            code, chains = "IPTABLES_SAVE", adapter.parse(primary.lines, primary.line_start)
        exp = ctx.expected
        note = None
        if alt is not None and exp is not None and count_rules(chains) < exp:
            alt_chains = adapter.parse(alt.lines, alt.line_start)
            if count_rules(alt_chains) >= _ALT_MIN_RATIO * exp:
                code, chains = "NF_TABLES_CONTAINER", alt_chains
                note = "IPTABLES-SAVE thiếu rule so với completeness check; dùng NF_TABLES VIA CONTAINER"
        if code is None:
            return None
        sets = self._sets(ctx)
        extra, extra_sets = self._nft_extra(ctx)
        chains, sets = chains + extra, sets + extra_sets
        return ctx.ruleset(chains, "runtime", code, "ipv4", ctx.quality(count_rules(chains), note), sets)

    # Văn bản JSON của section NFTABLES_JSON nếu usable, ngược lại None.
    def _nft_text(self, ctx: "_Context") -> str | None:
        sec = self._usable(ctx, "NFTABLES_JSON")
        return "\n".join(sec.lines) if sec is not None else None

    # iptables-nft: thêm chain/set nft không trùng bảng iptables (skip_tables).
    def _nft_extra(self, ctx: "_Context") -> tuple[list[dict], list[dict]]:
        text = self._nft_text(ctx)
        if text is None or ctx.backend != "iptables-nft":
            return [], []
        adapter = NftJsonAdapter()
        return adapter.parse(text, _IPT_TABLES), adapter.parse_sets(text)

    # nft thuần (không dùng được iptables-save): toàn bộ ruleset từ NFTABLES_JSON.
    def _runtime_nft(self, ctx: "_Context") -> dict | None:
        text = self._nft_text(ctx)
        if text is None:
            return None
        adapter = NftJsonAdapter()
        chains = adapter.parse(text)
        quality = {"status": "unknown", "expected_rules": None, "captured_rules": count_rules(chains), "note": None}
        rs = ctx.ruleset(chains, "runtime", "NFTABLES_JSON", "both", quality, adapter.parse_sets(text))
        rs["source"].update(backend="nft", tool_version=None)
        return rs

    # Danh sách set từ section IPSET (nếu có).
    def _sets(self, ctx: "_Context") -> list[dict]:
        sec = self._usable(ctx, "IPSET")
        return parse_ipset(sec.lines) if sec is not None else []

    # Runtime IPv6 từ IP6TABLES_SAVE; bỏ qua nếu không có rule.
    def _runtime_v6(self, ctx: "_Context") -> dict | None:
        sec = self._usable(ctx, "IP6TABLES_SAVE")
        if sec is None:
            return None
        chains = IptablesSaveAdapter(ctx.tool_version, "ip6").parse(sec.lines, sec.line_start)
        if count_rules(chains) == 0:
            return None
        quality = {"status": "unknown", "expected_rules": None, "captured_rules": count_rules(chains), "note": None}
        return ctx.ruleset(chains, "runtime", "IP6TABLES_SAVE", "ipv6", quality, [])

    # Persistent IPv4 từ các section PERSISTENT_*: lấy file con đầu tiên có `*filter`/`*nat`.
    def _persistent(self, ctx: "_Context") -> list[dict]:
        out = []
        for code in ("PERSISTENT_IPTABLES",):
            sec = self._usable(ctx, code)
            rs = self._persistent_one(ctx, sec, code) if sec is not None else None
            if rs:
                out.append(rs)
        return out

    # Dựng ruleset persistent từ một section; None nếu không có rule.
    def _persistent_one(self, ctx: "_Context", sec: RawSection, code: str) -> dict | None:
        files = [(p, body, off) for p, body, off in MultiFileSplitter().split_indexed(sec.lines)
                 if any(l.startswith(("*filter", "*nat")) for l in body)]
        if not files:
            return None
        _, body, off = files[0]
        chains = IptablesSaveAdapter(ctx.tool_version, "ip").parse(body, sec.line_start + off)
        if count_rules(chains) == 0:
            return None
        note = f"{len(files)} file cấu hình, chỉ đọc file đầu" if len(files) > 1 else None
        quality = {"status": "unknown", "expected_rules": None, "captured_rules": count_rules(chains), "note": note}
        return ctx.ruleset(chains, "persistent", code, "ipv4", quality, [])


class _Context:
    """Thông tin chung của một snapshot: backend, version, số rule kỳ vọng, collected_at."""

    def __init__(self, registry: SectionRegistry, snap: RawSnapshot) -> None:
        self.snap = snap
        self.backend, self.tool_version = self._backend()
        self.expected = self._expected()
        self.collected_at = self._collected_at()

    # Đọc IPTABLES BACKEND: `iptables vX (nf_tables)` -> iptables-nft, còn lại iptables-legacy.
    def _backend(self) -> tuple[str, str | None]:
        sec = self.snap.get("IPTABLES_BACKEND")
        m = _VERSION.search("\n".join(sec.lines)) if sec else None
        if m is None:
            return "iptables-legacy", None
        return ("iptables-nft" if m.group(3) == "nf_tables" else "iptables-legacy"), m.group(1)

    # Tổng `rules=` của các dòng `ipt|<bảng>|chains=N|rules=N`; không có dòng nào -> None.
    def _expected(self) -> int | None:
        counts = expected_by_table(self.snap)
        return sum(counts.values()) if counts else None

    # Thời điểm thu thập từ section COLLECTED_AT (dòng đầu không rỗng).
    def _collected_at(self) -> str:
        sec = self.snap.get("COLLECTED_AT")
        for line in (sec.lines if sec else []):
            if line.strip():
                return line.strip()
        return EPOCH

    # capture_quality: complete khi captured >= expected, incomplete khi thiếu, unknown khi không có expected.
    def quality(self, captured: int, note: str | None) -> dict:
        if self.expected is None:
            status = "unknown"
        else:
            status = "complete" if captured >= self.expected else "incomplete"
        return {"status": status, "expected_rules": self.expected, "captured_rules": captured, "note": note}

    # Dựng dict ruleset canonical hoàn chỉnh.
    def ruleset(self, chains: list[dict], origin: str, code: str, scope: str, quality: dict, sets: list[dict]) -> dict:
        return {"schema_version": "canonical-ruleset/1.0", "server_ip": self.snap.header.ip,
                "collected_at": self.collected_at,
                "source": {"backend": self.backend, "tool_version": self.tool_version, "origin": origin,
                           "section_code": code, "family_scope": scope},
                "capture_quality": quality, "chains": chains, "sets": sets}
