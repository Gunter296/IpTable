"""RuleNormalizer: một dòng rule iptables -> NormalizedRule (parser-spec B1..B7)."""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from . import values

_COUNTER = re.compile(r"^\[(\d+):(\d+)\]\s+")
_MAIN_ADDR = {"-s": "src", "--source": "src", "--src": "src", "-d": "dst", "--destination": "dst", "--dst": "dst"}
_MAIN_OPTS = set(_MAIN_ADDR) | {"-A", "--append", "-p", "--protocol", "-i", "--in-interface", "-o",
                                "--out-interface", "-j", "--jump", "-g", "--goto", "-m", "--match",
                                "-c", "--set-counters", "-f", "--fragment"}
_MODELED = {"tcp", "udp", "icmp", "icmp6", "ipv6-icmp", "multiport", "state", "conntrack", "comment",
            "iprange", "set", "physdev", "addrtype", "mac", "pkttype", "limit"}
# option của module -> (các module hợp lệ, số tham số, tên handler)
_OPTS: dict[str, tuple[set[str], int, str]] = {
    "--dport": ({"tcp", "udp"}, 1, "dport"), "--destination-port": ({"tcp", "udp"}, 1, "dport"),
    "--sport": ({"tcp", "udp"}, 1, "sport"), "--source-port": ({"tcp", "udp"}, 1, "sport"),
    "--dports": ({"multiport"}, 1, "dport"), "--destination-ports": ({"multiport"}, 1, "dport"),
    "--sports": ({"multiport"}, 1, "sport"), "--source-ports": ({"multiport"}, 1, "sport"),
    "--ports": ({"multiport"}, 1, "any_port"),
    "--tcp-flags": ({"tcp"}, 2, "tcp_flags"), "--syn": ({"tcp"}, 0, "syn"),
    "--icmp-type": ({"icmp"}, 1, "icmp_type"), "--icmpv6-type": ({"icmp6", "ipv6-icmp"}, 1, "icmp_type"),
    "--state": ({"state"}, 1, "state"), "--ctstate": ({"conntrack"}, 1, "state"),
    "--comment": ({"comment"}, 1, "comment"),
    "--src-range": ({"iprange"}, 1, "src_range"), "--dst-range": ({"iprange"}, 1, "dst_range"),
    "--match-set": ({"set"}, 2, "match_set"),
    "--physdev-in": ({"physdev"}, 1, "physdev_in"), "--physdev-out": ({"physdev"}, 1, "physdev_out"),
    "--physdev-is-bridged": ({"physdev"}, 0, "physdev_bridged"),
    "--src-type": ({"addrtype"}, 1, "src_type"), "--dst-type": ({"addrtype"}, 1, "dst_type"),
    "--mac-source": ({"mac"}, 1, "mac_source"), "--pkt-type": ({"pkttype"}, 1, "pkt_type"),
    "--limit": ({"limit"}, 1, "limit"), "--limit-burst": ({"limit"}, 1, "limit_burst"),
}
_EXT_TARGETS = {"ACCEPT", "DROP", "REJECT", "RETURN", "LOG", "DNAT", "SNAT", "MASQUERADE", "REDIRECT",
                "MARK", "CONNMARK", "TCPMSS", "TOS", "TTL", "ULOG", "NFLOG", "NFQUEUE", "QUEUE", "CT",
                "NOTRACK", "TPROXY", "CLASSIFY", "SET", "SECMARK", "CONNSECMARK", "DSCP", "ECN", "HL",
                "AUDIT", "CHECKSUM", "NETMAP", "SYNPROXY", "TRACE", "IDLETIMER", "RATEEST", "LED"}
_TRANSPORT = {"tcp", "udp", "sctp", "dccp", "udplite", "6", "17", "132"}


@dataclass
class NormalizedRule:
    """Một rule đã chuẩn hoá. null = tất cả, [] = không khớp gì (B1)."""
    chain: str | None = None
    raw: str = ""
    pkts: int | None = None
    bytes: int | None = None
    proto: str | None = None
    src: list[str] | None = None
    dst: list[str] | None = None
    src_range_raw: str | None = None
    dst_range_raw: str | None = None
    src_set: str | None = None
    dst_set: str | None = None
    sport: list[list[int]] | None = None
    dport: list[list[int]] | None = None
    any_port: list[list[int]] | None = None
    in_if: str | None = None
    out_if: str | None = None
    physdev_in: str | None = None
    physdev_out: str | None = None
    physdev_is_bridged: bool | None = None
    state: list[str] | None = None
    icmp_type: str | None = None
    comment: str | None = None
    action: str | None = None
    jump_target: str | None = None
    target_opts: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict)
    neg: dict[str, bool] = field(default_factory=dict)
    unmodeled: list[str] = field(default_factory=list)
    warnings: list[tuple[str, str]] = field(default_factory=list)
    effective_match: str = "normal"
    parse_error: str | None = None


class RuleNormalizer:
    """Chuẩn hoá từng dòng rule của iptables-save; không giữ trạng thái giữa các dòng."""

    def __init__(self, tool_version: str | None = None, family: str = "ip") -> None:
        self.tool_version = tool_version
        self.family = family

    # Parse một dòng rule; lỗi cú pháp không ném ngoại lệ mà ghi vào parse_error.
    def parse(self, line: str) -> NormalizedRule:
        rule = NormalizedRule()
        m = _COUNTER.match(line)
        if m:
            rule.pkts, rule.bytes = int(m.group(1)), int(m.group(2))
            line = line[m.end():]
        rule.raw = line.strip()
        try:
            tokens = shlex.split(rule.raw)
        except ValueError as exc:
            return self._fail(rule, f"shlex: {exc}")
        if not tokens or tokens[0] not in ("-A", "--append"):
            return self._fail(rule, "not a rule line")
        _RuleWalker(self, rule, tokens).run()
        return rule

    # Đánh dấu lỗi parse: effective_match unknown + cảnh báo parse_error.
    def _fail(self, rule: NormalizedRule, msg: str) -> NormalizedRule:
        rule.parse_error = msg
        rule.effective_match = "unknown"
        rule.warnings.append(("parse_error", msg))
        return rule


class _RuleWalker:
    """Duyệt token của một rule, giữ ngữ cảnh module `-m` hiện tại và cờ phủ định."""

    def __init__(self, norm: RuleNormalizer, rule: NormalizedRule, tokens: list[str]) -> None:
        self.norm, self.r, self.t = norm, rule, tokens
        self.i = 0
        self.neg = False
        self.module: str | None = None
        self.group: list[str] = []

    # Duyệt hết token, rồi chốt module cuối và kiểm tra verdict/port.
    def run(self) -> None:
        while self.i < len(self.t):
            tok = self.t[self.i]
            if tok == "!":
                self.neg = True
                self.i += 1
            elif tok in _MAIN_OPTS:
                self._main(tok)
            else:
                self._module_token(tok)
        self._flush()
        self._finish()

    # Xử lý option cấp rule (-A -s -d -p -i -o -j -g -m ...).
    def _main(self, opt: str) -> None:
        if opt in ("-m", "--match"):
            self._flush()
            self.module = self.t[self.i + 1] if self.i + 1 < len(self.t) else None
            self.i += 2
            return
        if opt in ("-j", "--jump", "-g", "--goto"):
            self._flush()
            self._target(opt)
            return
        self._flush()
        if opt in ("-c", "--set-counters"):
            self.i += 3
        elif opt in ("-f", "--fragment"):
            self.r.unmodeled.append(opt)
            self.i += 1
        else:
            self._valued_main(opt)

    # Option cấp rule có một giá trị (kèm cú pháp cũ `-s ! x`).
    def _valued_main(self, opt: str) -> None:
        neg = self.neg
        self.neg = False
        self.i += 1
        if self.i < len(self.t) and self.t[self.i] == "!":
            neg = True
            self.i += 1
            self._legacy_warning(opt)
        val = self.t[self.i] if self.i < len(self.t) else ""
        self.i += 1
        if opt in _MAIN_ADDR:
            self._address(_MAIN_ADDR[opt], val, neg)
        elif opt in ("-p", "--protocol"):
            self.r.proto = None if val == "all" else val.lower()
            self._set_neg("proto", neg)
        elif opt in ("-i", "--in-interface"):
            self.r.in_if = val
            self._set_neg("in_if", neg)
        elif opt in ("-o", "--out-interface"):
            self.r.out_if = val
            self._set_neg("out_if", neg)
        elif opt in ("-A", "--append"):
            self.r.chain = val

    # Cảnh báo cú pháp phủ định cũ khi công cụ >= 1.4.3.
    def _legacy_warning(self, opt: str) -> None:
        ver = values.version_tuple(self.norm.tool_version)
        if ver is not None and ver >= (1, 4, 3):
            self.r.warnings.append(("legacy_negation_syntax", f"{opt} !"))

    # Ghi cờ phủ định cho một khoá.
    def _set_neg(self, key: str, neg: bool) -> None:
        if neg:
            self.r.neg[key] = True

    # Chuẩn hoá `-s/-d`: IP lẻ /32, 0/0 -> None, hostname -> unknown.
    def _address(self, key: str, val: str, neg: bool) -> None:
        cidrs: list[str] = []
        for part in val.split(","):
            try:
                cidr, host_bits = values.parse_cidr(part)
            except ValueError:
                self.r.warnings.append(("unresolved_address", part))
                self.r.effective_match = "unknown"
                self._set_neg(key, neg)
                return
            if host_bits:
                self.r.warnings.append(("host_bits", part))
            if cidr is None:
                setattr(self.r, key, None)
                return
            cidrs.append(cidr)
        setattr(self.r, key, cidrs)
        self._set_neg(key, neg)

    # Xử lý `-j`/`-g` và các option của target; target không phải built-in/extension là chain.
    def _target(self, opt: str) -> None:
        name = self.t[self.i + 1] if self.i + 1 < len(self.t) else ""
        self.i += 2
        if opt in ("-g", "--goto"):
            self.r.action, self.r.jump_target = "GOTO", name
        elif name in _EXT_TARGETS:
            self.r.action = name
        else:
            self.r.action, self.r.jump_target = "JUMP", name
        while self.i < len(self.t):
            key = self.t[self.i]
            if not key.startswith("--"):
                break
            self.i += 1
            if self.i < len(self.t) and not self.t[self.i].startswith("--"):
                self.r.target_opts[key[2:]] = self.t[self.i]
                self.i += 1
            else:
                self.r.target_opts[key[2:]] = True

    # Token trong ngữ cảnh module: option đã mô hình hoá hoặc gom vào nhóm unmodeled.
    def _module_token(self, tok: str) -> None:
        spec = _OPTS.get(tok)
        modeled = spec is not None and (self.module in spec[0] or (self.module is None and self._implied(spec)))
        if not modeled:
            self._raw_token(tok)
            return
        nargs = spec[1]
        args = self.t[self.i + 1:self.i + 1 + nargs]
        self.i += 1 + nargs
        neg, self.neg = self.neg, False
        getattr(self, "_h_" + spec[2])(args, neg)

    # Option của tcp/udp dùng được khi đã có `-p tcp|udp` mà không có `-m`.
    def _implied(self, spec: tuple[set[str], int, str]) -> bool:
        return bool(spec[0] & {"tcp", "udp"}) and self.r.proto in ("tcp", "udp")

    # Gom token chưa mô hình hoá (kèm `!`) vào nhóm của module hiện tại.
    def _raw_token(self, tok: str) -> None:
        if self.neg:
            self.group.append("!")
            self.neg = False
        self.group.append(tok)
        self.i += 1

    # Chốt nhóm unmodeled của module hiện tại vào rule.
    def _flush(self) -> None:
        if self.module is not None and (self.group or self.module not in _MODELED):
            text = shlex.join(["-m", self.module, *self.group])
            self.r.unmodeled.append(text)
        self.group = []
        self.module = None

    # Kiểm tra cuối: không có verdict, port không kèm proto.
    def _finish(self) -> None:
        r = self.r
        if r.action is None:
            r.warnings.append(("no_verdict", "rule không có -j/-g"))
        has_port = any(x is not None for x in (r.sport, r.dport))
        if has_port and (r.proto or "") not in _TRANSPORT:
            r.warnings.append(("port_without_proto", r.proto or ""))
        if r.src == [] or r.dst == []:
            r.effective_match = "none"

    # ---- handler theo option (tên `_h_<handler>`) ----
    def _h_dport(self, a: list[str], neg: bool) -> None:
        self.r.dport = values.parse_ports(a[0])
        self._set_neg("port", neg)

    def _h_sport(self, a: list[str], neg: bool) -> None:
        self.r.sport = values.parse_ports(a[0])
        self._set_neg("port", neg)

    def _h_any_port(self, a: list[str], neg: bool) -> None:
        self.r.any_port = values.parse_ports(a[0])
        self._set_neg("port", neg)

    def _h_tcp_flags(self, a: list[str], neg: bool) -> None:
        self.r.extra["tcp_flags"] = {"mask": a[0].split(","), "set": a[1].split(",")}

    def _h_syn(self, a: list[str], neg: bool) -> None:
        self.r.extra["tcp_flags"] = {"mask": ["SYN", "RST", "ACK", "FIN"], "set": ["SYN"]}

    def _h_icmp_type(self, a: list[str], neg: bool) -> None:
        self.r.icmp_type = a[0]

    def _h_state(self, a: list[str], neg: bool) -> None:
        self.r.state = a[0].split(",")
        self._set_neg("state", neg)

    def _h_comment(self, a: list[str], neg: bool) -> None:
        self.r.comment = a[0]

    # `--src-range/--dst-range`: dải ngược -> [] + effective_match none + cảnh báo.
    def _range(self, key: str, raw: str) -> None:
        setattr(self.r, key + "_range_raw", raw)
        try:
            cidrs, reversed_ = values.range_to_cidrs(raw)
        except ValueError:
            self.r.warnings.append(("unresolved_address", raw))
            self.r.effective_match = "unknown"
            return
        if reversed_:
            self.r.warnings.append(("reversed_range", raw))
        setattr(self.r, key, cidrs)

    def _h_src_range(self, a: list[str], neg: bool) -> None:
        self._range("src", a[0])
        self._set_neg("src", neg)

    def _h_dst_range(self, a: list[str], neg: bool) -> None:
        self._range("dst", a[0])
        self._set_neg("dst", neg)

    # `--match-set NAME src|dst`: flag ghép (src,dst) -> nhóm unmodeled.
    def _h_match_set(self, a: list[str], neg: bool) -> None:
        flags = a[1].split(",") if len(a) > 1 else []
        if flags == ["src"]:
            self.r.src_set = a[0]
            self._set_neg("src_set", neg)
        elif flags == ["dst"]:
            self.r.dst_set = a[0]
            self._set_neg("dst_set", neg)
        else:
            self.group += (["!"] if neg else []) + ["--match-set", *a]

    def _h_physdev_in(self, a: list[str], neg: bool) -> None:
        self.r.physdev_in = a[0]

    def _h_physdev_out(self, a: list[str], neg: bool) -> None:
        self.r.physdev_out = a[0]

    def _h_physdev_bridged(self, a: list[str], neg: bool) -> None:
        self.r.physdev_is_bridged = not neg
        self.r.warnings.append(("partial_match_limit", "physdev-is-bridged"))

    def _h_src_type(self, a: list[str], neg: bool) -> None:
        self.r.extra["src_type"] = a[0]
        self._set_neg("addrtype", neg)

    def _h_dst_type(self, a: list[str], neg: bool) -> None:
        self.r.extra["dst_type"] = a[0]
        self._set_neg("addrtype", neg)

    def _h_mac_source(self, a: list[str], neg: bool) -> None:
        self.r.extra["mac_source"] = a[0]

    def _h_pkt_type(self, a: list[str], neg: bool) -> None:
        self.r.extra["pkt_type"] = a[0]

    def _h_limit(self, a: list[str], neg: bool) -> None:
        self.r.extra.setdefault("limit", {})["rate"] = a[0]
        self.r.warnings.append(("partial_match_limit", "limit"))

    def _h_limit_burst(self, a: list[str], neg: bool) -> None:
        self.r.extra.setdefault("limit", {})["burst"] = int(a[0])
