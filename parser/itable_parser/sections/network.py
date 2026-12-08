"""Parser section mạng: route, ip rule, interface, listen, flow (hàm thuần trên dòng văn bản)."""
from __future__ import annotations

import ipaddress
import re

from .generic import parse_pipe_kv

_ROUTE_TYPES = {"unicast", "local", "broadcast", "multicast", "anycast", "blackhole", "unreachable",
                "prohibit", "throw", "nat"}
_USERS_PID = re.compile(r'users:\(\("([^"]*)",(?:pid=)?(\d+)')


# Đưa dst của route về dạng CIDR: default -> 0/0, IP lẻ -> /32 (/128).
def _route_dst(tok: str, family: str) -> str:
    if tok == "default":
        return "::/0" if family == "ip6" else "0.0.0.0/0"
    if "/" in tok:
        return tok
    return tok + ("/128" if ":" in tok else "/32")


# Parse các dòng `ip route`; dòng `##` và dòng rỗng bị bỏ.
def parse_routes(lines: list[str], family: str = "ip") -> list[dict]:
    out = []
    for line in lines:
        toks = line.split()
        if not toks or toks[0].startswith("#"):
            continue
        out.append(_route(toks, family))
    return out


# Một dòng route -> dict khoá cố định.
def _route(toks: list[str], family: str) -> dict:
    rtype = "unicast"
    if toks[0] in _ROUTE_TYPES:
        rtype = toks.pop(0)
    rec = {"family": family, "table": "main", "type": rtype, "dst": _route_dst(toks[0], family),
           "gateway": None, "dev": None, "metric": None, "proto": None, "scope": None, "src": None}
    names = {"via": "gateway", "dev": "dev", "metric": "metric", "proto": "proto", "scope": "scope",
             "src": "src", "table": "table"}
    for i in range(1, len(toks) - 1):
        key = names.get(toks[i])
        if key:
            rec[key] = int(toks[i + 1]) if key == "metric" and toks[i + 1].isdigit() else toks[i + 1]
    return rec


_RULE = re.compile(r"^(\d+):\s*(.*)$")


# Parse `## ip rule`, `## ip -6 rule`, `## ip -6 route table all` thành {"ip_rules", "routes_v6"}.
def parse_policy_routing(lines: list[str]) -> dict:
    rules: list[dict] = []
    routes: list[str] = []
    mode = None
    for line in lines:
        if line.startswith("##"):
            mode = "rule6" if "-6 rule" in line else "rule4" if "rule" in line else "route6" if "-6 route" in line else None
        elif mode in ("rule4", "rule6"):
            m = _RULE.match(line.strip())
            if m:
                rules.append(_ip_rule(int(m.group(1)), m.group(2).split(), "ip6" if mode == "rule6" else "ip"))
        elif mode == "route6":
            routes.append(line)
    return {"ip_rules": rules, "routes_v6": parse_routes(routes, "ip6")}


# Một dòng `ip rule` -> dict (from all -> 0/0).
def _ip_rule(prio: int, toks: list[str], family: str) -> dict:
    rec = {"family": family, "priority": prio, "from": None, "to": None, "fwmark": None, "iif": None, "table": None}
    keys = {"from": "from", "to": "to", "fwmark": "fwmark", "iif": "iif", "lookup": "table"}
    for i in range(len(toks) - 1):
        key = keys.get(toks[i])
        if key:
            rec[key] = toks[i + 1]
    if rec["from"] == "all":
        rec["from"] = "::/0" if family == "ip6" else "0.0.0.0/0"
    if rec["to"] == "all":
        rec["to"] = None
    return rec


# Phạm vi địa chỉ: 127/8, ::1 -> host; 169.254/16, fe80::/10 -> link; còn lại global.
def classify_scope(cidr: str) -> str:
    ip = ipaddress.ip_interface(cidr).ip
    if ip.is_loopback:
        return "host"
    return "link" if ip.is_link_local else "global"


# Đoán loại interface từ tên (IF| không có cột loại): loopback/veth/bridge/tun/bond/vlan/None.
def guess_kind(name: str) -> str | None:
    if name == "lo":
        return "loopback"
    if name.startswith("veth"):
        return "veth"
    if re.search(r"\.\d+$", name):
        return "vlan"
    if name.startswith(("docker", "br", "virbr", "cni", "cali")):
        return "bridge"
    if name.startswith(("tun", "tap", "wg")):
        return "tun"
    return "bond" if name.startswith("bond") else None


# Trạng thái chuẩn: up/down (không phân biệt hoa thường), còn lại unknown.
def _state(raw: str) -> str:
    return raw.lower() if raw.lower() in ("up", "down") else "unknown"


# Parse dòng `IF|name|mac|state|...|ipv4|ipv6` (ipv4/ipv6 là hai cột cuối, CIDR cách nhau dấu phẩy).
def parse_interfaces(lines: list[str]) -> list[dict]:
    out = []
    for line in lines:
        if not line.startswith("IF|"):
            continue
        f = line[3:].split("|")
        if len(f) < 2:
            continue
        v4 = [a for a in f[-2].split(",") if a] if len(f) >= 5 else []
        v6 = [a for a in f[-1].split(",") if a] if len(f) >= 5 else []
        raw = f[2] if len(f) > 2 else ""
        addrs = [{"family": "ip", "cidr": a, "scope": classify_scope(a)} for a in v4]
        addrs += [{"family": "ip6", "cidr": a, "scope": classify_scope(a)} for a in v6]
        out.append({"name": f[0], "mac": f[1] or None, "state_raw": raw, "state": _state(raw),
                    "kind": guess_kind(f[0]), "ipv4": v4, "ipv6": v6, "addrs": addrs})
    return out


# IP trần (bỏ /len) của mọi địa chỉ interface, dùng cho held_at_scan của keepalived.
def interface_addrs(interfaces: list[dict]) -> set[str]:
    return {a.split("/")[0] for i in interfaces for a in i["ipv4"] + i["ipv6"]}


# Chuẩn hoá host của ss: bỏ ngoặc vuông và `%iface`, `*` -> 0.0.0.0, `::ffff:a.b.c.d` -> a.b.c.d.
def _norm_host(host: str) -> str:
    host = host.strip("[]").split("%")[0]
    if host == "*":
        return "0.0.0.0"
    return host[7:] if host.lower().startswith("::ffff:") and "." in host else host


# Tách `host:port` của ss (dạng cũ `:::22` cho IPv6 wildcard cũng đúng).
def _split_addr(token: str) -> tuple[str, int | None]:
    host, _, port = token.rpartition(":")
    return _norm_host(host), int(port) if port.isdigit() else None


# Đọc `users:((...))` -> (tên tiến trình, pid); hỗ trợ `pid=N` và dạng cũ `("name",pid,fd)`; không có -> None.
def parse_ss_users(field: str) -> tuple[str, int] | None:
    m = _USERS_PID.search(field)
    return (m.group(1), int(m.group(2))) if m else None


# v6only chỉ có giá trị khi dòng ss ghi rõ `v6only:1|0`; không suy từ `[::]` (D-083).
def _v6only(line: str) -> bool | None:
    m = re.search(r"v6only:([01])", line)
    return None if m is None else m.group(1) == "1"


_NETIDS = ("tcp", "udp", "tcp6", "udp6", "raw", "u_str", "p_raw")


# Tách một dòng ss thành (proto, state, local, peer, phần còn lại); dạng cũ thiếu cột Netid -> proto theo state.
def _ss_columns(line: str) -> tuple[str, str, str, str, str] | None:
    toks = line.split(None, 6)
    if len(toks) >= 5 and toks[0] in ("LISTEN", "UNCONN"):
        toks = line.split(None, 5)
        proto = "tcp" if toks[0] == "LISTEN" else "udp"
        return proto, toks[0], toks[3], toks[4], toks[5] if len(toks) > 5 else ""
    if len(toks) >= 6 and toks[0] in _NETIDS:
        return toks[0].rstrip("6"), toks[1], toks[4], toks[5], toks[6] if len(toks) > 6 else ""
    return None


# Nối socket nghe (ss) với PROC theo pid; không lưu pid. Trả (bản ghi, cảnh báo); thiếu PROC -> `listen_process_missing`.
def parse_listen(ss_lines: list[str], proc_lines: list[str]) -> tuple[list[dict], list[str]]:
    procs = {p.get("pid"): p for p in parse_pipe_kv(proc_lines, "PROC")}
    out = []
    for line in ss_lines:
        cols = _ss_columns(line)
        if cols is None or cols[1] not in ("LISTEN", "UNCONN"):
            continue
        proto, _, local, _, rest = cols
        bind, port = _split_addr(local)
        users = parse_ss_users(rest)
        p = procs.get(str(users[1]), {}) if users else {}
        out.append({"proto": proto, "bind_addr": bind, "family": "ip6" if ":" in bind else "ip",
                    "v6only": _v6only(line), "port": port, "exe": p.get("exe") or None,
                    "user": p.get("user") or None, "unit": p.get("unit") or None, "pkg": p.get("pkg") or None,
                    "sha256": p.get("sha256") or None, "process": users[0] if users else None})
    warnings = ["listen_process_missing"] if out and not procs else []
    return out, warnings


# Flow từ một dòng `CONN|[netid] state recvq sendq local peer [users]` -> (proto, state, local, peer, process).
def _conn_entry(line: str) -> tuple | None:
    toks = line[5:].split(None, 6)
    proto = "tcp"
    if toks and toks[0] in _NETIDS:
        proto = toks[0].rstrip("6")
        toks = toks[1:]
    if len(toks) < 5:
        return None
    users = parse_ss_users(toks[5] if len(toks) > 5 else "")
    return proto, toks[0], _split_addr(toks[3]), _split_addr(toks[4]), users[0] if users else None


# Chuẩn hoá flow ss: gán chiều theo port local đang nghe (D-173); trả (flow, khoá gộp nội bộ hoặc None).
def _resolve_conn(entry: tuple, listen_ports: set, local_ips: set) -> tuple[dict, tuple | None]:
    proto, state, loc, peer, process = entry
    base = {"source": "ss", "proto": proto, "state": state, "process": process}
    internal = peer[0] in local_ips or peer[0] in ("::1",) or peer[0].startswith("127.")
    if internal:
        ends = sorted([loc, peer])
        listening = [e for e in ends if (proto, e[1]) in listen_ports]
        pair = (proto, tuple(ends))
        if len(listening) == 1:
            dst = listening[0]
            src = peer if dst == loc else loc
            return {**base, "src": src[0], "dst": dst[0], "dport": dst[1], "direction": "in"}, pair
        return {**base, "src": ends[0][0], "dst": ends[1][0], "dport": None, "direction": "unknown"}, pair
    if (proto, loc[1]) in listen_ports:
        return {**base, "src": peer[0], "dst": loc[0], "dport": loc[1], "direction": "in"}, None
    return {**base, "src": loc[0], "dst": peer[0], "dport": peer[1], "direction": "out"}, None


# Flow từ một dòng `CT|...`: chiều gốc (src=/dst= đầu tiên); direction theo địa chỉ local.
def _ct_flow(line: str, local_ips: set) -> dict | None:
    toks = line[3:].split()
    if len(toks) < 5:
        return None
    first: dict[str, str] = {}
    for t in toks:
        k, sep, v = t.partition("=")
        if sep and k in ("src", "dst", "dport") and k not in first:
            first[k] = v
    state = toks[5] if len(toks) > 5 and "=" not in toks[5] and not toks[5].startswith("[") else None
    src, dst = _norm_host(first.get("src", "")), _norm_host(first.get("dst", ""))
    dport = int(first["dport"]) if "dport" in first else None
    direction = "in" if dst in local_ips else "out" if src in local_ips else "unknown"
    if direction == "unknown":
        src, dst = sorted([src, dst])
        dport = None
    return {"source": "conntrack", "proto": toks[2], "state": state, "src": src, "dst": dst, "dport": dport,
            "process": None, "direction": direction}


# Gộp flow theo (proto, src, dst, dport, direction); times_seen = số kết nối của nguồn nhiều nhất.
def _merge(flows: list[dict]) -> list[dict]:
    groups: dict[tuple, dict] = {}
    counts: dict[tuple, dict[str, int]] = {}
    for f, weight in flows:
        key = (f["proto"], f["src"], f["dst"], f["dport"], f["direction"])
        counts.setdefault(key, {}).setdefault(f["source"], 0)
        counts[key][f["source"]] += weight
        cur = groups.get(key)
        if cur is None or (f["source"] == "ss" and cur["source"] != "ss"):
            groups[key] = dict(f)
    for key, g in groups.items():
        g["times_seen"] = max(counts[key].values())
    return list(groups.values())


# Parse CONN (ss) và CT (conntrack) thành flow_seen: gộp kết nối nội bộ hai dòng, chiều in/out/unknown (D-172 Q8, D-173).
def parse_flows(conn_lines: list[str], ct_lines: list[str], listen_ports: set[tuple[str, int]],
                local_ips: set[str]) -> list[dict]:
    pairs: set[tuple] = set()
    flows: list[tuple[dict, int]] = []
    for line in conn_lines:
        entry = _conn_entry(line) if line.startswith("CONN|") else None
        if entry is None:
            continue
        flow, pair = _resolve_conn(entry, listen_ports, local_ips)
        if pair is not None:
            if pair in pairs:
                continue
            pairs.add(pair)
        flows.append((flow, 1))
    for line in ct_lines:
        flow = _ct_flow(line, local_ips) if line.startswith("CT|") else None
        if flow:
            flows.append((flow, 1))
    return _merge(flows)
