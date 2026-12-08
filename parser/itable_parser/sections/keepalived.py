"""Parse KEEPALIVED CONFIG -> bản ghi `vrrp_vip` (D-045, parser-spec D5). Không lưu auth_pass, track_*."""
from __future__ import annotations

import ipaddress
import re

_SAMPLE_MARKERS = ("router_id LVS_DEVEL", "acassen@firewall.loc")
_VIP_BLOCKS = {"virtual_ipaddress", "virtual_ipaddress_excluded"}


# Bỏ phần comment (`#`, `!`) và khoảng trắng thừa; dòng rỗng -> "".
def _clean(line: str) -> str:
    return re.split(r"[#!]", line, maxsplit=1)[0].strip()


# Đọc một dòng VIP `IP[/len] [dev X] ...` -> (ip, prefix_len, dev|None) hoặc None nếu không phải IP.
def _vip_line(line: str) -> tuple[str, int, str | None] | None:
    toks = line.split()
    addr, _, plen = toks[0].partition("/")
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None
    dev = toks[toks.index("dev") + 1] if "dev" in toks[:-1] else None
    return str(ip), int(plen) if plen else ip.max_prefixlen, dev


# Giá trị số nguyên của leaf hoặc None.
def _int(value: str) -> int | None:
    return int(value) if value.isdigit() else None


class _Instance:
    """Dữ liệu một khối `vrrp_instance`."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.fields: dict[str, str] = {}
        self.peers: list[str] = []
        self.vips: list[tuple[str, int, str | None]] = []


# Duyệt các dòng đã làm sạch theo ngăn xếp khối; ngoặc không cân -> ValueError.
def _walk(lines: list[str]) -> list[_Instance]:
    stack: list[str] = []
    instances: list[_Instance] = []
    cur: _Instance | None = None
    for line in lines:
        if line == "}":
            if not stack:
                raise ValueError("unbalanced braces in keepalived config")
            stack.pop()
            cur = cur if stack else None
        elif line.endswith("{"):
            name = line[:-1].strip()
            if not stack and name.startswith("vrrp_instance"):
                cur = _Instance(name.split(None, 1)[1] if " " in name else "")
                instances.append(cur)
            stack.append(name)
        elif cur is not None:
            _leaf(cur, stack, line)
    if stack:
        raise ValueError("unbalanced braces in keepalived config")
    return instances


# Xử lý một dòng leaf trong vrrp_instance (trực tiếp, unicast_peer, virtual_ipaddress*).
def _leaf(inst: _Instance, stack: list[str], line: str) -> None:
    if len(stack) == 1:
        key, _, val = line.partition(" ")
        inst.fields[key] = val.strip()
    elif len(stack) == 2 and stack[1] == "unicast_peer":
        inst.peers.append(line.split()[0])
    elif len(stack) == 2 and stack[1] in _VIP_BLOCKS:
        vip = _vip_line(line)
        if vip:
            inst.vips.append(vip)


# Parse cấu hình keepalived thành danh sách VIP. `held_addrs=None` -> held_at_scan luôn null.
def parse_keepalived(lines: list[str], held_addrs: set[str] | None) -> list[dict]:
    raw = [l for l in lines if not l.startswith("--- ")]
    sample = any(m in l for l in raw for m in _SAMPLE_MARKERS)
    cleaned = [c for c in (_clean(l) for l in raw) if c]
    out = []
    for inst in _walk(cleaned):
        f = inst.fields
        for ip, plen, dev in inst.vips:
            out.append({"vip": ip, "prefix_len": plen, "dev": dev or f.get("interface"),
                        "instance_name": inst.name, "virtual_router_id": _int(f.get("virtual_router_id", "")),
                        "state_cfg": f.get("state"), "priority": _int(f.get("priority", "")),
                        "unicast_peer": list(inst.peers),
                        "held_at_scan": None if held_addrs is None else ip in held_addrs,
                        "sample_config": sample})
    return out


# True khi section keepalived không có cấu hình nhưng có process keepalived đang chạy (D-045).
def keepalived_gap(status: str, process_exes: list[str]) -> bool:
    return status in ("not_available", "empty") and any(e.endswith("/keepalived") for e in process_exes)
