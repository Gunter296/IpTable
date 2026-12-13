"""Hàm thuần chuẩn hoá giá trị trong rule: địa chỉ, dải IP, port, version công cụ."""
from __future__ import annotations

import ipaddress

PORT_MAX = 65535


# Đổi chuỗi version `1.4.21` thành tuple số; không đọc được -> None.
def version_tuple(version: str | None) -> tuple[int, ...] | None:
    if not version:
        return None
    try:
        return tuple(int(p) for p in version.split(".")[:3])
    except ValueError:
        return None


# Chuẩn hoá một địa chỉ/CIDR thành (cidr, host_bits); `/0` mặc định -> cidr None. Lỗi -> ValueError.
def parse_cidr(value: str) -> tuple[str | None, bool]:
    net = ipaddress.ip_network(value, strict=False)
    host_bits = "/" in value and net.network_address != ipaddress.ip_interface(value).ip
    if net.prefixlen == 0:
        return None, False
    return str(net), bool(host_bits)


# Dải `a-b` -> (list CIDR tối giản, reversed). Dải ngược -> ([], True).
def range_to_cidrs(value: str) -> tuple[list[str], bool]:
    lo_s, _, hi_s = value.partition("-")
    lo, hi = ipaddress.ip_address(lo_s), ipaddress.ip_address(hi_s)
    if int(lo) > int(hi):
        return [], True
    return [str(n) for n in ipaddress.summarize_address_range(lo, hi)], False


# Danh sách port `8001:8003,22,:1024,8080:` -> list [lo, hi].
def parse_ports(value: str) -> list[list[int]]:
    out: list[list[int]] = []
    for part in value.split(","):
        if ":" in part:
            lo, _, hi = part.partition(":")
            out.append([int(lo) if lo else 0, int(hi) if hi else PORT_MAX])
        else:
            out.append([int(part), int(part)])
    return out


# Chuẩn hoá địa chỉ đơn lẻ thành /32 (/128) hoặc CIDR (host bits -> network).
def to_cidr(value: str) -> str:
    return str(ipaddress.ip_network(value, strict=False))
