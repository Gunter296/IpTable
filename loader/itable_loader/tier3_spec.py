"""Khai báo bảng tầng 3 (cột, kiểu, khoá tự nhiên theo schema v1.4) và chuẩn hoá bản ghi parser thành dòng."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class TableSpec:
    """Bảng tầng 3: `columns` = (tên, kiểu); `key` = khoá tự nhiên; `required` = cột NOT NULL."""
    columns: tuple[tuple[str, str], ...]
    key: tuple[str, ...]
    required: tuple[str, ...] = ()


# Chuỗi `tên[:kiểu]` cách nhau dấu cách -> tuple (tên, kiểu); kiểu mặc định text.
def _cols(text: str) -> tuple[tuple[str, str], ...]:
    return tuple((c.split(":")[0], c.split(":")[1] if ":" in c else "text") for c in text.split())


TABLES: dict[str, TableSpec] = {
    "host_kv": TableSpec(_cols("section_code key value"), ("section_code", "key"), ("section_code", "key")),
    "package": TableSpec(_cols("name version arch install_time:ts"), ("name", "arch", "version"), ("name", "version", "arch")),
    "systemd_unit": TableSpec(_cols("unit load active sub enabled runlevels"), ("unit",), ("unit",)),
    "local_user": TableSpec(_cols("name pw_status lastchg:int pw_min:int pw_max:int pw_warn:int pw_inactive:int expire:int "
                                  "uid:int gid:int gecos home shell groups:array authkeys:int"), ("name",), ("name",)),
    "local_group": TableSpec(_cols("name gid:int members:array"), ("name",), ("name",)),
    "ssh_key": TableSpec(_cols("user file fingerprint bits:int key_type comment occurrences:int"),
                         ("user", "file", "fingerprint"), ("user", "file", "fingerprint")),
    "sudo_rule": TableSpec(_cols("source principal rule run_as nopasswd:bool commands"),
                           ("source", "principal", "rule"), ("source", "principal", "rule")),
    "pam_rule": TableSpec(_cols("service file line_no:int type optional_dash:bool control module args"),
                          ("file", "line_no"), ("file", "line_no")),
    "cron_entry": TableSpec(_cols("source_file owner schedule command"), ("source_file", "owner", "schedule", "command"),
                            ("source_file", "owner", "schedule", "command")),
    "config_line": TableSpec(_cols("kind file line_no:int text"), ("kind", "file", "line_no"), ("kind", "file", "line_no")),
    "persistence_item": TableSpec(_cols("kind path detail attrs:json"), ("kind", "path", "detail"), ("kind", "path", "detail")),
    "docker_container": TableSpec(_cols("container_id name network_mode ips:json port_bindings:json"), ("container_id",),
                                  ("container_id",)),
    "host_item": TableSpec(_cols("kind name attrs:json"), ("kind", "name"), ("kind", "name")),
    "process_seen": TableSpec(_cols("exe sha256 user cmdline name pkg unit"), ("exe", "sha256", "user", "cmdline"), ("exe",)),
    "listen_seen": TableSpec(_cols("proto family bind_addr:inet port:int v6only:bool exe user process unit pkg sha256"),
                             ("proto", "family", "bind_addr", "port", "exe"), ("proto", "family", "bind_addr", "port")),
    "flow_seen": TableSpec(_cols("proto src:inet dst:inet dport:int state process source direction times_seen:int"),
                           ("proto", "src", "dst", "dport")),
    "login_event": TableSpec(_cols("user tty from_ip:inet login_at:ts logout_at:ts source"),
                             ("user", "tty", "from_ip", "login_at"), ("user",)),
    "recent_file": TableSpec(_cols("path mtime:ts owner mode size:int"), ("path",), ("path",)),
    "vrrp_vip": TableSpec(_cols("vip:inet prefix_len:int dev instance_name virtual_router_id:int state_cfg priority:int "
                                "unicast_peer:json held_at_scan:bool sample_config:bool"), ("vip", "dev"), ("vip", "dev")),
}


# Chuỗi địa chỉ -> dạng chuẩn của inet; không phải IP (vd `:0`, hostname) -> None; ::ffff:a.b.c.d -> IPv4.
def to_inet(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().strip("[]")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


# Chuỗi thời gian (ISO có/không offset, hoặc `YYYY-MM-DD HH:MM`) -> datetime có múi giờ; không đọc được -> None.
def to_ts(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value
    text = str(value).strip().replace("Z", "+00:00")
    for parse in (datetime.fromisoformat, lambda s: datetime.strptime(s, "%Y-%m-%d %H:%M")):
        try:
            dt = parse(text)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


# Số nguyên hoặc None.
def _to_int(value: Any) -> int | None:
    try:
        return None if value is None or value == "" else int(value)
    except (TypeError, ValueError):
        return None


# Chuẩn hoá một giá trị theo kiểu cột.
def _convert(value: Any, kind: str) -> Any:
    if kind == "inet":
        return to_inet(value)
    if kind == "ts":
        return to_ts(value)
    if kind == "int":
        return _to_int(value)
    if kind == "array":
        return None if value is None else list(value)
    return value


# Bản ghi parser -> dòng chuẩn của bảng; None khi thiếu cột bắt buộc không điền được (vd vip không hợp lệ).
def to_row(table: str, rec: dict, section_code: str) -> dict | None:
    spec = TABLES[table]
    row: dict[str, Any] = {}
    for name, kind in spec.columns:
        row[name] = _convert(rec.get(name), kind)
    row["section_code"] = section_code
    for name in spec.required:
        kind = dict(spec.columns)[name]
        if row[name] is None:
            if kind == "inet":
                return None
            row[name] = 0 if kind == "int" else ""
    return row
