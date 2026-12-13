"""Bảng dispatch section -> hàm parse bản ghi (mỗi handler nhận SectionContext và RawSection)."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from .reader import RawSection
from .registry import SectionDef
from .sections import host, network
from .sections.generic import MultiFileSplitter

# Section cần dữ liệu của section khác -> parse ở lượt 2 (parser-spec D5 quy tắc 8).
DEPENDENT = {"KEEPALIVED_CONFIG"}


@dataclass
class SectionContext:
    """Ngữ cảnh parse: section theo mã, trạng thái, bản ghi lượt 1."""
    sections: dict[str, RawSection] = field(default_factory=dict)
    statuses: dict[str, str] = field(default_factory=dict)
    records: dict[str, Any] = field(default_factory=dict)
    warnings: list[tuple[str, str, str | None]] = field(default_factory=list)  # (code, section_code, detail)
    tz: timedelta | None = None  # độ lệch giờ máy so với UTC; None = không suy được

    # Dòng của section `code` hoặc [] nếu không có.
    def lines(self, code: str) -> list[str]:
        sec = self.sections.get(code)
        return sec.lines if sec else []


# ---- handler ----
def _kv(sdef: SectionDef, ctx: SectionContext, sec: RawSection) -> Any:
    return host.parse_host_kv(sdef.code, sec.lines)


def _interfaces(sdef, ctx, sec):
    return network.parse_interfaces(sec.lines)


def _routes(sdef, ctx, sec):
    return network.parse_routes(sec.lines)


def _policy_routing(sdef, ctx, sec):
    return network.parse_policy_routing(sec.lines)


def _listen(sdef, ctx, sec):
    records, warns = network.parse_listen(sec.lines, ctx.lines("LISTEN_PROCESS_PATH"))
    ctx.warnings += [(w, sdef.code, None) for w in warns]
    return records


def _flows(sdef, ctx, sec):
    listening, _ = network.parse_listen(ctx.lines("LISTENING_SOCKETS"), [])
    ports = {(r["proto"], r["port"]) for r in listening}
    local = network.interface_addrs(network.parse_interfaces(ctx.lines("NET_INTERFACES")))
    return network.parse_flows(sec.lines, ctx.lines("CONNTRACK_TABLE"), ports, local)


def _processes(sdef, ctx, sec):
    uids = {str(u["uid"]): u["name"] for u in host.parse_users(ctx.lines("LOCAL_USERS")) if u["uid"] is not None}
    return host.parse_processes(sec.lines, ctx.lines("LISTEN_PROCESS_PATH"), uids)


def _users(sdef, ctx, sec):
    return host.parse_users(sec.lines)


def _groups(sdef, ctx, sec):
    return host.parse_groups(sec.lines)


def _sudo(sdef, ctx, sec):
    return host.parse_sudo(sec.lines, MultiFileSplitter().split(ctx.lines("SUDOERS")))


def _ssh_keys(sdef, ctx, sec):
    return host.parse_ssh_keys(sec.lines)


# Cảnh báo một lần khi phải coi giờ máy là UTC (không suy được độ lệch).
def _tz_warning(ctx: SectionContext, code: str) -> None:
    if ctx.tz is None and not any(w[0] == "timezone_assumed_utc" for w in ctx.warnings):
        ctx.warnings.append(("timezone_assumed_utc", code, None))


def _logins(sdef, ctx, sec):
    rows = host.parse_logins(sec.lines, ctx.lines("LAST_LOGINS"), ctx.lines("LAST_LOGINS_PREV"),
                             ctx.lines("LOGGED_IN_USERS"), ctx.tz)
    if rows:
        _tz_warning(ctx, sdef.code)
    return rows


def _recent(sdef, ctx, sec):
    rows = host.parse_recent(sec.lines, ctx.tz)
    if rows:
        _tz_warning(ctx, sdef.code)
    return rows


def _packages(sdef, ctx, sec):
    return host.parse_packages(sec.lines)


def _systemd(sdef, ctx, sec):
    return host.parse_systemd(sec.lines)


def _docker(sdef, ctx, sec):
    return host.parse_docker(sec.lines)


def _pam(sdef, ctx, sec):
    return host.parse_pam(sec.lines)


def _cron(sdef, ctx, sec):
    return host.parse_cron(sec.lines)


def _persistence(sdef, ctx, sec):
    return host.parse_persistence(sec.lines)


_CONFIG_KIND = {"SSHD_CONFIG": "sshd_config", "SUDOERS": "sudoers", "TCP_WRAPPERS": "tcp_wrapper",
                "PAM_SECURITY": "pam_security"}


def _config_lines(sdef, ctx, sec):
    return host.parse_config_lines(_CONFIG_KIND.get(sdef.code, sdef.code.lower()), sec.lines)


def _items(sdef, ctx, sec):
    return host.parse_items(sdef.code, sec.lines)


def _keepalived(sdef, ctx, sec):
    ifs = ctx.records.get("NET_INTERFACES") if ctx.statuses.get("NET_INTERFACES") == "ok" else None
    held = network.interface_addrs(ifs) if ifs is not None else None
    return host.parse_keepalived(sec.lines, held)


_BY_CODE: dict[str, Callable] = {
    "NET_INTERFACES": _interfaces, "ROUTES": _routes, "POLICY_ROUTING": _policy_routing,
    "LISTENING_SOCKETS": _listen, "ACTIVE_CONNECTIONS": _flows, "PROCESSES": _processes,
    "LOCAL_USERS": _users, "GROUPS": _groups, "SUDO_PRIVILEGES": _sudo, "SSH_KEY_FINGERPRINTS": _ssh_keys,
    "LASTLOG": _logins, "PACKAGES": _packages, "SYSTEMD_UNITS": _systemd, "DOCKER_INSPECT": _docker,
    "KEEPALIVED_CONFIG": _keepalived, "PAM_CONFIG": _pam, "CRONTAB": _cron, "PERSISTENCE": _persistence,
    "RECENT_FILES": _recent,
}
_NO_RECORDS = {"COLLECTED_AT", "IPTABLES_COMPLETENESS"}
_KV_CODES = {"OS_RELEASE", "KERNEL", "BACKENDS_DETECTED", "FIREWALL_SERVICE_STATUS"}


# Chọn handler cho section; None = chỉ tính hash theo dòng, không có bản ghi.
def handler_for(sdef: SectionDef) -> Callable | None:
    if sdef.code in _BY_CODE:
        return _BY_CODE[sdef.code]
    if sdef.code in _NO_RECORDS or sdef.tier in ("skip", "tier2", "snapshot"):
        return None
    if sdef.code in _KV_CODES or sdef.format in ("kv", "kv_space"):
        return _kv
    if sdef.target == "config_line":
        return _config_lines
    if sdef.target == "host_item":
        return _items
    return None
