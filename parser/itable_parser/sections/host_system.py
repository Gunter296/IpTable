"""Parser section hệ thống: OS/kernel, process, systemd, docker, item văn bản."""
from __future__ import annotations

import json
import re

from .generic import KeyValueParser, MultiFileSplitter, PipeRecordParser, parse_pipe_kv

_PS_COLS = ["pid", "name", "state", "ppid", "uid", "gid", "threads", "path", "cmdline", "tty_nr"]
_CHKCONFIG = re.compile(r"^(\S+)\s+(0:\w+(?:\s+\d:\w+)*)\s*$")


# Giá trị `KEY=value` của os-release (bỏ nháy).
def _os_value(lines: list[str], key: str) -> str | None:
    for line in lines:
        if line.startswith(key + "="):
            return line.split("=", 1)[1].strip().strip('"')
    return None


# OS từ OS RELEASE, kernel + arch từ dòng `uname -a`.
def parse_os_kernel(os_lines: list[str], kernel_lines: list[str]) -> dict:
    toks = next((l.split() for l in kernel_lines if l.startswith("Linux ")), [])
    return {"os_name": _os_value(os_lines, "NAME"), "os_version": _os_value(os_lines, "VERSION"),
            "kernel_release": toks[2] if len(toks) > 2 else None, "arch": toks[-2] if len(toks) > 3 else None}


# Gộp PS + PROC theo pid; bỏ kernel thread; uid -> tên (uid_names, không có thì giữ uid chữ); không giữ pid;
# không có started_at (D-172 Q7); dedupe theo (exe, sha256, user, cmdline).
def parse_processes(ps_lines: list[str], proc_lines: list[str], uid_names: dict[str, str]) -> list[dict]:
    procs = {p.get("pid"): p for p in parse_pipe_kv(proc_lines, "PROC")}
    out: dict[tuple, dict] = {}
    for ps in PipeRecordParser(["PS"], _PS_COLS).parse(ps_lines):
        if not ps["path"]:
            continue
        p = procs.get(ps["pid"], {})
        user = p.get("user") or uid_names.get(ps["uid"], ps["uid"])
        rec = {"exe": ps["path"], "sha256": p.get("sha256") or None, "user": user,
               "cmdline": ps["cmdline"].strip(), "name": ps["name"], "pkg": p.get("pkg") or None,
               "unit": p.get("unit") or None}
        out.setdefault((rec["exe"], rec["sha256"], rec["user"], rec["cmdline"]), rec)
    return list(out.values())


# Gộp UF| + UN| + dòng chkconfig theo unit.
def parse_systemd(lines: list[str]) -> list[dict]:
    units: dict[str, dict] = {}

    def get(name: str) -> dict:
        return units.setdefault(name, {"unit": name, "load": None, "active": None, "sub": None,
                                       "enabled": None, "runlevels": None})
    for line in lines:
        f = line.split("|")
        if f[0] == "UF" and len(f) >= 3:
            get(f[1])["enabled"] = f[2]
        elif f[0] == "UN" and len(f) >= 5:
            u = get(f[1])
            u["load"], u["active"], u["sub"] = f[2], f[3], f[4]
        elif (m := _CHKCONFIG.match(line)):
            u = get(m.group(1))
            levels = m.group(2).split()
            u["runlevels"] = ",".join(levels)
            u["enabled"] = "enabled" if "3:on" in levels else "disabled"
    return list(units.values())


# `net=ip/prefix,...` -> [{"network","cidr"}] (bỏ mục không có IP, vd `host=/0`).
def _docker_ips(field: str) -> list[dict]:
    out = []
    for part in field.split(","):
        net, _, cidr = part.partition("=")
        if cidr and not cidr.startswith("/"):
            out.append({"network": net, "cidr": cidr})
    return out


# Parse JSON port_bindings của container; rỗng/"null"/không phải JSON hợp lệ -> None (không làm hỏng cả file, D-259).
def _parse_bindings(text: str):
    if text in ("", "null"):
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


# Parse DI| (container) và DN| (network).
def parse_docker(lines: list[str]) -> dict:
    containers = []
    for r in PipeRecordParser(["DI"], ["id", "name", "network_mode", "ips", "port_bindings"]).parse(lines):
        bindings = r["port_bindings"].strip()
        containers.append({"container_id": r["id"], "name": r["name"], "network_mode": r["network_mode"],
                           "ips": _docker_ips(r["ips"]), "port_bindings": _parse_bindings(bindings)})
    nets = [{k: v for k, v in r.items() if k != "_prefix"}
            for r in PipeRecordParser(["DN"], ["name", "driver", "subnets", "bridge"]).parse(lines)]
    return {"containers": containers, "networks": nets}


_TEXT_KINDS = {"UFW_STATUS": "fw_text", "FIREWALLD": "fw_text", "EBTABLES": "fw_text", "ARPTABLES": "fw_text",
               "FAIL2BAN": "fw_text", "SHOREWALL": "fw_text", "CONTAINER_K8S": "runtime",
               "CLUSTER_PROCESSES": "runtime", "CONTAINER_PROCESSES": "runtime", "MULTICAST": "multicast",
               "RAW_SOCKETS": "raw_socket", "KERNEL_INPUT_HOOKS": "tc_hook", "IPVS": "ipvs",
               "COROSYNC": "corosync", "FTP_STATUS": "ftp_status", "FTP_TRANSFER_LOG": "ftp_log"}


# Số nguyên hoặc None.
def _num(text: str) -> int | None:
    return int(text) if text.strip().isdigit() else None


# Một bản ghi KM|name|size|used|by -> host_item kmod.
def _kmod(lines: list[str]) -> list[dict]:
    out = []
    for r in PipeRecordParser(["KM"], ["name", "size", "used", "by"]).parse(lines):
        by = [x for x in r["by"].split(",") if x]
        out.append({"kind": "kmod", "name": r["name"],
                    "attrs": {"size": _num(r["size"]), "used_by_count": _num(r["used"]), "used_by": by}})
    return out


# MNT|target|source|fstype|options -> host_item mount.
def _mounts(lines: list[str]) -> list[dict]:
    return [{"kind": "mount", "name": r["target"],
             "attrs": {"source": r["source"], "fstype": r["fstype"], "options": r["options"]}}
            for r in PipeRecordParser(["MNT"], ["target", "source", "fstype", "options"]).parse(lines)]


# Dòng `ip neigh` -> host_item neighbor (bỏ trạng thái STALE/REACHABLE).
def _neighbors(lines: list[str]) -> list[dict]:
    out = []
    for line in lines:
        t = line.split()
        if len(t) >= 5 and "dev" in t and "lladdr" in t:
            out.append({"kind": "neighbor", "name": t[0],
                        "attrs": {"dev": t[t.index("dev") + 1], "mac": t[t.index("lladdr") + 1]}})
    return out


# NS|ns|loai|nội dung -> host_item netns.
def _netns(lines: list[str]) -> list[dict]:
    return [{"kind": "netns", "name": f"{r['ns']} {r['loai']}", "attrs": {"text": r["text"]}}
            for r in PipeRecordParser(["NS"], ["ns", "loai", "text"]).parse(lines)]


# FTP CONFIG: `daemon|c1|...|c6` -> host_item ftp (chưa biết tên cột nên giữ danh sách).
def _ftp(lines: list[str]) -> list[dict]:
    out = []
    for line in lines:
        f = line.strip().split("|")
        if len(f) > 1 and f[0]:
            out.append({"kind": "ftp", "name": f[0], "attrs": {"fields": f[1:]}})
    return out


_STRUCTURED = {"KERNEL_MODULES": _kmod, "MOUNTS": _mounts, "ARP_NEIGHBOR": _neighbors, "NETNS": _netns,
               "FTP_CONFIG": _ftp}


# host_item theo mã section (spec ánh xạ 2.13): section có cấu trúc -> mỗi dòng một item; văn bản tự do -> một item.
def parse_items(code: str, lines: list[str]) -> list[dict]:
    if code in _STRUCTURED:
        return _STRUCTURED[code](lines)
    kind = _TEXT_KINDS.get(code)
    text = "\n".join(l.rstrip() for l in lines).strip()
    if kind is None or not text:
        return []
    return [{"kind": kind, "name": code, "attrs": {"text": text}}]


_KV_SPACE = {"SSHD_EFFECTIVE", "LOGIN_DEFS"}


# `present: iptables` -> key `iptables`, value `present`.
def _backend_kv(lines: list[str]) -> list[dict]:
    out = []
    for line in lines:
        state, sep, name = line.strip().partition(":")
        if sep and name.strip():
            out.append({"key": name.strip(), "value": state.strip()})
    return out


# Bản ghi host_kv của một section: OS/KERNEL -> os.*/kernel.*, BACKENDS theo `present:`, còn lại kv/kv_space.
def parse_host_kv(code: str, lines: list[str]) -> list[dict]:
    if code == "OS_RELEASE":
        d = parse_os_kernel(lines, [])
        pairs = [("os.name", d["os_name"]), ("os.version", d["os_version"])]
        rows = [{"key": k, "value": v} for k, v in pairs if v is not None]
    elif code == "KERNEL":
        d = parse_os_kernel([], lines)
        pairs = [("kernel.release", d["kernel_release"]), ("kernel.arch", d["arch"])]
        rows = [{"key": k, "value": v} for k, v in pairs if v is not None]
    elif code == "BACKENDS_DETECTED":
        rows = _backend_kv(lines)
    else:
        rows = KeyValueParser("kv_space" if code in _KV_SPACE else "kv").parse(lines)
    return [{"section_code": code, **r} for r in rows if r["key"] != "nf_conntrack_count"]


_DCIM_RELEASE = re.compile(r"^(.+?)\s+release\s+(\S+)", re.IGNORECASE)
_DCIM_PLAIN = re.compile(r"^([A-Za-z][A-Za-z ]*?)\s+(\d[\w.]*)")


# Tách (tên, phiên bản) OS từ header `# OS (DCIM)`, vd `CentOS release 6.6 kernel ...` -> ("CentOS", "6.6").
def os_from_dcim(text: str | None) -> tuple[str, str] | None:
    for pat in (_DCIM_RELEASE, _DCIM_PLAIN):
        m = pat.match((text or "").strip())
        if m:
            return m.group(1).strip(), m.group(2).strip()
    return None
