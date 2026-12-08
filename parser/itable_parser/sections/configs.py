"""Parser section cấu hình: pam_rule, cron_entry, config_line, persistence_item (spec ánh xạ 2.8-2.11)."""
from __future__ import annotations

import re

from .generic import MultiFileSplitter

_PAM_TYPES = {"auth", "account", "password", "session"}
_VAR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


# Một dòng PAM -> (optional_dash, type, control, module, args); không khớp -> type None, toàn dòng vào args.
def _pam_fields(line: str) -> tuple[bool, str | None, str | None, str | None, str]:
    dash = line.startswith("-")
    toks = line.lstrip("-").split(None, 1)
    if len(toks) < 2 or toks[0] not in _PAM_TYPES:
        return False, None, None, None, line
    rest = toks[1].strip()
    if rest.startswith("["):
        end = rest.index("]") + 1 if "]" in rest else len(rest)
        control, after = rest[:end], rest[end:].strip()
    else:
        control, _, after = rest.partition(" ")
        after = after.strip()
    module, _, args = after.partition(" ")
    return dash, toks[0], control, module or None, args.strip()


# Parse section PAM CONFIG (nhiều file con) thành pam_rule.
def parse_pam(lines: list[str]) -> list[dict]:
    out = []
    for path, body in MultiFileSplitter().split(lines):
        for no, line in enumerate(body, start=1):
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            dash, typ, control, module, args = _pam_fields(text)
            out.append({"file": path, "service": path.rsplit("/", 1)[-1], "line_no": no, "optional_dash": dash,
                        "type": typ, "control": control, "module": module, "args": args})
    return out


# Owner của dòng cron theo loại file: /etc/crontab và /etc/cron.d/* (cột 6), /var/spool/cron/<u> (tên file).
def _cron_split(path: str, line: str) -> tuple[str, str | None, str] | None:
    toks = line.split()
    n = 1 if toks and toks[0].startswith("@") else 5
    if len(toks) <= n:
        return None
    schedule = " ".join(toks[:n])
    rest = toks[n:]
    if path.startswith("/var/spool/cron/"):
        return schedule, path.rsplit("/", 1)[-1], " ".join(rest)
    if path == "/etc/crontab" or path.startswith("/etc/cron.d/"):
        return (schedule, rest[0], " ".join(rest[1:])) if len(rest) > 1 else None
    return None


# Parse section CRONTAB thành cron_entry; bỏ comment, dòng gán biến và file không phải crontab.
def parse_cron(lines: list[str]) -> list[dict]:
    out = []
    for path, body in MultiFileSplitter().split(lines):
        for line in body:
            text = line.strip()
            if not text or text.startswith("#") or _VAR.match(text):
                continue
            parts = _cron_split(path, text)
            if parts:
                out.append({"source_file": path, "schedule": parts[0], "owner": parts[1], "command": parts[2]})
    return out


# Parse section nhiều file thành config_line {kind, file, line_no, text}; tcp_wrapper bỏ dòng `#`.
def parse_config_lines(kind: str, lines: list[str]) -> list[dict]:
    out = []
    for path, body in MultiFileSplitter().split(lines):
        for no, line in enumerate(body, start=1):
            text = line.strip()
            if text and not (kind == "tcp_wrapper" and text.startswith("#")):
                out.append({"kind": kind, "file": path, "line_no": no, "text": text})
    return out


# Parse `PST|...` thành persistence_item {kind, path, detail, attrs}; loại lạ: kind = token 2, phần còn lại -> detail.
def parse_persistence(lines: list[str]) -> list[dict]:
    out = []
    for line in lines:
        if not line.startswith("PST|"):
            continue
        f = line[4:].split("|")
        kind = f[0]
        if kind == "rc.local" and len(f) >= 3:
            rec = {"path": f[1], "detail": "|".join(f[2:]), "attrs": {}}
        elif kind == "ld.so.preload":
            rec = {"path": "/etc/ld.so.preload", "detail": "|".join(f[1:]), "attrs": {}}
        elif kind == "authkeys" and len(f) >= 6:
            rec = {"path": f[5], "detail": f[1], "attrs": {"mtime": f[2], "owner": f[3], "mode": f[4]}}
        else:
            rec = {"path": None, "detail": "|".join(f[1:]), "attrs": {}}
        out.append({"kind": kind, **rec})
    return out
