"""Parser section tài khoản: user, group, ssh key, sudo, login."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .generic import MultiFileSplitter, PipeRecordParser

USER_COLS = ["name", "pw_status", "lastchg", "pw_min", "pw_max", "pw_warn", "pw_inactive", "expire",
             "uid", "gid", "gecos", "home", "shell", "groups", "authkeys"]
_DAYS = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
_LASTLOG = re.compile(rf"^(\S+)\s+(\S+)\s+(?:(\S+)\s+)?({_DAYS}\s+.+)$")
_LAST = re.compile(rf"^(\S+)\s+(\S+)\s+(\S+)\s+({_DAYS}\s+\w{{3}}\s+\d+\s+[\d:]+\s+\d{{4}})\s*(.*)$")
_WHO = re.compile(r"^(\S+)\s+(\S+)\s+(\d{4}-\d\d-\d\d\s+\d\d:\d\d)\s*(?:\((.*)\))?")


# Bỏ khoá `_prefix` của bản ghi pipe.
def _plain(records: list[dict]) -> list[dict]:
    return [{k: v for k, v in r.items() if k != "_prefix"} for r in records]


# Chuỗi số -> int, rỗng/không hợp lệ -> None.
def _int(text: str) -> int | None:
    text = text.strip()
    return int(text) if text.lstrip("-").isdigit() else None


# Chuỗi phân tách bằng dấu phẩy -> list (rỗng -> []).
def _csv(text: str) -> list[str]:
    return [x for x in text.strip().split(",") if x]


# Parse `USER|...` 15 cột (spec ánh xạ 2.4): số nguyên đổi kiểu, groups tách dấu phẩy.
def parse_users(lines: list[str]) -> list[dict]:
    out = []
    for r in _plain(PipeRecordParser(["USER"], USER_COLS).parse(lines)):
        for col in ("lastchg", "pw_min", "pw_max", "pw_warn", "pw_inactive", "expire", "uid", "gid", "authkeys"):
            r[col] = _int(r[col])
        r["groups"] = _csv(r["groups"])
        out.append(r)
    return out


# Parse `GRP|name|gid|members`.
def parse_groups(lines: list[str]) -> list[dict]:
    return [{"name": r["name"], "gid": _int(r["gid"]), "members": _csv(r["members"])}
            for r in PipeRecordParser(["GRP"], ["name", "gid", "members"]).parse(lines)]


_KEY = re.compile(r"^(\d+)\s+(\S+)\s*(.*?)\s*\((\w+)\)\s*$")


# Parse `AK|user|file|<bits> <fingerprint> <comment> (<TYPE>)`; gộp dòng trùng user+file+fingerprint (occurrences).
def parse_ssh_keys(lines: list[str]) -> list[dict]:
    out: dict[tuple, dict] = {}
    for r in PipeRecordParser(["AK"], ["user", "file", "key"]).parse(lines):
        m = _KEY.match(r["key"].strip())
        if not m:
            continue
        key = (r["user"], r["file"], m.group(2))
        if key in out:
            out[key]["occurrences"] += 1
        else:
            out[key] = {"user": r["user"], "file": r["file"], "bits": int(m.group(1)), "fingerprint": m.group(2),
                        "comment": m.group(3), "key_type": m.group(4), "occurrences": 1}
    return list(out.values())


# Parse `PKG|name|version|arch|install_epoch`; epoch -> ISO UTC, mỗi bản (version) một dòng.
def parse_packages(lines: list[str]) -> list[dict]:
    out = []
    for r in PipeRecordParser(["PKG"], ["name", "version", "arch", "install_time"]).parse(lines):
        epoch = _int(r["install_time"])
        when = None if epoch is None else datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        out.append({"name": r["name"], "version": r["version"], "arch": r["arch"], "install_time": when})
    return out


_RUNAS = re.compile(r"\(([^)]*)\)")
_SUDOERS_SKIP = ("Defaults", "User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias", "#", "@include", "includedir")


# Tách phần quyền thành các nhóm `(runas) [TAG:] lệnh`; NOPASSWD kế thừa tới khi gặp PASSWD (D-172 Q3).
def _split_grants(text: str) -> list[dict]:
    marks = list(_RUNAS.finditer(text))
    groups = []
    nopass = False
    spans = [(m, text[m.end():marks[i + 1].start() if i + 1 < len(marks) else len(text)]) for i, m in enumerate(marks)]
    if not marks:
        spans = [(None, text)]
    for m, body in spans:
        body = body.strip().rstrip(",").strip()
        rule = ((f"({m.group(1)}) " if m else "") + body).strip()
        if body.startswith("NOPASSWD:"):
            nopass, body = True, body[len("NOPASSWD:"):].strip()
        elif body.startswith("PASSWD:"):
            nopass, body = False, body[len("PASSWD:"):].strip()
        run_as = m.group(1) if m else None
        groups.append({"rule": rule, "run_as": run_as, "nopasswd": nopass, "commands": body})
    return groups


# Quyền từ `sudo -l` (khối `### SUDO_USER`) và dòng cấp quyền của sudoers (`principal host=quyền`).
def parse_sudo(priv_lines: list[str], sudoers_parts: list[tuple[str, list[str]]]) -> list[dict]:
    out, user = [], None
    for line in priv_lines:
        if line.startswith("### SUDO_USER "):
            user = line.split(None, 2)[2].strip()
        elif user and line[:1] in (" ", "\t") and line.strip():
            out += [{"source": "sudo -l", "principal": user, **g} for g in _split_grants(line.strip())]
    for path, body in sudoers_parts:
        for line in body:
            m = re.match(r"^(\S+)\s+[^\s=]+=(.*)$", line.strip())
            if m and not line.strip().startswith(_SUDOERS_SKIP):
                out += [{"source": path, "principal": m.group(1), **g} for g in _split_grants(m.group(2).strip())]
    return out


# Gắn offset giờ máy (tz; None -> UTC) vào thời điểm naive, trả ISO 8601.
def _with_tz(dt: datetime, tz: timedelta | None) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone(tz or timedelta(0)))
    return dt.isoformat()


# Thời điểm `Wed Nov 11 09:10:50 [+0700] 2026` -> ISO 8601 (offset của file nếu có, không thì tz); lỗi -> None.
def _iso(text: str, tz: timedelta | None) -> str | None:
    text = " ".join(text.split())
    for fmt in ("%a %b %d %H:%M:%S %z %Y", "%a %b %d %H:%M:%S %Y"):
        try:
            return _with_tz(datetime.strptime(text, fmt), tz)
        except ValueError:
            continue
    return None


# Một dòng lastlog -> bản ghi hoặc None.
def _lastlog_row(line: str, tz: timedelta | None) -> dict | None:
    m = _LASTLOG.match(line.strip())
    if not m or "Never logged" in line:
        return None
    return {"user": m.group(1), "tty": m.group(2), "from_ip": m.group(3), "login_at": _iso(m.group(4), tz),
            "logout_at": None, "source": "lastlog"}


# Một dòng `last -F -w -i` -> bản ghi hoặc None (bỏ reboot/shutdown).
def _last_row(line: str, tz: timedelta | None) -> dict | None:
    m = _LAST.match(line.strip())
    if not m or m.group(1) in ("reboot", "shutdown"):
        return None
    rest = m.group(5).strip()
    out = None
    if rest.startswith("-"):
        out = _iso(re.sub(r"\s*\(.*\)$", "", rest[1:].strip()), tz)
    return {"user": m.group(1), "tty": m.group(2), "from_ip": m.group(3), "login_at": _iso(m.group(4), tz),
            "logout_at": out, "source": "last"}


# Một dòng `who` -> bản ghi hoặc None.
def _who_row(line: str, tz: timedelta | None) -> dict | None:
    m = _WHO.match(line.strip())
    if not m:
        return None
    when = _with_tz(datetime.strptime(m.group(3), "%Y-%m-%d %H:%M"), tz)
    return {"user": m.group(1), "tty": m.group(2), "from_ip": m.group(4), "login_at": when,
            "logout_at": None, "source": "who"}


# Gộp các nguồn login, dedupe theo (user, from_ip, tty, login_at giờ tường); naive -> giờ máy `tz` (None = UTC).
def parse_logins(lastlog: list[str], last: list[str], last_prev: list[str], who: list[str],
                 tz: timedelta | None = None) -> list[dict]:
    rows = [_lastlog_row(l, tz) for l in lastlog] + [_last_row(l, tz) for l in last + last_prev]
    rows += [_who_row(l, tz) for l in who]
    merged: dict[tuple, dict] = {}
    for r in filter(None, rows):
        key = (r["user"], r["from_ip"], r["tty"], (r["login_at"] or "")[:19])
        old = merged.get(key)
        if old is None:
            merged[key] = r
        else:
            old["logout_at"] = old["logout_at"] or r["logout_at"]
    return list(merged.values())


# Parse `RECENT|mtime|owner|mode|size|path` (mtime giờ máy -> ISO theo tz).
def parse_recent(lines: list[str], tz: timedelta | None = None) -> list[dict]:
    out = []
    for r in PipeRecordParser(["RECENT"], ["mtime", "owner", "mode", "size", "path"]).parse(lines):
        try:
            mtime = _with_tz(datetime.strptime(r["mtime"].strip(), "%Y-%m-%d %H:%M"), tz)
        except ValueError:
            mtime = None
        out.append({"path": r["path"], "mtime": mtime, "owner": r["owner"], "mode": r["mode"], "size": _int(r["size"])})
    return out


_HDR_DATE = re.compile(r"\bon\s+\w{3}\s+(\w{3})\s+(\d+)\s+(\d\d:\d\d:\d\d)\s+(?:\S+\s+)?(\d{4})")


# Độ lệch giờ máy so với UTC: giờ trong header iptables-save (giờ máy) trừ COLLECTED_AT_UTC, làm tròn 15 phút.
def host_tz_offset(collected_at_utc: str, iptables_header: str | None) -> timedelta | None:
    m = _HDR_DATE.search(iptables_header or "")
    if not m:
        return None
    try:
        local = datetime.strptime(" ".join(m.groups()), "%b %d %H:%M:%S %Y")
        utc = datetime.strptime(collected_at_utc.strip().rstrip("Z"), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    secs = (local - utc).total_seconds()
    secs = secs - 86400 if secs > 14 * 3600 else secs + 86400 if secs < -12 * 3600 else secs
    return timedelta(seconds=round(secs / 900) * 900)
