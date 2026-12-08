"""Parser section dùng chung: bản ghi pipe, key=value, nhiều file con."""
from __future__ import annotations

import re

_FILE_HDR = re.compile(r"^--- (.+?) ---$")


class PipeRecordParser:
    """Dòng `PREFIX|a|b|...` -> dict theo danh sách cột.

    Phần dư ký tự `|` thuộc cột `cmdline` nếu có, ngược lại thuộc cột cuối.
    """

    def __init__(self, prefixes: list[str], columns: list[str] | None) -> None:
        self.prefixes = prefixes
        self.columns = columns

    # Parse mọi dòng có tiền tố khớp; dòng khác (kể cả *_TOTAL) bị bỏ qua.
    def parse(self, lines: list[str]) -> list[dict]:
        out = []
        for line in lines:
            prefix = next((p for p in self.prefixes if line.startswith(p + "|")), None)
            if prefix is not None:
                out.append(self._record(prefix, line[len(prefix) + 1:].split("|")))
        return out

    # Ghép các trường thành dict; không có cột -> khoá `_fields`.
    def _record(self, prefix: str, fields: list[str]) -> dict:
        rec: dict = {"_prefix": prefix}
        if not self.columns:
            rec["_fields"] = fields
            return rec
        n = len(self.columns)
        flex = self.columns.index("cmdline") if "cmdline" in self.columns else n - 1
        tail = n - 1 - flex
        if len(fields) > n:
            head, rest, end = fields[:flex], fields[flex:len(fields) - tail], fields[len(fields) - tail:]
            fields = head + ["|".join(rest)] + end
        fields = fields + [""] * (n - len(fields))
        rec.update(zip(self.columns, fields))
        return rec


# `PROC|tag=listen|pid=..|cmd=...` -> dict; giá trị của `cmd` lấy hết phần còn lại.
def parse_pipe_kv(lines: list[str], prefix: str) -> list[dict]:
    out = []
    for line in lines:
        if not line.startswith(prefix + "|"):
            continue
        body = line[len(prefix) + 1:]
        rest = None
        if "|cmd=" in "|" + body:
            body, _, rest = ("|" + body).partition("|cmd=")
            body = body[1:]
        rec = {}
        for part in body.split("|"):
            key, sep, val = part.partition("=")
            if sep:
                rec[key] = val
        if rest is not None:
            rec["cmd"] = rest
        out.append(rec)
    return out


class KeyValueParser:
    """Dòng khoá-giá trị: mode `kv` (dấu `=` hoặc `:`) hoặc `kv_space` (khoảng trắng)."""

    def __init__(self, mode: str) -> None:
        self.mode = mode

    # Parse các dòng không rỗng thành [{"key","value"}]; khoá lặp gộp một hàng, nối bằng dấu phẩy (D-172 Q1).
    def parse(self, lines: list[str]) -> list[dict]:
        merged: dict[str, list[str]] = {}
        for line in lines:
            pair = self._split(line.strip())
            if pair:
                merged.setdefault(pair[0], []).append(pair[1])
        return [{"key": k, "value": ",".join(v)} for k, v in merged.items()]

    # Tách một dòng thành (khoá, giá trị) hoặc None.
    def _split(self, line: str) -> tuple[str, str] | None:
        if not line:
            return None
        if self.mode == "kv_space":
            parts = line.split(None, 1)
            return (parts[0], parts[1].strip() if len(parts) > 1 else "")
        m = re.match(r"^([^=:]+?)\s*[=:]\s*(.*)$", line)
        return (m.group(1).strip(), m.group(2).strip()) if m else None


class MultiFileSplitter:
    """Tách section nhiều file con theo dòng `--- <path> ---`."""

    # Trả list (path, lines); phần trước dòng `---` đầu có path "" (chỉ khi có nội dung).
    def split(self, lines: list[str]) -> list[tuple[str, list[str]]]:
        return [(path, body) for path, body, _ in self.split_indexed(lines)]

    # Như split nhưng kèm chỉ số (trong `lines`) của dòng nội dung đầu tiên mỗi file con.
    def split_indexed(self, lines: list[str]) -> list[tuple[str, list[str], int]]:
        parts: list[tuple[str, list[str], int]] = [("", [], 0)]
        for idx, line in enumerate(lines):
            m = _FILE_HDR.match(line.strip())
            if m:
                parts.append((m.group(1).replace(" (khong co)", "").strip(), [], idx + 1))
            else:
                parts[-1][1].append(line)
        if not any(l.strip() for l in parts[0][1]):
            parts.pop(0)
        return parts
