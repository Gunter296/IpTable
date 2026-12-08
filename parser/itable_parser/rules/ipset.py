"""Parse đầu ra `ipset list` thành danh sách set canonical."""
from __future__ import annotations


# Tách các khối `Name:/Type:/Header:/Members:` thành list set {name, type, family, members}.
def parse_ipset(lines: list[str]) -> list[dict]:
    sets: list[dict] = []
    cur: dict | None = None
    in_members = False
    for line in lines:
        if line.startswith("Name:"):
            cur = {"name": line.split(":", 1)[1].strip(), "type": "", "family": None, "members": []}
            sets.append(cur)
            in_members = False
        elif cur is None:
            continue
        elif in_members:
            if line.strip():
                cur["members"].append(line.strip())
        else:
            in_members = _header_line(cur, line)
    return sets


# Xử lý một dòng thuộc phần đầu khối; trả True khi gặp `Members:`.
def _header_line(cur: dict, line: str) -> bool:
    if line.startswith("Type:"):
        cur["type"] = line.split(":", 1)[1].strip()
    elif line.startswith("Header:"):
        toks = line.split()
        if "family" in toks and toks.index("family") + 1 < len(toks):
            cur["family"] = toks[toks.index("family") + 1]
    return line.startswith("Members:")
