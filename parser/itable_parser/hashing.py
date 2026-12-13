"""Hash section (tầng 2/source: theo dòng; tầng 3: theo bản ghi) và manifest hash."""
from __future__ import annotations

import hashlib
import json
import re

from .registry import SectionDef

# Section dễ biến động, không tính vào manifest_hash.
VOLATILE = {"PROCESSES", "PROCESS_START", "ACTIVE_CONNECTIONS", "CONNTRACK_TABLE", "LASTLOG",
            "LAST_LOGINS", "LAST_LOGINS_PREV", "WHO", "LOGGED_IN_USERS", "RECENT_FILES"}
_COUNTER = r"\[\d+:\d+\]"


# sha256 hex của chuỗi.
def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class SectionHasher:
    """Tính hash nội dung section theo `hash_ignore` của contract."""

    # Hash theo dòng: pattern chứa counter `[n:n]` -> thay phần counter bằng rỗng; pattern khác -> bỏ dòng khớp.
    def hash_lines(self, sdef: SectionDef, lines: list[str]) -> str:
        drop, subs = [], []
        for pat in sdef.hash_ignore:
            if pat.startswith("col:"):
                continue
            (subs if _COUNTER in pat else drop).append(re.compile(pat))
        out = []
        for line in lines:
            if any(p.search(line) for p in drop):
                continue
            for p in subs:
                line = p.sub("", line)
            out.append(line.rstrip())
        return _sha("\n".join(out))

    # Hash theo bản ghi: bỏ cột `col:<tên>`, sắp theo natural_key.
    def hash_records(self, sdef: SectionDef, records: list[dict]) -> str:
        skip = {p[4:] for p in sdef.hash_ignore if p.startswith("col:")}
        kept = [{k: v for k, v in r.items() if k not in skip} for r in records]
        keys = sdef.natural_key
        kept.sort(key=lambda r: tuple(str(r.get(k, "")) for k in keys) + (json.dumps(r, sort_keys=True, default=str),))
        return _sha(json.dumps(kept, sort_keys=True, default=str))


# sha256 các cặp `code:hash` đã sắp xếp; bỏ section dễ biến động và section không có hash (tier skip).
def manifest_hash(section_hashes: dict[str, str | None]) -> str:
    pairs = sorted(f"{c}:{h}" for c, h in section_hashes.items() if h is not None and c not in VOLATILE)
    return _sha("\n".join(pairs))
