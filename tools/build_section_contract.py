"""Theo D-176. Sinh config/sections.v1.json từ seed + tiêu đề thật trong thư mục snapshot.

Chỉ đọc file; không gọi lệnh hệ thống (D-001, D-002).
Dùng: python tools/build_section_contract.py "data/result 1111" \
        --seed tools/section_seed.v1.json -o config/sections.v1.json
Mã thoát 1 nếu còn tiêu đề không khớp hoặc khớp nhiều entry cùng độ dài.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

TITLE_RE = re.compile(r"^===== (.+?) =====$")


@dataclass
class TitleScanner:
    """Gom tiêu đề section (khớp cả dòng) từ mọi file .txt trong thư mục."""

    root: Path

    # Trả về {tiêu đề: số file chứa tiêu đề đó}.
    def scan(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for path in sorted(self.root.glob("*.txt")):
            seen = {m.group(1) for line in self._lines(path) if (m := TITLE_RE.match(line))}
            for title in seen:
                counts[title] = counts.get(title, 0) + 1
        return counts

    # Đọc từng dòng, bỏ \r, không nạp cả file thành một chuỗi lớn.
    @staticmethod
    def _lines(path: Path):
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                yield raw.rstrip("\r\n")


@dataclass
class SectionContractBuilder:
    """Khớp tiêu đề thật với seed theo tiền tố dài nhất, báo thiếu/thừa."""

    seed: dict
    unmatched: list[str] = field(default_factory=list)
    ambiguous: list[str] = field(default_factory=list)

    # Tìm các entry có tiền tố khớp dài nhất cho một tiêu đề.
    def _best(self, title: str) -> list[dict]:
        hits = [s for s in self.seed["sections"] if title.startswith(s["title"])]
        if not hits:
            return []
        top = max(len(s["title"]) for s in hits)
        return [s for s in hits if len(s["title"]) == top]

    # Dựng contract; ghi danh sách tiêu đề thật vào từng entry để kiểm chứng.
    def build(self, titles: dict[str, int]) -> dict:
        used: dict[str, list[str]] = {}
        for title in sorted(titles):
            best = self._best(title)
            if not best:
                self.unmatched.append(title)
            elif len(best) > 1:
                self.ambiguous.append(title)
            else:
                used.setdefault(best[0]["code"], []).append(title)
        sections = [dict(s, observed_titles=used.get(s["code"], [])) for s in self.seed["sections"]]
        return {
            "schema_version": "section-contract/1.1",
            "status_rules": self.seed["status_rules"],
            "sections": sections,
        }


# Điểm vào CLI: quét, dựng, in tổng kết, ghi file.
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("data_dir", type=Path)
    ap.add_argument("--seed", type=Path, default=Path("tools/section_seed.v1.json"))
    ap.add_argument("-o", "--out", type=Path, default=Path("config/sections.v1.json"))
    args = ap.parse_args(argv)
    titles = TitleScanner(args.data_dir).scan()
    builder = SectionContractBuilder(json.loads(args.seed.read_text(encoding="utf-8")))
    contract = builder.build(titles)
    unused = [s["code"] for s in contract["sections"] if not s["observed_titles"]]
    print(f"titles={len(titles)} matched={len(titles) - len(builder.unmatched) - len(builder.ambiguous)} "
          f"unmatched={len(builder.unmatched)} ambiguous={len(builder.ambiguous)} unused_entries={len(unused)}")
    for t in builder.unmatched:
        print(f"  UNMATCHED: {t}")
    for t in builder.ambiguous:
        print(f"  AMBIGUOUS: {t}")
    for c in unused:
        print(f"  UNUSED: {c}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(contract, ensure_ascii=False, indent=1), encoding="utf-8")
    return 1 if builder.unmatched or builder.ambiguous else 0


if __name__ == "__main__":
    sys.exit(main())
