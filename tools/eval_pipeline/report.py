"""Theo D-283. Tổng hợp kết quả đánh giá: điểm, bảng theo file, thống kê vấn đề; xuất console, JSON và Markdown."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from models import FileResult


class EvalReport:
    """Gom FileResult của cả thư mục và tính điểm tổng."""

    def __init__(self, folder: Path, results: list[FileResult], db_summary: dict | None, db_mode: str) -> None:
        self.folder, self.results, self.db_summary, self.db_mode = folder, results, db_summary, db_mode

    # Điểm 0–100: PASS = 1, WARN = 0,5, FAIL = 0; file SKIP (COLLECTION_FAILED) không tính.
    def score(self) -> float:
        scored = [r for r in self.results if r.verdict != "SKIP"]
        if not scored:
            return 0.0
        pts = sum(1.0 if r.verdict == "PASS" else 0.5 if r.verdict == "WARN" else 0.0 for r in scored)
        return round(100 * pts / len(scored), 1)

    # Thống kê tổng: số file theo kết luận, tổng rule, thời gian parse, vấn đề hay gặp.
    def summary(self) -> dict:
        ms = [r.parse_ms for r in self.results]
        return {
            "folder": str(self.folder),
            "files": len(self.results),
            "verdicts": dict(Counter(r.verdict for r in self.results)),
            "collection_failed": sum(r.collection_status == "COLLECTION_FAILED" for r in self.results),
            "score": self.score(),
            "rules_total": sum(r.metrics.get("rules", 0) for r in self.results),
            "parse_ms": {"total": round(sum(ms), 1), "max": max(ms, default=0),
                         "avg": round(sum(ms) / len(ms), 1) if ms else 0},
            "issues": dict(Counter(f"{i.level}:{i.stage}:{i.code}" for r in self.results for i in r.issues)
                           .most_common()),
            "loader_db": self.db_summary or self.db_mode,
        }

    # In bảng ngắn ra console.
    def print_console(self) -> None:
        s = self.summary()
        print(f"\n== Đánh giá Parser + Loader: {s['folder']} ==")
        print(f"{'FILE':<28} {'IP':<16} {'KẾT LUẬN':<8} {'RULE':>6} {'MS':>7}  VẤN ĐỀ CHÍNH")
        for r in self.results:
            top = next((f"{i.code} {i.detail}"[:60] for i in r.issues if i.level != "info"), "")
            print(f"{r.file[:28]:<28} {str(r.server_ip or '-'):<16} {r.verdict:<8} "
                  f"{r.metrics.get('rules', 0):>6} {r.parse_ms:>7}  {top}")
        print(f"\nFile: {s['files']} | {s['verdicts']} | COLLECTION_FAILED: {s['collection_failed']} | "
              f"Rule: {s['rules_total']} | Parse: {s['parse_ms']['total']} ms")
        print(f"Loader DB: {s['loader_db']}")
        print(f"ĐIỂM: {s['score']}/100")

    # Ghi report.json (đầy đủ) và report.md (đọc nhanh) vào thư mục `out`.
    def write(self, out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        data = {"summary": self.summary(), "files": [r.to_dict() for r in self.results]}
        (out / "report.json").write_text(json.dumps(data, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
        (out / "report.md").write_text(self._markdown(), encoding="utf-8")

    # Báo cáo Markdown: tổng kết, bảng file, chi tiết vấn đề không phải info.
    def _markdown(self) -> str:
        s = self.summary()
        lines = [f"# Đánh giá Parser + Loader", "", f"- Thư mục: `{s['folder']}`",
                 f"- Điểm: **{s['score']}/100** (PASS=1, WARN=0,5, FAIL=0; không tính SKIP = COLLECTION_FAILED)",
                 f"- File: {s['files']} · {s['verdicts']} · COLLECTION_FAILED: {s['collection_failed']}",
                 f"- Tổng rule: {s['rules_total']} · Parse: {s['parse_ms']}", f"- Loader DB: {s['loader_db']}", "",
                 "## Theo file", "", "| File | IP | Kết luận | Rule | ms | Nạp DB |", "|---|---|---|---:|---:|---|"]
        for r in self.results:
            lines.append(f"| {r.file} | {r.server_ip or '-'} | {r.verdict} | {r.metrics.get('rules', 0)} | "
                         f"{r.parse_ms} | {r.metrics.get('load_status', '-')} |")
        lines += ["", "## Vấn đề hay gặp", "", "| Mức:bước:mã | Số lần |", "|---|---:|"]
        lines += [f"| {k} | {v} |" for k, v in s["issues"].items()]
        lines += ["", "## Chi tiết (warn/fail)", ""]
        for r in self.results:
            bad = [i for i in r.issues if i.level != "info"]
            if bad:
                lines.append(f"### {r.file} — {r.verdict}")
                lines += [f"- `{i.level}` `{i.stage}` **{i.code}** {i.detail}" for i in bad]
                lines.append("")
        return "\n".join(lines) + "\n"
