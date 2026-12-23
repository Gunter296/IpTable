"""Theo D-283. PipelineEvaluator và CLI đánh giá Parser + Loader (xem __main__.py để biết cách chạy)."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from itable_parser.assembler import SnapshotAssembler
from itable_parser.registry import SectionRegistry
from loader_check import LoaderDbCheck, LoaderDryRun
from parser_check import ParserChecker
from report import EvalReport

ROOT = Path(__file__).resolve().parents[2]


class PipelineEvaluator:
    """Điều phối: Parser -> Loader chạy khô -> (tuỳ chọn) Loader nạp DB -> báo cáo."""

    def __init__(self, config: Path, dsn: str | None, keep_schema: bool) -> None:
        self.registry = SectionRegistry.load(config)
        self.parser = ParserChecker(self.registry, ROOT / "schemas")
        self.dry = LoaderDryRun(self.registry)
        self.dsn, self.keep = dsn, keep_schema

    # Đánh giá mọi file *.txt trong thư mục, trả EvalReport.
    def run(self, folder: Path) -> EvalReport:
        results, expects = {}, {}
        for path in sorted(folder.glob("*.txt")):
            doc, res = self.parser.check(path)
            if doc is not None:
                expects[path.name] = self.dry.expect(doc, res)
            results[path.name] = res
        db_summary = self._run_db(folder, results, expects)
        return EvalReport(folder, list(results.values()), db_summary, "bỏ qua (không có --dsn)")

    # Nạp DB nếu có DSN; lỗi kết nối/migrate được báo trong tổng kết, không làm mất kết quả Parser.
    def _run_db(self, folder: Path, results: dict, expects: dict) -> dict | None:
        if not self.dsn:
            return None
        check = LoaderDbCheck(self.dsn, SnapshotAssembler(self.registry), ROOT / "db" / "migrations", self.keep)
        try:
            return check.run(folder, results, expects)
        except Exception as exc:  # DB không sẵn sàng: vẫn trả báo cáo phần không DB
            return {"error": f"{type(exc).__name__}: {exc}"[:500]}


# Phân tích tham số dòng lệnh.
def build_args(argv: list[str] | None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="eval_pipeline", description="Đánh giá Parser + Loader trên thư mục snapshot")
    ap.add_argument("folder", type=Path, help="thư mục chứa file snapshot .txt")
    ap.add_argument("-o", "--out", type=Path, default=Path("out/eval"), help="nơi ghi report.json và report.md")
    ap.add_argument("--dsn", default=os.environ.get("ITABLE_DSN"), help="PostgreSQL DSN; bỏ trống = chỉ chạy khô")
    ap.add_argument("--config", type=Path, default=ROOT / "config" / "sections.v1.json")
    ap.add_argument("--keep-schema", action="store_true", help="giữ schema tạm để xem dữ liệu đã nạp")
    return ap.parse_args(argv)


# Điểm vào CLI.
def main(argv: list[str] | None = None) -> int:
    args = build_args(argv)
    if not args.folder.is_dir() or not any(args.folder.glob("*.txt")):
        print(f"Không thấy file .txt trong {args.folder}", file=sys.stderr)
        return 2
    report = PipelineEvaluator(args.config, args.dsn, args.keep_schema).run(args.folder)
    report.print_console()
    report.write(args.out)
    print(f"Báo cáo: {args.out / 'report.md'} , {args.out / 'report.json'}")
    return 1 if any(r.verdict == "FAIL" for r in report.results) else 0

