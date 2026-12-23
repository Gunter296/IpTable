"""Theo D-283. Đánh giá Parser trên một file: parse, kiểm schema, đếm section/rule/deferred/cảnh báo/completeness."""
from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path

from jsonschema import Draft202012Validator

from itable_parser.assembler import SnapshotAssembler
from itable_parser.registry import SectionRegistry
from models import FileResult

_STAGE = "parser"


class ParserChecker:
    """Chạy SnapshotAssembler trên từng file và chấm các tiêu chí chất lượng parse."""

    def __init__(self, registry: SectionRegistry, schemas_dir: Path) -> None:
        self.assembler = SnapshotAssembler(registry)
        self.doc_schema = self._validator(schemas_dir / "snapshot-doc.v1.schema.json")
        self.ruleset_schema = self._validator(schemas_dir / "canonical-ruleset.v1.schema.json")

    # Nạp JSON Schema thành validator.
    @staticmethod
    def _validator(path: Path) -> Draft202012Validator:
        return Draft202012Validator(json.loads(path.read_text(encoding="utf-8")))

    # Parse một file; trả (doc hoặc None nếu parser ném lỗi, FileResult).
    def check(self, path: Path):
        res = FileResult(file=path.name)
        start = time.perf_counter()
        try:
            doc = self.assembler.build(path)
        except Exception as exc:  # parser không được ném lỗi ra ngoài: ghi FAIL và đi tiếp file khác
            res.add("fail", _STAGE, "parser_crash", f"{type(exc).__name__}: {exc}")
            return None, res
        finally:
            res.parse_ms = round((time.perf_counter() - start) * 1000, 1)
        res.server_ip, res.collection_status = doc.meta.server_ip, doc.meta.status
        if not doc.meta.server_ip:
            res.add("fail", _STAGE, "header_missing", "không đọc được IP ở header `# IP :`")
        self._check_schema(doc, res)
        if doc.meta.status == "COLLECTION_FAILED":
            res.add("info", _STAGE, "collection_failed", doc.meta.error or "")
            return doc, res
        self._collect_metrics(doc, res)
        self._check_quality(doc, res)
        return doc, res

    # SnapshotDoc và từng ruleset phải khớp JSON Schema của contract.
    def _check_schema(self, doc, res: FileResult) -> None:
        data = json.loads(doc.model_dump_json())
        for err in list(self.doc_schema.iter_errors(data))[:3]:
            res.add("fail", _STAGE, "doc_schema_invalid", f"{'/'.join(map(str, err.path))}: {err.message[:160]}")
        for rs in doc.rulesets:
            for err in list(self.ruleset_schema.iter_errors(rs))[:3]:
                res.add("fail", _STAGE, "ruleset_schema_invalid",
                        f"{rs['source'].get('section_code')}: {'/'.join(map(str, err.path))}: {err.message[:160]}")

    # Số liệu tổng quát: section theo trạng thái, ruleset, chain, rule, deferred, cảnh báo.
    @staticmethod
    def _collect_metrics(doc, res: FileResult) -> None:
        chains = [c for rs in doc.rulesets for c in rs["chains"]]
        res.metrics.update({
            "sections": dict(Counter(s.status for s in doc.sections)),
            "rulesets": len(doc.rulesets),
            "chains": len(chains),
            "rules": sum(len(c["rules"]) for c in chains),
            "deferred": dict(Counter(d.reason for d in doc.deferred)),
            "warnings": dict(Counter(w.code for w in doc.warnings)),
            "records_sections": len(doc.records),
        })

    # Tiêu chí chất lượng: lỗi section, section lạ, file cụt, completeness rule, cảnh báo parser.
    @staticmethod
    def _check_quality(doc, res: FileResult) -> None:
        if not doc.meta.file_complete:
            res.add("warn", _STAGE, "file_incomplete", "file không có dấu kết thúc (có thể bị cắt)")
        if not doc.manifest_hash:
            res.add("fail", _STAGE, "manifest_hash_missing")
        for s in doc.sections:
            if s.status == "parse_error":
                res.add("fail", _STAGE, "section_parse_error", s.code)
            elif s.status == "truncated":
                res.add("warn", _STAGE, "section_truncated", s.code)
        for d in doc.deferred:
            if d.reason == "unknown_section":
                res.add("warn", _STAGE, "unknown_section", f"dòng {d.file_line}: {d.title}")
        for c in doc.capture:
            if c.expected_rules is not None and c.expected_rules != c.captured_rules:
                res.add("warn", _STAGE, "capture_mismatch",
                        f"{c.family}/{c.table}: kỳ vọng {c.expected_rules}, parse được {c.captured_rules}")
        for w in doc.warnings:
            res.add("info", _STAGE, f"warning:{w.code}", w.section_code or "")
        if not doc.rulesets:
            res.add("warn", _STAGE, "no_ruleset", "không dựng được ruleset nào")
