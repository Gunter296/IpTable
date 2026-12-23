"""Theo D-283. Đánh giá Loader: chạy khô (hàm thuần của Loader, không DB) và nạp thật vào schema PostgreSQL tạm."""
from __future__ import annotations

import uuid
from pathlib import Path

from itable_loader import tier2_rows as rows
from itable_loader.tier3 import _merge_duplicates
from itable_loader.tier3_spec import TABLES, to_row
from itable_loader.tier3_writer import Tier3Writer
from models import FileResult, LoadExpectation

_TIER2_OK = ("ok", "empty")
_TIER3_OK = ("ok", "empty", "truncated")
_SKIP_REASON = {"skipped_duplicate": "trùng sha256 với một file đã nạp",
                "rejected_stale": "collected_at không mới hơn snapshot đã nạp của cùng server"}


class LoaderDryRun:
    """Dựng mọi dòng tầng 2/3 bằng hàm thuần của Loader, bắt lỗi chuyển đổi và trả số dòng kỳ vọng."""

    STAGE = "loader-dry"

    def __init__(self, registry) -> None:
        self.defs = {d.code: d for d in registry.defs}

    # Chạy khô một doc; ghi vấn đề vào `res`, trả LoadExpectation.
    def expect(self, doc, res: FileResult) -> LoadExpectation:
        exp = LoadExpectation()
        if doc.meta.status == "COLLECTION_FAILED":
            return exp
        for sec in doc.sections:
            sdef = self.defs.get(sec.code)
            try:
                if sec.tier == "tier2" and sec.status in _TIER2_OK and sec.content_hash:
                    self._tier2(doc, sec.code, exp)
                elif sdef is not None and sdef.tier == "tier3" and sec.status in _TIER3_OK:
                    self._tier3(doc, sec, sdef, exp, res)
            except Exception as exc:  # dòng không dựng được -> Loader sẽ lỗi khi nạp file này
                res.add("fail", self.STAGE, "row_build_error", f"{sec.code}: {type(exc).__name__}: {exc}")
        res.metrics["expected_rows"] = {"fw_chain": exp.fw_chains, "fw_rule": exp.fw_rules, **exp.network,
                                        "tier3": sum(exp.tier3.values())}
        return exp

    # Tầng 2: chain/rule của ruleset thuộc section + dòng mạng; kiểm số cột đúng contract.
    @staticmethod
    def _tier2(doc, code: str, exp: LoadExpectation) -> None:
        for rs in (r for r in doc.rulesets if r["source"]["section_code"] == code):
            for chain in rs["chains"]:
                if len(rows.chain_row(0, rs["source"]["origin"], chain)) != len(rows.CHAIN_COLUMNS):
                    raise ValueError(f"chain {chain['name']}: sai số cột fw_chain")
                exp.fw_chains += 1
                for r in chain["rules"]:
                    if len(rows.rule_row(0, 0, r)) != len(rows.RULE_COLUMNS):
                        raise ValueError(f"rule dòng {r.get('file_line')}: sai số cột fw_rule")
                    exp.fw_rules += 1
        for table, data in rows.network_rows(code, 0, doc.records.get(code)).items():
            if data:
                exp.network[table] = exp.network.get(table, 0) + len(data)

    # Tầng 3: bản ghi -> dòng chuẩn; bản ghi bị loại (thiếu cột bắt buộc) là cảnh báo; đếm dòng sau gộp khoá.
    def _tier3(self, doc, sec, sdef, exp: LoadExpectation, res: FileResult) -> None:
        records = doc.records.get(sec.code)
        if records is None and sec.status != "empty":
            return
        for table, recs in Tier3Writer._groups(sdef.target, sec.code, records):
            built = [to_row(table, rec, sec.code) for rec in recs]
            kept = [r for r in built if r is not None]
            if len(kept) < len(built):
                res.add("warn", self.STAGE, "tier3_rows_dropped",
                        f"{table}/{sec.code}: bỏ {len(built) - len(kept)}/{len(built)} bản ghi thiếu cột bắt buộc")
            exp.tier3[f"{table}/{sec.code}"] = len(_merge_duplicates(kept, list(TABLES[table].key)))


class LoaderDbCheck:
    """Nạp cả thư mục vào một schema PostgreSQL tạm bằng FolderImporter rồi đối chiếu số dòng với chạy khô."""

    STAGE = "loader-db"

    def __init__(self, dsn: str, assembler, migrations: Path, keep_schema: bool = False) -> None:
        self.dsn, self.assembler, self.migrations, self.keep = dsn, assembler, migrations, keep_schema
        self.schema = "eval_" + uuid.uuid4().hex[:10]

    # Nạp và đối chiếu; `results`/`expects` khoá theo tên file. Trả dòng tổng kết của đợt.
    def run(self, folder: Path, results: dict[str, FileResult], expects: dict[str, LoadExpectation]) -> dict:
        import psycopg

        from itable_loader.db import Database
        from itable_loader.importer import FolderImporter

        with psycopg.connect(self.dsn, autocommit=True) as admin:
            admin.execute(f"CREATE SCHEMA {self.schema}")
        try:
            db = Database(self.dsn, search_path=self.schema)
            db.migrate(self.migrations)
            summary = FolderImporter(db, self.assembler, None).run(folder, "eval-batch", "queue")
            with db.tx() as conn:
                self._compare(conn, results, expects)
            return {"schema": self.schema if self.keep else None, **vars(summary)}
        finally:
            if not self.keep:
                with psycopg.connect(self.dsn, autocommit=True) as admin:
                    admin.execute(f"DROP SCHEMA {self.schema} CASCADE")

    # Đối chiếu từng file: trạng thái ingest_file, số chain/rule theo manifest, dòng tầng 3 đang mở.
    def _compare(self, conn, results: dict[str, FileResult], expects: dict[str, LoadExpectation]) -> None:
        files = conn.execute("SELECT file_name, status, error, snapshot_id FROM ingest_file").fetchall()
        per_server = snapshots_per_server(conn)
        for name, status, error, snap in files:
            res = results.get(name)
            if res is None:
                continue
            res.metrics["load_status"] = status
            if status == "failed":
                res.add("fail", self.STAGE, "load_failed", (error or "")[:300])
            elif status in _SKIP_REASON:
                res.add("warn", self.STAGE, status, _SKIP_REASON[status])
            if status == "loaded" and name in expects:
                self._compare_snapshot(conn, snap, expects[name], res, per_server)

    # So số dòng trong DB của một snapshot với kỳ vọng.
    def _compare_snapshot(self, conn, snap: int, exp: LoadExpectation, res: FileResult, per_server: dict) -> None:
        got_chains, got_rules = conn.execute(
            "SELECT (SELECT count(*) FROM fw_chain c JOIN manifest_section m ON m.version_id = c.version_id "
            "        WHERE m.manifest_id = s.manifest_id), "
            "       (SELECT count(*) FROM fw_rule r JOIN manifest_section m ON m.version_id = r.version_id "
            "        WHERE m.manifest_id = s.manifest_id) FROM snapshot s WHERE s.snapshot_id = %s", (snap,)).fetchone()
        for label, got, want in (("fw_chain", got_chains, exp.fw_chains), ("fw_rule", got_rules, exp.fw_rules)):
            if got != want:
                res.add("fail", self.STAGE, f"{label}_count_mismatch", f"DB {got} ≠ kỳ vọng {want}")
        server_id = conn.execute("SELECT server_id FROM snapshot WHERE snapshot_id = %s", (snap,)).fetchone()[0]
        if per_server.get(server_id, 0) > 1:
            return  # nhiều snapshot cùng server: dòng tầng 3 đang mở phụ thuộc thứ tự, bỏ qua so sánh
        for key, want in exp.tier3.items():
            table, code = key.split("/", 1)
            got = conn.execute(f"SELECT count(*) FROM {table} WHERE server_id = %s AND section_code = %s "
                               "AND valid_to IS NULL", (server_id, code)).fetchone()[0]
            if got != want:
                res.add("fail", self.STAGE, "tier3_count_mismatch", f"{key}: DB {got} ≠ kỳ vọng {want}")


# Số snapshot đã nạp của mỗi server trong schema tạm.
def snapshots_per_server(conn) -> dict[int, int]:
    return dict(conn.execute("SELECT server_id, count(*) FROM snapshot GROUP BY server_id").fetchall())
