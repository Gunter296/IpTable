"""Sinh testdata/sql/samples.sql: nạp 4 snapshot mẫu (testdata/snapshots) bằng Loader vào schema tạm rồi dump dữ liệu.

Dùng (cần PostgreSQL thật): ITABLE_TEST_DSN=postgresql://... python tools/make_samples_sql.py [out.sql]
Chỉ gọi pg_dump (công cụ CSDL của dự án), không gọi công cụ mạng (D-001, D-002). Kết quả là fixture test cho Engine (D-231).
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "loader", ROOT / "parser"):
    sys.path.insert(0, str(p))

TABLES = ["ingest_batch", "server", "snapshot_manifest", "snapshot", "section_version", "manifest_section", "capture_check", "fw_chain",
          "fw_rule", "fw_set", "fw_set_member", "net_interface", "route", "ip_rule", "host_kv", "listen_seen",
          "process_seen", "docker_container", "snapshot_ruleset"]


# Nạp các file .txt của thư mục vào DB bằng SnapshotIngestor (không chạy Engine).
def load_snapshots(db, folder: Path) -> None:
    from itable_loader.ingest import SnapshotIngestor
    from itable_loader.parser_bridge import load_registry
    from itable_parser.assembler import SnapshotAssembler

    registry = load_registry()
    assembler, ingestor = SnapshotAssembler(registry), SnapshotIngestor(db, registry)
    for path in sorted(folder.glob("*.txt")):
        result = ingestor.ingest(assembler.build(path), "samples", path.name)
        if result.status != "loaded":
            raise SystemExit(f"{path.name}: {result.status} {result.error}")


# Dump dữ liệu các bảng của schema bằng pg_dump, bỏ tiền tố schema và các dòng set_config.
def dump(dsn: str, schema: str) -> str:
    cmd = ["pg_dump", "--data-only", "--column-inserts", "--no-owner", "--dbname", dsn]
    for t in TABLES:
        cmd += ["-t", f"{schema}.{t}"]
    text = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    text = re.sub(rf"\b{schema}\.", "", text)
    keep = [l for l in text.splitlines() if not l.startswith(("SET ", "SELECT pg_catalog.set_config", "--", "\\"))]
    return "-- Fixture test Engine (D-231): 4 snapshot mẫu testdata/snapshots nạp bằng Loader; sinh bởi tools/make_samples_sql.py\n" \
           + "\n".join(l for l in keep if l.strip()) + "\n"


# Điểm vào: dựng schema tạm, nạp, dump, xoá schema.
def main() -> int:
    import psycopg
    from itable_loader.db import Database

    dsn = os.environ["ITABLE_TEST_DSN"]
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "testdata" / "sql" / "samples.sql"
    schema = "s_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")
    try:
        db = Database(dsn, search_path=schema)
        db.migrate(ROOT / "db" / "migrations")
        load_snapshots(db, ROOT / "testdata" / "snapshots")
        out.write_text(dump(dsn, schema), encoding="utf-8")
    finally:
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(f"DROP SCHEMA {schema} CASCADE")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
