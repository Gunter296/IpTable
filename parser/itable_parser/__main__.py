"""CLI: python -m itable_parser parse <file|dir> -o <out_dir> [--config sections.v1.json]."""
from __future__ import annotations

import argparse
from pathlib import Path

from .assembler import SnapshotAssembler
from .registry import SectionRegistry

DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config" / "sections.v1.json"


# Số rule của ruleset runtime IPv4 trong một doc.
def _runtime_rules(doc) -> int:
    return sum(len(c["rules"]) for rs in doc.rulesets
               if rs["source"]["origin"] == "runtime" and rs["source"].get("family_scope") != "ipv6"
               for c in rs["chains"])


# Liệt kê file .txt cần parse.
def _inputs(src: Path) -> list[Path]:
    return sorted(src.glob("*.txt")) if src.is_dir() else [src]


# Parse mọi file, ghi `<ip>.snapshot.json` và in tổng kết.
def run_parse(src: Path, out: Path, config: Path) -> int:
    assembler = SnapshotAssembler(SectionRegistry.load(config))
    out.mkdir(parents=True, exist_ok=True)
    files = failed = rules = deferred = 0
    for path in _inputs(src):
        doc = assembler.build(path)
        files += 1
        failed += doc.meta.status == "COLLECTION_FAILED"
        rules += _runtime_rules(doc)
        deferred += len(doc.deferred)
        (out / f"{doc.meta.server_ip}.snapshot.json").write_text(doc.model_dump_json(indent=1), encoding="utf-8")
    print(f"files={files}, failed={failed}, rules={rules}, deferred={deferred}")
    return 0


# Điểm vào CLI.
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="itable_parser")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse")
    p.add_argument("src", type=Path)
    p.add_argument("-o", "--out", type=Path, required=True)
    p.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    a = ap.parse_args(argv)
    return run_parse(a.src, a.out, a.config)


if __name__ == "__main__":
    raise SystemExit(main())
