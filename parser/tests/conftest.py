"""Fixture dùng chung. Dữ liệu thật (marker `samples`) bị skip nếu thiếu (data/result 1111 không có trong repo)."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures"


# Trả về thư mục dữ liệu thật hoặc None nếu không có.
def _samples_dir() -> Path | None:
    p = Path(os.environ.get("ITABLE_SAMPLES", ROOT / "data" / "result 1111"))
    return p if p.is_dir() and any(p.glob("*.txt")) else None


# Skip mọi test có marker `samples` khi thiếu dữ liệu thật.
def pytest_collection_modifyitems(config, items):
    if _samples_dir() is not None:
        return
    skip = pytest.mark.skip(reason="thiếu data/result 1111 (dữ liệu thật) - xem claude/real-data-todo.md")
    for item in items:
        if "samples" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def samples_dir() -> Path:
    d = _samples_dir()
    if d is None:
        pytest.skip("thiếu dữ liệu thật")
    return d


@pytest.fixture(scope="session")
def fixture_result_dir() -> Path:
    return ROOT / "data" / "fixture-result"


@pytest.fixture(scope="session")
def mini_path() -> Path:
    return FIXTURES / "mini_snapshot.txt"


@pytest.fixture(scope="session")
def failed_path() -> Path:
    return FIXTURES / "failed_snapshot.txt"


@pytest.fixture(scope="session")
def registry():
    from itable_parser.registry import SectionRegistry
    return SectionRegistry.load(ROOT / "config" / "sections.v1.json")


@pytest.fixture(scope="session")
def canonical_validator():
    import jsonschema
    schema = json.loads((ROOT / "schemas" / "canonical-ruleset.v1.schema.json").read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(schema)


@pytest.fixture(scope="session")
def mini_sections(mini_path, registry):
    """{code: (lines, line_start)} của mini_snapshot.txt."""
    from itable_parser.reader import SnapshotReader
    snap = SnapshotReader(registry).read(mini_path)
    return {registry.match(s.title).code: (s.lines, s.line_start) for s in snap.sections}


@pytest.fixture(scope="session")
def ipset_lines() -> list[str]:
    return """Name: cali40all-ipam-pools
Type: hash:net
Revision: 6
Header: family inet hashsize 1024 maxelem 1048576
Size in memory: 504
References: 1
Number of entries: 1
Members:
192.168.0.0/16

Name: admins
Type: hash:ip
Revision: 4
Header: family inet hashsize 1024 maxelem 65536
Size in memory: 200
References: 0
Number of entries: 2
Members:
10.1.1.1
10.1.1.2
""".split("\n")
