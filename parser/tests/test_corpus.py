import pytest

from itable_parser.assembler import SnapshotAssembler


@pytest.fixture(scope="module")
def assembler(registry):
    return SnapshotAssembler(registry)


def test_fixture_corpus_parses_without_unknown_or_error(assembler, fixture_result_dir):
    """Chạy trên data/fixture-result (dữ liệu giả, mỗi section 1 dòng `sample|ip`)."""
    docs = [assembler.build(p) for p in sorted(fixture_result_dir.glob("*.txt"))]
    assert len(docs) == 74
    assert [d for x in docs for d in x.deferred if d.reason in ("unknown_section", "parse_error")] == []
    assert all(d.manifest_hash for d in docs)


@pytest.mark.samples
def test_corpus(assembler, samples_dir, canonical_validator):
    docs = [assembler.build(p) for p in sorted(samples_dir.glob("*.txt"))]
    assert len(docs) == 74 and sum(d.meta.status == "COLLECTION_FAILED" for d in docs) == 1
    assert sum(1 for d in docs for x in d.deferred if x.reason == "unknown_section") == 0
    for d in docs:
        for rs in d.rulesets:
            assert list(canonical_validator.iter_errors(rs)) == []
    runtime_v4 = [rs for d in docs for rs in d.rulesets
                  if rs["source"]["origin"] == "runtime" and rs["source"]["family_scope"] == "ipv4"]
    assert sum(len(c["rules"]) for rs in runtime_v4 for c in rs["chains"]) == 110810
    assert sum(1 for d in docs for rs in d.rulesets if rs["source"]["family_scope"] == "ipv6") == 15
    assert sum(len(d.records.get("KEEPALIVED_CONFIG", [])) for d in docs) == 12


@pytest.mark.samples
def test_golden_servers_present(assembler, samples_dir):
    for ip in ("10.211.157.19", "10.221.169.51", "10.60.102.173", "10.254.146.6"):
        assert assembler.build(samples_dir / f"{ip}.txt").rulesets


@pytest.mark.samples
def test_host_sections_on_samples(assembler, samples_dir):
    for p in sorted(samples_dir.glob("*.txt")):
        doc = assembler.build(p)
        assert [s for s in doc.sections if s.status == "parse_error"] == [], p.name
