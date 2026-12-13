import pytest

from itable_parser.reader import RawSection, SnapshotReader


def test_every_fixture_title_matches_one_entry(registry, fixture_result_dir):
    titles = {s.title for p in fixture_result_dir.glob("*.txt") for s in SnapshotReader().read(p).sections}
    assert titles and [t for t in titles if registry.match(t) is None] == []


@pytest.mark.samples
def test_every_sample_title_matches_one_entry(registry, samples_dir):
    titles = {s.title for p in samples_dir.glob("*.txt") for s in SnapshotReader().read(p).sections}
    assert [t for t in titles if registry.match(t) is None] == []


def test_longest_prefix_wins(registry):
    assert registry.match("LAST LOGINS PREV (wtmp.1)").code == "LAST_LOGINS_PREV"
    assert registry.match("LAST LOGINS (last -F -w -i)").code == "LAST_LOGINS"


def test_unknown_title_returns_none(registry):
    assert registry.match("SOMETHING NEW") is None


@pytest.mark.parametrize("lines,expected", [
    ([], "empty"), (["", "  "], "empty"), (["NOT AVAILABLE"], "not_available"),
    (["SKIPPED"], "not_available"), (["CT_TOTAL|5", "CT|a", "CT|b"], "truncated"),
    (["CT_TOTAL|2", "CT|a", "CT|b"], "ok")])
def test_status_rules(registry, lines, expected):
    sdef = registry.match("CONNTRACK TABLE (CT|...)")
    assert registry.status(sdef, RawSection("CONNTRACK TABLE", lines, 1, 1)) == expected
