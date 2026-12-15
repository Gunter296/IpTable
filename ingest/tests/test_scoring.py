"""HostScorer: điểm và hạng khớp seed web (D-141), cấu hình tuỳ chỉnh và không có trần."""
from itable_ingest.scoring import HostScorer


def test_default_scores_match_web_seed():
    s = HostScorer()
    assert s.evaluate({"critical": 2, "high": 1}) == (50, "high")
    assert s.evaluate({"critical": 1, "high": 1, "medium": 1, "low": 2}) == (40, "high")
    assert s.evaluate({"high": 1}) == (10, "low")
    assert s.evaluate({}) == (0, "low")


def test_no_cap_and_case_insensitive_severity():
    assert HostScorer().evaluate({"Critical": 50}) == (1000, "critical")


def test_custom_config_overrides_defaults():
    s = HostScorer.from_content({"scoring": {"weights": {"High": 30}, "bands": {"high_min": 25}}})
    assert s.evaluate({"high": 1}) == (30, "high")
