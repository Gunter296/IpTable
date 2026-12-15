"""Điểm và hạng rủi ro của server theo cấu hình rủi ro (D-141): điểm = tổng (trọng số × số finding mở) theo severity, tối đa 100."""
from __future__ import annotations

DEFAULT_WEIGHTS = {"critical": 20, "high": 10, "medium": 6, "low": 2, "info": 1}
DEFAULT_BANDS = {"medium_min": 20, "high_min": 40, "critical_min": 70}
MAX_SCORE = 100


class HostScorer:
    """Tính host_score/host_band từ số finding mở theo severity; trọng số và mốc lấy từ `content.scoring` của cấu hình."""

    def __init__(self, weights: dict | None = None, bands: dict | None = None):
        self.weights = {**DEFAULT_WEIGHTS, **{k.lower(): int(v) for k, v in (weights or {}).items()}}
        self.bands = {**DEFAULT_BANDS, **{k: int(v) for k, v in (bands or {}).items()}}

    # Dựng từ nội dung cấu hình (jsonb); thiếu `scoring` thì dùng mặc định.
    @classmethod
    def from_content(cls, content: dict | None) -> "HostScorer":
        scoring = (content or {}).get("scoring") or {}
        return cls(scoring.get("weights"), scoring.get("bands"))

    # Điểm = Σ trọng số × số finding mở của từng severity (không phân biệt hoa thường), trần 100.
    def score(self, open_by_severity: dict | None) -> int:
        total = sum(self.weights.get(str(sev).lower(), 0) * int(n) for sev, n in (open_by_severity or {}).items())
        return min(MAX_SCORE, total)

    # Hạng của điểm: critical/high/medium/low theo mốc *_min.
    def band(self, score: int) -> str:
        if score >= self.bands["critical_min"]:
            return "critical"
        if score >= self.bands["high_min"]:
            return "high"
        if score >= self.bands["medium_min"]:
            return "medium"
        return "low"

    # Trả (điểm, hạng) cho một server.
    def evaluate(self, open_by_severity: dict | None) -> tuple[int, str]:
        s = self.score(open_by_severity)
        return s, self.band(s)
