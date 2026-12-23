"""Theo D-283. Mô hình kết quả đánh giá Parser + Loader cho từng file snapshot (không DB, không gọi lệnh hệ thống)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

# Mức độ của một vấn đề, xếp từ nhẹ tới nặng.
LEVELS = ("info", "warn", "fail")


@dataclass
class Issue:
    """Một vấn đề phát hiện được: `level` ∈ LEVELS, `stage` ∈ parser|loader-dry|loader-db, `code` ngắn gọn."""
    level: str
    stage: str
    code: str
    detail: str = ""


@dataclass
class FileResult:
    """Kết quả đánh giá một file: số liệu (metrics) và danh sách vấn đề."""
    file: str
    server_ip: str | None = None
    collection_status: str | None = None
    parse_ms: float = 0.0
    metrics: dict = field(default_factory=dict)
    issues: list[Issue] = field(default_factory=list)

    # Thêm một vấn đề.
    def add(self, level: str, stage: str, code: str, detail: str = "") -> None:
        self.issues.append(Issue(level, stage, code, detail))

    # Kết luận: FAIL nếu có lỗi nặng; SKIP nếu snapshot COLLECTION_FAILED (không chấm); WARN nếu có cảnh báo; còn lại PASS.
    @property
    def verdict(self) -> str:
        levels = {i.level for i in self.issues}
        if "fail" in levels:
            return "FAIL"
        if self.collection_status == "COLLECTION_FAILED":
            return "SKIP"
        return "WARN" if "warn" in levels else "PASS"

    # Dạng dict để ghi JSON.
    def to_dict(self) -> dict:
        return {**asdict(self), "verdict": self.verdict}


@dataclass
class LoadExpectation:
    """Số dòng Loader *phải* ghi cho một doc, tính bằng hàm thuần của Loader (dùng để đối chiếu với DB)."""
    fw_chains: int = 0
    fw_rules: int = 0
    network: dict[str, int] = field(default_factory=dict)
    tier3: dict[str, int] = field(default_factory=dict)  # khoá "bảng/section_code" -> số dòng sau gộp khoá tự nhiên
