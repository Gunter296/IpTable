"""Theo D-221. Sinh dữ liệu GIẢ (synthetic) thay cho `data/result 1111/` khi không có dữ liệu thật.

Mỗi file .txt chứa mọi tiêu đề `===== <title> =====` từ seed (cộng vài biến thể tiêu đề),
đủ để chạy `build_section_contract.py`. KHÔNG phải dữ liệu thật: số rule/host không khớp
mốc M1 (rules=110810). Chỉ đọc seed, ghi file; không gọi lệnh hệ thống (D-001, D-002).
Dùng: python tools/make_fixture_data.py data/fixture-result
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

SEED = Path(__file__).with_name("section_seed.v1.json")
HOSTS = ["10.211.157.19", "10.221.169.51", "10.60.102.173", "10.254.146.6"]
TOTAL_FILES = 74
# Mã section có thêm biến thể tiêu đề (tiền tố seed + hậu tố), giả lập tiêu đề dài của dữ liệu thật.
VARIANT_CODES = [
    "LISTENING_SOCKETS", "NET_INTERFACES", "PROCESSES", "PACKAGES", "SYSTEMD_UNITS", "MOUNTS",
    "LOCAL_USERS", "GROUPS", "ACTIVE_CONNECTIONS", "CONNTRACK_TABLE", "SSH_KEY_FINGERPRINTS",
    "KERNEL_MODULES",
]


class FixtureWriter:
    """Ghi các file snapshot giả vào một thư mục."""

    def __init__(self, seed: dict, out: Path) -> None:
        self.titles = [s["title"] for s in seed["sections"]]
        self.variants = [
            s["title"] + " (a|b|c)" for s in seed["sections"] if s["code"] in VARIANT_CODES
        ]
        self.out = out

    # Dựng nội dung một snapshot: mỗi tiêu đề kèm một dòng mẫu.
    def render(self, host: str, with_variants: bool) -> str:
        lines = []
        for t in self.titles:
            lines += [f"===== {t} =====", f"sample|{host}"]
        if with_variants:
            for t in self.variants:
                lines += [f"===== {t} =====", f"sample|{host}"]
        return "\n".join(lines) + "\n"

    # Ghi TOTAL_FILES file; file đầu tiên chứa biến thể tiêu đề.
    def write_all(self) -> int:
        self.out.mkdir(parents=True, exist_ok=True)
        for i in range(TOTAL_FILES):
            host = HOSTS[i] if i < len(HOSTS) else f"10.0.{i // 250}.{i % 250 + 1}"
            (self.out / f"{host}.txt").write_text(self.render(host, i == 0), encoding="utf-8")
        return TOTAL_FILES


# Điểm vào CLI.
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out", type=Path)
    args = ap.parse_args()
    n = FixtureWriter(json.loads(SEED.read_text(encoding="utf-8")), args.out).write_all()
    print(f"wrote {n} synthetic files to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
