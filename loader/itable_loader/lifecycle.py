"""Vòng đời finding/edge: hàm thuần chuyển trạng thái theo bảng spec Loader 7.4 (D-052, D-056)."""
from __future__ import annotations

from dataclasses import dataclass

_LIVE = ("new", "open", "reopened")


@dataclass(frozen=True)
class StateRow:
    """Một dòng `finding_state`/`edge_state` hiện có."""
    key: str
    policy_code: str
    status: str
    reopen_count: int


@dataclass(frozen=True)
class Transition:
    """Thay đổi cần ghi cho một khoá."""
    key: str
    new_status: str
    set_resolved_at: bool = False
    inc_reopen: bool = False
    touch_last_seen: bool = False
    is_new: bool = False


# Chuyển trạng thái của một khoá có trong tập N (lần soát này còn thấy).
def _on_seen(row: StateRow) -> Transition | None:
    if row.status in _LIVE:
        return Transition(row.key, "open", touch_last_seen=True)
    if row.status == "resolved":
        return Transition(row.key, "reopened", inc_reopen=True, touch_last_seen=True)
    return None  # closed: xử lý ở 7.6


# Chuyển trạng thái của một khoá không có trong N: chỉ `resolved` khi policy đã được đánh giá.
def _on_missing(row: StateRow, evaluated: set[str]) -> Transition | None:
    if row.status in _LIVE and row.policy_code in evaluated:
        return Transition(row.key, "resolved", set_resolved_at=True)
    return None


# Tính danh sách chuyển trạng thái. `seen` = key -> policy_code (N); `evaluated` = E.
def plan_transitions(current: list[StateRow], seen: dict[str, str], evaluated: set[str]) -> list[Transition]:
    out: list[Transition] = []
    have = {row.key for row in current}
    for row in current:
        t = _on_seen(row) if row.key in seen else _on_missing(row, evaluated)
        if t is not None:
            out.append(t)
    out += [Transition(k, "new", touch_last_seen=True, is_new=True) for k in seen if k not in have]
    return out
