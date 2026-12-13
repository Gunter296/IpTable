"""Task 2: vòng đời finding/edge (hàm thuần, bảng spec 7.4)."""
from __future__ import annotations

import pytest

from itable_loader.lifecycle import StateRow, Transition, plan_transitions


def test_resolved_only_when_evaluated():
    cur = [StateRow("k1", "PUB-MGMT", "open", 0)]
    assert plan_transitions(cur, {}, {"PUB-MGMT"})[0].new_status == "resolved"
    assert plan_transitions(cur, {}, set()) == []


def test_reopen_increments():
    t = plan_transitions([StateRow("k1", "DUPLICATE", "resolved", 0)], {"k1": "DUPLICATE"}, {"DUPLICATE"})[0]
    assert (t.new_status, t.inc_reopen) == ("reopened", True)


def test_closed_untouched():
    assert plan_transitions([StateRow("k1", "X", "closed", 0)], {"k1": "X"}, {"X"}) == []


def test_new_key_is_new():
    t = plan_transitions([], {"k9": "P"}, {"P"})[0]
    assert (t.key, t.new_status, t.is_new, t.touch_last_seen) == ("k9", "new", True, True)


# 9 ô của bảng 7.4: (status hiện tại, trong N, policy ∈ E) -> (new_status | None)
CELLS = [
    ("new", True, True, "open"), ("new", False, True, "resolved"), ("new", False, False, None),
    ("open", True, True, "open"), ("open", False, True, "resolved"), ("open", False, False, None),
    ("reopened", True, True, "open"), ("reopened", False, True, "resolved"), ("reopened", False, False, None),
    ("resolved", True, True, "reopened"), ("resolved", False, True, None), ("resolved", False, False, None),
    ("closed", True, True, None), ("closed", False, True, None), ("closed", False, False, None),
]


@pytest.mark.parametrize("status,in_n,in_e,expected", CELLS)
def test_table_cells(status, in_n, in_e, expected):
    cur = [StateRow("k", "P", status, 2)]
    seen = {"k": "P"} if in_n else {}
    got = plan_transitions(cur, seen, {"P"} if in_e else set())
    assert (got[0].new_status if got else None) == expected


def test_open_touches_last_seen_and_resolved_sets_time():
    t = plan_transitions([StateRow("k", "P", "open", 0)], {"k": "P"}, {"P"})[0]
    assert t.touch_last_seen and not t.set_resolved_at and not t.is_new
    r = plan_transitions([StateRow("k", "P", "open", 0)], {}, {"P"})[0]
    assert r.set_resolved_at and not r.touch_last_seen


def test_edge_policy_codes_per_family():
    cur = [StateRow("e1", "EDGE:ip", "open", 0), StateRow("e2", "EDGE:ip6", "open", 0)]
    got = plan_transitions(cur, {}, {"EDGE:ip"})
    assert [(t.key, t.new_status) for t in got] == [("e1", "resolved")]
