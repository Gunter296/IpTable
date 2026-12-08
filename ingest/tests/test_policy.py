"""Task 2: hàm thuần (không cần DB)."""
from __future__ import annotations

import errno
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from itable_ingest.policy import (CircuitBreaker, ErrorKind, WorkerMemoryExceeded, batch_closable, batch_name,
                                  classify, next_attempt, scale_decision)

T0 = datetime(2026, 12, 4, 8, 0, tzinfo=timezone.utc)


def dt(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)


def test_batch_name_earliest_minute():
    assert batch_name([dt("2026-12-04 08:17:59"), dt("2026-12-04 07:05:01")]) == "2026-12-04T07:05"


def test_batch_name_empty_rejected():
    with pytest.raises(ValueError):
        batch_name([])


def test_backoff_schedule():
    mins = [(next_attempt(ErrorKind.TRANSIENT_DB, a, T0) - T0).seconds // 60 for a in range(5)]
    assert mins == [1, 2, 4, 8, 16] and next_attempt(ErrorKind.TRANSIENT_DB, 5, T0) is None


def test_eval_code3_once():
    assert next_attempt(ErrorKind.TRANSIENT_EVAL, 0, T0) == T0 + timedelta(minutes=1)
    assert next_attempt(ErrorKind.TRANSIENT_EVAL, 1, T0) is None


def test_disk_full_never_retries():
    assert next_attempt(ErrorKind.DISK_FULL, 0, T0) is None


def test_permanent_never_retries():
    assert next_attempt(ErrorKind.PERMANENT, 0, T0) is None


def test_scale_floor_and_recover():
    assert scale_decision(1, 4, 1, True, timedelta(0)) == 1
    assert scale_decision(4, 4, 1, True, timedelta(0)) == 3
    assert scale_decision(2, 4, 1, False, timedelta(minutes=10)) == 3
    assert scale_decision(2, 4, 1, False, timedelta(minutes=9)) == 2
    assert scale_decision(4, 4, 1, False, timedelta(minutes=30)) == 4


def test_closable_requires_eval_final():
    assert not batch_closable(["loaded"], ["running"])
    assert batch_closable(["loaded", "failed", "skipped_duplicate"], ["done", "failed"])
    assert not batch_closable(["queued"], [])
    assert not batch_closable(["processing"], [])
    assert not batch_closable(["loaded"], ["pending"])


@pytest.mark.parametrize("exc,code,expected", [
    (None, 1, ErrorKind.PERMANENT),
    (None, 2, ErrorKind.TRANSIENT_DB),
    (None, 3, ErrorKind.TRANSIENT_EVAL),
    (psycopg.OperationalError("conn lost"), None, ErrorKind.TRANSIENT_DB),
    (psycopg.errors.DeadlockDetected("dl"), None, ErrorKind.TRANSIENT_DB),
    (psycopg.errors.LockNotAvailable("lock"), None, ErrorKind.TRANSIENT_DB),
    (MemoryError(), None, ErrorKind.TRANSIENT_DB),
    (WorkerMemoryExceeded("rss"), None, ErrorKind.TRANSIENT_DB),
    (OSError(errno.ENOSPC, "no space"), None, ErrorKind.DISK_FULL),
    (OSError(errno.EACCES, "denied"), None, ErrorKind.PERMANENT),
    (ValueError("bad file"), None, ErrorKind.PERMANENT),
])
def test_classify_table(exc, code, expected):
    assert classify(exc, code) == expected


def test_circuit_opens_above_20pct():
    cb = CircuitBreaker(window_s=300, threshold=0.2)
    for i in range(100):
        cb.record(i >= 21, T0)
    assert cb.is_open(T0)
    cb2 = CircuitBreaker(window_s=300, threshold=0.2)
    for i in range(100):
        cb2.record(i >= 20, T0)
    assert not cb2.is_open(T0)


def test_circuit_window_expires_and_reset():
    cb = CircuitBreaker(window_s=60, threshold=0.2)
    for _ in range(10):
        cb.record(False, T0)
    assert cb.is_open(T0) and not cb.is_open(T0 + timedelta(seconds=61))
    cb.record(False, T0 + timedelta(seconds=62))
    cb.reset()
    assert not cb.is_open(T0 + timedelta(seconds=62))
