"""The engagement ceiling is a promise, so it is enforced per engagement.

These tests cover the arithmetic (how the ceiling is divided), the local bucket
and slot cap, the Redis key scheme, and the process runner's use of both. They
need no Redis: the shared implementation is exercised through a recording client
that answers the two scripts the way Redis does.
"""

from __future__ import annotations

import threading
import time
import uuid

import pytest

from app.config import get_settings
from app.ratelimit import (
    LimiterAborted,
    LocalLimiter,
    RateCeiling,
    RedisLimiter,
    build_ceiling,
    build_limiter,
    get_local_limiter,
    reset_local_limiters,
)
from app.scanners.process import ScannerAborted, ScannerUnavailable, run_tool


@pytest.fixture(autouse=True)
def clean_local_limiters():
    reset_local_limiters()
    yield
    reset_local_limiters()


def ceiling(requests_per_second: int = 2, max_concurrent: int = 2) -> RateCeiling:
    return RateCeiling(
        engagement_id=str(uuid.uuid4()),
        requests_per_second=requests_per_second,
        max_concurrent=max_concurrent,
        wait_timeout_seconds=5.0,
    )


# --------------------------------------------------------------------------- #
# Dividing the ceiling
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("requests_per_second", "max_concurrent", "expected"),
    [
        (2, 2, 1),  # the default: two processes at 1 req/s each, never 4
        (7, 2, 3),
        (10, 4, 2),
        (1, 1, 1),
        (2, 8, 1),  # a cap wider than the ceiling still cannot exceed it
    ],
)
def test_a_process_gets_its_share_of_the_engagement_ceiling(
    requests_per_second, max_concurrent, expected
):
    assert ceiling(requests_per_second, max_concurrent).per_process_rate == expected


def test_the_concurrency_cap_is_clamped_to_the_ceiling(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "max_concurrent_scans_per_engagement", 9)

    result = build_ceiling(uuid.uuid4(), 2, settings)

    assert result.max_concurrent == 2
    assert result.per_process_rate == 1


def test_more_processes_than_requests_can_never_multiply_the_traffic():
    for rps in range(1, 31):
        for cap in range(1, 31):
            result = ceiling(rps, cap)
            assert result.per_process_rate * result.max_concurrent <= max(rps, 1)


# --------------------------------------------------------------------------- #
# The process-local bucket (inline mode and the Redis fallback)
# --------------------------------------------------------------------------- #


def test_the_local_bucket_spaces_process_starts():
    limiter = LocalLimiter(ceiling(requests_per_second=20, max_concurrent=2))

    for _ in range(20):  # the bucket starts full
        limiter.acquire()

    started = time.monotonic()
    limiter.acquire()
    assert time.monotonic() - started >= 0.04  # 1/20s, less scheduler slack


def test_the_local_bucket_stops_waiting_when_the_kill_switch_engages():
    limiter = LocalLimiter(ceiling(requests_per_second=1, max_concurrent=1))
    limiter.acquire()  # empty the bucket

    with pytest.raises(LimiterAborted):
        limiter.acquire(should_abort=lambda: True)


def test_the_concurrency_cap_blocks_a_second_slot_until_the_first_ends():
    limiter = LocalLimiter(ceiling(requests_per_second=20, max_concurrent=1))
    holding = threading.Event()
    release = threading.Event()

    def hold():
        with limiter.slot():
            holding.set()
            release.wait(5)

    def take_second():
        with limiter.slot():
            second_entered.set()

    first = threading.Thread(target=hold)
    first.start()
    assert holding.wait(2)

    second_entered = threading.Event()
    second = threading.Thread(target=take_second)
    second.start()
    assert not second_entered.wait(0.2)

    release.set()
    assert second_entered.wait(2)
    first.join(2)
    second.join(2)


def test_waiting_for_a_full_slot_honours_the_kill_switch():
    limiter = LocalLimiter(ceiling(requests_per_second=20, max_concurrent=1))

    with limiter.slot():
        with pytest.raises(LimiterAborted):
            with limiter.slot(should_abort=lambda: True):
                pass  # pragma: no cover - the slot must never be granted


def test_a_slot_is_released_when_the_tool_fails():
    limiter = LocalLimiter(ceiling(requests_per_second=20, max_concurrent=1))

    with pytest.raises(RuntimeError):
        with limiter.slot():
            raise RuntimeError("tool exploded")

    # If the slot leaked, this second acquisition would block forever.
    with limiter.slot():
        pass


def test_one_local_limiter_per_engagement_is_shared_by_inline_jobs():
    one = ceiling()

    assert get_local_limiter(one) is get_local_limiter(one)
    assert get_local_limiter(one) is not get_local_limiter(ceiling())


# --------------------------------------------------------------------------- #
# The shared Redis limiter
# --------------------------------------------------------------------------- #


class FakeRedis:
    """Answers the two Lua scripts the way Redis would; records their keys."""

    def __init__(self) -> None:
        self.eval_calls: list[tuple[str, tuple]] = []
        self.zrem_calls: list[tuple[str, str]] = []

    def eval(self, script, numkeys, *args):
        self.eval_calls.append((script, args))
        if "ZCARD" in script:
            return 1
        return "0.0"

    def zrem(self, key, member):
        self.zrem_calls.append((key, member))
        return 1


def test_redis_keys_are_scoped_to_the_engagement_and_released_on_exit():
    client = FakeRedis()
    limiter = RedisLimiter(client, RateCeiling("eng-42", 2, 2))

    limiter.acquire()
    with limiter.slot():
        pass

    bucket_calls = [args for script, args in client.eval_calls if "ZCARD" not in script]
    slot_calls = [args for script, args in client.eval_calls if "ZCARD" in script]
    assert bucket_calls and all(args[0] == "starscan:rate:eng-42" for args in bucket_calls)
    assert slot_calls and all(args[0] == "starscan:slots:eng-42" for args in slot_calls)
    assert client.zrem_calls[0][0] == "starscan:slots:eng-42"


def test_the_shared_limiter_falls_back_to_this_process_when_redis_is_down():
    # conftest points REDIS_URL at nothing on purpose.
    limiter = build_limiter(uuid.uuid4(), 2)

    assert isinstance(limiter, LocalLimiter)
    assert limiter.ceiling.per_process_rate == 1


def test_inline_mode_never_reaches_for_redis(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "execution_mode", "inline")

    limiter = build_limiter(uuid.uuid4(), 2, settings)

    assert isinstance(limiter, LocalLimiter)


# --------------------------------------------------------------------------- #
# The process runner
# --------------------------------------------------------------------------- #


class RecordingLimiter:
    def __init__(self) -> None:
        self.ceiling = RateCeiling("eng", 2, 2)
        self.slots_taken = 0
        self.slots_released = 0
        self.tokens_taken = 0

    def acquire(self, *, should_abort=None):
        self.tokens_taken += 1

    def slot(self, *, should_abort=None):
        return _Slot(self)


class _Slot:
    def __init__(self, limiter: RecordingLimiter) -> None:
        self.limiter = limiter

    def __enter__(self):
        self.limiter.slots_taken += 1

    def __exit__(self, *exc_info):
        self.limiter.slots_released += 1
        return False


def test_run_tool_waits_for_a_slot_and_a_token_before_starting_the_tool():
    limiter = RecordingLimiter()

    result = run_tool(["sh", "-c", "echo hello"], timeout=10, limiter=limiter)

    assert result.ok
    assert result.stdout.strip() == "hello"
    assert (limiter.slots_taken, limiter.tokens_taken, limiter.slots_released) == (1, 1, 1)


def test_run_tool_releases_the_slot_when_the_tool_cannot_start():
    limiter = RecordingLimiter()

    with pytest.raises(ScannerUnavailable):
        run_tool(["/nonexistent/starscan-tool"], timeout=10, limiter=limiter)

    assert (limiter.slots_taken, limiter.slots_released) == (1, 1)


def test_a_limiter_abort_stops_the_job_before_any_process_runs():
    class AbortingLimiter(RecordingLimiter):
        def slot(self, *, should_abort=None):
            raise LimiterAborted("all scanning was cancelled")

    with pytest.raises(ScannerAborted):
        run_tool(["sh", "-c", "echo never"], timeout=10, limiter=AbortingLimiter())
