"""The shared limiter against a real Redis, when the environment offers one.

The rest of the rate-limit suite uses a recording client, and a recording client
cannot run the Lua that Redis actually executes. That matters: a bucket script
that resets its refill clock on every waiting call starves two waiters forever,
and no fake returns the wrong answer loudly enough to show it.

Run with ``TEST_REDIS_URL=redis://127.0.0.1:6379/15``; without it these tests
skip, because the suite must not require a Redis the machine may not have.
"""

from __future__ import annotations

import os
import threading
import time
import uuid

import pytest

from app.ratelimit import RateCeiling, RedisLimiter

TEST_REDIS_URL = os.environ.get("TEST_REDIS_URL")

pytestmark = pytest.mark.skipif(
    not TEST_REDIS_URL, reason="TEST_REDIS_URL is not set"
)


@pytest.fixture
def client():
    redis = pytest.importorskip("redis")
    connection = redis.Redis.from_url(TEST_REDIS_URL, socket_timeout=2.0)
    connection.ping()
    connection.flushdb()
    yield connection
    connection.flushdb()
    connection.close()


def test_two_waiters_do_not_starve_each_other(client):
    """Six acquisitions at 2/s after the bucket's two free tokens: ~2 seconds."""

    ceiling = RateCeiling(
        engagement_id=str(uuid.uuid4()),
        requests_per_second=2,
        max_concurrent=2,
        wait_timeout_seconds=15.0,
    )
    limiters = [RedisLimiter(client, ceiling), RedisLimiter(client, ceiling)]
    errors: list[BaseException] = []

    def drain(limiter: RedisLimiter) -> None:
        try:
            for _ in range(3):
                limiter.acquire()
        except BaseException as exc:  # noqa: BLE001 - surfaced by the assertion
            errors.append(exc)

    threads = [threading.Thread(target=drain, args=(limiter,)) for limiter in limiters]
    started = time.monotonic()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(15)

    assert not any(thread.is_alive() for thread in threads), (
        "a waiter never got a token: the bucket's wait path starved it"
    )
    assert errors == []
    # Two free tokens, then four at 2/s. Never faster than the ceiling.
    assert time.monotonic() - started >= 1.5


def test_the_slot_script_holds_the_concurrency_cap(client):
    ceiling = RateCeiling(
        engagement_id=str(uuid.uuid4()),
        requests_per_second=10,
        max_concurrent=1,
        wait_timeout_seconds=5.0,
    )
    limiter = RedisLimiter(client, ceiling)
    holding = threading.Event()
    release = threading.Event()

    def hold() -> None:
        with limiter.slot():
            holding.set()
            release.wait(5)

    first = threading.Thread(target=hold)
    first.start()
    assert holding.wait(2)

    entered = threading.Event()

    def take_second() -> None:
        with limiter.slot():
            entered.set()

    second = threading.Thread(target=take_second)
    second.start()
    assert not entered.wait(0.3), "the slot cap let a second process in"

    release.set()
    assert entered.wait(5)
    first.join(5)
    second.join(5)
