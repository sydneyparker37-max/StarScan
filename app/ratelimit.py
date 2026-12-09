"""The engagement's rate ceiling, enforced across every worker.

``Engagement.max_requests_per_second`` is a promise to the client, so it cannot
be applied per job: two workers scanning the same engagement would each run at
the ceiling and the client would see twice the traffic. This module makes the
ceiling an engagement-wide property:

* a token bucket keyed by ``engagement_id`` in Redis, waited on before a tool
  process starts;
* a per-engagement concurrency cap, held for the life of the process, so a
  hundred queued jobs cannot run a hundred scanners at once.

Both keys are engagement-scoped and self-expiring, so a crashed worker cannot
leave an engagement blocked forever: slots carry a lease based on the scanner
budget, and the bucket decays.

A tool can only pace itself, and it does not know how many sibling processes are
running. The runner therefore gives each process ``ceiling // cap`` as its own
``--max-rate``: the product stays at or under the engagement's promise, and
under-use is the only error it can make.

``EXECUTION_MODE=inline`` has no Redis to share. It falls back to a process-local
limiter, which is honest for a single process and not for a fleet; the README
says so, and the worker logs the fallback when it happens.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable

from app.config import Settings, get_settings

logger = logging.getLogger(__name__)

# How often a waiter re-checks a full slot set, and the longest sleep inside a
# token wait. Both are short enough that the kill switch is seen promptly.
SLOT_POLL_SECONDS = 0.1
MAX_TOKEN_SLEEP_SECONDS = 1.0

_warned_fallback = False


class LimiterError(RuntimeError):
    """The limiter refused to start the tool."""


class LimiterAborted(LimiterError):
    """The kill switch was engaged while the job waited for its turn."""


class LimiterTimeout(LimiterError):
    """No slot became free inside the budget."""


@dataclass(frozen=True)
class RateCeiling:
    """The engagement's ceiling and the shape of its enforcement."""

    engagement_id: str
    requests_per_second: int
    max_concurrent: int
    wait_timeout_seconds: float = 900.0

    def __post_init__(self) -> None:
        # The invariant is part of the type: more processes than the ceiling
        # allows can never be made safe by dividing the rate.
        if int(self.requests_per_second) < 1:
            object.__setattr__(self, "requests_per_second", 1)
        if int(self.max_concurrent) < 1:
            object.__setattr__(self, "max_concurrent", 1)
        elif int(self.max_concurrent) > int(self.requests_per_second):
            object.__setattr__(self, "max_concurrent", int(self.requests_per_second))

    @property
    def per_process_rate(self) -> int:
        """The rate one scanner process may use.

        The cap bounds how many processes run; dividing the ceiling across them
        keeps their sum at or below what the client authorised.
        """

        return max(1, int(self.requests_per_second) // max(1, int(self.max_concurrent)))


class LocalLimiter:
    """A limiter for one process.

    Correct only while this process is the only one running the engagement's
    jobs. That is the ``inline`` mode; in ``redis`` mode the shared limiter is
    used, and this class is the fallback when Redis cannot be reached (the
    worker is then alone anyway, because the queue it reads from is Redis).
    """

    def __init__(self, ceiling: RateCeiling) -> None:
        self.ceiling = ceiling
        self._condition = threading.Condition()
        self._capacity = float(max(1, ceiling.requests_per_second))
        self._tokens = self._capacity
        self._stamp = time.monotonic()
        self._running = 0

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self._stamp)
        self._stamp = now
        self._tokens = min(
            self._capacity, self._tokens + elapsed * self.ceiling.requests_per_second
        )

    def acquire(self, *, should_abort: Callable[[], bool] | None = None) -> None:
        while True:
            with self._condition:
                self._refill(time.monotonic())
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait = (1.0 - self._tokens) / self.ceiling.requests_per_second
            if should_abort is not None and should_abort():
                raise LimiterAborted("all scanning was cancelled while waiting for a rate slot")
            time.sleep(min(max(wait, 0.01), MAX_TOKEN_SLEEP_SECONDS))

    @contextmanager
    def slot(self, *, should_abort: Callable[[], bool] | None = None):
        deadline = time.monotonic() + self.ceiling.wait_timeout_seconds
        with self._condition:
            while self._running >= self.ceiling.max_concurrent:
                if should_abort is not None and should_abort():
                    raise LimiterAborted(
                        "all scanning was cancelled while waiting for a scanner slot"
                    )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise LimiterTimeout(
                        "timed out waiting for a scanner slot for this engagement"
                    )
                self._condition.wait(min(SLOT_POLL_SECONDS, remaining))
            self._running += 1
        try:
            yield
        finally:
            with self._condition:
                self._running -= 1
                self._condition.notify_all()


_TOKEN_BUCKET = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local capacity = tonumber(ARGV[3])
local want = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])
local state = redis.call('HMGET', key, 'stamp', 'tokens')
local stamp = tonumber(state[1])
local tokens = tonumber(state[2])
if stamp == nil then
  stamp = now
  tokens = capacity
end
local elapsed = math.max(0.0, now - stamp)
tokens = math.min(capacity, tokens + elapsed * rate)
local wait = 0.0
if tokens >= want then
  tokens = tokens - want
else
  -- Keep the tokens already refilled: a waiter must not reset the clock and
  -- throw away the refill the next waiter is about to count. Two waiters that
  -- did that starved each other forever.
  wait = (want - tokens) / rate
end
redis.call('HSET', key, 'stamp', now, 'tokens', tokens)
redis.call('EXPIRE', key, ttl)
return tostring(wait)
"""

_TAKE_SLOT = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local member = ARGV[3]
local lease = tonumber(ARGV[4])
redis.call('ZREMRANGEBYSCORE', key, '-inf', now)
if redis.call('ZCARD', key) >= limit then
  return 0
end
redis.call('ZADD', key, now + lease, member)
redis.call('EXPIRE', key, math.ceil(lease) + 60)
return 1
"""


class RedisLimiter:
    """The shared limiter: one token bucket and one slot set per engagement."""

    def __init__(self, client, ceiling: RateCeiling) -> None:
        self._client = client
        self.ceiling = ceiling
        self._bucket_key = f"starscan:rate:{ceiling.engagement_id}"
        self._slot_key = f"starscan:slots:{ceiling.engagement_id}"
        self._capacity = max(1, ceiling.requests_per_second)
        # The bucket has to outlive a busy engagement and needs no state after
        # that; a full bucket is what an expired one decays to anyway.
        self._bucket_ttl = max(60, self._capacity)
        # A slot expires only after a tool could no longer be running, so a
        # killed worker blocks its engagement for a while, not forever.
        self._lease_seconds = max(60.0, ceiling.wait_timeout_seconds + 60.0)

    def acquire(self, *, should_abort: Callable[[], bool] | None = None) -> None:
        while True:
            wait = float(
                self._client.eval(
                    _TOKEN_BUCKET,
                    1,
                    self._bucket_key,
                    time.time(),
                    self.ceiling.requests_per_second,
                    self._capacity,
                    1,
                    self._bucket_ttl,
                )
            )
            if wait <= 0.0:
                return
            if should_abort is not None and should_abort():
                raise LimiterAborted("all scanning was cancelled while waiting for a rate slot")
            time.sleep(min(wait, MAX_TOKEN_SLEEP_SECONDS))

    @contextmanager
    def slot(self, *, should_abort: Callable[[], bool] | None = None):
        member = f"{os.getpid()}:{uuid.uuid4()}"
        deadline = time.monotonic() + self.ceiling.wait_timeout_seconds
        while True:
            taken = int(
                self._client.eval(
                    _TAKE_SLOT,
                    1,
                    self._slot_key,
                    time.time(),
                    self.ceiling.max_concurrent,
                    member,
                    self._lease_seconds,
                )
            )
            if taken == 1:
                break
            if should_abort is not None and should_abort():
                raise LimiterAborted(
                    "all scanning was cancelled while waiting for a scanner slot"
                )
            if time.monotonic() >= deadline:
                raise LimiterTimeout(
                    "timed out waiting for a scanner slot for this engagement"
                )
            time.sleep(SLOT_POLL_SECONDS)
        try:
            yield
        finally:
            try:
                self._client.zrem(self._slot_key, member)
            except Exception:  # the lease expires; do not mask the scan's own error
                logger.warning(
                    "could not release the rate-limit slot for engagement %s",
                    self.ceiling.engagement_id,
                    exc_info=True,
                )


# Both limiters expose ``slot()`` and ``acquire()``; scanners need no more.
EngagementLimiter = LocalLimiter | RedisLimiter

_LIMITERS: dict[tuple[str, int, int], LocalLimiter] = {}
_LIMITERS_LOCK = threading.Lock()


def get_local_limiter(ceiling: RateCeiling) -> LocalLimiter:
    """One limiter per engagement per process, so inline jobs share a bucket."""

    key = (str(ceiling.engagement_id), ceiling.requests_per_second, ceiling.max_concurrent)
    with _LIMITERS_LOCK:
        limiter = _LIMITERS.get(key)
        if limiter is None:
            limiter = LocalLimiter(ceiling)
            _LIMITERS[key] = limiter
        return limiter


def reset_local_limiters() -> None:
    """Forget the process-local buckets. Tests use it; production never does."""

    with _LIMITERS_LOCK:
        _LIMITERS.clear()


def build_ceiling(
    engagement_id: uuid.UUID | str,
    requests_per_second: int,
    settings: Settings | None = None,
) -> RateCeiling:
    settings = settings or get_settings()
    # More processes than requests would break the promise however the rate is
    # divided, so the cap can never exceed the ceiling itself.
    concurrency = max(
        1,
        min(
            int(settings.max_concurrent_scans_per_engagement),
            max(1, int(requests_per_second)),
        ),
    )
    return RateCeiling(
        engagement_id=str(engagement_id),
        requests_per_second=max(1, int(requests_per_second)),
        max_concurrent=concurrency,
        wait_timeout_seconds=float(settings.scanner_timeout_seconds),
    )


def build_limiter(
    engagement_id: uuid.UUID | str,
    requests_per_second: int,
    settings: Settings | None = None,
) -> LocalLimiter | RedisLimiter:
    """Return the shared limiter, or the process-local one if Redis is absent."""

    global _warned_fallback

    settings = settings or get_settings()
    ceiling = build_ceiling(engagement_id, requests_per_second, settings)

    if settings.execution_mode != "redis":
        return get_local_limiter(ceiling)

    try:
        import redis

        client = redis.Redis.from_url(
            settings.redis_url, socket_connect_timeout=0.5, socket_timeout=1.0
        )
        client.ping()
    except Exception:
        if not _warned_fallback:
            _warned_fallback = True
            logger.warning(
                "Redis is unreachable: the rate ceiling is enforced for this "
                "process only. Run one worker, or fix REDIS_URL.",
                exc_info=True,
            )
        return get_local_limiter(ceiling)

    return RedisLimiter(client, ceiling)
