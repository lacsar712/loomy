"""Tests for login rate limiting.

The rule: only *failed* logins count, at most LOGIN_MAX_ATTEMPTS per IP in a
*fixed* 15-minute window. The window's TTL is set once, when the counter is
first created, and never refreshed -- so a successful login is never counted
and an attacker can't keep the window alive by pacing requests.
"""

from typing import Any, cast

import pytest
from fastapi import HTTPException, Request

from app.core import login_rate_limit
from app.core.login_rate_limit import (
    LOGIN_MAX_ATTEMPTS,
    LOGIN_WINDOW_SECONDS,
    enforce_login_rate_limit,
    register_failed_login,
)


class FakeRedis:
    """Minimal in-memory stand-in that records how often EXPIRE is called
    per key, so tests can assert the TTL is set exactly once."""

    def __init__(self) -> None:
        self.values: dict[str, int] = {}
        self.ttls: dict[str, int] = {}
        self.expire_calls: dict[str, int] = {}

    def get(self, key: str) -> str | None:
        if key not in self.values:
            return None
        return str(self.values[key])

    def incr(self, key: str) -> int:
        self.values[key] = self.values.get(key, 0) + 1
        return self.values[key]

    def expire(self, key: str, seconds: int) -> bool:
        self.ttls[key] = seconds
        self.expire_calls[key] = self.expire_calls.get(key, 0) + 1
        return True


class FakeClient:
    def __init__(self, host: str) -> None:
        self.host = host


class FakeRequest:
    def __init__(self, peer: str) -> None:
        self.client = FakeClient(peer)
        self.headers: dict[str, str] = {}


def _req(peer: str = "203.0.113.5") -> Request:
    return cast(Request, FakeRequest(peer))


@pytest.fixture
def fake_redis(monkeypatch: Any) -> FakeRedis:
    redis = FakeRedis()
    monkeypatch.setattr(login_rate_limit, "get_redis", lambda: redis)
    return redis


def test_precheck_does_not_count_or_expire(fake_redis: FakeRedis) -> None:
    """enforce_login_rate_limit is read-only: repeated calls (e.g. a burst of
    successful logins) must never increment the counter or set a TTL."""
    for _ in range(50):
        enforce_login_rate_limit(_req())
    assert fake_redis.values == {}
    assert fake_redis.expire_calls == {}


def test_ttl_set_once_on_first_failure_only(fake_redis: FakeRedis) -> None:
    key = f"{login_rate_limit.LOGIN_RL_PREFIX}:203.0.113.5"
    for _ in range(LOGIN_MAX_ATTEMPTS):
        register_failed_login(_req())
    # Counter reflects every failure...
    assert fake_redis.values[key] == LOGIN_MAX_ATTEMPTS
    # ...but the window was anchored exactly once, at the first failure.
    assert fake_redis.expire_calls[key] == 1
    assert fake_redis.ttls[key] == LOGIN_WINDOW_SECONDS


def test_blocks_after_max_failures(fake_redis: FakeRedis) -> None:
    # The first LOGIN_MAX_ATTEMPTS failures are allowed to be attempted
    # (checked before each recorded failure), then the next check blocks.
    for _ in range(LOGIN_MAX_ATTEMPTS):
        enforce_login_rate_limit(_req())  # under the limit -> no raise
        register_failed_login(_req())
    with pytest.raises(HTTPException) as exc_info:
        enforce_login_rate_limit(_req())
    assert exc_info.value.status_code == 429


def test_successful_logins_never_trip_the_limit(fake_redis: FakeRedis) -> None:
    """Only register_failed_login counts; calling the pre-check many times
    (as every successful login does) must stay well under the limit."""
    for _ in range(LOGIN_MAX_ATTEMPTS * 5):
        enforce_login_rate_limit(_req())  # never raises, never counts


def test_separate_ips_are_counted_independently(fake_redis: FakeRedis) -> None:
    for _ in range(LOGIN_MAX_ATTEMPTS):
        register_failed_login(_req("203.0.113.5"))
    # A different IP starts fresh and is not blocked.
    enforce_login_rate_limit(_req("198.51.100.9"))


def test_fails_open_when_redis_unavailable(monkeypatch: Any) -> None:
    def _boom() -> Any:
        raise RuntimeError("redis down")

    monkeypatch.setattr(login_rate_limit, "get_redis", _boom)
    # Neither path should raise when Redis is unavailable.
    enforce_login_rate_limit(_req())
    register_failed_login(_req())
