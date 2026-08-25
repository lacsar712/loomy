"""Login rate limiter unit tests.

The limiter counts *failed* logins only, per client IP, in a fixed
15-minute window of at most 10 failures: the window TTL is pinned to the
key's first creation and later failures must not refresh it. Both the
check and the recording fail open when Redis is unavailable.
"""

from typing import ClassVar

import pytest
from fastapi import HTTPException

from app.core.login_rate_limit import (
    LOGIN_MAX_FAILURES,
    LOGIN_WINDOW_SECONDS,
    enforce_login_rate_limit,
    record_failed_login,
)
from tests.conftest import FakeLoginRedis


class _FakeClient:
    host = "203.0.113.42"


class _FakeRequest:
    """Minimal Request stand-in: get_client_ip() only touches
    request.client.host and the X-Forwarded-For header."""

    client: ClassVar[_FakeClient] = _FakeClient()
    headers: ClassVar[dict[str, str]] = {}


_KEY = f"login_rl:{_FakeClient.host}"


def test_enforce_allows_when_no_failures_recorded(
    fake_login_redis: FakeLoginRedis,
) -> None:
    enforce_login_rate_limit(_FakeRequest())  # must not raise


def test_attempts_up_to_the_limit_are_allowed(fake_login_redis: FakeLoginRedis) -> None:
    for _ in range(LOGIN_MAX_FAILURES - 1):
        record_failed_login(_FakeRequest())
    # The 10th failed attempt is still allowed; the limiter blocks only
    # once 10 failures have already been recorded.
    enforce_login_rate_limit(_FakeRequest())


def test_request_after_max_failures_is_rejected_429(
    fake_login_redis: FakeLoginRedis,
) -> None:
    for _ in range(LOGIN_MAX_FAILURES):
        record_failed_login(_FakeRequest())
    with pytest.raises(HTTPException) as exc:
        enforce_login_rate_limit(_FakeRequest())
    assert exc.value.status_code == 429


def test_window_ttl_is_set_once_and_never_refreshed(
    fake_login_redis: FakeLoginRedis,
) -> None:
    for _ in range(5):
        record_failed_login(_FakeRequest())
    # Fixed window: EXPIRE runs only for the key's first creation. A
    # sliding window would have re-issued the TTL on every failure.
    assert fake_login_redis.expire_calls == [(_KEY, LOGIN_WINDOW_SECONDS)]
    assert fake_login_redis.ttls[_KEY] == LOGIN_WINDOW_SECONDS
    assert fake_login_redis.counters[_KEY] == 5


def test_fixed_window_restarts_after_the_key_expires(
    fake_login_redis: FakeLoginRedis,
) -> None:
    for _ in range(LOGIN_MAX_FAILURES):
        record_failed_login(_FakeRequest())
    with pytest.raises(HTTPException):
        enforce_login_rate_limit(_FakeRequest())

    # Simulate the fixed window elapsing: Redis drops the key, and the
    # counter must start from zero again (a sliding window with refreshed
    # TTLs would never reach this state for spaced-out requests).
    fake_login_redis.delete(_KEY)

    enforce_login_rate_limit(_FakeRequest())  # no longer blocked
    record_failed_login(_FakeRequest())  # first failure of the new window
    assert fake_login_redis.counters[_KEY] == 1
    # Exactly one TTL per window start.
    assert len(fake_login_redis.expire_calls) == 2
    assert fake_login_redis.ttls[_KEY] == LOGIN_WINDOW_SECONDS


def test_limiter_fails_open_when_redis_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeLoginRedis(fail=True)
    monkeypatch.setattr(
        "app.core.login_rate_limit.get_redis", lambda: fake
    )
    enforce_login_rate_limit(_FakeRequest())  # must not raise 429
    record_failed_login(_FakeRequest())  # must not raise either
