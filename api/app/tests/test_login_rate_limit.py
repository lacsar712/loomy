from typing import Any

import pytest
from fastapi import HTTPException, Request

from app.core import login_rate_limit
from app.core.login_rate_limit import (
    LOGIN_MAX_ATTEMPTS,
    LOGIN_WINDOW_SECONDS,
    clear_login_failures,
    enforce_login_rate_limit,
    record_login_failure,
)


class FakeRedis:
    """Minimal in-memory Redis stand-in supporting the ops the login
    rate limiter uses: get, incr, expire, delete. TTL is stored but the
    clock doesn't advance, which is enough to assert that EXPIRE is only
    called once."""

    def __init__(self, fail: bool = False) -> None:
        self._fail = fail
        self._store: dict[str, str] = {}
        self._ttls: dict[str, int] = {}
        self.expire_calls: list[tuple[str, int]] = []

    def _maybe_fail(self) -> None:
        if self._fail:
            raise ConnectionError("redis unreachable")

    def get(self, key: str) -> str | None:
        self._maybe_fail()
        return self._store.get(key)

    def incr(self, key: str) -> int:
        self._maybe_fail()
        value = int(self._store.get(key, "0")) + 1
        self._store[key] = str(value)
        return value

    def expire(self, key: str, seconds: int) -> bool:
        self._maybe_fail()
        self.expire_calls.append((key, seconds))
        self._ttls[key] = seconds
        return True

    def delete(self, key: str) -> int:
        self._maybe_fail()
        existed = key in self._store
        self._store.pop(key, None)
        self._ttls.pop(key, None)
        return 1 if existed else 0


def _make_request() -> Request:
    # Build a minimal ASGI scope; get_client_ip only touches request.client.
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/auth/login",
            "headers": [],
            "client": ("12.0.0.1", 12345),
            "query_string": b"",
            "server": ("testserver", 80),
            "scheme": "http",
        }
    )


@pytest.fixture
def fake_redis(monkeypatch: Any) -> FakeRedis:
    fake = FakeRedis()
    monkeypatch.setattr(login_rate_limit, "get_redis", lambda: fake)
    return fake


def test_check_allows_when_no_failures(fake_redis: FakeRedis) -> None:
    enforce_login_rate_limit(_make_request())


def test_record_failure_increments_and_sets_ttl_only_once(
    fake_redis: FakeRedis,
) -> None:
    request = _make_request()
    for _ in range(5):
        record_login_failure(request)

    key = f"{login_rate_limit.LOGIN_RL_PREFIX}:12.0.0.1"
    assert fake_redis.get(key) == "5"
    # EXPIRE must be called exactly once -- on the first INCR -- so the
    # fixed window is not refreshed by later failures.
    assert fake_redis.expire_calls == [(key, LOGIN_WINDOW_SECONDS)]


def test_check_allows_up_to_the_limit(fake_redis: FakeRedis) -> None:
    request = _make_request()
    for _ in range(LOGIN_MAX_ATTEMPTS):
        record_login_failure(request)
    # The 11th *attempt* must be blocked before credentials are checked.
    with pytest.raises(HTTPException) as exc_info:
        enforce_login_rate_limit(request)
    assert exc_info.value.status_code == 429


def test_check_allows_when_under_limit(fake_redis: FakeRedis) -> None:
    request = _make_request()
    for _ in range(LOGIN_MAX_ATTEMPTS - 1):
        record_login_failure(request)
    enforce_login_rate_limit(request)


def test_clear_resets_counter(fake_redis: FakeRedis) -> None:
    request = _make_request()
    for _ in range(LOGIN_MAX_ATTEMPTS - 1):
        record_login_failure(request)

    clear_login_failures(request)

    # After a successful login clears the counter, the client is no
    # longer close to being locked out.
    enforce_login_rate_limit(request)
    key = f"{login_rate_limit.LOGIN_RL_PREFIX}:12.0.0.1"
    assert fake_redis.get(key) is None


def test_successful_logins_do_not_increment_counter(
    fake_redis: FakeRedis,
) -> None:
    request = _make_request()
    # No record_login_failure calls => a successful login path never
    # feeds the quota. The key must not exist at all.
    key = f"{login_rate_limit.LOGIN_RL_PREFIX}:12.0.0.1"
    assert fake_redis.get(key) is None
    enforce_login_rate_limit(request)


def test_redis_unavailable_fails_open(monkeypatch: Any) -> None:
    fake = FakeRedis(fail=True)
    monkeypatch.setattr(login_rate_limit, "get_redis", lambda: fake)

    request = _make_request()
    # None of these must raise, even though Redis is down.
    enforce_login_rate_limit(request)
    record_login_failure(request)
    clear_login_failures(request)
