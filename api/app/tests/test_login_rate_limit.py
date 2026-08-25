"""Tests for the login rate limiter: only failed logins are counted, and
the 15-minute window is fixed -- its TTL is set once (EXPIRE NX) when the
counter key is first created and never refreshed by later attempts."""

from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.core import login_rate_limit


class FakePipeline:
    def __init__(self, redis: "FakeRedis") -> None:
        self._redis = redis
        self._ops: list[tuple[str, tuple[Any, ...]]] = []

    def incr(self, key: str) -> "FakePipeline":
        self._ops.append(("incr", (key,)))
        return self

    def expire(self, key: str, seconds: int, nx: bool = False) -> "FakePipeline":
        self._ops.append(("expire", (key, seconds, nx)))
        return self

    def execute(self) -> list[Any]:
        return [getattr(self._redis, f"_do_{op}")(*args) for op, args in self._ops]


class FakeRedis:
    """Minimal in-memory Redis honoring EXPIRE's NX flag."""

    def __init__(self, fail: bool = False) -> None:
        self._store: dict[str, str] = {}
        self._ttl: dict[str, int] = {}
        self._fail = fail

    def get(self, key: str) -> str | None:
        if self._fail:
            raise ConnectionError("redis unreachable")
        return self._store.get(key)

    def pipeline(self) -> FakePipeline:
        if self._fail:
            raise ConnectionError("redis unreachable")
        return FakePipeline(self)

    def _do_incr(self, key: str) -> int:
        count = int(self._store.get(key, "0")) + 1
        self._store[key] = str(count)
        return count

    def _do_expire(self, key: str, seconds: int, nx: bool) -> bool:
        if nx and key in self._ttl:
            return False  # NX: keep the existing TTL untouched
        self._ttl[key] = seconds
        return True


def _request(client_ip: str = "203.0.113.7") -> Any:
    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/auth/login",
        "headers": [],
        "client": (client_ip, 12345),
    }
    return Request(scope)


def _patch_redis(monkeypatch: Any, fake: FakeRedis) -> None:
    monkeypatch.setattr(login_rate_limit, "get_redis", lambda: fake)


def test_enforce_does_not_count_requests(monkeypatch: Any) -> None:
    """The pre-login check is read-only: successful logins must never be
    counted, so frequent legitimate sign-ins can't trip the limit."""
    fake = FakeRedis()
    _patch_redis(monkeypatch, fake)

    for _ in range(login_rate_limit.LOGIN_MAX_ATTEMPTS * 3):
        login_rate_limit.enforce_login_rate_limit(_request())

    assert fake._store == {}


def test_failures_increment_and_set_window_once(monkeypatch: Any) -> None:
    fake = FakeRedis()
    _patch_redis(monkeypatch, fake)
    request = _request()
    key = f"{login_rate_limit.LOGIN_RL_PREFIX}:203.0.113.7"

    login_rate_limit.record_login_failure(request)
    login_rate_limit.record_login_failure(request)
    login_rate_limit.record_login_failure(request)

    assert fake._store[key] == "3"
    # The TTL is the fixed window set at first failure, never refreshed.
    assert fake._ttl[key] == login_rate_limit.LOGIN_WINDOW_SECONDS


def test_window_ttl_is_never_refreshed(monkeypatch: Any) -> None:
    """Regression test for the old unconditional-EXPIRE bug: even if the
    original TTL has partly elapsed, later failures must not extend it."""
    fake = FakeRedis()
    _patch_redis(monkeypatch, fake)
    request = _request()
    key = f"{login_rate_limit.LOGIN_RL_PREFIX}:203.0.113.7"

    login_rate_limit.record_login_failure(request)
    fake._ttl[key] = 42  # window almost over
    login_rate_limit.record_login_failure(request)

    assert fake._ttl[key] == 42


def test_allows_up_to_max_failures_then_blocks(monkeypatch: Any) -> None:
    fake = FakeRedis()
    _patch_redis(monkeypatch, fake)
    request = _request()

    for _ in range(login_rate_limit.LOGIN_MAX_ATTEMPTS):
        login_rate_limit.enforce_login_rate_limit(request)
        login_rate_limit.record_login_failure(request)

    with pytest.raises(HTTPException) as exc_info:
        login_rate_limit.enforce_login_rate_limit(request)
    assert exc_info.value.status_code == 429


def test_counter_is_scoped_per_ip(monkeypatch: Any) -> None:
    fake = FakeRedis()
    _patch_redis(monkeypatch, fake)

    for _ in range(login_rate_limit.LOGIN_MAX_ATTEMPTS):
        login_rate_limit.record_login_failure(_request("203.0.113.7"))

    # A different IP is unaffected.
    login_rate_limit.enforce_login_rate_limit(_request("198.51.100.9"))
    with pytest.raises(HTTPException):
        login_rate_limit.enforce_login_rate_limit(_request("203.0.113.7"))


def test_fails_open_when_redis_is_down(monkeypatch: Any) -> None:
    fake = FakeRedis(fail=True)
    _patch_redis(monkeypatch, fake)

    login_rate_limit.enforce_login_rate_limit(_request())  # must not raise
    login_rate_limit.record_login_failure(_request())  # must not raise


def test_login_endpoint_returns_429_after_ten_failures(
    client: TestClient, monkeypatch: Any
) -> None:
    """End-to-end through POST /api/auth/login: failed logins (unknown
    email) keep returning 401 until the fixed window's 10th failure; the
    11th attempt is rejected with 429 before any credential check."""
    fake = FakeRedis()
    _patch_redis(monkeypatch, fake)
    body = {"email": "nobody@test.com", "password": "whatever"}

    for _ in range(login_rate_limit.LOGIN_MAX_ATTEMPTS):
        response = client.post("/api/auth/login", json=body)
        assert response.status_code == 401

    response = client.post("/api/auth/login", json=body)
    assert response.status_code == 429
