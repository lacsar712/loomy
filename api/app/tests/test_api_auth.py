from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core import login_rate_limit, token_store
from app.core.security import hash_password
from tests.conftest import make_user


class _FakeRedis:
    """In-memory Redis stub for the login rate-limit integration tests."""

    def __init__(self) -> None:
        self._store: dict[str, str] = {}

    def get(self, key: str) -> str | None:
        return self._store.get(key)

    def incr(self, key: str) -> int:
        value = int(self._store.get(key, "0")) + 1
        self._store[key] = str(value)
        return value

    def expire(self, key: str, seconds: int) -> bool:
        return True

    def delete(self, key: str) -> int:
        return 1 if self._store.pop(key, None) is not None else 0


def test_boards_list_requires_auth(client: TestClient) -> None:
    response = client.get("/api/boards?workspace_id=00000000-0000-0000-0000-000000000000")
    assert response.status_code == 401


def test_login_rejects_invalid_json(client: TestClient) -> None:
    response = client.post(
        "/api/auth/login",
        content="not json",
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 422


def test_login_locks_out_after_ten_failures(
    client: TestClient, db: Session, monkeypatch: Any
) -> None:
    fake = _FakeRedis()
    monkeypatch.setattr(login_rate_limit, "get_redis", lambda: fake)

    user = make_user(db, email="lockme@test.com", username="lockme")
    user.hashed_password = hash_password("CorrectHorse!1")
    db.add(user)
    db.commit()

    payload = {"email": "lockme@test.com", "password": "wrong-password!"}

    # The first 10 failed attempts each return 401 and are counted.
    for _ in range(10):
        response = client.post("/api/auth/login", json=payload)
        assert response.status_code == 401

    # The 11th attempt is rejected by the rate limiter before credentials
    # are even checked.
    response = client.post("/api/auth/login", json=payload)
    assert response.status_code == 429


def test_successful_login_resets_failure_counter(
    client: TestClient, db: Session, monkeypatch: Any
) -> None:
    fake = _FakeRedis()
    monkeypatch.setattr(login_rate_limit, "get_redis", lambda: fake)
    # The login flow issues a refresh token and stores its JTI in Redis;
    # that's unrelated to what this test asserts, so stub it out to keep
    # the test hermetic.
    monkeypatch.setattr(token_store, "store_refresh_jti", lambda *a, **k: None)

    user = make_user(db, email="resetme@test.com", username="resetme")
    user.hashed_password = hash_password("CorrectHorse!1")
    db.add(user)
    db.commit()

    # Rack up some failures, then authenticate successfully.
    for _ in range(9):
        client.post(
            "/api/auth/login",
            json={"email": "resetme@test.com", "password": "wrong-password!"},
        )
    ok = client.post(
        "/api/auth/login",
        json={"email": "resetme@test.com", "password": "CorrectHorse!1"},
    )
    assert ok.status_code == 200

    # The counter was cleared: another 10 fresh failures are allowed
    # rather than immediately 429-ing on the first one.
    for _ in range(10):
        bad = client.post(
            "/api/auth/login",
            json={"email": "resetme@test.com", "password": "wrong-password!"},
        )
        assert bad.status_code == 401
    locked = client.post(
        "/api/auth/login",
        json={"email": "resetme@test.com", "password": "wrong-password!"},
    )
    assert locked.status_code == 429


def test_successful_logins_never_trip_rate_limit(
    client: TestClient, db: Session, monkeypatch: Any
) -> None:
    fake = _FakeRedis()
    monkeypatch.setattr(login_rate_limit, "get_redis", lambda: fake)
    monkeypatch.setattr(token_store, "store_refresh_jti", lambda *a, **k: None)

    user = make_user(db, email="happy@test.com", username="happy")
    user.hashed_password = hash_password("CorrectHorse!1")
    db.add(user)
    db.commit()

    # Many successful logins (e.g. multiple devices / refreshes) must not
    # be counted as failures and must never produce a 429.
    for _ in range(20):
        response = client.post(
            "/api/auth/login",
            json={"email": "happy@test.com", "password": "CorrectHorse!1"},
        )
        assert response.status_code == 200

    key = f"{login_rate_limit.LOGIN_RL_PREFIX}:testclient"
    assert fake.get(key) is None


@pytest.mark.parametrize(
    "password",
    [
        "short",
        "alllowercase1!",
        "ALLUPPERCASE1!",
        "NoSpecialChar1",
    ],
)
def test_password_reset_confirm_rejects_weak_password(
    client: TestClient, password: str
) -> None:
    # Validation runs before the token is consumed, so a bogus token is
    # irrelevant and the response cannot be used to enumerate tokens.
    response = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": "bogus-token", "new_password": password},
    )
    assert response.status_code == 400
