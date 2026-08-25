import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.security import hash_password
from tests.conftest import FakeLoginRedis, make_user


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


def test_login_locks_after_ten_failed_attempts(
    client: TestClient, fake_login_redis: FakeLoginRedis
) -> None:
    payload = {"email": "nobody@example.com", "password": "WrongPassword1!"}
    for _ in range(10):
        response = client.post("/api/auth/login", json=payload)
        assert response.status_code == 401

    # The 11th request in the same fixed window is blocked with 429
    # before credentials are even checked.
    response = client.post("/api/auth/login", json=payload)
    assert response.status_code == 429


def test_successful_logins_never_trip_the_limiter(
    client: TestClient, db: Session, fake_login_redis: FakeLoginRedis
) -> None:
    """Regression test for the 'multi-device sign-in locks you out' bug:
    only failed logins feed the counter, so a burst of successful logins
    must not produce a 429."""
    unique = uuid.uuid4().hex[:8]
    password = "CorrectHorse9!"
    user = make_user(db, email=f"ok-{unique}@test.com", username=f"ok{unique}")
    user.hashed_password = hash_password(password)
    db.add(user)
    db.flush()

    payload = {"email": user.email, "password": password}
    for _ in range(12):
        response = client.post("/api/auth/login", json=payload)
        assert response.status_code == 200

    # No failure bucket must exist for this IP.
    assert fake_login_redis.counters == {}


@pytest.mark.parametrize(
    "password",
    [
        "Ab!123",  # too short
        "abcdefg!",  # no uppercase
        "ABCDEFG!",  # no lowercase
        "Abcdefg1",  # no special character
    ],
)
def test_password_reset_confirm_rejects_weak_password_with_400(
    client: TestClient, password: str
) -> None:
    response = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": "does-not-matter", "new_password": password},
    )
    assert response.status_code == 400
    assert "Password must" in response.json()["detail"]


def test_password_reset_confirm_weak_password_error_does_not_leak_token_state(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": "totally-bogus-token", "new_password": "weakpw"},
    )
    assert response.status_code == 400
    detail = response.json()["detail"].lower()
    # The response describes password rules only -- never whether the
    # token (or account) exists.
    assert "token" not in detail
    assert "invalid" not in detail
    assert "expired" not in detail


def test_password_reset_confirm_strong_password_reaches_token_check(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": "totally-bogus-token", "new_password": "Str0ng!Password"},
    )
    # Compliant password passes validation; the unknown token is then
    # rejected with the existing generic message.
    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid or expired reset token."
