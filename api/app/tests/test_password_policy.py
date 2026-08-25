"""Tests for the shared password policy and its enforcement on the
registration (POST /api/users) and password-reset confirm
(POST /api/auth/password-reset/confirm) endpoints."""

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.password_policy import (
    MIN_PASSWORD_LENGTH,
    PASSWORD_POLICY_MESSAGE,
    get_password_policy_errors,
    validate_password,
)
from app.modules.users.repository import get_by_email


def test_valid_password_passes() -> None:
    assert get_password_policy_errors("Str0ng!Pass") == []
    validate_password("Str0ng!Pass")  # must not raise


def test_rejects_too_short() -> None:
    errors = get_password_policy_errors("Aa!bcd")
    assert any("characters" in e for e in errors)
    with pytest.raises(ValueError):
        validate_password("Aa!bcd")


def test_minimum_length_boundary() -> None:
    short = "Aa!bcde"
    assert len(short) == MIN_PASSWORD_LENGTH - 1
    assert get_password_policy_errors(short) != []
    exact = "Aa!bcdef"
    assert len(exact) == MIN_PASSWORD_LENGTH
    assert get_password_policy_errors(exact) == []


def test_rejects_missing_uppercase() -> None:
    assert get_password_policy_errors("password!23") != []


def test_rejects_missing_lowercase() -> None:
    assert get_password_policy_errors("PASSWORD!23") != []


def test_rejects_missing_special_char() -> None:
    # Digits are not special characters.
    assert get_password_policy_errors("Password123") != []


def test_accepts_various_special_chars() -> None:
    for special in "!@#$%^&*":
        assert get_password_policy_errors(f"Passw0rd{special}") == []


def _register_payload(password: str) -> dict[str, str]:
    unique = uuid.uuid4().hex[:8]
    return {
        "email": f"policy-{unique}@test.com",
        "username": f"policy{unique}",
        "password": password,
        "first_name": "Policy",
        "last_name": "Test",
    }


def test_register_rejects_weak_password_with_400(
    client: TestClient, db: Session
) -> None:
    payload = _register_payload("password")  # no uppercase, no special
    response = client.post("/api/users", json=payload)

    assert response.status_code == 400
    assert response.json()["detail"] == PASSWORD_POLICY_MESSAGE
    # The weak password must never reach the database.
    assert get_by_email(db, payload["email"]) is None


def test_register_accepts_strong_password(client: TestClient, db: Session) -> None:
    payload = _register_payload("Str0ng!Pass")
    response = client.post("/api/users", json=payload)

    assert response.status_code == 201
    assert get_by_email(db, payload["email"]) is not None


def test_register_weak_password_error_does_not_leak_existence(
    client: TestClient, db: Session
) -> None:
    """With an already-registered email, a weak password must produce the
    same policy 400 as for a fresh email -- never 'email taken'."""
    payload = _register_payload("Str0ng!Pass")
    assert client.post("/api/users", json=payload).status_code == 201

    weak = dict(payload, password="weak")
    response = client.post("/api/users", json=weak)

    assert response.status_code == 400
    assert response.json()["detail"] == PASSWORD_POLICY_MESSAGE


def test_password_reset_confirm_rejects_weak_password(client: TestClient) -> None:
    response = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": "irrelevant", "new_password": "alllowercase1"},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == PASSWORD_POLICY_MESSAGE


def test_password_reset_confirm_strong_password_reaches_token_check(
    client: TestClient,
) -> None:
    """A policy-compliant password passes validation, so the failure mode
    is the (made-up) token -- proving the 400 above came from the policy
    check, not the token lookup."""
    response = client.post(
        "/api/auth/password-reset/confirm",
        json={"token": "no-such-token", "new_password": "Str0ng!Pass"},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid or expired reset token."
