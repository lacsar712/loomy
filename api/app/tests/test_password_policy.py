"""Unit tests for the central password strength policy.

These pin the exact rule (>= 8 chars, plus an uppercase, a lowercase, and a
special character) so registration and password reset can't silently drift
apart -- both call into this module.
"""

import pytest

from app.core.password_policy import (
    PASSWORD_REQUIREMENTS_MESSAGE,
    PasswordPolicyError,
    is_password_valid,
    validate_password,
)


@pytest.mark.parametrize(
    "password",
    [
        "Abcdef1!",       # 8 chars, upper + lower + special
        "StrongP@ss",     # longer, has @
        "aB!aaaaa",        # exactly 8, minimal of each required class
        "Zx#zx#zx",        # special #, upper, lower
    ],
)
def test_accepts_strong_passwords(password: str) -> None:
    assert is_password_valid(password) is True
    # validate_password returns None (does not raise) for a strong password.
    assert validate_password(password) is None


@pytest.mark.parametrize(
    "password",
    [
        "Abc1!",           # too short (< 8)
        "abcdefg!",        # no uppercase
        "ABCDEFG!",        # no lowercase
        "Abcdefgh",        # no special character
        "abcdefgh",        # only lowercase
        "",                # empty
    ],
)
def test_rejects_weak_passwords(password: str) -> None:
    assert is_password_valid(password) is False
    with pytest.raises(PasswordPolicyError) as exc_info:
        validate_password(password)
    assert str(exc_info.value) == PASSWORD_REQUIREMENTS_MESSAGE


def test_policy_error_is_a_value_error() -> None:
    """Router handlers already map ValueError -> 400, so the policy error
    must remain a ValueError subclass for that translation to work."""
    assert issubclass(PasswordPolicyError, ValueError)


def test_message_does_not_leak_user_existence() -> None:
    """The rejection message describes the rule only -- it must never hint
    at whether an account already exists."""
    lowered = PASSWORD_REQUIREMENTS_MESSAGE.lower()
    assert "exist" not in lowered
    assert "already" not in lowered
    assert "registered" not in lowered
