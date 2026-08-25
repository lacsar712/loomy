"""Password policy unit tests. Every flow that accepts a new password
must delegate to validate_password() -- these pin the shared rule set:
at least 8 characters with uppercase, lowercase, and a special character.
"""

import pytest

from app.core.password_policy import validate_password


@pytest.mark.parametrize(
    "password",
    [
        "Abcdefg!",  # 8 chars, upper + lower + special
        "Str0ng!Password",
        "Password123#",
        "xY!abcdef",
    ],
)
def test_accepts_compliant_passwords(password: str) -> None:
    validate_password(password)  # must not raise


@pytest.mark.parametrize(
    "password",
    [
        "",
        "Ab!123",  # too short
        "abcdefg!",  # no uppercase
        "ABCDEFG!",  # no lowercase
        "Abcdefg1",  # no special character
        "password1!",  # no uppercase
        "        ",  # spaces are not letters or special characters
    ],
)
def test_rejects_non_compliant_passwords(password: str) -> None:
    with pytest.raises(ValueError):
        validate_password(password)


def test_error_message_lists_every_unmet_requirement() -> None:
    with pytest.raises(ValueError) as exc:
        validate_password("abc")
    message = str(exc.value)
    assert "8 characters" in message
    assert "uppercase letter" in message
    assert "special character" in message
    # The lowercase requirement IS met by "abc" and must not be listed.
    assert "lowercase letter" not in message


def test_error_message_never_mentions_account_state() -> None:
    with pytest.raises(ValueError) as exc:
        validate_password("short")
    message = str(exc.value).lower()
    assert "email" not in message
    assert "user" not in message
    assert "exist" not in message
