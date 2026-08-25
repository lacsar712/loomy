import pytest

from app.core.password_policy import (
    MIN_PASSWORD_LENGTH,
    SPECIAL_CHARACTERS,
    validate_password,
)


def test_accepts_strong_password() -> None:
    # Exactly 8 chars with upper, lower, and a special character.
    validate_password("Abcdefg!")


def test_accepts_strong_password_with_all_special_characters() -> None:
    for ch in SPECIAL_CHARACTERS:
        validate_password(f"Abcdefg{ch}")


@pytest.mark.parametrize(
    "password",
    [
        "Abcdefg",  # 7 chars, too short
        "",  # empty
        "a" * (MIN_PASSWORD_LENGTH - 1),
    ],
)
def test_rejects_too_short(password: str) -> None:
    with pytest.raises(ValueError, match="at least 8 characters"):
        validate_password(password)


def test_rejects_missing_uppercase() -> None:
    with pytest.raises(ValueError, match="uppercase"):
        validate_password("abcdefg!")


def test_rejects_missing_lowercase() -> None:
    with pytest.raises(ValueError, match="lowercase"):
        validate_password("ABCDEFG!")


def test_rejects_missing_special_character() -> None:
    with pytest.raises(ValueError, match="special character"):
        validate_password("Abcdefgh")


def test_boundary_length_is_accepted() -> None:
    # Exactly the minimum length with all required classes.
    validate_password("Aa34567!")


def test_rejects_digits_only() -> None:
    with pytest.raises(ValueError):
        validate_password("12345678")


def test_rejects_password_with_only_length() -> None:
    # Length alone is never enough.
    with pytest.raises(ValueError):
        validate_password("abcdefgh")
