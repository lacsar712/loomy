"""Central password strength policy.

This is the single source of truth for what counts as an acceptable
password. Both registration (``users`` service) and password reset
(``auth`` router) call :func:`validate_password` so the rule can never
drift between the two flows. The frontend mirror lives in
``apps/frontend/src/lib/passwordPolicy.ts`` and must stay in sync with the
constants defined here.
"""

import string

MIN_PASSWORD_LENGTH = 8

# The set of characters that count as "special". We deliberately reuse the
# standard library's punctuation set (e.g. ! @ # $ % ^ & *) rather than a
# hand-rolled regex so the rule is unambiguous and easy to mirror.
SPECIAL_CHARACTERS = string.punctuation

# Generic, existence-agnostic message. It describes the rule only and never
# reveals whether an email/username already exists, so it is safe to return
# verbatim from both the registration and reset endpoints.
PASSWORD_REQUIREMENTS_MESSAGE = (
    "Password must be at least 8 characters and include an uppercase "
    "letter, a lowercase letter, and a special character."
)


class PasswordPolicyError(ValueError):
    """Raised when a password does not satisfy the strength policy.

    Subclasses :class:`ValueError` so existing router handlers that already
    translate ``ValueError`` into a 400 response pick it up unchanged.
    """


def is_password_valid(password: str) -> bool:
    """Return ``True`` when ``password`` satisfies the strength policy.

    A valid password is at least :data:`MIN_PASSWORD_LENGTH` characters long
    and contains at least one uppercase letter, one lowercase letter, and one
    special character (a member of :data:`SPECIAL_CHARACTERS`). No digit is
    required. This is a pure predicate with no side effects, suitable for
    reuse wherever a boolean answer is enough.
    """
    if len(password) < MIN_PASSWORD_LENGTH:
        return False
    if not any(c.isupper() for c in password):
        return False
    if not any(c.islower() for c in password):
        return False
    if not any(c in SPECIAL_CHARACTERS for c in password):
        return False
    return True


def validate_password(password: str) -> None:
    """Validate ``password`` against the strength policy.

    Returns ``None`` when the password is acceptable and raises
    :class:`PasswordPolicyError` (with the generic, existence-agnostic
    :data:`PASSWORD_REQUIREMENTS_MESSAGE`) otherwise, so callers can reject a
    weak password before it is ever hashed and written to the database.
    """
    if not is_password_valid(password):
        raise PasswordPolicyError(PASSWORD_REQUIREMENTS_MESSAGE)
