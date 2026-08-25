"""Site-wide password strength policy.

This module is the single source of truth for what makes an acceptable
password. The registration flow and the password-reset flow both call
:func:`validate_password` so the rules can't drift between entry points,
and routers/services never inline their own regexes or length checks.

The frontend mirrors these same semantics in
``apps/frontend/src/lib/passwordPolicy.ts``; change both together.
"""

import string

MIN_PASSWORD_LENGTH = 8

SPECIAL_CHARACTERS = frozenset(string.punctuation)


def validate_password(password: str) -> None:
    """Validate a plaintext password against the strength policy.

    A password is accepted only when it satisfies *all* of:

    * at least ``MIN_PASSWORD_LENGTH`` characters,
    * at least one uppercase letter,
    * at least one lowercase letter,
    * at least one special character (one of ``string.punctuation``).

    Args:
        password: The plaintext password to check.

    Raises:
        ValueError: With a human-readable message describing the first
            unsatisfied requirement. The message is safe to show to end
            users and does not reveal whether an account exists.
    """
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
        )
    if not any(ch.isupper() for ch in password):
        raise ValueError("Password must contain at least one uppercase letter.")
    if not any(ch.islower() for ch in password):
        raise ValueError("Password must contain at least one lowercase letter.")
    if not any(ch in SPECIAL_CHARACTERS for ch in password):
        raise ValueError("Password must contain at least one special character.")
