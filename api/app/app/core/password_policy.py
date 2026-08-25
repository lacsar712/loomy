"""Password strength policy, shared by every flow that accepts a new
password (self-service registration and password-reset confirmation).

Callers must go through validate_password() instead of inlining their
own length/regex checks, so the rules live in exactly one place. The
frontend mirrors this rule set in
apps/frontend/src/lib/passwordPolicy.ts -- keep the two in sync.
"""

import string

PASSWORD_MIN_LENGTH = 8

# ASCII punctuation, e.g. !@#$%^&* -- matches the examples in the policy.
_SPECIAL_CHARACTERS = frozenset(string.punctuation)


def validate_password(password: str) -> None:
    """Validate a candidate password against the password policy.

    A valid password must be at least PASSWORD_MIN_LENGTH characters long
    and contain at least one lowercase letter, one uppercase letter, and
    one special character (punctuation such as !@#$%^&*).

    Raises:
        ValueError: if any requirement is unmet. The message lists every
            unmet requirement so callers can return it directly to the
            client; it never references account state.
    """
    problems: list[str] = []
    if len(password) < PASSWORD_MIN_LENGTH:
        problems.append(f"be at least {PASSWORD_MIN_LENGTH} characters")
    if not any(ch.islower() for ch in password):
        problems.append("include a lowercase letter")
    if not any(ch.isupper() for ch in password):
        problems.append("include an uppercase letter")
    if not any(ch in _SPECIAL_CHARACTERS for ch in password):
        problems.append("include a special character (e.g. !@#$%^&*)")
    if problems:
        raise ValueError("Password must " + ", ".join(problems) + ".")
