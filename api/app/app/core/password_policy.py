"""Single source of truth for the password strength policy.

Both registration (POST /api/users) and password-reset confirm validate
new passwords through this module -- routers and services call
validate_password() instead of open-coding their own checks. The
frontend mirrors the same rule semantics for its inline hints
(apps/frontend/src/lib/passwordPolicy.ts); keep the two in sync.
"""

import re

MIN_PASSWORD_LENGTH = 8

PASSWORD_POLICY_MESSAGE = (
    "Password must be at least 8 characters and include an uppercase "
    "letter, a lowercase letter, and a special character (e.g. !@#$%^&*)."
)

_UPPERCASE_RE = re.compile(r"[A-Z]")
_LOWERCASE_RE = re.compile(r"[a-z]")
# Anything that is neither an ASCII letter nor a digit counts as a
# special character. Digits alone therefore do NOT satisfy the rule.
_SPECIAL_RE = re.compile(r"[^A-Za-z0-9]")


def get_password_policy_errors(password: str) -> list[str]:
    """Return one human-readable entry per unmet rule.

    An empty list means the password complies with the policy.
    """
    errors: list[str] = []
    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"at least {MIN_PASSWORD_LENGTH} characters")
    if not _UPPERCASE_RE.search(password):
        errors.append("an uppercase letter")
    if not _LOWERCASE_RE.search(password):
        errors.append("a lowercase letter")
    if not _SPECIAL_RE.search(password):
        errors.append("a special character (e.g. !@#$%^&*)")
    return errors


def validate_password(password: str) -> None:
    """Raise ValueError unless the password satisfies the policy.

    The message only ever describes the policy itself, so a 400 response
    built from it reveals nothing about whether an account exists.
    """
    if get_password_policy_errors(password):
        raise ValueError(PASSWORD_POLICY_MESSAGE)
