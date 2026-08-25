"""Fixed-window rate limit on *failed* login attempts, keyed by client IP.

Only failures are counted: a successful login never touches the counter,
so legitimate users signing in from several devices (or refreshing) can
never lock themselves out. The window is fixed -- its TTL is set with
the NX flag when the key is first created, so subsequent failures can
never extend it.
"""

import logging

from fastapi import HTTPException, Request, status

from app.core.client_ip import get_client_ip
from app.core.redis import get_redis

logger = logging.getLogger(__name__)

LOGIN_MAX_ATTEMPTS = 10
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_RL_PREFIX = "login_rl"


def _key(ip: str) -> str:
    return f"{LOGIN_RL_PREFIX}:{ip}"


def enforce_login_rate_limit(request: Request) -> None:
    """FastAPI dependency run before each login attempt.

    Read-only check: raises 429 when the caller's IP has already reached
    LOGIN_MAX_ATTEMPTS failures inside the current fixed window. Never
    increments the counter, so successful logins are not rate-limited.
    Fails open when Redis is unavailable.
    """
    ip = get_client_ip(request)
    try:
        redis = get_redis()
        raw = redis.get(_key(ip))
    except Exception as exc:
        logger.warning("Login rate limit skipped (Redis unavailable): %s", exc)
        return

    try:
        count = int(raw) if raw is not None else 0
    except (TypeError, ValueError):
        count = 0

    if count >= LOGIN_MAX_ATTEMPTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Too many login attempts. Try again in "
                f"{LOGIN_WINDOW_SECONDS // 60} minutes."
            ),
        )


def record_login_failure(request: Request) -> None:
    """Count one failed login attempt for the caller's IP.

    The window TTL is applied with the NX flag: it is set only when the
    counter key is first created and is never refreshed by later
    failures, giving a true fixed 15-minute window. Fail-open on Redis
    errors -- a failed increment must not turn into a login outage.
    """
    ip = get_client_ip(request)
    key = _key(ip)
    try:
        redis = get_redis()
        pipe = redis.pipeline()
        pipe.incr(key)
        pipe.expire(key, LOGIN_WINDOW_SECONDS, nx=True)
        pipe.execute()
    except Exception as exc:
        logger.warning("Login failure count skipped (Redis unavailable): %s", exc)
