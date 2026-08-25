import logging

from fastapi import HTTPException, Request, status

from app.core.client_ip import get_client_ip
from app.core.redis import get_redis

logger = logging.getLogger(__name__)

LOGIN_MAX_ATTEMPTS = 10
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_RL_PREFIX = "login_rl"


def _key_for(request: Request) -> str:
    ip = get_client_ip(request)
    return f"{LOGIN_RL_PREFIX}:{ip}"


def enforce_login_rate_limit(request: Request) -> None:
    """Gate a login attempt on the number of recent *failed* logins.

    This runs as a dependency before the login handler. It only reads the
    counter for the client IP; it never increments it. The counter is
    incremented by :func:`record_login_failure` after a failed credential
    check and cleared by :func:`clear_login_failures` after a successful
    one, so successful logins never feed the quota.

    The counter uses a fixed window: the TTL is set once, when the key is
    first created after a failure, and is never refreshed. A client can
    make at most ``LOGIN_MAX_ATTEMPTS`` failed attempts within that window.

    Redis failures fail open: if we can't talk to Redis we allow the
    request rather than locking every user out.
    """
    key = _key_for(request)
    try:
        raw = get_redis().get(key)
    except Exception as exc:
        logger.warning("Login rate limit check skipped (Redis unavailable): %s", exc)
        return

    if raw is None:
        return
    try:
        count = int(raw)
    except (TypeError, ValueError):
        return
    if count >= LOGIN_MAX_ATTEMPTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Too many login attempts. Try again in "
                f"{LOGIN_WINDOW_SECONDS // 60} minutes."
            ),
        )


def record_login_failure(request: Request) -> None:
    """Record one failed login attempt for the client IP.

    The counter is incremented and its TTL is set to
    ``LOGIN_WINDOW_SECONDS`` only on the first failure within a window
    (i.e. when ``INCR`` returns 1). Subsequent failures in the same window
    do not refresh the TTL, preserving a fixed 15-minute window that
    started at the first failure.
    """
    key = _key_for(request)
    try:
        redis = get_redis()
        count = redis.incr(key)
        if count == 1:
            redis.expire(key, LOGIN_WINDOW_SECONDS)
    except Exception as exc:
        logger.warning("Failed to record login failure (Redis unavailable): %s", exc)


def clear_login_failures(request: Request) -> None:
    """Clear the failed-login counter for the client IP.

    Called after a successful login so that a user who authenticates
    correctly doesn't carry previous failures into their next session.
    """
    key = _key_for(request)
    try:
        get_redis().delete(key)
    except Exception as exc:
        logger.warning("Failed to clear login failures (Redis unavailable): %s", exc)
