import logging

from fastapi import HTTPException, Request, status

from app.core.client_ip import get_client_ip
from app.core.redis import get_redis

logger = logging.getLogger(__name__)

LOGIN_MAX_ATTEMPTS = 10
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_RL_PREFIX = "login_rl"


def _key_for(request: Request) -> str:
    """Build the per-IP Redis key used to count failed login attempts."""
    return f"{LOGIN_RL_PREFIX}:{get_client_ip(request)}"


def enforce_login_rate_limit(request: Request) -> None:
    """Reject the request when the client IP has too many recent failures.

    This is a read-only pre-check: it only *reads* the current failure count
    and raises ``429`` once it has reached :data:`LOGIN_MAX_ATTEMPTS` within
    the fixed window. It must not increment or refresh the counter, so a
    successful login is never counted and the window is never extended just
    by attempting to log in. Recording a failure is the job of
    :func:`register_failed_login`. If Redis is unavailable the request is
    allowed through (fail-open) rather than locking everyone out.
    """
    key = _key_for(request)
    try:
        raw = get_redis().get(key)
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


def register_failed_login(request: Request) -> None:
    """Count one failed login for the client IP within a fixed window.

    Increments the per-IP counter and sets the window's TTL *only* when the
    key is first created (i.e. when the increment yields ``1``). Because the
    expiry is never re-set on subsequent failures, the 15-minute window is a
    true fixed window anchored at the first failure and cannot be kept alive
    indefinitely by an attacker pacing requests just under the window. Called
    only after an authentication attempt has actually failed, so successful
    logins never contribute to the count. Silently ignores Redis errors so a
    cache outage can't block sign-ins.
    """
    key = _key_for(request)
    try:
        redis = get_redis()
        count = redis.incr(key)
        if count == 1:
            redis.expire(key, LOGIN_WINDOW_SECONDS)
    except Exception as exc:
        logger.warning("Login failure not recorded (Redis unavailable): %s", exc)
