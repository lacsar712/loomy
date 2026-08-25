import logging

from fastapi import HTTPException, Request, status

from app.core.client_ip import get_client_ip
from app.core.redis import get_redis

logger = logging.getLogger(__name__)

LOGIN_MAX_FAILURES = 10
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_RL_PREFIX = "login_rl"

# Counts one failed login and pins the window to the key's first creation.
# EXPIRE runs only when INCR creates the key (count == 1), so later failures
# never slide the fixed window forward -- it always ends 15 minutes after
# the first failure. Doing this in one Lua script keeps INCR/EXPIRE atomic.
_RECORD_FAILURE_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return count
"""


def _key_for(request: Request) -> str:
    return f"{LOGIN_RL_PREFIX}:{get_client_ip(request)}"


def enforce_login_rate_limit(request: Request) -> None:
    """FastAPI dependency run before the login endpoint.

    Only *reads* the failed-login counter for the client IP and rejects
    with 429 once LOGIN_MAX_FAILURES failures have been recorded in the
    current fixed window. Successful logins are never counted here; a
    failed attempt is recorded separately via record_failed_login() only
    after the credentials are known to be wrong. Fails open (allows the
    request) when Redis is unavailable.
    """
    key = _key_for(request)
    try:
        raw = get_redis().get(key)
    except Exception as exc:
        logger.warning("Login rate limit skipped (Redis unavailable): %s", exc)
        return

    if raw is None:
        return
    try:
        failures = int(raw)
    except (TypeError, ValueError):
        return

    if failures >= LOGIN_MAX_FAILURES:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Too many failed login attempts. Try again in "
                f"{LOGIN_WINDOW_SECONDS // 60} minutes."
            ),
        )


def record_failed_login(request: Request) -> None:
    """Record one failed login attempt for the client IP.

    Uses a fixed 15-minute window: the TTL is set only when the counter
    key is first created (the INCR result is 1), so repeated failures do
    not refresh or extend the window. The counter is never touched on a
    successful login, so users signing in from multiple devices can't
    lock themselves out. Fails open (the failure is simply not counted)
    when Redis is unavailable.
    """
    key = _key_for(request)
    try:
        redis = get_redis()
        script = redis.register_script(_RECORD_FAILURE_SCRIPT)
        script(keys=[key], args=[LOGIN_WINDOW_SECONDS])
    except Exception as exc:
        logger.warning("Failed to record failed login attempt: %s", exc)
