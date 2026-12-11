"""Rate limits (slowapi). Limits are read from settings at request time."""

from fastapi import HTTPException, Request, status
from limits import parse
from slowapi import Limiter
from slowapi.util import get_remote_address

from app.config import get_settings

limiter = Limiter(key_func=get_remote_address, headers_enabled=False)


def public_limit() -> str:
    return get_settings().rate_limit


def upload_limit() -> str:
    return get_settings().rate_limit_upload


def login_limit() -> str:
    return get_settings().rate_limit_login


def check_ai_quota(request: Request) -> None:
    """Extra, stricter quota for the (expensive) AI review."""
    settings = get_settings()
    if not settings.rate_limit_enabled:
        return
    item = parse(settings.rate_limit_ai)
    if not limiter.limiter.hit(item, "ai", get_remote_address(request)):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "AI review rate limit exceeded")
