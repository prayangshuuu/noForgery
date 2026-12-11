"""Server-rendered UI helpers: templates, signed issuer sessions and CSRF (double submit)."""

import hashlib
import hmac
import secrets
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, status
from fastapi.responses import Response
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Issuer
from app.services import ai

SESSION_COOKIE = "nf_session"
CSRF_COOKIE = "nf_csrf"
CSRF_FIELD = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
STATUS_LABELS = {
    "valid": ("Valid", "✓", "This credential was issued on-chain and is currently valid."),
    "revoked": ("Revoked", "✕", "The issuer has revoked this credential."),
    "issuer_revoked": (
        "Issuer revoked",
        "✕",
        "The issuing institution has been removed from noForgery, so its credentials are no "
        "longer valid.",
    ),
    "not_found": (
        "Not found",
        "?",
        "This exact file or hash was never issued on noForgery.",
    ),
}
templates.env.globals["STATUS_LABELS"] = STATUS_LABELS


def _secret() -> bytes:
    master = get_settings().master_key.get_secret_value()
    if not master:
        raise RuntimeError("NF_MASTER_KEY is not set")
    # Derived, never hardcoded: rotating NF_MASTER_KEY also ends all sessions.
    return hmac.new(master.encode(), b"noforgery-session-v1", hashlib.sha256).digest()


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_secret(), salt="issuer-session")


def _cookie_args() -> dict[str, Any]:
    return {"httponly": True, "samesite": "strict", "secure": get_settings().secure_cookies}


# --------------------------------------------------------------------- sessions


def login(response: Response, issuer: Issuer) -> None:
    token = _serializer().dumps({"i": issuer.id, "k": issuer.api_key_hash[:16]})
    response.set_cookie(
        SESSION_COOKIE, token, max_age=get_settings().session_max_age, path="/", **_cookie_args()
    )


def logout(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/")


def current_issuer(request: Request, db: Session) -> Issuer | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    try:
        data = _serializer().loads(token, max_age=get_settings().session_max_age)
    except BadSignature:
        return None
    issuer = db.get(Issuer, data.get("i"))
    # A removed issuer or a rotated API key ends the session.
    if issuer is None or not issuer.active or issuer.api_key_hash[:16] != data.get("k"):
        return None
    return issuer


# ------------------------------------------------------------------------- CSRF


def csrf_token(request: Request) -> str:
    token = request.cookies.get(CSRF_COOKIE) or request.state.__dict__.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        request.state.csrf = token
    return token


async def check_csrf(request: Request) -> None:
    expected = request.cookies.get(CSRF_COOKIE, "")
    sent = request.headers.get(CSRF_HEADER, "")
    if not sent:
        form = await request.form()
        sent = str(form.get(CSRF_FIELD, ""))
    if not expected or not hmac.compare_digest(expected.encode(), sent.encode()):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "CSRF token missing or invalid")


# ---------------------------------------------------------------------- render


def is_htmx(request: Request) -> bool:
    return request.headers.get("HX-Request") == "true"


def render(
    request: Request, template: str, context: dict[str, Any] | None = None, status_code: int = 200
) -> Response:
    settings = get_settings()
    token = csrf_token(request)
    ctx = {
        "csrf_token": token,
        "ai_enabled": ai.enabled(),
        "explorer_url": settings.explorer_url.rstrip("/"),
        "base_url": settings.public_base_url.rstrip("/"),
        **(context or {}),
    }
    response = templates.TemplateResponse(request, template, ctx, status_code=status_code)
    if request.cookies.get(CSRF_COOKIE) != token:
        response.set_cookie(CSRF_COOKIE, token, path="/", **_cookie_args())
    return response
