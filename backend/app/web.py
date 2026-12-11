"""Server-rendered UI helpers: templates, signed user sessions, role guards and CSRF."""

import hashlib
import hmac
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy.orm import Session, joinedload

from app.config import get_settings
from app.db import get_engine
from app.models import Role, User
from app.security import DbDep
from app.services import ai
from app.services.audit import ACTION_LABELS

SESSION_COOKIE = "nf_session"
CSRF_COOKIE = "nf_csrf"
CSRF_FIELD = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"
ACCOUNT_PASSWORD_URL = "/account/password"  # noqa: S105 (a URL, not a secret)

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
# Messages shown after a redirect (?notice=key). Only these keys are ever displayed.
NOTICES = {
    "signed-out": "You have signed out.",
    "password-changed": "Your password has been changed.",
    "issuer-updated": "The issuer's details have been updated.",
    "issuer-removed": "The issuer has been removed. Its credentials no longer verify as valid.",
    "issuer-reinstated": "The issuer has been reinstated. Its credentials verify as valid again.",
    "user-deactivated": "The account has been deactivated and its sessions have ended.",
    "user-activated": "The account has been reactivated.",
    "credential-revoked": "The credential has been revoked on-chain.",
}
templates.env.globals.update(
    STATUS_LABELS=STATUS_LABELS, ACTION_LABELS=ACTION_LABELS, ROLE_ADMIN=Role.ADMIN.value
)


def _when(value: datetime | None) -> str:
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _native(wei: int | None) -> str:
    if wei is None:
        return "—"
    symbol = "POL" if get_settings().chain_id in (137, 80002) else "ETH"
    return f"{wei / 10**18:,.4f} {symbol}"


def _short(value: str, head: int = 10, tail: int = 6) -> str:
    return value if len(value) <= head + tail + 1 else f"{value[:head]}…{value[-tail:]}"


templates.env.filters.update(when=_when, native=_native, short=_short)


def _secret() -> bytes:
    master = get_settings().master_key.get_secret_value()
    if not master:
        raise RuntimeError("NF_MASTER_KEY is not set")
    # Derived, never hardcoded: rotating NF_MASTER_KEY also ends all sessions.
    return hmac.new(master.encode(), b"noforgery-session-v2", hashlib.sha256).digest()


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_secret(), salt="user-session")


def _cookie_args() -> dict[str, Any]:
    return {"httponly": True, "samesite": "strict", "secure": get_settings().secure_cookies}


# --------------------------------------------------------------------- sessions


def _fingerprint(user: User) -> str:
    # Changes whenever the password does, so a password change or reset ends other sessions.
    return hashlib.sha256(user.password_hash.encode()).hexdigest()[:16]


def login(response: Response, user: User) -> None:
    token = _serializer().dumps({"u": user.id, "v": _fingerprint(user)})
    response.set_cookie(
        SESSION_COOKIE, token, max_age=get_settings().session_max_age, path="/", **_cookie_args()
    )


def logout(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/")


def current_user(request: Request, db: Session) -> User | None:
    """The signed-in user, or None when the session is missing, expired or no longer valid."""
    if "user" in request.state.__dict__:
        return request.state.user
    user = None
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        try:
            data = _serializer().loads(token, max_age=get_settings().session_max_age)
        except BadSignature:
            data = {}
        candidate = (
            db.get(User, data["u"], options=[joinedload(User.issuer)]) if "u" in data else None
        )
        if (
            candidate is not None
            and candidate.can_sign_in
            and hmac.compare_digest(_fingerprint(candidate), str(data.get("v", "")))
        ):
            user = candidate
    request.state.user = user
    return user


def home_for(user: User) -> str:
    return "/admin" if user.role == Role.ADMIN else "/issuer"


def safe_next(value: str | None, user: User) -> str:
    """Where to go after sign-in: a same-site path inside the user's own console."""
    home = home_for(user)
    if (
        value
        and value.startswith(home)
        and not value.startswith("//")
        and "\\" not in value
        and "\n" not in value
    ):
        return value
    return home


# ------------------------------------------------------------------ role guards


class LoginRequired(Exception):
    def __init__(self, next_path: str):
        self.next_path = next_path


class PasswordChangeRequired(Exception):
    pass


class Forbidden(Exception):
    pass


def require_user(request: Request, db: DbDep) -> User:
    user = current_user(request, db)
    if user is None:
        path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        raise LoginRequired(path)
    if user.must_change_password and request.url.path != ACCOUNT_PASSWORD_URL:
        raise PasswordChangeRequired
    return user


def require_admin(user: Annotated[User, Depends(require_user)]) -> User:
    if user.role != Role.ADMIN:
        raise Forbidden
    return user


def require_issuer(user: Annotated[User, Depends(require_user)]) -> User:
    if user.role != Role.ISSUER or user.issuer is None:
        raise Forbidden
    return user


UserDep = Annotated[User, Depends(require_user)]
AdminUserDep = Annotated[User, Depends(require_admin)]
IssuerUserDep = Annotated[User, Depends(require_issuer)]


def redirect(request: Request, url: str) -> Response:
    """303 for normal requests; HX-Redirect for HTMX so the whole page navigates."""
    if is_htmx(request):
        return Response(status_code=204, headers={"HX-Redirect": url})
    return RedirectResponse(url, status_code=303)


def install(app: FastAPI) -> None:
    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired) -> Response:
        return redirect(request, f"/login?next={quote(exc.next_path, safe='/')}")

    @app.exception_handler(PasswordChangeRequired)
    async def _password_change(request: Request, _: PasswordChangeRequired) -> Response:
        return redirect(request, ACCOUNT_PASSWORD_URL)

    @app.exception_handler(Forbidden)
    async def _forbidden(request: Request, _: Forbidden) -> Response:
        return render(request, "errors/403.html", status_code=403)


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


CsrfDep = Depends(check_csrf)


# ---------------------------------------------------------------------- render


def is_htmx(request: Request) -> bool:
    return request.headers.get("HX-Request") == "true"


def render(
    request: Request, template: str, context: dict[str, Any] | None = None, status_code: int = 200
) -> Response:
    settings = get_settings()
    token = csrf_token(request)
    with Session(get_engine()) as db:
        viewer = current_user(request, db) if SESSION_COOKIE in request.cookies else None
        ctx = {
            "csrf_token": token,
            "ai_enabled": ai.enabled(),
            "explorer_url": settings.explorer_url.rstrip("/"),
            "base_url": settings.public_base_url.rstrip("/"),
            "viewer": viewer,
            "notice": NOTICES.get(request.query_params.get("notice", "")),
            **(context or {}),
        }
        response = templates.TemplateResponse(request, template, ctx, status_code=status_code)
    if request.cookies.get(CSRF_COOKIE) != token:
        response.set_cookie(CSRF_COOKIE, token, path="/", **_cookie_args())
    return response
