"""Sign-in, sign-out and password management for both consoles."""

from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import RedirectResponse, Response

from app.ratelimit import limiter, login_limit
from app.security import DbDep
from app.services import accounts, audit
from app.web import (
    CsrfDep,
    UserDep,
    current_user,
    home_for,
    login,
    logout,
    redirect,
    render,
    safe_next,
)

router = APIRouter(include_in_schema=False)


@router.get("/login")
def login_page(request: Request, db: DbDep, next: str = "") -> Response:
    user = current_user(request, db)
    if user is not None:
        return redirect(request, safe_next(next, user))
    return render(request, "auth/login.html", {"next": next})


@router.post("/login", dependencies=[CsrfDep])
@limiter.limit(login_limit)
def login_submit(
    request: Request,
    db: DbDep,
    email: Annotated[str, Form()] = "",
    password: Annotated[str, Form()] = "",
    next: Annotated[str, Form()] = "",
) -> Response:
    user = accounts.authenticate(db, email, password)
    if user is None:
        accounts.record_failed_sign_in(db, email, request)
        ctx = {"error": "Incorrect email or password.", "email": email.strip(), "next": next}
        return render(request, "auth/login.html", ctx, 401)
    accounts.record_sign_in(db, user, request)
    target = "/account/password" if user.must_change_password else safe_next(next, user)
    response = redirect(request, target)
    login(response, user)
    return response


@router.post("/logout", dependencies=[CsrfDep])
def logout_submit(request: Request, db: DbDep) -> Response:
    user = current_user(request, db)
    if user is not None:
        audit.record(
            db, "auth.sign_out", "Signed out", actor=user, issuer=user.issuer, request=request
        )
        db.commit()
    response = redirect(request, "/login?notice=signed-out")
    logout(response)
    return response


@router.get("/account/password")
def password_page(request: Request, user: UserDep) -> Response:
    return render(request, "account/password.html", {"user": user})


@router.post("/account/password", dependencies=[CsrfDep])
def password_submit(
    request: Request,
    db: DbDep,
    user: UserDep,
    current_password: Annotated[str, Form()] = "",
    new_password: Annotated[str, Form()] = "",
    confirm_password: Annotated[str, Form()] = "",
) -> Response:
    try:
        accounts.change_password(
            db,
            user,
            current=current_password,
            new=new_password,
            confirm=confirm_password,
            request=request,
        )
    except accounts.AccountError as exc:
        return render(
            request, "account/password.html", {"user": user, "error": exc.detail}, exc.status
        )
    response = redirect(request, f"{home_for(user)}?notice=password-changed")
    login(response, user)  # the password fingerprint changed: re-issue this session only
    return response


@router.get("/issuer/login")
def legacy_issuer_login() -> Response:
    return RedirectResponse("/login?next=/issuer", status_code=308)
