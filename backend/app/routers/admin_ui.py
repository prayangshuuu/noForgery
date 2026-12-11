"""Admin console: issuers, users, credentials and the activity log."""

from typing import Annotated, Any

from fastapi import APIRouter, Form, Request
from fastapi.responses import Response
from sqlalchemy.orm import joinedload

from app.config import get_settings
from app.models import Issuer, Role, User
from app.security import DbDep
from app.services import accounts, issuers, reports
from app.services.chain import ChainError, get_chain
from app.web import AdminUserDep, CsrfDep, redirect, render

router = APIRouter(prefix="/admin", include_in_schema=False)


def _page(request: Request, template: str, section: str, status_code: int = 200, **ctx) -> Response:
    return render(request, template, {"section": section, **ctx}, status_code)


def _not_found(request: Request, what: str) -> Response:
    return render(request, "errors/404.html", {"what": what}, 404)


def _issuer(db: DbDep, issuer_id: int) -> Issuer | None:
    return db.get(Issuer, issuer_id, options=[joinedload(Issuer.users)])


def chain_status() -> dict[str, Any]:
    """Best-effort chain facts for the overview; never raises."""
    settings = get_settings()
    status: dict[str, Any] = {"ok": False, "chain_id": settings.chain_id}
    try:
        chain = get_chain()
        status["contract"] = chain.address
        status["block"] = chain.w3.eth.block_number
        admin = chain.admin
        if admin is not None:
            status["admin_address"] = admin.address
            status["admin_balance"] = chain.balance(admin.address)
        status["ok"] = True
    except Exception as exc:  # noqa: BLE001  (shown as "unreachable", details logged by chain)
        status["error"] = str(exc)[:200]
    return status


# ------------------------------------------------------------------ overview


@router.get("")
def overview(request: Request, db: DbDep, user: AdminUserDep) -> Response:
    return _page(
        request,
        "admin/overview.html",
        "overview",
        stats=reports.platform_stats(db),
        chain=chain_status(),
        recent=reports.recent_credentials(db, limit=6),
        activity=reports.recent_activity(db, limit=8),
    )


# ------------------------------------------------------------------- issuers


@router.get("/issuers")
def issuers_page(request: Request, db: DbDep, user: AdminUserDep) -> Response:
    return _page(request, "admin/issuers.html", "issuers", rows=reports.issuers_overview(db))


@router.get("/issuers/new")
def issuer_new(request: Request, user: AdminUserDep) -> Response:
    return _page(request, "admin/issuer_new.html", "issuers", form={})


@router.post("/issuers", dependencies=[CsrfDep])
def issuer_create(
    request: Request,
    db: DbDep,
    user: AdminUserDep,
    name: Annotated[str, Form()] = "",
    domain: Annotated[str, Form()] = "",
    contact_name: Annotated[str, Form()] = "",
    contact_email: Annotated[str, Form()] = "",
) -> Response:
    form = {
        "name": name,
        "domain": domain,
        "contact_name": contact_name,
        "contact_email": contact_email,
    }
    if bool(contact_name.strip()) != bool(contact_email.strip()):
        error = "Enter both the name and the email of the first user, or leave both empty."
        return _page(request, "admin/issuer_new.html", "issuers", 422, form=form, error=error)
    try:
        created = issuers.create(
            db,
            name=name,
            domain=domain,
            contact_name=contact_name,
            contact_email=contact_email.strip(),
            actor=user,
            request=request,
        )
    except issuers.IssuerError as exc:
        return _page(
            request, "admin/issuer_new.html", "issuers", exc.status, form=form, error=exc.detail
        )
    except ChainError as exc:
        error = f"Blockchain error: {exc.message}"
        return _page(
            request, "admin/issuer_new.html", "issuers", exc.status, form=form, error=error
        )
    return _page(request, "admin/issuer_created.html", "issuers", 201, created=created)


def _issuer_detail(
    request: Request, db: DbDep, issuer: Issuer, status_code: int = 200, **ctx
) -> Response:
    chain: dict[str, Any] = {}
    try:
        c = get_chain()
        chain = {
            "balance": c.balance(issuer.address),
            "role": c.is_issuer(issuer.address),
        }
    except Exception:  # noqa: BLE001  (shown as "unavailable")
        chain = {}
    return _page(
        request,
        "admin/issuer_detail.html",
        "issuers",
        status_code,
        issuer=issuer,
        chain=chain,
        stats=reports.credential_stats(db, issuer),
        last_issued=reports.last_issued_at(db, issuer),
        recent=reports.recent_credentials(db, issuer, limit=5),
        **ctx,
    )


@router.get("/issuers/{issuer_id}")
def issuer_detail(issuer_id: int, request: Request, db: DbDep, user: AdminUserDep) -> Response:
    issuer = _issuer(db, issuer_id)
    if issuer is None:
        return _not_found(request, "issuer")
    return _issuer_detail(request, db, issuer)


@router.post("/issuers/{issuer_id}/details", dependencies=[CsrfDep])
def issuer_update(
    issuer_id: int,
    request: Request,
    db: DbDep,
    user: AdminUserDep,
    name: Annotated[str, Form()] = "",
    domain: Annotated[str, Form()] = "",
) -> Response:
    issuer = _issuer(db, issuer_id)
    if issuer is None:
        return _not_found(request, "issuer")
    try:
        issuers.update(db, issuer, name=name, domain=domain, actor=user, request=request)
    except issuers.IssuerError as exc:
        db.rollback()
        return _issuer_detail(request, db, issuer, exc.status, details_error=exc.detail)
    return redirect(request, f"/admin/issuers/{issuer.id}?notice=issuer-updated")


@router.post("/issuers/{issuer_id}/users", dependencies=[CsrfDep])
def issuer_add_user(
    issuer_id: int,
    request: Request,
    db: DbDep,
    user: AdminUserDep,
    name: Annotated[str, Form()] = "",
    email: Annotated[str, Form()] = "",
) -> Response:
    issuer = _issuer(db, issuer_id)
    if issuer is None:
        return _not_found(request, "issuer")
    try:
        member, temporary = accounts.create_user(
            db,
            email=email,
            name=name,
            role=Role.ISSUER,
            issuer=issuer,
            actor=user,
            request=request,
        )
    except accounts.AccountError as exc:
        db.rollback()
        ctx = {"user_error": exc.detail, "user_form": {"name": name, "email": email}}
        return _issuer_detail(request, db, issuer, exc.status, **ctx)
    return _page(
        request,
        "admin/credentials_shown.html",
        "issuers",
        201,
        title="User added",
        subject=member,
        temporary_password=temporary,
        back=f"/admin/issuers/{issuer.id}",
    )


@router.get("/issuers/{issuer_id}/rotate-key")
def rotate_key_confirm(issuer_id: int, request: Request, db: DbDep, user: AdminUserDep) -> Response:
    issuer = _issuer(db, issuer_id)
    if issuer is None:
        return _not_found(request, "issuer")
    return _page(request, "admin/confirm.html", "issuers", issuer=issuer, action="rotate-key")


@router.post("/issuers/{issuer_id}/rotate-key", dependencies=[CsrfDep])
def rotate_key(issuer_id: int, request: Request, db: DbDep, user: AdminUserDep) -> Response:
    issuer = _issuer(db, issuer_id)
    if issuer is None:
        return _not_found(request, "issuer")
    api_key = issuers.rotate_key(db, issuer, actor=user, request=request)
    return _page(
        request,
        "admin/credentials_shown.html",
        "issuers",
        title="New API key",
        issuer=issuer,
        api_key=api_key,
        back=f"/admin/issuers/{issuer.id}",
    )


@router.get("/issuers/{issuer_id}/remove")
def remove_confirm(issuer_id: int, request: Request, db: DbDep, user: AdminUserDep) -> Response:
    issuer = _issuer(db, issuer_id)
    if issuer is None:
        return _not_found(request, "issuer")
    return _page(request, "admin/confirm.html", "issuers", issuer=issuer, action="remove")


@router.post("/issuers/{issuer_id}/remove", dependencies=[CsrfDep])
def remove(issuer_id: int, request: Request, db: DbDep, user: AdminUserDep) -> Response:
    issuer = _issuer(db, issuer_id)
    if issuer is None:
        return _not_found(request, "issuer")
    try:
        issuers.remove(db, issuer, actor=user, request=request)
    except issuers.IssuerError as exc:
        return _issuer_detail(request, db, issuer, exc.status, action_error=exc.detail)
    except ChainError as exc:
        db.rollback()
        error = f"Blockchain error: {exc.message}"
        return _issuer_detail(request, db, issuer, exc.status, action_error=error)
    return redirect(request, f"/admin/issuers/{issuer.id}?notice=issuer-removed")


@router.post("/issuers/{issuer_id}/reinstate", dependencies=[CsrfDep])
def reinstate(issuer_id: int, request: Request, db: DbDep, user: AdminUserDep) -> Response:
    issuer = _issuer(db, issuer_id)
    if issuer is None:
        return _not_found(request, "issuer")
    try:
        issuers.reinstate(db, issuer, actor=user, request=request)
    except issuers.IssuerError as exc:
        return _issuer_detail(request, db, issuer, exc.status, action_error=exc.detail)
    except ChainError as exc:
        db.rollback()
        error = f"Blockchain error: {exc.message}"
        return _issuer_detail(request, db, issuer, exc.status, action_error=error)
    return redirect(request, f"/admin/issuers/{issuer.id}?notice=issuer-reinstated")


# --------------------------------------------------------------- credentials


@router.get("/credentials")
def credentials_page(
    request: Request,
    db: DbDep,
    user: AdminUserDep,
    q: str = "",
    status: str = "all",
    issuer: str = "",
    page: int = 1,
) -> Response:
    status = status if status in reports.CREDENTIAL_STATUSES else "all"
    issuer_id = int(issuer) if issuer.isdigit() else None
    results = reports.search_credentials(
        db,
        issuer_id=issuer_id,
        q=q,
        status=status,
        page=page,
        params={
            "q": q,
            "status": "" if status == "all" else status,
            "issuer": str(issuer_id or ""),
        },
    )
    return _page(
        request,
        "admin/credentials.html",
        "credentials",
        results=results,
        q=q,
        status=status,
        issuer_id=issuer_id,
        statuses=reports.CREDENTIAL_STATUSES,
        issuers=[row[0] for row in reports.issuers_overview(db)],
    )


# --------------------------------------------------------------------- users


@router.get("/users")
def users_page(request: Request, db: DbDep, user: AdminUserDep) -> Response:
    return _page(request, "admin/users.html", "users", users=reports.users(db), form={})


@router.post("/users", dependencies=[CsrfDep])
def admin_create(
    request: Request,
    db: DbDep,
    user: AdminUserDep,
    name: Annotated[str, Form()] = "",
    email: Annotated[str, Form()] = "",
) -> Response:
    try:
        member, temporary = accounts.create_user(
            db, email=email, name=name, role=Role.ADMIN, actor=user, request=request
        )
    except accounts.AccountError as exc:
        db.rollback()
        return _page(
            request,
            "admin/users.html",
            "users",
            exc.status,
            users=reports.users(db),
            form={"name": name, "email": email},
            error=exc.detail,
        )
    return _page(
        request,
        "admin/credentials_shown.html",
        "users",
        201,
        title="Admin added",
        subject=member,
        temporary_password=temporary,
        back="/admin/users",
    )


def _target(db: DbDep, user_id: int) -> User | None:
    return db.get(User, user_id, options=[joinedload(User.issuer)])


def _back_for(member: User) -> str:
    return f"/admin/issuers/{member.issuer_id}" if member.issuer_id else "/admin/users"


@router.post("/users/{user_id}/reset-password", dependencies=[CsrfDep])
def reset_password(user_id: int, request: Request, db: DbDep, user: AdminUserDep) -> Response:
    member = _target(db, user_id)
    if member is None:
        return _not_found(request, "user")
    temporary = accounts.reset_password(db, member, actor=user, request=request)
    return _page(
        request,
        "admin/credentials_shown.html",
        "users",
        title="Password reset",
        subject=member,
        temporary_password=temporary,
        back=_back_for(member),
    )


@router.post("/users/{user_id}/deactivate", dependencies=[CsrfDep])
def deactivate(user_id: int, request: Request, db: DbDep, user: AdminUserDep) -> Response:
    return _set_active(user_id, False, request, db, user)


@router.post("/users/{user_id}/activate", dependencies=[CsrfDep])
def activate(user_id: int, request: Request, db: DbDep, user: AdminUserDep) -> Response:
    return _set_active(user_id, True, request, db, user)


def _set_active(user_id: int, active: bool, request: Request, db: DbDep, user: User) -> Response:
    member = _target(db, user_id)
    if member is None:
        return _not_found(request, "user")
    try:
        accounts.set_active(db, member, active, actor=user, request=request)
    except accounts.AccountError as exc:
        return render(
            request,
            "errors/action_failed.html",
            {"section": "users", "error": exc.detail, "back": _back_for(member)},
            exc.status,
        )
    notice = "user-activated" if active else "user-deactivated"
    return redirect(request, f"{_back_for(member)}?notice={notice}")


# ------------------------------------------------------------------ activity


@router.get("/activity")
def activity_page(
    request: Request, db: DbDep, user: AdminUserDep, issuer: str = "", page: int = 1
) -> Response:
    issuer_id = int(issuer) if issuer.isdigit() else None
    events = reports.activity(
        db, issuer_id=issuer_id, page=page, params={"issuer": str(issuer_id or "")}
    )
    return _page(
        request,
        "admin/activity.html",
        "activity",
        events=events,
        issuer_id=issuer_id,
        issuers=[row[0] for row in reports.issuers_overview(db)],
    )
