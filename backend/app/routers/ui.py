"""Public verification pages and the issuer console (Jinja2 + HTMX).

Calls the same services as the JSON API; no duplicated logic."""

from datetime import date
from typing import Annotated, Any

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select

from app.models import Credential, Issuer
from app.ratelimit import check_ai_quota, limiter, public_limit, upload_limit
from app.routers.public import verify_bytes, verify_hash
from app.security import DbDep
from app.services import issuance, issuers, reports
from app.services.chain import ChainError
from app.services.hashing import normalize_hash
from app.services.uploads import read_pdf
from app.web import CsrfDep, IssuerUserDep, is_htmx, render

router = APIRouter(include_in_schema=False)


def _see_other(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


# ------------------------------------------------------------------- public


@router.get("/")
def home(request: Request) -> Response:
    return render(request, "index.html")


@router.get("/v/{value}")
@limiter.limit(public_limit)
def verify_page(value: str, request: Request, db: DbDep) -> Response:
    try:
        hash_ = normalize_hash(value)
    except ValueError:
        return render(request, "index.html", {"error": "That is not a valid hash."}, 404)
    try:
        result = verify_hash(db, hash_)
    except ChainError as exc:
        return render(request, "index.html", {"error": exc.message}, 502)
    return render(request, "verify.html", {"result": result})


@router.post("/verify/hash")
@limiter.limit(public_limit)
def verify_hash_form(request: Request, db: DbDep, hash: Annotated[str, Form()] = "") -> Response:
    try:
        hash_ = normalize_hash(hash.strip())
    except ValueError:
        ctx = {"error": "Enter 0x followed by 64 hexadecimal characters."}
        if is_htmx(request):
            return render(request, "partials/error.html", ctx, 422)
        return render(request, "index.html", ctx, 422)
    if not is_htmx(request):
        return _see_other(f"/v/{hash_}")
    response = render(request, "partials/result.html", {"result": verify_hash(db, hash_)})
    response.headers["HX-Push-Url"] = f"/v/{hash_}"
    return response


@router.post("/verify/file")
@limiter.limit(upload_limit)
async def verify_file_form(
    request: Request,
    db: DbDep,
    file: Annotated[UploadFile | None, File()] = None,
    ai: Annotated[bool, Form()] = False,
) -> Response:
    try:
        data = await read_pdf(file)
        if ai:
            check_ai_quota(request)
    except HTTPException as exc:
        message = "Choose a PDF file to verify." if exc.status_code == 422 else exc.detail
        template = "partials/error.html" if is_htmx(request) else "index.html"
        return render(request, template, {"error": message}, exc.status_code)
    result = verify_bytes(db, data, ai)
    template = "partials/result.html" if is_htmx(request) else "verify.html"
    return render(request, template, {"result": result, "uploaded": True})


# ------------------------------------------------------------------- issuer


def _overview(
    request: Request, db: DbDep, issuer: Issuer, status_code: int = 200, **ctx
) -> Response:
    ctx.setdefault("credentials", reports.recent_credentials(db, issuer, limit=10))
    context = {
        "issuer": issuer,
        "section": "overview",
        "stats": reports.credential_stats(db, issuer),
        **ctx,
    }
    return render(request, "issuer/dashboard.html", context, status_code)


@router.get("/issuer")
def dashboard(request: Request, db: DbDep, user: IssuerUserDep) -> Response:
    return _overview(request, db, user.issuer)


@router.get("/issuer/credentials")
def credentials_page(
    request: Request,
    db: DbDep,
    user: IssuerUserDep,
    q: str = "",
    status: str = "all",
    page: int = 1,
) -> Response:
    status = status if status in reports.CREDENTIAL_STATUSES else "all"
    results = reports.search_credentials(
        db,
        issuer_id=user.issuer.id,
        q=q,
        status=status,
        page=page,
        params={"q": q, "status": "" if status == "all" else status},
    )
    ctx = {
        "issuer": user.issuer,
        "section": "credentials",
        "results": results,
        "q": q,
        "status": status,
        "statuses": reports.CREDENTIAL_STATUSES,
    }
    return render(request, "issuer/credentials.html", ctx)


@router.post("/issuer/issue", dependencies=[CsrfDep])
async def issue_submit(
    request: Request,
    db: DbDep,
    user: IssuerUserDep,
    file: Annotated[UploadFile | None, File()] = None,
    holder_name: Annotated[str, Form()] = "",
    title: Annotated[str, Form()] = "",
    issued_on: Annotated[str, Form()] = "",
    force: Annotated[bool, Form()] = False,
) -> Response:
    issuer = user.issuer
    ctx: dict[str, Any] = {}
    status_code = 201
    try:
        try:
            data = await read_pdf(file)
        except HTTPException as exc:
            raise issuance.IssuanceError(exc.status_code, str(exc.detail)) from exc
        if not (holder_name.strip() and title.strip() and issued_on):
            raise issuance.IssuanceError(422, "Holder name, title and issue date are required.")
        try:
            issued = date.fromisoformat(issued_on)
        except ValueError as exc:
            raise issuance.IssuanceError(422, "Issue date must be YYYY-MM-DD.") from exc
        ctx["issued"] = issuance.issue(
            db,
            issuer,
            data,
            holder_name=holder_name.strip(),
            title=title.strip(),
            issued_on=issued,
            force=force,
            actor=user,
            request=request,
        )
    except issuance.HighRiskError as exc:
        ctx["high_risk"], status_code = exc.forensics, 422
    except issuance.IssuanceError as exc:
        ctx["error"], status_code = exc.detail, exc.status
    except ChainError as exc:
        ctx["error"], status_code = f"Blockchain error: {exc.message}", exc.status
    if is_htmx(request):
        ctx["credentials"], ctx["oob"] = reports.recent_credentials(db, issuer, limit=10), True
        ctx["issuer"], ctx["stats"] = issuer, reports.credential_stats(db, issuer)
        return render(request, "issuer/partials/issue_result.html", ctx, status_code)
    return _overview(request, db, issuer, status_code, **ctx)


def _own_credential(db: DbDep, issuer: Issuer, value: str) -> Credential | None:
    try:
        hash_ = normalize_hash(value)
    except ValueError:
        return None
    return db.scalar(
        select(Credential).where(Credential.hash == hash_, Credential.issuer_id == issuer.id)
    )


@router.get("/issuer/credentials/{value}/revoke")
def revoke_confirm(value: str, request: Request, db: DbDep, user: IssuerUserDep) -> Response:
    cred = _own_credential(db, user.issuer, value)
    if cred is None:
        return render(request, "partials/error.html", {"error": "Credential not found."}, 404)
    template = "issuer/partials/revoke_confirm.html" if is_htmx(request) else "issuer/revoke.html"
    return render(request, template, {"c": cred, "issuer": user.issuer, "section": "credentials"})


@router.post("/issuer/credentials/{value}/revoke", dependencies=[CsrfDep])
def revoke_submit(value: str, request: Request, db: DbDep, user: IssuerUserDep) -> Response:
    issuer = user.issuer
    error = None
    try:
        cred = issuance.revoke(db, issuer, value, actor=user, request=request)
    except issuance.IssuanceError as exc:
        error, cred = exc.detail, _own_credential(db, issuer, value)
    except ChainError as exc:
        error, cred = f"Blockchain error: {exc.message}", _own_credential(db, issuer, value)
    if not is_htmx(request):
        return _see_other("/issuer/credentials" + ("" if error else "?notice=credential-revoked"))
    if cred is None:
        return render(request, "partials/error.html", {"error": error or "Not found."}, 404)
    return render(request, "issuer/partials/row.html", {"c": cred, "row_error": error})


@router.get("/issuer/credentials/{value}/slip")
def slip(
    value: str, request: Request, db: DbDep, user: IssuerUserDep, holder: bool = False
) -> Response:
    cred = _own_credential(db, user.issuer, value)
    if cred is None:
        return render(request, "index.html", {"error": "Credential not found."}, 404)
    ctx = {"c": cred, "issuer": user.issuer, "holder": holder}
    return render(request, "issuer/slip.html", ctx)


@router.get("/issuer/api")
def api_access(request: Request, user: IssuerUserDep) -> Response:
    return render(request, "issuer/api.html", {"issuer": user.issuer, "section": "api"})


@router.post("/issuer/api/rotate", dependencies=[CsrfDep])
def api_rotate(request: Request, db: DbDep, user: IssuerUserDep) -> Response:
    api_key = issuers.rotate_key(db, user.issuer, actor=user, request=request)
    ctx = {"issuer": user.issuer, "section": "api", "api_key": api_key}
    return render(request, "issuer/api.html", ctx)
