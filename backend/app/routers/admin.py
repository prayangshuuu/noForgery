"""Admin JSON API (X-Admin-Token), for automation. The admin console offers the same actions."""

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select

from app.models import Issuer
from app.schemas import ApiKeyOut, IssuerCreate, IssuerCreated, IssuerOut
from app.security import AdminDep, DbDep
from app.services import issuers
from app.services.audit import API_ADMIN_ACTOR

router = APIRouter(prefix="/api/admin", tags=["admin"])


def _get(db: DbDep, issuer_id: int) -> Issuer:
    issuer = db.get(Issuer, issuer_id)
    if issuer is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Issuer not found")
    return issuer


@router.post("/issuers", status_code=201, response_model=IssuerCreated)
def create_issuer(body: IssuerCreate, _: AdminDep, db: DbDep, request: Request) -> IssuerCreated:
    try:
        created = issuers.create(
            db,
            name=body.name,
            domain=body.domain,
            contact_name=body.contact_name,
            contact_email=body.contact_email,
            actor=API_ADMIN_ACTOR,
            request=request,
        )
    except issuers.IssuerError as exc:
        raise HTTPException(exc.status, exc.detail) from exc
    return IssuerCreated(
        **IssuerOut.model_validate(created.issuer).model_dump(),
        api_key=created.api_key,
        contact_email=created.user.email if created.user else None,
        temporary_password=created.temporary_password,
    )


@router.get("/issuers", response_model=list[IssuerOut])
def list_issuers(_: AdminDep, db: DbDep) -> list[Issuer]:
    return list(db.scalars(select(Issuer).order_by(Issuer.id)))


@router.delete("/issuers/{issuer_id}", response_model=IssuerOut)
def remove_issuer(issuer_id: int, _: AdminDep, db: DbDep, request: Request) -> Issuer:
    issuer = _get(db, issuer_id)
    if issuer.active:
        issuers.remove(db, issuer, actor=API_ADMIN_ACTOR, request=request)
    return issuer


@router.post("/issuers/{issuer_id}/rotate-key", response_model=ApiKeyOut)
def rotate_key(issuer_id: int, _: AdminDep, db: DbDep, request: Request) -> ApiKeyOut:
    issuer = _get(db, issuer_id)
    return ApiKeyOut(api_key=issuers.rotate_key(db, issuer, actor=API_ADMIN_ACTOR, request=request))
