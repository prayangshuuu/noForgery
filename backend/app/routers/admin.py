import logging

from eth_account import Account
from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.models import Issuer
from app.schemas import ApiKeyOut, IssuerCreate, IssuerCreated, IssuerOut
from app.security import AdminDep, DbDep, hash_api_key, new_api_key
from app.services import crypto
from app.services.chain import get_chain

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/admin", tags=["admin"])


def _get(db: DbDep, issuer_id: int) -> Issuer:
    issuer = db.get(Issuer, issuer_id)
    if issuer is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Issuer not found")
    return issuer


@router.post("/issuers", status_code=201, response_model=IssuerCreated)
def create_issuer(body: IssuerCreate, _: AdminDep, db: DbDep) -> IssuerCreated:
    chain = get_chain()
    account = Account.create()
    api_key = new_api_key()
    issuer = Issuer(
        name=body.name,
        domain=body.domain,
        address=account.address,
        encrypted_key=crypto.encrypt(account.key.to_0x_hex()),
        api_key_hash=hash_api_key(api_key),
    )
    chain.fund(account.address)
    chain.add_issuer(account.address, body.name)
    db.add(issuer)
    db.commit()
    log.info("issuer created id=%s address=%s", issuer.id, issuer.address)
    return IssuerCreated(**IssuerOut.model_validate(issuer).model_dump(), api_key=api_key)


@router.get("/issuers", response_model=list[IssuerOut])
def list_issuers(_: AdminDep, db: DbDep) -> list[Issuer]:
    return list(db.scalars(select(Issuer).order_by(Issuer.id)))


@router.delete("/issuers/{issuer_id}", response_model=IssuerOut)
def remove_issuer(issuer_id: int, _: AdminDep, db: DbDep) -> Issuer:
    issuer = _get(db, issuer_id)
    chain = get_chain()
    if chain.is_issuer(issuer.address):
        chain.remove_issuer(issuer.address)
    issuer.active = False
    db.commit()
    log.info("issuer removed id=%s", issuer.id)
    return issuer


@router.post("/issuers/{issuer_id}/rotate-key", response_model=ApiKeyOut)
def rotate_key(issuer_id: int, _: AdminDep, db: DbDep) -> ApiKeyOut:
    issuer = _get(db, issuer_id)
    api_key = new_api_key()
    issuer.api_key_hash = hash_api_key(api_key)
    db.commit()
    log.info("issuer api key rotated id=%s", issuer.id)
    return ApiKeyOut(api_key=api_key)
