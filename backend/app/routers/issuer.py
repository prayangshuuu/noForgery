import logging
from datetime import UTC, date, datetime
from typing import Annotated

from fastapi import APIRouter, File, Form, HTTPException, Path, UploadFile, status
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.config import get_settings
from app.models import Credential
from app.schemas import CredentialOut
from app.security import DbDep, IssuerDep
from app.services import ai, crypto
from app.services.chain import get_chain
from app.services.forensics import analyse
from app.services.hashing import HASH_PATTERN, sha256_hex

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/credentials", tags=["issuer"])
HashPath = Annotated[str, Path(pattern=HASH_PATTERN)]


def to_out(c: Credential) -> CredentialOut:
    s = get_settings()
    out = CredentialOut.model_validate(c)
    out.verify_url, out.qr_url = s.verify_url(c.hash), s.qr_url(c.hash)
    return out


@router.post(
    "",
    status_code=201,
    response_model=CredentialOut,
    responses={422: {"description": "High tampering risk (resend with force=true) or bad input"}},
)
async def issue_credential(
    issuer: IssuerDep,
    db: DbDep,
    file: Annotated[UploadFile, File()],
    holder_name: Annotated[str, Form(min_length=1, max_length=200)],
    title: Annotated[str, Form(min_length=1, max_length=300)],
    issued_on: Annotated[date, Form()],
    force: Annotated[bool, Form()] = False,
) -> CredentialOut | JSONResponse:
    data = await file.read()
    if not data:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Empty file")
    hash_ = sha256_hex(data)
    if db.scalar(select(Credential.id).where(Credential.hash == hash_)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Credential already issued")

    forensics = analyse(data)
    if ai.enabled():
        forensics.ai = ai.review(forensics.text)
    if forensics.risk == "high" and not force:
        return JSONResponse(
            {
                "detail": "High tampering risk: this file looks modified. Check it, then resend "
                "with force=true to issue anyway.",
                "forensics": forensics.to_dict(),
            },
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    tx_hash, token_id = get_chain().issue(crypto.decrypt(issuer.encrypted_key), hash_)
    cred = Credential(
        hash=hash_,
        issuer_id=issuer.id,
        holder_name=holder_name,
        title=title,
        issued_on=issued_on,
        tx_hash=tx_hash,
        token_id=token_id,
        forced=forensics.risk == "high",
        forensics=forensics.to_dict(),
    )
    db.add(cred)
    db.commit()
    log.info(
        "credential issued issuer=%s hash=%s risk=%s forced=%s",
        issuer.id,
        hash_,
        forensics.risk,
        cred.forced,
    )
    return to_out(cred)


@router.get("", response_model=list[CredentialOut])
def list_credentials(issuer: IssuerDep, db: DbDep) -> list[CredentialOut]:
    rows = db.scalars(
        select(Credential)
        .where(Credential.issuer_id == issuer.id)
        .order_by(Credential.created_at.desc(), Credential.id.desc())
    )
    return [to_out(c) for c in rows]


@router.post("/{hash_}/revoke", response_model=CredentialOut)
def revoke_credential(hash_: HashPath, issuer: IssuerDep, db: DbDep) -> CredentialOut:
    hash_ = hash_.lower()
    cred = db.scalar(select(Credential).where(Credential.hash == hash_))
    if cred is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Credential not found")
    if cred.issuer_id != issuer.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not your credential")
    if cred.revoked_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Credential already revoked")
    get_chain().revoke(crypto.decrypt(issuer.encrypted_key), hash_)
    cred.revoked_at = datetime.now(UTC)
    db.commit()
    log.info("credential revoked issuer=%s hash=%s", issuer.id, hash_)
    return to_out(cred)
