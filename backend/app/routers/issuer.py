from datetime import date
from typing import Annotated

from fastapi import APIRouter, File, Form, HTTPException, Path, UploadFile, status
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.models import Credential
from app.schemas import CredentialOut
from app.security import DbDep, IssuerDep
from app.services import issuance
from app.services.hashing import HASH_PATTERN
from app.services.uploads import read_pdf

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
    data = await read_pdf(file)
    try:
        cred = issuance.issue(
            db,
            issuer,
            data,
            holder_name=holder_name,
            title=title,
            issued_on=issued_on,
            force=force,
        )
    except issuance.HighRiskError as exc:
        return JSONResponse(
            {"detail": exc.detail, "forensics": exc.forensics},
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        )
    except issuance.IssuanceError as exc:
        raise HTTPException(exc.status, exc.detail) from exc
    return to_out(cred)


@router.get("", response_model=list[CredentialOut])
def list_credentials(issuer: IssuerDep, db: DbDep) -> list[CredentialOut]:
    return [to_out(c) for c in issuance.list_for(db, issuer)]


@router.post("/{hash_}/revoke", response_model=CredentialOut)
def revoke_credential(hash_: HashPath, issuer: IssuerDep, db: DbDep) -> CredentialOut:
    try:
        return to_out(issuance.revoke(db, issuer, hash_))
    except issuance.IssuanceError as exc:
        raise HTTPException(exc.status, exc.detail) from exc
