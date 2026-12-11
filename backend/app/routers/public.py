from typing import Annotated, Any

from fastapi import (
    APIRouter,
    File,
    Form,
    HTTPException,
    Path,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Credential
from app.ratelimit import check_ai_quota, limiter, public_limit, upload_limit
from app.schemas import CredentialDetails, VerifyResult
from app.security import DbDep
from app.services import ai as ai_service
from app.services.chain import get_chain
from app.services.forensics import analyse
from app.services.hashing import HASH_PATTERN, sha256_hex
from app.services.qr import qr_png
from app.services.uploads import read_pdf

router = APIRouter(prefix="/api", tags=["public"])
HashPath = Annotated[str, Path(pattern=HASH_PATTERN)]


def verify_hash(db: Session, hash_: str) -> VerifyResult:
    """Verdict from the chain; the database only adds human-readable details."""
    hash_ = hash_.lower()
    chain = get_chain()
    v = chain.verify(hash_)
    details = None
    if v.status != "not_found":
        cred = db.scalar(select(Credential).where(Credential.hash == hash_))
        if cred is not None:
            details = CredentialDetails(
                holder_name=cred.holder_name,
                title=cred.title,
                issued_on=cred.issued_on,
                issuer_name=cred.issuer.name,
                issuer_domain=cred.issuer.domain,
                tx_hash=cred.tx_hash,
            )
    return VerifyResult(
        hash=hash_,
        status=v.status,  # type: ignore[arg-type]
        issuer_address=v.issuer,
        issued_at=v.issued_at,
        details=details,
        verify_url=get_settings().verify_url(hash_),
        contract=chain.address,
    )


def verify_bytes(db: Session, data: bytes, ai: bool = False) -> VerifyResult:
    """Verify an uploaded file; explain not_found with forensics (AI only on request)."""
    result = verify_hash(db, sha256_hex(data))
    if result.status == "not_found":
        forensics = analyse(data)
        if ai:
            forensics.ai = ai_service.review(forensics.text)
        result.forensics = forensics.to_dict()
    return result


@router.post("/verify", response_model=VerifyResult)
@limiter.limit(upload_limit)
async def verify_file(
    request: Request,
    db: DbDep,
    file: Annotated[UploadFile, File()],
    ai: Annotated[bool, Form()] = False,
) -> VerifyResult:
    data = await read_pdf(file)
    if ai:
        check_ai_quota(request)
    return verify_bytes(db, data, ai)


@router.get("/verify/{hash_}", response_model=VerifyResult)
@limiter.limit(public_limit)
def verify_by_hash(request: Request, hash_: HashPath, db: DbDep) -> VerifyResult:
    return verify_hash(db, hash_)


@router.get("/metadata/{hash_}")
@limiter.limit(public_limit)
def metadata(request: Request, hash_: HashPath, db: DbDep) -> dict[str, Any]:
    """ERC-721 metadata. Never includes the holder's name."""
    result = verify_hash(db, hash_)
    if result.status == "not_found":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Credential not found")
    s = get_settings()
    d = result.details
    attributes = [{"trait_type": "status", "value": result.status}]
    if d is not None:
        attributes += [
            {"trait_type": "issuer", "value": d.issuer_name},
            {"trait_type": "title", "value": d.title},
            {"trait_type": "issued_on", "value": d.issued_on.isoformat()},
        ]
    return {
        "name": d.title if d else "noForgery credential",
        "description": "Academic credential anchored on-chain by noForgery. "
        "Verify the original PDF at the external URL.",
        "external_url": result.verify_url,
        "image": s.qr_url(result.hash),
        "attributes": attributes,
    }


@router.get("/qr/{hash_}.png")
@limiter.limit(public_limit)
def qr(request: Request, hash_: HashPath) -> Response:
    url = get_settings().verify_url(hash_.lower())
    return Response(
        qr_png(url), media_type="image/png", headers={"Cache-Control": "public, max-age=86400"}
    )
