"""Issuance and revocation shared by the JSON API and the HTML dashboard."""

import logging
from datetime import UTC, date, datetime
from typing import Any

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Credential, Issuer, User
from app.services import ai, audit, crypto
from app.services.chain import get_chain
from app.services.forensics import analyse
from app.services.hashing import sha256_hex

log = logging.getLogger(__name__)


class IssuanceError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


class HighRiskError(Exception):
    """Forensics rated the file high risk and the caller did not pass force."""

    detail = (
        "High tampering risk: this file looks modified. Check it, then resend with "
        "force=true to issue anyway."
    )

    def __init__(self, forensics: dict[str, Any]):
        super().__init__(self.detail)
        self.forensics = forensics


def issue(
    db: Session,
    issuer: Issuer,
    data: bytes,
    *,
    holder_name: str,
    title: str,
    issued_on: date,
    force: bool = False,
    actor: User | None = None,
    request: Request | None = None,
) -> Credential:
    """Anchor a credential. `actor` is the console user; API calls act as the issuer."""
    if not data:
        raise IssuanceError(422, "Empty file")
    hash_ = sha256_hex(data)
    if db.scalar(select(Credential.id).where(Credential.hash == hash_)):
        raise IssuanceError(409, "Credential already issued")

    forensics = analyse(data)
    if ai.enabled():
        forensics.ai = ai.review(forensics.text)
    if forensics.risk == "high" and not force:
        raise HighRiskError(forensics.to_dict())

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
    note = " with a high-risk override" if cred.forced else ""
    audit.record(
        db,
        "credential.issued",
        f"Issued {title} for {holder_name}{note}",
        actor=actor or issuer,
        issuer=issuer,
        request=request,
    )
    db.commit()
    log.info(
        "credential issued issuer=%s hash=%s risk=%s forced=%s",
        issuer.id,
        hash_,
        forensics.risk,
        cred.forced,
    )
    return cred


def revoke(
    db: Session,
    issuer: Issuer,
    hash_: str,
    *,
    actor: User | None = None,
    request: Request | None = None,
) -> Credential:
    hash_ = hash_.lower()
    cred = db.scalar(select(Credential).where(Credential.hash == hash_))
    if cred is None:
        raise IssuanceError(404, "Credential not found")
    if cred.issuer_id != issuer.id:
        raise IssuanceError(403, "Not your credential")
    if cred.revoked_at is not None:
        raise IssuanceError(409, "Credential already revoked")
    get_chain().revoke(crypto.decrypt(issuer.encrypted_key), hash_)
    cred.revoked_at = datetime.now(UTC)
    audit.record(
        db,
        "credential.revoked",
        f"Revoked {cred.title} for {cred.holder_name}",
        actor=actor or issuer,
        issuer=issuer,
        request=request,
    )
    db.commit()
    log.info("credential revoked issuer=%s hash=%s", issuer.id, hash_)
    return cred


def list_for(db: Session, issuer: Issuer) -> list[Credential]:
    return list(
        db.scalars(
            select(Credential)
            .where(Credential.issuer_id == issuer.id)
            .order_by(Credential.created_at.desc(), Credential.id.desc())
        )
    )
