"""Issuer lifecycle shared by the admin API and the admin console."""

import logging
from dataclasses import dataclass

from eth_account import Account
from fastapi import Request
from sqlalchemy.orm import Session

from app.models import Issuer, Role, User
from app.security import hash_api_key, new_api_key
from app.services import accounts, audit, crypto
from app.services.chain import get_chain

log = logging.getLogger(__name__)
Actor = User | str


class IssuerError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


@dataclass
class CreatedIssuer:
    issuer: Issuer
    api_key: str
    user: User | None = None
    temporary_password: str | None = None


def _clean(name: str, domain: str) -> tuple[str, str]:
    value = " ".join(name.split())
    if not value:
        raise IssuerError(422, "Enter the institution's name.")
    if len(value) > 200:
        raise IssuerError(422, "Names can be at most 200 characters.")
    host = domain.strip().lower().removeprefix("https://").removeprefix("http://").strip("/")
    if len(host) > 200 or " " in host:
        raise IssuerError(422, "Enter a domain such as university.edu.")
    return value, host


def create(
    db: Session,
    *,
    name: str,
    domain: str = "",
    contact_name: str = "",
    contact_email: str = "",
    actor: Actor,
    request: Request | None = None,
) -> CreatedIssuer:
    """Register an institution on-chain with a funded wallet, an API key and, optionally,
    its first console user. Input is validated before anything is written to the chain."""
    name, domain = _clean(name, domain)
    if contact_email or contact_name:
        try:
            accounts.check_email_free(db, contact_email)
            accounts.clean_name(contact_name)
        except accounts.AccountError as exc:
            raise IssuerError(exc.status, exc.detail) from exc

    chain = get_chain()
    account = Account.create()
    api_key = new_api_key()
    issuer = Issuer(
        name=name,
        domain=domain,
        address=account.address,
        encrypted_key=crypto.encrypt(account.key.to_0x_hex()),
        api_key_hash=hash_api_key(api_key),
    )
    chain.fund(account.address)
    chain.add_issuer(account.address, name)
    db.add(issuer)
    db.flush()
    audit.record(
        db, "issuer.created", f"Added issuer {name}", actor=actor, issuer=issuer, request=request
    )
    created = CreatedIssuer(issuer=issuer, api_key=api_key)
    if contact_email:
        created.user, created.temporary_password = accounts.create_user(
            db,
            email=contact_email,
            name=contact_name,
            role=Role.ISSUER,
            issuer=issuer,
            actor=actor,
            request=request,
            commit=False,
        )
    db.commit()
    log.info("issuer created id=%s address=%s", issuer.id, issuer.address)
    return created


def update(
    db: Session, issuer: Issuer, *, name: str, domain: str, actor: Actor, request: Request
) -> None:
    issuer.name, issuer.domain = _clean(name, domain)
    audit.record(
        db,
        "issuer.updated",
        f"Updated the details of {issuer.name}",
        actor=actor,
        issuer=issuer,
        request=request,
    )
    db.commit()


def remove(db: Session, issuer: Issuer, *, actor: Actor, request: Request | None = None) -> None:
    """Revoke the issuer role on-chain: every credential it issued stops verifying as valid."""
    if not issuer.active:
        raise IssuerError(409, "This issuer has already been removed.")
    chain = get_chain()
    if chain.is_issuer(issuer.address):
        chain.remove_issuer(issuer.address)
    issuer.active = False
    audit.record(
        db,
        "issuer.removed",
        f"Removed issuer {issuer.name}",
        actor=actor,
        issuer=issuer,
        request=request,
    )
    db.commit()
    log.info("issuer removed id=%s", issuer.id)


def reinstate(db: Session, issuer: Issuer, *, actor: Actor, request: Request) -> None:
    """Grant the issuer role again; its existing credentials verify as valid again."""
    if issuer.active:
        raise IssuerError(409, "This issuer is already active.")
    chain = get_chain()
    if not chain.is_issuer(issuer.address):
        chain.add_issuer(issuer.address, issuer.name)
    issuer.active = True
    audit.record(
        db,
        "issuer.reinstated",
        f"Reinstated issuer {issuer.name}",
        actor=actor,
        issuer=issuer,
        request=request,
    )
    db.commit()
    log.info("issuer reinstated id=%s", issuer.id)


def rotate_key(
    db: Session, issuer: Issuer, *, actor: Actor | Issuer, request: Request | None = None
) -> str:
    """Issue a new API key; the previous key stops working immediately."""
    api_key = new_api_key()
    issuer.api_key_hash = hash_api_key(api_key)
    audit.record(
        db,
        "issuer.key_rotated",
        f"Rotated the API key of {issuer.name}",
        actor=actor,
        issuer=issuer,
        request=request,
    )
    db.commit()
    log.info("issuer api key rotated id=%s", issuer.id)
    return api_key
