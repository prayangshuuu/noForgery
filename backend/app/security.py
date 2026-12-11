import hashlib
import hmac
import secrets
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import get_db
from app.models import Issuer

API_KEY_PREFIX = "nf_"


def new_api_key() -> str:
    return API_KEY_PREFIX + secrets.token_urlsafe(32)


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def require_admin(
    settings: Annotated[Settings, Depends(get_settings)],
    x_admin_token: Annotated[str, Header()] = "",
) -> None:
    expected = settings.admin_token.get_secret_value()
    if not expected or not hmac.compare_digest(x_admin_token.encode(), expected.encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid admin token")


def issuer_for_key(db: Session, key: str) -> Issuer | None:
    if not key:
        return None
    return db.scalar(
        select(Issuer).where(Issuer.api_key_hash == hash_api_key(key), Issuer.active.is_(True))
    )


def require_issuer(
    db: Annotated[Session, Depends(get_db)],
    x_api_key: Annotated[str, Header()] = "",
) -> Issuer:
    issuer = issuer_for_key(db, x_api_key)
    if issuer is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid API key")
    return issuer


AdminDep = Annotated[None, Depends(require_admin)]
IssuerDep = Annotated[Issuer, Depends(require_issuer)]
DbDep = Annotated[Session, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings)]
