from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Status = Literal["valid", "revoked", "issuer_revoked", "not_found"]


class IssuerCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    domain: str = Field(default="", max_length=200)


class IssuerOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    domain: str
    address: str
    active: bool
    created_at: datetime


class IssuerCreated(IssuerOut):
    api_key: str


class ApiKeyOut(BaseModel):
    api_key: str


class CredentialOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    hash: str
    holder_name: str
    title: str
    issued_on: date
    tx_hash: str
    token_id: str
    forced: bool
    forensics: dict[str, Any] | None
    revoked_at: datetime | None
    created_at: datetime
    verify_url: str = ""
    qr_url: str = ""


class CredentialDetails(BaseModel):
    holder_name: str
    title: str
    issued_on: date
    issuer_name: str
    issuer_domain: str
    tx_hash: str


class VerifyResult(BaseModel):
    hash: str
    status: Status
    issuer_address: str | None
    issued_at: datetime | None
    details: CredentialDetails | None
    verify_url: str
    contract: str
    forensics: dict[str, Any] | None = None
