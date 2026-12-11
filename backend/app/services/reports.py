"""Read-only queries behind the console dashboards, lists and filters."""

from dataclasses import dataclass, field
from datetime import datetime
from math import ceil
from typing import Any
from urllib.parse import urlencode

from sqlalchemy import Select, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.models import AuditEvent, Credential, Issuer, User

PER_PAGE = 25
CREDENTIAL_STATUSES = {
    "all": "All",
    "active": "Active",
    "revoked": "Revoked",
    "overridden": "High-risk override",
}


@dataclass
class Page:
    items: list[Any]
    total: int
    page: int
    per_page: int = PER_PAGE
    params: dict[str, str] = field(default_factory=dict)

    @property
    def pages(self) -> int:
        return max(1, ceil(self.total / self.per_page))

    @property
    def first(self) -> int:
        return 0 if self.total == 0 else (self.page - 1) * self.per_page + 1

    @property
    def last(self) -> int:
        return min(self.total, self.page * self.per_page)

    def url(self, page: int) -> str:
        query = {k: v for k, v in self.params.items() if v} | (
            {"page": str(page)} if page > 1 else {}
        )
        return "?" + urlencode(query) if query else "?"


def _paginate(db: Session, stmt: Select, page: int, params: dict[str, str]) -> Page:
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    page = min(max(1, page), max(1, ceil(total / PER_PAGE)))
    items = list(db.scalars(stmt.limit(PER_PAGE).offset((page - 1) * PER_PAGE)).unique())
    return Page(items=items, total=total, page=page, params=params)


def _count(db: Session, *where: Any) -> int:
    return db.scalar(select(func.count(Credential.id)).where(*where)) or 0


@dataclass
class CredentialStats:
    total: int
    active: int
    revoked: int
    overridden: int


def credential_stats(db: Session, issuer: Issuer | None = None) -> CredentialStats:
    scope = [Credential.issuer_id == issuer.id] if issuer else []
    total = _count(db, *scope)
    revoked = _count(db, *scope, Credential.revoked_at.is_not(None))
    return CredentialStats(
        total=total,
        active=total - revoked,
        revoked=revoked,
        overridden=_count(db, *scope, Credential.forced.is_(True)),
    )


@dataclass
class PlatformStats:
    issuers_active: int
    issuers_total: int
    users_active: int
    credentials: CredentialStats


def platform_stats(db: Session) -> PlatformStats:
    return PlatformStats(
        issuers_active=db.scalar(select(func.count(Issuer.id)).where(Issuer.active.is_(True))),
        issuers_total=db.scalar(select(func.count(Issuer.id))),
        users_active=db.scalar(select(func.count(User.id)).where(User.active.is_(True))),
        credentials=credential_stats(db),
    )


def search_credentials(
    db: Session,
    *,
    issuer_id: int | None = None,
    q: str = "",
    status: str = "all",
    page: int = 1,
    params: dict[str, str] | None = None,
) -> Page:
    stmt = select(Credential).options(joinedload(Credential.issuer))
    if issuer_id is not None:
        stmt = stmt.where(Credential.issuer_id == issuer_id)
    if term := q.strip():
        like = f"%{term.lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(Credential.holder_name).like(like),
                func.lower(Credential.title).like(like),
                Credential.hash.like(f"%{term.lower().removeprefix('0x')}%"),
            )
        )
    if status == "active":
        stmt = stmt.where(Credential.revoked_at.is_(None))
    elif status == "revoked":
        stmt = stmt.where(Credential.revoked_at.is_not(None))
    elif status == "overridden":
        stmt = stmt.where(Credential.forced.is_(True))
    stmt = stmt.order_by(Credential.created_at.desc(), Credential.id.desc())
    return _paginate(db, stmt, page, params or {})


def recent_credentials(
    db: Session, issuer: Issuer | None = None, limit: int = 5
) -> list[Credential]:
    stmt = select(Credential).options(joinedload(Credential.issuer))
    if issuer is not None:
        stmt = stmt.where(Credential.issuer_id == issuer.id)
    stmt = stmt.order_by(Credential.created_at.desc(), Credential.id.desc()).limit(limit)
    return list(db.scalars(stmt))


def issuers_overview(db: Session) -> list[tuple[Issuer, int, int]]:
    """Every issuer with its credential and user counts, active first."""
    creds = (
        select(Credential.issuer_id, func.count(Credential.id).label("n"))
        .group_by(Credential.issuer_id)
        .subquery()
    )
    users = (
        select(User.issuer_id, func.count(User.id).label("n")).group_by(User.issuer_id).subquery()
    )
    rows = db.execute(
        select(Issuer, func.coalesce(creds.c.n, 0), func.coalesce(users.c.n, 0))
        .outerjoin(creds, creds.c.issuer_id == Issuer.id)
        .outerjoin(users, users.c.issuer_id == Issuer.id)
        .order_by(Issuer.active.desc(), Issuer.name)
    )
    return [(issuer, n_creds, n_users) for issuer, n_creds, n_users in rows]


def users(db: Session) -> list[User]:
    return list(
        db.scalars(
            select(User)
            .options(joinedload(User.issuer))
            .order_by(User.role, User.active.desc(), User.name)
        )
    )


def activity(
    db: Session,
    *,
    issuer_id: int | None = None,
    page: int = 1,
    params: dict[str, str] | None = None,
) -> Page:
    stmt = select(AuditEvent)
    if issuer_id is not None:
        stmt = stmt.where(AuditEvent.issuer_id == issuer_id)
    stmt = stmt.order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
    return _paginate(db, stmt, page, params or {})


def recent_activity(db: Session, limit: int = 8) -> list[AuditEvent]:
    stmt = select(AuditEvent).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
    return list(db.scalars(stmt.limit(limit)))


def last_issued_at(db: Session, issuer: Issuer) -> datetime | None:
    return db.scalar(
        select(func.max(Credential.created_at)).where(Credential.issuer_id == issuer.id)
    )
