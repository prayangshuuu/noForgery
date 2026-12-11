from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base
from app.models.issuer import utcnow

if TYPE_CHECKING:
    from app.models.issuer import Issuer


class Role(StrEnum):
    ADMIN = "admin"
    ISSUER = "issuer"


class User(Base):
    """A person who signs in to a console: a platform admin or a member of an issuer."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(16))
    issuer_id: Mapped[int | None] = mapped_column(
        ForeignKey("issuers.id"), index=True, default=None
    )
    password_hash: Mapped[str] = mapped_column(String(255))
    must_change_password: Mapped[bool] = mapped_column(default=False)
    active: Mapped[bool] = mapped_column(default=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    issuer: Mapped[Issuer | None] = relationship(back_populates="users")

    @property
    def is_admin(self) -> bool:
        return self.role == Role.ADMIN

    @property
    def can_sign_in(self) -> bool:
        if not self.active:
            return False
        if self.role == Role.ISSUER:
            return self.issuer is not None and self.issuer.active
        return True
