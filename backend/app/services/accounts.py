"""Console accounts: creation, sign-in, password changes and activation."""

import re
from datetime import UTC, datetime

from fastapi import Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Issuer, Role, User
from app.services import audit, passwords

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AccountError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def normalize_email(email: str) -> str:
    value = email.strip().lower()
    if len(value) > 254 or not _EMAIL_RE.match(value):
        raise AccountError(422, "Enter a valid email address.")
    return value


def clean_name(name: str) -> str:
    value = " ".join(name.split())
    if not value:
        raise AccountError(422, "Enter a name.")
    if len(value) > 200:
        raise AccountError(422, "Names can be at most 200 characters.")
    return value


def check_email_free(db: Session, email: str) -> str:
    value = normalize_email(email)
    if db.scalar(select(User.id).where(User.email == value)):
        raise AccountError(409, "An account with that email already exists.")
    return value


def create_user(
    db: Session,
    *,
    email: str,
    name: str,
    role: Role,
    issuer: Issuer | None = None,
    password: str | None = None,
    actor: User | str | None = None,
    request: Request | None = None,
    commit: bool = True,
) -> tuple[User, str | None]:
    """Create an account. Without a password, a temporary one is generated and returned once."""
    if role == Role.ISSUER and issuer is None:
        raise AccountError(422, "Issuer accounts must belong to an issuer.")
    if role == Role.ADMIN and issuer is not None:
        raise AccountError(422, "Admin accounts cannot belong to an issuer.")
    value = check_email_free(db, email)
    display_name = clean_name(name)
    temporary = None
    if password is None:
        temporary = password = passwords.temporary_password()
    elif problem := passwords.problem(password):
        raise AccountError(422, problem)
    user = User(
        email=value,
        name=display_name,
        role=role.value,
        issuer=issuer,
        password_hash=passwords.hash_password(password),
        must_change_password=temporary is not None,
    )
    db.add(user)
    db.flush()
    kind = f"console user {value} for {issuer.name}" if issuer else f"admin {value}"
    audit.record(
        db,
        "user.created",
        f"Added {kind}",
        actor=actor,
        issuer=issuer,
        request=request,
    )
    if commit:
        db.commit()
    return user, temporary


def authenticate(db: Session, email: str, password: str) -> User | None:
    """The account for these credentials if it may sign in. Runs in near-constant time."""
    try:
        value = normalize_email(email)
    except AccountError:
        passwords.burn_time(password)
        return None
    user = db.scalar(select(User).where(User.email == value))
    if user is None:
        passwords.burn_time(password)
        return None
    if not passwords.verify_password(password, user.password_hash) or not user.can_sign_in:
        return None
    return user


def record_sign_in(db: Session, user: User, request: Request) -> None:
    user.last_login_at = datetime.now(UTC)
    where = "admin console" if user.is_admin else f"{user.issuer.name} issuer console"
    audit.record(
        db,
        "auth.sign_in",
        f"Signed in to the {where}",
        actor=user,
        issuer=user.issuer,
        request=request,
    )
    db.commit()


def record_failed_sign_in(db: Session, email: str, request: Request) -> None:
    attempted = " ".join(email.split())[:200] or "(empty)"
    audit.record(db, "auth.sign_in_failed", f"Failed sign-in for {attempted}", request=request)
    db.commit()


def _set_password(user: User, password: str, *, temporary: bool) -> None:
    user.password_hash = passwords.hash_password(password)
    user.must_change_password = temporary


def change_password(
    db: Session, user: User, *, current: str, new: str, confirm: str, request: Request
) -> None:
    if not passwords.verify_password(current, user.password_hash):
        raise AccountError(400, "Your current password is incorrect.")
    if new != confirm:
        raise AccountError(422, "The new passwords do not match.")
    if new == current:
        raise AccountError(422, "Choose a password that is different from the current one.")
    if problem := passwords.problem(new):
        raise AccountError(422, problem)
    _set_password(user, new, temporary=False)
    audit.record(
        db,
        "account.password_changed",
        "Changed own password",
        actor=user,
        issuer=user.issuer,
        request=request,
    )
    db.commit()


def reset_password(db: Session, user: User, *, actor: User, request: Request) -> str:
    """Replace the password with a temporary one that must be changed at next sign-in."""
    temporary = passwords.temporary_password()
    _set_password(user, temporary, temporary=True)
    audit.record(
        db,
        "user.password_reset",
        f"Reset the password of {user.email}",
        actor=actor,
        issuer=user.issuer,
        request=request,
    )
    db.commit()
    return temporary


def active_admin_count(db: Session) -> int:
    return db.scalar(
        select(func.count(User.id)).where(User.role == Role.ADMIN, User.active.is_(True))
    )


def set_active(db: Session, user: User, active: bool, *, actor: User, request: Request) -> None:
    if user.active == active:
        raise AccountError(409, "The account is already " + ("active." if active else "inactive."))
    if not active:
        if user.id == actor.id:
            raise AccountError(400, "You cannot deactivate your own account.")
        if user.is_admin and active_admin_count(db) <= 1:
            raise AccountError(400, "Keep at least one active admin.")
    user.active = active
    action, verb = (
        ("user.activated", "Reactivated") if active else ("user.deactivated", "Deactivated")
    )
    audit.record(
        db, action, f"{verb} {user.email}", actor=actor, issuer=user.issuer, request=request
    )
    db.commit()
