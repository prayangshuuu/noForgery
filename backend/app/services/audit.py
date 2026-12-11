"""Append-only activity log. Callers commit; recording never commits on its own."""

from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditEvent, Issuer, User

API_ADMIN_ACTOR = "Admin API"


def client_ip(request: Request | None) -> str:
    if request is None or request.client is None:
        return ""
    return request.client.host[:45]


def actor_label(actor: User | Issuer | str | None) -> str:
    if isinstance(actor, User):
        return actor.email
    if isinstance(actor, Issuer):
        return f"API key · {actor.name}"
    return actor or "System"


def record(
    db: Session,
    action: str,
    summary: str,
    *,
    actor: User | Issuer | str | None = None,
    issuer: Issuer | None = None,
    request: Request | None = None,
) -> AuditEvent:
    event = AuditEvent(
        actor_id=actor.id if isinstance(actor, User) else None,
        actor_label=actor_label(actor)[:254],
        action=action,
        summary=summary[:300],
        issuer_id=issuer.id if issuer is not None else None,
        ip=client_ip(request),
    )
    db.add(event)
    return event


ACTION_LABELS = {
    "auth.sign_in": "Signed in",
    "auth.sign_in_failed": "Failed sign-in",
    "auth.sign_out": "Signed out",
    "account.password_changed": "Changed password",
    "issuer.created": "Issuer added",
    "issuer.updated": "Issuer updated",
    "issuer.removed": "Issuer removed",
    "issuer.reinstated": "Issuer reinstated",
    "issuer.key_rotated": "API key rotated",
    "user.created": "User added",
    "user.password_reset": "Password reset",
    "user.deactivated": "User deactivated",
    "user.activated": "User reactivated",
    "credential.issued": "Credential issued",
    "credential.revoked": "Credential revoked",
}
