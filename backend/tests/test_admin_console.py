"""Admin console against Hardhat: issuers, users, credentials, activity and guards."""

import re

from tests.conftest import ADMIN_EMAIL, PASSWORD, add_user, issue, make_pdf, sign_in

SECRET_RE = re.compile(r'<code id="(api-key|temp-password)"[^>]*>([^<]+)</code>')


def secrets_in(html: str) -> dict[str, str]:
    return dict(SECRET_RE.findall(html))


def post(client, url: str, token: str, **data):
    return client.post(url, data={**data, "csrf_token": token}, follow_redirects=False)


def create_issuer(client, token: str, **fields) -> tuple[int, dict[str, str]]:
    data = {"name": "Console University", "domain": "console.edu"} | fields
    r = post(client, "/admin/issuers", token, **data)
    assert r.status_code == 201, r.text
    issuer_id = int(re.search(r'href="/admin/issuers/(\d+)"', r.text).group(1))
    return issuer_id, secrets_in(r.text)


def test_admin_pages_render(client, admin_session):
    for path, text in (
        ("/admin", "Blockchain"),
        ("/admin/issuers", "No issuers yet"),
        ("/admin/issuers/new", "First console user"),
        ("/admin/credentials", "No credentials match"),
        ("/admin/users", ADMIN_EMAIL),
        ("/admin/activity", "Signed in"),
    ):
        r = client.get(path)
        assert r.status_code == 200 and text in r.text, path
    assert "Connected" in client.get("/admin").text


def test_create_issuer_with_first_user(client, admin_session):
    issuer_id, shown = create_issuer(
        client, admin_session, contact_name="Grace Hopper", contact_email="grace@console.edu"
    )
    assert shown["api-key"].startswith("nf_") and shown["temp-password"]
    assert (
        client.get("/api/credentials", headers={"X-API-Key": shown["api-key"]}).status_code == 200
    )

    detail = client.get(f"/admin/issuers/{issuer_id}")
    assert "grace@console.edu" in detail.text and "Temporary password" in detail.text
    assert "Granted" in detail.text  # issuer role on-chain

    client.cookies.delete("nf_session")
    r = client.post(
        "/login",
        data={
            "email": "grace@console.edu",
            "password": shown["temp-password"],
            "csrf_token": admin_session,
        },
        follow_redirects=False,
    )
    assert r.headers["location"] == "/account/password"


def test_create_issuer_validates_before_touching_the_chain(client, admin_session):
    r = post(client, "/admin/issuers", admin_session, name="", domain="")
    assert r.status_code == 422 and "Enter the institution" in r.text
    r = post(client, "/admin/issuers", admin_session, name="X", contact_name="Only Name")
    assert r.status_code == 422 and "both the name and the email" in r.text
    r = post(
        client,
        "/admin/issuers",
        admin_session,
        name="X",
        contact_name="Dup",
        contact_email=ADMIN_EMAIL,
    )
    assert r.status_code == 409 and "already exists" in r.text
    assert "No issuers yet" in client.get("/admin/issuers").text


def test_edit_issuer_details(client, admin_session):
    issuer_id, _ = create_issuer(client, admin_session)
    r = post(
        client,
        f"/admin/issuers/{issuer_id}/details",
        admin_session,
        name="Renamed University",
        domain="https://renamed.edu/",
    )
    assert r.headers["location"] == f"/admin/issuers/{issuer_id}?notice=issuer-updated"
    page = client.get(r.headers["location"]).text
    assert "Renamed University" in page and "renamed.edu" in page and "updated" in page
    bad = post(client, f"/admin/issuers/{issuer_id}/details", admin_session, name=" ")
    assert bad.status_code == 422


def test_rotate_key_from_console(client, admin_session):
    issuer_id, shown = create_issuer(client, admin_session)
    confirm = client.get(f"/admin/issuers/{issuer_id}/rotate-key")
    assert "Rotate the API key?" in confirm.text
    r = post(client, f"/admin/issuers/{issuer_id}/rotate-key", admin_session)
    new_key = secrets_in(r.text)["api-key"]
    assert new_key != shown["api-key"]
    assert (
        client.get("/api/credentials", headers={"X-API-Key": shown["api-key"]}).status_code == 401
    )
    assert client.get("/api/credentials", headers={"X-API-Key": new_key}).status_code == 200


def test_remove_and_reinstate_issuer(client, admin_session):
    issuer_id, shown = create_issuer(client, admin_session)
    h = issue(client, shown["api-key"], make_pdf())["json"]["hash"]
    assert "Remove this issuer?" in client.get(f"/admin/issuers/{issuer_id}/remove").text

    r = post(client, f"/admin/issuers/{issuer_id}/remove", admin_session)
    assert r.headers["location"].endswith("notice=issuer-removed")
    assert client.get(f"/api/verify/{h}").json()["status"] == "issuer_revoked"
    assert post(client, f"/admin/issuers/{issuer_id}/remove", admin_session).status_code == 409

    r = post(client, f"/admin/issuers/{issuer_id}/reinstate", admin_session)
    assert r.headers["location"].endswith("notice=issuer-reinstated")
    assert client.get(f"/api/verify/{h}").json()["status"] == "valid"
    assert post(client, f"/admin/issuers/{issuer_id}/reinstate", admin_session).status_code == 409


def test_issuer_users_add_reset_deactivate(client, admin_session):
    issuer_id, _ = create_issuer(client, admin_session)
    r = post(
        client,
        f"/admin/issuers/{issuer_id}/users",
        admin_session,
        name="Alan Turing",
        email="alan@console.edu",
    )
    assert r.status_code == 201 and "alan@console.edu" in r.text
    dup = post(
        client,
        f"/admin/issuers/{issuer_id}/users",
        admin_session,
        name="Alan Again",
        email="ALAN@console.edu",
    )
    assert dup.status_code == 409 and "already exists" in dup.text

    users = client.get("/admin/users").text
    user_id = int(re.search(r"/admin/users/(\d+)/deactivate", users).group(1))
    reset = post(client, f"/admin/users/{user_id}/reset-password", admin_session)
    assert secrets_in(reset.text)["temp-password"]

    r = post(client, f"/admin/users/{user_id}/deactivate", admin_session)
    assert r.headers["location"] == f"/admin/issuers/{issuer_id}?notice=user-deactivated"
    assert "Inactive" in client.get(f"/admin/issuers/{issuer_id}").text
    r = post(client, f"/admin/users/{user_id}/activate", admin_session)
    assert r.headers["location"].endswith("notice=user-activated")


def test_deactivated_user_is_signed_out(client, admin_session, issuer):
    from fastapi.testclient import TestClient

    user_id = add_user("issuer", "staff@test.edu", issuer["id"])
    other = TestClient(client.app)
    sign_in(other, "staff@test.edu")
    assert other.get("/issuer", follow_redirects=False).status_code == 200
    post(client, f"/admin/users/{user_id}/deactivate", admin_session)
    assert other.get("/issuer", follow_redirects=False).status_code == 303


def user_id(email: str) -> int:
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from app.db import get_engine
    from app.models import User

    with Session(get_engine()) as db:
        return db.scalar(select(User.id).where(User.email == email))


def test_admin_accounts_and_safety_rails(client, admin_session):
    r = post(client, "/admin/users", admin_session, name="Second Admin", email="two@noforgery.test")
    assert r.status_code == 201 and secrets_in(r.text)["temp-password"]
    bad = post(client, "/admin/users", admin_session, name="Bad", email="not-an-email")
    assert bad.status_code == 422 and "valid email" in bad.text

    me = user_id(ADMIN_EMAIL)
    assert f"/admin/users/{me}/deactivate" not in client.get("/admin/users").text
    r = post(client, f"/admin/users/{me}/deactivate", admin_session)
    assert r.status_code == 400 and "your own account" in r.text


def test_last_active_admin_is_kept(client):
    import pytest
    from sqlalchemy.orm import Session

    from app.db import get_engine
    from app.models import User
    from app.services import accounts

    only = add_user("admin", ADMIN_EMAIL)
    with Session(get_engine()) as db:
        target = db.get(User, only)
        operator = User(id=-1, email="cli@noforgery.test", role="admin")  # not persisted
        with pytest.raises(accounts.AccountError, match="at least one active admin"):
            accounts.set_active(db, target, False, actor=operator, request=None)


def test_credentials_search_across_issuers(client, admin_session, issuer):
    issue(client, issuer["api_key"], make_pdf(), holder_name="Rosalind Franklin")
    issue(client, issuer["api_key"], make_pdf(), holder_name="Marie Curie")
    page = client.get("/admin/credentials", params={"q": "franklin"}).text
    assert "Rosalind Franklin" in page and "Marie Curie" not in page
    page = client.get("/admin/credentials", params={"issuer": str(issuer["id"])}).text
    assert "Rosalind Franklin" in page and "Marie Curie" in page
    assert "Showing 1–2 of 2 credentials" in page
    page = client.get("/admin/credentials", params={"status": "revoked"}).text
    assert "No credentials match" in page


def test_activity_log_records_actions(client, admin_session, issuer):
    issue(client, issuer["api_key"], make_pdf(), title="BSc Logged")
    client.post("/logout", data={"csrf_token": admin_session})
    client.post(
        "/login", data={"email": ADMIN_EMAIL, "password": "wrong", "csrf_token": admin_session}
    )
    sign_in(client, ADMIN_EMAIL, PASSWORD)
    log = client.get("/admin/activity").text
    for text in (
        "Issuer added",
        "Admin API",
        "Credential issued",
        "Issued BSc Logged for Ada Lovelace",
        "API key · Test University",
        "Failed sign-in for admin@noforgery.test",
        "Signed out",
        "testclient",
    ):
        assert text in log, text
    by_issuer = client.get("/admin/activity", params={"issuer": str(issuer["id"])}).text
    assert "Issued BSc Logged" in by_issuer and "Failed sign-in" not in by_issuer


def test_unknown_issuer_and_user_are_404(client, admin_session):
    assert client.get("/admin/issuers/999").status_code == 404
    assert post(client, "/admin/users/999/reset-password", admin_session).status_code == 404


def test_admin_actions_require_csrf(client, admin_session):
    r = client.post("/admin/users", data={"name": "X", "email": "x@noforgery.test"})
    assert r.status_code == 403
