"""Passwords, sign-in, role guards, sessions and the operator CLI."""

import io
import re

import pytest

from app.services import passwords
from tests.conftest import ADMIN_EMAIL, ISSUER_EMAIL, PASSWORD, add_user, sign_in

# ------------------------------------------------------------------ passwords


def test_password_hash_round_trip_and_format():
    encoded = passwords.hash_password("a long enough passphrase")
    assert encoded.startswith("scrypt$15$8$1$")
    assert passwords.verify_password("a long enough passphrase", encoded)
    assert not passwords.verify_password("a long enough passphrasE", encoded)
    assert passwords.hash_password("same") != passwords.hash_password("same")  # salted


@pytest.mark.parametrize("encoded", ["", "plain", "bcrypt$x$y$z$a$b", "scrypt$15$8$1$!!$??"])
def test_verify_rejects_malformed_hashes(encoded):
    assert passwords.verify_password("anything", encoded) is False


def test_password_policy():
    assert passwords.problem("short") is not None
    assert passwords.problem(" padded password ") is not None
    assert passwords.problem("x" * 257) is not None
    assert passwords.problem("twelve chars") is None


def test_temporary_passwords_are_readable_and_random():
    first, second = passwords.temporary_password(), passwords.temporary_password()
    assert re.fullmatch(r"([a-zA-Z2-9]{4}-){3}[a-zA-Z2-9]{4}", first)
    assert first != second and not set("0O1lI") & set(first)


# ------------------------------------------------------------------ sign-in


def test_login_page_and_legacy_redirect(client):
    page = client.get("/login")
    assert page.status_code == 200 and 'autocomplete="current-password"' in page.text
    legacy = client.get("/issuer/login", follow_redirects=False)
    assert legacy.status_code == 308 and legacy.headers["location"] == "/login?next=/issuer"


def test_wrong_password_and_unknown_email_look_the_same(client, issuer):
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    client.get("/")
    token = client.cookies["nf_csrf"]
    for email, password in ((ISSUER_EMAIL, "wrong password!"), ("nobody@test.edu", PASSWORD)):
        r = client.post("/login", data={"email": email, "password": password, "csrf_token": token})
        assert r.status_code == 401 and "Incorrect email or password." in r.text
        assert "nf_session" not in r.cookies


def test_login_requires_csrf(client, issuer):
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    client.get("/")
    data = {"email": ISSUER_EMAIL, "password": PASSWORD}
    assert client.post("/login", data=data).status_code == 403
    assert client.post("/login", data={**data, "csrf_token": "forged"}).status_code == 403


def test_session_cookie_flags(client, issuer):
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    client.get("/")
    r = client.post(
        "/login",
        data={"email": ISSUER_EMAIL, "password": PASSWORD, "csrf_token": client.cookies["nf_csrf"]},
        follow_redirects=False,
    )
    cookie = r.headers["set-cookie"].lower()
    assert "nf_session=" in cookie and "httponly" in cookie and "samesite=strict" in cookie


def test_email_is_case_insensitive(client, issuer):
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    sign_in(client, ISSUER_EMAIL.upper())
    assert client.get("/issuer", follow_redirects=False).status_code == 200


def test_roles_land_in_their_own_console(client, issuer):
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    add_user("admin", ADMIN_EMAIL)
    client.get("/")
    token = client.cookies["nf_csrf"]
    for email, home in ((ISSUER_EMAIL, "/issuer"), (ADMIN_EMAIL, "/admin")):
        client.cookies.delete("nf_session")
        r = client.post(
            "/login",
            data={"email": email, "password": PASSWORD, "csrf_token": token},
            follow_redirects=False,
        )
        assert r.headers["location"] == home


def test_roles_cannot_cross(client, issuer):
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    sign_in(client, ISSUER_EMAIL)
    r = client.get("/admin")
    assert r.status_code == 403 and "have access" in r.text
    client.cookies.delete("nf_session")
    add_user("admin", ADMIN_EMAIL)
    sign_in(client, ADMIN_EMAIL)
    assert client.get("/issuer").status_code == 403


@pytest.mark.parametrize(
    ("next_", "expected"),
    [
        ("/issuer/credentials?q=x", "/issuer/credentials?q=x"),
        ("//evil.example/issuer", "/issuer"),
        ("https://evil.example", "/issuer"),
        ("/admin", "/issuer"),  # outside this user's console
        ("/issuer\\@evil", "/issuer"),
    ],
)
def test_next_parameter_is_restricted(client, issuer, next_, expected):
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    client.get("/")
    r = client.post(
        "/login",
        data={
            "email": ISSUER_EMAIL,
            "password": PASSWORD,
            "next": next_,
            "csrf_token": client.cookies["nf_csrf"],
        },
        follow_redirects=False,
    )
    assert r.headers["location"] == expected


def test_signed_in_user_skips_login_page(client, issuer):
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    sign_in(client, ISSUER_EMAIL)
    r = client.get("/login", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/issuer"


def test_logout_ends_session(client, issuer):
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    token = sign_in(client, ISSUER_EMAIL)
    r = client.post("/logout", data={"csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?notice=signed-out"
    assert client.get("/issuer", follow_redirects=False).status_code == 303
    assert "You have signed out." in client.get("/login?notice=signed-out").text
    assert "<script" not in client.get("/login?notice=<script>").text.split("<body>")[1]


def test_tampered_session_cookie_is_ignored(client, issuer):
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    sign_in(client, ISSUER_EMAIL)
    client.cookies.set("nf_session", client.cookies["nf_session"] + "x")
    assert client.get("/issuer", follow_redirects=False).status_code == 303


# --------------------------------------------------------------- passwords UI


def _change(client, token, current, new, confirm=None):
    return client.post(
        "/account/password",
        data={
            "current_password": current,
            "new_password": new,
            "confirm_password": new if confirm is None else confirm,
            "csrf_token": token,
        },
        follow_redirects=False,
    )


def test_temporary_password_must_be_changed_first(client, issuer, admin_headers):
    created = client.post(
        "/api/admin/issuers",
        json={"name": "Temp College", "contact_name": "Ada", "contact_email": "ada@temp.edu"},
        headers=admin_headers,
    ).json()
    temporary = created["temporary_password"]
    assert created["contact_email"] == "ada@temp.edu" and temporary
    client.get("/")
    token = client.cookies["nf_csrf"]
    r = client.post(
        "/login",
        data={"email": "ada@temp.edu", "password": temporary, "csrf_token": token},
        follow_redirects=False,
    )
    assert r.headers["location"] == "/account/password"
    assert client.get("/issuer", follow_redirects=False).headers["location"] == "/account/password"
    assert "Set a new password" in client.get("/account/password").text

    assert _change(client, token, temporary, "too short").status_code == 422
    assert _change(client, token, temporary, "mismatch one here", "mismatch two").status_code == 422
    assert _change(client, token, "not the temp one", "a fine new password").status_code == 400
    assert _change(client, token, temporary, temporary).status_code == 422
    done = _change(client, token, temporary, "a fine new password")
    assert done.headers["location"] == "/issuer?notice=password-changed"
    assert client.get("/issuer", follow_redirects=False).status_code == 200


def test_password_change_ends_other_sessions(client, issuer):
    from fastapi.testclient import TestClient

    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    token = sign_in(client, ISSUER_EMAIL)
    other = TestClient(client.app)
    sign_in(other, ISSUER_EMAIL)
    assert other.get("/issuer", follow_redirects=False).status_code == 200
    assert _change(client, token, PASSWORD, "another long password").status_code == 303
    assert client.get("/issuer", follow_redirects=False).status_code == 200  # re-issued
    assert other.get("/issuer", follow_redirects=False).status_code == 303


# ------------------------------------------------------------------- CLI


def test_cli_create_admin_and_reset_password(client, monkeypatch, capsys):
    from app import cli

    monkeypatch.setattr("sys.stdin", io.StringIO("operator password\n"))
    assert (
        cli.main(
            ["create-admin", "--email", "Ops@Example.edu", "--name", "Ops", "--password-stdin"]
        )
        == 0
    )
    assert "ops@example.edu created" in capsys.readouterr().out
    sign_in(client, "ops@example.edu", "operator password")
    assert client.get("/admin", follow_redirects=False).status_code == 200

    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert (
        cli.main(["create-admin", "--email", "x@example.edu", "--name", "X", "--password-stdin"])
        == 1
    )
    monkeypatch.setattr("sys.stdin", io.StringIO("operator password\n"))
    assert (
        cli.main(
            ["create-admin", "--email", "ops@example.edu", "--name", "Ops", "--password-stdin"]
        )
        == 1
    )
    assert "already exists" in capsys.readouterr().err

    monkeypatch.setattr("sys.stdin", io.StringIO("a brand new password\n"))
    assert cli.main(["reset-password", "--email", "ops@example.edu", "--password-stdin"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("a brand new password\n"))
    assert cli.main(["reset-password", "--email", "none@example.edu", "--password-stdin"]) == 1
    client.cookies.delete("nf_session")
    sign_in(client, "ops@example.edu", "a brand new password")
