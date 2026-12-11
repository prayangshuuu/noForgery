"""Server-rendered UI via TestClient: pages, HTMX partials, auth redirects, CSRF."""

import re

from tests.conftest import make_pdf
from tests.pdfs import build_pdf

HX = {"HX-Request": "true"}
TAMPERED = b"%PDF-1.4\n% ui\n1 0 obj << >> endobj\n%%EOF\nedited %%EOF"


def csrf(client) -> str:
    client.get("/")
    return client.cookies["nf_csrf"]


def login(client, api_key: str) -> str:
    token = csrf(client)
    r = client.post(
        "/issuer/login",
        data={"api_key": api_key, "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"] == "/issuer"
    return token


def ui_issue(client, token: str, pdf: bytes, **extra) -> object:
    data = {"holder_name": "Ada Lovelace", "title": "BSc Mathematics", "issued_on": "2026-06-30"}
    data.update(extra)
    return client.post(
        "/issuer/issue",
        files={"file": ("c.pdf", pdf, "application/pdf")},
        data=data,
        headers={**HX, "X-CSRF-Token": token},
    )


# ------------------------------------------------------------------ public


def test_home_page(client):
    r = client.get("/")
    assert r.status_code == 200
    assert 'aria-live="polite"' in r.text and 'id="verify-file-form"' in r.text
    assert '<label for="hash">' in r.text and 'class="skip-link"' in r.text
    assert "nf_csrf" in r.cookies
    assert "/static/vendor/htmx.min.js" in r.text and "<script>" not in r.text


def test_static_assets(client):
    assert client.get("/static/vendor/htmx.min.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


def test_hash_form_htmx_partial_and_push_url(client):
    h = "0x" + "c" * 64
    r = client.post("/verify/hash", data={"hash": h.upper().replace("0X", "0x")}, headers=HX)
    assert r.status_code == 200 and "<html" not in r.text
    assert "Not found" in r.text and r.headers["HX-Push-Url"] == f"/v/{h}"


def test_hash_form_without_js_redirects(client):
    h = "0x" + "d" * 64
    r = client.post("/verify/hash", data={"hash": h}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"/v/{h}"


def test_hash_form_invalid(client):
    r = client.post("/verify/hash", data={"hash": "nope"}, headers=HX)
    assert r.status_code == 422 and 'role="alert"' in r.text


def test_deep_link_valid_credential(client, issuer):
    token = login(client, issuer["api_key"])
    pdf = make_pdf()
    r = ui_issue(client, token, pdf)
    h = re.search(r"0x[0-9a-f]{64}", r.text).group()
    page = client.get(f"/v/{h}")
    assert page.status_code == 200
    assert "Valid" in page.text and "Ada Lovelace" in page.text
    assert "This proves the document, not the identity" in page.text


def test_deep_link_invalid_hash(client):
    assert client.get("/v/not-a-hash").status_code == 404


def test_file_upload_not_found_shows_forensics(client):
    r = client.post(
        "/verify/file",
        files={"file": ("x.pdf", TAMPERED + b"1", "application/pdf")},
        headers=HX,
    )
    assert r.status_code == 200
    assert "Not found" in r.text and "Document forensics" in r.text
    assert "Incremental saves" in r.text and "High risk" in r.text
    assert "Run AI review" not in r.text  # AI disabled


def test_file_upload_full_page_without_js(client):
    r = client.post("/verify/file", files={"file": ("x.pdf", build_pdf(), "application/pdf")})
    assert r.status_code == 200 and "<html" in r.text and "Not found" in r.text


def test_file_upload_missing_file(client):
    r = client.post("/verify/file", data={}, headers=HX)
    assert r.status_code == 422 and "Choose a PDF" in r.text


# ------------------------------------------------------------------ issuer


def test_dashboard_requires_login(client):
    for path in ("/issuer", "/issuer/credentials/0x" + "a" * 64 + "/slip"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/issuer/login"


def test_login_rejects_bad_key(client):
    token = csrf(client)
    r = client.post("/issuer/login", data={"api_key": "nf_bad", "csrf_token": token})
    assert r.status_code == 401 and "Invalid API key" in r.text


def test_login_requires_csrf(client, issuer):
    client.get("/")
    r = client.post("/issuer/login", data={"api_key": issuer["api_key"]})
    assert r.status_code == 403
    r = client.post("/issuer/login", data={"api_key": issuer["api_key"], "csrf_token": "forged"})
    assert r.status_code == 403


def test_session_cookie_flags(client, issuer):
    token = csrf(client)
    r = client.post(
        "/issuer/login",
        data={"api_key": issuer["api_key"], "csrf_token": token},
        follow_redirects=False,
    )
    cookie = r.headers["set-cookie"].lower()
    assert "nf_session=" in cookie and "httponly" in cookie and "samesite=strict" in cookie


def test_dashboard_issue_list_and_slip(client, issuer):
    token = login(client, issuer["api_key"])
    dash = client.get("/issuer")
    assert "Test University" in dash.text and 'name="csrf_token"' in dash.text

    r = ui_issue(client, token, make_pdf(), holder_name="Grace Hopper")
    assert r.status_code == 201 and "Issued." in r.text
    assert 'hx-swap-oob="true"' in r.text and "Grace Hopper" in r.text
    h = re.search(r"0x[0-9a-f]{64}", r.text).group()

    slip = client.get(f"/issuer/credentials/{h}/slip")
    assert slip.status_code == 200 and f"/api/qr/{h}.png" in slip.text
    assert "Grace Hopper" not in slip.text and "data-print" in slip.text
    assert "Grace Hopper" in client.get(f"/issuer/credentials/{h}/slip?holder=true").text


def test_issue_requires_csrf(client, issuer):
    login(client, issuer["api_key"])
    r = client.post(
        "/issuer/issue",
        files={"file": ("c.pdf", make_pdf(), "application/pdf")},
        data={"holder_name": "A", "title": "T", "issued_on": "2026-01-01"},
        headers=HX,
    )
    assert r.status_code == 403


def test_issue_high_risk_then_force(client, issuer):
    token = login(client, issuer["api_key"])
    pdf = TAMPERED + b"2"
    r = ui_issue(client, token, pdf)
    assert r.status_code == 422 and "high tampering risk" in r.text.lower()
    assert 'name="force" value="true"' in r.text
    r = ui_issue(client, token, pdf, force="true")
    assert r.status_code == 201 and "high-risk override recorded" in r.text


def test_issue_validation_error(client, issuer):
    token = login(client, issuer["api_key"])
    r = ui_issue(client, token, make_pdf(), holder_name="")
    assert r.status_code == 422 and "required" in r.text


def test_revoke_flow(client, issuer):
    token = login(client, issuer["api_key"])
    h = re.search(r"0x[0-9a-f]{64}", ui_issue(client, token, make_pdf()).text).group()

    confirm = client.get(f"/issuer/credentials/{h}/revoke", headers=HX)
    assert "Confirm revoke" in confirm.text and "<html" not in confirm.text
    full = client.get(f"/issuer/credentials/{h}/revoke")
    assert "<html" in full.text and "Confirm revoke" in full.text

    assert client.post(f"/issuer/credentials/{h}/revoke", headers=HX).status_code == 403
    row = client.post(f"/issuer/credentials/{h}/revoke", headers={**HX, "X-CSRF-Token": token})
    assert row.status_code == 200 and f'id="row-{h}"' in row.text and "Revoked" in row.text
    assert "Revoked" in client.get(f"/v/{h}").text


def test_rotated_key_ends_session(client, issuer, admin_headers):
    login(client, issuer["api_key"])
    assert client.get("/issuer", follow_redirects=False).status_code == 200
    client.post(f"/api/admin/issuers/{issuer['id']}/rotate-key", headers=admin_headers)
    assert client.get("/issuer", follow_redirects=False).status_code == 303


def test_logout(client, issuer):
    token = login(client, issuer["api_key"])
    r = client.post("/issuer/logout", data={"csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303
    assert client.get("/issuer", follow_redirects=False).status_code == 303
