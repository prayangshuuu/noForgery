"""End-to-end tests against a live Hardhat node (started by the `hardhat` fixture)."""

import hashlib

from tests.conftest import issue, make_pdf


def sha(data: bytes) -> str:
    return "0x" + hashlib.sha256(data).hexdigest()


def verify_file(client, pdf: bytes) -> dict:
    r = client.post("/api/verify", files={"file": ("x.pdf", pdf, "application/pdf")})
    assert r.status_code == 200, r.text
    return r.json()


def test_issue_and_verify_valid(client, issuer):
    pdf = make_pdf()
    res = issue(client, issuer["api_key"], pdf)
    assert res["status_code"] == 201, res
    body = res["json"]
    assert body["hash"] == sha(pdf)
    assert body["tx_hash"].startswith("0x") and int(body["token_id"]) == int(sha(pdf), 16)
    assert body["verify_url"] == f"http://testserver/v/{sha(pdf)}"

    by_file = verify_file(client, pdf)
    assert by_file["status"] == "valid"
    assert by_file["issuer_address"] == issuer["address"]
    assert by_file["details"]["holder_name"] == "Ada Lovelace"
    assert by_file["details"]["issuer_name"] == "Test University"

    by_hash = client.get(f"/api/verify/{sha(pdf).upper().replace('0X', '0x')}").json()
    assert by_hash["status"] == "valid" and by_hash["hash"] == sha(pdf)


def test_unknown_file_not_found(client):
    res = verify_file(client, make_pdf())
    assert res["status"] == "not_found"
    assert res["details"] is None and res["issuer_address"] is None


def test_revoke(client, issuer):
    pdf = make_pdf()
    h = issue(client, issuer["api_key"], pdf)["json"]["hash"]
    r = client.post(f"/api/credentials/{h}/revoke", headers={"X-API-Key": issuer["api_key"]})
    assert r.status_code == 200 and r.json()["revoked_at"]
    assert verify_file(client, pdf)["status"] == "revoked"
    again = client.post(f"/api/credentials/{h}/revoke", headers={"X-API-Key": issuer["api_key"]})
    assert again.status_code == 409


def test_remove_issuer_gives_issuer_revoked(client, issuer, admin_headers):
    pdf = make_pdf()
    issue(client, issuer["api_key"], pdf)
    r = client.delete(f"/api/admin/issuers/{issuer['id']}", headers=admin_headers)
    assert r.status_code == 200 and r.json()["active"] is False
    assert verify_file(client, pdf)["status"] == "issuer_revoked"
    # removed issuer's key no longer works
    assert issue(client, issuer["api_key"])["status_code"] == 401


def test_duplicate_is_conflict(client, issuer, admin_headers):
    pdf = make_pdf()
    assert issue(client, issuer["api_key"], pdf)["status_code"] == 201
    assert issue(client, issuer["api_key"], pdf)["status_code"] == 409
    # another issuer hitting the chain directly also gets 409 (AlreadyIssued revert)
    other = client.post("/api/admin/issuers", json={"name": "Other"}, headers=admin_headers)
    res = issue(client, other.json()["api_key"], pdf)
    assert res["status_code"] == 409


def test_chain_duplicate_maps_custom_error(client, issuer, admin_headers):
    """The DB is wiped but the chain remembers: AlreadyIssued maps to 409."""
    from app.db import get_engine
    from app.models import Credential

    pdf = make_pdf()
    issue(client, issuer["api_key"], pdf)
    with get_engine().begin() as conn:
        conn.execute(Credential.__table__.delete())
    res = issue(client, issuer["api_key"], pdf)
    assert res["status_code"] == 409 and res["json"]["code"] == "AlreadyIssued", res


def test_bad_api_key(client):
    assert issue(client, "nf_wrong")["status_code"] == 401
    assert client.get("/api/credentials").status_code == 401


def test_wrong_admin_token(client):
    for headers in ({}, {"X-Admin-Token": "nope"}):
        assert client.get("/api/admin/issuers", headers=headers).status_code == 401
        r = client.post("/api/admin/issuers", json={"name": "X"}, headers=headers)
        assert r.status_code == 401


def test_cannot_revoke_other_issuers_credential(client, issuer, admin_headers):
    h = issue(client, issuer["api_key"])["json"]["hash"]
    other = client.post("/api/admin/issuers", json={"name": "Other"}, headers=admin_headers)
    r = client.post(f"/api/credentials/{h}/revoke", headers={"X-API-Key": other.json()["api_key"]})
    assert r.status_code == 403
    assert client.get(f"/api/verify/{h}").json()["status"] == "valid"


def test_list_credentials_and_issuers(client, issuer, admin_headers):
    h1 = issue(client, issuer["api_key"])["json"]["hash"]
    h2 = issue(client, issuer["api_key"])["json"]["hash"]
    listed = client.get("/api/credentials", headers={"X-API-Key": issuer["api_key"]}).json()
    assert {c["hash"] for c in listed} == {h1, h2}
    issuers = client.get("/api/admin/issuers", headers=admin_headers).json()
    assert issuers[0]["address"] == issuer["address"]
    assert "api_key" not in issuers[0] and "encrypted_key" not in issuers[0]


def test_rotate_key(client, issuer, admin_headers):
    r = client.post(f"/api/admin/issuers/{issuer['id']}/rotate-key", headers=admin_headers)
    new_key = r.json()["api_key"]
    assert issue(client, issuer["api_key"])["status_code"] == 401
    assert issue(client, new_key)["status_code"] == 201


def test_private_key_encrypted_at_rest(client, issuer):
    from sqlalchemy import select

    from app.db import get_engine
    from app.models import Issuer

    with get_engine().connect() as conn:
        row = conn.execute(select(Issuer.encrypted_key, Issuer.api_key_hash)).first()
    assert not row.encrypted_key.startswith("0x")
    assert row.api_key_hash != issuer["api_key"]


def test_metadata_has_no_holder_name(client, issuer):
    h = issue(client, issuer["api_key"], holder_name="Grace Hopper")["json"]["hash"]
    r = client.get(f"/api/metadata/{h}")
    assert r.status_code == 200
    assert "Grace Hopper" not in r.text
    traits = {a["trait_type"]: a["value"] for a in r.json()["attributes"]}
    assert traits == {
        "status": "valid",
        "issuer": "Test University",
        "title": "BSc Mathematics",
        "issued_on": "2026-06-30",
    }
    assert client.get(f"/api/metadata/0x{'1' * 64}").status_code == 404


def test_qr_png(client):
    r = client.get(f"/api/qr/0x{'ab' * 32}.png")
    assert r.status_code == 200 and r.headers["content-type"] == "image/png"
    assert r.content.startswith(b"\x89PNG")


def test_invalid_hash_rejected(client):
    assert client.get("/api/verify/0x1234").status_code == 422
    assert client.get(f"/api/verify/{'a' * 64}").status_code == 422


def test_empty_upload_rejected(client, issuer):
    r = client.post("/api/verify", files={"file": ("x.pdf", b"", "application/pdf")})
    assert r.status_code == 422
    r = client.post(
        "/api/credentials",
        files={"file": ("x.pdf", b"", "application/pdf")},
        data={"holder_name": "A", "title": "T", "issued_on": "2026-01-01"},
        headers={"X-API-Key": issuer["api_key"]},
    )
    assert r.status_code == 422
