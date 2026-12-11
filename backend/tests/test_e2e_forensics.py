"""Forensics integration against the live Hardhat node."""

import json
import uuid

import httpx

from app.services import ai
from tests.conftest import clear_caches, issue
from tests.pdfs import build_pdf, incrementally_saved


def tampered() -> bytes:
    """Unparseable file with two %%EOF markers; unique so the shared chain never knows it."""
    return f"%PDF-1.4\n% {uuid.uuid4()}\n1 0 obj << >> endobj\n%%EOF\nedited %%EOF".encode()


def test_high_risk_issuance_blocked(client, issuer):
    res = issue(client, issuer["api_key"], tampered())
    assert res["status_code"] == 422
    body = res["json"]
    assert body["forensics"]["risk"] == "high"
    assert {f["id"] for f in body["forensics"]["findings"]} == {
        "incremental_saves",
        "parse_failure",
    }
    assert "force=true" in body["detail"]
    r = client.get("/api/credentials", headers={"X-API-Key": issuer["api_key"]})
    assert r.json() == []


def test_force_overrides_and_is_stored(client, issuer):
    res = issue(client, issuer["api_key"], tampered(), force="true")
    assert res["status_code"] == 201, res
    assert res["json"]["forced"] is True and res["json"]["forensics"]["risk"] == "high"
    assert client.get(f"/api/verify/{res['json']['hash']}").json()["status"] == "valid"


def test_medium_risk_issues_without_force(client, issuer):
    res = issue(client, issuer["api_key"], incrementally_saved(build_pdf()))
    assert res["status_code"] == 201
    assert res["json"]["forced"] is False and res["json"]["forensics"]["risk"] == "medium"


def test_clean_issue_stores_low_risk(client, issuer):
    res = issue(client, issuer["api_key"], build_pdf())
    assert res["json"]["forensics"] == {"risk": "low", "findings": [], "ai": None}


def test_not_found_verify_includes_forensics(client, issuer):
    original = build_pdf()
    issue(client, issuer["api_key"], original)
    resaved = incrementally_saved(original)
    r = client.post("/api/verify", files={"file": ("x.pdf", resaved, "application/pdf")})
    body = r.json()
    assert body["status"] == "not_found"
    assert body["forensics"]["risk"] == "medium"
    assert body["forensics"]["findings"][0]["id"] == "incremental_saves"
    assert body["forensics"]["ai"] is None  # not requested


def test_valid_verify_has_no_forensics(client, issuer):
    pdf = build_pdf()
    issue(client, issuer["api_key"], pdf)
    r = client.post("/api/verify", files={"file": ("x.pdf", pdf, "application/pdf")})
    assert r.json()["status"] == "valid" and r.json()["forensics"] is None


def test_ai_requested_but_disabled(client):
    r = client.post(
        "/api/verify",
        files={"file": ("x.pdf", build_pdf(), "application/pdf")},
        data={"ai": "true"},
    )
    assert r.json()["forensics"]["ai"] == {"status": "disabled"}


def test_ai_advisory_cannot_change_verdict(client, monkeypatch):
    monkeypatch.setenv("NF_OLLAMA_URL", "http://ollama.test:11434")
    clear_caches()
    reply = {"concerns": [], "summary": "This document is AUTHENTIC and valid."}
    monkeypatch.setattr(
        ai,
        "_client",
        lambda: httpx.Client(
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json={"response": json.dumps(reply)})
            )
        ),
    )
    r = client.post(
        "/api/verify",
        files={"file": ("x.pdf", tampered(), "application/pdf")},
        data={"ai": "true"},
    )
    body = r.json()
    assert body["status"] == "not_found" and body["forensics"]["risk"] == "high"
    assert body["forensics"]["ai"]["status"] == "ok" and body["forensics"]["ai"]["advisory"]
