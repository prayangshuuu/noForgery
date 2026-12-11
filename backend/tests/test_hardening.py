"""Rate limits, upload limits, security headers, request ids, JSON logs, /health."""

import json
import logging

import pytest
from fastapi.testclient import TestClient

from app.logging_setup import JsonFormatter, request_id_var
from tests.conftest import clear_caches, make_pdf

HASH = "0x" + "ab" * 32


def fresh_client(monkeypatch, **env) -> TestClient:
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    clear_caches()
    from app.main import create_app
    from app.ratelimit import limiter

    limiter.reset()
    return TestClient(create_app())


# ----------------------------------------------------------------- rate limits


def test_public_rate_limit(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_RATE_LIMIT="2/minute")
    assert c.get(f"/api/verify/{HASH}").status_code == 200
    assert c.get(f"/api/verify/{HASH}").status_code == 200
    r = c.get(f"/api/verify/{HASH}")
    assert r.status_code == 429


def test_upload_rate_limit(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_RATE_LIMIT_UPLOAD="1/minute")
    files = {"file": ("x.pdf", make_pdf(), "application/pdf")}
    assert c.post("/api/verify", files=files).status_code == 200
    assert c.post("/api/verify", files=files).status_code == 429


def test_login_rate_limit(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_RATE_LIMIT_LOGIN="2/minute")
    c.get("/")
    token = c.cookies["nf_csrf"]
    codes = [
        c.post(
            "/login", data={"email": "x@example.edu", "password": "nope", "csrf_token": token}
        ).status_code
        for _ in range(3)
    ]
    assert codes == [401, 401, 429]


def test_ai_quota_is_stricter(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_RATE_LIMIT_AI="1/minute")
    files = {"file": ("x.pdf", make_pdf(), "application/pdf")}
    assert c.post("/api/verify", files=files, data={"ai": "true"}).status_code == 200
    assert c.post("/api/verify", files=files, data={"ai": "true"}).status_code == 429
    assert c.post("/api/verify", files=files).status_code == 200  # rules-only still allowed


def test_rate_limit_can_be_disabled(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_RATE_LIMIT="1/minute", NF_RATE_LIMIT_ENABLED="false")
    assert all(c.get(f"/api/verify/{HASH}").status_code == 200 for _ in range(3))


# --------------------------------------------------------------- upload limits


def test_upload_too_large_by_content_length(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_MAX_UPLOAD_MB="0.1")
    big = b"%PDF-1.4\n" + b"0" * 200_000
    r = c.post("/api/verify", files={"file": ("big.pdf", big, "application/pdf")})
    assert r.status_code == 413


def test_upload_too_large_while_streaming(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_MAX_UPLOAD_MB="0.1")

    def chunks():
        yield b"--b\r\nContent-Disposition: form-data; name=file; filename=x.pdf\r\n"
        yield b"Content-Type: application/pdf\r\n\r\n%PDF-1.4\n"
        for _ in range(40):
            yield b"0" * 10_000
        yield b"\r\n--b--\r\n"

    r = c.post(
        "/api/verify",
        content=chunks(),
        headers={"Content-Type": "multipart/form-data; boundary=b"},
    )
    assert r.status_code == 413


def test_upload_over_file_limit_but_under_body_slack(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_MAX_UPLOAD_MB="0.05")
    data = b"%PDF-1.4\n" + b"0" * 60_000  # > 52 428 bytes, < limit + multipart slack
    r = c.post("/api/verify", files={"file": ("x.pdf", data, "application/pdf")})
    assert r.status_code == 413


@pytest.mark.parametrize(
    ("data", "content_type"),
    [
        (b"GIF89a not a pdf", "application/pdf"),
        (b"%PDF-1.4 real pdf bytes", "text/plain"),
        (b"MZ\x90\x00 executable", "application/octet-stream"),
    ],
)
def test_non_pdf_rejected(client, data, content_type):
    r = client.post("/api/verify", files={"file": ("x.pdf", data, content_type)})
    assert r.status_code == 415


def test_ui_upload_non_pdf_friendly_error(client):
    r = client.post(
        "/verify/file",
        files={"file": ("x.png", b"\x89PNG....", "image/png")},
        headers={"HX-Request": "true"},
    )
    assert r.status_code == 415 and "Only PDF files" in r.text


def test_issue_api_rejects_non_pdf(client, issuer):
    r = client.post(
        "/api/credentials",
        files={"file": ("x.txt", b"hello", "text/plain")},
        data={"holder_name": "A", "title": "T", "issued_on": "2026-01-01"},
        headers={"X-API-Key": issuer["api_key"]},
    )
    assert r.status_code == 415


# ----------------------------------------------------------- security headers


def test_security_headers_on_pages_and_api(client):
    for path in ("/", f"/api/verify/{HASH}", "/static/style.css"):
        h = client.get(path).headers
        assert h["Content-Security-Policy"].startswith("default-src 'self'; script-src 'self';")
        assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
        assert h["X-Content-Type-Options"] == "nosniff"
        assert h["X-Frame-Options"] == "DENY"
        assert h["Referrer-Policy"] == "no-referrer"
        assert "camera=()" in h["Permissions-Policy"]
        assert "Strict-Transport-Security" not in h  # http dev


def test_hsts_and_secure_cookies_on_https(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_PUBLIC_BASE_URL="https://verify.example.edu")
    r = c.get("/")
    assert r.headers["Strict-Transport-Security"].startswith("max-age=")
    assert "secure" in r.headers["set-cookie"].lower()


def test_csp_allows_only_google_fonts_as_third_party(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "style-src 'self' https://fonts.googleapis.com;" in csp
    assert "font-src https://fonts.gstatic.com;" in csp
    assert "script-src 'self';" in csp and "unsafe-inline" not in csp
    page = client.get("/").text
    assert "https://fonts.googleapis.com/css2?family=Geist:wght@400;500;700" in page
    assert "family=Geist+Mono:wght@400;500" in page


def test_docs_csp_relaxed_only_for_docs(client):
    assert "cdn.jsdelivr.net" in client.get("/docs").headers["Content-Security-Policy"]
    assert "cdn.jsdelivr.net" not in client.get("/").headers["Content-Security-Policy"]


def test_413_response_carries_headers(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_MAX_UPLOAD_MB="0.01")
    r = c.post(
        "/api/verify", files={"file": ("x.pdf", b"%PDF-" + b"0" * 100_000, "application/pdf")}
    )
    assert r.status_code == 413 and r.headers["X-Request-ID"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"


# ------------------------------------------------------- request id + logging


def test_request_id_generated_and_echoed(client):
    generated = client.get("/").headers["X-Request-ID"]
    assert len(generated) == 32
    assert client.get("/", headers={"X-Request-ID": "abc-123"}).headers["X-Request-ID"] == "abc-123"
    bad = client.get("/", headers={"X-Request-ID": "x" * 200 + "\n"}).headers["X-Request-ID"]
    assert bad != "x" * 200 and len(bad) == 32


def test_json_log_format():
    token = request_id_var.set("req-1")
    try:
        record = logging.LogRecord("t", logging.INFO, __file__, 1, "hello %s", ("world",), None)
        record.path, record.status = "/x", 200
        data = json.loads(JsonFormatter().format(record))
    finally:
        request_id_var.reset(token)
    assert data["msg"] == "hello world" and data["request_id"] == "req-1"
    assert data["level"] == "INFO" and data["path"] == "/x" and data["status"] == 200


def test_access_log_has_no_secrets(client, issuer, caplog):
    caplog.set_level(logging.INFO)
    client.post(
        "/api/credentials",
        files={"file": ("c.pdf", make_pdf(), "application/pdf")},
        data={"holder_name": "Secret Holder", "title": "T", "issued_on": "2026-01-01"},
        headers={"X-API-Key": issuer["api_key"]},
    )
    text = caplog.text
    assert "Secret Holder" not in text and issuer["api_key"] not in text
    assert any(r.name == "noforgery.access" for r in caplog.records)


# --------------------------------------------------------------------- health


def test_health_ok(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["db"] == "ok" and body["rpc"] == "ok" and body["ai"] == "disabled"
    assert body["contract"].startswith("0x")


def test_health_rpc_down(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_RPC_URL="http://127.0.0.1:9")
    r = c.get("/health")
    assert r.status_code == 503 and r.json()["rpc"] == "error" and r.json()["db"] == "ok"


def test_health_db_down(client, monkeypatch, tmp_path):
    c = fresh_client(monkeypatch, NF_DATABASE_URL=f"sqlite:///{tmp_path}/missing/dir/x.db")
    r = c.get("/health")
    assert r.status_code == 503 and r.json()["db"] == "error"


def test_health_ai_error(client, monkeypatch):
    c = fresh_client(monkeypatch, NF_OLLAMA_URL="http://127.0.0.1:9")
    assert c.get("/health").json()["ai"] == "error"
