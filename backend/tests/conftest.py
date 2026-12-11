import os
import re
import socket
import subprocess
import time
import uuid
from collections.abc import Iterator
from io import BytesIO
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from pypdf import PdfWriter
from web3 import Web3

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "contracts"
ADMIN_TOKEN = "test-admin-token-" + uuid.uuid4().hex
PASSWORD = "correct horse battery staple"
ISSUER_EMAIL = "registrar@test.edu"
ADMIN_EMAIL = "admin@noforgery.test"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def clear_caches() -> None:
    from app.config import get_settings
    from app.db import get_engine
    from app.services.chain import get_chain

    get_settings.cache_clear()
    get_engine.cache_clear()
    get_chain.cache_clear()


@pytest.fixture(scope="session")
def hardhat(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, str]]:
    """Start a Hardhat node, deploy NoForgery, and return connection details."""
    workdir = tmp_path_factory.mktemp("hardhat")
    port = _free_port()
    rpc = f"http://127.0.0.1:{port}"
    log_path = workdir / "node.log"
    log_file = log_path.open("w")
    proc = subprocess.Popen(
        ["npx", "hardhat", "node", "--port", str(port)],
        cwd=CONTRACTS,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    try:
        w3 = Web3(Web3.HTTPProvider(rpc))
        deadline = time.time() + 90
        while not w3.is_connected():
            if proc.poll() is not None or time.time() > deadline:
                raise RuntimeError("Hardhat node failed to start:\n" + log_path.read_text())
            time.sleep(0.5)
        # Admin = Hardhat account #0, read from the node's own output (never committed).
        match = re.search(r"Private Key: (0x[0-9a-fA-F]{64})", log_path.read_text())
        assert match, "could not read account #0 key from hardhat node output"
        abi_out = workdir / "NoForgery.json"
        env = {**os.environ, "HARDHAT_RPC_URL": rpc, "NF_ABI_OUT": str(abi_out)}
        subprocess.run(
            ["npx", "hardhat", "run", "scripts/deploy.js", "--network", "localhost"],
            cwd=CONTRACTS,
            env=env,
            check=True,
            capture_output=True,
            timeout=300,
        )
        yield {"rpc": rpc, "abi_path": str(abi_out), "admin_key": match.group(1)}
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        log_file.close()


@pytest.fixture
def base_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Fresh SQLite database and secrets for every test."""
    monkeypatch.setenv("NF_DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("NF_ADMIN_TOKEN", ADMIN_TOKEN)
    monkeypatch.setenv("NF_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("NF_PUBLIC_BASE_URL", "http://testserver")
    monkeypatch.setenv("NF_ISSUER_FUND_WEI", str(10**17))
    monkeypatch.setenv("NF_OLLAMA_URL", "")
    for name in (
        "NF_RATE_LIMIT",
        "NF_RATE_LIMIT_UPLOAD",
        "NF_RATE_LIMIT_LOGIN",
        "NF_RATE_LIMIT_AI",
    ):
        monkeypatch.setenv(name, "10000/minute")
    clear_caches()
    from app.ratelimit import limiter

    limiter.reset()
    from app.db import Base, get_engine

    Base.metadata.create_all(get_engine())
    yield
    get_engine().dispose()
    clear_caches()


@pytest.fixture
def client(base_env: None, hardhat: dict[str, str], monkeypatch) -> Iterator[TestClient]:
    monkeypatch.setenv("NF_RPC_URL", hardhat["rpc"])
    monkeypatch.setenv("NF_ABI_PATH", hardhat["abi_path"])
    monkeypatch.setenv("NF_ADMIN_PRIVATE_KEY", hardhat["admin_key"])
    clear_caches()
    from app.db import Base, get_engine
    from app.main import create_app

    Base.metadata.create_all(get_engine())
    with TestClient(create_app()) as c:
        yield c


@pytest.fixture
def admin_headers() -> dict[str, str]:
    return {"X-Admin-Token": ADMIN_TOKEN}


def make_pdf(text: str | None = None, **metadata: str) -> bytes:
    """Small valid PDF with unique content so its hash is never already on-chain."""
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_metadata({"/Title": text or uuid.uuid4().hex, **metadata})
    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()


@pytest.fixture
def issuer(client: TestClient, admin_headers: dict[str, str]) -> dict:
    r = client.post(
        "/api/admin/issuers",
        json={"name": "Test University", "domain": "test.edu"},
        headers=admin_headers,
    )
    assert r.status_code == 201, r.text
    return r.json()


def issue(client: TestClient, api_key: str, pdf: bytes | None = None, **fields) -> dict:
    data = {"holder_name": "Ada Lovelace", "title": "BSc Mathematics", "issued_on": "2026-06-30"}
    data.update(fields)
    r = client.post(
        "/api/credentials",
        files={"file": ("cert.pdf", pdf or make_pdf(), "application/pdf")},
        data=data,
        headers={"X-API-Key": api_key},
    )
    return {"status_code": r.status_code, "json": r.json()}


def add_user(role: str, email: str, issuer_id: int | None = None, password: str = PASSWORD) -> int:
    """Create a console account with a known password (no forced change) and return its id."""
    from sqlalchemy.orm import Session

    from app.db import get_engine
    from app.models import Issuer, Role
    from app.services import accounts

    with Session(get_engine()) as db:
        issuer = db.get(Issuer, issuer_id) if issuer_id else None
        user, _ = accounts.create_user(
            db,
            email=email,
            name=email.split("@")[0].title(),
            role=Role(role),
            issuer=issuer,
            password=password,
        )
        return user.id


def sign_in(client: TestClient, email: str, password: str = PASSWORD) -> str:
    """Sign in through the form and return the CSRF token for later requests."""
    client.get("/")
    token = client.cookies["nf_csrf"]
    r = client.post(
        "/login",
        data={"email": email, "password": password, "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    return token


@pytest.fixture
def issuer_session(client: TestClient, issuer: dict) -> str:
    add_user("issuer", ISSUER_EMAIL, issuer["id"])
    return sign_in(client, ISSUER_EMAIL)


@pytest.fixture
def admin_session(client: TestClient) -> str:
    add_user("admin", ADMIN_EMAIL)
    return sign_in(client, ADMIN_EMAIL)
