"""Live server for Playwright: alembic-migrated SQLite + uvicorn against the Hardhat fixture."""

import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from cryptography.fernet import Fernet

from tests.conftest import ADMIN_TOKEN, PASSWORD, ROOT

BACKEND = ROOT / "backend"
ADMIN_EMAIL = "admin@playwright.test"
LIVE_ENV: dict[str, str] = {}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def live_server(hardhat: dict[str, str], tmp_path_factory) -> Iterator[str]:
    workdir: Path = tmp_path_factory.mktemp("live")
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    env = {
        **os.environ,
        "NF_DATABASE_URL": f"sqlite:///{workdir / 'ui.db'}",
        "NF_RPC_URL": hardhat["rpc"],
        "NF_ABI_PATH": hardhat["abi_path"],
        "NF_ADMIN_PRIVATE_KEY": hardhat["admin_key"],
        "NF_ADMIN_TOKEN": ADMIN_TOKEN,
        "NF_MASTER_KEY": Fernet.generate_key().decode(),
        "NF_PUBLIC_BASE_URL": url,
        "NF_ISSUER_FUND_WEI": str(10**17),
        "NF_OLLAMA_URL": "",
        "NF_RATE_LIMIT": "1000/minute",
        "NF_RATE_LIMIT_UPLOAD": "1000/minute",
        "NF_RATE_LIMIT_LOGIN": "1000/minute",
    }
    LIVE_ENV.update(env)
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, env=env, check=True
    )
    log = (workdir / "uvicorn.log").open("w")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port)],
        cwd=BACKEND,
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.time() + 30
        while True:
            try:
                if httpx.get(url + "/", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if proc.poll() is not None or time.time() > deadline:
                raise RuntimeError((workdir / "uvicorn.log").read_text())
            time.sleep(0.3)
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        log.close()


@pytest.fixture(scope="session")
def base_url(live_server: str) -> str:
    return live_server


@pytest.fixture(scope="session")
def admin_email(live_server: str) -> str:
    """First admin, created the way an operator would: with the CLI."""
    subprocess.run(
        [
            sys.executable,
            "-m",
            "app.cli",
            "create-admin",
            "--email",
            ADMIN_EMAIL,
            "--name",
            "Playwright Admin",
            "--password-stdin",
        ],
        cwd=BACKEND,
        env=LIVE_ENV,
        input=PASSWORD + "\n",
        text=True,
        check=True,
    )
    return ADMIN_EMAIL


def sign_in(page, base_url: str, email: str, password: str = PASSWORD) -> None:
    page.goto(base_url + "/login")
    page.get_by_label("Email").fill(email)
    page.get_by_label("Password").fill(password)
    page.get_by_role("button", name="Sign in").click()


AXE = (ROOT / "node_modules" / "axe-core" / "axe.min.js").read_text()


def serious_violations(page) -> list[str]:
    """Run axe-core (evaluated via CDP, so CSP does not block it)."""
    page.evaluate(AXE)
    return page.evaluate(
        """async () => {
          const r = await axe.run(document, {resultTypes: ['violations']});
          return r.violations
            .filter(v => ['serious', 'critical'].includes(v.impact))
            .map(v => v.id + ': ' + v.nodes.map(n => n.target.join(' ')).join(', '));
        }"""
    )
