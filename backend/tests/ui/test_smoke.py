"""Playwright smoke tests (Chromium) against a live server and Hardhat chain."""

import re
from pathlib import Path

from playwright.sync_api import Page, expect

from tests.pdfs import build_pdf
from tests.ui.conftest import serious_violations

ARTIFACTS = Path(__file__).resolve().parents[2] / "test-results"


def test_unknown_hash_is_not_found(page: Page, base_url: str):
    page.goto(base_url + "/")
    page.get_by_label("Certificate hash").fill("0x" + "e" * 64)
    page.get_by_role("button", name="Verify hash").click()
    expect(page.locator("#result")).to_contain_text("Not found")
    expect(page).to_have_url(re.compile(r"/v/0x(e){64}$"))


def test_issuer_flow_issue_verify_revoke(page: Page, base_url: str, api_key: str):
    page.goto(base_url + "/issuer")
    expect(page).to_have_url(re.compile(r"/issuer/login$"))
    page.get_by_label("API key").fill(api_key)
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_role("heading", name="Playwright University")).to_be_visible()

    page.get_by_label("Certificate PDF").set_input_files(
        {"name": "cert.pdf", "mimeType": "application/pdf", "buffer": build_pdf()}
    )
    page.get_by_label("Holder name").fill("Katherine Johnson")
    page.get_by_label("Credential title").fill("MSc Physics")
    page.get_by_label("Issued on").fill("2026-07-01")
    page.get_by_role("button", name="Issue on-chain").click()
    result = page.locator("#issue-result")
    expect(result).to_contain_text("Issued.", timeout=30_000)
    hash_ = result.locator("code.hash").inner_text()
    expect(page.locator("#credentials")).to_contain_text("Katherine Johnson")
    assert serious_violations(page) == []

    page.goto(f"{base_url}/v/{hash_}")
    expect(page.locator("#result")).to_contain_text("Valid")
    expect(page.locator("#result")).to_contain_text("Katherine Johnson")
    assert serious_violations(page) == []

    page.goto(base_url + "/issuer")
    row = page.locator(f"#row-{hash_}")
    row.get_by_role("link", name=re.compile("Revoke")).click()
    row.get_by_role("button", name="Confirm revoke").click()
    expect(page.locator(f"#row-{hash_}")).to_contain_text("Revoked", timeout=30_000)

    page.goto(f"{base_url}/v/{hash_}")
    expect(page.locator("#result")).to_contain_text("Revoked")


def test_upload_unknown_pdf_shows_forensics(page: Page, base_url: str):
    page.goto(base_url + "/")
    page.locator("#file").set_input_files(
        {"name": "x.pdf", "mimeType": "application/pdf", "buffer": build_pdf()}
    )
    page.get_by_role("button", name="Verify file").click()
    expect(page.locator("#result")).to_contain_text("Document forensics")
    expect(page.locator("#result")).to_be_focused()


def test_mobile_verify_page(browser, base_url: str):
    context = browser.new_context(viewport={"width": 375, "height": 812}, is_mobile=True)
    page = context.new_page()
    page.goto(base_url + "/")
    expect(page.get_by_role("heading", name="Verify an academic credential")).to_be_visible()
    width = page.evaluate("document.documentElement.scrollWidth")
    assert width <= 375, f"horizontal overflow: {width}px"
    ARTIFACTS.mkdir(exist_ok=True)
    page.screenshot(path=str(ARTIFACTS / "mobile-verify.png"), full_page=True)
    assert serious_violations(page) == []
    context.close()


def test_accessibility_public_pages(page: Page, base_url: str):
    for path in ("/", "/issuer/login", "/v/0x" + "f" * 64):
        page.goto(base_url + path)
        assert serious_violations(page) == [], path
