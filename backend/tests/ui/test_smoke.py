"""Playwright smoke tests (Chromium) against a live server and Hardhat chain."""

import re
from pathlib import Path

from playwright.sync_api import Page, expect

from tests.conftest import PASSWORD
from tests.pdfs import build_pdf
from tests.ui.conftest import serious_violations, sign_in

ARTIFACTS = Path(__file__).resolve().parents[2] / "test-results"


def test_unknown_hash_is_not_found(page: Page, base_url: str):
    page.goto(base_url + "/")
    page.get_by_label("Certificate hash").fill("0x" + "e" * 64)
    page.get_by_role("button", name="Verify hash").click()
    expect(page.locator("#result")).to_contain_text("Not found")
    expect(page).to_have_url(re.compile(r"/v/0x(e){64}$"))


def test_admin_onboards_issuer_who_issues_verifies_and_revokes(
    browser, base_url: str, admin_email: str
):
    admin = browser.new_page()
    admin.goto(base_url + "/admin")
    expect(admin).to_have_url(re.compile(r"/login\?next=/admin$"))
    assert serious_violations(admin) == []
    sign_in(admin, base_url, admin_email)
    expect(admin.get_by_role("heading", name="Overview")).to_be_visible()
    assert serious_violations(admin) == []

    admin.get_by_role("link", name="Add issuer").first.click()
    admin.get_by_label("Name", exact=True).fill("Playwright University")
    admin.get_by_label("Domain").fill("pw.edu")
    admin.get_by_label("Full name").fill("Katherine Johnson")
    admin.get_by_label("Email").fill("katherine@pw.edu")
    assert serious_violations(admin) == []
    admin.get_by_role("button", name="Add issuer").click()
    expect(admin.get_by_role("heading", name="Playwright University is ready")).to_be_visible(
        timeout=30_000
    )
    temporary = admin.locator("#temp-password").inner_text()
    assert serious_violations(admin) == []
    admin.get_by_role("link", name="Open issuer").click()
    expect(admin.get_by_text("katherine@pw.edu")).to_be_visible()
    assert serious_violations(admin) == []
    for path in ("/admin/issuers", "/admin/credentials", "/admin/users", "/admin/activity"):
        admin.goto(base_url + path)
        assert serious_violations(admin) == [], path

    page: Page = browser.new_context().new_page()
    sign_in(page, base_url, "katherine@pw.edu", temporary)
    expect(page.get_by_role("heading", name="Set a new password")).to_be_visible()
    assert serious_violations(page) == []
    page.get_by_label("Temporary password").fill(temporary)
    page.get_by_label("New password", exact=True).fill(PASSWORD)
    page.get_by_label("Repeat new password").fill(PASSWORD)
    page.get_by_role("button", name="Save password").click()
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
    expect(page.locator("#issuer-stats")).to_contain_text("1")
    assert serious_violations(page) == []

    page.goto(f"{base_url}/v/{hash_}")
    expect(page.locator("#result")).to_contain_text("Valid")
    expect(page.locator("#result")).to_contain_text("Katherine Johnson")
    assert serious_violations(page) == []

    page.goto(base_url + "/issuer/credentials")
    assert serious_violations(page) == []
    row = page.locator(f"#row-{hash_}")
    row.get_by_role("link", name=re.compile("Revoke")).click()
    row.get_by_role("button", name="Confirm revoke").click()
    expect(page.locator(f"#row-{hash_}")).to_contain_text("Revoked", timeout=30_000)

    page.goto(f"{base_url}/v/{hash_}")
    expect(page.locator("#result")).to_contain_text("Revoked")
    page.goto(base_url + "/issuer/api")
    assert serious_violations(page) == []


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
    for path in ("/", "/login", "/v/0x" + "f" * 64):
        page.goto(base_url + path)
        assert serious_violations(page) == [], path
