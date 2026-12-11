# Testing

## Checks

Run from the repository root unless noted.

| Check                                     | Command                               |
| ----------------------------------------- | ------------------------------------- |
| Solidity lint                             | `npm run lint --workspace contracts`  |
| Formatting (JS, Solidity, YAML, Markdown) | `npx prettier --check .`              |
| Contract tests                            | `npm test --workspace contracts`      |
| Python lint                               | `cd backend && ruff check .`          |
| Python format                             | `cd backend && ruff format --check .` |
| Backend tests                             | `cd backend && pytest -q`             |

CI (`.github/workflows/ci.yml`) runs the same commands in the `contracts`, `slither` and `backend` jobs.

## Contract tests

`contracts/test/NoForgery.test.js` uses `loadFixture`. It covers deployment, issuer
management, issue and verify, unknown hashes, non-issuers, duplicates, soulbound transfers
and approvals, interface ids, revocation rights, and issuer removal and restoration.

## Backend tests

`cd backend && pytest -q` runs everything, including the end-to-end tests. Node and
`npm ci` are required.

- **Hardhat fixture** (`tests/conftest.py`, session scope): starts `npx hardhat node` on a free
  port, reads account #0's key from the node's output (nothing is committed), deploys with
  `HARDHAT_RPC_URL` and `NF_ABI_OUT` pointing at a temporary file, and stops the node at the
  end.
- **Per test**: fresh SQLite file, random `NF_MASTER_KEY`, settings, engine and chain caches
  cleared, and a new `TestClient`. Each test PDF has unique content, so the hash never
  collides on the shared chain.
- `tests/test_security.py`: API key hashing, `hmac` admin check, Fernet round trip and
  rotation, status mapping, hash helpers
- `tests/test_migrations.py`: `alembic upgrade head` and `downgrade base` on fresh SQLite
- `tests/test_e2e.py`: issue, verify (file and hash), not_found, revoke, issuer removal,
  duplicates (including the on-chain `AlreadyIssued` mapping), bad API key and admin token,
  cross-issuer revoke, key rotation, encryption at rest, metadata without the holder name, QR,
  invalid input

## Forensics and AI tests

- `tests/pdfs.py` generates every fixture in code with pypdf, so there are no binary files:
  - a clean PDF with a text layer
  - a real incremental save (`PdfWriter(incremental=True)`)
  - editing-tool Producer and Creator values
  - shifted ModDate
  - an image-only page
  - truncated and garbage files
  - a broken file with two `%%EOF` markers
- `tests/test_forensics.py` has a positive and a negative test for each rule, plus risk
  aggregation, a configurable tool list, malformed dates, and a check that `to_dict` excludes
  extracted text.
- `tests/test_ai.py` mocks Ollama with `httpx.MockTransport` by monkeypatching
  `app.services.ai._client`. It covers valid JSON, invalid JSON, a schema mismatch, HTTP 500,
  a timeout, the disabled state, fence escaping, and "AI says authentic" leaving the risk
  unchanged. No test ever reaches a real Ollama.
- `tests/test_e2e_forensics.py`, against the live chain, covers:
  - a high-risk file returns 422
  - `force=true` returns 201 with `forced` stored
  - medium risk is not blocked
  - `not_found` verify includes forensics
  - `valid` verify does not
  - an AI verdict cannot change the status

## UI tests

- `tests/test_ui.py` (TestClient, live chain) covers pages, HTMX partials versus full pages,
  `HX-Push-Url`, the sign-in redirect (303, or `HX-Redirect` for HTMX), CSRF rejection on
  issue and revoke, issue with the list and counts refreshed out of band, search and status
  filters, high-risk then force, revoke confirmation and revocation, slips with and without
  the holder name, isolation from another issuer's credentials, API key rotation from the
  console, and removal of the issuer ending its users' sessions.
- `tests/test_accounts.py` covers scrypt hashing and malformed hashes, the password policy,
  temporary passwords, sign-in success and identical failures for unknown emails and wrong
  passwords, CSRF on sign-in, cookie flags, case-insensitive email, role landing pages, 403
  across roles, the `next` allowlist, tampered cookies, logout, the forced password change,
  other sessions ending after a password change, and the `app.cli` commands.
- `tests/test_admin_console.py` covers every admin page, adding an issuer with its first user
  (secrets shown once, validation before any chain call), editing details, key rotation,
  remove and reinstate on-chain, adding, resetting, deactivating and reactivating users,
  deactivation ending sessions, the self and last-admin guards, credential search across
  issuers, the activity log, 404s and CSRF.
- `tests/ui/` (Playwright with pytest-playwright and Chromium) starts its own live server:
  `alembic upgrade head` on a temporary SQLite file, then `uvicorn` against the Hardhat
  fixture.
  - unknown hash → `not_found`, and the URL is pushed to `/v/{hash}`
  - an admin created with `app.cli` signs in, adds an issuer with its first user and copies
    the temporary password; that user signs in, must set a new password, issues, sees the
    list and counts update, `/v/{hash}` shows **Valid**, revokes through the inline
    confirmation, and the page shows **Revoked**
  - uploading an unknown PDF shows forensics and moves focus to the result region
  - 375 px mobile viewport has no horizontal overflow; screenshot at
    `backend/test-results/mobile-verify.png`
  - **axe-core** (from `node_modules/axe-core`, evaluated through CDP) finds no serious or
    critical violations on the verify, sign-in, password, result, issuer console and every
    admin console page

```bash
cd backend && python -m playwright install chromium   # once
pytest -q tests/ui --tracing retain-on-failure --output test-results
```

CI runs these in the `ui` job and uploads `backend/test-results` (traces and screenshots) as
the `playwright-results` artifact. The `backend` job runs `pytest --ignore=tests/ui`.

## Hardening tests

`tests/test_hardening.py` covers:

- **Rate limits:** public, upload, login, the stricter AI quota, and disabling limits
- **Upload limits:** 413 by Content-Length, while streaming a chunked body, and for a file
  over the limit but within the multipart slack
- **Content checks:** 415 for wrong magic bytes or content type, including the UI and issuer
  API
- **Headers:** CSP, frame and nosniff headers on pages, API and static files; HSTS and
  `Secure` cookies only on https; Google Fonts as the only third-party origin in the page CSP;
  relaxed CSP only on `/docs`; headers present on 413 responses
- **Logging:** `X-Request-ID` generated, echoed and sanitised; the JSON log format; access
  logs with no holder names or API keys
- **`/health`:** ok; 503 on RPC down or DB down; AI error is informational

Tests set high rate limits in the `base_env` fixture and reset the limiter, so only the
dedicated tests hit 429.

## Docker

The CI `docker` job builds both images, runs `docker compose config -q`, and starts the
stack with throwaway secrets (`up --wait`), then requires `/health` to return 200 and the
CSP header to be present. Locally:

```bash
cp .env.example .env   # fill secrets
docker compose build && docker compose up -d --wait && curl -fsS localhost:8000/health && docker compose down -v
```

## pre-commit

```bash
pipx install pre-commit   # or: uv tool install pre-commit
pre-commit install
pre-commit run --all-files
```

Hooks: private-key detection, large files, whitespace, ruff, ruff-format, prettier, solhint.
The prettier and solhint hooks use the local `node_modules`, so run `npm ci` first.

## Current test counts

| Suite                         | Tests                                                                                        |
| ----------------------------- | -------------------------------------------------------------------------------------------- |
| Contracts (Hardhat)           | 22 (100% lines, branches, functions)                                                         |
| Backend unit and integration  | 163 (security, accounts, consoles, forensics, AI, migrations, hardening, e2e, UI TestClient) |
| Playwright (Chromium and axe) | 5                                                                                            |
