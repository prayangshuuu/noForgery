# Security

This document maps every threat in [`PLAN.md` §5](PLAN.md#5-threat-model) to the controls
that are implemented, the tests that prove them, and the risk that remains. It ends with the
operational runbooks.

## 1. Trust model

- **The chain is the source of truth.** `NoForgery.verify` decides `valid`, `revoked`,
  `issuer_revoked` or `not_found` (`backend/app/services/chain.py::status_from`). The database
  only adds human-readable details. Editing a DB row cannot make a credential valid.
- **Only hashes go on-chain.** `sha256(pdf bytes)` is anchored as the token id. Holder names
  live only in the database and never appear in `tokenURI` metadata.
- **AI is advisory.** Rule-based forensics decides the risk level. The Gemma review is
  displayed with a label and never changes the risk or the verdict.

Trust boundaries are drawn in [`ARCHITECTURE.md` §9](ARCHITECTURE.md#9-trust-boundaries).

## 2. Threats, controls and evidence

### 2.1 Forged PDF

An attacker creates a certificate from scratch or edits a genuine one.

| Control                                                                                                                | Where                                                 | Test                                                      |
| ---------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- | --------------------------------------------------------- |
| The hash of the forged bytes is not on-chain, so the verdict is `not_found`                                            | `services/chain.py`, `routers/public.py::verify_hash` | `test_e2e.py::test_unknown_file_not_found`                |
| `not_found` results explain likely tampering (incremental saves, editing tool, dates, image-only pages, parse failure) | `services/forensics.py`                               | `test_forensics.py` (positive and negative test per rule) |
| QR code and `/v/{hash}` deep link printed on the certificate                                                           | `services/qr.py`, `routers/ui.py`                     | `test_e2e.py::test_qr_png`, `tests/ui/test_smoke.py`      |

**Residual risk:** a verifier who never checks. That is a process issue, which the QR code on
paper reduces.

### 2.2 Re-saved PDF

A genuine PDF is re-saved or printed to PDF, so its bytes change.

| Control                                                                              | Where                            | Test                                                              |
| ------------------------------------------------------------------------------------ | -------------------------------- | ----------------------------------------------------------------- |
| Hash-exact matching gives `not_found` (by design, PLAN D1)                           | `services/hashing.py`            | `test_e2e_forensics.py::test_not_found_verify_includes_forensics` |
| UI explains the re-save case and suggests the original file or the QR code           | `templates/partials/result.html` | `test_ui.py::test_file_upload_not_found_shows_forensics`          |
| `incremental_saves` is counted **before** parsing, so it shows even if parsing fails | `services/forensics.py::analyse` | `test_forensics.py::test_eof_counted_before_parsing`              |

**Residual risk:** honest holders may be confused. The UI copy addresses this.

### 2.3 Rogue issuer

A registered issuer sells fake certificates.

| Control                                                                                      | Where                                                      | Test                                                                                         |
| -------------------------------------------------------------------------------------------- | ---------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `removeIssuer` makes every credential from that issuer `issuer_revoked` at once              | `NoForgery.sol::verify`, `routers/admin.py::remove_issuer` | `NoForgery.test.js` "issuer removal", `test_e2e.py::test_remove_issuer_gives_issuer_revoked` |
| Each issuer signs with its own wallet, so every issue is a public event tied to that address | `services/chain.py::issue`                                 | `NoForgery.test.js` "issues, emits events"                                                   |
| Issuers can only revoke their own credentials (on-chain and in the API)                      | `NoForgery.sol::revoke`, `services/issuance.py::revoke`    | `test_e2e.py::test_cannot_revoke_other_issuers_credential`                                   |
| A removed issuer's API key and its users' sessions stop working                              | `security.py::issuer_for_key`, `web.py::current_user`      | `test_e2e.py` (401 after removal), `test_ui.py::test_removed_issuer_ends_console_sessions`   |

**Residual risk:** forgeries stay `valid` until the issuer is removed. Later scope adds a
multisig admin and an issuer audit dashboard.

### 2.4 Stolen API key

An attacker issues or revokes credentials as an issuer.

| Control                                                                                             | Where                                | Test                                                                                                       |
| --------------------------------------------------------------------------------------------------- | ------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| Keys are 256-bit random, and only `sha256(key)` is stored                                           | `security.py`                        | `test_security.py::test_api_keys_are_random_and_hashed`, `test_e2e.py::test_private_key_encrypted_at_rest` |
| Admins and issuers can rotate a key; the old key dies at once                                       | `services/issuers.py::rotate_key`    | `test_e2e.py::test_rotate_key`, `test_ui.py::test_rotating_api_key_from_console`                           |
| API keys are for integrations only; people sign in with email and password                          | `routers/auth_ui.py`                 | `test_accounts.py`                                                                                         |
| Sign-in is rate-limited (`NF_RATE_LIMIT_LOGIN`)                                                     | `ratelimit.py`, `routers/auth_ui.py` | `test_hardening.py::test_login_rate_limit`                                                                 |
| Forensics gate blocks high-risk files at issuance                                                   | `services/issuance.py`               | `test_e2e_forensics.py::test_high_risk_issuance_blocked`                                                   |
| Every request is logged with a request id, method, path and status; keys and names are never logged | `middleware.py`, `logging_setup.py`  | `test_hardening.py::test_access_log_has_no_secrets`                                                        |

**Residual risk:** fakes can be issued until the theft is detected. Later scope adds key
scopes and an IP allowlist.

### 2.5 Compromised master key

`NF_MASTER_KEY` leaks together with the DB, exposing every issuer key.

| Control                                                                                                                       | Where                                               | Test                                                    |
| ----------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- | ------------------------------------------------------- |
| Issuer keys are encrypted with Fernet, and the master key exists only in env or a secret store, never in the DB, image or git | `services/crypto.py`, `.dockerignore`, `.gitignore` | `test_security.py::test_fernet_round_trip_and_rotation` |
| `MultiFernet` rotation (newest key first)                                                                                     | `services/crypto.py::rotate`                        | same test                                               |
| Session signing key is derived from the master key, so rotation also ends sessions                                            | `web.py::_secret`                                   | —                                                       |
| Emergency `removeIssuer` on every issuer, then re-provision (§4.2)                                                            | `routers/admin.py`                                  | `test_e2e.py::test_remove_issuer_gives_issuer_revoked`  |

**Residual risk:** high impact. The fix is MetaMask self-custody (later), where the server
holds no issuer keys.

### 2.6 Replayed hash

Someone presents another person's genuine certificate, or re-submits a hash to issue it twice.

| Control                                                                                                            | Where                                                      | Test                                                                                  |
| ------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| A duplicate issue reverts on-chain (`AlreadyIssued`) and returns 409 in the API, even if the DB row is gone        | `NoForgery.sol::issue`, `services/chain.py::_decode_error` | `NoForgery.test.js` duplicates, `test_e2e.py::test_chain_duplicate_maps_custom_error` |
| The verify page shows the holder name and "This proves the document, not the identity of the person presenting it" | `templates/partials/result.html`                           | `test_ui.py::test_deep_link_valid_credential`                                         |

**Residual risk:** checking identity is the verifier's job. Later scope adds holder-signed
presentations.

### 2.7 Additional threats

| Threat                                | Control                                                                                                                                 | Test                                                                                   |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| Admin token brute force or timing     | `hmac.compare_digest`; an empty token disables admin access                                                                             | `test_security.py::test_require_admin_*`                                               |
| CSRF on the issuer dashboard          | Double-submit `nf_csrf` cookie with a form field or `X-CSRF-Token`; `SameSite=Strict`                                                   | `test_ui.py::test_login_requires_csrf`, `test_issue_requires_csrf`, `test_revoke_flow` |
| XSS and clickjacking                  | Jinja autoescape; strict CSP (`script-src 'self'`, no inline scripts, vendored HTMX), `frame-ancestors 'none'`, `X-Frame-Options: DENY` | `test_hardening.py::test_security_headers_on_pages_and_api`                            |
| Large uploads and resource exhaustion | Body cap through Content-Length and while streaming (`NF_MAX_UPLOAD_MB`); `%PDF-` magic and content-type check → 413/415                | `test_hardening.py::test_upload_*`, `test_non_pdf_rejected`                            |
| Public endpoint flooding, AI cost     | slowapi limits: `NF_RATE_LIMIT`, `NF_RATE_LIMIT_UPLOAD`, `NF_RATE_LIMIT_AI`; AI runs only on request                                    | `test_hardening.py::test_*_rate_limit`, `test_ai_quota_is_stricter`                    |
| Prompt injection through PDF text     | Fenced untrusted text, `</document>` neutralised, strict output schema; output never feeds risk or verdict                              | `test_ai.py::test_injection_cannot_close_fence`, `test_ai_output_never_changes_risk`   |
| Smart-contract misuse                 | Soulbound `_update` override, reverting approvals, original-issuer revoke, custom errors; 100% coverage; Slither in CI                  | `NoForgery.test.js`, `slither` CI job                                                  |
| Admin key compromise                  | The admin key is separate from the master key, and every role change is a public event                                                  | Later: Safe multisig as `DEFAULT_ADMIN_ROLE`                                           |

## 3. Implementation notes

### Key custody (MVP: custodial)

- Each issuer gets a fresh EOA when the admin creates it. The private key is Fernet-encrypted
  under `NF_MASTER_KEY` and decrypted only in memory, for the duration of a single `issue` or
  `revoke`.
- The admin wallet (`NF_ADMIN_PRIVATE_KEY`) holds `DEFAULT_ADMIN_ROLE` and funds new issuer
  wallets (`NF_ISSUER_FUND_WEI`). If it is left empty, the API is read-only (verify only).
- **Planned upgrade: MetaMask self-custody.** The issuer signs `issue` and `revoke` in the
  browser, the backend only records off-chain details, and `encrypted_key` becomes nullable.

### API keys, admin token and sessions

- API keys are `nf_` followed by `secrets.token_urlsafe(32)`. Only the SHA-256 is stored, and
  the key is shown once. Removing the issuer deactivates the key.
- People sign in to the consoles with email and password. Two roles exist: `admin` (manages
  issuers and users) and `issuer` (belongs to one issuer; issues and revokes its credentials).
  Role checks run on every console route; crossing roles gives a 403.
- Passwords are hashed with scrypt (N=2^15, r=8, p=1, 16-byte salt), stored in a
  self-describing format so parameters can be raised later. New passwords need at least 12
  characters. Unknown emails are checked against a dummy hash, so timing does not reveal which
  accounts exist, and every failure shows the same message.
- Accounts created by an admin get a temporary password, shown once, that must be changed
  before anything else. Admins can reset passwords and deactivate accounts, but not their own,
  and the last active admin cannot be deactivated. `python -m app.cli` creates the first admin
  and recovers access; it never takes passwords as arguments.
- The session is an `itsdangerous`-signed `nf_session` cookie with `HttpOnly`,
  `SameSite=Strict`, and `Secure` when `NF_PUBLIC_BASE_URL` is https. It lasts
  `NF_SESSION_MAX_AGE` and holds the user id plus a fingerprint of the password hash, so a
  password change or reset ends every other session. Deactivating a user or removing their
  issuer ends theirs at the next request.
- After sign-in, `next` is honoured only for paths inside the user's own console.
- Sign-ins, failed sign-ins, account changes, issuer changes, key rotations and credential
  actions are recorded in `audit_events` with the actor and IP address, and shown in the admin
  activity log. Failed sign-ins record the attempted email, never the password.
- Revocation is confirmed inline (no `confirm()`). Verification slips leave out the holder
  name unless the issuer opts in.

### Transport and headers

`middleware.py::RequestContextMiddleware` adds these headers to every response, including
413 rejections:

- `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`. Google Fonts (Geist, Geist Mono) is the only third-party origin; it serves a stylesheet and font files, never scripts.
  `/docs` and `/redoc` get a relaxed policy for the Swagger CDN.
- `Strict-Transport-Security`, only when `NF_PUBLIC_BASE_URL` is https
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`
- `Permissions-Policy`, `Cross-Origin-Opener-Policy`
- `X-Request-ID`: echoed if it is safe (`[A-Za-z0-9._-]{1,64}`), otherwise generated

Run behind a TLS-terminating reverse proxy. Uvicorn is started with `--proxy-headers`, so the
client IP that rate limiting uses is the real one. Restrict `--forwarded-allow-ips` to the
proxy address in production.

### Logging

Logs are JSON lines (`ts`, `level`, `logger`, `msg`, `request_id`, plus `method`, `path`,
`status`, `duration_ms` on access lines). Application logs carry issuer ids and credential
hashes only: never API keys, tokens, private keys or holder names.

### Privacy and GDPR

- Erasure: revoke on-chain, then delete the credential row. The on-chain hash then no longer
  links to a person.
- AI review text goes only to the configured Ollama (local or the compose `ollama` service).
  Extracted text is never persisted.

### Containers

- The API image runs as uid 10001, with no compilers and no source tests. It has a
  `HEALTHCHECK` on `/health`.
- Compose binds ports to `127.0.0.1`. Secrets come only from `.env`, and compose refuses to
  start without `POSTGRES_PASSWORD`, `NF_ADMIN_TOKEN` and `NF_MASTER_KEY`.
- CD images are published with SBOM and provenance attestations.

## 4. Runbooks

### 4.1 Rotate the master key

1. Generate a new key:
   `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
2. Set `NF_MASTER_KEY=<new>,<old>` and restart. Both keys now decrypt. Sessions end, because
   the session key is derived from the first master key.
3. Re-encrypt every issuer key:
   ```bash
   docker compose exec api python -c "
   from sqlalchemy.orm import Session
   from app.db import get_engine
   from app.models import Issuer
   from app.services.crypto import rotate
   with Session(get_engine()) as db:
       for i in db.query(Issuer): i.encrypted_key = rotate(i.encrypted_key)
       db.commit()"
   ```
4. Set `NF_MASTER_KEY=<new>` and restart.

### 4.2 Master key or DB compromise (emergency)

1. For every issuer, call `DELETE /api/admin/issuers/{id}`. This removes `ISSUER_ROLE`
   on-chain, so all of their credentials verify as `issuer_revoked` immediately.
2. Rotate `NF_MASTER_KEY`, `NF_ADMIN_TOKEN` and, if exposed, `NF_ADMIN_PRIVATE_KEY`. The
   admin role must be moved on-chain with `grantRole` and `renounceRole`.
3. Re-create the issuers with fresh wallets. Re-issuing their genuine credentials from the new
   wallets requires the original PDFs. Old hashes stay `issuer_revoked`, and a `retireIssuer`
   flow is later scope.

### 4.3 Leaked issuer API key

1. `POST /api/admin/issuers/{id}/rotate-key` invalidates the key and all sessions.
2. Review the issuer's credentials (`GET /api/credentials` with the new key) and the access
   logs, filtered by issuer id or time window, for unexpected issues.
3. Revoke anything illegitimate with `POST /api/credentials/{hash}/revoke`. If the scale is
   unclear, remove the issuer (§4.2, step 1) and re-add it later.

### 4.4 Rogue issuer

Call `DELETE /api/admin/issuers/{id}`. Every credential from that issuer becomes
`issuer_revoked`, and their API key and sessions stop working. The removal is a public
`IssuerRemoved` event.
