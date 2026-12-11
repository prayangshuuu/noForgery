# Security

> Phase 6 rewrites this file against the full threat model. Sections below are maintained as
> features land.

## Key custody (MVP: custodial)

- Each issuer gets a fresh EOA when the admin creates it. The private key is encrypted with
  **Fernet** under `NF_MASTER_KEY` and stored in `issuers.encrypted_key`. It is decrypted
  only in memory, for the duration of a single `issue` or `revoke` call.
- `NF_MASTER_KEY` lives only in the environment or a secrets manager, never in the DB, the
  image, or git.
- The admin wallet (`NF_ADMIN_PRIVATE_KEY`) holds `DEFAULT_ADMIN_ROLE` and funds new issuer
  wallets with `NF_ISSUER_FUND_WEI`.
- **Planned upgrade: self-custody with MetaMask.** The issuer signs `issue` and `revoke` in the
  browser, the backend only records off-chain details, and `encrypted_key` becomes nullable.

### Master key rotation

`NF_MASTER_KEY` accepts a comma-separated list of keys, newest first (`MultiFernet`).

1. Generate a key:
   `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
2. Set `NF_MASTER_KEY=<new>,<old>` and restart. Both keys can now decrypt.
3. Re-encrypt every issuer key with `app.services.crypto.rotate`, which writes with the newest
   key.
4. Remove `<old>` from `NF_MASTER_KEY` and restart.

## API keys and admin token

- Issuer API keys are `nf_` + `secrets.token_urlsafe(32)` (256 bits). Only `sha256(key)` is
  stored. The key is shown once, at creation or rotation. A slow hash is unnecessary because
  the keys are high-entropy.
- A removed (inactive) issuer's key is rejected.
  `POST /api/admin/issuers/{id}/rotate-key` invalidates the old key immediately.
- The admin token is compared with `hmac.compare_digest`. An empty `NF_ADMIN_TOKEN` disables
  admin access instead of allowing it.

## Issuer web sessions and CSRF

- `/issuer/login` exchanges the API key for an `itsdangerous`-signed cookie `nf_session` with
  `HttpOnly`, `SameSite=Strict`, and `Secure` when `NF_PUBLIC_BASE_URL` is https. The cookie
  expires after `NF_SESSION_MAX_AGE` (default 8 h).
- The signing key is **derived** with `HMAC(NF_MASTER_KEY, "noforgery-session-v1")`, never
  hardcoded. Rotating the master key ends all sessions.
- The session holds the issuer id and a prefix of the current API key hash. **Rotating the API
  key or removing the issuer ends existing sessions.**
- CSRF uses a double-submit token. The `nf_csrf` cookie (`HttpOnly`, `SameSite=Strict`) must
  match the `csrf_token` form field or the `X-CSRF-Token` header, which `static/app.js` sets
  for HTMX requests. The comparison uses `hmac.compare_digest`. Every state-changing issuer
  form is protected, including login.
- There are no inline scripts: HTMX is vendored at `/static/vendor/htmx.min.js` and the glue
  code is in `/static/app.js`. This prepares for the strict CSP in Phase 6. Revocation is
  confirmed in-page, with no `confirm()` or `alert()`.
- Verification slips leave out the holder name unless the issuer ticks "with name".

## Privacy

- Only `sha256(pdf)` goes on-chain. Holder names exist only in the database.
- `/api/metadata/{hash}`, the public `tokenURI` target, never returns the holder's name.
- Verify results show the holder's name only to someone who already has the PDF or the hash
  or QR code.
- GDPR erasure: revoke on-chain, then delete the credential row. The on-chain hash then no
  longer links to a person.

## AI forensics (advisory only)

- **Rules decide the risk level. AI never does.** The Gemma result is stored and shown with
  the label "AI advisory, may be wrong". It has no influence on `risk`, the issuance gate, or
  the chain verdict. Tests enforce this.
- **Prompt injection.** Document text is fenced in `<document>` tags, with any
  `</document>` inside the text neutralised, and the model is told the text is untrusted.
  The model is never asked whether the document is authentic, only to list inconsistencies.
  Output must validate against a strict pydantic schema, otherwise the result is
  `unavailable`.
- **PII.** Text goes only to the Ollama instance configured in `NF_OLLAMA_URL` (local or the
  compose `ollama` service), never to a third party. Extracted text is not persisted. Only
  the model's JSON output is stored with the credential.
- **Cost and abuse.** On public verify, AI runs only when it is explicitly requested
  (`ai=true`). There is a 30 s timeout. Rate limits arrive in Phase 6.
- **False positives.** Acrobat and Word are not on the edit-tool list, a single medium finding
  never blocks, and `force=true` covers known-good pipelines. Overrides are recorded
  (`forced`).

## Trust model

The chain is the source of truth for verdicts. Editing the database cannot make a credential
`valid`. See `ARCHITECTURE.md` §9.
