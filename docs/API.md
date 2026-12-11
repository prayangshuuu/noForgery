# API

Base URL: `NF_PUBLIC_BASE_URL` (dev: `http://localhost:8000`). Interactive docs are at `/docs`
(OpenAPI).

## Authentication

| Caller | Header          | Check                                                                                                         |
| ------ | --------------- | ------------------------------------------------------------------------------------------------------------- |
| Admin  | `X-Admin-Token` | `hmac.compare_digest` against `NF_ADMIN_TOKEN`. Always 401 if the token is unset.                             |
| Issuer | `X-API-Key`     | `sha256(key)` looked up among **active** issuers. Keys look like `nf_<43 url-safe chars>` and are shown once. |
| Public | —               | None. Rate-limited per client IP (see Limits).                                                                |

Errors look like `{"detail": "...", "code": "<ContractError>"}`. `code` is present only for
errors raised on-chain.

## Hashes

A credential hash is `sha256(exact PDF bytes)`, written as `0x` followed by 64 hex characters.
Path parameters accept either case and are normalised to lowercase. Anything else returns
`422`.

## Verdicts

`status` always comes from the chain (`NoForgery.verify`):

| status           | Meaning                                                               |
| ---------------- | --------------------------------------------------------------------- |
| `valid`          | Issued, not revoked, and the issuer is still registered               |
| `revoked`        | Revoked by its issuer                                                 |
| `issuer_revoked` | The platform removed the issuer, so none of its credentials are valid |
| `not_found`      | This exact file or hash was never issued                              |

`details` comes from the database and may be `null` even when the hash exists on-chain, for
example after a GDPR erasure.

---

## Admin

### `POST /api/admin/issuers` → 201

Creates a custodial wallet, funds it with `NF_ISSUER_FUND_WEI`, calls `addIssuer`, and
stores the Fernet-encrypted key.

```http
POST /api/admin/issuers
X-Admin-Token: ...
Content-Type: application/json

{
  "name": "Example University",
  "domain": "example.edu",
  "contact_name": "Grace Hopper",
  "contact_email": "registrar@example.edu"
}
```

```json
{
  "id": 1,
  "name": "Example University",
  "domain": "example.edu",
  "address": "0x8f3C…",
  "active": true,
  "created_at": "2026-12-11T12:00:00Z",
  "api_key": "nf_…",
  "contact_email": "registrar@example.edu",
  "temporary_password": "k7Qe-…"
}
```

`api_key` is returned **only here** and by `rotate-key`. `contact_name` and `contact_email`
are optional: when given, a console user is created for the issuer and its
`temporary_password` is returned once. That user must choose a new password at first sign-in.
Input is validated before anything is written to the chain, so a duplicate email fails with
409 and no wallet is created.

### `GET /api/admin/issuers` → 200

Returns a list of issuers (no keys).

### `DELETE /api/admin/issuers/{id}` → 200

Calls `removeIssuer` on-chain (if the issuer is still registered) and sets `active=false`.
All of the issuer's credentials then verify as `issuer_revoked`, and its API key stops
working.

### `POST /api/admin/issuers/{id}/rotate-key` → 200

Returns `{"api_key": "nf_…"}`. The old key is invalid immediately.

## Issuer

### `POST /api/credentials` → 201

The request is multipart.

| Field         | Type   | Notes                                             |
| ------------- | ------ | ------------------------------------------------- |
| `file`        | PDF    | The exact file the holder will present            |
| `holder_name` | string | Off-chain only                                    |
| `title`       | string | For example "BSc Computer Science"                |
| `issued_on`   | date   | `YYYY-MM-DD`                                      |
| `force`       | bool   | Overrides the high-risk forensics block (Phase 4) |

```bash
curl -X POST localhost:8000/api/credentials -H "X-API-Key: $KEY" \
  -F file=@cert.pdf -F holder_name="Ada Lovelace" -F title="BSc Mathematics" -F issued_on=2026-06-30
```

```json
{
  "hash": "0x9c…",
  "holder_name": "Ada Lovelace",
  "title": "BSc Mathematics",
  "issued_on": "2026-06-30",
  "tx_hash": "0x…",
  "token_id": "70712…",
  "forced": false,
  "forensics": null,
  "revoked_at": null,
  "created_at": "…",
  "verify_url": "http://localhost:8000/v/0x9c…",
  "qr_url": "http://localhost:8000/api/qr/0x9c….png"
}
```

Errors:

- 401: bad key
- 409: already issued (from the DB, or `code: AlreadyIssued` from the chain)
- 422: empty file or invalid fields
- 502: chain unavailable

### `GET /api/credentials` → 200

Returns the caller's own credentials, newest first.

### `POST /api/credentials/{hash}/revoke` → 200

Calls `revoke` with the issuer's wallet and returns the credential with `revoked_at` set.

Errors:

- 403: another issuer's credential
- 404: unknown hash
- 409: already revoked

## Public

### `POST /api/verify` (multipart `file`, optional `ai` bool) → 200

### `GET /api/verify/{hash}` → 200

```json
{
  "hash": "0x9c…",
  "status": "valid",
  "issuer_address": "0x8f3C…",
  "issued_at": "2026-12-11T12:00:00Z",
  "details": {
    "holder_name": "Ada Lovelace",
    "title": "BSc Mathematics",
    "issued_on": "2026-06-30",
    "issuer_name": "Example University",
    "issuer_domain": "example.edu",
    "tx_hash": "0x…"
  },
  "verify_url": "http://localhost:8000/v/0x9c…",
  "contract": "0x5FbD…",
  "forensics": null
}
```

For `not_found`, the fields `issuer_address`, `issued_at` and `details` are `null`.

### `GET /api/metadata/{hash}` → 200 or 404

This is the ERC-721 `tokenURI` target. It **never includes the holder name**.

```json
{
  "name": "BSc Mathematics",
  "description": "Academic credential anchored on-chain by noForgery. …",
  "external_url": "http://localhost:8000/v/0x9c…",
  "image": "http://localhost:8000/api/qr/0x9c….png",
  "attributes": [
    { "trait_type": "status", "value": "valid" },
    { "trait_type": "issuer", "value": "Example University" },
    { "trait_type": "title", "value": "BSc Mathematics" },
    { "trait_type": "issued_on", "value": "2026-06-30" }
  ]
}
```

### `GET /api/qr/{hash}.png` → 200 `image/png`

Returns a QR code that encodes `{NF_PUBLIC_BASE_URL}/v/{hash}`.

## Forensics

Rule-based PDF checks run:

- at **issuance**, always
- at **verify by file**, only when the status is `not_found`

The `forensics` object:

```json
{
  "risk": "medium",
  "findings": [
    {
      "id": "incremental_saves",
      "severity": "medium",
      "detail": "2 %%EOF markers: the file was modified and re-saved 1 time(s) after it was first written"
    }
  ],
  "ai": null
}
```

| Finding id          | Severity | Signal                                                                                       |
| ------------------- | -------- | -------------------------------------------------------------------------------------------- |
| `incremental_saves` | medium   | More than one `%%EOF` in the raw bytes (counted before parsing)                              |
| `parse_failure`     | high     | pypdf cannot read the file                                                                   |
| `mod_after_create`  | low      | `ModDate` is more than 60 s after `CreationDate`                                             |
| `editing_producer`  | medium   | Producer or Creator matches `NF_FORENSICS_EDIT_TOOLS`. Acrobat and Word are not on the list. |
| `image_only_pages`  | low      | A page has images but no text layer                                                          |

**Risk** is `high` if there is any high finding or at least 2 medium findings, `medium` for
exactly 1 medium finding, and `low` otherwise. Only the rules set the risk.

**`ai`** is one of:

- `null`: not run
- `{"status": "disabled"}`: `NF_OLLAMA_URL` is empty
- `{"status": "unavailable"}`: error, timeout or invalid output
- `{"status": "ok", "advisory": true, "model": "gemma2:9b", "concerns": [{"field", "issue"}], "summary": "…"}`

The AI result never changes `risk` or `status`.

### Issuance gate

When `risk == "high"` and `force` is not `true`, `POST /api/credentials` returns **422**:

```json
{
  "detail": "High tampering risk: this file looks modified. Check it, then resend with force=true to issue anyway.",
  "forensics": { "risk": "high", "findings": [ ... ], "ai": null }
}
```

With `force=true` the credential is issued, `forced: true` is stored and returned, and the
full `forensics` is kept on the record. The AI review runs at issuance only when it is enabled.

### Verify

`POST /api/verify` with `ai=true` adds the AI review to the `not_found` forensics. AI never runs
unless it is requested. For `valid`, `revoked` and `issuer_revoked`, `forensics` is `null`.

## HTML routes

These are server-rendered with Jinja2 and HTMX, and work without JavaScript. They call the same
services as the JSON API.

| Method   | Path                                            | Auth           | Purpose                                                                                                   |
| -------- | ----------------------------------------------- | -------------- | --------------------------------------------------------------------------------------------------------- |
| GET      | `/`                                             | —              | Verify page: upload a PDF or paste a hash                                                                 |
| POST     | `/verify/file`                                  | —              | Upload form. HTMX gets the result partial; without JS, the full page. `ai=true` runs the advisory review. |
| POST     | `/verify/hash`                                  | —              | Hash form. HTMX gets the partial plus `HX-Push-Url: /v/{hash}`; without JS, a 303 to `/v/{hash}`.         |
| GET      | `/v/{hash}`                                     | —              | Deep link (the QR target). 404 for a malformed hash.                                                      |
| GET/POST | `/login`                                        | CSRF           | Email and password → signed session cookie; admins land on `/admin`, issuer users on `/issuer`            |
| POST     | `/logout`                                       | session + CSRF | Clears the session                                                                                        |
| GET/POST | `/account/password`                             | session + CSRF | Change password. Required first after a temporary password.                                               |
| GET      | `/issuer`                                       | issuer + CSRF  | Issuer overview: counts, issue form, recent credentials                                                   |
| GET      | `/issuer/credentials[?q=&status=&page=]`        | issuer         | Search and filter the issuer's credentials, 25 per page                                                   |
| POST     | `/issuer/issue`                                 | issuer + CSRF  | Issue. 201 success, 422 high risk (offers "issue anyway" with `force=true`), 4xx errors                   |
| GET      | `/issuer/credentials/{hash}/revoke`             | issuer         | Inline confirmation (HTMX) or a confirmation page                                                         |
| POST     | `/issuer/credentials/{hash}/revoke`             | issuer + CSRF  | Revoke; returns the updated row (HTMX) or a 303                                                           |
| GET      | `/issuer/credentials/{hash}/slip[?holder=true]` | issuer         | Printable slip with QR. The holder name appears only with `holder=true`.                                  |
| GET/POST | `/issuer/api`, `/issuer/api/rotate`             | issuer + CSRF  | API usage and a new API key, shown once                                                                   |
| GET      | `/admin`                                        | admin          | Overview: counts, chain status, admin wallet balance, recent activity and credentials                     |
| GET/POST | `/admin/issuers`, `/admin/issuers/new`          | admin + CSRF   | List issuers; add one (wallet, funding, `addIssuer`, API key, optional first user)                        |
| GET/POST | `/admin/issuers/{id}[/details\|/users]`         | admin + CSRF   | Issuer detail: wallet and role on-chain, edit details, add users                                          |
| GET/POST | `/admin/issuers/{id}/rotate-key`                | admin + CSRF   | Confirm, then show a new API key once                                                                     |
| GET/POST | `/admin/issuers/{id}/remove`, `…/reinstate`     | admin + CSRF   | `removeIssuer` after confirmation; `addIssuer` again to reinstate                                         |
| GET      | `/admin/credentials[?q=&issuer=&status=&page=]` | admin          | Every credential, searchable and filterable                                                               |
| GET/POST | `/admin/users`                                  | admin + CSRF   | Every console user; add an admin                                                                          |
| POST     | `/admin/users/{id}/reset-password`              | admin + CSRF   | Temporary password, shown once                                                                            |
| POST     | `/admin/users/{id}/deactivate`, `…/activate`    | admin + CSRF   | Deactivate (not yourself, not the last admin) or reactivate                                               |
| GET      | `/admin/activity[?issuer=&page=]`               | admin          | Activity log                                                                                              |

Unauthenticated console requests get a 303 to `/login?next=…` (HTMX requests get an
`HX-Redirect`). Signing in to the other role's console gives a 403. A missing or wrong CSRF
token gives a 403. `/issuer/login` permanently redirects to `/login`.

The first admin is created on the server:

```bash
python -m app.cli create-admin --email ops@example.edu --name "Platform Ops"
python -m app.cli reset-password --email ops@example.edu   # recovery
```

Both prompt for the password (or read it from stdin with `--password-stdin`).

## Operations

### `GET /health` → 200 or 503

```json
{ "db": "ok", "rpc": "ok", "contract": "0x5FbD…", "ai": "disabled" }
```

- `db` and `rpc` are `ok` or `error`. Either one being `error` returns **503**.
- `ai` is `disabled`, `ok` or `error`. It is informational and never affects the status code.

Every response carries `X-Request-ID`. A safe incoming value is echoed; otherwise one is
generated. Security headers are listed in `SECURITY.md`.

## Limits and error codes

| Code | When                                                                                         |
| ---- | -------------------------------------------------------------------------------------------- |
| 413  | The request body exceeds `NF_MAX_UPLOAD_MB` (checked by Content-Length and while streaming)  |
| 415  | The upload is not `application/pdf` (or `application/x-pdf`), or does not start with `%PDF-` |
| 429  | A rate limit was exceeded (per client IP, slowapi)                                           |

| Limit (env)            | Default     | Applies to                                                                                 |
| ---------------------- | ----------- | ------------------------------------------------------------------------------------------ |
| `NF_RATE_LIMIT`        | `30/minute` | `GET /api/verify/{hash}`, `/api/metadata/*`, `/api/qr/*`, `/v/{hash}`, `POST /verify/hash` |
| `NF_RATE_LIMIT_UPLOAD` | `10/minute` | `POST /api/verify`, `POST /verify/file`                                                    |
| `NF_RATE_LIMIT_AI`     | `3/minute`  | Additional quota when `ai=true`                                                            |
| `NF_RATE_LIMIT_LOGIN`  | `10/minute` | `POST /login`                                                                              |

`NF_RATE_LIMIT_ENABLED=false` disables all limits, for example behind a gateway that
already enforces them. Authenticated issuer and admin API routes are size-capped but not
rate-limited.
