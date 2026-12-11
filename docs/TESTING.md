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

## pre-commit

```bash
pipx install pre-commit   # or: uv tool install pre-commit
pre-commit install
pre-commit run --all-files
```

Hooks: private-key detection, large files, whitespace, ruff, ruff-format, prettier, solhint.
The prettier and solhint hooks use the local `node_modules`, so run `npm ci` first.

## Current test counts

| Suite     | Tests                        |
| --------- | ---------------------------- |
| Contracts | 1 (placeholder)              |
| Backend   | 1 (placeholder: app imports) |
