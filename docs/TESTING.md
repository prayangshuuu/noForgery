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
