# Deployment

## Prerequisites

| Tool    | Version                     |
| ------- | --------------------------- |
| Node.js | 22 (see `contracts/.nvmrc`) |
| npm     | 10+                         |
| Python  | 3.12+                       |
| Docker  | 24+ (Phase 6)               |

## Local development

```bash
# JS tooling (root workspace includes contracts/)
npm ci

# Backend
cd backend
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env   # fill in secrets locally; never commit .env
```

Environment variables are documented in `backend/.env.example`, `contracts/.env.example` and
`ARCHITECTURE.md` §8.

## Local chain and contract

```bash
npm run node --workspace contracts            # terminal 1: Hardhat node on :8545
npm run deploy:local --workspace contracts    # terminal 2
```

`scripts/deploy.js` deploys `NoForgery(admin, NF_METADATA_BASE_URI)` and writes
`backend/app/abi/NoForgery.json` (`{address, chainId, abi}`). This file is **gitignored**
because it is specific to each deployment. Optional env:

- `NF_ADMIN_ADDRESS`: admin, defaulting to the deployer
- `NF_METADATA_BASE_URI`: `tokenURI` prefix
- `NF_ABI_OUT`: output path

## Running the backend locally

```bash
cd backend && source .venv/bin/activate
cp .env.example .env
# generate secrets
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # NF_MASTER_KEY
python -c "import secrets; print(secrets.token_urlsafe(32))"                               # NF_ADMIN_TOKEN
# NF_ADMIN_PRIVATE_KEY: for local dev, Hardhat account #0 as printed by `hardhat node`
alembic upgrade head
uvicorn app.main:app --reload
```

Create an issuer:

```bash
curl -X POST localhost:8000/api/admin/issuers -H "X-Admin-Token: $NF_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"Example University","domain":"example.edu"}'
```

Migrations: `alembic upgrade head` on SQLite (dev) or Postgres (`NF_DATABASE_URL`). New
migration: `alembic revision --autogenerate -m "..."`.

> Sections for Docker
> Compose, Amoy and CD (Phase 6) are added in those phases.
