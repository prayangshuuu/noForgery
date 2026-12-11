# noForgery

Verify academic credentials without contacting the institution: certificate hashes are anchored on Polygon as soulbound NFTs.

[![CI](https://github.com/prayangshuuu/noForgery/actions/workflows/ci.yml/badge.svg)](https://github.com/prayangshuuu/noForgery/actions/workflows/ci.yml)

## How it works

- Universities, registered by an admin, anchor each certificate's SHA-256 hash on-chain.
- Verifiers upload the PDF or scan its QR code. The verdict comes from the chain.
- Personal data stays off-chain. AI forensics is advisory only.

## Quickstart

```bash
cp .env.example .env            # fill POSTGRES_PASSWORD, NF_ADMIN_TOKEN, NF_MASTER_KEY
docker compose up -d --build --wait && curl localhost:8000/health
```

Or run it without Docker:

```bash
npm ci && npm run node -w contracts           # terminal 1: local chain
npm run deploy:local -w contracts             # terminal 2: deploy, writes backend ABI
cd backend && pip install -e ".[dev]" && cp .env.example .env   # fill secrets
alembic upgrade head && uvicorn app.main:app --reload
```

Open http://localhost:8000 to verify, or http://localhost:8000/issuer for the issuer dashboard.

## Docs

- [Plan and decisions](docs/PLAN.md)
- [Architecture](docs/ARCHITECTURE.md)
- [API](docs/API.md) · [Contract](docs/CONTRACT.md) · [Deployment](docs/DEPLOYMENT.md)
- [Security](docs/SECURITY.md) · [Testing](docs/TESTING.md)
