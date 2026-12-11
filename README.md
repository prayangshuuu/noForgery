# noForgery

Verify academic credentials without contacting the institution: certificate hashes are anchored on Polygon as soulbound NFTs.

[![CI](https://github.com/prayangshuuu/noForgery/actions/workflows/ci.yml/badge.svg)](https://github.com/prayangshuuu/noForgery/actions/workflows/ci.yml)

## How it works

- Universities, registered by an admin, anchor each certificate's SHA-256 hash on-chain.
- Verifiers upload the PDF or scan its QR code. The verdict comes from the chain.
- Personal data stays off-chain. AI forensics is advisory only.

## Quickstart

```bash
cd contracts && npm ci && npx hardhat node          # terminal 1
cd contracts && npx hardhat run scripts/deploy.js --network localhost
cd backend && cp .env.example .env && pip install -e ".[dev]"
alembic upgrade head && uvicorn app.main:app --reload
```

Open http://localhost:8000.

## Docs

- [Plan and decisions](docs/PLAN.md)
- [Architecture](docs/ARCHITECTURE.md)
- [API](docs/API.md) · [Contract](docs/CONTRACT.md) · [Deployment](docs/DEPLOYMENT.md)
- [Security](docs/SECURITY.md) · [Testing](docs/TESTING.md)
