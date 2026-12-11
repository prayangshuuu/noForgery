# Deployment

## Prerequisites

| Tool    | Version                     |
| ------- | --------------------------- |
| Node.js | 22 (see `contracts/.nvmrc`) |
| npm     | 10+                         |
| Python  | 3.12+                       |
| Docker  | 24+ (Compose v2)            |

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

## Docker Compose (full local stack)

`docker-compose.yml` runs these services:

| Service    | Image                  | Purpose                                                                                                                |
| ---------- | ---------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `postgres` | `postgres:16-alpine`   | Database (volume `pgdata`, healthcheck)                                                                                |
| `hardhat`  | `contracts/Dockerfile` | Local chain on `127.0.0.1:8545`                                                                                        |
| `deploy`   | same as `hardhat`      | One-shot: deploys `NoForgery`, writes `/deploy/NoForgery.json` to the shared `deploy` volume                           |
| `api`      | `backend/Dockerfile`   | Runs `alembic upgrade head`, then uvicorn on `127.0.0.1:8000` as non-root uid 10001, with a `HEALTHCHECK` on `/health` |
| `ollama`   | `ollama/ollama`        | Optional (`--profile ai`). Pulls `NF_OLLAMA_MODEL` (default `gemma2:9b`) on first start                                |

```bash
cp .env.example .env     # fill POSTGRES_PASSWORD, NF_ADMIN_TOKEN, NF_MASTER_KEY
docker compose up -d hardhat
docker compose logs hardhat | grep -m1 "Private Key"   # local admin key → NF_ADMIN_PRIVATE_KEY in .env
docker compose up -d --build --wait
curl -fsS localhost:8000/health
```

- **AI review:** set `NF_OLLAMA_URL=http://ollama:11434` in `.env`, then run
  `docker compose --profile ai up -d`. The first pull of a 9B model is several GB.
- **Re-running `up` is safe.** `deploy` runs with `NF_SKIP_IF_DEPLOYED=1`: it keeps the
  existing contract when `/deploy/NoForgery.json` points at live code on the same chain, and
  deploys only if the chain was reset. The Hardhat chain is in-memory, so restarting the
  `hardhat` container wipes it. Use `docker compose down -v` to reset the whole dev stack,
  database included, so the two stay consistent.
- **Verify-only mode:** leave `NF_ADMIN_PRIVATE_KEY` empty. Verification works, but issuer
  creation does not.
- Compose refuses to start when a required secret is missing (`${VAR:?}`). Ports bind to
  `127.0.0.1` only. Put a TLS reverse proxy in front for anything public.
- The API runs **one** uvicorn worker, because the chain service serialises nonces per
  process. Scale with a single writer, or add an external nonce manager first.

## Polygon Amoy

1. Fund a deployer wallet with test POL from the Polygon faucet.
2. Set the following in `contracts/.env` (never commit it):
   ```dotenv
   AMOY_RPC_URL=https://rpc-amoy.polygon.technology   # or your provider
   DEPLOYER_PRIVATE_KEY=0x...
   POLYGONSCAN_API_KEY=...                            # Etherscan API v2 key
   NF_METADATA_BASE_URI=https://verify.example.edu/api/metadata/
   NF_ADMIN_ADDRESS=0x...                              # optional: admin other than the deployer
   ```
3. Deploy and verify:
   ```bash
   npm run deploy:amoy -w contracts    # writes contracts/deployments/amoy.json (address, args, abi)
   npm run verify:amoy -w contracts    # Polygonscan source verification
   ```
   `deploy.js` refuses to run on a live network without `DEPLOYER_PRIVATE_KEY` and
   `NF_METADATA_BASE_URI`.
4. Point the backend at it:
   - `NF_RPC_URL=<amoy rpc>`, `NF_CHAIN_ID=80002`
   - `NF_ABI_PATH=/deploy/NoForgery.json` (mount `amoy.json` there)
   - `NF_ADMIN_PRIVATE_KEY=<admin key>`
   - `NF_EXPLORER_URL=https://amoy.polygonscan.com`
   - `NF_ISSUER_FUND_WEI`: lower it, for example `50000000000000000` (0.05 POL)
5. Record the address in `docs/CONTRACT.md`.

## Releases and CD

- `.github/workflows/cd.yml` runs on `v*` tags. It builds `backend/Dockerfile` and pushes
  `ghcr.io/<owner>/noforgery-api` tagged `{version}`, `{major}.{minor}`, `latest` and
  `sha-<sha>`, with SBOM and provenance attestations (`GITHUB_TOKEN`, `packages: write`).
- Dry run: **Actions → CD → Run workflow** with `push = false` builds without publishing.
- Release:
  ```bash
  git tag -s v0.1.0 -m "v0.1.0" && git push origin v0.1.0
  ```
- CI (`ci.yml`) has a `docker` job. It builds both images, checks `docker compose config`,
  brings the stack up with throwaway secrets, and requires `/health` to return 200.

## Production checklist

- [ ] HTTPS `NF_PUBLIC_BASE_URL` (enables HSTS and `Secure` cookies)
- [ ] Secrets in a secret manager; `NF_MASTER_KEY` never stored next to DB backups
- [ ] Reverse proxy sets `X-Forwarded-For`, and uvicorn `--forwarded-allow-ips` is limited to it
- [ ] Postgres backups; `alembic upgrade head` on deploy (done by the image)
- [ ] Rate limits tuned (`NF_RATE_LIMIT*`) and `NF_MAX_UPLOAD_MB` set
- [ ] Admin role moved to a multisig (later scope)
