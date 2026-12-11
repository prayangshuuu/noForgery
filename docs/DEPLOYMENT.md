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

> Sections for the local Hardhat deploy (Phase 2), running the backend (Phase 3), Docker
> Compose, Amoy and CD (Phase 6) are added in those phases.
