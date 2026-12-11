# noForgery: Architecture

This document describes the architecture that `docs/PLAN.md` decided on. Section numbers are
stable; later phases refer to them.

## 1. Overview

noForgery has three parts:

1. **`contracts/`**: Hardhat 2 project with the `NoForgery` soulbound ERC-721 registry
   (Solidity 0.8.24, OpenZeppelin v5, `evmVersion: cancun`).
2. **`backend/`**: FastAPI app that serves the JSON API and the Jinja and HTMX UI, talks to
   the chain through web3.py, and keeps off-chain details in SQL.
3. **`docs/`**: plan, architecture and per-area docs.

```
noForgery/
├── contracts/            # Hardhat: contracts/, test/, scripts/, hardhat.config.js
├── backend/
│   ├── app/
│   │   ├── main.py  config.py  db.py  security.py
│   │   ├── routers/      # admin.py issuer.py public.py ui.py
│   │   ├── services/     # chain.py crypto.py forensics.py ai.py qr.py
│   │   ├── models/       # issuer.py credential.py
│   │   ├── templates/    # Jinja2 + HTMX
│   │   └── abi/          # NoForgery.json written by the deploy script
│   ├── alembic/
│   └── tests/
├── docs/
└── .github/workflows/    # ci.yml, cd.yml
```

## 2. Component diagram

```mermaid
flowchart LR
  subgraph Clients
    V[Verifier browser]
    I[Issuer dashboard]
    A[Admin client]
  end
  subgraph Backend["FastAPI backend"]
    UI[ui router<br/>Jinja2 + HTMX]
    PUB[public router]
    ISS[issuer router]
    ADM[admin router]
    SEC[security<br/>admin token / API key]
    CH[chain service<br/>web3.py]
    FX[forensics service<br/>pypdf rules]
    AI[ai service<br/>httpx → Ollama]
    QR[qr service<br/>segno]
    CR[crypto service<br/>Fernet]
  end
  DB[(SQLite / Postgres)]
  N[(Polygon / Hardhat<br/>NoForgery contract)]
  O[Ollama<br/>Gemma 2 9B]

  V --> UI --> PUB
  I --> UI --> ISS
  A --> ADM
  ISS & ADM --> SEC
  PUB --> CH & FX & QR
  ISS --> FX & CH & CR
  ADM --> CH & CR
  FX -.optional.-> AI -.-> O
  CH --> N
  PUB & ISS & ADM --> DB
```

## 3. Sequence: issuance

```mermaid
sequenceDiagram
  actor U as Issuer (API key)
  participant API as FastAPI
  participant FX as Forensics
  participant DB as Database
  participant CR as Crypto (Fernet)
  participant CH as Chain service
  participant SC as NoForgery

  U->>API: POST /api/credentials (pdf, holder_name, title, issued_on, force?)
  API->>API: sha256(api_key) → issuer lookup
  API->>API: hash = sha256(pdf bytes)
  API->>FX: analyse(pdf bytes)  [%%EOF counted before parse]
  FX-->>API: findings, risk
  alt risk == high and not force
    API-->>U: 422 {findings}
  end
  API->>DB: hash already present?
  API->>CR: decrypt(issuer.encrypted_key)
  API->>CH: issue(hash) signed by issuer wallet
  CH->>SC: issue(bytes32)
  SC-->>CH: receipt + CredentialIssued
  CH-->>API: tx_hash, token_id (process_receipt, errors=DISCARD)
  API->>DB: insert credential (details, forensics, tx_hash)
  API-->>U: 201 {hash, tx_hash, verify_url, qr_url, forensics}
```

## 4. Sequence: verification

```mermaid
sequenceDiagram
  actor V as Verifier
  participant API as FastAPI
  participant CH as Chain service
  participant SC as NoForgery
  participant DB as Database
  participant FX as Forensics

  alt upload
    V->>API: POST /api/verify (pdf, ai?)
    API->>API: hash = sha256(bytes)
  else hash or QR deep link
    V->>API: GET /api/verify/{hash}  (or /v/{hash})
  end
  API->>CH: verify(hash)
  CH->>SC: verify(bytes32) [view]
  SC-->>CH: exists, valid, revoked, issuer, issuedAt
  CH-->>API: status ∈ {valid, revoked, issuer_revoked, not_found}
  opt status != not_found
    API->>DB: details by hash (holder, title, issuer name)
  end
  opt status == not_found and file uploaded
    API->>FX: analyse(bytes) (+ Gemma only if ai=true and enabled)
  end
  API-->>V: {status (from chain), details (from DB), forensics?}
```

Status mapping: `!exists → not_found`; `revoked → revoked`; `!valid → issuer_revoked`;
otherwise `valid`.

## 5. Data model

```mermaid
erDiagram
  ISSUER ||--o{ CREDENTIAL : issues
  ISSUER ||--o{ USER : "has console users"
  USER ||--o{ AUDIT_EVENT : performs
  ISSUER {
    int id PK
    string name
    string domain
    string address UK "EOA, checksummed"
    text encrypted_key "Fernet(NF_MASTER_KEY)"
    string api_key_hash UK "sha256 hex"
    bool active
    datetime created_at
  }
  CREDENTIAL {
    int id PK
    string hash UK "0x + 64 hex"
    int issuer_id FK
    string holder_name "PII, off-chain only"
    string title
    date issued_on
    string tx_hash
    string token_id
    bool forced "high-risk override"
    json forensics
    datetime revoked_at "mirror of chain, display only"
    datetime created_at
  }
  USER {
    int id PK
    string email UK "lowercase"
    string name
    string role "admin | issuer"
    int issuer_id FK "issuer users only"
    string password_hash "scrypt"
    bool must_change_password
    bool active
    datetime last_login_at
    datetime created_at
  }
  AUDIT_EVENT {
    int id PK
    datetime created_at
    int actor_id FK "null for API, CLI, anonymous"
    string actor_label
    string action "e.g. issuer.created"
    string summary
    int issuer_id FK
    string ip
  }
```

The DB never decides a verdict. `revoked_at` and `active` mirror the chain for listing and
display only.

## 6. Contract interface (`NoForgery`)

```solidity
// roles
bytes32 public constant ISSUER_ROLE = keccak256("ISSUER_ROLE");
function addIssuer(address issuer, string calldata name) external;     // DEFAULT_ADMIN_ROLE
function removeIssuer(address issuer) external;                         // DEFAULT_ADMIN_ROLE
function setBaseURI(string calldata uri) external;                      // DEFAULT_ADMIN_ROLE

// credentials
function issue(bytes32 hash) external returns (uint256 tokenId);        // ISSUER_ROLE
function revoke(bytes32 hash) external;                                 // original issuer, still ISSUER_ROLE
function verify(bytes32 hash) external view
    returns (bool exists, bool valid, bool revoked, address issuer, uint40 issuedAt);
function credential(bytes32 hash) external view returns (Credential memory);
function tokenURI(uint256 tokenId) public view returns (string memory); // baseURI + 0x<hash>
function locked(uint256 tokenId) external view returns (bool);         // ERC-5192, always true

struct Credential { address issuer; uint40 issuedAt; uint40 revokedAt; bool revoked; }

event IssuerAdded(address indexed issuer, string name);
event IssuerRemoved(address indexed issuer);
event CredentialIssued(bytes32 indexed hash, address indexed issuer, uint256 tokenId);
event CredentialRevoked(bytes32 indexed hash, address indexed issuer);
event BaseURIUpdated(string uri);

error ZeroHash(); error AlreadyIssued(bytes32); error UnknownCredential(bytes32);
error NotOriginalIssuer(); error AlreadyRevoked(bytes32); error Soulbound();
```

`tokenId = uint256(hash)`. Transfers, `approve` and `setApprovalForAll` revert with
`Soulbound()`. The contract is **not upgradeable**.

## 7. API

| Method | Path                                 | Auth                | Purpose                                                            | Phase |
| ------ | ------------------------------------ | ------------------- | ------------------------------------------------------------------ | ----- |
| POST   | `/api/admin/issuers`                 | Admin token         | Create issuer: wallet, fund, `addIssuer`; returns the API key once | 3     |
| GET    | `/api/admin/issuers`                 | Admin token         | List issuers                                                       | 3     |
| DELETE | `/api/admin/issuers/{id}`            | Admin token         | `removeIssuer`, mark inactive                                      | 3     |
| POST   | `/api/admin/issuers/{id}/rotate-key` | Admin token         | New API key                                                        | 3     |
| POST   | `/api/credentials`                   | API key             | Issue (multipart PDF + fields, `force`)                            | 3, 4  |
| GET    | `/api/credentials`                   | API key             | List own credentials                                               | 3     |
| POST   | `/api/credentials/{hash}/revoke`     | API key             | Revoke own credential                                              | 3     |
| POST   | `/api/verify`                        | —                   | Verify by upload (`ai` flag)                                       | 3, 4  |
| GET    | `/api/verify/{hash}`                 | —                   | Verify by hash                                                     | 3     |
| GET    | `/api/metadata/{hash}`               | —                   | ERC-721 metadata (no holder name)                                  | 3     |
| GET    | `/api/qr/{hash}.png`                 | —                   | QR code linking to `/v/{hash}`                                     | 3     |
| GET    | `/`, `/v/{hash}`                     | —                   | Public verify page                                                 | 5     |
| GET    | `/login`, `/account/password`        | — / session         | Email and password sign-in, password change                        | 5     |
| GET    | `/issuer`, …                         | Issuer user session | Issuer console: issue, search, revoke, slips, API key              | 5     |
| GET    | `/admin`, …                          | Admin user session  | Admin console: issuers, users, credentials, activity               | 5     |
| GET    | `/health`                            | —                   | DB and RPC liveness                                                | 6     |

Full request and response shapes live in `docs/API.md`.

## 8. Environment variables

| Variable                                                            | Used by   | Default (dev)                          | Notes                                                                        |
| ------------------------------------------------------------------- | --------- | -------------------------------------- | ---------------------------------------------------------------------------- |
| `NF_DATABASE_URL`                                                   | backend   | `sqlite:///./noforgery.db`             | Postgres in Docker                                                           |
| `NF_RPC_URL`                                                        | backend   | `http://127.0.0.1:8545`                | Amoy RPC in staging                                                          |
| `NF_CHAIN_ID`                                                       | backend   | `31337`                                | `80002` for Amoy                                                             |
| `NF_CONTRACT_ADDRESS`                                               | backend   | from `app/abi/NoForgery.json`          | Optional override                                                            |
| `NF_ABI_PATH`                                                       | backend   | `app/abi/NoForgery.json`               | Deployment file written by `deploy.js`                                       |
| `NF_ADMIN_PRIVATE_KEY`                                              | backend   | —                                      | Holds `DEFAULT_ADMIN_ROLE`; funds issuers. **Secret**                        |
| `NF_ADMIN_TOKEN`                                                    | backend   | —                                      | Admin API token. **Secret**                                                  |
| `NF_MASTER_KEY`                                                     | backend   | —                                      | Fernet key (comma-separated for rotation). **Secret**                        |
| `NF_ISSUER_FUND_WEI`                                                | backend   | `1000000000000000000`                  | Funding per new issuer wallet                                                |
| `NF_PUBLIC_BASE_URL`                                                | backend   | `http://localhost:8000`                | Used in QR codes and verify URLs                                             |
| `NF_EXPLORER_URL`                                                   | backend   | empty                                  | Block explorer base (e.g. `https://amoy.polygonscan.com`); empty hides links |
| `NF_SESSION_MAX_AGE`                                                | backend   | `28800`                                | Console session lifetime (seconds)                                           |
| `NF_OLLAMA_URL`                                                     | backend   | empty (AI disabled)                    | e.g. `http://ollama:11434`                                                   |
| `NF_FORENSICS_EDIT_TOOLS`                                           | backend   | photoshop, pdfescape, sejda, …         | Comma-separated Producer/Creator substrings flagged as editing tools         |
| `NF_OLLAMA_MODEL`                                                   | backend   | `gemma2:9b`                            |                                                                              |
| `NF_MAX_UPLOAD_MB`                                                  | backend   | `10`                                   | Body and file cap (413)                                                      |
| `NF_RATE_LIMIT`                                                     | backend   | `30/minute`                            | Public read routes                                                           |
| `NF_RATE_LIMIT_UPLOAD` / `NF_RATE_LIMIT_AI` / `NF_RATE_LIMIT_LOGIN` | backend   | `10/minute` / `3/minute` / `10/minute` | Upload verify, AI review, issuer login                                       |
| `NF_RATE_LIMIT_ENABLED`                                             | backend   | `true`                                 | Disable when a gateway already limits                                        |
| `NF_LOG_LEVEL`                                                      | backend   | `INFO`                                 |                                                                              |
| `POSTGRES_PASSWORD`                                                 | compose   | —                                      | Postgres password in `docker-compose.yml`. **Secret**                        |
| `HARDHAT_OFFLINE_SOLC`                                              | contracts | unset                                  | `1` → use npm `solc@0.8.24`                                                  |
| `HARDHAT_RPC_URL`                                                   | contracts | `http://127.0.0.1:8545`                | URL of the `localhost` network (tests use a random port)                     |
| `NF_ADMIN_ADDRESS` / `NF_ABI_OUT`                                   | contracts | deployer / backend abi path            | Deploy script options                                                        |
| `NF_SKIP_IF_DEPLOYED`                                               | contracts | unset                                  | `1` = keep an existing live deployment (compose)                             |
| `NF_METADATA_BASE_URI`                                              | contracts | `http://localhost:8000/api/metadata/`  | Constructor `baseURI`                                                        |
| `AMOY_RPC_URL`                                                      | contracts | public Amoy RPC                        | Amoy network URL                                                             |
| `DEPLOYER_PRIVATE_KEY`                                              | contracts | —                                      | Amoy deployer. **Secret**                                                    |
| `POLYGONSCAN_API_KEY`                                               | contracts | —                                      | Contract verification                                                        |

Every variable appears in the relevant `.env.example`. Real `.env` files are never committed.

## 9. Trust boundaries

```mermaid
flowchart TB
  subgraph T0["Untrusted"]
    P[Uploaded PDFs]
    B[Browsers / public internet]
    LLM[LLM output]
  end
  subgraph T1["Authenticated callers"]
    IK[Issuer with API key]
    AT[Admin with token]
  end
  subgraph T2["Server trust zone"]
    APP[FastAPI process]
    ENV[Env secrets:<br/>NF_MASTER_KEY, NF_ADMIN_TOKEN,<br/>NF_ADMIN_PRIVATE_KEY]
    DB[(DB: PII + encrypted keys)]
  end
  subgraph T3["Source of truth"]
    CHAIN[(NoForgery on Polygon)]
  end
  P & B --> APP
  IK & AT --> APP
  APP --> DB
  ENV --> APP
  APP --> CHAIN
  LLM -. advisory only .-> APP
```

1. **Internet → API.** Every input is untrusted. PDFs are parsed defensively (`%%EOF` counted
   first, parse errors caught), uploads are size-capped, and public routes are rate-limited.
2. **Caller → privileged routes.** The admin token is compared in constant time. API keys are
   looked up by SHA-256 and never stored in plaintext.
3. **App → DB.** The DB holds PII and _encrypted_ issuer keys. It is useless for signing
   without `NF_MASTER_KEY`, which lives only in the environment.
4. **App → chain.** The chain is authoritative for verdicts. The DB cannot make a credential
   valid.
5. **LLM → app.** Model output is data. It is shown as advisory and never feeds the risk level
   or the verdict.
