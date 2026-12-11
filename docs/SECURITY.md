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

## Privacy

- Only `sha256(pdf)` goes on-chain. Holder names exist only in the database.
- `/api/metadata/{hash}`, the public `tokenURI` target, never returns the holder's name.
- Verify results show the holder's name only to someone who already has the PDF or the hash
  or QR code.
- GDPR erasure: revoke on-chain, then delete the credential row. The on-chain hash then no
  longer links to a person.

## Trust model

The chain is the source of truth for verdicts. Editing the database cannot make a credential
`valid`. See `ARCHITECTURE.md` §9.
