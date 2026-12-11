# Smart Contract: `NoForgery`

Source: `contracts/contracts/NoForgery.sol`, written in Solidity 0.8.24 against OpenZeppelin
5.6, with `evmVersion: cancun` and the optimizer at 200 runs. The contract is **not
upgradeable** (PLAN D4).

## Interface

| Function                                                       | Access                          | Description                                                                                         |
| -------------------------------------------------------------- | ------------------------------- | --------------------------------------------------------------------------------------------------- |
| `addIssuer(address issuer, string name)`                       | `DEFAULT_ADMIN_ROLE`            | Grants `ISSUER_ROLE`; emits `IssuerAdded`. Reverts `ZeroAddress`, `AlreadyIssuer`.                  |
| `removeIssuer(address issuer)`                                 | `DEFAULT_ADMIN_ROLE`            | Revokes `ISSUER_ROLE`; emits `IssuerRemoved`. Reverts `NotIssuer`.                                  |
| `setBaseURI(string uri)`                                       | `DEFAULT_ADMIN_ROLE`            | Changes the `tokenURI` prefix; emits `BaseURIUpdated`.                                              |
| `issue(bytes32 hash) → tokenId`                                | `ISSUER_ROLE`                   | Mints soulbound token `uint256(hash)` to the issuer. Reverts `ZeroHash`, `AlreadyIssued`.           |
| `revoke(bytes32 hash)`                                         | `ISSUER_ROLE` + original issuer | Sets `revoked` and `revokedAt`. Reverts `UnknownCredential`, `NotOriginalIssuer`, `AlreadyRevoked`. |
| `verify(bytes32) → (exists, valid, revoked, issuer, issuedAt)` | view                            | `valid = exists && !revoked && hasRole(ISSUER_ROLE, issuer)`                                        |
| `credential(bytes32) → Credential`                             | view                            | Raw record; reverts `UnknownCredential`.                                                            |
| `tokenURI(uint256)`                                            | view                            | `baseURI + 0x<64 hex>`; reverts for unknown tokens.                                                 |
| `locked(uint256)`                                              | view                            | ERC-5192; always `true` for existing tokens.                                                        |

`struct Credential { address issuer; uint40 issuedAt; uint40 revokedAt; bool revoked; }` takes
up one storage slot.

The constructor is `constructor(address admin, string baseURI)`.

## Verdict semantics (used by the backend)

| `exists` | `revoked` | `valid` | Backend status   |
| -------- | --------- | ------- | ---------------- |
| false    | —         | false   | `not_found`      |
| true     | true      | false   | `revoked`        |
| true     | false     | false   | `issuer_revoked` |
| true     | false     | true    | `valid`          |

Removing an issuer invalidates all of its credentials without marking them revoked. Re-adding
the same address restores them.

## Soulbound rules

- `_update` reverts with `Soulbound()` whenever `from != 0 && to != 0`, so every
  `transferFrom` and `safeTransferFrom` fails. Minting is allowed. Burning is never exposed.
- `approve` and `setApprovalForAll` always revert with `Soulbound()`.
- `Locked(tokenId)` is emitted on mint. `supportsInterface(0xb45a3c0e)` (ERC-5192) is `true`.
- Tokens are minted to the **issuer's** address, because holders have no wallets in the MVP.

## Events and errors

Events: `IssuerAdded(issuer, name)`, `IssuerRemoved(issuer)`,
`CredentialIssued(hash, issuer, tokenId)`, `CredentialRevoked(hash, issuer)`,
`BaseURIUpdated(uri)`, `Locked(tokenId)`, plus the standard ERC-721 and AccessControl events.

Errors: `ZeroAddress`, `ZeroHash`, `AlreadyIssuer`, `NotIssuer`, `AlreadyIssued`,
`UnknownCredential`, `NotOriginalIssuer`, `AlreadyRevoked`, `Soulbound`, plus OpenZeppelin's
`AccessControlUnauthorizedAccount` and `ERC721NonexistentToken`.

Notes:

- `grantRole` and `revokeRole` from AccessControl are still callable by the admin. They skip
  the `IssuerAdded` and `IssuerRemoved` events, but `RoleGranted` and `RoleRevoked` are still
  emitted. The backend only uses `addIssuer` and `removeIssuer`.
- An issuer that calls `renounceRole(ISSUER_ROLE)` invalidates its own credentials, just as a
  removal would.

## Gas (Hardhat, optimizer at 200 runs)

| Method         | Avg gas   |
| -------------- | --------- |
| `addIssuer`    | 51 698    |
| `issue`        | 97 021    |
| `revoke`       | 31 370    |
| `removeIssuer` | 28 048    |
| `setBaseURI`   | 33 574    |
| Deployment     | 1 748 014 |

Reproduce with `REPORT_GAS=1 npx hardhat test`.

## Coverage

100% of lines, branches, functions and statements (22 tests). CI fails below 95%
(`npm run coverage --workspace contracts`, enforced by `scripts/check-coverage.js`).

## Slither triage

`slither . --fail-high` runs in CI with `slither.config.json`:

| Setting                                                 | Reason                                                                                                                                                                                                |
| ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `filter_paths: node_modules` and `exclude_dependencies` | Findings inside OpenZeppelin (solc-version, too-many-digits, assembly) are out of scope.                                                                                                              |
| `detectors_to_exclude: timestamp`                       | False positive. `verify` and `credential` compare `c.issuer` with `address(0)`, and Slither flags them only because the struct also holds `uint40` timestamps. No logic depends on `block.timestamp`. |

The last run returned 0 results.

## Offline compiler fallback

If `binaries.soliditylang.org` is unreachable, run:

```bash
HARDHAT_OFFLINE_SOLC=1 npx hardhat compile
```

This overrides `TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD` to use the npm `solc@0.8.24` (solcjs)
devDependency. It is slower and opt-in only.

## Deployments

| Network           | Address                                                                   |
| ----------------- | ------------------------------------------------------------------------- |
| Hardhat localhost | `0x5FbDB2315678afecb367f032d93F642f64180aa3` (deterministic first deploy) |
| Polygon Amoy      | _not deployed yet; see below_                                             |

### Deploying to Amoy

No funded deployer key was available when this was written, so the Amoy address is not
recorded yet. To deploy:

```bash
# contracts/.env: AMOY_RPC_URL, DEPLOYER_PRIVATE_KEY, POLYGONSCAN_API_KEY, NF_METADATA_BASE_URI
npm run deploy:amoy -w contracts   # → contracts/deployments/amoy.json
npm run verify:amoy -w contracts   # Polygonscan verification (Etherscan API v2)
```

Then add the address and the Polygonscan link to the table above. `deployments/amoy.json`
contains only public data (address, chain id, constructor arguments, ABI) and may be
committed. Full steps are in `DEPLOYMENT.md`.
