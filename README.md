# Pipes

Encrypted, operator-blind coordination for Gnosis Safe signers.

Safe secures execution. The coordination that precedes execution — discussing
the payload, confirming who signs, tracking quorum — happens on Discord,
Telegram and Signal, which leak metadata, are not bound to signer identity, and
require manual offboarding when a signer rotates out. Pipes closes that gap
with a relay that cannot read the messages it carries.

- Funding proposal: [GIP: Should GnosisDAO fund Pipes?](https://forum.gnosis.io/t/gip-xxx-should-gnosisdao-fund-pipes-encrypted-coordination-infrastructure-for-safe-signers/12444)
- Consumer proof-of-concept: [nftfax.app](https://nftfax.app) — a collaborative art relay game on Base, built on this relay to exercise it with real traffic

## Repository layout

| Path | Contents |
|---|---|
| `packages/relay/` | Encryption primitives extracted from the production relay: ECIES, edge sealing, metadata-private topic derivation. Zero runtime dependencies. |
| `SCOPE.md` | Full implementation scope: Safe module, HOPR/Gnosis VPN transport, SDK, reference UI, audit and deployment plan. |

## Status

The relay is running in production behind `nftmail.box` / `worker.nftmail.box`
and carries live traffic. `packages/relay` is the encryption core of that
system, published here with tests.

What is **not** yet true, and is the subject of the funding scope:

- **Encryption is not yet bound to Safe signer identity.** The relay uses P-256
  (secp256r1), because the Web Crypto API does not expose secp256k1. Encryption
  keys are therefore separate from signers' Ethereum keys and are distributed
  by the relay. Migrating to secp256k1 would make a signer's existing wallet key
  their encryption key and remove the relay from key distribution.
- **No Safe module yet.** Automatic channel rotation on signer-set change is
  designed but not deployed.
- **No mixnet transport yet.** Topic derivation exists; HOPR/Gnosis VPN
  transport is scoped, not built.
- **Not audited.** A third-party review is part of the scope.

See `packages/relay/README.md` for the precise guarantees the current code does
and does not provide.

## Development

```bash
cd packages/relay
npm run typecheck
npm test
```

Tests run on Node's built-in runner with native TypeScript support, and need
Node 22.6+ (developed against Node 25). No install step is required for the
tests themselves — the package has no runtime dependencies.

## Licence

MIT
