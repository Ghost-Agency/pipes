# Pipes

Client-side encrypted coordination primitives for Gnosis Safe signers.

Safe secures execution. The coordination that precedes execution — discussing
the payload, confirming who signs, tracking quorum — happens on Discord,
Telegram and Signal, which leak metadata, are not bound to signer identity, and
require manual offboarding when a signer rotates out. Pipes is designed to close
that gap with a relay that stores ciphertext rather than plaintext.

- Funding proposal: [GIP: Should GnosisDAO fund Pipes?](https://forum.gnosis.io/t/gip-xxx-should-gnosisdao-fund-pipes-encrypted-coordination-infrastructure-for-safe-signers/12444)
- Consumer proof-of-concept: [nftfax.app](https://nftfax.app) — a collaborative art relay game on Base, built on this relay to exercise it with real traffic

## Repository layout

| Path | Contents |
|---|---|
| `packages/relay/` | Encryption primitives extracted from the production relay: secp256k1 ECIES, signer-identity binding, edge sealing and deterministic topic derivation. |
| `SCOPE.md` | Full implementation scope: Safe module, HOPR/Gnosis VPN transport, SDK, reference UI, audit and deployment plan. |

## Status

The relay is running in production behind `nftmail.box` / `worker.nftmail.box`
and carries live traffic. `packages/relay` is the encryption core of that
system, published here with tests.

`packages/relay` binds encryption to signer identity: it uses secp256k1, so a
signer's existing wallet key is their encryption key, and the relay recovers the
public half from a verifiable signature instead of holding a key registry.

What is **not** yet true, and is the subject of the funding scope:

- **The deployed relay still runs the pre-migration path.** The published
  reference implementation is secp256k1, but the live relay still issues v1
  (P-256) envelopes and reads recipient keys from its own registry. Wiring the
  migration into production is the first task.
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
Node 22.6+ (developed against Node 25). Run `npm install` first: curve
operations depend on `@noble/curves` and address derivation on `@noble/hashes`.
Both are MIT, independently audited and pinned to exact versions, so the runtime
tree is two packages; everything else uses the Web Crypto API. Web Crypto does
not expose secp256k1, which is why the dependency exists at all — see
`packages/relay/README.md` for the reasoning and the precise audit status.

## Licence

MIT
