# @pipes/relay

Encryption primitives for the Pipes coordination relay. Extracted from the
relay running in production behind `nftmail.box` / `worker.nftmail.box`.

Symmetric encryption, hashing and key derivation use the Web Crypto API
(`crypto.subtle`). Curve operations use [`@noble/curves`]; Ethereum address
derivation uses keccak-256 from [`@noble/hashes`]. It runs unmodified on
Cloudflare Workers, Bun, Deno, Node 22.6+ and in browsers.

[`@noble/hashes`]: https://github.com/paulmillr/noble-hashes
[`@noble/curves`]: https://github.com/paulmillr/noble-curves

## Dependencies

Earlier versions of this package had none, and ran entirely on Web Crypto. That
is no longer possible: **Web Crypto does not expose secp256k1**, and the whole
point of the v2 migration is to use Ethereum's curve. The alternative to a
dependency is hand-writing constant-time field arithmetic, which is a far worse
risk than depending on a reviewed implementation. Node's native
`crypto.createECDH('secp256k1')` exists but is Node-only, and this package must
also run on Cloudflare Workers and in browsers.

The runtime tree is two packages, both MIT, and pinned to exact versions so a
compromised release cannot arrive through a semver range:

| Package | Used for | In the confidentiality path? |
|---|---|---|
| `@noble/curves` | ECDH for ECIES; public-key recovery | Yes |
| `@noble/hashes` | keccak-256, for address derivation and EIP-55 | No — identity checks only |

`@noble/curves` is used in preference to the smaller `@noble/secp256k1`
specifically because it is independently audited and this code sits in the
confidentiality path:

- **`@noble/curves`** — audited at v2.3.0 (Trail of Bits, Aug 2026, scope:
  everything) and at v1.6.0 (Cure53, Sep 2024).
- **`@noble/hashes`** — audited at v1.0.0 (Cure53, Jan 2022, funded by the
  Ethereum Foundation), with keccak-256 in scope.

In both cases the audited version is not byte-identical to the version pinned
here, so "audited" describes the codebase's history, not a certificate over
these exact files.

## Modules

| Module | Purpose |
|---|---|
| `ecies.ts` | ECIES: ephemeral ECDH → HKDF-SHA256 → AES-256-GCM, plus a SHA-256 content hash checked on decrypt |
| `identity.ts` | Recovers a signer's public key from their signature and verifies it against their address — this is what binds encryption to signer identity |
| `edge-encrypt.ts` | Seals cleartext on arrival and derives the audit hash, so only a hash is ever logged or persisted |
| `waku.ts` | Deterministic content-topic derivation for direct, broadcast and group messages — routing without sender metadata on the wire |

## Usage

```ts
import { generateKeyPair, encrypt, decrypt } from '@pipes/relay';

const { publicKey, privateKey } = generateKeyPair();

const envelope = await encrypt('payload for the signer set', publicKey);
// envelope: { version, ephemeralPublicKey, iv, ciphertext, tag, contentHash }

const plaintext = await decrypt(envelope, privateKey);
```

In practice you do not generate a key at all — a signer's wallet key *is* their
encryption key, and the relay recovers the public half from a signature it can
verify against their address:

```ts
import { verifiedPublicKeyFromSignature, encrypt } from '@pipes/relay';

// The relay sees only the message, the signature and the claimed address.
const publicKey = verifiedPublicKeyFromSignature(message, signature, signerAddress);

// Throws if the signature was not produced by signerAddress, so an operator
// cannot substitute a key of its own.
const envelope = await encrypt('coordinate: sign safe tx 42', publicKey);
```

Sealing on receipt, so cleartext is never persisted:

```ts
import { sealCleartext, buildAuditHashEntry, releasePlaintext } from '@pipes/relay';

const sealed = await sealCleartext({ from, to, subject, body, timestamp: Date.now() });
const envelope = await encrypt(sealed._plaintext, recipientPublicKey);

// Only the hash is logged; the plaintext reference is dropped.
const audit = buildAuditHashEntry(sealed, recipient, Date.now());
const safe = releasePlaintext(sealed);
```

## Design notes

**Cleartext is never persisted.** `sealCleartext` hashes the canonical JSON
immediately on receipt. The plaintext lives only in memory, on the field
`_plaintext`, until `encrypt` consumes it; `releasePlaintext` then drops the
reference. Only `contentHash` reaches storage or the audit log.

**Integrity is verified on decrypt.** AES-GCM already authenticates the
ciphertext; `decrypt` additionally recomputes SHA-256 over the recovered
plaintext and throws on mismatch.

**Topics are derived, not assigned.** Both parties independently derive the
same content topic by sorting the participant identifiers, so no directory
lookup is needed and no routing metadata has to be published.

**Keys are Ethereum keys.** Envelope v2 uses secp256k1 — the curve Ethereum and
Safe use — so a signer's existing wallet keypair is their encryption keypair.
There is no separate encryption key to generate, store, rotate or recover, and
the relay never holds or distributes one; it recovers the public half from a
signature and verifies it against the signer's address.

**Both public keys are bound into key derivation.** The HKDF `info` covers the
ephemeral and recipient public keys, so a key derived for one (ephemeral,
recipient) pair cannot be replayed against another.

## Versioning

| Version | Curve | Status |
|---|---|---|
| v2 | secp256k1 | Current. Produced for all secp256k1 recipients. |
| v1 | P-256 (secp256r1) | Legacy. Decrypt is supported indefinitely because v1 ciphertext exists at rest. |

`decrypt()` dispatches on `envelope.version`, so pre-migration ciphertext stays
readable. `encrypt()` resolves the curve from the recipient's key and will still
produce a v1 envelope for a P-256 recipient, so agents that have not re-keyed
keep working during the transition. Uncompressed keys on both curves are 65
bytes starting `0x04` and so are indistinguishable by length; the curve is
resolved by testing point membership.

## Current limitations

These are known gaps, tracked in the root `SCOPE.md`. They are listed here
because they materially affect what this package does and does not guarantee
today.

**The deployed relay has not been migrated yet.** This package is the reference
implementation and is secp256k1 by default, but the relay running behind
`nftmail.box` still issues v1 (P-256) envelopes and still reads recipient keys
from its own registry. Until that wiring lands, the operator-blind property
described above holds for this library, **not** for the live deployment.

**Topic derivation uses FNV-1a, truncated to 32 bits.** `waku.ts` uses a
non-cryptographic hash for topic derivation. Topics are guessable from
participant identifiers, and 32 bits is small enough to enumerate, so topics
should be treated as routing hints and never as secrets. Confidentiality comes
from ECIES, not from topic secrecy.

**The GCM tag field is empty by convention.** `EncryptedEnvelope.tag` is always
`''` because Web Crypto appends the 16-byte authentication tag to the
ciphertext. The field is retained for wire compatibility.

**Not yet audited.** A third-party security review is part of the funding scope
described in `SCOPE.md`.

## Licence

MIT — see the `LICENSE` file at the repository root.
