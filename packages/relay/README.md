# @pipes/relay

Encryption primitives for the Pipes coordination relay. Extracted from the
relay running in production behind `nftmail.box` / `worker.nftmail.box`.

**Zero runtime dependencies.** Everything is built on the Web Crypto API
(`crypto.subtle`), so it runs unmodified on Cloudflare Workers, Bun, Deno,
Node 18+ and in browsers.

## Modules

| Module | Purpose |
|---|---|
| `ecies.ts` | ECIES: ephemeral ECDH → HKDF-SHA256 → AES-256-GCM, plus a SHA-256 content hash checked on decrypt |
| `edge-encrypt.ts` | Seals cleartext on arrival and derives the audit hash, so only a hash is ever logged or persisted |
| `waku.ts` | Deterministic content-topic derivation for direct, broadcast and group messages — routing without sender metadata on the wire |

## Usage

```ts
import { generateKeyPair, encrypt, decrypt } from '@pipes/relay';

const { publicKey, privateKey } = await generateKeyPair();

const envelope = await encrypt('payload for the signer set', publicKey);
// envelope: { version, ephemeralPublicKey, iv, ciphertext, tag, contentHash }

const plaintext = await decrypt(envelope, privateKey);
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

## Current limitations

These are known gaps, tracked in the root `SCOPE.md`. They are listed here
because they materially affect what this package does and does not guarantee
today.

**The curve is P-256, not secp256k1.** The Web Crypto API does not expose
secp256k1, so this implementation uses P-256 (secp256r1). The practical
consequence is that a recipient's encryption keypair is *separate* from their
Ethereum/Safe keypair: public keys are registered out-of-band and looked up by
the relay rather than derived from a wallet signature. **Encryption is
therefore not yet cryptographically bound to Safe signer identity**, and the
relay operator participates in key distribution. Migrating to secp256k1 would
remove the separate key registry and close both gaps.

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
