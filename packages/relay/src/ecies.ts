/// @module ecies
/// ECIES (Elliptic Curve Integrated Encryption Scheme).
///
/// Flow:
///   Encrypt: ephemeralPub + AES-256-GCM(HKDF(ECDH(ephPriv, recipPub)), plaintext)
///   Decrypt: ECDH(recipPriv, ephPub) → HKDF → AES-256-GCM open
///
/// ── Curves ───────────────────────────────────────────────────────────────────
///
/// v2 (current): **secp256k1** — the curve Ethereum and Safe use. A recipient's
/// existing wallet keypair IS their encryption keypair, so there is no separate
/// key to generate, store or recover, and the relay does not need to hold or
/// distribute encryption keys. See `identity.ts` for recovering a recipient's
/// public key from a signature, which is what binds encryption to signer
/// identity.
///
/// v1 (legacy): **P-256 (secp256r1)** via Web Crypto. Retained for DECRYPT ONLY,
/// because ciphertext encrypted under v1 already exists at rest. New envelopes
/// are always v2. `encrypt()` will still produce a v1 envelope if handed a
/// P-256 recipient key, so that agents which have not re-keyed keep working
/// during the transition.
///
/// Uncompressed public keys on both curves are 65 bytes starting with 0x04 and
/// are therefore indistinguishable by length. The curve is resolved by testing
/// point membership — see `isSecp256k1PublicKey`.
///
/// Curve operations come from `@noble/curves` rather than the smaller
/// `@noble/secp256k1`, because the former is independently audited (Trail of
/// Bits, Aug 2026, full scope; Cure53, Sep 2024) and this code sits in the
/// confidentiality path. Symmetric encryption and HKDF remain on Web Crypto.

import { secp256k1 as secp } from '@noble/curves/secp256k1.js';

// --- Helpers ---

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const result = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
}

// ═══════════════════════════════════════════════════════════════════════════
// v1 (legacy) — P-256 via Web Crypto
//
// Retained because ciphertext encrypted under v1 exists at rest. Web Crypto
// does not expose secp256k1, which is why v1 used P-256 and therefore required
// a relay-held key registry (`ecies-pubkey:<agent>`). v2 removes that.
// ═══════════════════════════════════════════════════════════════════════════

export interface ECIESKeyPair {
  /** hex-encoded uncompressed public key, 65 bytes, 0x04-prefixed */
  publicKey: string;
  /** hex-encoded private key scalar, 32 bytes */
  privateKey: string;
}

export interface EncryptedEnvelope {
  /** 1 = legacy P-256 (decrypt only), 2 = secp256k1 (current). */
  version: 1 | 2;
  ephemeralPublicKey: string;  // hex, 65 bytes uncompressed
  iv: string;                   // hex, 12 bytes
  ciphertext: string;           // hex, AES-256-GCM encrypted
  tag: string;                  // hex, 16 bytes GCM auth tag (included in ciphertext)
  contentHash: string;          // SHA-256 of plaintext for integrity
}

// Generate a legacy P-256 key pair. Retained for tests and for re-encrypting
// v1 material; new callers should use generateKeyPair() (secp256k1).
export async function generateP256KeyPair(): Promise<ECIESKeyPair> {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );

  const pubRaw = await crypto.subtle.exportKey('raw', keyPair.publicKey);
  const privJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);

  // JWK 'd' parameter is the private key (base64url encoded)
  const dBytes = base64urlToBytes(privJwk.d!);

  return {
    publicKey: bytesToHex(new Uint8Array(pubRaw)),
    privateKey: bytesToHex(dBytes),
  };
}

// Import a public key from hex
async function importPublicKey(pubHex: string): Promise<CryptoKey> {
  const pubBytes = hexToBytes(pubHex);
  return crypto.subtle.importKey(
    'raw',
    pubBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );
}

// Import a private key from hex
async function importPrivateKey(privHex: string): Promise<CryptoKey> {
  const privBytes = hexToBytes(privHex);
  // Web Crypto cannot import a raw EC private key, and building a JWK would
  // require deriving the public x/y coordinates. Wrapping the raw 32-byte
  // scalar in a PKCS8 DER structure avoids both.
  const pkcs8 = wrapP256PrivateKey(privBytes);
  return crypto.subtle.importKey(
    'pkcs8',
    pkcs8,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
}

// Wrap a raw 32-byte P-256 private key in PKCS8 DER format
function wrapP256PrivateKey(rawKey: Uint8Array): ArrayBuffer {
  // PKCS8 wrapper for P-256 ECDH key
  // SEQUENCE {
  //   INTEGER 0
  //   SEQUENCE { OID ecPublicKey, OID prime256v1 }
  //   OCTET STRING { SEQUENCE { INTEGER 1, OCTET STRING <key> } }
  // }
  const prefix = new Uint8Array([
    0x30, 0x41, // SEQUENCE (65 bytes)
    0x02, 0x01, 0x00, // INTEGER 0 (version)
    0x30, 0x13, // SEQUENCE (19 bytes)
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // OID 1.2.840.10045.2.1 (ecPublicKey)
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // OID 1.2.840.10045.3.1.7 (prime256v1)
    0x04, 0x27, // OCTET STRING (39 bytes)
    0x30, 0x25, // SEQUENCE (37 bytes)
    0x02, 0x01, 0x01, // INTEGER 1 (version)
    0x04, 0x20, // OCTET STRING (32 bytes) — the actual private key
  ]);
  return concatBytes(prefix, rawKey).buffer;
}

// Derive shared AES-256 key from ECDH
async function deriveSharedKey(
  privateKey: CryptoKey,
  publicKey: CryptoKey
): Promise<CryptoKey> {
  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: publicKey },
    privateKey,
    256
  );

  // HKDF the shared secret into an AES-256-GCM key
  const sharedKeyMaterial = await crypto.subtle.importKey(
    'raw',
    sharedBits,
    'HKDF',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode('nftmail-ecies-v1'),
      info: new TextEncoder().encode('aes-256-gcm'),
    },
    sharedKeyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

// SHA-256 hex hash
async function sha256Hex(data: string): Promise<string> {
  const encoded = new TextEncoder().encode(data);
  const hash = await crypto.subtle.digest('SHA-256', encoded);
  return bytesToHex(new Uint8Array(hash));
}

// --- Encrypt ---

async function encryptP256(
  plaintext: string,
  recipientPublicKeyHex: string
): Promise<EncryptedEnvelope> {
  // 1. Generate ephemeral key pair
  const ephemeral = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );

  // 2. Export ephemeral public key
  const ephPubRaw = await crypto.subtle.exportKey('raw', ephemeral.publicKey);
  const ephemeralPublicKey = bytesToHex(new Uint8Array(ephPubRaw));

  // 3. Import recipient's public key
  const recipientPub = await importPublicKey(recipientPublicKeyHex);

  // 4. Derive shared AES key
  const aesKey = await deriveSharedKey(ephemeral.privateKey, recipientPub);

  // 5. Generate random IV (12 bytes for AES-GCM)
  const iv = crypto.getRandomValues(new Uint8Array(12));

  // 6. Encrypt with AES-256-GCM
  const encoded = new TextEncoder().encode(plaintext);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    aesKey,
    encoded
  );

  // 7. Content hash for integrity verification
  const contentHash = await sha256Hex(plaintext);

  return {
    version: 1,
    ephemeralPublicKey,
    iv: bytesToHex(iv),
    ciphertext: bytesToHex(new Uint8Array(encrypted)),
    tag: '', // GCM tag is appended to ciphertext by Web Crypto
    contentHash,
  };
}

// --- Decrypt ---

async function decryptP256(
  envelope: EncryptedEnvelope,
  recipientPrivateKeyHex: string
): Promise<string> {
  // 1. Import ephemeral public key
  const ephPub = await importPublicKey(envelope.ephemeralPublicKey);

  // 2. Import recipient's private key
  const recipientPriv = await importPrivateKey(recipientPrivateKeyHex);

  // 3. Derive shared AES key
  const aesKey = await deriveSharedKey(recipientPriv, ephPub);

  // 4. Decrypt
  const iv = hexToBytes(envelope.iv);
  const ciphertext = hexToBytes(envelope.ciphertext);

  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    aesKey,
    ciphertext
  );

  const plaintext = new TextDecoder().decode(decrypted);

  // 5. Verify content hash
  const hash = await sha256Hex(plaintext);
  if (hash !== envelope.contentHash) {
    throw new Error('Content hash mismatch — message integrity compromised');
  }

  return plaintext;
}

// --- Base64url helpers ---

function base64urlToBytes(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  const binary = atob(b64 + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// ═══════════════════════════════════════════════════════════════════════════
// v2 — secp256k1
// ═══════════════════════════════════════════════════════════════════════════

/** Envelope version produced by `encrypt()` for secp256k1 recipients. */
export const ENVELOPE_VERSION = 2 as const;

/**
 * True if `pubHex` is a valid point on secp256k1.
 *
 * Uncompressed keys on secp256k1 and P-256 are both 65 bytes starting 0x04, so
 * length cannot distinguish them. A P-256 point satisfies y² = x³ - 3x + b over
 * a different prime field and so is vanishingly unlikely to also satisfy
 * secp256k1's y² = x³ + 7. Point validation is therefore a reliable test.
 */
export function isSecp256k1PublicKey(pubHex: string): boolean {
  try {
    const clean = pubHex.startsWith('0x') ? pubHex.slice(2) : pubHex;
    secp.Point.fromHex(clean).assertValidity();
    return true;
  } catch {
    return false;
  }
}

/**
 * Generate a secp256k1 key pair.
 *
 * Note that in normal operation you do NOT need this: a recipient's Ethereum
 * wallet key is already a secp256k1 key. This exists for ephemeral use, tests,
 * and service identities that have no wallet.
 */
export function generateKeyPair(): ECIESKeyPair {
  const priv = secp.utils.randomSecretKey();
  return {
    privateKey: bytesToHex(priv),
    publicKey: bytesToHex(secp.getPublicKey(priv, false)),
  };
}

/** Derive the uncompressed public key for a secp256k1 private key. */
export function publicKeyFromPrivateKey(privateKeyHex: string): string {
  const clean = privateKeyHex.startsWith('0x') ? privateKeyHex.slice(2) : privateKeyHex;
  return bytesToHex(secp.getPublicKey(hexToBytes(clean), false));
}

/**
 * Derive the AES-256-GCM key from an ECDH shared secret.
 *
 * The x-coordinate of the shared point is fed through HKDF-SHA256. Both public
 * keys are bound into the HKDF `info` so that a key derived for one
 * (ephemeral, recipient) pair cannot be replayed against another.
 */
async function deriveSharedKeySecp(
  privateKeyBytes: Uint8Array,
  peerPublicKeyHex: string,
  ephemeralPublicKeyHex: string,
  recipientPublicKeyHex: string,
): Promise<CryptoKey> {
  // Compressed shared point: byte 0 is the parity prefix, bytes 1..33 are x.
  const shared = secp.getSharedSecret(privateKeyBytes, hexToBytes(peerPublicKeyHex), true);
  const sharedX = shared.slice(1, 33);

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    sharedX as unknown as ArrayBuffer,
    'HKDF',
    false,
    ['deriveKey'],
  );

  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode('pipes-ecies-v2'),
      info: hexToBytes(ephemeralPublicKeyHex + recipientPublicKeyHex) as unknown as ArrayBuffer,
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function encryptSecp(
  plaintext: string,
  recipientPublicKeyHex: string,
): Promise<EncryptedEnvelope> {
  const recipientPub = (recipientPublicKeyHex.startsWith('0x')
    ? recipientPublicKeyHex.slice(2)
    : recipientPublicKeyHex).toLowerCase();

  // Normalise to uncompressed form so the HKDF binding is canonical.
  const recipientUncompressed = bytesToHex(
    secp.Point.fromHex(recipientPub).toBytes(false),
  );

  const ephPriv = secp.utils.randomSecretKey();
  const ephemeralPublicKey = bytesToHex(secp.getPublicKey(ephPriv, false));

  const aesKey = await deriveSharedKeySecp(
    ephPriv,
    recipientUncompressed,
    ephemeralPublicKey,
    recipientUncompressed,
  );

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    aesKey,
    new TextEncoder().encode(plaintext),
  );

  return {
    version: 2,
    ephemeralPublicKey,
    iv: bytesToHex(iv),
    ciphertext: bytesToHex(new Uint8Array(encrypted)),
    tag: '', // GCM tag is appended to the ciphertext by Web Crypto
    contentHash: await sha256Hex(plaintext),
  };
}

async function decryptSecp(
  envelope: EncryptedEnvelope,
  recipientPrivateKeyHex: string,
): Promise<string> {
  const privClean = recipientPrivateKeyHex.startsWith('0x')
    ? recipientPrivateKeyHex.slice(2)
    : recipientPrivateKeyHex;
  const privBytes = hexToBytes(privClean);
  const recipientPub = bytesToHex(secp.getPublicKey(privBytes, false));

  const aesKey = await deriveSharedKeySecp(
    privBytes,
    envelope.ephemeralPublicKey,
    envelope.ephemeralPublicKey,
    recipientPub,
  );

  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: hexToBytes(envelope.iv), tagLength: 128 },
    aesKey,
    hexToBytes(envelope.ciphertext) as unknown as ArrayBuffer,
  );

  const plaintext = new TextDecoder().decode(decrypted);

  if (await sha256Hex(plaintext) !== envelope.contentHash) {
    throw new Error('Content hash mismatch — message integrity compromised');
  }
  return plaintext;
}

// ═══════════════════════════════════════════════════════════════════════════
// Public API — curve/version dispatch
// ═══════════════════════════════════════════════════════════════════════════

/**
 * Encrypt for a recipient public key.
 *
 * secp256k1 recipients (the normal case) produce a v2 envelope. A P-256
 * recipient key still produces a v1 envelope, so agents that have not re-keyed
 * keep working during the migration.
 */
export async function encrypt(
  plaintext: string,
  recipientPublicKeyHex: string,
): Promise<EncryptedEnvelope> {
  return isSecp256k1PublicKey(recipientPublicKeyHex)
    ? encryptSecp(plaintext, recipientPublicKeyHex)
    : encryptP256(plaintext, recipientPublicKeyHex);
}

/**
 * Decrypt an envelope, dispatching on its version.
 *
 * v1 envelopes are P-256 and remain decryptable indefinitely — ciphertext
 * encrypted before the migration exists at rest.
 */
export async function decrypt(
  envelope: EncryptedEnvelope,
  recipientPrivateKeyHex: string,
): Promise<string> {
  switch (envelope.version) {
    case 2:  return decryptSecp(envelope, recipientPrivateKeyHex);
    case 1:  return decryptP256(envelope, recipientPrivateKeyHex);
    default: throw new Error(`Unsupported envelope version: ${(envelope as { version: unknown }).version}`);
  }
}

