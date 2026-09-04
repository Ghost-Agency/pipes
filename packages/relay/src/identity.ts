/// @module identity
/// Binds encryption keys to Ethereum/Safe signer identity.
///
/// This is the module that makes the relay's operator-blind property real. With
/// secp256k1 (envelope v2), a signer's wallet public key IS their encryption
/// key, so the relay does not need to generate, hold or distribute encryption
/// keys. It only needs to *recover* a public key from something the signer
/// already produces: a signature.
///
/// Recovery is free in both senses — it needs no registry lookup, and the
/// recovered key is cryptographically tied to the address that signed. If the
/// recovered address does not match the expected signer, the key is rejected.

import { secp256k1 as secp } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

// --- Helpers ---

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error('Invalid hex: odd length');
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    const byte = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) throw new Error('Invalid hex: non-hex character');
    bytes[i] = byte;
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// --- Addresses ---

/**
 * Derive the Ethereum address for an uncompressed secp256k1 public key.
 *
 * address = last 20 bytes of keccak256(publicKey without the 0x04 prefix)
 */
export function publicKeyToAddress(publicKeyHex: string): string {
  const clean = publicKeyHex.startsWith('0x') ? publicKeyHex.slice(2) : publicKeyHex;

  // Accept compressed input by normalising to uncompressed first.
  const uncompressed = clean.length === 66
    ? bytesToHex(secp.Point.fromHex(clean).toBytes(false))
    : clean;

  if (uncompressed.length !== 130 || !uncompressed.startsWith('04')) {
    throw new Error('Expected an uncompressed secp256k1 public key (65 bytes, 0x04-prefixed)');
  }

  const hash = keccak_256(hexToBytes(uncompressed.slice(2)));
  return toChecksumAddress('0x' + bytesToHex(hash.slice(-20)));
}

/** Apply the EIP-55 mixed-case checksum to an address. */
export function toChecksumAddress(address: string): string {
  const clean = (address.startsWith('0x') ? address.slice(2) : address).toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(clean)) throw new Error('Invalid address');

  const hash = bytesToHex(keccak_256(new TextEncoder().encode(clean)));
  let out = '0x';
  for (let i = 0; i < clean.length; i++) {
    out += parseInt(hash[i], 16) >= 8 ? clean[i].toUpperCase() : clean[i];
  }
  return out;
}

export function addressesEqual(a: string, b: string): boolean {
  const norm = (s: string) => (s.startsWith('0x') ? s.slice(2) : s).toLowerCase();
  return norm(a) === norm(b);
}

// --- Message hashing ---

/**
 * Hash a message the way `personal_sign` / EIP-191 does, which is what wallets
 * and SIWE actually sign:
 *
 *   keccak256("\x19Ethereum Signed Message:\n" + message.length + message)
 */
export function hashPersonalMessage(message: string): Uint8Array {
  const body = new TextEncoder().encode(message);
  const prefix = new TextEncoder().encode(
    `\x19Ethereum Signed Message:\n${body.length}`,
  );
  const combined = new Uint8Array(prefix.length + body.length);
  combined.set(prefix, 0);
  combined.set(body, prefix.length);
  return keccak_256(combined);
}

// --- Recovery ---

/** Split a 65-byte Ethereum signature into its r||s component and recovery bit. */
function parseSignature(signatureHex: string): { compact: Uint8Array; recovery: number } {
  const bytes = hexToBytes(signatureHex);
  if (bytes.length !== 65) {
    throw new Error(`Expected a 65-byte signature, got ${bytes.length}`);
  }

  let v = bytes[64];
  // Wallets emit v as 27/28; EIP-155 chains offset it further. Normalise to 0/1.
  if (v >= 35) v = (v - 35) % 2;
  else if (v >= 27) v -= 27;
  if (v !== 0 && v !== 1) throw new Error(`Invalid recovery bit: ${bytes[64]}`);

  return { compact: bytes.slice(0, 64), recovery: v };
}

/**
 * Recover the uncompressed public key that produced a `personal_sign`
 * signature over `message`.
 */
export function publicKeyFromSignature(message: string, signatureHex: string): string {
  const { compact, recovery } = parseSignature(signatureHex);
  const msgHash = hashPersonalMessage(message);

  const point = secp.Signature
    .fromBytes(compact)
    .addRecoveryBit(recovery)
    .recoverPublicKey(msgHash);

  return bytesToHex(point.toBytes(false));
}

/** Recover the signing address from a `personal_sign` signature. */
export function addressFromSignature(message: string, signatureHex: string): string {
  return publicKeyToAddress(publicKeyFromSignature(message, signatureHex));
}

/**
 * Recover a recipient's encryption public key from their signature, asserting
 * that it belongs to `expectedAddress`.
 *
 * This is the relay's key-lookup replacement: instead of reading a stored
 * `ecies-pubkey:<agent>` value that the operator controls, the key is derived
 * from a signature the signer produced, and verified against the address the
 * signer claims. An operator cannot substitute its own key without producing a
 * valid signature for that address.
 */
export function verifiedPublicKeyFromSignature(
  message: string,
  signatureHex: string,
  expectedAddress: string,
): string {
  const publicKey = publicKeyFromSignature(message, signatureHex);
  const recovered = publicKeyToAddress(publicKey);

  if (!addressesEqual(recovered, expectedAddress)) {
    throw new Error(
      `Signature does not match expected signer: recovered ${recovered}, expected ${toChecksumAddress(expectedAddress)}`,
    );
  }
  return publicKey;
}

/** True if `publicKeyHex` corresponds to `address`. */
export function publicKeyMatchesAddress(publicKeyHex: string, address: string): boolean {
  try {
    return addressesEqual(publicKeyToAddress(publicKeyHex), address);
  } catch {
    return false;
  }
}
