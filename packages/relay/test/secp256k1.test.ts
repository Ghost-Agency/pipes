import { test } from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 as secp } from '@noble/curves/secp256k1.js';

import {
  encrypt,
  decrypt,
  generateKeyPair,
  generateP256KeyPair,
  publicKeyFromPrivateKey,
  isSecp256k1PublicKey,
  type EncryptedEnvelope,
} from '../src/ecies.ts';

import {
  publicKeyToAddress,
  toChecksumAddress,
  hashPersonalMessage,
  publicKeyFromSignature,
  addressFromSignature,
  verifiedPublicKeyFromSignature,
  publicKeyMatchesAddress,
} from '../src/identity.ts';

const bytesToHex = (b: Uint8Array) =>
  Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');

const hexToBytes = (hex: string) =>
  Uint8Array.from((hex.match(/../g) ?? []).map(b => parseInt(b, 16)));

/**
 * Produce a 65-byte `personal_sign`-style signature (r ‖ s ‖ v), as a wallet
 * would. Only a wallet signs; the library itself only recovers and does ECDH,
 * so this is test scaffolding standing in for one.
 */
function personalSign(message: string, privateKeyHex: string): string {
  const sig = secp.sign(hashPersonalMessage(message), hexToBytes(privateKeyHex), {
    prehash: false,
    format: 'recovered',
  });
  // 'recovered' format is [recovery, r(32), s(32)]; Ethereum wants r ‖ s ‖ v.
  const recovery = sig[0];
  return bytesToHex(sig.slice(1)) + (27 + recovery).toString(16).padStart(2, '0');
}

// ── v2 (secp256k1) ──────────────────────────────────────────────────────────

test('v2: round-trips and stamps version 2', async () => {
  const { publicKey, privateKey } = generateKeyPair();
  const message = 'approve payload 0xdeadbeef, quorum 3/5';

  const envelope = await encrypt(message, publicKey);
  assert.equal(envelope.version, 2);
  assert.equal(await decrypt(envelope, privateKey), message);
});

test('v2: uses a fresh ephemeral key and IV per message', async () => {
  const { publicKey } = generateKeyPair();
  const a = await encrypt('same input', publicKey);
  const b = await encrypt('same input', publicKey);

  assert.notEqual(a.ephemeralPublicKey, b.ephemeralPublicKey);
  assert.notEqual(a.iv, b.iv);
  assert.notEqual(a.ciphertext, b.ciphertext);
  assert.equal(a.contentHash, b.contentHash);
});

test('v2: the wrong key cannot decrypt', async () => {
  const alice = generateKeyPair();
  const eve = generateKeyPair();

  const envelope = await encrypt('signer set rotating', alice.publicKey);
  await assert.rejects(() => decrypt(envelope, eve.privateKey));
});

test('v2: a tampered ciphertext is rejected', async () => {
  const { publicKey, privateKey } = generateKeyPair();
  const envelope = await encrypt('execute tx 0xabc', publicKey);

  const flipped = envelope.ciphertext.slice(0, -2)
    + (envelope.ciphertext.slice(-2) === 'ff' ? '00' : 'ff');

  await assert.rejects(() => decrypt({ ...envelope, ciphertext: flipped }, privateKey));
});

test('v2: a substituted ephemeral key is rejected', async () => {
  const { publicKey, privateKey } = generateKeyPair();
  const envelope = await encrypt('payload', publicKey);
  const other = generateKeyPair();

  await assert.rejects(() =>
    decrypt({ ...envelope, ephemeralPublicKey: other.publicKey }, privateKey));
});

test('v2: accepts a compressed recipient key', async () => {
  const { privateKey } = generateKeyPair();
  const compressed = bytesToHex(secp.getPublicKey(hexToBytes(privateKey), true));
  assert.equal(compressed.length, 66);

  const envelope = await encrypt('compressed recipient', compressed);
  assert.equal(envelope.version, 2);
  assert.equal(await decrypt(envelope, privateKey), 'compressed recipient');
});

test('v2: tolerates 0x-prefixed keys', async () => {
  const { publicKey, privateKey } = generateKeyPair();
  const envelope = await encrypt('prefixed', '0x' + publicKey);
  assert.equal(await decrypt(envelope, '0x' + privateKey), 'prefixed');
});

// ── Curve detection ─────────────────────────────────────────────────────────

test('curve detection: distinguishes secp256k1 from P-256 keys', async () => {
  const k1 = generateKeyPair();
  const p256 = await generateP256KeyPair();

  assert.equal(isSecp256k1PublicKey(k1.publicKey), true);
  assert.equal(isSecp256k1PublicKey(p256.publicKey), false);

  // Both are 65-byte 0x04-prefixed keys, so length cannot be the discriminator.
  assert.equal(k1.publicKey.length, p256.publicKey.length);
  assert.equal(k1.publicKey.slice(0, 2), '04');
  assert.equal(p256.publicKey.slice(0, 2), '04');
});

test('curve detection: rejects malformed input', () => {
  assert.equal(isSecp256k1PublicKey(''), false);
  assert.equal(isSecp256k1PublicKey('04' + 'zz'.repeat(64)), false);
  assert.equal(isSecp256k1PublicKey('04' + '00'.repeat(64)), false);
});

// ── v1 backward compatibility ───────────────────────────────────────────────

test('v1: legacy P-256 ciphertext remains decryptable', async () => {
  const legacy = await generateP256KeyPair();

  // A P-256 recipient still yields a v1 envelope during the transition.
  const envelope = await encrypt('pre-migration message', legacy.publicKey);
  assert.equal(envelope.version, 1);

  assert.equal(await decrypt(envelope, legacy.privateKey), 'pre-migration message');
});

test('v1 and v2 envelopes are dispatched independently', async () => {
  const legacy = await generateP256KeyPair();
  const modern = generateKeyPair();

  const v1 = await encrypt('legacy', legacy.publicKey);
  const v2 = await encrypt('modern', modern.publicKey);

  assert.equal(v1.version, 1);
  assert.equal(v2.version, 2);
  assert.equal(await decrypt(v1, legacy.privateKey), 'legacy');
  assert.equal(await decrypt(v2, modern.privateKey), 'modern');

  // Cross-decryption must fail rather than silently misbehave.
  await assert.rejects(() => decrypt(v1, modern.privateKey));
  await assert.rejects(() => decrypt(v2, legacy.privateKey));
});

test('an unknown envelope version is rejected', async () => {
  const { privateKey } = generateKeyPair();
  const bogus = { version: 99, ephemeralPublicKey: '', iv: '', ciphertext: '', tag: '', contentHash: '' };

  await assert.rejects(
    () => decrypt(bogus as unknown as EncryptedEnvelope, privateKey),
    /Unsupported envelope version: 99/,
  );
});

// ── Wallet binding: the point of the migration ──────────────────────────────

test('an Ethereum wallet key is directly usable as an encryption key', async () => {
  // A wallet private key. No separate encryption key is generated anywhere.
  const walletPrivateKey = bytesToHex(secp.utils.randomSecretKey());
  const walletPublicKey = publicKeyFromPrivateKey(walletPrivateKey);
  const walletAddress = publicKeyToAddress(walletPublicKey);

  const envelope = await encrypt('coordinate: sign safe tx 42', walletPublicKey);
  assert.equal(envelope.version, 2);

  assert.equal(await decrypt(envelope, walletPrivateKey), 'coordinate: sign safe tx 42');
  assert.match(walletAddress, /^0x[0-9a-fA-F]{40}$/);
});

test('a public key is recoverable from a signature, with no registry lookup', () => {
  const privateKey = bytesToHex(secp.utils.randomSecretKey());
  const expectedPublicKey = publicKeyFromPrivateKey(privateKey);
  const expectedAddress = publicKeyToAddress(expectedPublicKey);

  const message = 'pipes: register encryption key';
  const signature = personalSign(message, privateKey);

  assert.equal(publicKeyFromSignature(message, signature), expectedPublicKey);
  assert.equal(addressFromSignature(message, signature), expectedAddress);
});

test('a recovered key encrypts to the signer without their key ever being stored', async () => {
  const signerPrivateKey = bytesToHex(secp.utils.randomSecretKey());
  const signerAddress = publicKeyToAddress(publicKeyFromPrivateKey(signerPrivateKey));

  // The relay sees only the message, the signature and the claimed address.
  const message = 'pipes: i am a signer of safe 0xabc';
  const signature = personalSign(message, signerPrivateKey);

  const publicKey = verifiedPublicKeyFromSignature(message, signature, signerAddress);
  const envelope = await encrypt('secret coordination', publicKey);

  assert.equal(await decrypt(envelope, signerPrivateKey), 'secret coordination');
});

test('a signature from a different signer is rejected', () => {
  const attacker = bytesToHex(secp.utils.randomSecretKey());
  const victimAddress = publicKeyToAddress(
    publicKeyFromPrivateKey(bytesToHex(secp.utils.randomSecretKey())),
  );

  const message = 'pipes: i am a signer of safe 0xabc';
  const signature = personalSign(message, attacker);

  assert.throws(
    () => verifiedPublicKeyFromSignature(message, signature, victimAddress),
    /does not match expected signer/,
  );
});

test('a signature over a different message does not authorise the key', () => {
  const privateKey = bytesToHex(secp.utils.randomSecretKey());
  const address = publicKeyToAddress(publicKeyFromPrivateKey(privateKey));

  const signature = personalSign('message one', privateKey);

  assert.throws(
    () => verifiedPublicKeyFromSignature('message two', signature, address),
    /does not match expected signer/,
  );
});

test('publicKeyMatchesAddress accepts the right pairing and rejects others', () => {
  const a = generateKeyPair();
  const b = generateKeyPair();

  assert.equal(publicKeyMatchesAddress(a.publicKey, publicKeyToAddress(a.publicKey)), true);
  assert.equal(publicKeyMatchesAddress(a.publicKey, publicKeyToAddress(b.publicKey)), false);
  assert.equal(publicKeyMatchesAddress('not-a-key', publicKeyToAddress(a.publicKey)), false);
});

test('a malformed signature is rejected', () => {
  assert.throws(() => publicKeyFromSignature('m', 'ff'.repeat(64)), /65-byte signature/);
  assert.throws(() => publicKeyFromSignature('m', 'ff'.repeat(63) + 'ff09'), /recovery bit/);
});

// ── Known vectors ───────────────────────────────────────────────────────────

test('address derivation matches known private-key vectors', () => {
  assert.equal(
    publicKeyToAddress(publicKeyFromPrivateKey('01'.padStart(64, '0'))),
    '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf',
  );
  assert.equal(
    publicKeyToAddress(publicKeyFromPrivateKey('02'.padStart(64, '0'))),
    '0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF',
  );
});

test('EIP-55 checksumming matches the reference vectors', () => {
  for (const addr of [
    '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
    '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
    '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB',
    '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb',
  ]) {
    assert.equal(toChecksumAddress(addr.toLowerCase()), addr);
    assert.equal(toChecksumAddress(addr), addr);
  }
});
