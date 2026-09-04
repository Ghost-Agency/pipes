import { test } from 'node:test';
import assert from 'node:assert/strict';

import { generateKeyPair, encrypt, decrypt } from '../src/ecies.ts';
import { sealCleartext, buildAuditHashEntry, releasePlaintext } from '../src/edge-encrypt.ts';
import { buildDirectMessageTopic, buildGroupTopic, createWakuEnvelope } from '../src/waku.ts';

test('ecies: round-trips a payload', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  const message = 'transfer 250 xDAI to the grants multisig';

  const envelope = await encrypt(message, publicKey);
  assert.notEqual(envelope.ciphertext, '');
  assert.ok(!envelope.ciphertext.includes(Buffer.from(message).toString('hex')));

  assert.equal(await decrypt(envelope, privateKey), message);
});

test('ecies: keypair is a 65-byte uncompressed point and 32-byte scalar', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  assert.equal(publicKey.length, 130);
  assert.equal(publicKey.slice(0, 2), '04');
  assert.equal(privateKey.length, 64);
});

test('ecies: each encryption uses a fresh ephemeral key and IV', async () => {
  const { publicKey } = await generateKeyPair();
  const a = await encrypt('same input', publicKey);
  const b = await encrypt('same input', publicKey);

  assert.notEqual(a.ephemeralPublicKey, b.ephemeralPublicKey);
  assert.notEqual(a.iv, b.iv);
  assert.notEqual(a.ciphertext, b.ciphertext);
  // Deterministic hash of identical plaintext, though.
  assert.equal(a.contentHash, b.contentHash);
});

test('ecies: the wrong key cannot decrypt', async () => {
  const alice = await generateKeyPair();
  const eve = await generateKeyPair();

  const envelope = await encrypt('quorum reached, executing', alice.publicKey);
  await assert.rejects(() => decrypt(envelope, eve.privateKey));
});

test('ecies: a tampered ciphertext is rejected', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  const envelope = await encrypt('approve payload 0xabc', publicKey);

  const flipped = envelope.ciphertext.slice(0, -2)
    + (envelope.ciphertext.slice(-2) === 'ff' ? '00' : 'ff');

  await assert.rejects(() => decrypt({ ...envelope, ciphertext: flipped }, privateKey));
});

test('edge-encrypt: seals cleartext and exposes only a hash', async () => {
  const body = 'signer set rotating on Tuesday';
  const sealed = await sealCleartext({
    from: 'a.gno', to: 'b.gno', subject: 'rotation', body, timestamp: 1_700_000_000_000,
  });

  assert.match(sealed.contentHash, /^[0-9a-f]{64}$/);

  const audit = buildAuditHashEntry(sealed, 'b.gno', Date.now());
  assert.equal(audit.contentHash, sealed.contentHash);
  assert.equal(JSON.stringify(audit).includes(body), false);

  const safe = releasePlaintext(sealed);
  assert.equal('_plaintext' in safe, false);
});

test('edge-encrypt: hash is stable and collision-sensitive', async () => {
  const base = { from: 'a.gno', to: 'b.gno', subject: 's', body: 'b', timestamp: 1 };
  const one = await sealCleartext(base);
  const same = await sealCleartext({ ...base });
  const different = await sealCleartext({ ...base, body: 'b ' });

  assert.equal(one.contentHash, same.contentHash);
  assert.notEqual(one.contentHash, different.contentHash);
});

test('edge-encrypt: sealed plaintext decrypts back to the original', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  const sealed = await sealCleartext({
    from: 'a.gno', to: 'b.gno', subject: 'payload', body: 'body text', timestamp: 42,
  });

  const envelope = await encrypt(sealed._plaintext, publicKey);
  const recovered = JSON.parse(await decrypt(envelope, privateKey));

  assert.equal(recovered.body, 'body text');
  assert.equal(recovered.timestamp, 42);
});

test('waku: direct topics are order-independent and case-insensitive', () => {
  assert.equal(
    buildDirectMessageTopic('Alice.gno', 'bob.gno'),
    buildDirectMessageTopic('bob.gno', 'alice.GNO'),
  );
  assert.notEqual(
    buildDirectMessageTopic('alice.gno', 'bob.gno'),
    buildDirectMessageTopic('alice.gno', 'carol.gno'),
  );
  assert.match(buildDirectMessageTopic('a', 'b'), /^\/nftmail\/1\/dm-[0-9a-f]{8}\/proto$/);
});

test('waku: group topics ignore participant order', () => {
  assert.equal(
    buildGroupTopic(['a.gno', 'b.gno', 'c.gno']),
    buildGroupTopic(['c.gno', 'a.gno', 'b.gno']),
  );
});

test('waku: envelope carries no sender or recipient metadata', () => {
  const envelope = createWakuEnvelope('alice.gno', 'bob.gno', 'deadbeef');
  const wire = JSON.stringify(envelope);

  assert.equal(wire.includes('alice'), false);
  assert.equal(wire.includes('bob'), false);
  assert.equal(envelope.payload, 'deadbeef');
  assert.equal(envelope.ephemeral, true);
});
