#!/usr/bin/env node
// ecies-demo.mjs — standalone secp256k1 ECIES demo tool for the Pipes relay
// envelope format (v2). Compatible with packages/relay encrypt()/decrypt():
// same curve, HKDF salt/info binding, AES-256-GCM and JSON shape.
//
// Usage:
//   node ecies-demo.mjs keygen                          -> {privateKey, publicKey, address}
//   node ecies-demo.mjs seal <recipientPubHex> <text>   -> envelope JSON (stdout)
//   node ecies-demo.mjs unseal <privHex> <envelopeJson> -> plaintext (stdout)
//
// Deps: @noble/curves (resolved from packages/relay/node_modules), Web Crypto.

import { secp256k1 as secp } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

const hexToBytes = (hex) => {
  const h = hex.startsWith('0x') ? hex.slice(2) : hex;
  const b = new Uint8Array(h.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return b;
};
const bytesToHex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

async function sha256Hex(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return bytesToHex(new Uint8Array(d));
}

async function deriveSharedKey(privBytes, peerPubHex, ephPubHex, recipPubHex) {
  const shared = secp.getSharedSecret(privBytes, hexToBytes(peerPubHex), true);
  const sharedX = shared.slice(1, 33);
  const km = await crypto.subtle.importKey('raw', sharedX, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode('pipes-ecies-v2'),
      info: hexToBytes(ephPubHex + recipPubHex),
    },
    km,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function seal(plaintext, recipientPublicKeyHex) {
  const recipUncompressed = bytesToHex(
    secp.Point.fromHex(recipientPublicKeyHex.replace(/^0x/, '')).toBytes(false),
  );
  const ephPriv = secp.utils.randomSecretKey();
  const ephPub = bytesToHex(secp.getPublicKey(ephPriv, false));
  const key = await deriveSharedKey(ephPriv, recipUncompressed, ephPub, recipUncompressed);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 }, key, new TextEncoder().encode(plaintext),
  );
  return {
    version: 2,
    ephemeralPublicKey: ephPub,
    iv: bytesToHex(iv),
    ciphertext: bytesToHex(new Uint8Array(ct)),
    tag: '',
    contentHash: await sha256Hex(plaintext),
  };
}

async function unseal(env, privHex) {
  const privBytes = hexToBytes(privHex);
  const recipPub = bytesToHex(secp.getPublicKey(privBytes, false));
  const key = await deriveSharedKey(privBytes, env.ephemeralPublicKey, env.ephemeralPublicKey, recipPub);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: hexToBytes(env.iv), tagLength: 128 }, key, hexToBytes(env.ciphertext),
  );
  const text = new TextDecoder().decode(pt);
  if ((await sha256Hex(text)) !== env.contentHash) throw new Error('contentHash mismatch');
  return text;
}

const [cmd, a, b] = process.argv.slice(2);
try {
  if (cmd === 'keygen') {
    const priv = secp.utils.randomSecretKey();
    const pub = secp.getPublicKey(priv, false);
    console.log(JSON.stringify({
      privateKey: bytesToHex(priv),
      publicKey: bytesToHex(pub),
      address: '0x' + bytesToHex(keccak_256(pub.slice(1)).slice(-20)),
    }));
  } else if (cmd === 'seal') {
    console.log(JSON.stringify(await seal(b ?? '', a)));
  } else if (cmd === 'unseal') {
    console.log(await unseal(JSON.parse(b), a));
  } else {
    console.error('usage: ecies-demo.mjs keygen | seal <pubHex> <text> | unseal <privHex> <envJson>');
    process.exit(1);
  }
} catch (e) {
  console.error('error:', e.message);
  process.exit(1);
}
