/// @module @pipes/relay
/// Public entry point for the Pipes relay encryption primitives.

export {
  ENVELOPE_VERSION,
  generateKeyPair,
  generateP256KeyPair,
  publicKeyFromPrivateKey,
  isSecp256k1PublicKey,
  encrypt,
  decrypt,
  type ECIESKeyPair,
  type EncryptedEnvelope,
} from './ecies';

export {
  publicKeyToAddress,
  toChecksumAddress,
  addressesEqual,
  hashPersonalMessage,
  publicKeyFromSignature,
  addressFromSignature,
  verifiedPublicKeyFromSignature,
  publicKeyMatchesAddress,
} from './identity';

export {
  sealCleartext,
  buildAuditHashEntry,
  releasePlaintext,
  type CleartextEnvelope,
  type SealedEnvelope,
  type AuditHashEntry,
} from './edge-encrypt';

export {
  buildDirectMessageTopic,
  buildBroadcastTopic,
  buildGroupTopic,
  createWakuEnvelope,
  type WakuEnvelope,
} from './waku';
