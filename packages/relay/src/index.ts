/// @module @pipes/relay
/// Public entry point for the Pipes relay encryption primitives.

export {
  generateKeyPair,
  encrypt,
  decrypt,
  type ECIESKeyPair,
  type EncryptedEnvelope,
} from './ecies';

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
