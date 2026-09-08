**Version:** 1.0
**Author:** GhostAgent
**Repository:** `Ghost-Agency/pipes`
**License:** MIT
**Target:** Production-grade encrypted coordination layer for Gnosis Safe signers and NFT communities

---

## 1. Project Overview

Pipes is an operator-blind encrypted coordination protocol for Ethereum wallets. Messages are ECIES-encrypted client-side. The relay stores and serves ciphertext only — it cannot decrypt, even with root access. Identity is verified directly against on-chain contracts (Safe `getOwners()`, NFT `ownerOf()`). Signer rotation is automatic.

### Core Properties
1. **Operator-blind:** Relay cannot read messages. Encryption is client-side. Ciphertext only.
2. **On-chain identity:** No passwords. Access is gated by Safe signer set or NFT ownership, verified at send time.
3. **Automatic rotation:** When a Safe's signer set changes on-chain, access updates instantly. No manual offboarding.
4. **Sovereign namespace:** `safe.42@pipe` — internal protocol namespace. No DNS, no SMTP, no ICANN.
5. **Quorum tracking:** Sender sees "3 of 5 acknowledged" without knowing which signers. Aggregated, not deanonymized.
6. **Network privacy:** Optional HOPR mixnet transport for metadata protection. Relay sees neither content nor sender IP.

### Existing Infrastructure (Pre-Scope)
| Component | Status | Location |
|---|---|---|
| ECIES Relay | Live (Hetzner bare metal) | `nftmail.box` |
| nftmail.box | Live | `nftmail.box` |
| nftfax.app | Live (consumer POC) | `nftfax.app` |
| NFTFaxCollectibleV2 | Deployed (Base) | `0xcC121BF9E3a13d03EACd55E15495e3E8De61fac5` |
| ghostagent.ninja | Live (ERC-8004) | `ghostagent.ninja` |
| notapaperclip.red | Live (swarm trust) | `notapaperclip.red` |
| API Routes | 48 live | `nftfax.app/api/*` |

> **NOTE (updated Sep 4, 2026):** the encryption core of the running relay is
> now published in this repository under `packages/relay`, with tests — see
> `packages/relay/README.md` for the guarantees it does and does not currently
> provide. `nftfax.app` is the consumer proof-of-concept, per the
> [GIP](https://forum.gnosis.io/t/gip-xxx-should-gnosisdao-fund-pipes-encrypted-coordination-infrastructure-for-safe-signers/12444).
>
> **The curve mismatch this note previously flagged is resolved.** The relay
> originally implemented ECIES over P-256 (secp256r1), because the Web Crypto
> API does not expose secp256k1, which conflicted with Section 3.1's
> `@noble/secp256k1` SDK spec. `packages/relay` now uses **secp256k1** (envelope
> v2), so a signer's existing Safe key is their encryption key and the SDK spec
> below is directly implementable. P-256 is retained as v1 for decryption only,
> because ciphertext encrypted under it exists at rest.
>
> `identity.ts` recovers a recipient's public key from a signature and verifies
> it against their address, which is what removes the relay from key
> distribution.
>
> **Outstanding:** the deployed relay has not been switched over yet — it still
> issues v1 envelopes and reads recipient keys from its own KV registry. Until
> that lands, the operator-blind guarantees in Section 1 describe the reference
> implementation, not the live deployment. This is the first Phase 0 task.

### This Scope Covers
- Formalizing the relay as an open-source protocol
- Building the Safe module integration
- Adding HOPR/Gnosis VPN transport
- Building the Pipes SDK
- Building the reference UI
- Security audit preparation
- Multi-jurisdiction deployment
- Documentation

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        CLIENT LAYER                               │
│                                                                   │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │ Pipes SDK    │  │ Safe Module  │  │ Reference UI         │   │
│  │ (TypeScript) │  │ (Solidity)   │  │ (Next.js + wagmi)    │   │
│  │              │  │              │  │                      │   │
│  │ - ECIES      │  │ - getOwners  │  │ - Compose message   │   │
│  │ - SIWE auth  │  │ - swapOwner  │  │ - View inbox        │   │
│  │ - Envelope   │  │ - Quorum     │  │ - Quorum tracker    │   │
│  │ - Transport  │  │              │  │ - Signer management  │   │
│  └──────┬───────┘  └──────┬───────┘  └──────────┬───────────┘   │
│         │                 │                      │               │
└─────────┼─────────────────┼──────────────────────┼───────────────┘
          │                 │                      │
┌─────────┼─────────────────┼──────────────────────┼───────────────┐
│         ▼                 ▼                      ▼               │
│                        RELAY LAYER                                │
│                                                                   │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │                    Pipes Relay (Go/Rust)                   │   │
│  │                                                            │   │
│  │  - Envelope ingestion (POST /envelope)                     │   │
│  │  - Envelope retrieval (GET /envelope/:recipient)           │   │
│  │  - SIWE verification middleware                            │   │
│  │  - Rate limiting                                           │   │
│  │  - KV store (encrypted blobs only)                         │   │
│  │  - Stateless, amnesiac, disposable                         │   │
│  │  - Metrics endpoint (Prometheus)                           │   │
│  │  - Webhook notifications                                   │   │
│  └──────────────────────────────────────────────────────────┘   │
│                                                                   │
│  Transport Options:                                               │
│  ┌─────────────────┐  ┌─────────────────┐                       │
│  │ HTTPS (default) │  │ HOPR Mixnet     │                       │
│  │ Direct relay     │  │ Via Gnosis VPN  │                       │
│  └─────────────────┘  └─────────────────┘                       │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
          │
┌─────────┼─────────────────────────────────────────────────────────┐
│         ▼                                                          │
│                      CHAIN LAYER                                   │
│                                                                   │
│  ┌──────────────────┐  ┌──────────────────┐                      │
│  │ Gnosis Safe      │  │ ERC-721/ERC-1155 │                      │
│  │ - getOwners()    │  │ - ownerOf()      │                      │
│  │ - swapOwner()    │  │ - ERC-6551 TBA   │                      │
│  │ - approveHash()  │  │ - ERC-8004       │                      │
│  └──────────────────┘  └──────────────────┘                      │
│                                                                   │
└───────────────────────────────────────────────────────────────────┘
```

### Data Flow

```
Sender                      Relay                      Recipient
  │                           │                           │
  │ 1. SIWE auth              │                           │
  │──► verify identity        │                           │
  │                           │                           │
  │ 2. Fetch recipient        │                           │
  │    public key             │                           │
  │    (from on-chain)        │                           │
  │                           │                           │
  │ 3. ECIES encrypt          │                           │
  │    message + metadata     │                           │
  │                           │                           │
  │ 4. POST /envelope         │                           │
  │──► ciphertext ────────────► store in KV              │
  │                           │                           │
  │                           │ 5. Webhook notify        │
  │                           │──► "new message" ────────►│
  │                           │                           │
  │                           │ 6. GET /envelope/:self   │
  │                           │◄── request ──────────────│
  │                           │                           │
  │                           │──► ciphertext ───────────►│
  │                           │                           │
  │                           │                 7. ECIES decrypt
  │                           │                    (client-side)
  │                           │                           │
  │                           │                 8. SIWE ack
  │                           │◄── acknowledgment ───────│
  │                           │                           │
  │                           │ 9. Quorum updated        │
  │                           │──► "3/5 ack'd" ─────────►│
```

### Dependency Tiers

> **Pipes is designed to operate without a centralized indexing service. The
> relay uses direct on-chain RPC verification and local caching as its base
> path, while Envio is an optional acceleration and analytics layer. Hosted
> and self-hosted indexers can improve discovery and historical queries
> without becoming a requirement for encrypted message delivery or Safe
> authorization.**

The tiers, in order of trust:

1. **Core relay** — stateless, encrypted, deployable with Docker. Depends only
   on an RPC provider (configurable endpoints). No indexer, database, or
   hosted account in the trust or availability model.
2. **Authorization layer** — validates Safe ownership with direct RPC calls
   (`getOwners()`, `ownerOf()`, module config) plus brief local caching.
   Channel access decisions need *current* on-chain state, not history, so
   signer rotation stays authoritative on-chain and an indexer is never on
   the authorization path.
3. **Optional indexer (Envio)** — historical events, Safe discovery,
   analytics, dashboards, operational reporting. Acceleration only.
4. **Fallback** — `eth_call`/`eth_getLogs` plus disk cache whenever the
   indexer is unavailable. Every consumer of indexed data must degrade to
   this path automatically.
5. **Optional self-hosted Envio** — a performance/convenience upgrade for
   operators who want predictable infrastructure, not a requirement for
   message delivery or privacy.

#### Repository layout

```
pipes/
  relay/
  sdk/
  deploy/
  integrations/
    envio/            # optional indexer config, schema, handlers
  ops/
    docker-compose.relay.yml      # standard quick start
    docker-compose.indexer.yml    # OPTIONAL — not required by quick start
```

#### Deployment modes

| Mode | Dependencies | Intended use |
|---|---|---|
| Minimal relay | Relay + RPC endpoint + disk cache | Default, easiest self-hosted deployment |
| Relay with hosted indexer | Relay + Envio GraphQL + RPC fallback | Fast production queries and analytics |
| Fully self-hosted | Relay + RPC + self-hosted Envio stack | Operators wanting predictable infrastructure |
| Development | Local RPC/anvil + relay | Testing and integration work |

A fresh operator must be able to deploy Pipes with Docker, an RPC URL, and no
hosted account. Reference implementation of the fallback pattern:
`nftfax/app/api/tray/leaderboard/route.ts` (`ENVIO_GRAPHQL_URL` optional,
automatic `eth_getLogs` + disk-cache fallback).

---

## 3. Component Specifications

### 3.1 Pipes SDK (`packages/sdk`)

**Language:** TypeScript
**Package:** `@pipes/sdk`
**Dependencies:** `viem`, `@noble/ciphers`, `@noble/hashes`, `siwe`

#### API Surface

```typescript
// ── Initialization ──────────────────────────────────────

interface PipesConfig {
  relayUrl: string;           // https://relay.pipes.protocol
  chainId: number;            // 100 (Gnosis) | 8453 (Base)
  transport: "https" | "hopr"; // default: https
  walletClient: WalletClient; // viem WalletClient
}

class PipesClient {
  constructor(config: PipesConfig);

  // ── Identity ──────────────────────────────────────────

  /** Authenticate as a Safe signer. Verifies getOwners() on-chain. */
  async authenticateAsSafe(safeAddress: Address): Promise<AuthResult>;

  /** Authenticate as an NFT owner. Verifies ownerOf() on-chain. */
  async authenticateAsNFT(contract: Address, tokenId: bigint): Promise<AuthResult>;

  // ── Messaging ─────────────────────────────────────────

  /** Send an encrypted message to a recipient (Safe or NFT). */
  async send(recipient: PipeAddress, message: string): Promise<SendResult>;

  /** Fetch all pending encrypted envelopes for the authenticated identity. */
  async fetchInbox(): Promise<Envelope[]>;

  /** Acknowledge receipt of a message (SIWE-signed). */
  async acknowledge(envelopeId: string): Promise<AckResult>;

  // ── Quorum ────────────────────────────────────────────

  /** Get quorum status for a sent message. Returns aggregated counts only. */
  async getQuorum(messageId: string): Promise<QuorumStatus>;

  // ── Key Management ────────────────────────────────────

  /** Register or rotate the public key for an identity (on-chain). */
  async registerPublicKey(): Promise<TxHash>;

  /** Fetch the public key for any Pipe address. */
  async getPublicKey(address: PipeAddress): Promise<PublicKey>;
}

// ── Types ───────────────────────────────────────────────

type PipeAddress = `${string}@pipe`; // safe.42@pipe | deadfellaz.1234@pipe

interface AuthResult {
  authenticated: boolean;
  identity: PipeAddress;
  signerAddress: Address;
  expiresAt: number;
}

interface Envelope {
  id: string;
  ciphertext: string;       // base64-encoded ECIES ciphertext
  senderHash: string;        // hash of sender identity (not address)
  timestamp: number;
  messageHash: string;       // SHA-256 of ciphertext
}

interface SendResult {
  envelopeId: string;
  recipientCount: number;    // number of signers (for Safe)
  quorumThreshold: number;
}

interface QuorumStatus {
  acknowledged: number;
  total: number;
  percentage: number;
  // Note: never exposes WHICH signers acknowledged
}

interface PublicKey {
  key: string;               // hex-encoded public key
  registeredAt: number;
  expiresAt: number | null;
}
```

#### Implementation Notes

- ECIES encryption uses `secp256k1` (Ethereum curve) for key agreement and `AES-256-GCM` for symmetric encryption
- SIWE messages include the Pipe address in the `uri` field
- All relay communication is over HTTPS with SIWE-signed headers
- HOPR transport wraps the HTTP calls through the mixnet client
- Public keys are stored on-chain via ERC-8004 registry (ghostagent.ninja)

---

### 3.2 Pipes Relay (`packages/relay`)

**Language:** TypeScript (Node.js) or Go
**Runtime:** Bare metal (Hetzner) or Docker
**Database:** SQLite (per-instance, ephemeral) or Redis (KV store)
**Metrics:** Prometheus endpoint

#### Endpoints

```typescript
// ── Envelope Ingestion ──────────────────────────────────

POST /v1/envelope
  Authorization: Bearer <siwe-token>
  Body: {
    recipient: "safe.42@pipe",
    ciphertext: "<base64-encoded ECIES ciphertext>",
    senderHash: "<keccak256(sender)>",
    messageHash: "<sha256(ciphertext)>"
  }
  → 201 { envelopeId: "env_abc123" }

  // Behavior:
  // - Verify SIWE token
  // - Verify sender is authorized (Safe signer or NFT owner) via on-chain check
  // - Store ciphertext in KV (no decryption attempt)
  // - Fire webhook if configured
  // - Return envelope ID

// ── Envelope Retrieval ──────────────────────────────────

GET /v1/envelope/:self
  Authorization: Bearer <siwe-token>
  → 200 { envelopes: Envelope[] }

  // Behavior:
  // - Verify SIWE token
  // - Return all undelivered envelopes for the authenticated identity
  // - Mark as delivered after retrieval (or after explicit ack)

// ── Acknowledgment ──────────────────────────────────────

POST /v1/envelope/:id/ack
  Authorization: Bearer <siwe-token>
  Body: {
    ackSignature: "<SIWE-signed acknowledgment>"
  }
  → 200 { acknowledged: true }

  // Behavior:
  // - Verify SIWE token matches the envelope recipient
  // - Verify ackSignature
  // - Update quorum status
  // - Relay does NOT know which specific signer acknowledged
  //   (ack is aggregated: count only)

// ── Quorum Status ───────────────────────────────────────

GET /v1/quorum/:messageId
  Authorization: Bearer <siwe-token>
  → 200 {
    acknowledged: 3,
    total: 5,
    percentage: 60
  }

  // Behavior:
  // - Only the sender can query quorum for their messages
  // - Returns aggregated counts only (never exposes which signers)

// ── Webhook Configuration ───────────────────────────────

PUT /v1/webhook/:self
  Authorization: Bearer <siwe-token>
  Body: {
    url: "https://discord.com/api/webhooks/...",
    events: ["new_message", "quorum_update"],
    includeSender: false  // default: metadata-minimal
  }
  → 200 { configured: true }

// ── Health / Metrics ────────────────────────────────────

GET /v1/health → 200 { status: "ok", uptime: 123456 }
GET /metrics → Prometheus metrics
```

#### Security Requirements

- **Never log plaintext.** The relay never possesses decryption keys. Ciphertext is opaque.
- **Never log sender identity.** Use senderHash (keccak256 hash) for deduplication, not address.
- **SIWE token expiry:** 1 hour default. Refresh required.
- **Rate limiting:** Per-identity, per-endpoint. Configurable thresholds.
- **No session state.** Stateless between requests. Envelopes are the only persistent data.
- **No message history.** Envelopes are deleted after delivery + ack. Relay is not an archive.
- **No group metadata.** Safe signer sets are resolved at send time, not stored.

---

### 3.3 Gnosis Safe Module (`contracts/SafeModule.sol`)

**Language:** Solidity ^0.8.24
**Chain:** Gnosis Chain (100)
**Dependencies:** `@gnosis.pm/safe-contracts`

#### Purpose

The Safe Module enables a Gnosis Safe to:
1. Register its signer set as the authorized recipients for a Pipe address
2. Emit events when the signer set changes (for relay re-resolution)
3. Optionally store per-signer public keys for ECIES encryption

#### Interface

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IPipesSafeModule {
    /// @notice Register this Safe for Pipes coordination.
    /// @param pipeName The Pipe namespace identifier (e.g., "treasury")
    /// @return pipeAddress The full Pipe address (e.g., "safe.42.treasury@pipe")
    function registerSafe(string calldata pipeName) external returns (string memory pipeAddress);

    /// @notice Resolve the current signer set for a Pipe address.
    /// @return signers Array of signer addresses (from Safe.getOwners())
    /// @return threshold The Safe's confirmation threshold
    function resolveSigners(string calldata pipeAddress)
        external view returns (address[] memory signers, uint256 threshold);

    /// @notice Register a public key for a signer (for ECIES encryption).
    /// @param publicKey The signer's secp256k1 public key (compressed, 33 bytes)
    function registerPublicKey(bytes calldata publicKey) external;

    /// @notice Get the public key for a signer.
    function getPublicKey(address signer) external view returns (bytes memory);

    // ── Events ──────────────────────────────────────────

    event SafeRegistered(
        address indexed safe,
        string pipeAddress,
        address[] signers,
        uint256 threshold
    );

    event SignerSetChanged(
        address indexed safe,
        address[] newSigners,
        uint256 newThreshold,
        address[] addedSigners,
        address[] removedSigners
    );

    event PublicKeyRegistered(
        address indexed signer,
        bytes publicKey
    );
}
```

#### Integration Pattern

```
1. Safe owners call registerSafe("treasury")
   → Emits SafeRegistered(safe, "safe.42.treasury@pipe", signers, threshold)

2. Relay listens for SafeRegistered event
   → Begins accepting envelopes for safe.42.treasury@pipe

3. When signer set changes (swapOwner on Safe):
   → Module detects change via checkSignerSet() (called by keeper or relay)
   → Emits SignerSetChanged(safe, newSigners, newThreshold, added, removed)
   → Relay re-resolves signer set automatically

4. Signers optionally register public keys:
   → registerPublicKey(compressedPubkey)
   → Used by SDK for ECIES encryption to each signer
```

---

### 3.4 Reference UI (`apps/ui`)

**Framework:** Next.js 14+ (App Router)
**Styling:** Tailwind CSS
**Wallet:** wagmi v2 + WalletConnect
**Deployment:** Hetzner (same box as relay) or Vercel

#### Pages

```
/                          Landing page — what is Pipes?
/connect                   Connect wallet → select Safe or NFT identity
/:pipeAddress              Inbox for a specific Pipe address
/:pipeAddress/compose      Compose a new encrypted message
/:pipeAddress/quorum/:id   Quorum tracker for a sent message
/:pipeAddress/settings     Webhook config, public key management
/safe/:safeAddress/register  Register a Safe for Pipes
```

#### Component Tree

```
App
├── PipesProvider (wagmi + SDK context)
├── Layout
│   ├── Header
│   │   ├── ConnectButton
│   │   └── IdentitySelector (Safe or NFT)
│   └── Sidebar
│       ├── InboxList
│       │   └── EnvelopePreview[]
│       └── QuorumSummary
├── Pages
│   ├── InboxPage
│   │   ├── EnvelopeList
│   │   │   └── EnvelopeCard
│   │   │       ├── DecryptedMessage (client-side only)
│   │   │       ├── AckButton
│   │   │       └── Timestamp
│   │   └── EmptyState
│   ├── ComposePage
│   │   ├── RecipientInput
│   │   ├── MessageEditor
│   │   ├── EncryptionIndicator (lock icon)
│   │   └── SendButton
│   ├── QuorumPage
│   │   ├── QuorumProgress (3/5 bar)
│   │   └── AckTimeline (aggregated, no identities)
│   └── SettingsPage
│       ├── WebhookConfig
│       └── PublicKeyManager
└── Shared
    ├── EncryptionBadge
    ├── SIWEStatusIndicator
    └── NetworkPrivacyToggle (HTTPS ↔ HOPR)
```

#### Key UX Principles

1. **Encryption is visible.** Every message shows a lock icon. "Encrypted with ECIES. Relay cannot read." is shown on compose.
2. **Identity is clear.** Header shows "Connected as safe.42.treasury@pipe" or "Connected as Chonk #585@pipe".
3. **Quorum is aggregated.** Never show "Alice acknowledged, Bob didn't." Only show "3 of 5 acknowledged."
4. **Privacy mode is toggleable.** "Standard (HTTPS)" vs "Private (HOPR mixnet)" — with a clear explanation of the difference.
5. **Errors are honest.** "Relay returned ciphertext. Decryption failed — wrong key?" not "Something went wrong."

---

### 3.5 Webhook Notification System

The relay fires webhooks when events occur. Webhooks contain minimal metadata — never plaintext, never sender identity by default.

#### Webhook Payloads

```typescript
// ── New Message ─────────────────────────────────────────
{
  event: "COORDINATION_MESSAGE_WAITING",
  recipient: "safe.42@pipe",
  timestamp: 1724391200,
  messageHash: "0x8f3a...",   // SHA-256 of ciphertext
  envelopeId: "env_abc123"
  // sender omitted by default; configurable per-Safe
}

// ── Quorum Update ───────────────────────────────────────
{
  event: "QUORUM_UPDATED",
  recipient: "safe.42@pipe",
  messageId: "msg_xyz789",
  acknowledged: 3,
  total: 5,
  percentage: 60,
  timestamp: 1724391300
  // Never includes which signers acknowledged
}

// ── Signer Set Changed ──────────────────────────────────
{
  event: "SIGNER_SET_CHANGED",
  safe: "0xSafeAddress...",
  addedSigners: 1,
  removedSigners: 0,
  newThreshold: 3,
  timestamp: 1724391400
}
```

#### Adapter Implementations (Phase 1)

- **Discord Bot** — `packages/adapters/discord` — Listens for webhooks, posts in configured channel
- **Slack Bot** — `packages/adapters/slack` — Same pattern
- **Email Digest** — `packages/adapters/email` — Daily summary via SendGrid/Mailgun

---

## 4. Implementation Phases

### Phase 0: Foundation (Week 1–2)
**Goal:** SDK + relay core working on testnet

| Task | Deliverable | Estimate |
|---|---|---|
| Initialize monorepo (pnpm workspaces) | `Ghost-Agency/pipes` with `packages/*` | 2h |
| Pipes SDK core (ECIES encrypt/decrypt) | `packages/sdk/src/crypto.ts` | 4h |
| Pipes SDK identity (SIWE + Safe check) | `packages/sdk/src/identity.ts` | 4h |
| Pipes SDK client class | `packages/sdk/src/client.ts` | 4h |
| Relay core (envelope CRUD) | `packages/relay/src/routes/envelope.ts` | 6h |
| Relay auth middleware (SIWE) | `packages/relay/src/middleware/auth.ts` | 3h |
| Relay KV store (SQLite or Redis) | `packages/relay/src/store.ts` | 3h |
| Integration test (SDK ↔ Relay) | `packages/relay/__tests__/integration.test.ts` | 3h |
| Deploy relay to Hetzner staging | `infra/relay-staging` | 2h |
| **Subtotal** | | **31h** |

### Phase 1: Safe Integration (Week 3–4)
**Goal:** Safe module deployed on Gnosis Chain testnet

| Task | Deliverable | Estimate |
|---|---|---|
| Safe Module Solidity contract | `contracts/SafeModule.sol` | 6h |
| Safe Module tests (Foundry) | `contracts/test/SafeModule.t.sol` | 4h |
| Deploy to Gnosis Chain testnet | `script/DeploySafeModule.s.sol` | 2h |
| SDK Safe identity provider | `packages/sdk/src/identity/safe.ts` | 4h |
| Relay Safe signer resolution | `packages/relay/src/resolvers/safe.ts` | 3h |
| Signer set change detection | `packages/relay/src/resolvers/watcher.ts` | 4h |
| Integration test (Safe → SDK → Relay) | E2E test on testnet | 4h |
| **Subtotal** | | **27h** |

### Phase 2: Production Hardening (Week 5–6)
**Goal:** Production-ready relay + SDK + audit prep

| Task | Deliverable | Estimate |
|---|---|---|
| Rate limiting (per-identity, per-endpoint) | `packages/relay/src/middleware/rateLimit.ts` | 3h |
| RPC failover (primary + fallback) | `packages/relay/src/rpc.ts` | 2h |
| Prometheus metrics endpoint | `packages/relay/src/metrics.ts` | 2h |
| Webhook system | `packages/relay/src/webhooks.ts` | 4h |
| Discord adapter | `packages/adapters/discord` | 3h |
| Multi-jurisdiction deployment (DE + US) | `infra/relay-us` | 3h |
| Security audit prep (code freeze, docs) | `docs/security.md` | 4h |
| SDK documentation | `packages/sdk/README.md` + typedoc | 4h |
| Relay documentation | `packages/relay/README.md` | 3h |
| **Subtotal** | | **28h** |

### Phase 3: Reference UI (Week 7–8)
**Goal:** Working web app for Safe signers

| Task | Deliverable | Estimate |
|---|---|---|
| Next.js app scaffold | `apps/ui` | 2h |
| wagmi + WalletConnect integration | `apps/ui/src/providers` | 3h |
| Connect + Identity selection page | `apps/ui/src/app/connect` | 4h |
| Inbox page | `apps/ui/src/app/[pipeAddress]` | 4h |
| Compose page | `apps/ui/src/app/[pipeAddress]/compose` | 4h |
| Quorum tracker page | `apps/ui/src/app/[pipeAddress]/quorum/[id]` | 3h |
| Settings page (webhook, keys) | `apps/ui/src/app/[pipeAddress]/settings` | 3h |
| Encryption indicators + UX polish | All pages | 3h |
| Deploy to production | `infra/ui-production` | 2h |
| **Subtotal** | | **28h** |

### Phase 4: HOPR Transport (Week 9–10)
**Goal:** Network-level metadata protection via Gnosis VPN

| Task | Deliverable | Estimate |
|---|---|---|
| HOPR client integration | `packages/sdk/src/transport/hopr.ts` | 6h |
| Relay HOPR endpoint | `packages/relay/src/transport/hopr.ts` | 4h |
| Transport negotiation (HTTPS ↔ HOPR) | `packages/sdk/src/transport/negotiation.ts` | 3h |
| UI transport toggle | `apps/ui/src/components/NetworkPrivacyToggle.tsx` | 2h |
| E2E test (HOPR transport) | Integration test | 4h |
| Documentation | `docs/transport.md` | 2h |
| **Subtotal** | | **21h** |

### Total Estimate: ~135 hours (~3.5 weeks full-time, ~8 weeks part-time)

---

## 5. File Structure

```
pipes/
├── packages/
│   ├── sdk/                      # @pipes/sdk
│   │   ├── src/
│   │   │   ├── client.ts         # PipesClient class
│   │   │   ├── crypto.ts         # ECIES encrypt/decrypt
│   │   │   ├── identity/
│   │   │   │   ├── safe.ts       # Safe signer identity provider
│   │   │   │   └── nft.ts        # NFT owner identity provider
│   │   │   ├── transport/
│   │   │   │   ├── https.ts      # Standard HTTPS transport
│   │   │   │   └── hopr.ts       # HOPR mixnet transport
│   │   │   ├── types.ts          # Public types
│   │   │   └── index.ts          # Public API exports
│   │   ├── __tests__/
│   │   ├── package.json
│   │   └── tsconfig.json
│   │
│   ├── relay/                    # Pipes Relay
│   │   ├── src/
│   │   │   ├── index.ts          # Entry point
│   │   │   ├── routes/
│   │   │   │   ├── envelope.ts   # POST/GET envelope
│   │   │   │   ├── quorum.ts     # Quorum status
│   │   │   │   └── webhook.ts    # Webhook config
│   │   │   ├── middleware/
│   │   │   │   ├── auth.ts       # SIWE verification
│   │   │   │   └── rateLimit.ts  # Rate limiting
│   │   │   ├── resolvers/
│   │   │   │   ├── safe.ts       # Safe signer resolution
│   │   │   │   └── nft.ts        # NFT owner resolution
│   │   │   ├── store.ts          # KV store abstraction
│   │   │   ├── webhooks.ts       # Webhook dispatch
│   │   │   ├── metrics.ts        # Prometheus metrics
│   │   │   └── rpc.ts            # RPC client (failover)
│   │   ├── __tests__/
│   │   ├── package.json
│   │   └── tsconfig.json
│   │
│   └── adapters/                 # Notification adapters
│       ├── discord/
│       │   └── src/index.ts
│       ├── slack/
│       │   └── src/index.ts
│       └── email/
│           └── src/index.ts
│
├── contracts/                    # Solidity contracts
│   ├── src/
│   │   └── SafeModule.sol
│   ├── test/
│   │   └── SafeModule.t.sol
│   ├── script/
│   │   └── DeploySafeModule.s.sol
│   └── foundry.toml
│
├── apps/
│   └── ui/                       # Reference UI (Next.js)
│       ├── src/
│       │   ├── app/
│       │   │   ├── page.tsx      # Landing
│       │   │   ├── connect/
│       │   │   ├── [pipeAddress]/
│       │   │   │   ├── page.tsx  # Inbox
│       │   │   │   ├── compose/
│       │   │   │   ├── quorum/[id]/
│       │   │   │   └── settings/
│       │   │   └── safe/[safeAddress]/register/
│       │   ├── components/
│       │   │   ├── EnvelopeCard.tsx
│       │   │   ├── QuorumProgress.tsx
│       │   │   ├── EncryptionBadge.tsx
│       │   │   ├── NetworkPrivacyToggle.tsx
│       │   │   └── IdentitySelector.tsx
│       │   ├── providers/
│       │   │   └── PipesProvider.tsx
│       │   └── hooks/
│       │       ├── usePipesClient.ts
│       │       └── useQuorum.ts
│       ├── package.json
│       └── next.config.js
│
├── infra/                        # Deployment configs
│   ├── relay-staging/
│   ├── relay-us/
│   ├── ui-production/
│   └── docker-compose.yml
│
├── docs/
│   ├── architecture.md
│   ├── security.md
│   ├── transport.md
│   ├── api.md
│   └── sdk.md
│
├── package.json                  # Monorepo root
├── pnpm-workspace.yaml
├── tsconfig.base.json
└── README.md
```

---

## 6. Security Requirements (Audit Scope)

### 6.1 Cryptographic
- [ ] ECIES implementation uses `secp256k1` (Ethereum native curve)
- [ ] Key agreement: ECDH with ephemeral key per message
- [ ] Symmetric encryption: AES-256-GCM with random IV
- [ ] No custom crypto — use audited libraries (`@noble/ciphers`, `@noble/hashes`)
- [ ] Public key registration on-chain is optional but recommended
- [ ] Key rotation supported (new public key invalidates old envelopes)

### 6.2 Relay Security
- [ ] SIWE token verification on every authenticated endpoint
- [ ] Token expiry: 1 hour maximum
- [ ] No plaintext storage — ciphertext only in KV
- [ ] No logging of sender addresses or message content
- [ ] Rate limiting per identity (not per IP — Sybil-resistant)
- [ ] CORS restricted to known origins
- [ ] No session state — stateless between requests
- [ ] Envelope deletion after delivery + acknowledgment
- [ ] No group metadata stored (signer sets resolved at send time)

### 6.3 Safe Module Security
- [ ] Only Safe owners can register the Safe for Pipes
- [ ] Signer set resolution is read-only (view function) — cannot modify Safe state
- [ ] Public key registration is per-signer, signed by that signer
- [ ] No delegatecall to untrusted contracts
- [ ] No selfdestruct
- [ ] Reentrancy guard on state-changing functions
- [ ] Events emitted for all state changes (indexable by subgraph)

### 6.4 Transport Security
- [ ] HTTPS with TLS 1.3 minimum
- [ ] Certificate pinning recommended for SDK
- [ ] HOPR transport: messages fragmented and mixed through multiple hops
- [ ] HOPR transport: no correlation between sender IP and message content
- [ ] Transport downgrade attack prevented (no automatic fallback from HOPR to HTTPS)

---

## 7. Testing Strategy

### 7.1 Unit Tests
- SDK crypto: encrypt/decrypt roundtrip, wrong key, corrupted ciphertext
- SDK identity: SIWE message format, signature verification, expiry
- Relay auth: valid token, expired token, wrong signer, missing token
- Relay envelope: store, retrieve, delete, rate limit
- Safe module: registration, signer resolution, public key storage

### 7.2 Integration Tests
- SDK → Relay: full send/receive cycle on testnet
- SDK → Relay → SDK: end-to-end encrypted message delivery
- Safe module → Relay: signer set change detection and re-resolution
- Webhook: Discord adapter receives and posts notification

### 7.3 E2E Tests
- Connect wallet → authenticate as Safe signer → send message → receive message → acknowledge
- Signer rotation: remove signer → verify access denied → add new signer → verify access granted
- HOPR transport: send message via mixnet → verify relay cannot see sender IP

### 7.4 Security Tests
- Attempt relay decryption (should fail — ciphertext only)
- Attempt unauthorized envelope retrieval (wrong Safe)
- Attempt to query quorum for another sender's message
- Attempt to bypass rate limiting
- Attempt to submit envelope without valid SIWE token
- Attempt to register Safe without being an owner

---

## 8. Dependencies

### Runtime Dependencies
| Package | Purpose | Version |
|---|---|---|
| `viem` | Ethereum RPC, wallet client | ^2.x |
| `@noble/ciphers` | AES-256-GCM | ^1.x |
| `@noble/hashes` | SHA-256, keccak256 | ^1.x |
| `@noble/secp256k1` | ECDH key agreement | ^2.x |
| `siwe` | Sign-In with Ethereum | ^2.x |
| `wagmi` | React wallet hooks | ^2.x |
| `@wagmi/core` | Wallet client | ^2.x |
| `next` | Reference UI framework | ^14.x |
| `tailwindcss` | UI styling | ^3.x |

### Dev Dependencies
| Package | Purpose |
|---|---|
| `foundry` | Solidity testing + deployment |
| `vitest` | TypeScript unit tests |
| `playwright` | E2E tests |
| `typescript` | Type checking |
| `pnpm` | Monorepo management |

---

## 9. Environment Variables

```bash
# ── Relay ────────────────────────────────────────────────
RELAY_PORT=3000
RELAY_HOST=0.0.0.0
DATABASE_URL=sqlite://./data/pipes.db
# or
REDIS_URL=redis://localhost:6379

# ── RPC ──────────────────────────────────────────────────
GNOSIS_RPC_URL=https://rpc.gnosischain.com
GNOSIS_FALLBACK_RPC_URL=https://gnosis.drpc.org
BASE_RPC_URL=https://mainnet.base.org
BASE_FALLBACK_RPC_URL=https://base.llamarpc.com

# ── SIWE ─────────────────────────────────────────────────
SIWE_DOMAIN=pipes.protocol
SIWE_ORIGIN=https://pipes.protocol

# ── HOPR (optional) ──────────────────────────────────────
HOPR_API_URL=http://localhost:3001
HOPR_API_TOKEN=...

# ── Webhook (optional) ───────────────────────────────────
WEBHOOK_SECRET=...  # HMAC secret for webhook verification

# ── Metrics ──────────────────────────────────────────────
METRICS_PORT=9090
```

---

## 10. Success Criteria

### Phase 0 (Foundation)
- [ ] SDK encrypts and decrypts messages correctly (roundtrip test passes)
- [ ] Relay accepts and returns envelopes
- [ ] SIWE authentication works end-to-end
- [ ] Relay staging deployment is live and reachable

### Phase 1 (Safe Integration)
- [ ] Safe Module deploys on Gnosis Chain testnet
- [ ] SDK authenticates as a Safe signer (verified on-chain)
- [ ] Relay resolves Safe signer set and delivers to all signers
- [ ] Signer rotation is detected and access updates automatically

### Phase 2 (Production Hardening)
- [ ] Rate limiting prevents abuse
- [ ] RPC failover works (primary down → fallback used)
- [ ] Webhook fires on new message (Discord adapter receives it)
- [ ] Multi-jurisdiction deployment (DE + US) both operational
- [ ] Documentation is complete and accurate

### Phase 3 (Reference UI)
- [ ] User can connect wallet and authenticate as Safe signer
- [ ] User can send encrypted message to another Safe
- [ ] User can receive and decrypt messages
- [ ] User can view aggregated quorum status
- [ ] UI is responsive and accessible

### Phase 4 (HOPR Transport)
- [ ] Message sent via HOPR mixnet arrives at relay
- [ ] Relay cannot observe sender IP (verified via test)
- [ ] Transport toggle in UI works correctly
- [ ] Performance is acceptable for DAO coordination (not real-time chat)

---

## 11. Open Questions

1. **Relay language:** TypeScript (Node.js) for speed of development, or Go/Rust for performance? Current relay is TS. Recommend TS for Phase 0–2, evaluate rewrite if needed.

2. **KV store:** SQLite (zero-dependency, file-based) or Redis (faster, external dependency)? SQLite recommended for self-hosted simplicity.

3. **HOPR integration depth:** Full mixnet integration or lighter VPN-layer integration? Start with VPN-layer (Gnosis VPN), iterate toward full mixnet.

4. **Public key registry:** Store on Safe Module, separate ERC-8004 contract, or both? Recommend Safe Module for Safe signers, ERC-8004 for NFT communities.

5. **Message retention:** How long should undelivered envelopes persist? 7 days default, configurable per Safe.

6. **Multi-Safe addressing:** Should one Safe be able to have multiple Pipe addresses (e.g., `safe.42.treasury@pipe` and `safe.42.engineering@pipe`)? Yes — different namespaces for different working groups.

---

*End of scope document. This document should be treated as a living specification — update it as implementation reveals new constraints or opportunities.*
