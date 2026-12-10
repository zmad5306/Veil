# ADR-005: Server-Independent Key Authenticity, Cryptographic Device Proof-of-Possession & Rollback Protection

- **Status:** Proposed
- **Date:** 2026-12-10
- **Issue / Story:** `#163` (Related: Epic `#124`, closed Tier-1 Epic `#158`, PR `#179` / `#160`, `ADR-003`)
- **Numbering Note:** `ADR-004` is reserved by open Epic `#124` (`docs/adr/ADR-004-mobile-and-multi-device-architecture.md`), which owns shared mobile client core extraction and out-of-band multi-device pairing UX.
- **Standards:** RFC 8032 (Ed25519), NIST FIPS 204 (ML-DSA-65), NIST FIPS 203 (ML-KEM-768), RFC 7748 (X25519), RFC 5869 (HKDF-SHA256), RFC 9449 (OAuth 2.0 DPoP concepts), RFC 2119
- **HLR Traceability:** HLR §1 (*Executive Summary & System Vision — Security Model*), HLR §2 (*Architectural Overview & Decoupled Storage*), HLR §3 (*Server Component Requirements (Rust)*), HLR §4 (*Client Application Requirements (Rust + Tauri)*), HLR §7 (*Recommended Prototyping Roadmap*)
- **Deciders:** Veil Core Cryptography, Server & Desktop Security Engineering

> **Baseline & Notation Convention:** All references to current code, database tables, migrations (`0001`–`0009`), HTTP routes, structs, and crates are grounded in **`main` at commit `c4dd984`** (`c4dd9849f93eda442e63f98ea3851a133070a267`). Every new table, column, endpoint, header, crate dependency, Tauri command, CLI subcommand, or cryptographic domain string specified below is explicitly marked as a **[Proposed ADR-005]** addition to distinguish it from existing `main` (`c4dd984`) implementation. The key words `MUST`, `MUST NOT`, `SHOULD`, and `MAY` are interpreted per RFC 2119.

---

## 1. Context & Threat Model

Veil's baseline architecture (`main` at `c4dd984`) — hardened by **ADR-003** (Hybrid `X25519 + ML-KEM-768` post-quantum key wrapping) and **Daybreak Tier 1** (`#159` / PR `#167`, `#160` / PR `#179`, `#161` / PR `#169`, `#162` / PR `#172`) — achieves strong confidentiality against an **honest-but-curious** orchestration server and blind storage backend. Encrypted payloads (`SealedBlob` / `VBLB`) and workspace manifests (`EncryptedWorkspaceManifest` / `VWSM`) never expose plaintext to `veil-server` or `veil-storage`, and `veil-desktop` maintains RAM-only sessions (`PurgeRegistry`, `SecretBuffer`, `MemoryLockPolicy::Required`) under a frozen Tauri CSP (`ADR-001` / `ADR-002`).

However, the **2026-12-09 Daybreak Security Scan** identified **11 active-adversary protocol findings (6 High, 5 Medium)** across four threat classes where an **actively malicious or compromised server, blind storage provider, bearer-token thief, or PostgreSQL writer** can violate authenticity, forward secrecy on revocation, device-posture enforcement, or data/audit freshness without breaking AEAD or Hybrid KEM primitives:

| Threat Domain | Baseline Posture (`main` @ `c4dd984`) | Active-Adversary Gap (Daybreak Tier 2) | ADR-005 Mitigation Pillar |
|---|---|---|---|
| **Recipient Device Key Directory (`device_public_keys`)** | Unsigned server rows returned by `GET /v1/devices` & `GET /v1/users/{user_id}/devices/public-keys`. Clients cross-check only locally present `.keystore.json` files (`veil-cli/src/envelope_codec.rs:241-365`). | Compromised `veil-server` can substitute collaborator or remote-device `X25519`/`ML-KEM-768` keys, silently inject a rogue `active` device, or downgrade a hybrid device to classical `x25519` (`csf_1f99d136...`, `csf_982899fd...`, `csf_e93195ed...`). | **Pillar 1 (§3.1):** Per-Account Root Signing Identity (`RPK_u`) + monotonic hash-chained `DeviceRosterStatement` + local `IdentityPinStore` TOFU/continuity/anti-PQ-downgrade + `#124` QR/SAS pairing. |
| **Workspace Membership & `WKEK` Origin (`workspace_roles`, `res_workspace_manifest`)** | `workspace_roles` and `WKEK` envelopes carry no Owner/Admin cryptographic signature. Clients accept `WKEK` from `veil-server` and upload `WorkspaceWrappedDek` *before* verifying the manifest (`veil-cli/src/commands/documents.rs:454-511`, full upload block `454-525`). | Compromised `veil-server` can forge a `WKEK` epoch (or inject a rogue workspace member) and harvest newly uploaded team-pool `DEK`s (`csf_0c6accce...`). Strict PQ rotation does not atomically verify full active-roster coverage (`csf_a2125475...`). | **Pillar 2 (§3.2) & Pillar 4 (§3.4):** Owner/Admin-signed `WorkspaceAuthorityStatement` chain + `WkekEpochCommitment` (`HKDF-SHA256` key confirmation) verified *before* any DEK upload + atomic server roster-completeness check. |
| **API Caller Device Authentication (`veil-server/src/http.rs`)** | `sessions` (`0001`) has no `device_id` binding. Sensitive routes accept a self-asserted plaintext `device_id`, and `authorize_workspace_role_manager` (`http.rs:2612`) plus two `PolicyAction::KeyRevoke` checks in `execute_role_revocation` (`http.rs:2922, 2972`) pass `device = None`. | Holder of a stolen Bearer + `X-Veil-Step-Up` token can impersonate another active device on the same account to claim its `Managed` / hardware-enclave ABAC posture (`csf_faffaeb1...`) and retain access after one device is revoked. | **Pillar 3 (§3.3):** Per-request Ed25519 Device Proof-of-Possession (`X-Veil-Device-Id` + `X-Veil-DPoP`), multi-replica replay cache, `sessions.device_id` binding, Phase 2 one-way ratchet, and `require_device_pop` middleware. |
| **Post-Revocation Team-Pool Forward Secrecy (`store.rs`)** | `revoke_device_key` (`store.rs:6702`), `revoke_all_user_keys` (`store.rs:7597`), `execute_role_revocation` (`http.rs:2858`), and manifest `revoke_resource_envelopes` (`http.rs:5027`, `store.rs:7488-7570`) revoke asymmetric envelopes, but leave the workspace `WKEK` epoch `active`. | A revoked device or removed member retaining cached `WKEK(v)` can decrypt new team-pool documents created before manual `rotate-wkek` (`csf_2adbb951...`). | **Pillar 4 (§3.4):** Atomic `active -> stale` WKEK epoch transition on all revocation paths, fail-closed `409 WKEK_EPOCH_STALE` on new team-pool writes & manifest shares, atomic roster-complete rotation, and guided Desktop UX. |
| **Blind-Storage Content & Manifest Freshness (`opaque_resources`, `veil-desktop`, `veil-cli`)** | `opaque_resources` stores only `(current_blob_id, current_key_version)`. Four production write/rollback paths overwrite blobs in place (`IfMatch`) without notifying `veil-server`. Readers check AEAD auth only. | Hostile blind storage can replay an older authentic ciphertext of a document or workspace manifest within the same key epoch, causing silent rollback or lost entries (`csf_66329306...`, `csf_c77a1209...`, `csf_44cf4d12...`). | **Pillar 5 (§3.5):** Server-pinned unified monotonic `(current_revision, current_blob_sha256, current_blob_id)` signed in `CapabilityClaims`, crash-safe fresh-blob CAS commits, and client post-read verification across all 12 read sites. |
| **Audit-Log Integrity (`audit_log`, `veil-server/src/audit.rs`)** | `verify_audit_chain` (`audit.rs:240-261`) verifies row links solely within PostgreSQL starting from `GENESIS_AUDIT_HASH`. | A compromised PostgreSQL writer can truncate tail rows (`seq > k`) or rewrite history from `seq = 1` with valid internal hashes and pass `GET /v1/admin/audit-log` (`csf_82f48445...`). | **Pillar 5 (§3.5):** `SignedAuditCheckpoint` anchored outside PostgreSQL via pluggable `AuditCheckpointSink` (S3 Object Lock WORM / external transparency witness / operator pin) + snapshot verification. |

### Explicit Non-Goals & Residual Trust Boundaries

1. **Compromised Client Endpoint OS:** If an adversary achieves arbitrary code execution or kernel memory inspection inside an unlocked user endpoint, they can read plaintext documents or live RAM keys (`SecretBuffer` + `PurgeRegistry` mitigate swap/core-dump/post-lock residue, not an active rootkit).
2. **Global Availability / Denial of Service:** A malicious `veil-server` or blind storage provider can still refuse requests, drop packets, or withhold newer blobs. ADR-005 converts silent *integrity, authenticity, and rollback* attacks into loud, fail-closed client rejections.
3. **First-Contact TOFU Before Out-of-Band Verification:** On first contact with an unknown collaborator's `RPK_u` (before out-of-band SAS confirmation or explicit enterprise key pin), an active server MITM can present a substituted genesis root key. Once pinned (or SAS-verified), any subsequent substitution, device injection, or rollback is detected fail-closed.
4. **Simultaneous Collusion of `veil-server` + Blind Storage on Same-Epoch Rollback:** Pillar 5 anchors storage freshness in `veil-server` plus each client's local high-water `WorkspaceStateStore` pin (for both the workspace manifest and opened documents). A compromised `veil-server` colluding with blind storage cannot roll a client *backward* below its own locally observed `current_revision` or `key_version`, though it can still withhold *unseen* concurrent writes from other users (standard asynchronous split-view / availability bound without a global consensus log).
5. **Real-Time Quantum Signature Forgery (Phase 1 -> Phase 2):** Per ADR-003 §1, short-lived signatures are outside Harvest-Now-Decrypt-Later (HNDL) scope. Phase 1 uses RFC 8032 Ed25519 across all pillars with algorithm-agile envelopes ready for Phase 2 hybrid `ed25519-mldsa65` (`fips204`) activation on long-lived root and workspace authority chains before CRQCs threaten real-time forgery.

---

## 2. Architecture Overview

### 2.1 End-to-End Cryptographic Trust Chain

```text
┌───────────────────────────────────────────────────────────────────────────────────┐
│ Client Account Root Keystore (Separate File, Ephemeral Unlock Only)               │
│   <config-dir>/identities/<user_id>.root.keystore.json (0o600, Argon2id+AES-GCM)  │
│   RSK_u (32B Ed25519 seed, SecretBuffer) ──► RPK_u (32B; Phase 2: +ML-DSA-65)     │
└───────────────────────────────────────┬───────────────────────────────────────────┘
                                        │ Signs monotonic prev-hash chain
                                        │ (b"veil-v1-device-roster-statement\0")
                                        ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│ Pillar 1: Signed Device Roster Chain + Local IdentityPinStore (identity_pins.json)│
│   DeviceRosterStatement[root_generation, roster_seq] binds per device:            │
│     (device_id, status, kem_alg, pk_x25519, pk_mlkem768, DPK_d, enrolled/revoked) │
│   Epic #124 QR/SAS Pairing: Device B enrolls pending ──► Device A verifies SAS    │
│   out-of-band, signs roster_seq+1, wraps WKEKs (O(1))                             │
└──────────────────┬───────────────────────────────────────────────┬────────────────┘
                   │ Pin every member's RPK_u                      │ DPK_d stored in
                   ▼                                               │ Keystore v3 (128B)
┌─────────────────────────────────────────────────┐                ▼
│ Pillar 2: Signed Workspace Authority & WKEK     │  ┌──────────────────────────────┐
│   WorkspaceAuthorityStatement[authority_seq]    │  │ Pillar 3: Per-Request DPoP   │
│   (genesis_wk_version, Owners/Admins/Members +  │  │  X-Veil-Device-Id            │
│    RPK_u; aligns #179 RBAC)                     │  │  X-Veil-DPoP: v1.ts.jti.sig  │
│   WkekEpochCommitment[wk_version]               │  │  binds method, path+query,   │
│     binds prev_commitment_hash, authority_seq,  │  │  SHA256(access_tok),         │
│     wrap_posture, suite, recipient_devices_hash,│  │  SHA256(step_up_tok),        │
│     and HKDF-SHA256(WKEK, ...) key confirmation │  │  SHA256(raw_body)            │
│   Client verifies BEFORE uploading any DEK!     │  └──────────────┬───────────────┘
└──────────────────┬──────────────────────────────┘                 │
                   │                                                │
                   ▼                                                ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│ Veil Orchestration Server (veil-server — Axum + PostgreSQL Migrations 0010..0013) │
│   Middleware Order: require_session ─► [require_admin] ─► require_totp_step_up    │
│                     ─► require_device_pop (verify_strict ─► DpopNonceStore ±60s)  │
│   Pillar 4 (Revocation & Rotation):                                               │
│     revoke_device_key / revoke_all_user_keys / execute_role_revocation /          │
│     revoke_resource_envelopes (manifest)                                          │
│       ──► revoke sessions(device_id) + atomically mark WKEK epoch 'stale'         │
│     team-pool create/rotate & manifest share while stale ──► 409 WKEK_EPOCH_STALE │
│     rotate_resource_keys (manifest)     ──► atomic 100% active-roster + strict PQ │
│   Pillar 5 (Freshness & Audit Anchoring):                                         │
│     opaque_resources pins (current_blob_id, current_blob_sha256,                  │
│       prev_blob_sha256, current_revision, commitment_authority_seq,               │
│       commitment_signer_*, commitment_signature) in CapabilityClaims              │
│     audit_log_checkpoints ──► outbox ──► external AuditCheckpointSink (S3 WORM)   │
└──────────────────┬───────────────────────────────────────────────┬────────────────┘
                   │ Signed CapabilityClaims                       │ Blind ciphertext
                   │ (blob_id, sha256, rev)                        │ (IfNotExists CAS)
                   ▼                                               ▼
┌─────────────────────────────────────────────────┐  ┌──────────────────────────────┐
│ Clients (veil-cli + veil-desktop Rust)          │  │ Blind Storage (veil-storage) │
│   1. Verify SHA-256(ciphertext) BEFORE decrypt  │◄─┤  ZERO veil-crypto dependency │
│   2. Verify current_revision == server_rev AND  │  │  (S3, Nextcloud, OneDrive,   │
│      >= local high-water pin (WorkspaceState v2)│  │   GDrive, InMemoryBlobStore) │
│   3. All writes stage fresh OpaqueBlobName      │  │  Immutable blobs + post-CAS  │
│      (IfNotExists) ─► server CAS ─► delete old  │  │  deletion of old blob        │
└─────────────────────────────────────────────────┘  └──────────────────────────────┘
```

### 2.2 Algorithm, Keystore & Scope Identifiers

| Layer | Identifier / Value | Status | Notes |
|---|---|---|---|
| KEM Device Key (Legacy / Hybrid) | `"x25519"`, `"x25519-mlkem768"` | Existing `main` (`veil-core/src/domain.rs:188`) | Preserved unchanged; PQ downgrade prohibited by Pillar 1 & 4. |
| Wrap Suites | Wire IDs `1..=4` (`KeyWrapAlgorithm`) | Existing `main` (`veil-crypto/src/envelope.rs:1055`) | Classical (`1`,`2`) and Hybrid X25519+ML-KEM-768 (`3`,`4`). |
| Envelope Scopes | `Workspace = 1`, `File = 2` | Existing `main` (`veil-crypto/src/envelope.rs:1138`) | **[Proposed ADR-005]** Reserves `IdentityRoot = 3` for optional explicit root-key transfer to a SAS-verified signing device. |
| Signing Algorithm (Phase 1) | `"ed25519"` (wire ID `1`) | **[Proposed ADR-005]** | RFC 8032 Ed25519 (`32B` PK, `64B` sig, strict verification). Mandatory across Pillars 1–5. |
| Signing Algorithm (Phase 2) | `"ed25519-mldsa65"` (wire ID `2`) | **[Proposed ADR-005 — Reserved]** | Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 (`+1,952B` PK, `+3,309B` sig via `fips204 = "0.5"`). Extension columns/fields provisioned from Day 1. |
| Device Keystore Schema | `format_version = 1` (`32B`), `2` (`96B`) | Existing `main` (`veil-cli/src/keystore.rs:45-63`) | **[Proposed ADR-005]** Adds `format_version = 3` (`128B`: `32B X25519 \|\| 64B ML-KEM-768 seed \|\| 32B Ed25519 DPoP seed`). |

### 2.3 Unified Cryptographic Domain-Separation Registry

All cryptographic hashes, HKDF derivations, AEAD AADs, and signatures MUST use globally unique, non-overlapping ASCII domain-separation prefixes.

| Domain String | Primitive | Purpose | Status |
|---|---|---|---|
| `b"veil-v1-capability-claim\n"` | Ed25519 (`ring`) | Server capability claim signature (`veil-server/src/capability.rs:39`) | Existing `main` |
| `b"veil-v1-audit-log-entry"` | SHA-256 | PostgreSQL `audit_log` hash chain (`veil-server/src/audit.rs:20`) | Existing `main` |
| `b"veil-v1-wrapped-key-envelope-aad"` | AEAD AAD | Wrapped key envelope AAD (`veil-crypto/src/envelope.rs:80`) | Existing `main` |
| `b"veil-v1-hybrid-x25519-mlkem768-kem-{salt,wrap}"` | HKDF-SHA256 | ADR-003 Hybrid KEM combiner (`veil-crypto/src/envelope.rs:78-79`) | Existing `main` |
| `b"veil-v1-device-roster-statement\0"` | Ed25519 / Hybrid | Canonical `DeviceRosterStatement` signing transcript (Pillar 1) | **[Proposed ADR-005]** |
| `b"veil-v1-device-roster-hash\0"` | SHA-256 | `DeviceRosterStatement` `statement_hash` / `prev_hash` chain link (Pillar 1) | **[Proposed ADR-005]** |
| `b"veil-v1-identity-sas\0"` | SHA-256 | Out-of-band account root identity Short Authentication String (Pillar 1) | **[Proposed ADR-005]** |
| `b"veil-v1-device-pairing-sas\0"` | SHA-256 | Epic `#124` Device B QR/SAS enrollment fingerprint (Pillar 1) | **[Proposed ADR-005]** |
| `b"veil-v1-recovery-root-seed\0"` | HKDF-SHA256 | Deterministic root seed derivation from 256-bit offline Recovery Key (Pillar 1) | **[Proposed ADR-005]** |
| `b"veil-v1-workspace-authority-statement\0"` | Ed25519 / Hybrid | Canonical `WorkspaceAuthorityStatement` signing transcript (Pillar 2) | **[Proposed ADR-005]** |
| `b"veil-v1-workspace-authority-hash\0"` | SHA-256 | `WorkspaceAuthorityStatement` `authority_statement_hash` chain link digest (Pillar 2) | **[Proposed ADR-005]** |
| `b"veil-v1-wkek-epoch-commitment\0"` | Ed25519 / Hybrid | Canonical `WkekEpochCommitment` signing transcript (Pillar 2) | **[Proposed ADR-005]** |
| `b"veil-v1-wkek-epoch-commitment-hash\0"` | SHA-256 | `WkekEpochCommitment` `commitment_hash` / `prev_commitment_hash` chain link (Pillar 2) | **[Proposed ADR-005]** |
| `b"veil-v1-wkek-commitment-salt"` / `b"veil-v1-wkek-commitment-info\0"` | HKDF-SHA256 | `wkek_key_commitment` key confirmation over raw `WKEK` (Pillar 2) | **[Proposed ADR-005]** |
| `b"veil-v1-wkek-recipient-roster\0"` | SHA-256 | `recipient_devices_hash` over sorted active recipient device keys (Pillar 2) | **[Proposed ADR-005]** |
| `b"veil-v1-http-dpop\n"` | Ed25519 | Per-request HTTP DPoP proof transcript (Pillar 3) | **[Proposed ADR-005]** |
| `b"veil-v1-device-self-pop\0"` | Ed25519 | First-device bootstrap self-proof-of-possession during `POST /v1/devices/enroll` (Pillar 3) | **[Proposed ADR-005]** |
| `b"veil-v1-blob-commitment\0"` | Ed25519 / Hybrid | Writer-signed blind-storage blob/manifest freshness commitment (Pillar 5) | **[Proposed ADR-005]** |
| `b"veil-v1-audit-checkpoint\0"` | Ed25519 / Hybrid | External WORM `SignedAuditCheckpoint` transcript (Pillar 5) | **[Proposed ADR-005]** |
| `b"veil-v1-audit-checkpoint-hash\0"` | SHA-256 | `SignedAuditCheckpoint` `prev_checkpoint_hash` / `checkpoint_hash` chain link (Pillar 5) | **[Proposed ADR-005]** |

---

## 3. Architectural Decisions

### 3.1 Pillar 1: Per-Account Root Signing Identity & Signed Device Roster Chain

#### 3.1.1 Cryptographic Primitives & Supply-Chain Audit (`Cargo.toml`, `Cargo.lock`, `deny.toml`)

A direct audit of `main` (`c4dd984`) establishes the exact dependency baseline:

- **`ed25519-dalek = { version = "2", features = ["rand_core", "zeroize"] }`** is **pre-declared** in root `Cargo.toml:47` and single-version locked in `deny.toml:65`, **but is NOT yet present in `Cargo.lock`** because no member crate currently lists it in `[dependencies]`.
- **`ring = "0.17"` (`0.17.14`)** IS locked in `Cargo.lock` and currently performs all Ed25519 signing/verification in `crates/veil-server/src/capability.rs:24` and `crates/veil-cli/src/capability.rs:15`. However, `crates/veil-crypto` currently has **zero** dependency on `ring` (staying 100% pure Rust without C/assembly `cc` compilation, with `unsafe` strictly confined to `crates/veil-crypto/src/memory.rs`).
- **`RUSTSEC-2026-0620` (`curve25519-dalek@4.1.3`):** Already present in `Cargo.lock` via `x25519-dalek@2.0.1` and ignored in `deny.toml:29` and `.cargo/audit.toml:22-25` (expiry `2027-06-30`). RustSec confirms this AVX-512 Edwards/Ristretto scalar-multiplication bug requires **nightly Rust + explicit AVX-512 backend**; Veil's pinned stable toolchain (`rust-toolchain.toml`: **`1.100.1`**) compiles only serial/fiat/AVX2 backends and is **unaffected** (and even if triggered, the bug can only cause false rejection under an attacker-chosen key, never signature forgery).
- **`sha2@0.11.0` Runtime Ban (`deny.toml:69, 77-82`):** `sha2@0.11.0` is restricted strictly to compile-time proc-macro `wrappers = ["tauri-codegen"]`; all runtime crates MUST stay on `sha2@0.10.9`.

**Decision:**
1. **Phase 1 (Immediate Tier 2 Implementation):** Wire `ed25519-dalek = { workspace = true }` into `crates/veil-crypto` (`[Proposed ADR-005]` module `crates/veil-crypto/src/signing.rs`).
   - Rationale: Keeps `veil-crypto` 100% pure Rust (workspace `unsafe_code = "deny"` in `Cargo.toml:104`, zero C FFI, zero new `scripts/audit-unsafe.sh` files), provides native `ZeroizeOnDrop` + **`VerifyingKey::verify_strict`** (mandatory to reject small-order public keys and malleable `S >= L` signatures, preventing ZIP-215/cofactor ambiguity across client and server), and allows storing the raw 32-byte Ed25519 seed directly inside swap-pinned `SecretBuffer` (`Purgeable`, `scrub_stack_frame()` on signing/expansion) identically to `X25519SecretKey` and `MlKem768SecretSeed`.
   - When `ed25519-dalek` is enabled in Story 1, the `reason` comment on `RUSTSEC-2026-0620` in both `deny.toml:29` and `.cargo/audit.toml:22-25` MUST be updated to reflect that pinned stable Rust `1.100.1` (non-AVX-512) is unaffected for both `x25519-dalek` and `ed25519-dalek`, with tracking for the future `ed25519-dalek 3.x` / `curve25519-dalek 5.1+` upgrade. `veil-server`'s `CapabilitySigner` MAY continue using `ring@0.17.14` unchanged or migrate to `veil-crypto::signing` in a follow-on cleanup.
2. **Phase 2 (Algorithm-Agile Hybrid PQ Signatures — `ed25519-mldsa65`):**
   - Every long-lived ADR-005 signed structure and SQL table (`DeviceRosterStatement`, `WorkspaceAuthorityStatement`, `WkekEpochCommitment`, `BlobFreshnessCommitment`, and `SignedAuditCheckpoint`) MUST include an explicit `signature_algorithm` field (`1 = "ed25519"`, reserved `2 = "ed25519-mldsa65"`) plus optional `pq_signing_pk` / `pq_signature` extension slots (mirroring ADR-003's `KeyWrapAlgorithm` + optional `kem_ciphertext`).
   - Recommended Phase 2 crate: **`fips204 = { version = "0.5", default-features = false, features = ["ml-dsa-65"] }`** (`github.com/integritychain/fips204`, pure Rust, `#![no_std]`, zero heap allocations, MSRV `1.85`, dual-licensed `MIT OR Apache-2.0`, sibling to Veil's already-vetted `fips203 = "0.5.0"`, uses `sha3`/Keccak so it avoids `deny.toml`'s runtime `sha2@0.11.0` ban, and supports 32-byte `xi` seed storage for compact swap-pinned keystores). Reject `ml-dsa` RC crates that pull `digest`/`sha2 0.11`, and reject C FFI `pqcrypto-*`/`liboqs`.
   - *Verification Gate:* Before adding `fips204` in a future Phase 2 PR, engineers MUST verify its exact transitive dependency graph via `cargo deny --locked check` and add `{ crate = "fips204", deny-multiple-versions = true }` to `deny.toml`.

#### 3.1.2 Identity Key Hierarchy & Keystore v3 (`SecretBuffer` + `PurgeRegistry`)

To preserve cryptographic key separation (signing keys MUST NEVER be reused as KEM keys) and honor ADR-003's `<= 3` simultaneous swap-pinned OS memory pages budget (well within unprivileged `64 KiB` `RLIMIT_MEMLOCK` quotas — even on 16 KiB-page Apple Silicon hosts where 3 pages = `48 KiB`), Veil separates long-lived account root authority from per-request device signing:

1. **Account Root Signing Keypair (`RSK_u`, `RPK_u`) — Separate Keystore `[Proposed ADR-005]`:**
   - Stored at `<config-dir>/identities/<user_id>.root.keystore.json` (`0o600` Unix / owner-only DACL Windows via `write_secure_file_atomic` in `crates/veil-cli/src/session.rs:643-736`).
   - Encrypted with Argon2id (`64 MiB / t=3 / p=1`, matching `derive_master_key` in `veil-crypto/src/envelope.rs:151-185`) + `AES-256-GCM` over a 32-byte Ed25519 seed (Phase 2: `64B` = `32B Ed25519 seed || 32B ML-DSA-65 xi seed`), with AAD:
     `veil-cli:account-root-keystore:v1:{user_id}:{signature_algorithm}:{root_public_key_b64}`.
   - **Ephemeral RAM Discipline:** Unlike the device keypair, `RSK_u` MUST NOT remain unlocked in `DesktopAppState`'s long-lived `unlocked_vault`. It is unlocked strictly inside a bounded operation scope (device pairing approval, device revocation, workspace owner authority mutation) in a swap-pinned `SecretBuffer` registered with `PurgeRegistry`, and deterministically purged + stack-scrubbed (`scrub_stack_frame()`) immediately upon returning.
2. **Per-Device Signing Keypair (`DSK_d`, `DPK_d`) — `EncryptedDeviceKeystore` v3 `[Proposed ADR-005]`:**
   - Extends `crates/veil-cli/src/keystore.rs` (`KEYSTORE_FORMAT_VERSION_V1 = 1` `32B`, `KEYSTORE_FORMAT_VERSION_V2 = 2` `96B`) with **`KEYSTORE_FORMAT_VERSION_V3 = 3`**:
     - Sealed plaintext layout (`128 bytes`, fitting inside a **single swap-pinned OS page**):
       ```text
       [0..32]   : X25519 secret scalar (32 bytes)
       [32..96]  : FIPS 203 ML-KEM-768 (d || z) seed (64 bytes)
       [96..128] : RFC 8032 Ed25519 device signing / DPoP seed (32 bytes)
       ```
     - New JSON fields on `EncryptedDeviceKeystore`: `signing_algorithm: Option<String>` (`Some("ed25519")` for v3) and `public_key_signing_b64: Option<String>` (`32B` `DPK_d`).
     - Keystore v3 AAD (`keystore_v3_aad`, extending `keystore.rs:769-785`):
       `veil-cli:device-keystore:v3:{user_id}:{device_id}:{algorithm}:{public_key_b64}:{public_key_mlkem768_b64}:{signing_algorithm}:{public_key_signing_b64}`.
     - **Single-`SecretBuffer` Page Discipline (`crates/veil-crypto/src/memory.rs:14-25`):** Because each `SecretBuffer` allocates its own whole-page-rounded locked OS region, **`HybridSignedDeviceKeypair` MUST retain the single decrypted 128-byte `SecretBuffer` directly** (never splitting it into 3 separate `SecretBuffer`s) and expose scoped `with_lock(...)` signing and decapsulation helpers (`sign_ed25519`, `decapsulate_hybrid`, `ecdh_x25519`) that derive transient key views on the stack and scrub them (`scrub_stack_frame()`) before returning. This guarantees **1 swap-pinned OS page steady-state** and **2 pages peak during `unlock_with_policy`** (1 page for AEAD KEK + 1 page for the 128-byte decrypted key buffer), strictly satisfying ADR-003's `<= 3` page `RLIMIT_MEMLOCK` budget even on 16 KiB Apple Silicon hosts.
     - On unlock (`unlock_with_policy`), `veil-cli` recomputes `X25519PublicKey`, `MlKem768PublicKey`, AND `Ed25519VerifyingKey` from the 128-byte `SecretBuffer` and verifies all three match the stored metadata fail-closed. Existing v1/v2 keystores remain 100% readable for backward-compatible rolling upgrades.
     - `UnlockedDeviceKeypair` (`keystore.rs:70`) gains a `HybridSigned(Box<HybridSignedDeviceKeypair>)` variant implementing `Zeroize`, `ZeroizeOnDrop`, `Purgeable`, redacted `Debug`, and NO `Clone`/`Serialize`.

#### 3.1.3 Canonical `DeviceRosterStatement` Binary Transcript

To eliminate JSON canonicalization ambiguity across future Rust/Kotlin/Swift mobile clients (`#124`), all roster, authority, commitment, and checkpoint transcripts MUST use deterministic big-endian binary encoding with `u64 BE` length prefixes (matching `append_len_prefixed` in `crates/veil-crypto/src/envelope.rs:2968-2972`):

```text
DeviceRosterStatement Canonical Transcript (signed by RSK_u):
  domain           = b"veil-v1-device-roster-statement\0"   (32 bytes)
  format_ver       = u16 BE (1)
  sig_alg          = u8 (1 = ed25519; reserved 2 = ed25519-mldsa65)
  user_id          = u64_be(len) || utf8(user_id)
  root_generation  = u64 BE (>= 1; genesis = 1; incremented +1 only on break-glass root reset)
  roster_seq       = u64 BE (>= 1; genesis = 1 within root_generation; subsequent = prev_seq + 1)
  prev_hash        = [u8; 32] ([0u8; 32] iff roster_seq == 1 within root_generation; else prev statement_hash)
  root_pk          = u64_be(len) || bytes (32B for ed25519)
  issued_at        = i64 BE (UTC Unix seconds)
  entry_count      = u32 BE
  for each entry (STRICTLY sorted lexicographically by UTF-8 device_id bytes; duplicates rejected):
    device_id          = u64_be(len) || utf8(device_id)
    status             = u8 (1 = Active, 2 = Revoked)
    kem_algorithm      = u8 (1 = X25519, 2 = X25519MlKem768)
    public_key_x25519  = [u8; 32]
    public_key_mlkem   = u64_be(len) || bytes (0B iff X25519; 1,184B iff X25519MlKem768)
    device_signing_pk  = [u8; 32] (DPK_d, Ed25519)
    enrolled_at        = i64 BE (UTC Unix seconds)
    revoked_at         = u8(0) | (u8(1) || i64 BE)  // MUST be 1 iff status == Revoked

statement_hash = SHA-256(b"veil-v1-device-roster-hash\0" || canonical_transcript)
signature      = Ed25519_Sign(RSK_u, canonical_transcript)  // 64 bytes
```

**Monotonicity & Verification Invariants (Enforced by BOTH `veil-server` on Write AND Every Client on Read):**
1. Every signature MUST pass `Ed25519VerifyingKey::verify_strict` (rejecting small-order keys and non-canonical `S >= L`).
2. Within a given `(user_id, root_generation)`, `roster_seq` MUST equal `prev.roster_seq + 1`, `prev_hash == prev.statement_hash`, and **`statement[seq].root_pk == statement[seq - 1].root_pk`** (intra-generation root key continuity; changing `RPK_u` requires a new `root_generation` via break-glass reset). Historical `(user_id, old_root_generation, roster_seq)` chains remain preserved read-only for prior signature verification (§3.1.5, §3.2.3, §3.5.3).
3. **Append-Only Device Set & Immutable Tombstones:** Every `device_id` present in `roster_seq - 1` MUST remain present in `roster_seq` (previously seen `device_id`s MUST NEVER be omitted or dropped from subsequent statements). Once a `device_id` transitions to `Revoked`, it MUST NEVER reappear as `Active` in a later `roster_seq`, and **all** of its fields (`status`, `kem_algorithm`, `public_key_x25519`, `public_key_mlkem`, `device_signing_pk`, `enrolled_at`, `revoked_at`) MUST remain bit-for-bit immutable across all subsequent statements in that `root_generation`.
4. **Anti-PQ-Downgrade:** An existing `device_id` whose `kem_algorithm` was `X25519MlKem768` MUST NEVER change to `X25519` or alter its public keys in a later statement.
5. For any active device returned by `GET /v1/devices` or `GET /v1/users/{user_id}/devices/public-keys`, the server MUST return the matching signed `DeviceRosterStatement` (plus chain delta from caller's `since_roster_seq` if requested). Any returned device absent from the verified `Active` set in the signed statement, or with mismatched `(kem_algorithm, public_key_x25519, public_key_mlkem768, public_key_ed25519)`, MUST be rejected fail-closed (`DEVICE_ROSTER_UNVERIFIED`).

#### 3.1.4 Local `IdentityPinStore` (TOFU, Continuity & Anti-Downgrade)

Mirroring `CapabilityPinStore` (`crates/veil-cli/src/capability.rs:359-503`), clients add **`IdentityPinStore`** `[Proposed ADR-005]` persisted at `<config-dir>/identity_pins.json` (`0o600`, `O_NOFOLLOW`, atomic rename, schema v1), keyed by `(normalized_server_url, user_id)`:

```json
{
  "schema_version": 1,
  "pins": {
    "https://veil.example.com|usr_alice": {
      "root_generation": 1,
      "root_signing_alg": "ed25519",
      "root_public_key_b64": "...",
      "last_verified_roster_seq": 4,
      "last_verified_roster_hash_hex": "...",
      "device_kem_floors": { "dev_macbook": "x25519-mlkem768" },
      "trust_level": "tofu",
      "pinned_at": "2026-12-10T03:00:00Z",
      "updated_at": "2026-12-10T03:05:00Z"
    }
  }
}
```

- **First Contact (TOFU / Explicit Pin):** If no pin exists for `(server_url, user_id)`, the client verifies the chain from `(root_generation, roster_seq = 1)` to head, checks whether a verified `WorkspaceAuthorityStatement` (Pillar 2) already pins `RPK_u` for that collaborator (preferring workspace-authority-pinned `RPK_u` over blind TOFU!), otherwise TOFU-pins `(root_generation, RPK_u)` and displays the human-verifiable Short Authentication String (truncated to **20 bytes / 160 bits** — `>= 15B` minimum — rendered as 8 Base32 groups of 4 characters):
  `SAS = base32_groups(SHA-256(b"veil-v1-identity-sas\0" || u64_be(len) || utf8(user_id) || u8(sig_alg) || u64_be(len(RPK_u)) || RPK_u)[0..20])`.
- **Subsequent Fetches:** Client MUST enforce:
  1. `statement.root_generation == pin.root_generation` AND `statement.root_pk == pin.root_public_key` (any generation jump or key mismatch -> `IDENTITY_KEY_MISMATCH`, terminal fail-closed until explicit out-of-band re-trust).
  2. `statement.roster_seq >= pin.last_verified_roster_seq` (rollback -> `DEVICE_ROSTER_ROLLBACK`, terminal fail-closed).
  3. If `statement.roster_seq == pin.last_verified_roster_seq`, `statement_hash == pin.last_verified_roster_hash` (equivocation -> `DEVICE_ROSTER_EQUIVOCATION`).
  4. If `statement.roster_seq > pin.last_verified_roster_seq`, verify every intermediate link from `pin.last_verified_roster_seq` to head.
  5. Enforce `device_kem_floors`: no previously seen `x25519-mlkem768` device may regress to `x25519`.

#### 3.1.5 Multi-Device Enrollment (Epic `#124` QR/SAS Pairing) & Offline Recovery Ceremony

ADR-005 integrates directly with Epic `#124`'s out-of-band pairing protocol without trusting `veil-server` as a key introducer:

1. **Device B Pending Enrollment:** Device B authenticates with account credentials + TOTP MFA, generates Keystore v3 locally (`X25519`, `ML-KEM-768`, `DPK_B`), and calls `POST /v1/devices/enroll` with a canonical self-PoP signature (`b"veil-v1-device-self-pop\0"`, §3.3.3) proving possession of `DSK_B`. Because the account already has a registered `account_root_identities` row (created via `POST /v1/identity/root` `[Proposed ADR-005]`), `veil-server` inserts Device B in **`status = 'pending_approval'`** `[Proposed ADR-005]` (NOT eligible to receive team-pool WKEKs or pass DPoP on any sensitive workspace/user route, except the strictly scoped `POST /v1/identity/roster` recovery-activation path below and in §3.3.3).
2. **Out-of-Band QR / SAS Verification:** Device B renders a QR URI (carrying full 32-byte `pairing_digest`) and an 8-group Base32 SAS (`base32_groups(pairing_digest[0..20])`, 160 bits / `>= 15B` minimum) computed strictly from its local keystore:
   `pairing_digest = SHA-256(b"veil-v1-device-pairing-sas\0" || u64_be(len)||utf8(user_id) || u64_be(len)||utf8(device_id_B) || u8(kem_alg) || pk_x25519_B || u64_be(len)||pk_mlkem768_B || DPK_B)`.
3. **Device A Root-Signed Approval & `O(1)` Key Grant:**
   - Device A fetches Device B's pending public keys from `veil-server`, recomputes `pairing_digest` locally, and compares it constant-time against the scanned QR (full 32B) or confirmed 8-group SAS (`[0..20]`). Any server key substitution fails immediately before signing.
   - Device A ephemerally unlocks `RSK_u`, constructs `DeviceRosterStatement[root_generation, roster_seq + 1]` adding Device B as `Active`, signs it with `RSK_u`, and submits `POST /v1/identity/roster` `[Proposed ADR-005]` (DPoP-authenticated by Device A).
   - `veil-server` verifies `RSK_u` signature, `root_generation == current`, `roster_seq == current + 1`, and atomically transitions Device B from `pending_approval` -> `active`.
   - Device A then wraps each workspace's current `WKEK` (and any selected restricted `DEK`s) directly to Device B's SAS-verified `HybridPublicKey` (`O(1)` per workspace, zero blob re-encryption; rejected by `veil-server` with `409 WKEK_EPOCH_STALE` if stale or `400 PQ_HYBRID_KEM_REQUIRED` if classical on a `strict_pq_hybrid` workspace, §3.2.3).
   - *Optional Signing Authority Transfer:* `RSK_u` is NOT copied to Device B by default (Device B only needs `DSK_B` for daily DPoP and `KEM_B` for decryption). Only if the user explicitly promotes Device B to a *"Primary Admin Device"* does Device A wrap `RSK_u` to Device B using `WrappedKeyEnvelope` with reserved `EnvelopeScope::IdentityRoot = 3`.
4. **Offline Recovery Key, Single-Device-Loss Revocation & Break-Glass Root Reset:**
   - During initial root identity creation (`veil identity init` / `POST /v1/identity/root` `[Proposed ADR-005]` or Desktop first-run onboarding), the client offers an offline 256-bit Recovery Key (displayed once as a 24-word/Bech32m paper key) from which `RSK_u` is deterministically derived via algorithm-labeled HKDF:
     `HKDF-SHA256(ikm = recovery_key, salt = b"veil-v1-recovery-root-seed\0", info = u8(sig_alg) || u64_be(len(user_id)) || utf8(user_id))` (`32B` Ed25519 seed for `sig_alg = 1`; `64B` = `32B Ed25519 || 32B ML-DSA-65 xi` seed for reserved Phase 2 `sig_alg = 2`, or encrypted into a user-held offline backup).
   - **Single-Device-Loss & Post-`root/reset` Recovery Ergonomics (Scoped `pending_approval` DPoP on `POST /v1/identity/roster`):** Because `POST /v1/devices/{device_id}/revoke` and standard `POST /v1/identity/roster` requests require an `active` device's `X-Veil-DPoP` (§3.3.3), a user whose *only* active device is lost/stolen — or who just underwent `POST /v1/identity/root/reset` (leaving `0` active devices) — has no `active` `DSK_d`. Both recovery scenarios use the exact same fail-closed `pending_approval` DPoP path on `POST /v1/identity/roster`:
     - **(a) Offline Recovery Key Path (Self-Service, Zero Identity Break):** On a fresh Device C, the user authenticates (credentials + TOTP), enrolls Device C via `POST /v1/devices/enroll` (`status = 'pending_approval'`), reconstructs the *same* `RSK_u` locally from their offline Recovery Key, signs `DeviceRosterStatement[current_root_generation, current_roster_seq + 1]` simultaneously marking all currently `active` lost device(s) `Revoked` and activating Device C (`Active`), and submits it to `POST /v1/identity/roster` `[Proposed ADR-005]` authenticated with Device C's `X-Veil-Device-Id` + `X-Veil-DPoP` (verified against Device C's registered `pending_approval` `public_key_ed25519`, without binding `sessions.device_id` until activation commits). `veil-server` atomically revokes the lost device(s) + their sessions (triggering Pillar 4 stale-WKEK), activates Device C, and binds `sessions.device_id = device_id_C` in the same transaction while preserving unbroken cryptographic continuity (`RPK_u` and `root_generation` unchanged; zero TOFU warnings for peers!).
     - **(b) GlobalAdmin Revocation Path:** If the user lacks their Recovery Key immediately, a `GlobalAdmin` revokes the compromised account/devices (`POST /v1/admin/accounts/{user_id}/revoke` or admin-authenticated device revocation), immediately terminating sessions and triggering Pillar 4 stale-WKEK. Once the user enrolls Device C (`pending_approval`) and recovers `RSK_u` (or completes break-glass root reset below), Device C activates via `POST /v1/identity/roster` under condition (a) (`0` currently `active` devices, §3.3.3).
   - **Without Recovery Key (Break-Glass Root Reset — `POST /v1/identity/root/reset` `[Proposed ADR-005]`):**
     - An **admin-authenticated** (or out-of-band MFA/recovery-verified) break-glass operation executed inside a single database transaction that atomically:
       1. Revokes **ALL** prior `device_public_keys` (`status = 'revoked'`, `revoked_at = $now`), active `sessions`, `step_up_assertions`, and `wrapped_key_envelopes` for `user_id` (executing the Pillar 4 stale-WKEK transition on every affected workspace under the §3.4.1 lock hierarchy, acquiring `SELECT 1 FROM accounts WHERE user_id = $1 FOR SHARE` at Level 3b strictly before Level 4 `device_public_keys` and Level 5 `sessions`),
       2. Increments `account_root_identities.root_generation` (`+1`), installs the brand-new `RPK_u'`, and resets `current_roster_seq = 0`, `current_roster_hash = NULL`,
       3. Preserves all prior `(user_id, old_root_generation, roster_seq)` rows in `device_roster_statements` read-only for historical signature verification while `RPK_u'` starts cleanly at `(new_root_generation, roster_seq = 1)` with zero primary-key collision.
     - **Post-Reset First-Device Activation (Zero Deadlock):** Because `root/reset` leaves the account with **zero `active` devices** (`current_roster_seq = 0`), the user authenticates on their new Device C, enrolls Device C via `POST /v1/devices/enroll` (`status = 'pending_approval'`), signs genesis `DeviceRosterStatement[new_root_generation, 1]` activating Device C with `RSK_u'`, and submits `POST /v1/identity/roster` carrying Device C's `X-Veil-Device-Id` + `X-Veil-DPoP`. Per §3.3.3, `veil-server` permits `pending_approval` DPoP verification on `POST /v1/identity/roster` (without pre-binding `sessions.device_id`) **iff** the `RSK_u'`-signed statement activates that device AND the account has zero currently `active` devices (or simultaneously revokes all currently `active` devices), atomically activating Device C and binding `sessions.device_id` on commit.
     - **Every** workspace peer's `IdentityPinStore` and `WorkspaceAuthorityStatement` MUST fail closed with `IDENTITY_KEY_MISMATCH` and surface an explicit *"Safety Number / Account Identity Changed — verify out-of-band before re-trusting"* alert. Neither `veil-server` nor an admin can silently forge a recovery reset.
     - **Sole-Owner Workspace Caveat:** Shared workspaces SHOULD maintain `>= 2` active `Owner`s so a surviving `Owner` can sign a new `WorkspaceAuthorityStatement` re-pinning the recovered user's `RPK_u'` after out-of-band SAS confirmation. If a **sole Workspace Owner** executes break-glass root reset without their offline Recovery Key, `WorkspaceAuthorityStatement` cannot be extended under `RPK_u` (§3.2.1 rule 3); recovering authority requires explicit workspace re-genesis + out-of-band peer re-trust (or migrating existing readable files to a newly initialized workspace).

---

### 3.2 Pillar 2: Signed Workspace Authority & WKEK Epoch Commitments

#### 3.2.1 `WorkspaceAuthorityStatement` Chain (Aligned with Daybreak `#179` RBAC)

To prevent a compromised `veil-server` from silently injecting unauthorized workspace members or forging roles, every workspace maintains a monotonic hash-chained **`WorkspaceAuthorityStatement`** `[Proposed ADR-005]` stored in `workspace_authority_statements` (fetched/updated via `GET/POST /v1/workspaces/{workspace_id}/authority` `[Proposed ADR-005]`, §3.6) and verified by BOTH `veil-server` and every client:

```text
WorkspaceAuthorityStatement Canonical Transcript:
  domain             = b"veil-v1-workspace-authority-statement\0"  (38 bytes)
  format_ver         = u16 BE (1)
  sig_alg            = u8 (1 = ed25519; reserved 2 = ed25519-mldsa65)
  workspace_id       = u64_be(len) || utf8(workspace_id)
  authority_seq      = u64 BE (>= 1; genesis = 1; subsequent = prev + 1)
  genesis_wk_version = u32 BE (>= 1; set at authority_seq == 1: 1 for new workspaces, current_wk_version + 1 for pre-ADR-005 migrated workspaces; immutable across all authority_seq > 1)
  prev_hash          = [u8; 32] ([0u8; 32] iff authority_seq == 1)
  signer_user_id     = u64_be(len) || utf8(signer_user_id)
  signer_root_pk     = u64_be(len) || bytes (32B RPK of signer_user_id)
  issued_at          = i64 BE (UTC Unix seconds)
  member_count       = u32 BE
  for each active workspace-level member (STRICTLY sorted ascending by UTF-8 user_id bytes; duplicates rejected fail-closed):
    user_id          = u64_be(len) || utf8(user_id)
    role             = u8 (1 = Viewer, 2 = Editor, 3 = Admin, 4 = Owner)
    member_root_pk   = u64_be(len) || bytes (32B RPK_u — pins collaborator's root key!)

authority_statement_hash = SHA-256(b"veil-v1-workspace-authority-hash\0" || canonical_transcript)
signature                = Ed25519_Sign(RSK_signer, canonical_transcript)
```

**RBAC Transition Rules (Strict Parity with PR `#179` / `crates/veil-server/src/store.rs:5426-5872`):**
1. **Atomic Serialization & Strict Canonical Ordering:** Server mutations acquire `pg_advisory_xact_lock(workspace_role_lock_key(workspace_id))` (`store.rs:1246-1254`) and update `workspace_roles` and `workspace_authority_statements` in the **same database transaction**. Both `veil-server` and every client MUST enforce **strict ascending UTF-8 byte ordering** on `members` and reject any unsorted or duplicate `user_id` entry fail-closed (`400` / `WORKSPACE_AUTHORITY_INVALID`).
2. **Genesis (`authority_seq == 1`) & Immutable `genesis_wk_version`:** Signed by the creating `Owner`; MUST contain `>= 1` `Owner` including `signer_user_id`, AND MUST satisfy **`signer_root_pk == members[signer_user_id].member_root_pk`** (server also verifies `signer_root_pk` matches `account_root_identities` for `signer_user_id`). The Owner's `RSK_u` sets **`genesis_wk_version`** once at `authority_seq == 1` (`1` for brand-new workspaces; `current_wk_version + 1` for pre-ADR-005 migrated workspaces verified against `opaque_resources` when zero prior `workspace_wkek_epoch_commitments` exist); for EVERY `authority_seq > 1`, `statement[seq].genesis_wk_version == statement[1].genesis_wk_version` MUST remain bit-for-bit unchanged. Joining clients pin `(workspace_id, genesis_hash, genesis_wk_version, last_authority_seq, last_authority_statement_hash)` in `WorkspaceStateStore` v2 (`<config-dir>/workspaces/<workspace-id>.json`).
3. **Owner Mutations & Last-Owner Invariant (`authority_seq > 1`):**
   - Adding, modifying, or removing any `Owner` row requires `signer_user_id` to have role `Owner` in `authority_seq - 1` AND **`signer_root_pk == prev_entry[signer_user_id].member_root_pk`** (verifying signature continuity against the prior statement's pinned root key).
   - Every valid `WorkspaceAuthorityStatement` MUST contain `>= 1` active `Owner` (enforcing PR `#179`'s `409 LAST_WORKSPACE_OWNER` invariant cryptographically as well as server-side).
4. **Admin Delegation:** If no `Owner` row is added, modified, or removed, `signer_user_id` MAY be an `Owner` OR `Admin` in `authority_seq - 1` — subject to the identical **`signer_root_pk == prev_entry[signer_user_id].member_root_pk`** check — to add/modify/remove `Admin`/`Editor`/`Viewer` members. An `Admin` MUST NOT grant `Owner` or modify/remove any existing `Owner` (`403 FORBIDDEN`).
5. **Legacy Unsigned Workspace-Level Role Route Lockout:** Once a workspace has a genesis `WorkspaceAuthorityStatement` (`authority_seq >= 1`) **OR** `VEIL_REQUIRE_SIGNED_ROSTERS=true`, legacy unsigned workspace-level (`resource_id = ''`) role mutation routes (`POST /v1/policies/{workspace_id}/roles`, `POST /v1/policies/{workspace_id}/roles/revoke`, `DELETE /v1/policies/{workspace_id}/roles/{user_id}` at `crates/veil-server/src/http.rs:1630-1642`) MUST fail closed with **`409 SIGNED_AUTHORITY_REQUIRED`** (directing callers to `POST /v1/workspaces/{workspace_id}/authority`). Resource-scoped non-manifest role assignments continue through existing policy routes unchanged.
6. **Manifest Resource-Role Rejection:** Consistent with PR `#179` (`crates/veil-server/src/http.rs`), `WorkspaceAuthorityStatement` covers workspace-level roles (`resource_id = ''`) strictly; resource-scoped roles targeting `res_workspace_manifest` / `__workspace_manifest__` remain rejected fail-closed.
7. **GlobalAdmin Break-Glass Boundary:** A server `AccountRole::Admin` (`GlobalAdmin`) retains server-side authority to suspend/revoke accounts or freeze delivery (`POST /v1/admin/accounts/{user_id}/revoke`), which triggers Pillar 4 stale-WKEK enforcement, **but CANNOT forge a `WorkspaceAuthorityStatement`** without holding an active Workspace Owner's `RSK_u`. This separates operational kill-switch authority from cryptographic key-access authority.

#### 3.2.2 `WkekEpochCommitment` & `HKDF-SHA256` Key Confirmation

`WkekEpochCommitment[wk_version]` `[Proposed ADR-005]` is an **immutable epoch-minting commitment** created once on workspace genesis (`wk_version = authority_statement[1].genesis_wk_version`) and once on every `rotate_resource_keys` rotation (`wk_version = v + 1`), stored in `workspace_wkek_epoch_commitments` (fetched via `GET /v1/workspaces/{workspace_id}/wkek-commitment` `[Proposed ADR-005]` or embedded in `KeyEnvelopeAccessResponse`). Same-epoch `veil workspace add-member` grants and Epic `#124` device-pairing `O(1)` grants wrap the existing `WKEK(v)` without rewriting `WkekEpochCommitment[wk_version]`; server-side share enforcement (§3.2.3) preserves the epoch's `wrap_posture` and stale-epoch invariants across those grants.

```text
1. Compute sorted active recipient device set digest (STRICT ascending UTF-8 byte order on (user_id, device_id); duplicates rejected fail-closed):
   recipient_devices_hash = SHA-256(
       b"veil-v1-wkek-recipient-roster\0"
       || u32_be(device_count)
       || for each device strictly sorted by (utf8(user_id), utf8(device_id)):
            u64_be(len)||utf8(user_id) || u64_be(len)||utf8(device_id) || u8(kem_alg)
            || pk_x25519(32B) || u64_be(len)||pk_mlkem768 || DPK_d(32B)
   )

2. Compute WKEK key confirmation (zero plaintext WKEK leakage; uses veil-crypto::envelope::derive_subkey):
   wkek_key_commitment = HKDF-SHA256(
       ikm  = WKEK (32B, inside SecretBuffer),
       salt = b"veil-v1-wkek-commitment-salt",
       info = b"veil-v1-wkek-commitment-info\0"
              || u64_be(len)||utf8(workspace_id) || u32_be(wk_version)
              || prev_commitment_hash(32B)
              || u64_be(authority_seq) || authority_statement_hash(32B)
              || u8(wrap_posture) || u8(payload_cipher_suite)
              || recipient_devices_hash(32B)
   ) -> [u8; 32]

3. WkekEpochCommitment Canonical Transcript (signed by Owner/Admin RSK_signer, or DSK_signer bound to verified roster):
   domain                   = b"veil-v1-wkek-epoch-commitment\0"  (30 bytes)
   format_ver               = u16 BE (1)
   sig_alg                  = u8 (1 = ed25519; reserved 2 = ed25519-mldsa65)
   workspace_id             = u64_be(len) || utf8(workspace_id)
   wk_version               = u32 BE (>= 1)
   prev_commitment_hash     = [u8; 32] ([0u8; 32] iff wk_version == authority_statement[1].genesis_wk_version AND zero prior commitments exist; else commitment_hash of wk_version - 1)
   authority_seq            = u64 BE (>= 1)
   authority_statement_hash = [u8; 32]
   wrap_posture             = u8 (1 = mixed_classical, 2 = strict_pq_hybrid)
   payload_cipher_suite     = u8 (CipherSuite::id(): 1 = Aes256Gcm, 2 = ChaCha20Poly1305)
   recipient_devices_hash   = [u8; 32]
   wkek_key_commitment      = [u8; 32]
   issued_at                = i64 BE (UTC Unix seconds)
   signer_user_id           = u64_be(len) || utf8(signer_user_id)
   signer_root_generation   = u64 BE (>= 1)
   signer_roster_seq        = u64 BE (0 iff signed directly by RSK_signer; >= 1 iff signed by DSK_signer)
   signer_device_id         = u64_be(len) || utf8(signer_device_id) // empty iff signer_roster_seq == 0

commitment_hash = SHA-256(b"veil-v1-wkek-epoch-commitment-hash\0" || canonical_transcript)
signature       = Ed25519_Sign(signer_key, canonical_transcript)
```

*(Note on Signer Key Choice: Signing `WkekEpochCommitment` with the Owner/Admin's `DPK_d` — verified via `signer_user_id`'s `DeviceRosterStatement` at `(signer_root_generation, signer_roster_seq)` anchored in `WorkspaceAuthorityStatement.member_root_pk` — lets Owners/Admins perform routine `rotate-wkek` rotations seamlessly with their unlocked Keystore v3 without keeping `RSK_u` live in RAM, while still chaining cryptographically back to the Owner's pinned `RPK_u`. `WorkspaceAuthorityStatement` mutations MUST always be signed by `RSK_signer`.)*

Clients MUST pin **`(genesis_wk_version, genesis_commitment_hash, highest_wk_version, last_wkek_commitment_hash, last_wkek_authority_seq)`** inside `WorkspaceStateStore` v2 alongside `(genesis_hash, last_authority_seq, last_authority_statement_hash)` so any server attempt to equivocate between two distinct `WkekEpochCommitment`s at the same `wk_version`, regress `authority_seq` across WKEK epochs, or reset `prev_commitment_hash` to `[0u8; 32]` on any subsequent epoch `wk_version' > genesis_wk_version` is detected fail-closed.

#### 3.2.3 Mandatory Client Pre-Publish Verification Gate & Manifest Share Enforcement (Closing `csf_0c6accce4d9abac1393d59e6`)

Before encrypting or uploading **any** `WorkspaceWrappedDek` (in `veil-cli/src/commands/documents.rs:454-511` [full upload block `454-525`], `veil-cli/src/commands/documents.rs:1385-1412` [`update_inner`], `veil-desktop/src/document_create.rs:1118-1203`, `veil-desktop/src/editor_io.rs:2033-2225`, `veil-desktop/src/markdown_wiki.rs:4300-4429, 4750-4871`, and `veil-cli/src/commands/workspace.rs:1918-1985`), the client MUST execute the following fail-closed sequence **prior to any network write**:

1. **Verify `WorkspaceAuthorityStatement` Chain:** Fetch and verify `WorkspaceAuthorityStatement` chain continuity from local `WorkspaceStateStore` v2 `last_authority_seq` up to `latest_authority_seq` (`latest_authority_seq >= local_pin.last_authority_seq`), validating all signatures, immutable `genesis_wk_version`, strict ascending `members` order, and `#179` RBAC transition rules. Require **`commitment.authority_seq <= latest_authority_seq`** (accommodating same-epoch `add-member` grants that advance `latest_authority_seq` without rotating `wk_version`), AND for adopting any newly minted `wk_version > local_highest_wk_version`, ALSO require **`commitment.authority_seq >= local_pin.last_wkek_authority_seq`** (monotonicity across WKEK epochs — preventing false rejection when a client refreshed `WorkspaceAuthorityStatement` after a same-epoch `add-member` before fetching `wk_version + 1`). Confirm `commitment.authority_statement_hash` matches the verified historical `WorkspaceAuthorityStatement` at `commitment.authority_seq`.
2. **Verify `WkekEpochCommitment` Origin, Chain Continuity & Signer Liveness (Active-Write/Adoption vs. Stale/Historical Recovery Rule):**
   - Verify `commitment.signer_user_id` was an active `Owner` or `Admin` in the verified `WorkspaceAuthorityStatement` at `commitment.authority_seq`, and verify exact `prev_commitment_hash` chain continuity: **`prev_commitment_hash == [0u8; 32]` iff `wk_version == authority_statement[1].genesis_wk_version` (and zero prior `workspace_wkek_epoch_commitments` rows exist for `workspace_id`)**; otherwise `wk_version > authority_statement[1].genesis_wk_version` and `prev_commitment_hash` MUST equal the verified `commitment_hash` of `wk_version - 1`. This eliminates any migration lockout if a pre-ADR-005 workspace mutates membership (`authority_seq = 2, 3, ...`) before running its first `rotate-wkek`, while preventing any colluding `Admin` from forging a `[0u8; 32]` genesis commitment at an arbitrary `wk_version`. Clients pin `(genesis_wk_version, genesis_commitment_hash)` in `WorkspaceStateStore` v2, and `veil-server` enforces the exact same invariant on insert.
   - Check local `WorkspaceStateStore` v2 pin: require `commitment.wk_version >= local_highest_wk_version`; if `commitment.wk_version == local_highest_wk_version`, require `commitment_hash == local_pin.last_wkek_commitment_hash` (rejecting same-`wk_version` equivocation with `WKEK_COMMITMENT_INVALID`).
   - **Signer Key Liveness Rule (Strictly Separating Active Writes/Adoption from Stale/Historical Recovery):**
     - If `signer_device_id` is empty (`signer_roster_seq == 0`), verify against `signer_user_id`'s `member_root_pk` (`RPK_signer`) pinned in `WorkspaceAuthorityStatement[commitment.authority_seq]`.
     - **(A) Active-Epoch Writes (`POST .../envelopes`, `POST /v1/keys/rotate` on team-pool documents) & Non-Stale Epoch Adoption (`wkek_epoch_status == 'active'`):** `commitment.signer_user_id` MUST be an active `Owner`/`Admin` at `commitment.authority_seq`, AND any non-empty `signer_device_id` MUST be **`Active`** in `signer_user_id`'s **latest** verified `DeviceRosterStatement` (blocking a stolen revoked Admin device colluding with a malicious server from minting an adoptable active `wk_version + 1`).
     - **(B) Stale / Historical Epoch Read-Only Unwrap & `rotate-wkek` Transition Recovery (when `wkek_epoch_status == 'stale'` OR unwrapping historical `wk_version < current`):** A tombstoned `Revoked` `signer_device_id` (resolved via Story 3's read-only `GET /v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster` when the signer device or member was subsequently revoked/offboarded) is permitted **strictly for read-only unwrap or `rotate-wkek` transition recovery** (NEVER for new team-pool document writes) **iff**:
       1. `signer_device_id` was `Active` at `(signer_root_generation, signer_roster_seq)` in `signer_user_id`'s verified `DeviceRosterStatement` chain (anchored in `WorkspaceAuthorityStatement[commitment.authority_seq].member_root_pk`), **AND**
       2. When `local_highest_wk_version >= 1` and `commitment.wk_version > local_highest_wk_version` (for example, an offline Owner returning at `local_highest_wk_version = 4` to rotate a legitimately stale epoch `5` signed by a now-revoked Admin device), the recovered `WKEK(v)` MUST decrypt a workspace manifest whose `WorkspaceManifest.key_chain` deterministically unwraps back to the client's locally pinned `WKEK(local_highest_wk_version)` (verified against its pinned `wkek_key_commitment` / `WrappedWorkspaceKeyLink` chain — cryptographically proving continuity from the locally known epoch rather than a fabricated epoch), **AND**
       3. During `rotate-wkek` recovery from a stale epoch signed by a now-revoked device, the client MUST present an **explicit operator confirmation warning** (identifying the revoked `signer_user_id`, `signer_device_id`, and `wk_version`) before minting `WKEK(v + 1)`.
     - *Non-Security Sanity Check & Residual Cryptographic Bound:* Clients MAY log or check `enrolled_at <= commitment.issued_at < revoked_at` strictly as a **non-security sanity check** (because `issued_at` is self-asserted by the signer and can be backdated by a compromised `DSK_d`). **Residual Bound:** If an adversary compromised an Admin's `DSK_d` *prior* to revocation while that device also legitimately held `WKEK(local_highest_wk_version)`, the attacker already possessed the secret material required to link a forged epoch into `key_chain`; separating active adoption from stale recovery + requiring `key_chain` continuity and explicit operator confirmation bounds this strictly to pre-revocation key compromise and prevents silent active-write adoption.
   - Verify `Ed25519VerifyingKey::verify_strict`.
3. **Unwrap `WKEK(wk_version)` & Verify Key Confirmation:** Unwrap the caller's `WorkspaceKeyEnvelope` into a swap-pinned `SecretBuffer`, recompute `HKDF-SHA256(ikm = WKEK, ...)` (including `prev_commitment_hash`) inside `wkek.with_lock(...)`, and verify constant-time equality (`subtle::ConstantTimeEq`) against `commitment.wkek_key_commitment`.
4. **Verify PQ Posture Server-Independently:** When strict PQ (`--require-pq` or workspace policy) is active, verify `commitment.wrap_posture == strict_pq_hybrid` (replacing the unsigned `all_active_envelopes_pq_hybrid` boolean currently trusted at `veil-cli/src/commands/documents.rs:2148-2156`).
5. **Fetch, Verify & Decrypt Current Manifest BEFORE Uploading Any `WorkspaceWrappedDek`:** Download `res_workspace_manifest`, verify its Pillar 5 `current_blob_sha256` & `current_revision` commitment (§3.5), and successfully AEAD-decrypt `EncryptedWorkspaceManifest` under the verified `WKEK(wk_version)` **before** issuing `POST /v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes` or `POST /v1/keys/rotate`. Any failure is terminal (`WORKSPACE_AUTHORITY_INVALID`, `WKEK_COMMITMENT_INVALID`, or `MANIFEST_ROLLBACK_DETECTED`) with zero wrapped DEK bytes transmitted.

**Server-Side Same-Epoch Manifest Share Enforcement (`POST /v1/workspaces/{workspace_id}/resources/{resource_id}/share`, `http.rs:4645-4652`):**
Whenever `share_resource_envelopes` targets a manifest resource (`is_workspace_manifest_resource_id(resource_id)`), `veil-server` MUST atomically hold the manifest row lock (`FOR SHARE`) and enforce BOTH invariants before persisting envelopes:
1. If `wkek_epoch_status == 'stale'` -> reject fail-closed with **`409 WKEK_EPOCH_STALE`** (preventing a compromised/stale `WKEK(v)` from being shared to new members or newly paired devices).
2. If `WkekEpochCommitment[wk_version].wrap_posture == 'strict_pq_hybrid'` and ANY submitted envelope uses a classical `x25519-*` wrap algorithm -> reject fail-closed with **`400 PQ_HYBRID_KEM_REQUIRED`** (preserving the `strict_pq_hybrid` invariant across same-epoch `add-member` and `#124` pairing grants even when global `VEIL_REQUIRE_PQ_HYBRID_KEM=false`).

---

### 3.3 Pillar 3: Per-Request Cryptographic Device Proof-of-Possession (DPoP)

#### 3.3.1 HTTP Headers & Canonical Signing Transcript

Every protected API request MUST attach two sensitive ASCII HTTP headers `[Proposed ADR-005]` alongside existing `Authorization: Bearer <token>` and `X-Veil-Step-Up` (`crates/veil-server/src/http.rs:76-79`):

- `X-Veil-Device-Id: <opaque_device_id>`
- `X-Veil-DPoP: v1.<ts_unix_secs>.<nonce_b64url>.<sig_b64url>`
  - `v1`: literal protocol version tag.
  - `ts_unix_secs`: base-10 UTC Unix timestamp in seconds (e.g., `1796871600`).
  - `nonce_b64url`: unpadded URL-safe Base64 encoding of 16 bytes (128 bits) from OS CSPRNG (`OsRng`).
  - `sig_b64url`: unpadded URL-safe Base64 encoding of the 64-byte Ed25519 signature produced by `DSK_d`.

*(Using a compact 4-part structured header rather than RFC 9449 JWT/JWS eliminates JSON header parsing, `alg: "none"`, `crit`, and embedded-JWK attack surface.)*

**Canonical ASCII Signing Transcript (`b"veil-v1-http-dpop\n"`):**

```text
b"veil-v1-http-dpop\n"
|| UPPERCASE(http_method)                            || b"\n"
|| canonical_path_and_sorted_query                   || b"\n"
|| device_id                                         || b"\n"
|| ts_unix_secs_ascii                                || b"\n"
|| nonce_b64url                                      || b"\n"
|| hex_lower(SHA-256(raw_access_token_utf8))         || b"\n"
|| hex_lower(SHA-256(raw_step_up_token_or_empty))    || b"\n"
|| hex_lower(SHA-256(raw_request_body_bytes))
```

- **Header Uniqueness, Path, Query & Timestamp Canonicalization Rules (Strict RFC 3986):**
  - **Duplicate Header Rejection:** Requests containing more than one `Authorization`, `X-Veil-Step-Up`, `X-Veil-Device-Id`, or `X-Veil-DPoP` header MUST be rejected fail-closed with **`401 DPOP_PROOF_INVALID`** (preventing HTTP header-smuggling ambiguity between reverse proxies, middleware, and handlers).
  - **Path:** `canonical_path_and_sorted_query` uses the exact origin-form request target path (excluding scheme/host/port to eliminate TLS-terminating reverse-proxy `Host`/`X-Forwarded-Proto` mismatch). Reject invalid `%XX` sequences or non-UTF-8 percent-decoded bytes fail-closed (`401 DPOP_PROOF_INVALID`), normalize percent-encodings to **uppercase `%XX`** hex, decode RFC 3986 unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`), keep reserved delimiters encoded, and **reject** dot segments (`/./`, `/../`) or duplicate empty slashes (`//`) fail-closed (`401 DPOP_PROOF_INVALID`).
  - **Query:** Omit `?` if the query string is empty. Otherwise split on `&` and **reject empty `&` segments** (e.g., `?&`, `&&`, or trailing `&`) fail-closed (`401 DPOP_PROOF_INVALID`). Split each non-empty segment strictly on the **first `=`** (any subsequent literal `=` belongs to the value and MUST encode as **`%3D`** in the canonicalized value); serialize key-only parameters (`?foo`) as `foo=`. Reject any invalid `%XX` sequence or non-UTF-8 percent-decoded bytes fail-closed (`401 DPOP_PROOF_INVALID`). Treat literal `+` strictly as `%2B` (never as a space; spaces MUST encode as `%20`), normalize keys and values to RFC 3986 uppercase `%XX` with unreserved characters decoded, and sort pairs lexicographically by `(percent_encoded_key, percent_encoded_value)` in UTF-8 byte order.
  - **Timestamp:** `ts_unix_secs` MUST be canonical base-10 ASCII (`0` or `[1-9][0-9]*`); leading zeros, leading `+`, whitespace, or non-digits MUST be rejected fail-closed (`401 DPOP_PROOF_INVALID`).
  - For bodiless requests (`GET`, `DELETE`, empty `POST`), `SHA-256(b"") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
  - **Token Byte Hashing:** `raw_access_token_utf8` is the exact UTF-8/ASCII bytes of the Bearer token after stripping the `Bearer ` scheme prefix and trimming leading/trailing HTTP OWS (`' '`, `'\t'`) (or `b""` on `public_routes` such as `POST /v1/auth/refresh` where `Authorization` is absent). When `X-Veil-Step-Up` is absent, `raw_step_up_token_or_empty` is `b""`; when present, its exact OWS-trimmed token bytes are hashed, cryptographically binding the DPoP proof to **both** the Bearer session token and the TOTP step-up assertion.

#### 3.3.2 Replay Resistance, Clock-Skew Tolerance & Multi-Replica `DpopNonceStore`

- **Clock Skew:** Server enforces `abs(server_now_secs - ts_unix_secs) <= max_skew_secs`, configured via `VEIL_DPOP_MAX_SKEW_SECS` (default **`60`**, clamped to `15..=300`). `GET /v1/auth/me` already returns `server_time_utc` (`crates/veil-server/src/http.rs:1431, 1956`); clients compute `clock_offset_secs = server_time_utc - local_utc` on login/refresh (and on `401 DPOP_CLOCK_SKEW_EXCEEDED`, which includes `Date` / `server_time_utc` in the error DTO) so devices with drifted clocks recover automatically without weakening the ±60s window.
- **Strict Verification-Before-Insertion Ordering (Anti-Exhaustion DoS):** Across **EVERY** DPoP and self-PoP endpoint (`require_device_pop` AND `POST /v1/devices/enroll`), `veil-server` MUST execute **`Ed25519VerifyingKey::verify_strict` strictly BEFORE inserting `(device_id, nonce_hash)` into `DpopNonceStore`**:
  1. Reject duplicate auth/DPoP headers & parse/canonicalize path, query, and timestamp (`401 DPOP_PROOF_INVALID`),
  2. Verify `abs(server_now_secs - ts_unix_secs) <= max_skew_secs` (`401 DPOP_CLOCK_SKEW_EXCEEDED`),
  3. Validate device ownership/status and resolve `public_key_ed25519` (or submitted `device_signing_pk` on `POST /v1/devices/enroll`),
  4. Verify signature with `Ed25519VerifyingKey::verify_strict` (`401 DPOP_PROOF_INVALID`),
  5. **ONLY AFTER `verify_strict` succeeds**, insert `(device_id, nonce_hash)` into `DpopNonceStore` (`401 DPOP_REPLAY_DETECTED` on conflict).
  This prevents an attacker without `DSK_d` from filling `dpop_seen_nonces` with forged-signature junk.
- **Multi-Replica Replay Cache (`DpopNonceStore` trait — `InMemoryDpopNonceStore` + `PostgresDpopNonceStore`):**
  - Stores `(device_id, nonce_hash = SHA-256(nonce_bytes), expires_at = ts + 2 * max_skew_secs)` (default `120s` TTL) in `dpop_seen_nonces` (migration `0010`).
  - Atomic single-use check via `INSERT INTO dpop_seen_nonces (...) VALUES (...) ON CONFLICT (device_id, nonce_hash) DO NOTHING` (matching `PostgresExchangeSessionStore` multi-replica semantics in `store.rs:8078`). Zero rows affected -> fail-closed `401 DPOP_REPLAY_DETECTED`.
  - Expired entries are purged periodically (and opportunistically on write) with bounded memory cap in `InMemoryDpopNonceStore` (`SaturationPolicy::FailClosed` if an attacker attempts nonce-table exhaustion).

#### 3.3.3 Axum Middleware Ordering, Session-Device Binding & Policy Fixes (`veil-server/src/http.rs`)

Exact middleware execution order (outermost -> innermost) in `crates/veil-server/src/http.rs`:

```text
Request
  ─► 1. TraceLayer + security_headers_middleware + ObservedClientIp (existing)
  ─► 2. require_session (http.rs:1716)              ─► injects SessionClaims
  ─► 3. require_admin (http.rs:1728, admin routes)  ─► verifies AccountRole::Admin
  ─► 4. require_totp_step_up (http.rs:1744)         ─► injects StepUpClaims
  ─► 5. require_device_pop [Proposed ADR-005]       ─► verify_strict ─► DpopNonceStore ─► VerifiedDevicePop
  ─► 6. Route Handler                               ─► passes Some(&pop.device) to ABAC policy
```

**Route Coverage, Auth Mutation Routes & Scoped Bootstrap / Recovery Exceptions:**
- `require_device_pop` MUST wrap ALL existing `sensitive_user_routes` (`http.rs:1584-1626`), `sensitive_workspace_role_routes` (`http.rs:1630-1650`), `admin_routes` (`http.rs:1541-1578`), and `sensitive_policy_routes` (`http.rs:1653-1675`), **plus all new ADR-005 mutation and admin routes** (`POST /v1/identity/root`, `POST /v1/identity/roster`, `POST /v1/identity/root/reset`, `POST /v1/workspaces/{workspace_id}/authority`, `POST /v1/workspaces/{workspace_id}/resources/{resource_id}/commitment`, and `GET /v1/admin/audit-log/checkpoint` — full routing & RBAC matrix in §3.6), **with exactly two tightly scoped bootstrap/recovery rules**:
  1. **`POST /v1/devices/enroll` (`http.rs:1614, 2314-2414`) — Inline Self-PoP:** A brand-new device does not yet have an active `device_public_keys` row. Instead, the handler verifies an inline **`device_self_pop_sig_b64`** over the exact length-prefixed canonical binary transcript below (proving possession of `DSK_d` bound to both the trimmed Bearer access token and trimmed `X-Veil-Step-Up` token before persisting the device row as `active` on an unbootstrapped account or `pending_approval` once `account_root_identities` exists):
     ```text
     device_self_pop_sig_b64 Canonical Transcript (POST /v1/devices/enroll):
       domain              = b"veil-v1-device-self-pop\0"   (24 bytes)
       format_ver          = u16 BE (1)
       user_id             = u64_be(len) || utf8(user_id)
       device_id           = u64_be(len) || utf8(device_id)
       kem_alg             = u8 (1 = X25519, 2 = X25519MlKem768)
       pk_x25519           = [u8; 32]
       pk_mlkem768         = u64_be(len) || bytes (0B iff X25519; 1,184B iff X25519MlKem768)
       device_signing_pk   = [u8; 32] (DPK_d, Ed25519)
       access_token_sha256 = sha256_raw(raw_access_token_utf8) (32B)
       step_up_sha256      = sha256_raw(raw_step_up_token_utf8) (32B)
       ts_unix_secs        = i64 BE
       nonce               = [u8; 16]
     ```
     The server MUST enforce duplicate-header rejection, `abs(server_now - ts_unix_secs) <= max_skew_secs`, **`Ed25519VerifyingKey::verify_strict` strictly BEFORE** single-use replay insertion of `(device_id, SHA-256(nonce))` into `DpopNonceStore`.
  2. **`POST /v1/identity/roster` (`[Proposed ADR-005]`) — Scoped `pending_approval` Recovery Activation:** On ALL other routes, a device with `status == 'pending_approval'` MUST be rejected with `403 DPOP_DEVICE_REVOKED`. On `POST /v1/identity/roster` ONLY, `require_device_pop` MAY verify `X-Veil-Device-Id` + `X-Veil-DPoP` against a `pending_approval` device's registered `public_key_ed25519` (strictly **without** binding `sessions.device_id` before activation commits) **iff** the handler verifies inside the atomic roster transaction that the `RSK_u`-signed `DeviceRosterStatement[current_root_generation, current_roster_seq + 1]` activates that exact `pending_approval` device **AND** either:
     - **(a)** the account currently has **zero `active` devices** (unblocking post-`POST /v1/identity/root/reset` first-device activation and post-admin-revocation recovery), **OR**
     - **(b)** the statement simultaneously revokes **all** currently `active` devices (unblocking offline Recovery Key single-device-loss recovery, §3.1.5).
     If neither (a) nor (b) holds (e.g., an unapproved device trying to self-approve while another active device remains active), the handler MUST fail closed with **`403 DPOP_DEVICE_REVOKED`**. Only once activation commits in that transaction does the server bind `sessions.device_id` to the newly `active` device.
- **Auth Mutation Routes (`http.rs:1483, 1493`):**
  - `POST /v1/auth/rotate-credentials` (`http.rs:1493`, in `session_routes`): MUST require valid `X-Veil-DPoP` whenever `sessions.device_id IS NOT NULL` OR the account has at least one active Keystore v3 device (`public_key_ed25519 IS NOT NULL`), preventing a stolen Bearer token from rotating account credentials without physical device possession.
  - `POST /v1/auth/refresh` (`http.rs:1483`, in `public_routes`): MUST require valid `X-Veil-DPoP` whenever the referenced session row has `sessions.device_id IS NOT NULL` (blocking stolen refresh-token replay or rotation DoS against DPoP-bound sessions while preserving Phase 1/2 compatibility for legacy unbound sessions). Because `POST /v1/auth/refresh` is on `public_routes` with no `Authorization: Bearer` header, both client and server MUST hash `raw_access_token_utf8 = b""` (`SHA-256(b"")`) in the §3.3.1 DPoP transcript (the refresh token is already cryptographically bound via `SHA-256(raw_request_body_bytes)`).
- **Phase 2 DPoP One-Way Ratchet (Anti-Stripping Downgrade):** Even while `VEIL_REQUIRE_DEVICE_POP=false` during Phase 1/2 rolling upgrades (§4.2), omitting `X-Veil-DPoP` MUST fail closed with **`401 DPOP_PROOF_MISSING`** whenever **ANY** of the following holds:
  1. `sessions.device_id IS NOT NULL`, **OR**
  2. the referenced device row has `public_key_ed25519 IS NOT NULL`, **OR**
  3. **account-wide:** the account has `>= 1` `active` device AND **all** `active` devices on the account have `public_key_ed25519 IS NOT NULL` (closing the unbound-session stripping gap on sensitive routes that carry no body/query `device_id`, such as workspace role routes).
  An attacker holding a stolen Bearer+TOTP token from a Keystore v3 account/device can NEVER strip `X-Veil-DPoP` to downgrade back to legacy unproved mode.
- **Body Reading & Reconstruction:** `require_device_pop` reads the request body via `axum::body::to_bytes(body, route_body_limit)`, computes `SHA-256(bytes)`, validates the signature (strictly before nonce insertion), and reconstructs `Request::from_parts(parts, Body::from(bytes))` for downstream JSON extractors.
- **Session-Device Binding (`sessions.device_id`):**
  - Migration `0010` adds nullable `device_id TEXT REFERENCES device_public_keys (device_id) ON DELETE SET NULL` to `sessions` (nullable during initial login before first device enrollment and for rolling legacy clients).
  - Once a session presents a verified `X-Veil-Device-Id` for an `active` device (or enrolls/activates one), the server atomically binds `sessions.device_id = pop.device.device_id` inside a transaction that strictly obeys the §3.4.1 Level 4 -> Level 5 lock hierarchy: it MUST lock `device_public_keys(device_id) FOR SHARE` (verifying `status = 'active'`) **before** executing `UPDATE sessions SET device_id = $2 WHERE session_id = $1 AND device_id IS NULL AND revoked_at IS NULL` (eliminating both PostgreSQL FK `FOR KEY SHARE` vs. `FOR UPDATE` `40P01` deadlocks with concurrent device/account/root revocations and bind-to-revoked-device TOCTOU). Any subsequent request on that session presenting a *different* `device_id` MUST be rejected with **`403 DPOP_SESSION_DEVICE_MISMATCH`**.
  - When a device is revoked (`revoke_device_key` / `revoke_all_user_keys`), the server atomically revokes ALL `sessions` where `device_id = $1` (setting `revoked_at = $now`) AND their `step_up_assertions`, immediately terminating stolen sessions bound to that device (`csf_2adbb951...`).
- **Closing `csf_faffaeb15245ec363fc29182` (`verify_caller_active_device` & ALL THREE `device = None` ABAC Sites):**
  - `verify_caller_active_device` (`http.rs:3384-3471`) MUST cross-check that any body/query `device_id` matches `VerifiedDevicePop.device.device_id` (`403 DPOP_DEVICE_MISMATCH` on mismatch) and return `pop.device` rather than trusting an unproved `device_id` string.
  - **ALL THREE `device = None` ABAC policy evaluation sites in `crates/veil-server/src/http.rs` MUST be updated to pass `Some(&pop.device)`:**
    1. `authorize_workspace_role_manager` (`http.rs:2592-2656`, line **`2612`** — `PolicyAction::WorkspaceManage`),
    2. `execute_role_revocation` workspace/resource revocation check (`http.rs:2917-2928`, line **`2922`** — `PolicyAction::KeyRevoke`), and
    3. `execute_role_revocation` per-affected-resource cascade revocation loop (`http.rs:2967-2981`, line **`2972`** — `PolicyAction::KeyRevoke`).
    Passing `Some(&pop.device)` at all three sites ensures ABAC `trust_posture` and `hardware_isolation_posture` rules evaluate the cryptographically proved caller device across every workspace role mutation, key revocation, and cascade revocation.

| HTTP Status | Error Code (`[Proposed ADR-005]`) | Trigger Condition |
|---|---|---|
| `401 Unauthorized` | `DPOP_PROOF_MISSING` | `X-Veil-Device-Id` or `X-Veil-DPoP` absent when `VEIL_REQUIRE_DEVICE_POP=true`, OR under the Phase 2 one-way ratchet (`sessions.device_id IS NOT NULL`, referenced device has `public_key_ed25519 IS NOT NULL`, or all `>= 1` active devices on the account have `public_key_ed25519 IS NOT NULL`) |
| `401 Unauthorized` | `DPOP_PROOF_INVALID` | Duplicate auth/DPoP headers, malformed header, invalid `%XX`/non-UTF-8/empty `&` query segment, non-canonical path/timestamp, missing `public_key_ed25519`, or failed `Ed25519::verify_strict` |
| `401 Unauthorized` | `DPOP_CLOCK_SKEW_EXCEEDED` | `abs(server_now - ts) > max_skew_secs` (response includes `server_time_utc`) |
| `401 Unauthorized` | `DPOP_REPLAY_DETECTED` | `(device_id, nonce_hash)` already present in `dpop_seen_nonces` (checked strictly after `verify_strict`) |
| `403 Forbidden` | `DPOP_DEVICE_REVOKED` | Device status is `'revoked'`, owned by another user, or `'pending_approval'` outside the scoped `POST /v1/identity/roster` recovery-activation rule |
| `403 Forbidden` | `DPOP_DEVICE_MISMATCH` | Body/query `device_id` differs from DPoP-verified `X-Veil-Device-Id` |
| `403 Forbidden` | `DPOP_SESSION_DEVICE_MISMATCH` | Session is already bound to a different `sessions.device_id` |

#### 3.3.4 Unified Client Transport (`VeilApiClient`) & Desktop RAM Vault Ergonomics

- **Fixing `VeilApiClient` Transport Bypasses (`crates/veil-cli/src/client.rs`):** Currently, `list_workspace_roles` (`client.rs:1175-1206`) and `get_user_device_public_keys_page` (`client.rs:1538-1582`) construct `self.http.request(Method::GET, ...)` directly, bypassing `send_empty` (`1616`) and `send_json` (`1642`). Story 1 MUST consolidate ALL authenticated methods in `VeilApiClient` onto a single private `send_authenticated(method, path, query_pairs, access_token, step_up_token, dpop_signer, body_bytes)` pipeline that canonicalizes query pairs per §3.3.1, computes `SHA-256(body)`, signs via `DpopSigner`, and marks `Authorization`, `X-Veil-Step-Up`, and `X-Veil-DPoP` with `HeaderValue::set_sensitive(true)`.
- **`veil-desktop` Zero-Extra-Prompt RAM Vault (`crates/veil-desktop/src/state.rs`):** `SessionSlot::Authenticated` (`state.rs:1453`) already caches `unlocked_vault: Option<(DeviceId, SharedSecretHandle<UnlockedDeviceKeypair>)>` inside `session_registry: PurgeRegistry` (`MemoryLockPolicy::Required`). With Keystore v3, `UnlockedDeviceKeypair` holds the 32B Ed25519 DPoP seed inside its single 128-byte swap-pinned `SecretBuffer` (1 OS page steady-state, §3.1.2) and signs inside `with_lock(...)` without copying raw key bytes out of locked memory.
  - Once unlocked, all subsequent desktop calls sign DPoP transparently with **zero extra passphrase prompts**.
  - If `unlocked_vault` is `None`, Rust returns `DesktopError::VaultLocked`, which `JitAuthCoordinator.runWithJitAuth` (`crates/veil-desktop/ui/src/jitAuth.ts:551-608`) already catches to display `"Unlock Veil"` and retry automatically.
  - On `lock_session()`, `logout()`, window close, or app exit (`state.rs:3091-3271, 4574-4608`), `session_registry` purges the DPoP seed deterministically alongside the KEM keys and Bearer tokens.
- **`veil-cli` Integration:** Commands already unlocking the local device keystore via `unlock_device_keypair()` (`crates/veil-cli/src/commands/mod.rs:275-295`) pass the handle as `DpopSigner`. `veil device revoke` (`crates/veil-cli/src/commands/device.rs:384-435`) is updated to unlock the caller's active device keypair so revocation itself carries cryptographic DPoP proof (for single-device loss without an active `DSK_d`, see the offline Recovery Key and GlobalAdmin revocation paths in §3.1.5 item 4).

---

### 3.4 Pillar 4: Mandatory Stale-WKEK Epoch Enforcement on Device Revocation & Desktop UX

#### 3.4.1 Atomic Server State Machine (`store.rs` Postgres & InMemory Parity)

Every workspace's active manifest resource (`res_workspace_manifest` / `__workspace_manifest__` in `opaque_resources`) tracks a two-state WKEK epoch status `[Proposed ADR-005]`:

```text
                    revoke_device_key / revoke_all_user_keys /
                    execute_role_revocation (workspace-level) /
                    revoke_resource_envelopes (manifest)
  ┌────────┐  ──────────────────────────────────────────────────►  ┌─────────┐
  │ active │                                                       │  stale  │
  └────────┘  ◄──────────────────────────────────────────────────  └─────────┘
                    rotate_resource_keys (manifest, wk_version+1)
                    + atomic 100% active-roster & strict-PQ check
                    + verified WkekEpochCommitment (once enabled)
```

**Exact Atomic State Transitions (Both `PostgresKeyVaultStore` and `InMemoryKeyVaultStore`):**

1. **`revoke_device_key(device_id, now)` (`store.rs:6702-6769`, `3917-3952`) — Deadlock-Free & TOCTOU-Safe Fixed-Point Retry Loop:**
   - Pre-loop non-locking discovery: read immutable `device_public_keys.user_id` for `device_id` (if absent, return `None`) and initialize `locked_ws_ids: BTreeSet<WorkspaceId>` with all distinct `workspace_id`s where `device_id` has ANY row in `wrapped_key_envelopes` for `resource_id IN ('res_workspace_manifest', '__workspace_manifest__')` at `key_version == opaque_resources.current_key_version` (regardless of whether the envelope was previously revoked in the same epoch — the device may already have cached `WKEK(v)`!).
   - Inside a bounded fixed-point retry transaction loop:
     1. Lock all `opaque_resources` manifest rows for `locked_ws_ids` `FOR UPDATE` in strictly sorted **`workspace_id ASC`** order (Level 2).
     2. Acquire **`SELECT 1 FROM accounts WHERE user_id = $1 FOR SHARE`** (Level 3b — strictly **before** Level 4 `device_public_keys`, matching `register_device_key`'s `accounts FOR NO KEY UPDATE -> device_public_keys` lock order at `store.rs:6456` and serializing against `rotate_password_hash` / `set_account_status` before touching `sessions`).
     3. Lock `device_public_keys` (`WHERE device_id = $1`) `FOR UPDATE` (Level 4), set `status = 'revoked'`, `revoked_at = $now`.
     4. Revoke all active `sessions` (`WHERE device_id = $1 AND revoked_at IS NULL`) and then their `step_up_assertions` (Level 5).
     5. Revoke all active `wrapped_key_envelopes` where `recipient_device_id = $1` (Level 5), returning affected `(workspace_id, resource_id)` rows.
     6. **TOCTOU Fixed-Point Check (Closes `READ COMMITTED` Lost-Stale Race):** After locking `device_public_keys FOR UPDATE` and setting `status = 'revoked'` (so no further concurrent `pg_verify_active_device_tx` can succeed for `device_id`), re-query `wrapped_key_envelopes` (and inspect Step 5 `RETURNING`) for any distinct manifest `workspace_id` at `current_key_version` that is **NOT** in `locked_ws_ids`. If any newly committed `workspace_id` appeared between discovery and locking `device_public_keys`, **roll back**, union those `workspace_id`s into `locked_ws_ids`, and retry from Step 1 (locking the sorted union at Level 2 before Level 3b/Level 4). Convergence is guaranteed in bounded iterations with zero deadlocks and zero missed stale-WKEK transitions.
     7. Update every locked affected manifest row: `wkek_epoch_status = 'stale'`, `wkek_stale_reason = COALESCE(wkek_stale_reason, 'DEVICE_REVOKED')`, `wkek_stale_since = COALESCE(wkek_stale_since, $now)`.
     8. Commit, return `affected_stale_workspace_ids: Vec<WorkspaceId>` in `DeviceRevocationResult`, and emit an audit event recording the affected workspace IDs.
2. **`revoke_all_user_keys(user_id, now)` (`store.rs:7597-7638`, `4524-4550`, called by `admin_revoke_account_handler`):**
   - Executes the identical TOCTOU-safe fixed-point retry loop across all devices of `user_id`, acquiring `SELECT 1 FROM accounts WHERE user_id = $1 FOR SHARE` (Level 3b — preventing concurrent `register_device_key` phantom enrollments from slipping past full-account revocation!), then locking `device_public_keys` via explicit `SELECT device_id FROM device_public_keys WHERE user_id = $1 ORDER BY device_id ASC FOR UPDATE` (Level 4), revoking devices, `sessions` -> `step_up_assertions`, and envelopes (Level 5), and marking every affected workspace manifest row `wkek_epoch_status = 'stale'` (`wkek_stale_reason = 'ACCOUNT_REVOKED'`).
3. **`execute_role_revocation` (`http.rs:2858-3047` + `store.rs:5680-5872`):**
   - When a workspace-level role (`resource_id = ''`) is revoked, atomically mark that workspace's manifest row `wkek_epoch_status = 'stale'` (`wkek_stale_reason = 'MEMBER_ROLE_REVOKED'`) inside the workspace-locked transaction (on Postgres, sharing `PgPool` with `revoke_role_assignment_atomic`; on InMemory, invoking `KeyVaultStore::mark_workspace_wkek_stale` under the workspace revocation flow).
4. **`revoke_resource_envelopes` on Manifest Resources (`POST /v1/workspaces/{workspace_id}/resources/{resource_id}/revoke`, `http.rs:5027`, `store.rs:7488-7570`):**
   - Whenever `revoke_resource_envelopes` targets a workspace manifest resource (`is_workspace_manifest_resource_id(resource_id)`) and revokes `>= 1` active envelope, it MUST acquire the manifest row `FOR UPDATE` (Level 2) **before** updating `wrapped_key_envelopes` (Level 5) and atomically mark `wkek_epoch_status = 'stale'`, `wkek_stale_reason = COALESCE(wkek_stale_reason, 'ENVELOPE_REVOKED')`, `wkek_stale_since = COALESCE(wkek_stale_since, $now)`.
5. **Deadlock-Free Global Lock Hierarchy (Mandatory Across ALL `veil-server` Transactions):**
   To eliminate ALL AB-BA deadlocks (`40P01`) across concurrent `revoke_device_key`, `revoke_all_user_keys`, `POST /v1/identity/root/reset`, `register_device_key` (`store.rs:6456-6505`), `rotate_password_hash` (`store.rs:1700-1855`), `set_account_status` (`store.rs:1874-1925`), `sessions.device_id` binding (§3.3.3), `execute_role_revocation`, `revoke_resource_envelopes`, `rotate_resource_keys` (both manifest and non-manifest!), `store_wrapped_envelopes_batch`, `create_resource_with_envelopes`, and `create_resource_with_workspace_wrapped_dek`, EVERY transaction acquiring more than one lock MUST strictly observe this total order:
   1. **Level 1:** `pg_advisory_xact_lock(workspace_role_lock_key(workspace_id))` (ordered `workspace_id ASC` if multiple)
   2. **Level 2:** `opaque_resources` manifest row (`FOR UPDATE` / `FOR SHARE`, ordered `workspace_id ASC`)
   3. **Level 3:** `opaque_resources` non-manifest document row (`FOR UPDATE`, if applicable)
   4. **Level 3b (`accounts` Serialization Gate):** `SELECT 1 FROM accounts WHERE user_id = $1 FOR SHARE` (required in **`revoke_device_key`, `revoke_all_user_keys`, and `POST /v1/identity/root/reset`** strictly after Level 2/3 and **before** Level 4 `device_public_keys`). Placing `accounts` at Level 3b aligns strictly with existing `register_device_key` (`store.rs:6456`, `[3b -> 4]`, eliminating both `40P01` AB-BA deadlocks on `ON CONFLICT (device_id)` and phantom-enrollment races during `revoke_all_user_keys`/`root/reset`) AND existing `rotate_password_hash` (`store.rs:1700`, `[3b -> 5]`) / `set_account_status` (`store.rs:1874`, `[3b -> 5]`) (none of which touch Levels 1–3), eliminating all `40P01` deadlocks across `device_public_keys`, `sessions`, and `step_up_assertions`.
   5. **Level 4:** `device_public_keys` (`FOR UPDATE` / `FOR SHARE`, strictly sorted **`device_id ASC`**)
   6. **Level 5:** `wrapped_key_envelopes`, `sessions`, and `step_up_assertions` (`UPDATE` / `INSERT` / `DELETE` — strictly **AFTER** Level 3b and Level 4, with `sessions` always updated before `step_up_assertions`! In particular, `sessions.device_id` binding (§3.3.3) acquires `[4 -> 5]` without locking `accounts`: it locks `device_public_keys(device_id) FOR SHARE` verifying `status = 'active'` **before** executing `UPDATE sessions SET device_id = $2 WHERE session_id = $1 AND device_id IS NULL AND revoked_at IS NULL`, preventing PostgreSQL's implicit FK `FOR KEY SHARE` trigger on `device_public_keys` from conflicting with `FOR UPDATE` in `revoke_device_key` / `revoke_all_user_keys` / `POST /v1/identity/root/reset` and eliminating bind-to-revoked-device TOCTOU.)
   - **Mandatory `store.rs` Refactoring for Lock-Order Compliance:**
     - `rotate_resource_keys` (`store.rs:7023-7093`, **both manifest and non-manifest paths**) currently executes `UPDATE wrapped_key_envelopes` (`store.rs:7059`) *before* calling `pg_verify_active_device_tx` (`store.rs:7085` -> `6218`, acquiring `device_public_keys FOR SHARE` in unsorted order), creating a proven `ENVELOPE_ROWS <-> DEVICE_KEY_ROW` AB-BA deadlock with `revoke_device_key`. Story 2 MUST refactor `rotate_resource_keys` to sort `new_envelopes` by `recipient_device_id ASC` and run `pg_verify_active_device_tx` (Level 4) **strictly BEFORE** `UPDATE wrapped_key_envelopes` (Level 5).
     - `revoke_all_user_keys` (`store.rs:7608`), `store_wrapped_envelopes_batch` (`store.rs:7433-7480`), and `create_resource_with_envelopes` (`store.rs:7355-7389`) MUST likewise sort target `device_id`s ascending (`device_id ASC`) and acquire Level 3b (`accounts FOR SHARE`, in `revoke_all_user_keys`) -> Level 4 (`device_public_keys`) before mutating Level 5 (`wrapped_key_envelopes` / `sessions`).

#### 3.4.2 Fail-Closed Team-Pool Gating & Atomic Roster-Complete Rotation

- **Team-Pool Write & Manifest Share Gating (`create_resource_with_workspace_wrapped_dek` at `store.rs:7668, 4560`, `rotate_resource_workspace_wrapped_dek` at `store.rs:7760, 4647`, and manifest `share_resource_envelopes` at `http.rs:4645-4652`):**
  - Inside `pg_lock_workspace_manifest_wk_version_tx` (`store.rs:6306`, holding `FOR SHARE` on the manifest row) and manifest `share_resource_envelopes` (`POST /v1/workspaces/{workspace_id}/resources/{resource_id}/share`), check `wkek_epoch_status`.
  - When `VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION=true` (**default `true`** — zero wire break!) and `wkek_epoch_status == 'stale'`, **FAIL CLOSED** with HTTP **`409 Conflict`**, error code **`WKEK_EPOCH_STALE`** (preventing both new team-pool document DEK wraps and sharing a compromised/stale `WKEK(v)` to additional devices or members).
  - **Preserved Read Path:** Existing document/manifest reads (`GET /v1/keys/envelopes/{resource_id}` and `POST /v1/keys/envelopes/retrieve`) MUST remain permitted for still-authorized active devices while `stale`, because (a) authorized members still need read access to existing documents and (b) Owners/Admins MUST unwrap `WKEK(v)` to append `WrappedWorkspaceKeyLink(v+1 -> v)` into `WorkspaceManifest.key_chain` during `rotate-wkek`.
  - `KeyEnvelopeAccessResponse` (`http.rs:1446`) adds `wkek_epoch_status` (`"active" | "stale"`), `wkek_stale_reason: Option<String>`, and `wkek_stale_since: Option<DateTime<Utc>>` so clients detect stale epochs immediately on mount/open.
- **Atomic Roster-Complete & Strict-PQ Rotation (`rotate_resource_keys` at `store.rs:6985-7124, 4073-4192`, closing `csf_a2125475dc11bf5c64ee5655`):**
  - Replaces the current non-transactional HTTP pre-check `verify_manifest_recipients_are_workspace_members` (`http.rs:4305-4331, 4917-4920`) with atomic validation **inside** the `rotate_resource_keys` DB transaction (strictly obeying Level 1 `workspace_role_lock_key` -> Level 2 manifest `FOR UPDATE` -> Level 4 sorted `device_public_keys FOR SHARE` -> Level 5 `wrapped_key_envelopes`):
    1. Query all active workspace-level members (`workspace_roles WHERE workspace_id = $1 AND resource_id = '' AND revoked_at IS NULL` joined with `accounts.status = 'active'`) and their active devices (`device_public_keys WHERE status = 'active'`).
    2. If ANY submitted envelope targets a user/device not in this active member set -> reject with **`409 RECIPIENT_NOT_IN_WORKSPACE`**.
    3. If `require_pq_hybrid_kem == true` (or request specifies `require_pq: true`) and ANY active member holds an active classical-only `x25519` device -> reject with **`409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`** (listing opaque `user_id`/`device_id`s so admins know which device must upgrade or be revoked).
    4. Verify the submitted `new_envelopes` recipient device set covers **100%** of the eligible active devices across all active workspace members -> any omitted active device rejects fail-closed with **`409 ROTATION_ROSTER_INCOMPLETE`**.
    5. When Pillar 2 is enabled, verify the attached `WkekEpochCommitment` matches `new_key_version`, `prev_commitment_hash`, and `recipient_devices_hash`.
    6. Advance `current_key_version = current_ver + 1` (preserving PR `#179`'s checked `+1` invariant), reset `wkek_epoch_status = 'active'`, and clear `wkek_stale_reason = NULL`, `wkek_stale_since = NULL`.

#### 3.4.3 Jargon-Free `veil-desktop` UX & `veil-cli` Commands

All Desktop UI changes MUST strictly preserve the frozen Tauri CSP (`crates/veil-desktop/tauri.conf.json`, `crates/veil-desktop/capabilities/desktop-core.json`, `crates/veil-desktop/src/security.rs` — **zero `innerHTML`**, zero inline styles, DOM built exclusively with `document.createElement` + `textContent`):

1. **4 New Typed Tauri IPC Commands (`[Proposed ADR-005]`, `crates/veil-desktop/src/lib.rs`, `ipc.rs`, `state.rs`):**
   Each command MUST enforce `expected_session_id`, `PurgeRegistry`, and `MemoryLockPolicy::Required`:
   - `rotate_workspace_wkek(RotateWorkspaceWkekRequest { workspace_id, require_pq, expected_session_id }) -> RotateWorkspaceWkekResponseDto`
   - `list_account_devices() -> AccountDevicesDto` (non-secret fields only: `device_id`, `label`, `algorithm`, `status`, `roster_verified`, `is_current_device`, `enrolled_at`)
   - `revoke_account_device(RevokeAccountDeviceRequest { device_id, expected_session_id }) -> RevokeAccountDeviceResponseDto` (returns `affected_stale_workspace_ids`)
   - `approve_paired_device(ApprovePairedDeviceRequest { device_id, expected_sas_digest, workspace_ids_to_grant, expected_session_id }) -> ApprovePairedDeviceResponseDto` (Epic `#124` + Pillar 1 hook)
   - Also extend `WorkspaceEntriesDto` (`ipc.rs:415-431`) and `WorkspaceTreeDto` (`workspace_browser.rs`) with `wk_version: u32`, `wkek_stale: bool`, `wkek_stale_reason: Option<String>`, and `caller_can_rotate_wkek: bool`.
2. **Workspace Hub Alert Banner (`crates/veil-desktop/ui/src/workspaceHubModel.ts:90-125, 864-1030`):**
   - Add `HubAlertBanner` ID `"workspace_keys_stale"` (`severity: "warning"`):
     - **Owner / Admin (`caller_can_rotate_wkek === true`):** *"A device or team member was recently removed. Refresh workspace encryption keys to resume new uploads and shared edits."* + **`Refresh Workspace Keys`** action button.
     - **Editor / Viewer (`caller_can_rotate_wkek === false`):** *"New uploads and shared edits are paused while a workspace admin refreshes encryption keys after a recent security change. You can still view existing files."*
3. **Guided `"Refresh Workspace Keys"` Modal (in `#veil-modal-host`):**
   - Plain-language explanation (*"Refreshing keys for ‘{Workspace Name}’ secures future uploads against recently removed devices. Existing documents stay readable for current team members without re-uploading."*), pre-flight summary (*Team members included*, *Protection level* badge, *Two-factor code required*), executed via existing `JitAuthCoordinator.runWithJitAuth({ requiresVault: true, requiresStepUp: true })` (`ui/src/jitAuth.ts:551-608`).
4. **Interactive `Settings -> Devices` Tab (`crates/veil-desktop/ui/src/main.ts:2616-2664`):**
   - Upgrades the current read-only summary into a device list with `Post-Quantum Protected` / `Legacy` badges, `Verified` roster badge, **`Remove Device`** button with confirmation showing which shared workspaces will pause uploads, and a one-click post-revocation **`Refresh Affected Workspaces`** action.
5. **Friendly Error Formatting (`ui/src/ipc.ts:728-754`, `ui/src/shareModal.ts:130-216`, `ui/src/editorSaveControls.ts:326`):**
   - `WKEK_EPOCH_STALE` -> *"Uploads and shared edits are paused in this workspace until a workspace admin refreshes encryption keys."* (plus inline **`Refresh Workspace Keys`** CTA for Owners/Admins).
   - `ROTATION_ROSTER_INCOMPLETE` / `CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION` -> *"One or more team members have an outdated Veil app or changed device list. Update or remove legacy devices and try refreshing keys again."*
   - `WORKSPACE_AUTHORITY_INVALID` / `WKEK_COMMITMENT_INVALID` -> *"Veil could not verify this workspace's encryption authority. Uploads are blocked to protect your data. Contact your workspace owner."*
   - `IDENTITY_KEY_MISMATCH` / `DEVICE_ROSTER_UNVERIFIED` / `DEVICE_ROSTER_ROLLBACK` -> *"A device's security identity changed unexpectedly and could not be verified. Check Settings -> Devices before continuing."*
   - `BLOB_ROLLBACK_DETECTED` / `MANIFEST_ROLLBACK_DETECTED` -> *"Cloud storage returned an older or unexpected version of this encrypted file. Veil blocked opening it to prevent rollback."*
   - `DPOP_PROOF_INVALID` / `DPOP_CLOCK_SKEW_EXCEEDED` / `DPOP_REPLAY_DETECTED` -> *"This device's security signature could not be verified. Check your system clock and try again."*
6. **`veil-cli` Additions (`crates/veil-cli/src/lib.rs`, `commands/`):**
   - `veil identity init | show | pin --user-id <UID> --root-fingerprint <HEX>`
   - `veil device pair-init` / `veil device pair-approve --device-id <ID> --sas <CODE>`
   - `veil device revoke --device-id <ID>` prints `affected_stale_workspace_ids` with copy-pasteable `veil workspace rotate-wkek --workspace-id <WS>` commands.
   - `veil workspace status --workspace-id <WS>` prints `wk_version`, `wkek_epoch_status`, verified `authority_seq`, and `current_revision` (manifest revision).

---

### 3.5 Pillar 5: Blind-Storage Freshness Commitments & External Audit-Log Anchoring

#### 3.5.1 Server-Pinned Monotonic Commitments & Signed `CapabilityClaims`

To defeat a malicious blind storage provider replaying an older authentic ciphertext within the same key epoch — AND to block same-epoch document rollback or read-only `Viewer` commitment forgery even under server+storage collusion (`csf_66329306...`, `csf_c77a1209...`, `csf_44cf4d12...`) — `veil-server` extends `opaque_resources` (and `OpaqueResourceRecord` at `crates/veil-server/src/keys.rs:412`) with `[Proposed ADR-005]`:

- `current_blob_sha256 BYTEA` (`32B`, SHA-256 of the exact `VBLB` or `VWSM` wire ciphertext stored at `<workspace_id>/<current_blob_id>`).
- **`prev_blob_sha256 BYTEA`** (`32B`, SHA-256 of the immediately preceding committed ciphertext — `[0u8; 32]` on initial create at `revision == 1` or on one-time Phase 2 legacy backfill when prior `current_blob_sha256 IS NULL`; otherwise the prior row's `current_blob_sha256` — persisted atomically on `opaque_resources` so `KeyEnvelopeAccessResponse` can always populate `prev_blob_sha256_hex` and readers can verify `BlobFreshnessCommitment` at any `current_revision >= 2`).
- **`current_revision BIGINT NOT NULL DEFAULT 1 CHECK (current_revision >= 1)`:** Unified strictly monotonic revision counter for **BOTH** workspace manifests (`res_workspace_manifest` / `__workspace_manifest__`, where `current_revision` MUST equal decrypted `WorkspaceManifest.revision` once committed) **AND** non-manifest documents (incremented `+1` on every same-key save and every key rotation, enabling local per-document high-water pinning).
- **Role- & Roster-Anchored Writer Commitment Columns:** `commitment_authority_seq BIGINT`, `commitment_signer_user_id TEXT REFERENCES accounts (user_id)`, `commitment_signer_root_generation BIGINT`, `commitment_signer_roster_seq BIGINT`, `commitment_signer_device_id TEXT REFERENCES device_public_keys (device_id)`, `commitment_signature_algorithm TEXT` (`'ed25519'` or reserved Phase 2 `'ed25519-mldsa65'`), `commitment_signature BYTEA` (`64B` Ed25519 signature by the writer's DPoP-proved `DSK_d`), and optional `commitment_pq_signature BYTEA` (`3,309B` iff `'ed25519-mldsa65'`, matching §3.1.1). All commitment columns are populated or `NULL` atomically alongside `current_blob_sha256` and `prev_blob_sha256` via `chk_opaque_resources_commitment_consistency` in Migration `0013`:
  ```text
  BlobFreshnessCommitment Canonical Transcript:
    domain                 = b"veil-v1-blob-commitment\0"   (24 bytes)
    format_ver             = u16 BE (1)
    sig_alg                = u8 (1 = ed25519; reserved 2 = ed25519-mldsa65)
    workspace_id           = u64_be(len) || utf8(workspace_id)
    resource_id            = u64_be(len) || utf8(resource_id)
    key_version            = u32 BE (>= 1)
    revision               = u64 BE (>= 1; equals manifest.revision for manifests; +1 per save/rotation for docs)
    blob_id                = u64_be(len) || utf8(current_blob_id)
    blob_sha256            = [u8; 32]
    prev_blob_sha256       = [u8; 32] ([0u8; 32] iff revision == 1 OR one-time legacy backfill when prior current_blob_sha256 IS NULL; else prior current_blob_sha256)
    authority_seq          = u64 BE (>= 1; WorkspaceAuthorityStatement sequence proving writer's role)
    signer_user_id         = u64_be(len) || utf8(commitment_signer_user_id)
    signer_root_generation = u64 BE (>= 1)
    signer_roster_seq      = u64 BE (>= 1)
    signer_device_id       = u64_be(len) || utf8(commitment_signer_device_id)
  ```
- **Signed Inside `CapabilityClaims` (`crates/veil-server/src/capability.rs:122-166`) & Pre-ADR-005 Uncommitted Emission Rule:**
  - Add `current_blob_id: Option<String>`, `current_blob_sha256_hex: Option<String>`, and `current_revision: Option<u64>` to `CapabilityClaims` (covered by `veil-server`'s Ed25519 `CAPABILITY_CLAIM_SIGNING_DOMAIN` signature) AND return `commitment_signature_algorithm`, `commitment_authority_seq`, `commitment_signer_user_id`, `commitment_signer_root_generation`, `commitment_signer_roster_seq`, `commitment_signer_device_id`, `prev_blob_sha256_hex`, `commitment_signature_b64`, and optional `commitment_pq_signature_b64` in `KeyEnvelopeAccessResponse` (`http.rs:1446`).
  - **Pre-ADR-005 Legacy Row Emission Invariant (Prevents Pre-Backfill Manifest Lockout):** Because Migration `0013` defaults `current_revision = 1` on pre-existing `opaque_resources` rows while existing encrypted manifests may already have `WorkspaceManifest.revision > 1`, whenever `opaque_resources.current_blob_sha256 IS NULL` (permitted **ONLY** while `VEIL_REQUIRE_BLOB_COMMITMENTS=false`), `veil-server` **MUST emit BOTH `CapabilityClaims.current_blob_sha256_hex = None` AND `CapabilityClaims.current_revision = None`** (NEVER emitting the uninitialized default `Some(1)`!). Once the row is committed (`current_blob_sha256 IS NOT NULL`) — or always in Phase 3 (`VEIL_REQUIRE_BLOB_COMMITMENTS=true`) — `veil-server` emits both `Some(current_blob_sha256_hex)` and `Some(current_revision)`.
  - Binding the expected blob digest and unified revision inside the signed capability claim prevents any proxy/MITM from stripping or altering freshness metadata in transit.

#### 3.5.2 Resolving All 4 Production In-Place `IfMatch` Overwrite & Rollback Hazards

Codebase audit at `c4dd984` identified **four production client `WriteCondition::IfMatch` sites** that overwrite blind-storage blobs **in place** without allocating a new `OpaqueBlobName::random()` and without coordinating with `veil-server`:

1. **`crates/veil-desktop/src/editor_io.rs:2379-2385`** — `EditorIoService::save_document` **Branch B** (standard non-rotating save re-seals `old_blob_name` in place under the same `key_version`).
2. **`crates/veil-desktop/src/markdown_wiki.rs:4852-4871`** — `wiki_create_subpage_inner` **`PromoteLeaf` Step E3** (rewrites parent leaf blob's inner `DocumentMetadata.virtual_path` in place).
3. **`crates/veil-desktop/src/markdown_wiki.rs:4949-4955`** — `wiki_create_subpage_inner` **`PromoteLeaf` compensating rollback** (when Step E4 manifest update fails, re-seals and overwrites `parent_blob_addr` in place with `WriteCondition::IfMatch(promoted_parent_blob_meta.version)`).
4. **`crates/veil-desktop/src/editor_io.rs:2775-2818` & `crates/veil-cli/src/commands/documents.rs:2311-2371`** — `update_workspace_manifest_with_retry` (bumps `m.revision` and overwrites `mctx.manifest_addr` in place).

**Why In-Place Overwrite + Server Digest Commitment Is Fundamentally Unsafe:**
If a client overwrites `blob_X` in place (`C1 -> C2`) and *then* notifies `veil-server` (`H1 -> H2`), any server rejection (`409`, `403`, network drop) leaves blind storage holding `C2` (`H2`) while `veil-server` still pins `H1` — **permanently bricking the file/manifest for all readers**. Conversely, committing `H2` on `veil-server` *before* `IfMatch` bricks all readers if storage returns a conflict, and running the `PromoteLeaf` compensating `IfMatch` overwrite (`markdown_wiki.rs:4949-4955`) after committing a new parent blob would desynchronize blind storage from `opaque_resources.current_blob_sha256` and brick `parent_resource_id`.

**Crash-Safe Solution (Immutable Fresh-Blob Staging + Unified Server CAS Endpoint):**
Apply the exact immutable-blob pattern already proven in `rotate_wkek_inner` (`veil-cli/src/commands/workspace.rs:1510-1588`) and `editor_io.rs` Branch A (`2093-2315`) to **all** writes:

1. **Stage Fresh Immutable Blob:** Allocate a fresh `OpaqueBlobName::random()`, encrypt ciphertext `C_new`, compute `H_new = SHA-256(C_new)` locally, and upload via `put_blob_atomic(&new_addr, C_new, WriteCondition::IfNotExists)`. Existing live `old_blob_id` remains untouched if staging fails.
2. **Eliminate the 4th `IfMatch` Site (`PromoteLeaf` Rollback at `markdown_wiki.rs:4949-4955`):** During `PromoteLeaf`, stage `new_parent_blob_id` (`IfNotExists`), keep **`old_parent_blob_id` untouched on blind storage** until Step E4 manifest CAS succeeds, and only commit `parent_resource_id` + manifest atomically (or if Step E4 manifest CAS fails before `parent_resource_id` is committed, delete uncommitted `new_parent_blob_id` while `old_parent_blob_id` remains intact and valid — completely eliminating the in-place `IfMatch` compensating overwrite!). If `parent_resource_id` CAS already committed before Step E4 fails, recover via a forward CAS commit pointing back to a freshly staged blob (incrementing `current_revision + 1`) rather than ever mutating a committed blob in place.
3. **Atomic Server CAS Commit:**
   - **Creates (`POST /v1/workspaces/{workspace_id}/resources/{resource_id}/envelopes`):** Include `blob_ciphertext_sha256_hex`, `commitment_signature_algorithm`, `commitment_authority_seq`, `commitment_signer_root_generation`, `commitment_signer_roster_seq`, `commitment_signature_b64` (plus optional `commitment_pq_signature_b64`), and `revision: 1` (`prev_blob_sha256 = [0u8; 32]`); server verifies write-capable role at `commitment_authority_seq` (`Editor`/`Admin`/`Owner`), active signer device at `(signer_root_generation, signer_roster_seq)`, and `verify_strict`, then atomically persists all commitment columns with `prev_blob_sha256 = '\x00...00'` (32 zero bytes).
   - **Key Rotations (`POST /v1/keys/rotate`):** Include `new_blob_ciphertext_sha256_hex`, `expected_revision: Option<u64>` (`Some(rev)` once `old.current_blob_sha256 IS NOT NULL`; `None` when performing the one-time legacy backfill on an uncommitted pre-ADR-005 row where `CapabilityClaims.current_revision == None`), `new_revision` (strictly `expected_revision + 1` once `old.current_blob_sha256 IS NOT NULL`; governed by the one-time legacy backfill rule below when `old.current_blob_sha256 IS NULL`), `commitment_signature_algorithm`, `commitment_authority_seq`, `commitment_signer_root_generation`, `commitment_signer_roster_seq`, `commitment_signature_b64` (binding `prev_blob_sha256 = COALESCE(old.current_blob_sha256, [0u8; 32])`), and optional `commitment_pq_signature_b64`. For manifest key-version bumps (`rotate-wkek`), server enforces signer role `Owner` or `Admin` at `commitment_authority_seq`. Server atomically persists `prev_blob_sha256 = COALESCE(old.current_blob_sha256, '\x00...00')` alongside `current_blob_sha256 = new_blob_sha256`, `current_revision = new_revision`, and all `commitment_*` columns.
   - **Same-Key Updates (`POST /v1/workspaces/{workspace_id}/resources/{resource_id}/commitment`) `[Proposed ADR-005]`:** Handles Branch B standard saves, wiki `PromoteLeaf` parent updates, AND `update_workspace_manifest_with_retry` atomically under `FOR UPDATE` on `opaque_resources`:
     - Auth: `require_session` + `require_totp_step_up` + `require_device_pop` + ABAC `PolicyAction::KeyUnwrapEdit` (for document updates) or `KeyWrapCreate` / `WorkspaceManage` (for manifest updates).
     - Payload: `{ expected_blob_id, expected_key_version, expected_blob_sha256_hex: Option<String>, expected_revision: Option<u64>, new_blob_id, new_blob_sha256_hex, new_revision, commitment_signature_algorithm, commitment_authority_seq, commitment_signer_root_generation, commitment_signer_roster_seq, commitment_signature_b64, commitment_pq_signature_b64? }`.
     - Server verifies `expected_*` match the current row (mismatch -> `409 COMMITMENT_CONFLICT`, prompting client retry), enforces `VerifiedDevicePop.device.status == 'active'`, verifies `commitment_authority_seq` matches an existing `workspace_authority_statements` row where `claims.user_id` held a write-capable role (`Editor`/`Admin`/`Owner` — never `Viewer`), verifies `pop.device.device_id` was `Active` at `(commitment_signer_root_generation, commitment_signer_roster_seq)`, enforces the revision & predecessor-hash invariant (**Normal Committed Row** where `old.current_blob_sha256 IS NOT NULL`: require `expected_blob_sha256_hex == Some(old.current_blob_sha256)`, `expected_revision == Some(old.current_revision)`, `new_revision == old.current_revision + 1`, `commitment_authority_seq >= old.commitment_authority_seq`, and `prev_blob_sha256 == old.current_blob_sha256` forever; **One-Time Legacy Backfill** on pre-ADR-005 rows where `old.current_blob_sha256 IS NULL`: require `expected_blob_sha256_hex.is_none()` and `expected_revision.is_none()`, accept `prev_blob_sha256 = [0u8; 32]`, and for manifest rows accept `new_revision >= 1` adopting the client's decrypted `WorkspaceManifest.revision` as the initial server-pinned `current_revision`, while non-manifest legacy rows accept `new_revision >= 1`—typically `2`), verifies `commitment_signature` via `verify_strict` against `VerifiedDevicePop.device.public_key_ed25519` (binding `signer_user_id = claims.user_id`, `signer_device_id = pop.device.device_id`, and `prev_blob_sha256 = COALESCE(old.current_blob_sha256, [0u8; 32])`), and atomically swings `(current_blob_id, current_blob_sha256, prev_blob_sha256, current_revision, commitment_authority_seq, commitment_signer_user_id, commitment_signer_root_generation, commitment_signer_roster_seq, commitment_signer_device_id, commitment_signature_algorithm, commitment_signature, commitment_pq_signature)` to the new committed tuple.
4. **Crash-Safe Cleanup:**
   - On **definitive 4xx server rejection** (excluding `408`/`429`, unified via `is_definitive_server_rejection()` in `crates/veil-cli/src/error.rs:98-104` — also fixing `markdown_wiki.rs:4389-4398` so ambiguous errors never delete committed blobs), delete the uncommitted `new_blob_id`.
   - **Only AFTER server CAS succeeds**, delete the superseded `old_blob_id` best-effort (`delete_blob`) and advance the client's local high-water pin in `WorkspaceStateStore` v2.
   - *(Orphan tolerance: A crash strictly between Step 3 commit and Step 4 delete leaves at most one inert encrypted old blob in blind storage, which Veil already tolerates and reports under `unindexed_blobs`.)*

#### 3.5.3 Centralized Client Post-Read Verification & Offboarded-Writer Continuity (All 12 Verified Read Sites; `veil-storage` Remains 100% Crypto-Free)

To preserve `crates/veil-storage`'s strict zero-crypto crate boundary (`crates/veil-storage/Cargo.toml:13-14` has **zero** dependency on `veil-crypto`), **`veil-storage` is NOT modified**. Instead, two shared verification helpers are added in `crates/veil-cli/src/commitment.rs` `[Proposed ADR-005]` (reused directly by `veil-desktop`, which already links `veil-cli` and `sha2`):

- **Solving the `http.rs:5219-5250` Offboarded-Writer / Revoked-Account Read Lockout (Reusing Story 3's Historical-Signer Endpoint):**
  Currently, `get_user_device_public_keys_handler` (`crates/veil-server/src/http.rs:5219-5250`) enforces `ensure_target_in_workspace` (rejecting non-admin queries for departed members) and returns `devices: Vec::new()` when `target_account.status != AccountStatus::Active`. To ensure historical `WkekEpochCommitment`s (Story 3) and documents/manifests last saved by a departed member or revoked device (Story 4) remain 100% readable and verifiable without weakening live key-wrapping isolation:
  1. `GET /v1/users/{user_id}/devices/public-keys` keeps its existing active-member/active-account restriction for live encryption/wrapping.
  2. **Story 3** introduces read-only **`GET /v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster` `[Proposed ADR-005]`** (§3.6), accessible to any active workspace member whenever `user_id` appeared in **any** `WorkspaceAuthorityStatement[1..N]` for `workspace_id`, returning `user_id`'s signed historical `DeviceRosterStatement` chain (across prior `root_generation`s and including tombstoned `Revoked` devices) strictly for signature verification.
  3. While `veil-server` strictly enforces `device_public_keys.status == 'active'` and write-capable role at write/CAS commit time, `verify_fetched_blob_commitment` accepts **either an `Active` or tombstoned `Revoked` `DPK_d`** iff `commitment_signer_device_id` was **`Active` at `(commitment_signer_root_generation, commitment_signer_roster_seq)`** in `commitment_signer_user_id`'s verified `DeviceRosterStatement` chain (anchored in `WorkspaceAuthorityStatement[commitment_authority_seq].member_root_pk`).

1. **`verify_fetched_blob_commitment(ws_store, workspace_id, resource_id, bytes, expected_blob_id, actual_blob_id, expected_sha256_hex, expected_revision, commitment_sig_ctx)`:**
   - When `expected_sha256_hex` is `None` (permitted **ONLY** during Phase 1/2 legacy pre-backfill reads when `VEIL_REQUIRE_BLOB_COMMITMENTS=false` and `expected_revision` is also `None`), still checks `actual_blob_id == expected_blob_id`; once committed (or in Phase 3), missing commitment fields MUST fail closed with `BLOB_ROLLBACK_DETECTED`.
   - Computes `SHA-256(bytes)` and verifies constant-time equality against `expected_sha256_hex` (signed inside `CapabilityClaims`), and verifies `actual_blob_id == expected_blob_id`.
   - Enforces local per-resource high-water monotonicity & **single-step fork detection** in `WorkspaceStateStore` v2 (pinning `(highest_revision, last_blob_sha256_hex, last_commitment_authority_seq)` per `resource_id`):
     1. Require `expected_revision >= local_doc_pin.highest_revision`.
     2. If `expected_revision == local_doc_pin.highest_revision`, require `expected_sha256_hex == local_doc_pin.last_blob_sha256_hex` (blocking same-revision equivocation).
     3. **Single-step fork detection:** If `expected_revision == local_doc_pin.highest_revision + 1` (and `local_doc_pin.last_blob_sha256_hex` is present), require **`prev_blob_sha256 == local_doc_pin.last_blob_sha256_hex`** (catching a server+writer fork branching from an older revision).
   - **Writer Role & Roster Authorization Verification (Blocks `Viewer` Commitment Forgery):**
     1. Require `commitment.authority_seq <= latest_authority_seq` AND `commitment.authority_seq >= local_doc_pin.last_commitment_authority_seq`.
     2. Look up `commitment_signer_user_id` in the verified `WorkspaceAuthorityStatement[commitment.authority_seq]` and require a **write-capable role**: **`Editor`, `Admin`, or `Owner`** (STRICTLY rejecting `Viewer`!) for document saves and routine manifest updates, and **`Owner` or `Admin`** strictly for manifest `rotate-wkek` key-version bumps (`key_version` advancement on `res_workspace_manifest` / `__workspace_manifest__`).
     3. Verify `commitment_signer_device_id` was **`Active` at `(commitment_signer_root_generation, commitment_signer_roster_seq)`** in `commitment_signer_user_id`'s verified `DeviceRosterStatement` chain anchored in `WorkspaceAuthorityStatement[commitment.authority_seq].member_root_pk` (fetching via `/historical-signers/{user_id}/roster` if the writer/device was later offboarded/revoked).
     4. Verify `commitment_signature` via `Ed25519VerifyingKey::verify_strict` over the canonical `BlobFreshnessCommitment` transcript.
   - Fails closed with `BLOB_ROLLBACK_DETECTED` **before** calling `SealedBlob::open` or `EncryptedWorkspaceManifest::from_bytes`, and advances `(highest_revision, last_blob_sha256_hex, last_commitment_authority_seq)` in `WorkspaceStateStore` v2 on success.
2. **`verify_opened_manifest_commitment(ws_store, workspace_id, manifest, expected_server_revision: Option<u64>, ciphertext_sha256_hex)`:**
   - When `expected_server_revision` is `Some(expected_rev)` (mandatory once committed / Phase 3), enforces **`manifest.revision == expected_rev`**; when `expected_server_revision` is `None` (allowed **ONLY** on uncommitted pre-ADR-005 legacy rows during Phase 1/2 where `current_blob_sha256 IS NULL` and `veil-server` emitted both `current_blob_sha256_hex = None` and `current_revision = None`, preventing pre-backfill lockout on workspaces with `manifest.revision > 1`), skips server-revision equality while STILL enforcing local monotonicity below.
   - Always enforces **`manifest.revision >= local_pin.highest_manifest_revision`**.
   - If `manifest.revision == local_pin.highest_manifest_revision`, enforces `ciphertext_sha256_hex == local_pin.last_manifest_sha256_hex` (catching same-revision equivocation!).
   - Atomically advances `WorkspaceStateStore` v2 (`<config-dir>/workspaces/<workspace-id>.json`) on success; fails closed with `MANIFEST_ROLLBACK_DETECTED` on any violation.

**All 12 Verified Client Read Sites Wired to Mandatory Post-Read Verification (`main` @ `c4dd984`):**

| # | Crate & File | Function / Flow | Line(s) (`c4dd984`) | Verification Applied |
|---|---|---|---|---|
| 1 | `crates/veil-desktop/src/state.rs` | `list_workspace_entries` | `3377-3385` | Blob SHA-256 + `current_revision` (`manifest.revision`) + writer role/sig + local high-water pin |
| 2 | `crates/veil-desktop/src/state.rs` | `open_document_session_with_mode` | `3640-3653` | Document `blob_id` + SHA-256 + `key_version` + `current_revision` + writer role/sig + local doc pin before `SealedBlob::open` |
| 3 | `crates/veil-desktop/src/document_create.rs` | `read_decrypted_manifest_snapshot` | `983-996` | Manifest SHA-256 + `current_revision` + writer role/sig + local pin before collision check |
| 4 | `crates/veil-desktop/src/editor_io.rs` | `read_tracked_collaborators` | `2748-2756` | Manifest SHA-256 + `current_revision` + writer role/sig + local pin |
| 5 | `crates/veil-desktop/src/editor_io.rs` | `update_workspace_manifest_with_retry` | `2775-2785` | Manifest SHA-256 + `current_revision` + writer role/sig + local pin before mutating |
| 6 | `crates/veil-desktop/src/markdown_wiki.rs` | `read_decrypted_manifest_snapshot` | `3780-3788` | Manifest SHA-256 + `current_revision` + writer role/sig + local pin |
| 7 | `crates/veil-desktop/src/markdown_wiki.rs` | `wiki_create_subpage_inner` (`PromoteLeaf` Step B) | `4570-4575` | Parent document `blob_id` + SHA-256 + `current_revision` + writer role/sig before metadata rewrite |
| 8 | `crates/veil-cli/src/envelope_codec.rs` | `unwrap_document_dek_dual_mode` (WKEK `key_chain`) | `945-961` | Manifest SHA-256 + `current_revision` + writer role/sig before walking `m.key_chain` |
| 9 | `crates/veil-cli/src/commands/documents.rs` | `list_inner` | `742-750` | Manifest SHA-256 + `current_revision` + writer role/sig + local pin |
| 10 | `crates/veil-cli/src/commands/documents.rs` | `open_inner` & `update_inner` | `993-1006`, `1296-1309` | Document `blob_id` + SHA-256 + `key_version` + `current_revision` + writer role/sig + local doc pin |
| 11 | `crates/veil-cli/src/commands/documents.rs` | `read_tracked_collaborators` & `update_workspace_manifest_with_retry` | `2291-2335` | Manifest SHA-256 + `current_revision` + writer role/sig + local pin |
| 12 | `crates/veil-cli/src/commands/workspace.rs` | `rotate_wkek_inner` & `rotate_all_inner` | `1412-1420`, `1754-1763`, `1862-1874` | Manifest + document SHA-256 + `current_revision` + writer role/sig before rotation |

#### 3.5.4 External Audit-Log Checkpointing & Hash-Chain Anchoring (`csf_82f4844518b5386defd74e42`)

Currently, `verify_audit_chain` (`crates/veil-server/src/audit.rs:240-261`) validates links exclusively across rows returned from PostgreSQL starting at `GENESIS_AUDIT_HASH` (`seq = 1`). A compromised DB writer can delete tail rows (`seq > k`) or replace the entire table with a shorter valid chain without detection.

**Design (`[Proposed ADR-005]`):**

1. **`SignedAuditCheckpoint` Binary Transcript:**
   ```text
   domain                = b"veil-v1-audit-checkpoint\0"   (25 bytes)
   format_ver            = u16 BE (1)
   sig_alg               = u8 (1 = ed25519; reserved 2 = ed25519-mldsa65)
   checkpoint_id         = u64 BE (strictly monotonic: prev + 1; computed as COALESCE(MAX(checkpoint_id), 0) + 1)
   head_seq              = i64 BE (audit_log.seq at checkpoint snapshot)
   head_entry_hash       = [u8; 32] (audit_log.entry_hash at head_seq)
   prev_checkpoint_hash  = [u8; 32] ([0u8; 32] iff checkpoint_id == 1)
   captured_at_micros    = i64 BE (UTC Unix microseconds from truncate_to_micros(now))
   signer_key_id         = u64_be(len) || utf8(audit_checkpoint_key_id)

   checkpoint_hash = SHA-256(b"veil-v1-audit-checkpoint-hash\0" || canonical_transcript)
   signature       = Ed25519_Sign(audit_checkpoint_signing_key, canonical_transcript)
   ```
   - Signed by a dedicated Ed25519 key (`VEIL_AUDIT_CHECKPOINT_SIGNING_KEY`, separate from `CapabilitySigner`, zeroized in `SecretBuffer`, KMS/HSM-backed in production).
   - **Two-Phase Persist-Then-Anchor Outbox (Zero External I/O Under `AUDIT_LOG_ADVISORY_LOCK_KEY`):**
     To avoid global server-wide audit write stalls and permanent S3 Object Lock Compliance `412 Precondition Failed` deadlocks (which occur if external I/O executes inside a rolled-back DB transaction), checkpoint emission MUST strictly split into two phases:
     - **Phase A — Locked Local Persistence (Milliseconds, Zero Network I/O):** Acquire `pg_advisory_xact_lock(AUDIT_LOG_ADVISORY_LOCK_KEY)` (`7_423_891_003`, `store.rs:1237`) whenever `VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS` (default `100`) or `VEIL_AUDIT_CHECKPOINT_INTERVAL_SECS` (default `300`) elapses, or on high-severity security events (device/account revocation, admin bootstrap, policy mutation). Cleanly **no-op (skip emission)** if `audit_log` is empty OR `head_seq == last_checkpoint.head_seq` (preventing FK / `UNIQUE (head_seq)` errors on idle deployments). Otherwise compute `checkpoint_id = COALESCE(MAX(checkpoint_id), 0) + 1` (never `BIGSERIAL`, mirroring `PostgresAuditStore::append_audit_event` at `store.rs:7995-8017`), bind both `captured_at` (`TIMESTAMPTZ`) and `captured_at_micros` from **`truncate_to_micros(now)`** (`crates/veil-server/src/audit.rs:205`), sign `SignedAuditCheckpoint`, `INSERT INTO audit_log_checkpoints (..., external_anchor_uri, external_anchor_receipt) VALUES (..., NULL, NULL)`, and **COMMIT immediately**.
     - **Phase B — Idempotent Out-of-Lock External Anchoring & Outbox Retry:** Strictly **outside** `AUDIT_LOG_ADVISORY_LOCK_KEY`, flush unanchored rows (`WHERE external_anchor_uri IS NULL ORDER BY checkpoint_id ASC`, backed by partial index `idx_audit_log_checkpoints_unanchored` in Migration `0013`) to `AuditCheckpointSink`. On S3 Object Lock (`If-None-Match: *`), if S3 returns `412 Precondition Failed` (for instance after a crash between S3 write completion and the DB `UPDATE`), the uploader MUST fetch the existing `audit-checkpoints/ckpt_<checkpoint_id:020>.json` object and verify constant-time equality of `checkpoint_hash` and `signature` against the persisted DB row: matching bytes are treated as **idempotently anchored** (mismatch raises a critical `AUDIT_ANCHOR_CONFLICT` alert). Upon confirmed external anchoring, execute `UPDATE audit_log_checkpoints SET external_anchor_uri = $2, external_anchor_receipt = $3 WHERE checkpoint_id = $1 AND external_anchor_uri IS NULL`.
     - **Background Retry & Grace-Window Fail-Closed Gating:** A background outbox worker continuously retries any rows with `external_anchor_uri IS NULL` with bounded exponential backoff. High-assurance deployments set `VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED=true` with a bounded grace window (`VEIL_AUDIT_CHECKPOINT_GRACE_SECS`, default `60`): if the oldest unanchored checkpoint's `captured_at` exceeds `now - grace_window`, new audit-protected mutations fail closed (`503 AUDIT_ANCHORING_UNAVAILABLE`) until the external WORM sink recovers and flushes the outbox.
2. **Pluggable External WORM `AuditCheckpointSink` Trait:**
   DB security comes from anchoring outside PostgreSQL in an append-only trust domain where the DB writer has **no delete/overwrite permission**:
   - **Sink 1 — S3 Object Lock (WORM / Compliance Mode):** Writes immutable `audit-checkpoints/ckpt_<checkpoint_id:020>.json` with `If-None-Match: *` and Object Lock retention header (with idempotent `412` matching-`checkpoint_hash` recovery per Phase B above).
   - **Sink 2 — External Transparency Log / Witness Webhook:** Submits `(checkpoint_id, head_seq, head_entry_hash, checkpoint_hash, signature)` to an independent RFC 3161 TSA, Sigstore Rekor/Trillian instance, or read-only witness host returning a signed `external_anchor_receipt`.
   - **Sink 3 — Operator Local Pinning (`veil admin audit-verify`):** Admin CLI pins `(last_verified_checkpoint_id, last_verified_head_seq, last_verified_head_entry_hash, last_verified_checkpoint_hash)` locally (`0o600`) and independently fetches the external WORM sink's highest checkpoint.
3. **Snapshot-Consistent Admin Verification Endpoint (`GET /v1/admin/audit-log/checkpoint` `[Proposed ADR-005]`):**
   - Runs inside a `REPEATABLE READ` read-only PostgreSQL transaction so the returned `(latest_checkpoint, anchor_checkpoint_at_external_id, head_seq, chain_entries_segment)` represents a single atomic snapshot (supporting optional `since_seq` and `anchor_checkpoint_id` query parameters).
   - Adds **`verify_audit_chain_segment(entries: &[AuditLogEntry], expected_start_seq: i64, expected_prev_hash: [u8; 32]) -> Result<(), AuditChainViolation>`** in `crates/veil-server/src/audit.rs` (generalizing `verify_audit_chain` at `audit.rs:240-261`, which calls `verify_audit_chain_segment(entries, 1, GENESIS_AUDIT_HASH)`), enabling incremental segment verification anchored at the previously verified `head_entry_hash` without re-reading the entire table from `seq = 1`.
   - Verifier checks:
     - (a) `SignedAuditCheckpoint` signature (`verify_strict`) & `prev_checkpoint_hash` continuity across checkpoints,
     - (b) **`db_latest_checkpoint.checkpoint_id >= external_worm_checkpoint.checkpoint_id`** AND exact match of **`db_checkpoint[external_worm_checkpoint.checkpoint_id].checkpoint_hash == external_worm_checkpoint.checkpoint_hash`** (proving PostgreSQL's checkpoint chain includes and continues from the external WORM anchor without truncation or fork),
     - (c) **`db_head_seq >= external_worm_checkpoint.head_seq`** AND exact match of `audit_log.entry_hash` at `external_worm_checkpoint.head_seq` against `external_worm_checkpoint.head_entry_hash`,
     - (d) unbroken **`verify_audit_chain_segment(chain_entries_segment, expected_start_seq, expected_prev_hash)`** from `since_seq` (anchored at `expected_prev_hash = external_worm_checkpoint.head_entry_hash` or prior verified pin) through `db_head_seq`.
     Any DB tail truncation, rewind, fork, or rewrite fails closed with **`AuditRollbackDetected`**.
4. **Explicit Residual Trust Boundaries:**
   - **No-External-Sink Warning:** Deploying `audit_log_checkpoints` inside PostgreSQL *without* an external WORM sink (`AuditCheckpointSink`) or independent operator CLI pin provides **zero** protection against a malicious DB writer (who can truncate both `audit_log` and `audit_log_checkpoints` together).
   - **Server Host / Key Compromise:** If an adversary compromises both PostgreSQL AND the server host exposing `VEIL_AUDIT_CHECKPOINT_SIGNING_KEY`, they can sign newly forged checkpoints; immutability of already-anchored history therefore relies strictly on the external WORM sink's non-overwrite / S3 Object Lock Compliance enforcement, independent transparency witness, or operator local pin (and events written strictly between the last anchored checkpoint and compromise remain within the truncation window unless `VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS=1` with short outbox flush is configured).

---

### 3.6 Proposed ADR-005 HTTP Endpoints Summary Table

All endpoints below are **`[Proposed ADR-005]`** additions that MUST be added in lockstep to `API_ROUTES` (`crates/veil-server/src/http.rs:84`) and `docs/openapi/veil-server-v1.json` in their respective implementation Stories:

| Method & Path (`[Proposed ADR-005]`) | Pillar / Story | Middleware & DPoP Requirement | RBAC / Authorization | Purpose |
|---|---|---|---|---|
| `POST /v1/identity/root` | Pillar 1 / Story 3 | `require_session` + `require_totp_step_up` + `require_device_pop` | Authenticated account owner (`claims.user_id`) | Register initial `account_root_identities` (`RPK_u`, `root_generation = 1`) and genesis `DeviceRosterStatement[1, 1]`. |
| `POST /v1/identity/roster` | Pillar 1 / Story 3 | `require_session` + `require_totp_step_up` + `require_device_pop` *(permits `pending_approval` device's `X-Veil-DPoP` without pre-binding `sessions.device_id` iff `RSK_u`-signed statement activates that device AND either zero currently `active` devices exist OR all currently `active` devices are simultaneously revoked, §3.3.3)* | Authenticated account owner + valid `RSK_u` signature over `DeviceRosterStatement[gen, seq+1]` | Append signed `DeviceRosterStatement`, approve `#124` `pending_approval` devices, recover post-`root/reset`, or revoke lost devices. |
| `POST /v1/identity/root/reset` | Pillar 1 / Story 3 | `require_session` + `require_admin` + `require_totp_step_up` + `require_device_pop` *(admin break-glass; or out-of-band MFA/recovery-verified flow)* | `AccountRole::Admin` (`GlobalAdmin`) break-glass | Atomically revoke all prior devices/sessions (triggering Pillar 4 stale-WKEK), increment `root_generation`, preserve historical chains, and install `RPK_u'`. |
| `GET /v1/workspaces/{workspace_id}/authority` | Pillar 2 / Story 3 | `require_session` *(optional `since_authority_seq` query)* | Active workspace member (`workspace_roles`) or `GlobalAdmin` | Fetch `WorkspaceAuthorityStatement` chain (full or delta) for client verification and `WorkspaceStateStore` v2 pinning. |
| `POST /v1/workspaces/{workspace_id}/authority` | Pillar 2 / Story 3 | `require_session` + `require_totp_step_up` + `require_device_pop` | Workspace `Owner` (any change) or `Admin` (non-Owner changes only; `#179` RBAC + valid `RSK_signer` sig) | Atomically append `WorkspaceAuthorityStatement[seq+1]` and sync `workspace_roles` under `workspace_role_lock_key`. |
| `GET /v1/workspaces/{workspace_id}/wkek-commitment` | Pillar 2 / Story 3 | `require_session` *(optional `wk_version` query; default current)* | Active workspace member (`workspace_roles`) | Fetch signed `WkekEpochCommitment` (also embedded in `KeyEnvelopeAccessResponse` for manifest reads). |
| `GET /v1/workspaces/{workspace_id}/historical-signers/{user_id}/roster` | Pillar 1 & 2 / Story 3 | `require_session` | Active workspace member (`workspace_roles`) iff `user_id` appeared in `WorkspaceAuthorityStatement[1..N]` | Read-only historical `DeviceRosterStatement` chain (including tombstoned `Revoked` devices & prior `root_generation`s) to verify historical `WkekEpochCommitment`s (Story 3) and `BlobFreshnessCommitment`s (Story 4) after member offboarding/revocation. |
| `POST /v1/workspaces/{workspace_id}/resources/{resource_id}/commitment` | Pillar 5 / Story 4 | `require_session` + `require_totp_step_up` + `require_device_pop` | ABAC `PolicyAction::KeyUnwrapEdit` (documents) or `KeyWrapCreate` / `WorkspaceManage` (manifests) + `Some(&pop.device)` + write-capable role at `commitment_authority_seq` | Atomic `FOR UPDATE` CAS update of `(current_blob_id, current_blob_sha256, prev_blob_sha256, current_revision, commitment_*)` for same-key saves and manifest updates. |
| `GET /v1/admin/audit-log/checkpoint` | Pillar 5 / Story 4 | `require_session` + `require_admin` + `require_totp_step_up` + `require_device_pop` | `AccountRole::Admin` (`GlobalAdmin`) | `REPEATABLE READ` snapshot returning `(latest_checkpoint, anchor_checkpoint, head_seq, chain_entries_segment)` for external WORM verification. |

---

## 4. Database Schema & Backward-Compatible Migration Plan

### 4.1 Exact PostgreSQL Migration Sketch (`0010`–`0013`)

**Verified Constraints (`main` @ `c4dd984`):**
- `crates/veil-server/migrations/` currently contains `0001` through `0009` (`EMBEDDED_MIGRATIONS.len() == 9` in `crates/veil-server/src/store.rs:1205, 8516`). ADR-005 migrations MUST start at **`0010`**.
- `split_sql_statements` (`crates/veil-server/src/store.rs:1386-1399`) strips `--` comment lines and splits strictly on `;`. Therefore, every migration below uses **strictly standalone, idempotent single-statement DDL** (`IF NOT EXISTS`, `DROP CONSTRAINT IF EXISTS` + `ADD CONSTRAINT`) with **ZERO `DO $$ ... $$;` or PL/pgSQL blocks**.
- Every table/column addition MUST be mirrored identically in `InMemory*` stores (`InMemoryIdentityStore`, `InMemoryPolicyStore`, `InMemoryKeyVaultStore`, `InMemoryAuditStore`, plus new `InMemoryDpopNonceStore`), and every new HTTP route MUST be added in lockstep to `API_ROUTES` (`crates/veil-server/src/http.rs:84`) and `docs/openapi/veil-server-v1.json`.

#### Migration `0010_dpop_and_session_device_binding.sql` (Story 1)

```sql
-- 0010_dpop_and_session_device_binding.sql
-- ADR-005 Pillar 3: Per-device Ed25519 DPoP public keys, session-device binding,
-- and multi-replica DPoP nonce replay cache.

ALTER TABLE device_public_keys
    ADD COLUMN IF NOT EXISTS public_key_ed25519 BYTEA;

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS chk_device_public_keys_ed25519_len;

ALTER TABLE device_public_keys
    ADD CONSTRAINT chk_device_public_keys_ed25519_len
    CHECK (public_key_ed25519 IS NULL OR octet_length(public_key_ed25519) = 32);

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS device_id TEXT REFERENCES device_public_keys (device_id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_device_id
    ON sessions (device_id)
    WHERE device_id IS NOT NULL AND revoked_at IS NULL;

-- dpop_seen_nonces.device_id intentionally omits an FK to device_public_keys
-- (matching 0003_ephemeral_exchange_sessions.sql:9) because POST /v1/devices/enroll
-- records pre-enrollment self-PoP nonces before device_public_keys insertion,
-- and rows expire automatically within 120s.
CREATE TABLE IF NOT EXISTS dpop_seen_nonces (
    device_id TEXT NOT NULL,
    nonce_hash BYTEA NOT NULL CHECK (octet_length(nonce_hash) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (device_id, nonce_hash)
);

CREATE INDEX IF NOT EXISTS idx_dpop_seen_nonces_expires_at
    ON dpop_seen_nonces (expires_at);
```

#### Migration `0011_stale_wkek_epoch_enforcement.sql` (Story 2)

```sql
-- 0011_stale_wkek_epoch_enforcement.sql
-- ADR-005 Pillar 4: Workspace WKEK epoch stale state on device/account/member/envelope revocation.

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS wkek_epoch_status TEXT NOT NULL DEFAULT 'active';

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_wkek_epoch_status;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_wkek_epoch_status
    CHECK (wkek_epoch_status IN ('active', 'stale'));

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS wkek_stale_reason TEXT;

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS wkek_stale_since TIMESTAMPTZ;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_wkek_stale_consistency;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_wkek_stale_consistency
    CHECK (
        (wkek_epoch_status = 'active' AND wkek_stale_reason IS NULL AND wkek_stale_since IS NULL)
        OR (wkek_epoch_status = 'stale' AND wkek_stale_reason IS NOT NULL AND wkek_stale_since IS NOT NULL)
    );

CREATE INDEX IF NOT EXISTS idx_opaque_resources_stale_wkek
    ON opaque_resources (workspace_id)
    WHERE wkek_epoch_status = 'stale'
      AND resource_id IN ('res_workspace_manifest', '__workspace_manifest__');
```

#### Migration `0012_signed_rosters_and_workspace_authority.sql` (Story 3)

```sql
-- 0012_signed_rosters_and_workspace_authority.sql
-- ADR-005 Pillars 1 & 2: Per-account root signing identities (with root_generation),
-- signed device roster chains, pending_approval device state (#124), signed workspace
-- authority chains, and chained WKEK epoch commitments.

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS device_public_keys_status_check;

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS chk_device_public_keys_status;

ALTER TABLE device_public_keys
    ADD CONSTRAINT chk_device_public_keys_status
    CHECK (status IN ('pending_approval', 'active', 'revoked'));

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS device_public_keys_check;

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS chk_device_public_keys_status_revoked_at;

ALTER TABLE device_public_keys
    ADD CONSTRAINT chk_device_public_keys_status_revoked_at
    CHECK (
        (status IN ('pending_approval', 'active') AND revoked_at IS NULL)
        OR (status = 'revoked' AND revoked_at IS NOT NULL)
    );

CREATE TABLE IF NOT EXISTS account_root_identities (
    user_id TEXT PRIMARY KEY REFERENCES accounts (user_id) ON DELETE CASCADE,
    root_generation BIGINT NOT NULL DEFAULT 1 CHECK (root_generation >= 1),
    root_signing_pk_ed25519 BYTEA NOT NULL CHECK (octet_length(root_signing_pk_ed25519) = 32),
    signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (signature_algorithm IN ('ed25519', 'ed25519-mldsa65')),
    pq_signing_pk BYTEA CHECK (pq_signing_pk IS NULL OR octet_length(pq_signing_pk) = 1952),
    current_roster_seq BIGINT NOT NULL DEFAULT 0 CHECK (current_roster_seq >= 0),
    current_roster_hash BYTEA CHECK (current_roster_hash IS NULL OR octet_length(current_roster_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        (signature_algorithm = 'ed25519' AND pq_signing_pk IS NULL)
        OR (signature_algorithm = 'ed25519-mldsa65' AND pq_signing_pk IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS device_roster_statements (
    user_id TEXT NOT NULL REFERENCES account_root_identities (user_id) ON DELETE CASCADE,
    root_generation BIGINT NOT NULL DEFAULT 1 CHECK (root_generation >= 1),
    roster_seq BIGINT NOT NULL CHECK (roster_seq >= 1),
    prev_hash BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
    statement_hash BYTEA NOT NULL CHECK (octet_length(statement_hash) = 32),
    canonical_payload BYTEA NOT NULL CHECK (octet_length(canonical_payload) > 0),
    signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (signature_algorithm IN ('ed25519', 'ed25519-mldsa65')),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    pq_signature BYTEA CHECK (pq_signature IS NULL OR octet_length(pq_signature) = 3309),
    issued_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, root_generation, roster_seq),
    UNIQUE (user_id, root_generation, statement_hash),
    CHECK (
        (signature_algorithm = 'ed25519' AND pq_signature IS NULL)
        OR (signature_algorithm = 'ed25519-mldsa65' AND pq_signature IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS workspace_authority_statements (
    workspace_id TEXT NOT NULL,
    authority_seq BIGINT NOT NULL CHECK (authority_seq >= 1),
    genesis_wk_version INTEGER NOT NULL DEFAULT 1 CHECK (genesis_wk_version >= 1),
    prev_hash BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
    authority_statement_hash BYTEA NOT NULL CHECK (octet_length(authority_statement_hash) = 32),
    signer_user_id TEXT NOT NULL REFERENCES accounts (user_id),
    canonical_payload BYTEA NOT NULL CHECK (octet_length(canonical_payload) > 0),
    signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (signature_algorithm IN ('ed25519', 'ed25519-mldsa65')),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    pq_signature BYTEA CHECK (pq_signature IS NULL OR octet_length(pq_signature) = 3309),
    issued_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, authority_seq),
    UNIQUE (workspace_id, authority_statement_hash),
    CHECK (
        (signature_algorithm = 'ed25519' AND pq_signature IS NULL)
        OR (signature_algorithm = 'ed25519-mldsa65' AND pq_signature IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS workspace_wkek_epoch_commitments (
    workspace_id TEXT NOT NULL,
    wk_version INTEGER NOT NULL CHECK (wk_version >= 1),
    prev_commitment_hash BYTEA NOT NULL CHECK (octet_length(prev_commitment_hash) = 32),
    commitment_hash BYTEA NOT NULL CHECK (octet_length(commitment_hash) = 32),
    authority_seq BIGINT NOT NULL CHECK (authority_seq >= 1),
    authority_statement_hash BYTEA NOT NULL CHECK (octet_length(authority_statement_hash) = 32),
    wkek_key_commitment BYTEA NOT NULL CHECK (octet_length(wkek_key_commitment) = 32),
    recipient_devices_hash BYTEA NOT NULL CHECK (octet_length(recipient_devices_hash) = 32),
    wrap_posture TEXT NOT NULL CHECK (wrap_posture IN ('mixed_classical', 'strict_pq_hybrid')),
    payload_cipher_suite TEXT NOT NULL CHECK (payload_cipher_suite IN ('aes-256-gcm', 'chacha20-poly1305')),
    signer_user_id TEXT NOT NULL REFERENCES accounts (user_id),
    signer_root_generation BIGINT NOT NULL DEFAULT 1 CHECK (signer_root_generation >= 1),
    signer_roster_seq BIGINT NOT NULL DEFAULT 0 CHECK (signer_roster_seq >= 0),
    signer_device_id TEXT REFERENCES device_public_keys (device_id),
    canonical_payload BYTEA NOT NULL CHECK (octet_length(canonical_payload) > 0),
    signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (signature_algorithm IN ('ed25519', 'ed25519-mldsa65')),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    pq_signature BYTEA CHECK (pq_signature IS NULL OR octet_length(pq_signature) = 3309),
    issued_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, wk_version),
    UNIQUE (workspace_id, commitment_hash),
    FOREIGN KEY (workspace_id, authority_seq)
        REFERENCES workspace_authority_statements (workspace_id, authority_seq) ON DELETE RESTRICT,
    CHECK (
        (signer_device_id IS NULL AND signer_roster_seq = 0)
        OR (signer_device_id IS NOT NULL AND signer_roster_seq >= 1)
    ),
    CHECK (
        (signature_algorithm = 'ed25519' AND pq_signature IS NULL)
        OR (signature_algorithm = 'ed25519-mldsa65' AND pq_signature IS NOT NULL)
    )
);
```

*(Note on `0012`: `0002_policy_and_key_vault.sql:16-23` defines both an inline `status TEXT NOT NULL CHECK (status IN ('active', 'revoked'))` constraint named `device_public_keys_status_check` and a table-level `CHECK ((status = 'active' AND revoked_at IS NULL) OR (status = 'revoked' AND revoked_at IS NOT NULL))` constraint named `device_public_keys_check`. Dropping both alongside the new named constraints with `IF EXISTS` mirrors `0007_post_quantum_hybrid_kem.sql` and guarantees idempotent re-execution while permitting `status = 'pending_approval'` with `revoked_at IS NULL`. Including `root_generation` in `account_root_identities` and `device_roster_statements`'s primary key allows break-glass root resets (`POST /v1/identity/root/reset`) to start cleanly at `(root_generation + 1, roster_seq = 1)` while preserving all prior historical roster chains intact for offline/historical signature verification. `workspace_authority_statements.genesis_wk_version` records the immutable initial committed `wk_version` set by the Owner at `authority_seq = 1` (`1` for new workspaces, `current_wk_version + 1` for pre-ADR-005 migrations) so `prev_commitment_hash = [0u8; 32]` is accepted strictly iff `wk_version = authority_statement[1].genesis_wk_version` and zero prior commitments exist. All Phase-2 PQ `CHECK` constraints enforce exact ML-DSA-65 byte lengths (`1952B` PK, `3309B` signature) iff `signature_algorithm = 'ed25519-mldsa65'` and `NULL` iff `'ed25519'`, mirroring `0007_post_quantum_hybrid_kem.sql`.)*

#### Migration `0013_blob_commitments_and_audit_checkpoints.sql` (Story 4)

```sql
-- 0013_blob_commitments_and_audit_checkpoints.sql
-- ADR-005 Pillar 5: Blind-storage ciphertext, writer-role & unified revision commitments
-- and two-phase externally anchored audit-log checkpoints.

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS current_blob_sha256 BYTEA;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_blob_sha256_len;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_blob_sha256_len
    CHECK (current_blob_sha256 IS NULL OR octet_length(current_blob_sha256) = 32);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS prev_blob_sha256 BYTEA;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_prev_blob_sha256_len;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_prev_blob_sha256_len
    CHECK (prev_blob_sha256 IS NULL OR octet_length(prev_blob_sha256) = 32);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS current_revision BIGINT NOT NULL DEFAULT 1;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_revision_pos;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_revision_pos
    CHECK (current_revision >= 1);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_authority_seq BIGINT;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_authority_seq_pos;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_authority_seq_pos
    CHECK (commitment_authority_seq IS NULL OR commitment_authority_seq >= 1);

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS fk_opaque_resources_commitment_authority;

ALTER TABLE opaque_resources
    ADD CONSTRAINT fk_opaque_resources_commitment_authority
    FOREIGN KEY (workspace_id, commitment_authority_seq)
    REFERENCES workspace_authority_statements (workspace_id, authority_seq) ON DELETE RESTRICT;

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signer_user_id TEXT REFERENCES accounts (user_id);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signer_root_generation BIGINT;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_root_gen_pos;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_root_gen_pos
    CHECK (commitment_signer_root_generation IS NULL OR commitment_signer_root_generation >= 1);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signer_roster_seq BIGINT;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_roster_seq_pos;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_roster_seq_pos
    CHECK (commitment_signer_roster_seq IS NULL OR commitment_signer_roster_seq >= 1);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signer_device_id TEXT REFERENCES device_public_keys (device_id);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signature_algorithm TEXT;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_sig_alg;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_sig_alg
    CHECK (commitment_signature_algorithm IS NULL OR commitment_signature_algorithm IN ('ed25519', 'ed25519-mldsa65'));

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_signature BYTEA;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_sig_len;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_sig_len
    CHECK (commitment_signature IS NULL OR octet_length(commitment_signature) = 64);

ALTER TABLE opaque_resources
    ADD COLUMN IF NOT EXISTS commitment_pq_signature BYTEA;

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_pq_sig_len;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_pq_sig_len
    CHECK (commitment_pq_signature IS NULL OR octet_length(commitment_pq_signature) = 3309);

ALTER TABLE opaque_resources
    DROP CONSTRAINT IF EXISTS chk_opaque_resources_commitment_consistency;

ALTER TABLE opaque_resources
    ADD CONSTRAINT chk_opaque_resources_commitment_consistency
    CHECK (
        (
            current_blob_sha256 IS NULL
            AND prev_blob_sha256 IS NULL
            AND commitment_authority_seq IS NULL
            AND commitment_signer_user_id IS NULL
            AND commitment_signer_root_generation IS NULL
            AND commitment_signer_roster_seq IS NULL
            AND commitment_signer_device_id IS NULL
            AND commitment_signature_algorithm IS NULL
            AND commitment_signature IS NULL
            AND commitment_pq_signature IS NULL
        )
        OR (
            current_blob_sha256 IS NOT NULL
            AND prev_blob_sha256 IS NOT NULL
            AND commitment_authority_seq IS NOT NULL
            AND commitment_signer_user_id IS NOT NULL
            AND commitment_signer_root_generation IS NOT NULL
            AND commitment_signer_roster_seq IS NOT NULL
            AND commitment_signer_device_id IS NOT NULL
            AND commitment_signature_algorithm IS NOT NULL
            AND commitment_signature IS NOT NULL
            AND (
                (commitment_signature_algorithm = 'ed25519' AND commitment_pq_signature IS NULL)
                OR (commitment_signature_algorithm = 'ed25519-mldsa65' AND commitment_pq_signature IS NOT NULL)
            )
        )
    );

CREATE TABLE IF NOT EXISTS audit_log_checkpoints (
    checkpoint_id BIGINT PRIMARY KEY CHECK (checkpoint_id >= 1),
    head_seq BIGINT NOT NULL UNIQUE REFERENCES audit_log (seq) ON DELETE RESTRICT,
    head_entry_hash BYTEA NOT NULL CHECK (octet_length(head_entry_hash) = 32),
    prev_checkpoint_hash BYTEA NOT NULL CHECK (octet_length(prev_checkpoint_hash) = 32),
    checkpoint_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(checkpoint_hash) = 32),
    signer_key_id TEXT NOT NULL,
    signature_algorithm TEXT NOT NULL DEFAULT 'ed25519'
        CHECK (signature_algorithm IN ('ed25519', 'ed25519-mldsa65')),
    signature BYTEA NOT NULL CHECK (octet_length(signature) = 64),
    pq_signature BYTEA CHECK (pq_signature IS NULL OR octet_length(pq_signature) = 3309),
    external_anchor_uri TEXT,
    external_anchor_receipt TEXT,
    captured_at TIMESTAMPTZ NOT NULL,
    CHECK (
        (signature_algorithm = 'ed25519' AND pq_signature IS NULL)
        OR (signature_algorithm = 'ed25519-mldsa65' AND pq_signature IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_audit_log_checkpoints_head_seq
    ON audit_log_checkpoints (head_seq DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_checkpoints_unanchored
    ON audit_log_checkpoints (checkpoint_id ASC)
    WHERE external_anchor_uri IS NULL;
```

*(Note on `0013`: (1) On pre-ADR-005 rows, `current_blob_sha256 IS NULL` and `current_revision` defaults to `1`; per §3.5.1, `veil-server` MUST emit BOTH `CapabilityClaims.current_blob_sha256_hex = None` AND `CapabilityClaims.current_revision = None` whenever `current_blob_sha256 IS NULL` so pre-ADR-005 manifests with `revision > 1` are never locked out before backfill. (2) `fk_opaque_resources_commitment_authority` uses PostgreSQL's default `MATCH SIMPLE` semantics, so `commitment_authority_seq IS NULL` skips FK enforcement on legacy uncommitted rows while guaranteeing referential integrity once committed. (3) `audit_log_checkpoints.checkpoint_id` intentionally uses `BIGINT PRIMARY KEY` rather than `BIGSERIAL` so Story 4 assigns `COALESCE(MAX(checkpoint_id), 0) + 1` and commits with `external_anchor_uri = NULL` under `pg_advisory_xact_lock(AUDIT_LOG_ADVISORY_LOCK_KEY)` (zero external I/O under the lock!), while the outbox worker flushes unanchored rows via `idx_audit_log_checkpoints_unanchored` (§3.5.4). `captured_at` MUST be bound explicitly from `truncate_to_micros(now)` matching `crates/veil-server/src/audit.rs:205`.)*

### 4.2 Zero-Downtime 3-Phase Backwards-Compatible Rollout

Mirroring ADR-003's `VEIL_REQUIRE_PQ_HYBRID_KEM` rollout pattern (`crates/veil-server/src/config.rs:228`), existing deployments upgrade with zero lockouts:

| Rollout Phase | Server Configuration Flags (`[Proposed ADR-005]`) | Compatibility & Upgrade Behavior |
|---|---|---|
| **Phase 1 — Additive Schema & Immediate Stale-WKEK** | `VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION=true` *(default `true`)*<br>`VEIL_REQUIRE_DEVICE_POP=false`<br>`VEIL_REQUIRE_SIGNED_ROSTERS=false`<br>`VEIL_REQUIRE_BLOB_COMMITMENTS=false` | All migrations `0010`–`0013` are nullable/defaulted (uncommitted rows emit both `current_blob_sha256_hex = None` and `current_revision = None`, §3.5.1). Existing v1/v2 clients continue working uninterrupted while stale-WKEK revocation protection activates immediately (existing `rotate-wkek` already clears it). **One-Way DPoP Ratchet:** if a client sends `X-Veil-DPoP` or commitments, the server validates them strictly immediately; once `sessions.device_id IS NOT NULL`, OR the referenced device has `public_key_ed25519 IS NOT NULL`, OR all `>= 1` active devices on the account have `public_key_ed25519 IS NOT NULL`, omitting `X-Veil-DPoP` MUST fail closed (`401 DPOP_PROOF_MISSING`) even while `VEIL_REQUIRE_DEVICE_POP=false`. |
| **Phase 2 — Client Fleet Upgrade & Auto-Bootstrap** | Same flags + audit telemetry logging legacy/unproved requests (`legacy_dpop_absent`, `legacy_roster_absent`, `legacy_commitment_absent`). | **Keystore v3 Precondition:** Upgraded Desktop/CLI clients first migrate v1/v2 devices to Keystore v3 (or enroll a v3 device, locking into the account-wide DPoP one-way ratchet and provisioning `DSK_d` required for `WkekEpochCommitment` and `BlobFreshnessCommitment` signing), then bootstrap `account_root_identities` (`root_generation = 1`) + `DeviceRosterStatement[1, 1]` covering verified active devices, and guide Workspace Owners to sign `WorkspaceAuthorityStatement[1]` (pinning immutable `genesis_wk_version = current_wk_version + 1`, §3.2.1; immediately locking legacy unsigned workspace-level role routes with `409 SIGNED_AUTHORITY_REQUIRED`) + run one `rotate-wkek` to anchor the workspace's one-time genesis `WkekEpochCommitment[genesis_wk_version]` (§3.2.3) and backfill `current_blob_sha256`/`prev_blob_sha256`/`current_revision`/`commitment_*` (§3.5.2). |
| **Phase 3 — Strict Daybreak Tier 2 Fail-Closed** | `VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION=true`<br>`VEIL_REQUIRE_DEVICE_POP=true`<br>`VEIL_REQUIRE_SIGNED_ROSTERS=true`<br>`VEIL_REQUIRE_BLOB_COMMITMENTS=true`<br>`VEIL_REQUIRE_PQ_HYBRID_KEM=true` | Full malicious-server, malicious-storage, stolen-token, and DB-writer defense active. Any unsigned device key, unsigned WKEK epoch, unproved request, stale-WKEK publish/share, legacy unsigned workspace-level role mutation, or uncommitted blob is rejected fail-closed. |

---

## 5. Security Invariants & Threat-Model Verification Matrix

### 5.1 Core Tier-2 Security Invariants

1. **Zero Secret Leakage & Memory Hygiene:** `Ed25519SigningKey` (both `RSK_u` and `DSK_d`) MUST store its 32-byte seed inside swap-pinned `SecretBuffer` (`Purgeable`, `ZeroizeOnDrop`, redacted `Debug`, NO `Serialize`, NO `Clone`), scrub transient stack frames (`scrub_stack_frame()`), and keep `HybridSignedDeviceKeypair` inside a single 128-byte `SecretBuffer` (1 pinned OS page steady-state, 2 pages peak during `unlock_with_policy`, strictly satisfying ADR-003's `<= 3` simultaneous pinned pages budget even on 16 KiB Apple Silicon hosts). Story 1 MUST add **Scenario 8** to `crates/veil-crypto/examples/memory_scrub_harness.rs` and `crates/veil-crypto/tests/memory_scrub_verification.rs` proving **0 residual Ed25519 seed bytes** via Linux `/proc/self/mem` scan and Valgrind `memcheck` (`0 errors`, `0 lost bytes`).
2. **Strict Crate & Sandbox Boundaries:** `#![forbid(unsafe_code)]` remains enforced on `veil-core`, `veil-server`, `veil-storage`, `veil-cli`, and `veil-desktop`, and workspace `unsafe_code = "deny"` (`Cargo.toml:104`) remains enforced on `veil-crypto` with all `unsafe` strictly confined to `crates/veil-crypto/src/memory.rs` (`scripts/audit-unsafe.sh` unchanged). `crates/veil-storage` retains **zero** dependency on `veil-crypto`. Frozen Tauri CSP/capabilities (`crates/veil-desktop/tauri.conf.json`, `crates/veil-desktop/capabilities/desktop-core.json`, `crates/veil-desktop/src/security.rs`) remain untouched.
3. **Strict Ed25519 Canonicality:** All verification paths across `veil-crypto`, `veil-server`, `veil-cli`, and `veil-desktop` MUST use `Ed25519VerifyingKey::verify_strict` (never cofactor-permissive verification) and constant-time digest comparison (`subtle::ConstantTimeEq`).
4. **Fail-Closed Before Plaintext Exposure or Network Key Upload:** Clients MUST reject unverified device rosters, invalid `WkekEpochCommitment`s, or mismatched `blob_ciphertext_sha256` / `current_revision` **before** wrapping any `WKEK`/`DEK`, transmitting any `WorkspaceWrappedDek`, decrypting any blob, or rendering any plaintext.

### 5.2 Complete 11-Finding Daybreak Threat-Model Verification Matrix

Every single Daybreak finding ID enumerated in Epic `#163` (verified verbatim against `Veil/Security Scans/Daybreak/2026-12-09/findings.json`) is mapped below:

| # | Finding ID | Severity | CWE | Finding Title | ADR-005 Pillar & Exact Mitigation | Automated Verification Test | Residual Trust Assumptions |
|---|---|---|---|---|---|---|---|
| 1 | `csf_1f99d136715040910e9c1bb6` | **High** | CWE-345 | Veil clients do not independently authenticate all recipient device keys | **Pillar 1 (§3.1):** Account Root `RSK_u` signs monotonic append-only `DeviceRosterStatement[root_generation, roster_seq]` (intra-generation `root_pk` continuity, immutable `Revoked` tombstones) covering all own & collaborator devices (X25519 + ML-KEM-768 + DPK). Clients verify chain & `IdentityPinStore` before every wrap/share/rotation. | CLI + Desktop integration test: mock server substitutes collaborator's `pk_x25519` or `pk_mlkem768`, drops a revoked tombstone, or mutates `root_pk` -> client fails closed with `DEVICE_ROSTER_UNVERIFIED` / `IDENTITY_KEY_MISMATCH` and uploads zero envelopes. | First-contact TOFU before out-of-band SAS confirmation or workspace-authority pin. |
| 2 | `csf_982899fde44b3f6c0bd696c9` | **High** | CWE-345 | Workspace sharing trusts recipient keys supplied only by the orchestration server | **Pillars 1 & 2 (§3.1–3.2):** `WorkspaceAuthorityStatement` pins every member's `RPK_u` (strict UTF-8 sort, `signer_root_pk` across genesis/Owner/Admin transitions, `409 SIGNED_AUTHORITY_REQUIRED` on legacy workspace-level role routes); each member's `DeviceRosterStatement` binds their active devices; sharing/add-member verifies both chains + SAS/pin before wrapping `WKEK`/`DEK`, and server rejects classical wraps on `strict_pq_hybrid` manifests (`400 PQ_HYBRID_KEM_REQUIRED`). | Integration test: compromised server injects an unauthorized device into `GET /v1/users/{uid}/devices/public-keys` during `add-member` / `rotate-wkek` -> rejected fail-closed before wrap. | Compromise of a Workspace Owner's `RSK_u` (mitigated by separate ephemeral root keystore & multi-owner visibility). |
| 3 | `csf_e93195edf0a2c30d667ee0a8` | **High** | CWE-322, CWE-345 | Client trusts server-supplied recipients when wrapping workspace keys | **Pillar 1 (§3.1):** Workspace create & device listing require verified `DeviceRosterStatement` continuity + anti-PQ-downgrade floor (`device_kem_floors`); pending `#124` devices excluded until root-signed via QR/SAS (with deadlock-free post-`root/reset` & single-device-loss recovery on `POST /v1/identity/roster`). | Integration test: mock server returns an unsigned remote own device or downgrades an `x25519-mlkem768` device to `x25519` during `workspace create` -> rejected fail-closed. | Offline root key loss without Recovery Key triggers break-glass `root_generation` increment & explicit TOFU reset alert requiring out-of-band confirmation (sole-owner workspaces require re-genesis). |
| 4 | `csf_0c6accce4d9abac1393d59e6` | **High** | CWE-345 | CLI team uploads trust the server's workspace key before publishing document keys | **Pillar 2 (§3.2.3):** Mandatory pre-publish gate (including `documents.rs:1385-1412` `update_inner`) verifies `WorkspaceAuthorityStatement` chain (immutable `genesis_wk_version`), chained `WkekEpochCommitment` (`prev_commitment_hash == [0u8; 32]` iff `wk_version == genesis_wk_version`, active-write/adoption vs. stale-recovery `key_chain` liveness rule, `HKDF-SHA256(WKEK, ... || prev_commitment_hash)` key confirmation), AND fetches/verifies/decrypts current manifest *before* uploading any `WorkspaceWrappedDek`. | Integration test: rogue server returns an attacker-generated `WKEK` (or a `WkekEpochCommitment[v+1]` forged by a revoked Admin device) -> client aborts at `WKEK_COMMITMENT_INVALID` / manifest check with **zero** `POST .../envelopes` requests sent; offline Owner recovering stale epoch `v` signed by revoked device succeeds iff `key_chain` unwraps back to pinned `WKEK(local_highest)` with explicit operator warning. | Assumes the active workspace owner/admin signing `WkekEpochCommitment` is honest (pre-revocation compromised `DSK_d` holding `WKEK(v)` is bounded to stale recovery with `key_chain` continuity and explicit operator warning, never silent active adoption). |
| 5 | `csf_a2125475dc11bf5c64ee5655` | **Medium** | CWE-754 | Strict PQ workspace rotation can publish incomplete device coverage | **Pillars 2 & 4 (§3.2.2, §3.4.1–3.4.2):** `rotate_resource_keys` atomically verifies 100% active member-device coverage (`409 ROTATION_ROSTER_INCOMPLETE`), rejects unrevoked classical devices under strict PQ (`409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`), rejects non-members (`409 RECIPIENT_NOT_IN_WORKSPACE`) under the deadlock-free global lock order (including Level 3b `accounts FOR SHARE`), and clients verify `WkekEpochCommitment.recipient_devices_hash` & `wrap_posture == strict_pq_hybrid`. | InMemory + Postgres 16 concurrency test: omit 1 active device or race concurrent member addition / revocation during `POST /v1/keys/rotate` -> server rejects `409 ROTATION_ROSTER_INCOMPLETE` with zero `40P01` deadlocks; client rejects unsigned `all_active_envelopes_pq_hybrid` spoof. | Server can still deny service by refusing rotation commits; cannot silently publish a partial or classical-downgraded epoch. |
| 6 | `csf_faffaeb15245ec363fc29182` | **High** | CWE-287 | Key mutation policy trusts the posture of an unproved device | **Pillar 3 (§3.3):** `require_device_pop` rejects duplicate auth/DPoP headers, verifies Ed25519 `X-Veil-DPoP` (`verify_strict` strictly before `DpopNonceStore` insertion, RFC 3986 path/query with first-`=`/`%3D` & invalid `%XX`/empty `&` rejection, trimmed token & body hashes, ±60s skew) against `device_public_keys.public_key_ed25519`, enforces Phase 2 one-way ratchet (session, referenced device, or account-wide when all active devices have `public_key_ed25519`), binds `sessions.device_id`, rejects `device_id` mismatch (`403 DPOP_DEVICE_MISMATCH`), and passes `Some(&pop.device)` into ALL THREE `device = None` ABAC sites (`http.rs:2612, 2922, 2972`). | Server integration tests: (a) stolen Bearer+TOTP replayed with managed `device_id` without `DSK_d` (or stripping DPoP on a bound/v3 account during Phase 2) -> `401 DPOP_PROOF_MISSING`/`INVALID`; (b) valid DPoP from unmanaged Device A claiming managed Device B -> `403 DPOP_DEVICE_MISMATCH`; (c) unmanaged device calling `roles/revoke` under `Managed`-only `KeyRevoke` ABAC -> `403`; (d) forged sig never populates `dpop_seen_nonces` & valid nonce replay -> `401 DPOP_REPLAY_DETECTED`. | Compromise of `DSK_d` on an unlocked physical device (mitigated by single-`SecretBuffer` Keystore v3 + hardware isolation posture). |
| 7 | `csf_2adbb9518ae6864e627367b8` | **High** | CWE-613 | Device revocation leaves new team documents under the same workspace key | **Pillars 3 & 4 (§3.3.3, §3.4):** `revoke_device_key`, `revoke_all_user_keys` (with TOCTOU fixed-point retry & Level 3b `accounts FOR SHARE` preventing `40P01` vs `register_device_key`/`rotate_password_hash`/`set_account_status` and phantom enrollments), `execute_role_revocation`, and manifest `revoke_resource_envelopes` (`http.rs:5027`) atomically revoke `sessions(device_id)` AND mark affected workspace `WKEK` epochs `stale`. Team-pool creates/rotates AND manifest `/share` fail closed (`409 WKEK_EPOCH_STALE`) until `rotate-wkek` distributes `WKEK(v+1)` to active verified devices; Desktop guides Owner/Admin rotation. | Postgres + InMemory + Desktop/CLI E2E & concurrency test: revoke Device B (or manifest envelope via `/revoke`, or race concurrent `register_device_key` / `rotate_resource_keys` / `rotate_password_hash`) -> Device B's session immediately gets `401`/`403`, new team-pool upload & manifest `/share` return `409 WKEK_EPOCH_STALE` with zero `40P01` deadlocks, `rotate-wkek` transitions `stale -> active`, subsequent upload succeeds under `wk_version + 1` unreadable by Device B. | Already-published documents encrypted under `WKEK(v)` remain decryptable by a revoked device that exfiltrated ciphertext + `WKEK(v)` prior to revocation (fundamental cryptography bound; mitigated for future edits via `rotate-all`). |
| 8 | `csf_663293066e7776631d81cce2` | **Medium** | CWE-294 | Blind storage can present older authentic documents and workspace manifests as current | **Pillar 5 (§3.5.1, §3.5.3):** `opaque_resources` pins `(current_blob_id, current_blob_sha256, prev_blob_sha256, current_revision, commitment_authority_seq, commitment_signer_*, commitment_signature_algorithm, commitment_signature, commitment_pq_signature?)`, signed inside `CapabilityClaims` (emitting both `current_blob_sha256_hex = None` and `current_revision = None` on uncommitted pre-ADR-005 rows). All 12 client read sites verify SHA-256 + unified `current_revision` + local per-resource high-water pin + single-step `prev_blob_sha256` fork detection + write-capable role (`Editor`/`Admin`/`Owner`, rejecting `Viewer`) + writer device roster signature (via Story 3's `/historical-signers/{uid}/roster` for offboarded/revoked writers) before decryption. | CLI + Desktop adversarial storage test (`InMemoryBlobStore` replay proxy): (a) swap current blob with valid ciphertext from an earlier save -> client fails closed with `BLOB_ROLLBACK_DETECTED`; (b) colluding server + `Viewer` forges commitment -> rejected fail-closed; (c) offboard writer & revoke their device -> remaining members still verify and open via `/historical-signers/{uid}/roster`. | Collusion between compromised `veil-server` and blind storage can withhold *unseen* peer writes, but cannot roll a client below its own local `WorkspaceStateStore` v2 high-water pin for either manifests or opened documents. |
| 9 | `csf_c77a1209f13524640eff2a7c` | **Medium** | CWE-345 | In-place saves lack a trusted freshness check | **Pillar 5 (§3.5.2):** Eliminates all 4 production in-place `IfMatch` overwrite/rollback paths (`editor_io.rs` Branch B `2379-2385`, `markdown_wiki.rs` `PromoteLeaf` Step E3 `4852-4871` AND compensating rollback `4949-4955`, plus manifest retries) via crash-safe fresh `OpaqueBlobName::random()` (`IfNotExists`) + `POST /v1/workspaces/{ws}/resources/{res}/commitment` CAS (`current_revision + 1`, write-capable role verified) + post-commit old-blob deletion. | Desktop crash-injection & replay test: (a) inject server `409` after staging or Step E4 manifest failure during `PromoteLeaf` -> live `old_blob_id` untouched & staged blob cleaned; (b) replay pre-save ciphertext on reopen -> rejected with `BLOB_ROLLBACK_DETECTED`. | Crash strictly between server CAS commit and old-blob delete may leave one inert encrypted orphan blob (`unindexed_blobs`). |
| 10 | `csf_44cf4d12bb0c82f5800b7c3f` | **Medium** | CWE-294 | Workspace clients accept previous manifests as current within a key epoch | **Pillar 5 (§3.5.2–3.5.3):** Converts `update_workspace_manifest_with_retry` (Desktop `editor_io.rs:2775-2818` & CLI `documents.rs:2311-2371`) to fresh-blob + CAS `current_revision` (`expected + 1`, matching `manifest.revision`) + `current_blob_sha256`; readers verify `manifest.revision == expected_server_revision` (iff `Some`, preventing pre-backfill lockout on `revision > 1` manifests) AND `>= local_pin` + same-revision equivocation + single-step `prev_blob_sha256` fork detection. | Desktop + CLI test: storage replays `manifest(rev=3)` when server/local pin is `rev=4` -> browsing & manifest mutation abort fail-closed with `MANIFEST_ROLLBACK_DETECTED`; pre-ADR-005 legacy manifest at `rev=7` (`current_blob_sha256 IS NULL`) opens cleanly and backfills on next write. | Same server+storage withholding bound for writes never observed by the local client. |
| 11 | `csf_82f4844518b5386defd74e42` | **Medium** | CWE-345 | Audit chain verification cannot detect rollback by a database writer | **Pillar 5 (§3.5.4):** Dedicated Ed25519 `SignedAuditCheckpoint` (`checkpoint_id = MAX + 1`, `truncate_to_micros(now)`) using a two-phase persist-then-anchor outbox (fast DB `INSERT` with `external_anchor_uri = NULL` under `AUDIT_LOG_ADVISORY_LOCK_KEY`, zero in-lock network I/O; idempotent out-of-lock upload to S3 Object Lock WORM / transparency witness / operator CLI pin with `412` matching-hash recovery & grace-window fail-closed gating) + `REPEATABLE READ` `GET /v1/admin/audit-log/checkpoint` + `verify_audit_chain_segment` & checkpoint-hash continuity check. | Postgres integration test: append 20 events, persist & anchor checkpoint at `seq=20` to mock WORM sink (testing crash between S3 `PUT` and DB `UPDATE` recovers idempotently on `412`), directly `DELETE FROM audit_log WHERE seq > 10` (or rewrite from `seq=1` / truncate `audit_log_checkpoints`) -> verifier fails closed with `AuditRollbackDetected`. | (1) Deploying without an external WORM sink or independent operator pin provides **zero** DB-writer truncation protection. (2) Full server host compromise exposing `VEIL_AUDIT_CHECKPOINT_SIGNING_KEY` allows forging new checkpoints, so immutability of already-anchored history relies strictly on the external WORM sink's Object Lock Compliance / witness / operator pin. (3) Events written strictly between the last external checkpoint and compromise can be truncated unless `VEIL_AUDIT_CHECKPOINT_INTERVAL_EVENTS=1` with short outbox flush is configured. |

---

## 6. Rollout, Verification & Sequenced Implementation Story Decomposition

### 6.1 Story Dependency DAG

```text
               ┌──────────────────────────────────────────────────────────┐
               │ ADR-005 Approved (This Design PR — Part of Epic #163)    │
               └────────────────────────────┬─────────────────────────────┘
                                            ▼
               ┌──────────────────────────────────────────────────────────┐
               │ Story 1: Crypto Signing, Keystore v3, DPoP & Session     │
               │          Device Binding (Migration 0010)                 │
               │          Closes: csf_faffaeb15245ec363fc29182            │
               └──────────┬─────────────────────────┬─────────────────────┘
                          ▼                         ▼
┌────────────────────────────────────┐  ┌─────────────────────────────────────────┐
│ Story 2: Stale-WKEK Enforcement,   │  │ Story 3: Account Root Identity, Signed  │
│          Roster-Complete Rotation  │──┼►         Rosters, Workspace Authority,  │
│          & Desktop UX (Mig. 0011)  │  │          WKEK Commitments, Historical   │
│ Closes: csf_2adbb951, csf_a2125475 │  │          Signers & #124 Hook (Mig. 0012)│
└─────────────────┬──────────────────┘  │ Closes: csf_1f99d136, csf_982899fd,     │
                  │   (merges first)    │         csf_e93195ed, csf_0c6accce      │
                  └──────────┬──────────┴───────────────────┬─────────────────────┘
                             ▼                              │
               ┌────────────────────────────────────────────┴─────────────┐
               │ Story 4: Blind-Storage Anti-Rollback Commitments &       │
               │          External Audit Anchoring (Migration 0013)       │
               │ Closes: csf_66329306, csf_c77a1209, csf_44cf4d12,        │
               │         csf_82f48445                                     │
               └──────────────────────────────────────────────────────────┘
```

*(Story 2 [`0011`, adding `wkek_epoch_status`] and Story 3 [`0012`, referencing `wkek_epoch_status` in `POST /v1/identity/root/reset`] can be developed in parallel once Story 1 merges, with **Story 2 (`0011`) merging to `main` before Story 3 (`0012`)** so migration ordering and `root/reset` stale-WKEK transitions land cleanly. Story 4 [`0013`] builds cleanly on Story 1's DPoP writer signatures, Story 2's manifest stale-WKEK lifecycle, and Story 3's `workspace_authority_statements` + `/historical-signers/{user_id}/roster` endpoint.)*

### 6.2 Independently Mergeable Implementation Stories (Ready for GitHub Issue Creation)

| Story | Scope & Crate Ownership | Migration & Findings Closed | Concrete Verifiable Acceptance Criteria |
|---|---|---|---|
| **Story 1**<br>*Crypto Signing Primitives, Keystore v3, Per-Request DPoP & Session-Device Binding* | **Crates:** `veil-crypto`, `veil-core`, `veil-server`, `veil-cli`, `veil-desktop`<br>**No `veil-storage` or frozen CSP changes** | **Migration:** `0010_dpop_and_session_device_binding.sql`<br>**Closes:** `csf_faffaeb15245ec363fc29182` | 1. Wire `ed25519-dalek` in `veil-crypto/src/signing.rs` using swap-pinned `SecretBuffer` + `verify_strict` + `scrub_stack_frame()`; update `RUSTSEC-2026-0620` rationale in both `deny.toml:29` and `.cargo/audit.toml:22-25`; pass Scenario 8 `/proc/self/mem` + Valgrind `memcheck` (`0` leaked bytes, `<= 3` pinned pages).<br>2. Add `EncryptedDeviceKeystore` v3 (`128B` single-`SecretBuffer` plaintext: 1 page steady-state, 2 pages peak during unlock) with 100% v1/v2 backward compatibility.<br>3. Add `require_device_pop` middleware (duplicate header rejection, strict RFC 3986 path/query canonicalization with first-`=`/`%3D` & invalid `%XX`/non-UTF-8/empty `&` rejection, trimmed token hashing, **`verify_strict` strictly before `DpopNonceStore` insertion** on both `require_device_pop` and `POST /v1/devices/enroll` `device_self_pop_sig_b64`, Phase 2 one-way DPoP ratchet including account-wide trigger when all active devices have `public_key_ed25519 IS NOT NULL`, `/rotate-credentials` & `/refresh` DPoP rules with empty Bearer hash on `/refresh`), `DpopNonceStore` (InMemory + Postgres, without FK on `dpop_seen_nonces.device_id`), `sessions.device_id` (`ON DELETE SET NULL`) binding (locking `device_public_keys FOR SHARE` before `UPDATE sessions`) + revocation cascade, fix `verify_caller_active_device` & ALL THREE `device = None` ABAC sites (`http.rs:2612, 2922, 2972` passing `Some(&pop.device)`), and `VEIL_REQUIRE_DEVICE_POP` flag + OpenAPI sync.<br>4. Consolidate `VeilApiClient` (fixing `list_workspace_roles` & `get_user_device_public_keys_page` bypasses) and wire `veil-desktop` RAM `unlocked_vault` + `veil-cli` DPoP signing with zero extra Desktop passphrase prompts. |
| **Story 2**<br>*Mandatory Stale-WKEK Epoch Enforcement, Atomic Roster-Complete Rotation & Desktop UX* | **Crates:** `veil-core`, `veil-server`, `veil-cli`, `veil-desktop` (Rust + TS UI)<br>**No `veil-storage` or frozen CSP changes** | **Migration:** `0011_stale_wkek_epoch_enforcement.sql`<br>**Closes:** `csf_2adbb9518ae6864e627367b8`, `csf_a2125475dc11bf5c64ee5655` | 1. Atomic `active -> stale` WKEK transition in `revoke_device_key` & `revoke_all_user_keys` (with TOCTOU fixed-point retry loop), `execute_role_revocation`, and manifest `revoke_resource_envelopes` (`http.rs:5027`) with Postgres + InMemory parity, strictly enforcing the deadlock-free global lock hierarchy (`workspace_role_lock -> manifest -> doc -> Level 3b accounts FOR SHARE in revoke_device_key / revoke_all_user_keys -> sorted device_public_keys -> wrapped_key_envelopes / sessions -> step_up_assertions`, including refactoring `rotate_resource_keys` `store.rs:7023-7093` to verify sorted devices before `UPDATE wrapped_key_envelopes`).<br>2. Fail-closed `409 WKEK_EPOCH_STALE` on team-pool creates/rotations AND manifest `share_resource_envelopes` (`VEIL_ENFORCE_STALE_WKEK_ON_REVOCATION` default `true`), while preserving read access (`GET /v1/keys/envelopes/{resource_id}`, `POST /v1/keys/envelopes/retrieve`) for `rotate-wkek`; expose `wkek_epoch_status` in `KeyEnvelopeAccessResponse`.<br>3. Atomic roster-completeness & strict-PQ validation inside `rotate_resource_keys` (`409 ROTATION_ROSTER_INCOMPLETE`, `409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION`, `409 RECIPIENT_NOT_IN_WORKSPACE`).<br>4. Add Desktop Tauri IPC (`rotate_workspace_wkek`, `list_account_devices`, `revoke_account_device`), `HubAlertBanner` stale-WKEK banner, guided `"Refresh Workspace Keys"` modal (`JitAuthCoordinator`), interactive `Settings -> Devices` tab, friendly error mappings, and CLI `workspace status` / enhanced `device revoke`. All Rust + Node 22 UI tests pass with zero `innerHTML`. |
| **Story 3**<br>*Account Root Identity, Signed Device Rosters, Workspace Authority, WKEK Commitments, Historical Signers & `#124` Pairing Hook* | **Crates:** `veil-crypto`, `veil-core`, `veil-server`, `veil-cli`, `veil-desktop`<br>**No `veil-storage` or frozen CSP changes** | **Migration:** `0012_signed_rosters_and_workspace_authority.sql`<br>**Closes:** `csf_1f99d136715040910e9c1bb6`, `csf_982899fde44b3f6c0bd696c9`, `csf_e93195edf0a2c30d667ee0a8`, `csf_0c6accce4d9abac1393d59e6` | 1. Implement canonical binary transcript codecs/verifiers for `DeviceRosterStatement` (with `root_generation`, intra-generation `root_pk` continuity, append-only device sets with immutable `Revoked` tombstones), `WorkspaceAuthorityStatement` (immutable `genesis_wk_version`, strict ascending UTF-8 `members` sort + duplicate rejection, `signer_root_pk` enforcement across genesis/Owner/Admin transitions, `authority_statement_hash`), and `WkekEpochCommitment` (`prev_commitment_hash == [0u8; 32]` iff `wk_version == authority_statement[1].genesis_wk_version`, strict sorted `recipient_devices_hash`, `HKDF-SHA256` key confirmation binding `prev_commitment_hash`, `signer_root_generation`, `signer_roster_seq`) in `veil-crypto`.<br>2. Add `account_root_identities`, `device_roster_statements`, `workspace_authority_statements` (with `genesis_wk_version`), `workspace_wkek_epoch_commitments` (with Phase-2 PQ `CHECK` constraints), `pending_approval` device status, ALL §3.6 Pillar 1/2 endpoints (`POST /v1/identity/root`, `POST /v1/identity/roster` with scoped `pending_approval` DPoP recovery rule, `POST /v1/identity/root/reset` obeying Level 3b `accounts FOR SHARE`, `GET/POST /v1/workspaces/{ws}/authority`, `GET /v1/workspaces/{ws}/wkek-commitment`, AND read-only **`GET /v1/workspaces/{ws}/historical-signers/{user_id}/roster`**), legacy workspace-level role route lockout (`409 SIGNED_AUTHORITY_REQUIRED`), manifest `/share` strict-PQ gate (`400 PQ_HYBRID_KEM_REQUIRED`), `VEIL_REQUIRE_SIGNED_ROSTERS` flag, and OpenAPI sync.<br>3. Add separate root keystore (`<config-dir>/identities/<uid>.root.keystore.json`), `IdentityPinStore` (`identity_pins.json`, `>= 15B`/20B SAS with `u8(sig_alg) \|\| u64_be(len(RPK_u))`), algorithm-labeled offline 256-bit Recovery Key + single-device-loss & break-glass post-reset recovery ceremony, `#124` QR/SAS pairing (`approve_paired_device` IPC + `veil device pair-init/pair-approve`), and mandatory pre-publish WKEK (active-write/adoption vs. stale/historical `key_chain` recovery + operator confirmation warning) + manifest verification gate across all CLI (including `documents.rs:1385-1412` `update_inner`) & Desktop write paths. |
| **Story 4**<br>*Blind-Storage Freshness Commitments & External Audit-Log Checkpointing* | **Crates:** `veil-crypto`, `veil-core`, `veil-server`, `veil-cli`, `veil-desktop`<br>**`veil-storage` remains 100% crypto-free and untouched** | **Migration:** `0013_blob_commitments_and_audit_checkpoints.sql`<br>**Closes:** `csf_663293066e7776631d81cce2`, `csf_c77a1209f13524640eff2a7c`, `csf_44cf4d12bb0c82f5800b7c3f`, `csf_82f4844518b5386defd74e42` | 1. Add `current_blob_sha256`, `prev_blob_sha256`, unified `current_revision`, `commitment_authority_seq` (with composite FK), `commitment_signer_user_id`, `commitment_signer_root_generation`, `commitment_signer_roster_seq`, `commitment_signer_device_id`, `commitment_signature_algorithm`, `commitment_signature`, and optional `commitment_pq_signature` (with strict atomicity `CHECK` including `current_blob_sha256 IS NULL` in the uncommitted branch, emitting both `current_blob_sha256_hex = None` and `current_revision = None` on uncommitted pre-ADR-005 rows) to `opaque_resources` & signed `CapabilityClaims`, plus CAS endpoint `POST /v1/workspaces/{ws}/resources/{res}/commitment` and `VEIL_REQUIRE_BLOB_COMMITMENTS` flag.<br>2. Convert all 4 production in-place `IfMatch` overwrite/rollback paths (`editor_io.rs` Branch B save, `markdown_wiki.rs` `PromoteLeaf` Step E3 AND compensating rollback `4949-4955`, `update_workspace_manifest_with_retry` in Desktop & CLI) to crash-safe fresh-blob staging (`IfNotExists`) + server CAS + post-commit old-blob deletion.<br>3. Wire shared `verify_fetched_blob_commitment` (verifying write-capable role at `WorkspaceAuthorityStatement[authority_seq]` — rejecting `Viewer` — and active signer device at `(signer_root_generation, signer_roster_seq)` via Story 3's `/historical-signers/{uid}/roster`, pinning `last_commitment_authority_seq`, and enforcing single-step `prev_blob_sha256` fork detection) & `verify_opened_manifest_commitment` (`manifest.revision == expected_server_revision` iff `Some`, plus local pin monotonicity) across all 12 verified read sites.<br>4. Implement `audit_log_checkpoints` (`BIGINT` `COALESCE(MAX+1)` with two-phase persist-then-anchor outbox: zero external I/O under `AUDIT_LOG_ADVISORY_LOCK_KEY`, idle/empty tick skip, `truncate_to_micros(now)`, partial index `idx_audit_log_checkpoints_unanchored`, idempotent S3 `412` matching-hash recovery & grace-window fail-closed gating), `SignedAuditCheckpoint`, pluggable `AuditCheckpointSink` (S3 Object Lock WORM + witness webhook + CLI local pin), `verify_audit_chain_segment` in `audit.rs`, and `REPEATABLE READ` `GET /v1/admin/audit-log/checkpoint` verifying `checkpoint_id` & `checkpoint_hash` continuity against the external WORM anchor. |

---

## 7. Consequences & Trade-Offs

### Positive
- **Server-Independent Key & Authority Authenticity:** Upgrades Veil from honest-but-curious confidentiality to cryptographic resistance against a compromised orchestration server substituting recipient keys, injecting devices, downgrading PQ posture, or forging `WKEK` epochs.
- **Physical Device Possession & Forward-Secrecy Hygiene:** Eliminates Bearer+TOTP device-posture spoofing (`csf_faffaeb1...`) and closes the post-revocation team-pool key reuse window (`csf_2adbb951...`) with calm, jargon-free guided rotation in `veil-desktop`.
- **Crash-Safe Storage & Audit Anti-Rollback:** Eliminates blind-storage replay across all 5 storage backends without breaking `veil-storage`'s zero-crypto boundary, preserves readability after member offboarding/device revocation, and defeats DB-writer audit-log tail truncation via external WORM anchoring.
- **Zero-Downtime Rolling Upgrade & Mobile Readiness:** Additive `0010`–`0013` migrations, feature-flagged rollout with a one-way DPoP ratchet, canonical binary transcripts, and native Epic `#124` QR/SAS pairing hooks allow clean incremental rollout across Desktop, CLI, and future iOS/Android clients.

### Trade-Offs & Operational Costs
- **Wire & Per-Request Overhead:**
  - `X-Veil-Device-Id` + `X-Veil-DPoP` adds ~140 bytes of ASCII headers and one Ed25519 sign/verify (~30–60 microseconds) plus one `dpop_seen_nonces` indexed insert per sensitive API request.
  - `DeviceRosterStatement` and `WorkspaceAuthorityStatement` chains add ~200–1,400 bytes per active device/member on sync; incremental delta fetching (`since_roster_seq` / `since_authority_seq`) keeps routine traffic minimal.
- **Extra Server Round-Trip on Standard Saves & Manifest Updates:** Replacing all 4 production in-place `IfMatch` overwrite/rollback paths with fresh-blob staging + `POST .../commitment` adds one lightweight authenticated JSON CAS call per save/manifest mutation in exchange for crash-safe anti-rollback guarantees across all 5 cloud storage backends.
- **Keystore & User Ceremony UX:**
  - Keystore v3 grows from 96B to 128B sealed plaintext retained directly in a single `SecretBuffer` (**1 swap-pinned OS page steady-state, 2 pages peak during unlock**, zero `RLIMIT_MEMLOCK` regression even on 16 KiB Apple Silicon hosts).
  - Separating `RSK_u` into `<config-dir>/identities/<user_id>.root.keystore.json` requires a brief passphrase unlock during rare root operations (pairing a new device, revoking a device, modifying workspace owners) while keeping daily document open/edit/save completely frictionless via the RAM-cached v3 `unlocked_vault`.
- **Phase 2 Post-Quantum Signature Roadmap (`ed25519-mldsa65`):**
  - Database columns (`pq_signing_pk`, `pq_signature`) with strict length/consistency `CHECK` constraints and wire algorithm tags (`ed25519-mldsa65 = 2`) are provisioned now so activating `fips204 = { version = "0.5", default-features = false, features = ["ml-dsa-65"] }` on long-lived Account Root and Workspace Authority chains requires zero schema breaking changes once `cargo deny --locked check` vetting completes. Short-lived per-request `X-Veil-DPoP` headers remain compact Ed25519 unless CRQCs approach real-time (~60s) forgery capability.
