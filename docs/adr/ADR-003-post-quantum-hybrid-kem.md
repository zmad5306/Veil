# ADR-003: Post-Quantum Cryptographic Hardening (Hybrid X25519 + ML-KEM-768)

- **Status:** Accepted
- **Date:** 2026-12-08
- **Issue / Story:** `#114` (Companion Client/Desktop Story `#115`, Milestone #6)
- **Standards:** NIST FIPS 203 (ML-KEM-768), RFC 7748 (X25519), RFC 5869 (HKDF-SHA256), IETF/CFRG Hybrid KEM Combiner principles
- **HLR Traceability:** HLR §1 (*Zero-Knowledge Cryptography*), HLR §2 (*Zero-Knowledge / Memory-Only Pipeline*), HLR §3 (*Key Hierarchy & Rotation*), HLR §4 (*Envelope Encryption & Key Vault*), HLR §7 (*Post-Quantum Readiness*)
- **Deciders:** Veil Core Cryptography & Security Engineering

---

## 1. Context & Post-Quantum Threat Model

Veil's zero-knowledge architecture protects confidentiality across three distinct cryptographic layers:

| Layer | Primitives | Quantum Threat Analysis | Action in Milestone #6 |
|---|---|---|---|
| **Symmetric Payload, Metadata & KEK Hierarchy** | `AES-256-GCM`, `ChaCha20-Poly1305`, `Argon2id`, `HKDF-SHA256`, `WKEK -> DEK` (`WorkspaceWrappedDek`), `WKEK` chain links (`WrappedWorkspaceKeyLink`) | Grover's algorithm provides at most a quadratic speedup against brute-force search. 256-bit symmetric keys and 256-bit hash digests retain **~128 bits of post-quantum security** (NIST Security Category 5/3 equivalent), which remains computationally infeasible even against a cryptographically relevant quantum computer (CRQC). | **No primitive replacement needed.** Preserved intact with zero blob re-encryption required. |
| **Asymmetric Device Key Wrapping (`wrapped_key_envelopes`)** | Ephemeral-static `X25519` ECDH + `HKDF-SHA256` + AEAD sealing 256-bit `WKEK`s and restricted per-file `DEK`s | **Primary Harvest-Now, Decrypt-Later (HNDL) target.** Shor's algorithm solves the elliptic-curve discrete logarithm problem on Curve25519 in polynomial time. An adversary who harvests PostgreSQL `wrapped_key_envelopes` alongside blind cloud storage blobs today could later recover `WKEK`/`DEK` keys once a CRQC exists and retroactively decrypt long-lived sensitive archives. | **Upgraded to Hybrid `X25519 + ML-KEM-768` (NIST FIPS 203).** |
| **Short-Lived Capability Signatures** | `Ed25519` 5-minute capability claims & session authorization tokens | Signatures cannot be retroactively forged to decrypt previously harvested ciphertext. An adversary needs a CRQC *in real time* within the 5-minute TTL window to forge a valid capability claim, placing short-lived capability claims **outside HNDL scope**. | **Intentionally out of HNDL scope** for Milestone #6; future optional **ML-DSA (FIPS 204)** hybrid capability signatures are reserved as an independent follow-on phase. |

### Why Hybrid `X25519 + ML-KEM-768` (Not Pure PQ Alone)?

1. **HNDL Elimination (NIST Security Category 3):** `ML-KEM-768` (NIST FIPS 203) targets NIST Category 3 (~192-bit classical / ~AES-192 quantum equivalent) with compact wire sizes (1,184-byte public key, 1,088-byte ciphertext) and sub-millisecond encapsulation/decapsulation.
2. **Classical Defense-in-Depth:** Combining `ML-KEM-768` with RFC 7748 `X25519` via an IND-CCA2 dual-secret combiner ensures confidentiality holds as long as **either** Curve25519 ECDH **or** Module-LWE (`ML-KEM-768`) remains unbroken — hedging both future quantum attacks and any unexpected classical cryptanalytic advance against lattice schemes.
3. **`O(1)` Workspace PQ Upgrade:** Because Veil's team-pool documents use symmetric `WKEK -> DEK` (`WorkspaceWrappedDek`), rotating a workspace's `WKEK` once (`veil workspace rotate-wkek`) upgrades all recipient `WKEK` envelopes to Hybrid `X25519 + ML-KEM-768` with **zero cloud blob re-encryption**.

---

## 2. Architecture Overview

```text
┌───────────────────────────────────────────────────────────────────────────┐
│ Recipient Device (Keystore v2 — Swap-Pinned SecretBuffer, ZeroizeOnDrop)  │
│  - X25519 secret scalar (32B)      ──► X25519PublicKey (32B)              │
│  - ML-KEM-768 FIPS 203 seed (64B)  ──► MlKem768PublicKey (1,184B)         │
│    (d || z); dk (2,400B) expanded      validated via FIPS 203 §7.2        │
│    strictly on demand & zeroized                                          │
└───────────────────────────────┬───────────────────────────────────────────┘
                                │ POST /v1/devices/enroll
                                │ algorithm = "x25519-mlkem768"
                                ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ Veil Orchestration Server (veil-server — PostgreSQL Migration 0007)       │
│  - device_public_keys: public_key_x25519 (32B) + public_key_mlkem768      │
│    (NULL | 1,184B), strict algorithm/column CHECK constraints             │
│  - wrapped_key_envelopes: ephemeral_public_key (32B) + kem_ciphertext     │
│    (NULL | 1,088B), strict wrap_algorithm/column CHECK constraints        │
│  - Unconditional No-Silent-Downgrade: rejects classical wrap for hybrid   │
│    device & hybrid wrap for classical device (400 WRAP_ALGORITHM_DEVICE_  │
│    MISMATCH)                                                              │
│  - Optional VEIL_REQUIRE_PQ_HYBRID_KEM=true -> fail-closed 400            │
│    PQ_HYBRID_KEM_REQUIRED on classical enrollments & classical envelopes  │
└───────────────────────────────┬───────────────────────────────────────────┘
                                │ Sender wraps WKEK / restricted DEK
                                ▼
┌───────────────────────────────────────────────────────────────────────────┐
│ IND-CCA2 Hybrid KEM Combiner (veil-crypto — workspace unsafe_code="deny") │
│  1. Ephemeral-static X25519 ECDH (contributory check)  -> ss_x25519 (32B) │
│  2. ML-KEM-768 Encaps(pk_mlkem) -> (ct_mlkem 1,088B, ss_mlkem 32B)        │
│  3. Swap-pinned SecretBuffer: ikm = ss_mlkem (32B) || ss_x25519 (32B)     │
│  4. HKDF-SHA256(salt, ikm, info) -> 32B AEAD KEK                          │
│     info binds: domain || env_ver (u16 BE) || [alg_id] || [scope_id]      │
│                 || SHA256(ct_mlkem) || SHA256(pk_mlkem)                   │
│                 || eph_x25519_pk || rec_x25519_pk                         │
│  5. AEAD(KEK, fresh 96-bit nonce, canonical length-prefixed AAD, WKEK/DEK)│
│  6. Immediate zeroization of ss_mlkem, ss_x25519, ikm, KEK, dk + stack    │
└───────────────────────────────────────────────────────────────────────────┘
```

### Algorithm Identifiers

| Layer | Identifier | Status |
|---|---|---|
| Device Key (Legacy) | `"x25519"` | Preserved for backward-compatible rolling migration (rejected when `VEIL_REQUIRE_PQ_HYBRID_KEM=true`) |
| Device Key (Hybrid PQ) | `"x25519-mlkem768"` | Recommended default (`public_key_x25519`: 32B + `public_key_mlkem768`: 1,184B) |
| Wrap Suite (Classical AES) | `"x25519-hkdf-sha256-aes-256-gcm"` (wire ID `1`) | Preserved for legacy classical devices |
| Wrap Suite (Classical ChaCha) | `"x25519-hkdf-sha256-chacha20-poly1305"` (wire ID `2`) | Preserved for legacy classical devices |
| Wrap Suite (Hybrid AES) | `"x25519-mlkem768-hkdf-sha256-aes-256-gcm"` (wire ID `3`) | Hybrid PQ (`kem_ciphertext`: 1,088B) |
| Wrap Suite (Hybrid ChaCha) | `"x25519-mlkem768-hkdf-sha256-chacha20-poly1305"` (wire ID `4`) | Hybrid PQ (`kem_ciphertext`: 1,088B) |

---

## 3. Architectural Decision

### 3.1 Pure-Safe Rust FIPS 203 Implementation (`fips203 = "0.5"`)
- `veil-crypto` adopts `fips203 = { version = "0.5", default-features = false, features = ["ml-kem-768"] }`.
- Selection criteria verified:
  - Pure Rust, `#![deny(unsafe_code)]`, `#![no_std]`, **zero heap allocations**, MSRV `1.85` (exact match with Veil workspace), MIT OR Apache-2.0 dual-licensed.
  - Constant-time arithmetic (`subtle`), zeroize-enabled (`zeroize`, `sha3/zeroize`), compatible with Veil's `rand = "0.8"` / `rand_core 0.6`, tested against NIST ACVP, Wycheproof, and CCTV test vectors.
  - Enforces FIPS 203 §7.2 encapsulation-key validation (`EncapsKey::try_from_bytes`) rejecting any non-canonical 12-bit polynomial coefficient `>= q = 3329`.
- `crates/veil-crypto` inherits the workspace `unsafe_code = "deny"` lint and keeps all `unsafe` strictly confined to `crates/veil-crypto/src/memory.rs` (zero additions to `scripts/audit-unsafe.sh` `AUDITED_FILES`), while `veil-core`, `veil-server`, `veil-cli`, `veil-desktop`, and `veil-storage` enforce `#![forbid(unsafe_code)]` and `veil-storage` continues to have **zero** dependency on `veil-crypto`.

### 3.2 Exact IND-CCA2 Hybrid KEM Combiner Specification
To achieve IND-CCA2 security and prevent key-substitution, ciphertext-malleability, and cross-suite downgrade attacks, `wrap_key_hybrid_with_options` and `unwrap_key_hybrid_with_policy` execute the following exact steps:

1. **Key Agreement / Encapsulation:**
   - Validate recipient `MlKem768PublicKey` (exact 1,184 bytes, FIPS 203 §7.2 mod-`q` check).
   - Generate ephemeral `X25519SecretKey` inside swap-pinned `SecretBuffer` under `effective_policy`, derive `eph_x25519_pk`, compute contributory `ss_x25519` (32 bytes, low-order points rejected), and immediately drop `ephemeral_secret`.
   - Perform ML-KEM-768 encapsulation (`encaps_key.try_encaps_with_rng(&mut OsRng)`) yielding `(ct_mlkem: 1,088B, ss_mlkem: 32B)` (wrapping `SharedSecretKey::into_bytes()` immediately in `Zeroizing<[u8; 32]>`).
2. **Swap-Pinned Combined IKM:**
   - Allocate a single 64-byte swap-pinned `SecretBuffer` (`ikm`):
     ```text
     ikm = ss_mlkem (32 bytes) || ss_x25519 (32 bytes)
     ```
   - Immediately zeroize and drop both 32-byte component shared secrets.
3. **Domain-Separated Context-Bound HKDF-SHA256 Key Derivation:**
   - `salt = b"veil-v1-hybrid-x25519-mlkem768-kem-salt"`
   - `info = b"veil-v1-hybrid-x25519-mlkem768-kem-wrap" || envelope_version (u16 BE) || [algorithm.id()] || [scope.id()] || SHA256(ct_mlkem) || SHA256(pk_mlkem) || eph_x25519_pk || rec_x25519_pk`
   - Expand a 32-byte AEAD wrapping KEK directly into a swap-pinned `SecretBuffer`, zeroize the temporary HKDF PRK, scrub the transient stack frame, and immediately drop and zeroize `ikm`.
   - **Combiner & SHA-256 Pre-Hash Collision Bound Note:** Including `envelope_version` and `scope.id()` aligns HKDF `info` domain separation with the classical `derive_kem_wrapping_key` layout. Pre-hashing the fixed-length 1,088-byte `ct_mlkem` and 1,184-byte `pk_mlkem` with SHA-256 keeps `info` compact (172 bytes) with a 128-bit classical collision bound (~85-bit quantum BHT bound, well above practical attack feasibility and reinforced because ML-KEM-768 itself provides IND-CCA2 implicit rejection on any 1-bit ciphertext modification and AEAD AAD also binds the full envelope header and caller context).
4. **Authenticated Key Wrapping with Canonical Length-Prefixed AAD:**
   - Generate a fresh 96-bit CSPRNG nonce (`OsRng`).
   - Construct canonical AAD binding:
     - `ENVELOPE_AAD_DOMAIN` (`b"veil-v1-wrapped-key-envelope-aad"`)
     - `envelope_version` (`u16` BE), `algorithm.id()` (`u8`), `scope.id()` (`u8`), `key_version` (`u32` BE)
     - `eph_x25519_pk` (32B), `rec_x25519_pk` (32B)
     - `SHA256(ct_mlkem)` (32B), `SHA256(pk_mlkem)` (32B)
     - Length-prefixed (`u64` BE) caller context AAD (`WorkspaceKeyEnvelope` binds `format_version`, `workspace_key_version`, `workspace_id`, `recipient_device_id`; `FileKeyEnvelope` binds `format_version`, `payload_cipher_suite`, `file_key_version`, `workspace_id`, `resource_id`, `recipient_device_id`).
   - AEAD-encrypt the 32-byte `WKEK` or `DEK` in place inside a swap-pinned `SecretBuffer` using `AES-256-GCM` (`algorithm = 3`) or `ChaCha20-Poly1305` (`algorithm = 4`).
5. **Immediate Zeroization & Pinned-Page Quota Discipline:**
   - Every intermediate (`ephemeral_secret`, `ss_mlkem`, `ss_x25519`, `ikm`, `wrapping_key`, `seal_buf`, and expanded `DecapsKey`) is scoped tightly so peak simultaneous pinned pages stay `<= 3` pages (`12 KiB`), remaining well within standard unprivileged `RLIMIT_MEMLOCK` limits (`64 KiB`).

### 3.3 64-Byte FIPS 203 `(d || z)` Seed Storage Rationale
- NIST FIPS 203 §7.1 defines ML-KEM-768 key generation deterministically from a 64-byte seed `(d || z)` (`d: 32B`, `z: 32B`), whereas the expanded decapsulation key (`dk`) is 2,400 bytes.
- Storing **only the 64-byte `(d || z)` seed** in `MlKem768SecretSeed` (swap-pinned `SecretBuffer`, `Zeroize`, `ZeroizeOnDrop`, `Purgeable`, `ConstantTimeEq`, redacted `Debug`, NEVER `Serialize`):
  1. Keeps device private key material ultra-compact (32B X25519 scalar + 64B ML-KEM seed = 96 bytes total in `version: 2` `.keystore.json` — a single OS memory page).
  2. Guarantees by construction that `dk` is always mathematically consistent with `ek` and `z` (eliminating malformed or tampered 2,400-byte `dk` injection attacks).
  3. Expands `DecapsKey` strictly on demand on the stack inside a private decapsulation helper (`KG::keygen_from_seed(d, z)`), invokes `dk.try_decaps(&ct)`, copies the 32B shared secret into a swap-pinned `SecretBuffer`, and immediately zeroizes `d`, `z`, `DecapsKey`, the temporary shared-secret array, and the transient stack frame (`#[inline(never)] scrub_stack_frame()`) before returning.
  4. Supports deterministic derivation from a client master key (`HybridClientKeyPair::derive_from_master_key`) as well as fresh OS CSPRNG generation (`HybridClientKeyPair::generate`).

### 3.4 Unified `WrappedKeyEnvelope` & Wire/Database Backward Compatibility
- `WrappedKeyEnvelope` adds `#[serde(default, skip_serializing_if = "Option::is_none")] pub kem_ciphertext: Option<Vec<u8>>`.
  - Classical envelopes omit `kem_ciphertext` (`None`), preserving 100% JSON and database backward compatibility.
  - Classical `wrap_key*` / `unwrap_key*` **fail closed** on any hybrid algorithm or `kem_ciphertext.is_some()`.
  - Hybrid `wrap_key_hybrid*` / `unwrap_key_hybrid*` **fail closed** on any classical algorithm or missing/wrong-length `kem_ciphertext`.
- Additive PostgreSQL migration `crates/veil-server/migrations/0007_post_quantum_hybrid_kem.sql` (plain semicolon-separated idempotent `ALTER TABLE` statements registered in `EMBEDDED_MIGRATIONS`):
  - `device_public_keys`: adds `public_key_mlkem768 BYTEA` (`NULL` or exact `1184` bytes), expands `algorithm` CHECK to `('x25519', 'x25519-mlkem768')`, and enforces `CHECK ((algorithm = 'x25519' AND public_key_mlkem768 IS NULL) OR (algorithm = 'x25519-mlkem768' AND public_key_mlkem768 IS NOT NULL))`.
  - `wrapped_key_envelopes`: adds `kem_ciphertext BYTEA` (`NULL` or exact `1088` bytes), expands `wrap_algorithm` CHECK to all 4 suites, and enforces `CHECK` requiring `kem_ciphertext IS NOT NULL` iff `wrap_algorithm` is hybrid.

---

## 4. Security Invariants Enforced

1. **No Silent Downgrade (Client & Server Enforced):**
   - Both `InMemoryKeyVaultStore` and `PostgresKeyVaultStore` validate recipient device algorithm against envelope `wrap_algorithm` on every envelope write (`create`, `share`, `rotate`):
     - Hybrid wrap targeting a classical `x25519` device -> **ALWAYS REJECTED** (`400 WRAP_ALGORITHM_DEVICE_MISMATCH`).
     - Classical wrap targeting a hybrid `x25519-mlkem768` device -> **ALWAYS REJECTED** (`400 WRAP_ALGORITHM_DEVICE_MISMATCH`).
   - Clients additionally pin and verify their own local devices returned by `GET /v1/devices` (and `POST /v1/devices/enroll`) against the local AEAD-authenticated `EncryptedDeviceKeystore` so a compromised server cannot silently downgrade or substitute a local device's public key.
2. **Fail-Closed Organization PQ Policy (`VEIL_REQUIRE_PQ_HYBRID_KEM`):**
   - Defaults to `false` to support zero-downtime rolling upgrades of existing classical fleets.
   - When `VEIL_REQUIRE_PQ_HYBRID_KEM=true`:
     - Classical `x25519` device enrollments are rejected with HTTP `400`, error code `"PQ_HYBRID_KEM_REQUIRED"`.
     - Classical `x25519-*` envelope writes (`create`, `share`, `rotate`) are rejected with HTTP `400`, error code `"PQ_HYBRID_KEM_REQUIRED"`.
     - Team-pool `workspace_wrapped_dek` (`WKEK -> DEK`) creates and rotations verify atomically that `res_workspace_manifest` at `wk_version` has zero active classical `x25519-*` envelopes (failing closed with `400 PQ_HYBRID_KEM_REQUIRED` until the workspace WKEK is rotated to hybrid-only envelopes).
3. **Zero Secret Leakage in Logs, Audit Trails & Debug Output:**
   - `MlKem768SecretSeed` and `HybridClientKeyPair` implement redacted `Debug` and NEVER implement `Serialize`.
   - `WrappedEnvelopeInput` and `WrappedKeyEnvelopeResponse` redact `kem_ciphertext_b64` in `Debug`.
   - Server audit events record only `public_key_mlkem768_sha256` (never raw public-key or ciphertext bytes).
   - Server validates every submitted `public_key_mlkem768_b64` via `MlKem768PublicKey::try_from_slice` (FIPS 203 §7.2 encapsulation-key check) prior to storage.
4. **Memory Scrubbing & Valgrind Scenario 7:**
   - `crates/veil-crypto/examples/memory_scrub_harness.rs` Scenario 7 (`scenario_hybrid_pq_kem_scrubbing`) and `crates/veil-crypto/tests/memory_scrub_verification.rs` combine two complementary verification layers:
     - **Linux `/proc/self/mem` writable heap/anonymous/data scan:** Scans all readable-writable private process mappings (`[heap]`, anonymous `mmap` arenas, `LockedBuffer` pages, and writable data/bss segments — explicitly excluding the active execution `[stack]` mapping where the scanner itself executes) using XOR-masked 32-byte sentinels for `d`, `z`, deterministic `DecapsKey` slices, `x25519_sk`, `wkek`, and `dek`. Proves positive-control detection while secrets are live and **0 residual bytes** across heap/anonymous/data memory after purge and drop (both on success paths and on 1-bit `kem_ciphertext` tamper failure paths), and proves transient `DecapsKey` slices never spill to heap/anonymous memory even while the keypair is live.
     - **Stack-frame scrubbing + Valgrind `memcheck`:** An `#[inline(never)]` stack-frame scrub overwrites transient stack intermediates immediately after `ml_kem_768::KG::keygen_from_seed`, `try_encaps_with_rng`, `try_decaps`, and `derive_subkey`, while Valgrind `memcheck` independently verifies `0 errors from 0 contexts`, `0` lost bytes (no leaked secret allocations), and `0` uninitialized reads across all `veil_crypto` and `fips203` frames.

---

## 5. Rollout & Verification Plan

1. **PR 1 (`#114` — Crypto, Core & Server Foundation):**
   - Author ADR-003, add `fips203 = "0.5"`, implement hybrid KEM types, combiner, envelopes, round-trip/tamper/invalid-key tests, and Scenario 7 `/proc/self/mem` + Valgrind verification.
   - Add `veil-core::DeviceKeyAlgorithm`, PostgreSQL migration `0007`, `InMemoryKeyVaultStore` + `PostgresKeyVaultStore` parity, HTTP DTOs & policy enforcement, OpenAPI 3.1 updates, and InMemory + live PostgreSQL 16 integration tests.
2. **PR 2 (`#115` — Client Keystore v2, CLI & Desktop):**
   - Upgrade `EncryptedDeviceKeystore` to `version: 2` (`x25519-mlkem768`) with 100% backward-compatible v1 unlock, default hybrid `veil device enroll`, automatic no-downgrade hybrid wrapping across all CLI & Desktop workflows, `--require-pq`, and Desktop PQ cryptographic posture UI.

---

## 6. Consequences & Trade-Offs

- **Positive:** Eliminates HNDL exposure on Veil's key vault while preserving classical X25519 security floor, zero blob re-encryption on workspace upgrade, workspace `unsafe_code = "deny"` with all `unsafe` confined to `memory.rs` (`#![forbid(unsafe_code)]` on all other workspace crates), zero heap allocations in `fips203`, and 100% rolling backward compatibility.
- **Trade-Offs:**
  - Hybrid device public keys grow from 32B to `32B + 1,184B = 1,216B`, and hybrid wrapped envelopes grow by `1,088B` (`kem_ciphertext`). Because envelopes are stored once per device per `WKEK` (or restricted `DEK`), database storage overhead is negligible (~1.1 KiB per device envelope).
  - On-demand `DecapsKey` expansion from the 64B `(d || z)` seed adds ~20–40 microseconds per decapsulation, an imperceptible cost on document/workspace open in exchange for compact 64B pinned secret storage and minimal attack surface.
