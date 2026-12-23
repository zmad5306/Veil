# Veil Cryptographic Key Architecture: Structure, Issuance, Management & Revocation

> **Interactive Explorer:** Open [`docs/security/key-architecture.html`](./key-architecture.html) locally in any browser (100% offline, zero external dependencies) for a clickable key-hierarchy inspector and step-by-step revocation cascade simulator.
>
> **Authoritative Specs:** [ADR-003 (Post-Quantum Hybrid KEM)](../adr/ADR-003-post-quantum-hybrid-kem.md) &middot; [ADR-005 (Key Authenticity, DPoP & Rollback Protection)](../adr/ADR-005-key-authenticity-device-pop-and-rollback-protection.md)

---

## 1. Key Hierarchy & Trust Boundaries

Every private key, workspace key (`WKEK_v`), document key (`DEK`), draft key, filename, and plaintext lives strictly inside the client trust boundary (swap-pinned Rust `SecretBuffer` with `mlock`/`VirtualLock`, `MADV_DONTDUMP`, and deterministic `PurgeRegistry` zeroization). Neither `veil-server` nor blind storage ever receives decryption keys or plaintext.

```mermaid
flowchart TB
    subgraph Client["Client Trust Boundary (Swap-Pinned Rust RAM & Local Vault)"]
        RP["Root Passphrase\n(Rare governance gate)"]
        VP["Login + TOTP MFA +\nLocal Vault Passphrase"]

        RSK["Account Root Key (RSK_u)\nEd25519 Identity Anchor\nSigns DeviceRoster & WorkspaceAuthority"]
        KS["Device Keystore v3 (128B / 1 mlock Page)\n• X25519 (32B) + ML-KEM-768 (64B)\n• Ed25519 DSK_d (32B): DPoP & Commitments"]

        WKEK["Workspace Key (WKEK_v)\n256-bit epoch key\nBound by signed WkekEpochCommitment"]
        MAN["WorkspaceManifest\nNested folders & filenames\nAEAD under WKEK_v"]
        DEK["Document DEK (256-bit)\nTeam-Pool (WKEK_v) or\nRestricted (per-device PQ)"]
        DRAFT["Local Draft DEK (.vdraft)\nDevice-PQ encrypted\nMode 0600, never synced"]

        RP -->|Argon2id| RSK
        VP -->|Argon2id| KS
        RSK -.->|"Signs DeviceRosterStatement"| KS
        RSK -.->|"Signs WorkspaceAuthorityStatement"| WKEK
        KS -->|"PQ KEM unwraps"| WKEK
        KS -.->|"PQ KEM wraps"| DRAFT
        WKEK -->|AEAD encrypts| MAN
        WKEK -->|"Wraps O(1)"| DEK
    end

    subgraph Server["Veil Server (PostgreSQL — Zero Decryption Capability)"]
        PG["PostgreSQL Vault Store\nPublic keys, signed rosters,\nwrapped envelopes, commitments"]
        CAP["Capability Key (CAP_SK)\nEd25519: Editable / ViewOnly DLP"]
        AUD["Audit Key (AUDIT_SK)\nDistinct Ed25519: Audit Checkpoints"]
    end

    subgraph Storage["Blind Storage & External WORM"]
        BLOBS["Opaque Ciphertext Blobs\nblob_<uuid>.vblob (IfNotExists)\nS3 / Nextcloud / GDrive / OneDrive"]
        WORM["External S3 Object Lock WORM\nor Witness Webhook\n(Signed Audit Checkpoints)"]
    end

    KS -.->|"Per-request Ed25519 X-Veil-DPoP"| PG
    DEK -->|"AEAD .vblob"| BLOBS
    MAN -->|"Encrypted manifest .vblob"| BLOBS
    AUD -.->|"Async WORM outbox"| WORM
```

### Summary of Key Layers

| Layer | Key / Artifact | Algorithm & Size | Where It Lives & Protection | What It Protects / Defeats |
| :--- | :--- | :--- | :--- | :--- |
| **0. Human Gates** | Login Password, TOTP, Vault Passphrase, Root Passphrase | Argon2id + RFC 6238 TOTP (5-min JIT step-up) | Vault & Root passphrases **never** leave client | Credential theft, DB dumps, unattended terminal |
| **1. Account Root** | `RSK_u` / `RPK_u` | Ed25519 (`root_generation`) | Local `root_keystore` under Root Passphrase; `RPK_u` pinned (TOFU) by peers | Malicious server injecting shadow devices or spoofing roles |
| **2. Device Vault** | Keystore v3 (`X25519` + `ML-KEM-768` + `DSK_d`) | 128B packed (`32B \|\| 64B \|\| 32B`) | Disk: Argon2id + AES-256-GCM (v3 AAD); RAM: 1 `mlock` + `MADV_DONTDUMP` page | Harvest-now-decrypt-later PQ, stolen Bearer replay (DPoP), swap/core leaks |
| **3. Workspace** | `WKEK_v` | 256-bit CSPRNG, wrapped per device via `X25519 + ML-KEM-768` | Transient client RAM; wrapped envelopes + signed `WkekEpochCommitment` on server | `O(1)` team onboarding; epoch rotation (`v -> v+1`) cuts off revoked devices |
| **4. Documents** | Document `DEK` + `WorkspaceManifest` | 256-bit CSPRNG, chunked AEAD (`AES-256-GCM` / `ChaCha20-Poly1305`) | Wrapped by `WKEK_v` (Team-Pool) or per-device PQ (Restricted); immutable `IfNotExists` `.vblob` | Storage snooping, rollback/replay/fork attacks (via signed `BlobFreshnessCommitment` pins) |
| **5. Drafts** | Draft `DEK` (`.vdraft`) | Fresh 256-bit per-snapshot DEK, wrapped to local device PQ key | Local disk only (`0600`, `O_NOFOLLOW`), never synced; deleted on save or revocation | Zero plaintext temp files on disk; crash recovery without server exposure |
| **Server-Only** | `CAP_SK` & `AUDIT_SK` | Two distinct Ed25519 signing keys | Server env secrets; **zero decryption capability** | DLP/watermark tamper (`CAP_SK`); DBA audit-log rewrite (`AUDIT_SK` -> WORM) |

---

## 2. How Keys Are Issued (100% Client-Side Generation)

`veil-server` never generates or mints private keys, WKEKs, or DEKs.

### A. New Account & First Device (`Keystore v3`)
1. User authenticates (password + mandatory TOTP MFA).
2. Client generates 128B of local CSPRNG entropy (`X25519 + ML-KEM-768 + Ed25519 DSK_d`) inside 1 pinned `SecretBuffer` and seals it on disk under `Argon2id(Vault Passphrase)`.
3. Client registers **public keys only** plus a `DSK_d` self-PoP signature via `POST /v1/devices/enroll`; server binds `sessions.device_id` and activates the one-way DPoP ratchet.
4. Client bootstraps `RSK_u` (sealed under the separate Root Passphrase), uploads `RPK_u`, and signs `DeviceRosterStatement[seq=1]`.

### B. Pairing a 2nd Device (Out-of-Band 32-Char SAS Approval)

```mermaid
sequenceDiagram
    participant DevB as New Device (B)
    participant Server as veil-server
    participant DevA as Trusted Device (A)

    DevB->>DevB: Generate X25519 + ML-KEM-768 + DSK_B locally
    DevB->>Server: Enroll public keys (status = pending_approval)
    DevB-->>DevA: Display 32-char Crockford Base32 SAS code (out-of-band)
    DevA->>DevA: Unlock RSK_u (Root Passphrase), verify SAS matches DevB keys
    DevA->>Server: Publish signed DeviceRosterStatement[seq+1] (DevB = Active)
    DevA->>DevA: Unwrap WKEK_v in RAM -> wrap for DevB PQ pubkey
    DevA->>Server: Upload DevB WKEK_v envelope + signed WkekEpochCommitment
    DevB->>Server: Fetch wrapped WKEK_v + verify commitments -> unlock workspace
```

### C. Workspace & Document Creation
- **Workspace:** Owner generates `WKEK_1` in RAM, signs `WorkspaceAuthorityStatement[seq=1]` with `RSK_u`, wraps `WKEK_1` for verified active devices, signs `WkekEpochCommitment[1]` with `DSK_d`, and commits the initial encrypted `WorkspaceManifest`.
- **Document:** Writer generates a fresh 256-bit `DEK`, encrypts chunks into a brand-new `blob_<uuid>.vblob` staged via `WriteCondition::IfNotExists`, wraps `DEK` (under `WKEK_v` for Team-Pool or per-recipient PQ keys for `--restricted`), signs `BlobFreshnessCommitment(rev=1, sha256)`, and CAS-updates `WorkspaceManifest`.

---

## 3. Day-to-Day Key Management & Trust Boundaries

- **Unlock Once Per Session:** Step 3 of Sign-In unlocks Keystore v3 once into 1 pinned OS page (`UnlockedDeviceKeypair`). No repeated passphrase prompts during normal work; deterministic `PurgeRegistry` zeroization on Lock, Idle Timeout, Logout, or Exit.
- **Per-Request DPoP:** Every authenticated API request automatically includes an `X-Veil-DPoP` Ed25519 proof signed by `DSK_d` binding HTTP method, canonical URL/query, body SHA-256, Bearer token hash, timestamp (&plusmn;60s), and single-use nonce.
- **5-Minute JIT TOTP Step-Up:** High-impact operations (sharing, rotating keys, approving/removing devices, admin actions) trigger a focused 6-digit TOTP modal valid for 5 minutes.
- **Pre-Decryption Verification & Pinning:** Before decrypting any manifest or document, clients verify the writer's `DeviceRosterStatement` (against `IdentityPinStore`), `WorkspaceAuthorityStatement` + `WkekEpochCommitment`, and `BlobFreshnessCommitment` (against local `0600` monotonic pins in `WorkspaceStateStore`).

| Asset | Client RAM / Vault | Veil Server (PostgreSQL) | Blind Storage (S3 / Nextcloud / GDrive / OneDrive) |
| :--- | :--- | :--- | :--- |
| **Vault & Root Passphrases** | Transient Argon2id KDF only | Never sent | Never sent |
| **`RSK_u` & Device Private Keys** | Encrypted at rest + `mlock` RAM | Public keys only | Never sent |
| **`WKEK_v` & Document `DEK`s** | Unwrapped transiently in RAM | Ciphertext envelopes only | Never sent |
| **Filenames & Folder Hierarchy** | Decrypted `WorkspaceManifest` | Opaque UUIDs only | Encrypted `.vblob` |
| **Document Plaintext** | Swap-pinned RAM only | Never touches server | AEAD `.vblob` |
| **Local Autosaved Drafts (`.vdraft`)** | Device-PQ encrypted (`0600`) | Never uploaded | Never uploaded |
| **Signed Rosters & Commitments** | Verified & pinned locally | Stored & served | Audit checkpoints in WORM |

---

## 4. How Keys Are Revoked (Stale-WKEK & DEK Rotation Cascades)

```mermaid
flowchart LR
    T["1. Revoke Trigger\nLost device / Offboarded user\n(Signed Roster or Authority update)"]
    K["2. Atomic Server Lockout\n• Kill sessions.device_id (401)\n• Strip roles & envelopes\n• Mark WKEK = STALE"]
    G["3. Fail-Closed Guardrail\nNew team uploads & shares\nblocked with 409 WKEK_EPOCH_STALE\nDesktop shows amber Attention"]
    R["4. Refresh Workspace Keys\nOwner/Admin runs rotate-wkek:\n• Mint WKEK(v+1) in RAM\n• Wrap ONLY for verified surviving devices\n• Sign WkekEpochCommitment(v+1)"]
    F["5. Forward Secrecy Active\nWorkspace resumes on wk_version+1\nRevoked device excluded cryptographically\n(+ optional rotate-all for existing docs)"]

    T --> K --> G --> R --> F
```

- **Device Revocation (Lost/Stolen Laptop):** Signing an updated `DeviceRosterStatement` (or admin emergency revoke) atomically terminates all sessions bound to `device_id` (`401`) and marks affected workspace WKEKs `stale` (`409 WKEK_EPOCH_STALE`), forcing **Refresh Workspace Keys (`rotate-wkek`)** before new team uploads or shares proceed.
- **Member Offboarding:** Owner signs `WorkspaceAuthorityStatement[seq+1]` omitting the user -> server strips role, manifest envelopes, and edit leases, marks `WKEK` `stale`, and the departing client wipes local `.vdraft` files on its next live check. Historical signers remain verifiable for documents authored *before* revocation.
- **Direct-Share Revocation (`--restricted` docs):** Removing a recipient in the Share Modal generates a brand-new `DEK(v+1)` in RAM, re-encrypts into a fresh `.vblob`, wraps strictly for surviving verified devices, commits via `POST /v1/keys/rotate` (deleting the removed user's envelope), and prunes the old blob.
- **Cryptographic Reality Note:** Forward secrecy cryptographically protects all future writes under `WKEK(v+1)` and rotated `DEK`s; bytes a revoked device *already* downloaded and decrypted prior to revocation cannot be un-seen by any cryptographic scheme (running `rotate-all` eagerly re-encrypts existing team documents under fresh DEKs so future edits are also cut off).
