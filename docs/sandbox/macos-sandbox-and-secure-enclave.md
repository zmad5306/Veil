# macOS App Sandbox, Seatbelt Isolation & Apple Secure Enclave Key Binding

> **Traceability:** HLR §5 (*macOS Security Posture — App Sandbox & Secure Enclave Integration*), HLR §7 (*Phase 3 — macOS Module*), Stories `#56` and `#57` (Feature `#55`).

This document specifies Veil's macOS process-isolation boundaries (`crates/veil-sandbox/src/macos/app_sandbox.rs`, `crates/veil-sandbox/profiles/macos/`) and Apple Secure Enclave hardware key binding (`crates/veil-sandbox/src/macos/secure_enclave.rs`).

---

## 1. macOS App Sandbox Entitlements (`#56`)

Veil enforces a strict two-tier macOS App Sandbox privilege separation between the main desktop shell (`veil-desktop`) and isolated document/helper child processes (`veil-helper`).

### 1.1 Main Application Manifest (`crates/veil-sandbox/profiles/macos/veil-desktop.entitlements`)

Only strictly required capabilities are granted:

| Entitlement Key | Value | Justification |
| --- | --- | --- |
| `com.apple.security.app-sandbox` | `<true/>` | Mandatory macOS App Sandbox container isolation. |
| `com.apple.security.network.client` | `<true/>` | Outbound TLS only to the Veil Orchestration Server and configured `StorageBackend`. |

### 1.2 Isolated Helper Manifest (`crates/veil-sandbox/profiles/macos/veil-helper.entitlements`)

Child worker/editor binaries signed with `veil-helper.entitlements` declare **zero** additional entitlements of their own (no network, no filesystem, no device entitlements):

| Entitlement Key | Value | Justification |
| --- | --- | --- |
| `com.apple.security.app-sandbox` | `<true/>` | Mandatory App Sandbox enforcement. |
| `com.apple.security.inherit` | `<true/>` | Apple-mandated inheritance entitlement for sandboxed helper children; MUST NOT be combined with any other capability. |

> **macOS App Sandbox Inheritance Semantics:** Under macOS App Sandbox, a child binary signed with `com.apple.security.inherit` inherits its parent's App Sandbox container **and parent entitlements** (including `veil-desktop`'s `com.apple.security.network.client`). When strict **zero-network** helper isolation is required, deploy either:
> 1. A standalone macOS XPC Service (`.xpc`) signed with `com.apple.security.app-sandbox = true` only (no `com.apple.security.inherit` and no `com.apple.security.network.client`), or
> 2. Seatbelt confinement (`veil-helper.sb` with explicit `(deny network*)`) via `MacOsSandboxMode::SeatbeltProfile` outside an App Sandbox container.

### 1.3 Strictly Forbidden Entitlements (Fail-Closed Policy)

Both the pure-Rust XML plist auditor (`audit_entitlements_xml`) and `scripts/verify-macos-entitlements.sh` enforce a **fail-closed allowlist** and explicitly reject:

- Arbitrary filesystem access: `com.apple.security.files.user-selected.read-write`, `com.apple.security.files.user-selected.read-only`, `com.apple.security.files.downloads.read-write`, `com.apple.security.files.all`, and any `com.apple.security.files.*` key.
- Helper network access: `com.apple.security.network.client` on `helper` role; `com.apple.security.network.server` on all roles.
- Hardened Runtime relaxations & debugging: `com.apple.security.cs.allow-jit`, `com.apple.security.cs.allow-unsigned-executable-memory`, `com.apple.security.cs.disable-library-validation`, `com.apple.security.cs.disable-executable-page-protection`, `com.apple.security.cs.debugger`, `com.apple.security.get-task-allow`.
- Sandbox escapes & hardware devices: `com.apple.security.temporary-exception.*`, `com.apple.security.device.*`, `com.apple.security.automation.apple-events`.
- Any unknown/unallowlisted entitlement key, duplicate `<key>` entries, internal DTD entity subsets, or malformed XML.

---

## 2. Seatbelt (`SBPL`) Profile & Container IPC Boundaries (`#56`)

### 2.1 Default-Deny Seatbelt Profile (`crates/veil-sandbox/profiles/macos/veil-helper.sb`)

When spawning isolated helper workers outside an App Sandbox container (or as defense-in-depth via `MacOsSandboxMode::SeatbeltProfile`), `MacOsAppSandboxExecutor` compiles a per-spawn profile from `veil-helper.sb` via `SeatbeltProfileBuilder`:

- **Default-deny baseline:** `(version 1)` and `(deny default)`.
- **Explicit defense-in-depth denies:** `(deny network*)`, `(deny file-write*)`, `(deny ipc-posix-shm*)`, `(deny mach-lookup)` (blocks pasteboard `com.apple.pasteboard.*` and external XPC services), `(deny sysctl-write)`, `(deny process-fork)`, and `(deny process-exec*)`.
- **Minimal read-only allowances (single-operation SBPL forms):** separate `(allow file-read* ...)` and `(allow file-map-executable ...)` rules for dyld shared cache, Cryptex OS bundles, and read-only system libraries (`/usr/lib`, `/usr/share/icu`, `/usr/share/locale`, `/System/Library`, `/System/Volumes/Preboot/Cryptexes/OS`, `/System/Cryptexes/OS`, `/private/preboot/Cryptexes/OS`, `/private/var/db/dyld`, `/private/var/db/timezone`), minimal device literals (`/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, `/dev/autofs_nowait`), non-recursive `(allow file-read-data (literal "/"))` (root directory inode handle required by macOS 26 `dyld` startup — strictly `(literal "/")`, NEVER `(subpath "/")`), `(allow file-read-metadata)`, `(allow sysctl-read)`, `(allow signal (target self))`, and `(allow process-info* (target self))` — with zero access to `/Users`, `/tmp`, `/var/folders`, or writable locations.
- **Per-spawn executable & read-only mounts:** `SeatbeltProfileBuilder::build_for_spec` appends separate single-op rules `(allow file-read* (literal "<validated-exe>"))`, `(allow file-map-executable (literal "<validated-exe>"))`, and `(allow process-exec (literal "<validated-exe>"))`, plus `(allow file-read* (subpath "<validated-ro-mount>"))` (canonicalizing both executables and read-only mounts on macOS for `/var` -> `/private/var` and `/tmp` -> `/private/tmp`).
- **SBPL Injection & Tamper Prevention:** `validate_sbpl_path` rejects any non-UTF-8, empty, relative, root (`/`), trailing-slash, `.` / `..`-traversing, control-character, or SBPL metacharacter (`"`, `\`, `(`, `)`, `;`, `\0`, `\n`, `\r`) path before rendering, and `validate_seatbelt_profile` enforces a strict top-level and single-operation SBPL allowlist, strictly unconditional two-element `(deny <op>)` forms, `(literal "/")` exclusively on `file-read-data`/`file-read-metadata` (never `(subpath "/")`, never on `file-read*`/`file-map-executable`/`process-exec`), strict lowercase ASCII SBPL atoms (`^[a-z0-9][a-z0-9*-]*$`), `\r`/`\n` comment termination, ASCII-only whitespace, zero backslash string escapes, and bounded nesting depth.

### 2.2 Container IPC & Memory Hygiene

`MacOsAppSandboxExecutor` delegates process spawning to `OsPipeSandboxExecutor` (either wrapping `/usr/bin/sandbox-exec -p <sbpl> <validated-absolute-program> <args...>` in `SeatbeltProfile` mode or directly in `AppSandboxInherit` mode only when verified inside an active macOS App Sandbox via both non-empty `APP_SANDBOX_CONTAINER_ID` and kernel `sandbox_check(getpid(), NULL, 0) > 0`; `AppSandboxInherit` fails closed if invoked outside an App Sandbox and defaults `verify_helper_codesign` to `true` whenever the effective mode resolves to `AppSandboxInherit`, whether explicitly configured or via `Auto`), inheriting:

1. **Zero-disk anonymous pipes:** Framed, bounded, `poll()`-timeout-protected `MemoryPipeChannel` over inherited `stdin`/`stdout` FDs.
2. **Environment & core-dump lockdown:** `env_clear()` with explicit `env_allowlist` only, plus async-signal-safe `setrlimit(RLIMIT_CORE, 0)` prior to `exec`.
3. **Deterministic reaping & zeroization:** Anonymous `SharedMemoryRegion` registered with `PurgeRegistry` so child termination/reaping completes strictly before memory scrubbing.

---

## 3. Build & Code-Signing Verification Workflow (`#56`)

Use `scripts/verify-macos-entitlements.sh` in local builds, CI, and release notarization gates:

```bash
# 1. Verify syntax and audit shipped manifests + Seatbelt profile (runs on Linux/macOS):
bash -n scripts/verify-macos-entitlements.sh
bash scripts/verify-macos-entitlements.sh --manifest-only

# 2. Verify embedded entitlements on signed macOS binaries via `codesign -d --entitlements :-`:
bash scripts/verify-macos-entitlements.sh --binary target/release/bundle/macos/Veil.app --role desktop
bash scripts/verify-macos-entitlements.sh --binary target/release/bundle/macos/Veil.app/Contents/Helpers/veil-helper --role helper

# 3. Offline verification of captured `codesign -d --entitlements :-` output on any OS:
bash scripts/verify-macos-entitlements.sh --codesign-output /path/to/codesign-dump.txt --role desktop
```

At runtime on macOS, `MacOsAppSandboxExecutor::with_verify_helper_codesign(true)` invokes `verify_binary_entitlements_via_codesign(&spec.program, EntitlementsRole::Helper)` before spawning to prevent unsigned or over-privileged helper substitution.

---

## 4. Apple Secure Enclave Hardware Key Binding (`#57`)

### 4.1 Real `Security.framework` FFI (`#[cfg(target_os = "macos")]`)

`crates/veil-sandbox/src/macos/secure_enclave.rs` binds directly to Apple's `Security.framework` using audited single-op `unsafe` blocks and RAII wrappers (`OwnedSecKey`, `OwnedSecAccessControl`):

- **Access Control:** `SecAccessControlCreateWithFlags` with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and `kSecAccessControlPrivateKeyUsage` (plus optional user presence or current-set biometry).
- **Hardware Key Generation:** `SecKeyCreateRandomKey` with `kSecAttrTokenID = kSecAttrTokenIDSecureEnclave`, `kSecAttrKeyType = kSecAttrKeyTypeECSECPrimeRandom`, `kSecAttrKeySizeInBits = 256`, and `kSecPrivateKeyAttrs` (`kSecAttrIsPermanent`, `kSecAttrApplicationTag`, `kSecAttrAccessControl`).
- **Non-Exportability Proof:** Verifies `SecKeyCopyAttributes` reports `kSecAttrTokenID == kSecAttrTokenIDSecureEnclave` AND confirms `SecKeyCopyExternalRepresentation` on the private `SecKeyRef` returns `NULL` + `CFError`. Public keys are exported in 65-byte ANSI X9.63 uncompressed format (`0x04 || X(32) || Y(32)`).
- **Hardware ECDH & Signing:**
  - `SecKeyCopyKeyExchangeResult` with `kSecKeyAlgorithmECDHKeyExchangeStandardX963SHA256`, `kSecKeyKeyExchangeParameterRequestedSize = 32`, and `kSecKeyKeyExchangeParameterSharedInfo = "veil-secure-enclave-ecdh-x963-v1"`. Raw output is immediately copied into a swap-pinned `SecretBuffer` and the `CFData` is dropped.
  - `SecKeyCreateSignature` / `SecKeyVerifySignature` with `kSecKeyAlgorithmECDSASignatureMessageX962SHA256`.
- **Graceful Capability Probing:** `probe_hardware_secure_enclave()` attempts an ephemeral (`kSecAttrIsPermanent = false`) key creation + attribute/non-exportability check. On virtualized macOS CI runners, unsigned binaries, or hosts without Secure Enclave silicon, it catches `CFError` without panicking and degrades cleanly to `HardwareIsolationPosture::SoftwareOnly` (`verified = false`).

### 4.2 P-256 ↔ X25519 Hybrid Envelope Binding Architecture

Apple Secure Enclave natively supports NIST P-256 (`ECSECPrimeRandom`), whereas Veil's Orchestration Server wraps workspace and document keys to 32-byte X25519 device public keys (`DevicePublicKeyAlgorithm::X25519`). `AppleSecureEnclaveProvider` bridges the two cleanly:

1. **Device X25519 Private Key Sealing (`seal_x25519_secret_key` / `unwrap_x25519_secret_key`):**
   - The device's 32-byte X25519 private key scalar (or document DEK) is sealed under the non-exportable Secure Enclave P-256 key via ephemeral-static P-256 ECDH (`kSecKeyAlgorithmECDHKeyExchangeStandardX963SHA256`) + HKDF-SHA256 + AES-256-GCM (`veil_crypto::encrypt_bytes`) with domain-separated AAD (`veil-se-x25519-binding-v1|...`).
   - At unlock time, the Secure Enclave unwraps the 32-byte X25519 scalar directly into a swap-pinned `X25519SecretKey` (`SecretBuffer`), which then unwraps server-stored `WrappedKeyEnvelope` payloads via `veil_crypto::unwrap_key`.
2. **Ephemeral X25519 Key-Exchange Authentication (`authenticate_ephemeral_x25519_exchange` / `verify_ephemeral_x25519_exchange`):**
   - Signs a canonical length-prefixed transcript (`veil-se-ephemeral-x25519-exchange-v1 || device_id || key_id || ephemeral_x25519_public_key || exchange_nonce`) with the non-exportable Secure Enclave P-256 key to cryptographically bind ephemeral X25519 exchanges to hardware silicon.

### 4.3 Honest Software/Mock Test Backend

`AppleSecureEnclaveProvider::software_mock()` provides deterministic cross-platform testing on Linux, Windows, and virtualized macOS CI using genuine `veil-crypto` X25519 + HKDF-SHA256 + AES-256-GCM primitives while **strictly upholding posture honesty**:

- `detect_capability() == HardwareIsolationPosture::SoftwareOnly`
- `is_hardware_backed() == false`
- `posture_report().verified == false`
- `HardwareKeyHandle.hardware_backed == false`

---

## 5. ABAC Posture Reporting Contract (`veil-server`)

`SecureEnclaveAttestationPayload` aligns directly with `veil-server`'s device hardware posture API and ABAC policy engine:

- **Server Admin Attestation Endpoint:** `PUT /v1/admin/devices/{device_id}/hardware-posture`
  - `veil-server` consumes `hardware_isolation_posture` and `attestation_reference` (see `docs/openapi/veil-server-v1.json`); `key_algorithm`, `hardware_backed`, and `verified` are additional client-side diagnostic/audit metadata fields ignored by `veil-server`.
  ```json
  {
    "hardware_isolation_posture": "apple_secure_enclave",
    "attestation_reference": "se-p256-0123456789abcdef0123456789abcdef",
    "key_algorithm": "p256-secure-enclave",
    "hardware_backed": true,
    "verified": true
  }
  ```
- **ABAC Policy Gate:** `AbacCondition::HardwareIsolationIn { postures: [HardwareIsolationPosture::AppleSecureEnclave, ...] }`.
- **Fail-Closed No-Self-Escalation Invariant:**
  - Client self-enrollment (`POST /v1/devices`) always begins at `software_only`; only an authorized server-side attestation update upgrades the device record.
  - `SecureEnclaveAttestationPayload::from_report` enforces fail-closed downgrade: it emits `"apple_secure_enclave"` **only** when `report.posture == HardwareIsolationPosture::AppleSecureEnclave`, `report.verified == true`, `report.platform == "macos"`, and `report.key_algorithm == "p256-secure-enclave"`. Any unverified, non-macOS, wrong-algorithm, or software report always emits `"software_only"` with `hardware_backed = false` and `verified = false`.
  - `attestation_reference` is strictly bounded to `<= 64` UTF-8 bytes (matching `veil-server`'s `validate_device_label`), with no leading/trailing whitespace or control characters, derived from public key metadata (zero secret material).

---

## 6. Running Tests & Physical Hardware Verification

### Cross-Platform Automated Tests (Linux, Windows, macOS CI)

```bash
cargo test -p veil-sandbox --test macos_sandbox_integration
bash scripts/verify-macos-entitlements.sh --manifest-only
```

### Physical Apple Secure Enclave Hardware Tests (Apple Silicon / T2 Mac)

Run on a physical macOS host with Secure Enclave hardware and a signed developer/app identity:

```bash
cargo test -p veil-sandbox --test macos_sandbox_integration -- --ignored --nocapture
```

This executes `apple_secure_enclave_hardware_key_lifecycle_round_trip`, verifying real `kSecAttrTokenIDSecureEnclave` P-256 key creation, `SecKeyCopyExternalRepresentation` private-key non-exportability rejection, hardware ECDSA-P256-SHA256 sign/verify, hardware ECDH-X963-SHA256 DEK seal/unwrap, verified `"apple_secure_enclave"` ABAC attestation payload output, and ephemeral key cleanup.
