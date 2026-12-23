<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/brand/veil-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/images/brand/veil-logo-light.svg" />
    <img src="docs/images/brand/veil-logo-light.svg" alt="Veil" width="36" height="36" align="absmiddle" />
  </picture>
  &nbsp;Veil
</h1>

Zero-knowledge, cross-platform document management and editing system built in Rust.

## Workspace Architecture

Veil uses a multi-crate Cargo workspace that enforces zero-knowledge and memory-safety boundaries directly in the crate dependency graph:

| Crate | Purpose | Unsafe Policy |
| :--- | :--- | :--- |
| `crates/veil-crypto` | AEAD cipher suites (AES-256-GCM / ChaCha20-Poly1305), KDF, key envelopes, zero-knowledge metadata, and audited memory hygiene (`LockedBuffer`/`SecretBuffer` with `mlock`/`VirtualLock` & `PurgeRegistry`) | `deny(unsafe_code)` by default; only `src/memory.rs` is an audited FFI boundary |
| `crates/veil-storage` | Pluggable blind storage abstractions (`BlobId`, `SyncState`, `InMemoryBlobStore`, direct HTTPS `NextcloudWebDavBackend`, local-sync `NextcloudSyncBackend`, S3, OneDrive, and Google Drive drivers) — intentionally zero dependency on `veil-crypto` | `#![forbid(unsafe_code)]` |
| `crates/veil-core` | Unified cross-platform Rust core (`ClientEnvironmentConfig`, opaque domain IDs, wrapped-key descriptors) — compiles cleanly on Windows, macOS, and Linux with no UI dependencies | `#![forbid(unsafe_code)]` |
| `crates/veil-server` | Standalone Orchestration & Key Management Server (identity, TOTP MFA, RBAC/ABAC, wrapped-key vault backed by PostgreSQL) | `#![forbid(unsafe_code)]` |
| `crates/veil-cli` | Phase 1 standalone Rust CLI for authentication, encryption, and blind storage sync | `#![forbid(unsafe_code)]` |
| `crates/veil-desktop` | Cross-platform Tauri v2 desktop client shell binding `veil-core`, `veil-crypto`, `veil-storage`, and `veil-sandbox` to the embedded editor and view-only renderer | `#![forbid(unsafe_code)]` |
| `crates/veil-sandbox` | Platform-native OS sandbox & display-capture protection primitives (Windows AppContainer/VBS, macOS App Sandbox/Secure Enclave, Linux namespaces/seccomp-bpf) | `deny(unsafe_code)` with audited OS FFI modules |

## Quick Start (Cargo Workspace)

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
bash scripts/audit-unsafe.sh
```

Or run the full local CI suite via `make`:

```bash
make ci
```

## Memory-Scrubbing Verification (Valgrind & Heap Inspection)

Veil continuously proves that symmetric keys, X25519 private keys, KDF passphrases, decrypted `DocumentMetadata` manifests, and decrypted `ZeroizingPlaintext` (`SecretBuffer`) payloads are scrubbed from process memory after close/purge/drop and leak zero secret allocations (HLR §7, Issue #9).

### Single Reproducible Command (Linux)

Run on any Linux host with Rust and Valgrind installed (or inside `make dev-shell` on macOS/Windows):

```bash
make verify-memory
# equivalent direct invocation:
bash scripts/verify-memory-scrubbing.sh
```

### Verification Stages & Pass/Fail Criteria

| Stage | Command / Mode | Pass Criteria |
| :--- | :--- | :--- |
| **1. Scanner Calibration** | `memory_scrub_harness --self-test-detect-leak` | Exits with code `2` after dropping an intentionally unzeroized 4 KiB heap `Vec<u8>`, proving `/proc/self/mem` scanning catches freed-heap residual bytes (zero false negatives). |
| **2. Native Linux Sentinel & Pinning Audit** | `memory_scrub_harness --mode=full-scan` | Exercises Argon2id derivation, `WorkspaceKeyEnvelope`/`WorkspaceFileKeyEnvelope`/`FileKeyEnvelope` unwrap, `SealedBlob` (AES-256-GCM & ChaCha20-Poly1305) decrypt, `rotate_stream`, tamper-failure paths, and `PurgeRegistry`/`SignalPurgeGuard`/`TerminationPurgeGuard` lifecycles using XOR-masked sentinels (never stored raw in `.rodata` or scanner scratch buffers). **PASS** requires `mlock` + `MADV_DONTDUMP` active on cryptographic keys under `MemoryLockPolicy::Required` (reproducible even under a 64 KiB `RLIMIT_MEMLOCK`), `MADV_DONTDUMP` + page isolation (`MemoryLockPolicy::NoLock`) on bulk payloads so keys are never starved, positive-control detection of every live sentinel while open, and **0 residual sentinel bytes** across `[heap]`, anonymous `rw-p`, and `.data`/`.bss` post-purge/drop. |
| **3. Valgrind `memcheck` Audit** | `valgrind --tool=memcheck --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=definite,indirect,possible --track-origins=yes --error-exitcode=101 memory_scrub_harness --mode=valgrind` | **PASS** requires exit code `0`, `ERROR SUMMARY: 0 errors from 0 contexts`, `0 bytes` definitely/indirectly/possibly lost, and zero `veil_crypto` stack frames in any Valgrind loss record. |
| **4. Integration Tests** | `cargo test -p veil-crypto --test memory_scrub_verification` | All cross-module pinned/purged lifecycle and Linux `/proc/self/mem` integration tests pass. |

## Isolated Local Development Environment (Docker)

Veil ships with a **completely isolated** Docker Compose environment (`docker-compose.yml`, project `veil-dev`) so local development never touches host databases, host Nextcloud instances, or non-loopback network interfaces:

- **Dedicated Docker network (`veil-dev-net`) & project-scoped named volumes** (`veil_pg_data`, `veil_nextcloud_html`, `veil_nextcloud_data`).
- **Loopback-only (`127.0.0.1`) port bindings** on non-default host ports (`15432` for Postgres, `8088` for Nextcloud) to prevent collisions with host services and Windows Hyper-V ephemeral port exclusions.
- **Least-privilege PostgreSQL isolation:** `docker/postgres/init-databases.sh` creates separate database roles and databases for `veil` (+ `veil_test` for integration tests) and `nextcloud`, revoking `PUBLIC` access between them.
- **Headless Nextcloud provisioning:** `docker/nextcloud/post-installation.sh` automatically provisions a non-admin `veil_dev` account and `/Veil` WebDAV folder on first startup.
- **Optional isolated Rust + Valgrind dev container:** `make dev-shell` launches a self-contained Rust + Valgrind shell attached directly to `veil-dev-net`.

### Common Dev Commands

```bash
# Optional: customize dev-only credentials/ports (defaults work out of the box)
cp .env.dev.example .env.dev

# Start isolated PostgreSQL + Nextcloud containers
make dev-up

# Check container health or tail logs
make dev-status
make dev-logs

# Open psql inside the isolated Veil database
make dev-psql

# Optional: enter an isolated Rust + Valgrind container connected to Postgres & Nextcloud
make dev-shell

# Stop containers (preserve data) or completely wipe all containers, volumes, and .dev-data/
make dev-down
make dev-reset
```

### Running the Server & Desktop App Locally

```bash
# 1. Start isolated PostgreSQL + Nextcloud containers
make dev-up

# 2. Start the orchestration server (127.0.0.1:8443) in one terminal
make server-run

# 3. Build the desktop UI bundle and launch the standalone Tauri desktop app
make desktop-run
```

Alternatively, to run the desktop UI with live Vite hot-reload (`http://127.0.0.1:5173`):

```bash
make desktop-dev
```

Or run components directly with Cargo:

```bash
# Build frontend assets once before launching veil-desktop standalone (uses bundled `custom-protocol` by default)
npm --prefix crates/veil-desktop/ui ci
npm --prefix crates/veil-desktop/ui run build
cargo run -p veil-desktop
```

### Blind Storage Configuration (Nextcloud Direct HTTPS vs. Local Sync)

Veil stores **only** opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) in blind storage. Select the active driver via `VEIL_STORAGE_BACKEND` (`nextcloud` [default], `nextcloud-local`, `s3`, `onedrive`, or `gdrive`):

- **Direct Nextcloud HTTPS (default — `VEIL_STORAGE_BACKEND=nextcloud`, zero local sync folder required):**
  - `VEIL_NEXTCLOUD_URL` — Nextcloud server base URL (strict `https://` by default; loopback `http://127.0.0.1:8088` is permitted **only** when `VEIL_NEXTCLOUD_ALLOW_INSECURE_HTTP=true` is explicitly set for local development/testing).
  - `VEIL_NEXTCLOUD_USER` — Nextcloud account username.
  - `VEIL_NEXTCLOUD_APP_PASSWORD` **or** `VEIL_NEXTCLOUD_BEARER_TOKEN` — mutually exclusive revocable Nextcloud App Password (HTTP Basic) or OAuth 2.0 Bearer token (never echoed in logs or crossed over Tauri IPC).
  - `VEIL_NEXTCLOUD_ROOT_PATH` — optional remote root folder under the user's Nextcloud files (defaults to `Veil`).
  - `VEIL_NEXTCLOUD_CUSTOM_CA_PEM_PATH` — optional PEM-encoded CA bundle for enterprise self-signed Nextcloud TLS.
  - In `veil-cli`, pass `--nextcloud-url`, `--nextcloud-user`, optional `--nextcloud-root` / `--nextcloud-custom-ca-pem-path`, and either `VEIL_NEXTCLOUD_APP_PASSWORD` / `VEIL_NEXTCLOUD_BEARER_TOKEN` or `--nextcloud-password-stdin` (passwords are never accepted on argv).
- **Local Nextcloud Sync Folder (opt-in — `VEIL_STORAGE_BACKEND=nextcloud-local`):**
  - Set `VEIL_STORAGE_BACKEND=nextcloud-local` and `VEIL_SYNC_ROOT=/path/to/nextcloud-sync` (or `VEIL_NEXTCLOUD_SYNC_DIR`, or `--sync-root` in `veil-cli`) to read/write encrypted blobs via a locally synced Nextcloud desktop folder.

See the [Linux Feature Showcase](docs/linux-showcase.md), [macOS Feature Showcase](docs/macos-showcase.md), and [Windows Feature Showcase](docs/windows-showcase.md) for visual walkthroughs of Veil running locally on Linux, macOS, and Windows (step-by-step Sign-In Wizard, mandatory & Just-in-Time TOTP MFA, Post-Quantum Hybrid KEM, redesigned Workspace Hub with ambient Security & Settings, single-window tabbed multi-document workspace & Split View, sandboxed LibreOfficeKit editing with DEK rotation, Collectives Markdown Wiki, view-only DLP canvas rendering, dynamic watermarks, calm Lock Screen memory purge, and native OS isolation).

For a deep dive into how Veil structures, issues, manages, and revokes cryptographic keys across clients, `veil-server`, and blind storage, see the [Cryptographic Key Architecture Guide](docs/security/key-architecture.md) and the offline [Interactive Key Architecture Explorer](docs/security/key-architecture.html).

## Safety & Lint Policy

- Workspace `[workspace.lints]` denies `unsafe_code`, `unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks`, `clippy::multiple_unsafe_ops_per_block`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, and `clippy::dbg_macro` in production code (tests allow ergonomic assertions via `clippy.toml`).
- `scripts/audit-unsafe.sh` runs in CI to verify that no `unsafe` block or `allow(unsafe_code)` override is introduced outside explicitly audited FFI/memory-pinning/sandbox paths.
