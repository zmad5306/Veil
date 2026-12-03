# Veil

Zero-knowledge, cross-platform document management and editing system built in Rust.

## Workspace Architecture

Veil uses a multi-crate Cargo workspace that enforces zero-knowledge and memory-safety boundaries directly in the crate dependency graph:

| Crate | Purpose | Unsafe Policy |
| :--- | :--- | :--- |
| `crates/veil-crypto` | AEAD cipher suites (AES-256-GCM / ChaCha20-Poly1305), KDF, key envelopes, and audited memory hygiene (`SecretBytes`, future `mlock`/`VirtualLock`) | `deny(unsafe_code)` by default; only `src/memory.rs` is an audited FFI boundary |
| `crates/veil-storage` | Pluggable blind storage abstractions (`BlobId`, `SyncState`, `InMemoryBlobStore`, upcoming Nextcloud driver) — intentionally zero dependency on `veil-crypto` | `#![forbid(unsafe_code)]` |
| `crates/veil-core` | Unified cross-platform Rust core (`ClientEnvironmentConfig`, opaque domain IDs, wrapped-key descriptors) — compiles cleanly on Windows, macOS, and Linux with no UI dependencies | `#![forbid(unsafe_code)]` |
| `crates/veil-server` | Standalone Orchestration & Key Management Server (identity, TOTP MFA, RBAC/ABAC, wrapped-key vault backed by PostgreSQL) | `#![forbid(unsafe_code)]` |
| `crates/veil-cli` | Phase 1 standalone Rust CLI for authentication, encryption, and blind storage sync | `#![forbid(unsafe_code)]` |

Future crates planned for Phases 2 & 3:
- `crates/veil-desktop` — Tauri desktop shell binding `veil-core` to the embedded editor and view-only renderer
- `crates/veil-sandbox` — Platform-native OS sandbox primitives (Windows AppContainer/VBS, macOS App Sandbox/Secure Enclave, Linux namespaces/seccomp-bpf)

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

## Isolated Local Development Environment (Docker)

Veil ships with a **completely isolated** Docker Compose environment (`docker-compose.yml`, project `veil-dev`) so local development never touches host databases, host Nextcloud instances, or non-loopback network interfaces:

- **Dedicated Docker network (`veil-dev-net`) & project-scoped named volumes** (`veil_pg_data`, `veil_nextcloud_html`, `veil_nextcloud_data`).
- **Loopback-only (`127.0.0.1`) port bindings** on non-default host ports (`54329` for Postgres, `8088` for Nextcloud) to prevent collisions with host services.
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

## Safety & Lint Policy

- Workspace `[workspace.lints]` denies `unsafe_code`, `unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks`, `clippy::multiple_unsafe_ops_per_block`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, and `clippy::dbg_macro` in production code (tests allow ergonomic assertions via `clippy.toml`).
- `scripts/audit-unsafe.sh` runs in CI to verify that no `unsafe` block or `allow(unsafe_code)` override is introduced outside explicitly audited FFI/memory-pinning/sandbox paths.
