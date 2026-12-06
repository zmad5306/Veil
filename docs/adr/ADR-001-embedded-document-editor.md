# ADR-001: Embedded Document Editor Runtime Selection & Isolation Strategy

- **Status:** Accepted (Extended by [ADR-002](./ADR-002-libreofficekit-tile-canvas-editor.md) — Phase 4 `#96`/`#97`)
- **Date:** 2026-12-04
- **Issue / Story:** `#36` (Parent Feature `#35`, Epic `#31`, Milestone #2)
- **HLR Traceability:** HLR §5 (*OS-Level Sandbox & Isolation Requirements*), HLR §6 (*Document Handling & Editor Integration — Editable Document Formats*), HLR §7 (*Phase 2 & Phase 3 Roadmap*)
- **Deciders:** Veil Core Desktop & Security Engineering

---

> **Note (Phase 4 Extension — [ADR-002](./ADR-002-libreofficekit-tile-canvas-editor.md)):** For full WYSIWYG `.docx`, `.xlsx`, and `.pptx` editing, `ADR-002` supersedes the loopback UNO TCP daemon concept with an out-of-process sandboxed LibreOfficeKit tile-canvas worker (`crates/veil-lok-worker`) communicating exclusively over `veil-sandbox::MemoryPipeChannel` and painting RGBA tiles onto `<canvas>` via `putImageData`, while preserving `ADR-001`'s pure-Rust in-memory `.txt`/OOXML engine as a lightweight fallback and keeping `veil-desktop`'s `#![forbid(unsafe_code)]` and frozen CSP 100% intact.

## 1. Context & Requirements

Veil is a zero-knowledge, cross-platform (Windows, macOS, Linux) document management and editing client built on Rust and Tauri v2 (`crates/veil-desktop`). To support editable office and text documents (`.docx`, `.xlsx`, `.pptx`, `.txt`) without violating Veil's zero-knowledge and Data Leak Prevention (DLP) boundaries, the embedded document editor runtime MUST satisfy strict non-negotiable architectural invariants:

1. **Zero Disk Persistence of Plaintext:** Unencrypted document payloads, auto-save drafts, backup copies, `.~lock.*` lockfiles, recent-file MRU lists, browser caches, and crash-recovery artifacts MUST NEVER be written to persistent local storage or cloud sync folders.
2. **Zero External Network Access:** The editor runtime MUST operate 100% offline with zero telemetry, CDN calls, update checks, cloud fonts, or outbound socket connections. All IPC MUST be strictly bound to an isolated localhost loopback (`127.0.0.1` / `::1`) or OS-native IPC channel (`pipe` / Unix domain socket / anonymous pipe) exclusively managed by the Rust core.
3. **Hardened Tauri v2 CSP & Capability Compatibility:** `crates/veil-desktop/src/security.rs` enforces a frozen, compile-time-verified Content Security Policy (`default-src 'none'`, `script-src 'self'`, `style-src 'self'`, `connect-src 'self'`, `frame-src 'none'`, `frame-ancestors 'none'`, `worker-src 'none'`, forbidding `'unsafe-inline'`, `'unsafe-eval'`, `http://`, `https://`, `ws://`, `wss://`, `blob:`, `filesystem:`) and minimized capabilities (`core:event:allow-listen`, `core:event:allow-unlisten` only). The editor architecture MUST NOT weaken CSP or require `<iframe>` embedding or direct WebView `fetch()`/`WebSocket` access to loopback HTTP servers.
4. **Deterministic Lifecycle Supervision:** The Rust core (`EditorRuntimeManager`) MUST own process spawning, health probing, bounded crash recovery with fail-closed exhaustion, and forced deterministic teardown on `lock_session`, `logout`, `close_document_session`, `WindowEvent::CloseRequested` / `Destroyed`, `RunEvent::ExitRequested` / `Exit`, and `Drop` (leaving zero orphaned processes and zero unscrubbed memory buffers).
5. **Memory-Channel & OS Sandbox Readiness:**
   - **Phase 2 Wave 3 (`#37 + #38`):** Must integrate cleanly with memory-backed Open I/O interception (`memfd_create` / anonymous pipes / in-memory IPC) and atomic Save/Close stream interception with fresh CSPRNG nonces and DEK key rotation.
   - **Phase 3 (`#50`, `#52`, `#53`, `#56`, `#59`, `#60`):** Must execute cleanly inside `crates/veil-sandbox`'s `SandboxExecutor` under Windows `AppContainer` / ephemeral Windows Sandbox (`.wsb`), macOS App Sandbox entitlements, and Linux unprivileged namespaces (`user`, `mount`, `PID`, `network`) + `cgroups` v2 (`memory.swap.max = 0`) + `seccomp-bpf` + AppArmor/SELinux.
6. **Format Scope Separation:** Strictly handles editable formats (`.docx`, `.xlsx`, `.pptx`, `.txt`) when the verified Ed25519 server capability grants `CapabilityAccessMode::Editable`. View-only formats (`.pdf`, `.png`, `.jpg`, `.webp`) and `CapabilityAccessMode::ViewOnly` sessions MUST be rejected fail-closed and routed exclusively to the isolated view-only renderer (`#40 + #41`).

---

## 2. Candidate Evaluation: OnlyOffice vs. LibreOffice

We rigorously evaluated the two HLR-identified office suites:

- **Option A — OnlyOffice** (Document Server or Desktop Editors)
- **Option B — LibreOffice** (Headless local daemon `soffice` / LibreOfficeKit core)

### 2.1 Detailed Comparison Matrix

| Evaluation Criterion | Option A: OnlyOffice (Document Server / Desktop Editors) | Option B: LibreOffice (Headless Daemon / LibreOfficeKit) |
|---|---|---|
| **Cross-Platform Packaging Size (Win/macOS/Linux)** | **High.** Document Server requires a full server stack (Node.js, PostgreSQL, Redis/RabbitMQ, NGINX — ~1.5–2.5 GB container image, unsuitable for lightweight native desktop installers). Desktop Editors bundles Qt + Chromium Embedded Framework (CEF/V8), adding ~600–900 MB unpacked per platform on top of Tauri's native WebView. | **Moderate & Trimmable.** A stripped headless LibreOffice/LOK runtime (Writer, Calc, Impress core without Java/JRE, Base, Help packs, clip-art galleries, or legacy filters) packs to ~220–350 MB unpacked (~90–140 MB compressed installer payload) across Windows, macOS, and Linux with zero database or message-broker dependencies. |
| **Licensing & Redistribution** | **AGPLv3** (Community / Desktop Editors). Strong copyleft obligations for network/OEM embedding; commercial redistribution without AGPLv3 disclosure requires a paid proprietary OEM license. | **MPL-2.0** (Mozilla Public License 2.0). File-level weak copyleft; permits bundling unmodified LibreOffice binaries/libraries alongside Veil's Rust/Tauri desktop codebase without copyleft propagation to Veil's core crates. |
| **Offline & Zero-Network Operation** | **Difficult.** Document Server is built around HTTP/WebSocket WOPI-style callbacks between a browser `<iframe>` and a server; Desktop Editors embeds CEF with background update/cloud-connector services and Chromium network stack that must be patched or firewalled out. | **Native.** `soffice --headless --norestore --nolockcheck --nodefault --nofirststartwizard --nologo` operates 100% offline with zero cloud connectors, zero external servers, and zero network calls when launched with a sanitized environment and empty network namespace / AppContainer zero-network policy. |
| **Loopback / OS IPC Control & Memory-Channel Compatibility (`#37+#38`)** | **Poor fit for memory pipes.** Document Server expects HTTP download/callback URLs (`document.url`, `callbackUrl`) and WebView `<iframe>` rendering. Desktop Editors is a monolithic GUI process without a clean headless binary pipe / `memfd` document load API. | **Excellent.** Supports OS-native local IPC pipes (`--accept="pipe,name=<channel>;urp;"` with zero TCP socket) and loopback-only sockets (`--accept="socket,host=127.0.0.1,port=<port>;urp;"`), plus LibreOfficeKit (`LOK`) in-memory stream loading (`documentLoadFromMemory`) and `/proc/self/fd/<n>` / anonymous pipe I/O for Wave 3 `#37+#38`. |
| **Disk-Persistence Disablement (auto-save, backups, lockfiles, recent files)** | **High leakage risk.** CEF/Chromium writes profile caches, GPU shader caches, IndexedDB/LocalStorage, crash dumps, and unpacked OOXML scratch folders to disk by default; Document Server writes working caches to `/var/lib/onlyoffice/documentserver/App_Data/cache/files`. | **Explicitly controllable.** CLI flags (`--norestore`, `--nolockcheck`, `--nofirststartwizard`) combined with hardened `registrymodifications.xcu` settings (`AutoSave=false`, `CreateBackup=false`, `UseLocking=false`, `PickListSize=0`, `HistorySize=0`) and an ephemeral RAM-backed `-env:UserInstallation` (`tmpfs` in Phase 3 mount namespace) prevent lockfiles (`.~lock.*`), backups, and recovery persistence. |
| **Memory Footprint & Startup Latency** | **Heavy.** CEF + V8 + canvas renderer consumes ~350–600 MB RSS at idle with 2–4 s cold start (in addition to Tauri's WebView). Document Server requires ≥2 GB RAM. | **Leaner.** Warm headless LibreOffice worker uses ~120–220 MB RSS with 400–800 ms cold start (<50 ms per document open once warm). Paired with Veil's pure-Rust in-memory `.txt` and structured OOXML engine (<5 MB RSS, <5 ms startup), lightweight edits avoid spawning heavy office workers entirely. |
| **OS Sandbox Isolation (Phase 3 `#50+`)** | **Major friction.** Bundled CEF/Chromium includes its own multi-process sandbox architecture that conflicts with Windows `AppContainer`, macOS App Sandbox nested helper restrictions, and Linux `CLONE_NEWUSER`/`CLONE_NEWPID`/`seccomp-bpf` filters. | **Clean single-process-tree sandbox target.** Headless `soffice` runs cleanly as a sandboxed child worker under `veil-sandbox::SandboxExecutor` inside Windows `AppContainer` / ephemeral `.wsb`, macOS App Sandbox helper entitlements (zero network, restricted container), and Linux namespaces + cgroups v2 (`memory.swap.max = 0`) + `seccomp-bpf` + AppArmor/SELinux. |
| **Format Fidelity (`.docx`, `.xlsx`, `.pptx`, `.txt`)** | Very high OOXML fidelity (OOXML is OnlyOffice's native internal canvas format), moderate `.txt` overhead. | High OOXML fidelity across WordprocessingML (`.docx`), SpreadsheetML (`.xlsx`), and PresentationML (`.pptx`) via mature C++ filters; `.txt` is trivial. |
| **Strict Tauri CSP Compliance (`frame-src 'none'`, `connect-src 'self'`)** | **Incompatible without weakening CSP.** OnlyOffice's web editor requires embedding an `<iframe>` and allowing WebView HTTP/WebSocket connections (`connect-src http://127.0.0.1:* ws://127.0.0.1:*`, `frame-src http://127.0.0.1:*`, and `'unsafe-inline'`/`'unsafe-eval'` for editor bundles). | **100% CSP-compliant.** Rust core owns the loopback/IPC channel to LibreOffice (and the built-in pure-Rust `.txt`/OOXML engine) and bridges strictly typed document state and edit commands over Tauri v2 IPC (`invoke`). `tauri.conf.json` and `security.rs` remain completely frozen. |

---

## 3. Architectural Decision

**Decision:** Select **LibreOffice (headless local daemon / LibreOfficeKit)** as the external high-fidelity office runtime, orchestrated behind a **hybrid dual-layer Rust `EditorRuntimeManager`** architecture:

1. **Trait-Abstracted Rust Runtime Supervision (`EditorRuntimeBackend`):**
   - **`LocalHeadlessEditorBackend`** supervises a local headless LibreOffice (`soffice`) process (or configured local headless helper binary) with:
     - Fail-closed bind validation (`EditorBindConfig`): allows ONLY loopback TCP (`IpAddr::is_loopback() == true`, e.g., `127.0.0.1:0`) or validated OS IPC channel names (`[A-Za-z0-9._-]`, rejecting path traversal, slashes, control chars, and wildcards) with `external_network_disabled == true` and `disable_disk_persistence == true`.
     - Sanitized child environment (`Command::env_clear()` removing all proxy/cloud/token environment variables) and nullified stdio.
     - Hardened LibreOffice flags (`--headless`, `--norestore`, `--nolockcheck`, `--nodefault`, `--nofirststartwizard`, `--nologo`, and `--accept=socket,host=<loopback>,port=<port>;urp;` or `--accept=pipe,name=<channel>;urp;`).
     - Deterministic crash detection (`Child::try_wait()`), bounded automatic crash recovery with backoff (`max_restarts`, failing closed to `EditorRuntimeHealth::Failed` once exhausted), and unconditional `kill()` + `wait()` reaping on teardown and `Drop`.
   - **`SimulatedEditorBackend`** provides a deterministic, zero-external-binary runtime implementation for headless CI runners across Linux, macOS, and Windows, exercising identical loopback binding validation, health probes, injected crashes, bounded crash recovery, and forced teardown hooks.
2. **Built-In Pure-Safe Rust In-Memory `.txt` & Structured OOXML Engine:**
   - Implemented entirely inside `#![forbid(unsafe_code)]` Rust in `crates/veil-desktop/src/editor_runtime.rs` with zero disk writes.
   - Handles `.txt` (UTF-8 in-memory text buffer) natively and parses/edits/re-serializes `.docx`, `.xlsx`, and `.pptx` OOXML ZIP packages (`PK\x03\x04` local file headers, IEEE 802.3 CRC-32, central directory `PK\x01\x02`, EOCD `PK\x05\x06`, and XML document parts) strictly inside `veil_crypto::SecretBuffer` / `zeroize::Zeroizing` buffers tracked by `PurgeRegistry`.
   - Allows Veil to open, render, and edit `.docx`, `.xlsx`, `.pptx`, and `.txt` inside the hardened Tauri desktop viewport immediately with zero CSP relaxation, while delegating optional high-fidelity layout/conversion workloads to `LocalHeadlessEditorBackend` strictly behind the Rust core boundary.
3. **Zero-Trust WebView Viewport Bridge:**
   - The WebView renders editable document content inside a dedicated `.editor-viewport-surface` container (`data-editor-viewport-surface="true"`, ready for `#44` dynamic watermark overlay attachment) using CSS classes exclusively (`editorViewport.css`, zero inline styles, zero `<iframe>`, zero `fetch()`).
   - All mutations flow through 5 typed Tauri IPC commands (`editor_open_session`, `editor_health`, `editor_get_buffer`, `editor_apply_edit`, `editor_close_session`) that enforce authenticated `DesktopAppState` session continuity (`expected_session_id`), `CapabilityAccessMode::Editable`, and editable-format allowlisting fail-closed.

---

## 4. Packaging & Distribution Strategy

| Platform | Bundled Runtime Packaging | Optional Runtime Discovery / Provisioning | Disk Persistence Controls |
|---|---|---|---|
| **Windows (x64 / ARM64)** | Trimmed headless LibreOffice portable subset bundled as signed read-only sidecar resources under `<app_resources>/libreoffice/` (no JRE, Base, or Help). | Explicit signed path via `VEIL_EDITOR_BINARY` (validated before spawn) or bundled resource path; falls back to Veil's built-in pure-Rust in-memory `.txt`/OOXML engine when no external office binary is installed. | `--norestore --nolockcheck --nofirststartwizard`, read-only user profile template disabling auto-save/backup/MRU, launched inside `AppContainer` (Phase 3 `#52`) or `.wsb` (`#53`). |
| **macOS (Universal arm64/x64)** | Signed helper bundle inside `Veil.app/Contents/Helpers/libreoffice-worker/` with hardened `veil-helper.entitlements` (Phase 3 `#56`). | Same verified binary resolution with code-signature verification in release builds; built-in pure-Rust engine always available. | Hardened App Sandbox helper profile denying network and arbitrary filesystem writes; ephemeral in-memory profile dir. |
| **Linux (x86_64 / aarch64)** | Bundled AppImage/deb/rpm sidecar or pinned system LibreOffice headless package (`libreoffice-core-nogui`) verified by path/policy. | `VEIL_EDITOR_BINARY` or system `soffice` when configured; built-in pure-Rust engine always available for lightweight/CI execution. | Unprivileged `CLONE_NEWUSER \| CLONE_NEWNS \| CLONE_NEWPID \| CLONE_NEWNET` with read-only rootfs, `tmpfs` ephemeral profile, `cgroups` v2 `memory.swap.max = 0`, `seccomp-bpf` + AppArmor/SELinux (Phase 3 `#59+#60`). |

---

## 5. Security Invariants Enforced

1. **Loopback / OS IPC Only (Fail-Closed):** `EditorBindConfig::validate()` rejects non-loopback IP addresses (`0.0.0.0`, `::`, RFC1918 LAN, public IPs), rejects `external_network_disabled == false`, rejects `disable_disk_persistence == false`, and rejects unsafe IPC channel names (`..`, `/`, `\`, control chars, empty strings).
2. **Zero-Knowledge & Capability Enforcement:**
   - Every `editor_open_session`, `editor_get_buffer`, and `editor_apply_edit` verifies an active authenticated `DesktopAppState` session and `expected_session_id` continuity before touching any editor buffer.
   - `CapabilityAccessMode::ViewOnly` sessions and view-only formats (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.webp`, plus disguised magic headers like `%PDF-` renamed to `.docx`) are rejected fail-closed.
   - Lock ordering invariant: `DesktopAppState` locks (`session -> active_documents`) are NEVER held across `.await` and NEVER held while acquiring `EditorRuntimeManager` internal mutexes.
3. **Deterministic Memory Zeroization & Process Teardown:**
   - Every open editor buffer stores plaintext bytes in a `veil_crypto::SecretBuffer` registered with a per-session `PurgeRegistry`, and structured content implements `Zeroize` + `Drop`.
   - `EditorRuntimeManager::attach_to_desktop_state()` subscribes to `DesktopAppState::session_purge_registry().register_hook(...)` via a `Weak` pointer (zero reference cycles) so `lock_session`, `logout`, `WindowEvent::CloseRequested`/`Destroyed`, and `RunEvent::ExitRequested`/`Exit` deterministically close every editor session, zeroize all buffers, and `kill()` + `wait()` any child process.
   - Per-document cleanup hooks on each `ActiveDocumentSession`'s `PurgeRegistry` ensure `close_document_session` also purges any attached editor session immediately.
   - `Debug` implementations redact all document text, paragraphs, spreadsheet cells, and slide bodies (`[REDACTED]`).
4. **Frozen CSP & Capabilities:** Zero edits to `tauri.conf.json`, `capabilities/desktop-core.json`, or `crates/veil-desktop/src/security.rs`.

---

## 6. Roadmap Integration Plan

### Phase 2 Wave 3 (`#37 + #38`: In-Memory Editor I/O & Atomic Save/Rotation)
- `#37` plugs into `EditorRuntimeManager`'s memory seam (`open_session_from_bytes` / backend memory-channel adapter) to stream capability-verified, swap-pinned decrypted plaintexts over `memfd_create` / anonymous pipes / memory-backed IPC directly into the headless LibreOffice runtime with automated filesystem auditing confirming zero plaintext temp files.
- `#38` consumes `EditorRuntimeManager::snapshot_plaintext_bytes()` on Save/Close, re-encrypts the in-memory byte stream with fresh CSPRNG nonces (and optional DEK key rotation via `POST /v1/keys/rotate`), commits atomically via `StorageBackend::put_blob_atomic`, and immediately triggers `editor_close_session` + `PurgeRegistry::on_file_close()`.

### Phase 3 (`#50`, `#52`, `#53`, `#56`, `#59`, `#60`: OS-Level Sandboxing)
- `#50` introduces `crates/veil-sandbox` (`SandboxExecutor` + framed `MemoryPipeChannel`). `LocalHeadlessEditorBackend` will delegate child process spawning to `SandboxExecutor` so headless LibreOffice runs strictly inside Windows `AppContainer`/`.wsb`, macOS App Sandbox, or Linux namespaces + `cgroups` v2 + `seccomp-bpf` + AppArmor/SELinux while keeping `crates/veil-desktop` strictly `#![forbid(unsafe_code)]`.

---

## 7. Consequences & Trade-Offs

- **Positive:** Preserves Veil's strict zero-inline, frame-free Tauri CSP; avoids AGPLv3 copyleft exposure; eliminates redundant Chromium/CEF runtime overhead and sandbox conflicts; delivers immediate offline `.txt`/`.docx`/`.xlsx`/`.pptx` editing in pure-safe Rust with deterministic CI testability and a clean upgrade path to headless LibreOffice + `veil-sandbox`.
- **Trade-Offs:** Complex OOXML visual layout (macros, tracked changes, embedded charts, advanced slide animations) requires the optional bundled LibreOffice headless worker rather than the lightweight pure-Rust structured OOXML model. Standard OOXML files compressed with Deflate (ZIP method 8) will be decoded via the headless LibreOffice / Wave 3 in-memory I/O pipeline, while pure-Rust structured OOXML round-trips stored (ZIP method 0) OOXML archives with zero additional crate dependencies.
