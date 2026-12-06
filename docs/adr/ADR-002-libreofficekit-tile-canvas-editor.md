# ADR-002: Sandboxed LibreOfficeKit (LOK) Tile-Rendered WYSIWYG Canvas Editor

- **Status:** Accepted
- **Date:** 2026-12-06
- **Issue / Story:** `#96` (Companion UI Story `#97`, Epic `#88`, Milestone #4)
- **Extends / Supersedes:** Extends [ADR-001](./ADR-001-embedded-document-editor.md) (supersedes loopback UNO TCP daemon design with out-of-process `MemoryPipeChannel` LibreOfficeKit tile rendering while preserving the pure-Rust in-memory `.txt`/OOXML fallback)
- **HLR Traceability:** HLR §2 (*Zero-Knowledge / Memory-Only Pipeline*), HLR §5 (*OS-Level Sandboxing*), HLR §6 (*Embedded Document Editor — Word/Excel/PowerPoint*), HLR §7 (*Phases 2 & 3*)
- **Deciders:** Veil Core Desktop & Security Engineering

---

## 1. Context & Requirements

[ADR-001](./ADR-001-embedded-document-editor.md) selected LibreOffice over OnlyOffice and introduced a pure-safe Rust in-memory `.txt`/OOXML fallback engine (`crates/veil-desktop/src/editor_runtime.rs`). While the pure-Rust fallback delivers fast, zero-dependency structured edits, full Microsoft Office WYSIWYG fidelity for complex `.docx` (Word), `.xlsx` (Excel formulas, formatting, multi-sheet workbooks), and `.pptx` (PowerPoint multi-slide layouts) requires a real layout and calculation engine.

At the same time, Veil's Phase 3/4 hardening invariants prohibit:

1. **In-Process C++ Document Parsers in `veil-desktop`:** `crates/veil-desktop` holds session tokens, Ed25519 capability claims, and decrypted DEKs/plaintexts and is strictly `#![forbid(unsafe_code)]`. Linking or `dlopen`-ing LibreOffice's multi-million-line C++ parser directly inside `veil-desktop` would break `#![forbid(unsafe_code)]` and expose all desktop secrets to any C++ memory corruption bug.
2. **Unauthenticated Loopback TCP UNO Ports:** Exposing `--accept="socket,host=127.0.0.1,port=...;urp;"` opens a local TCP attack surface reachable by other same-user processes and requires network namespace exceptions.
3. **Host Disk Leakage:** Any decrypted `.docx`/`.xlsx`/`.pptx` bytes, LibreOffice AutoRecovery drafts, `.~lock.*` lockfiles, `.bak` backups, MRU history, or swap pages written to host disk violate HLR §2.
4. **CSP Weakening or `<iframe>` Embedding:** `crates/veil-desktop/tauri.conf.json` and `crates/veil-desktop/src/security.rs` enforce a frozen strict CSP (`default-src 'none'`, `script-src 'self'`, `style-src 'self'`, `connect-src 'self'`, `frame-src 'none'`, `frame-ancestors 'none'`, `worker-src 'none'`, zero `'unsafe-inline'`, zero `'unsafe-eval'`, zero `blob:`, zero `data:`).

---

## 2. Architecture Overview: Collabora-Style Sandboxed LOK Tile Worker

Veil adopts a **two-process Collabora-style tile-canvas architecture**:

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ veil-desktop (Rust / Tauri v2, #![forbid(unsafe_code)])                 │
│  ┌─────────────────────────┐      ┌──────────────────────────────────┐  │
│  │ WebView (<canvas> UI)   │◄────►│ lok_bridge.rs (#97)              │  │
│  │ putImageData(RGBA tiles)│ IPC  │ - Auth / Claim Expiry / #44 Gate │  │
│  │ Frozen CSP, zero iframe │      │ - UNO Guard (host + worker)      │  │
│  └─────────────────────────┘      └───────────────┬──────────────────┘  │
└───────────────────────────────────────────────────┼─────────────────────┘
                                                    │ veil-sandbox
                                                    │ MemoryPipeChannel
                                                    │ ("VSPC" binary frames,
                                                    │  stdin/stdout pipes)
┌───────────────────────────────────────────────────▼─────────────────────┐
│ veil-lok-worker (Sandboxed Child Process via veil-sandbox)              │
│  - Zero network, zero host clipboard, RLIMIT_CORE=0, cgroups swap=0     │
│  - Private duplicated IPC stdout (FD 1 redirected to /dev/null)         │
│  - Single-threaded RealLokEngine + fail-closed UNO command guard        │
│  - Audited FFI boundary ONLY in crates/veil-lok-worker/src/ffi.rs       │
│  - Dynamic dlopen / LoadLibraryExW -> libsofficeapp / libmergedlo       │
│  - Ephemeral RAM-backed profile (tmpfs /dev/shm) + 18-key hardened XCU  │
└─────────────────────────────────────────────────────────────────────────┘
```

### Key Evolution from `ADR-001`

| Dimension | `ADR-001` Initial Concept | `ADR-002` Sandboxed LOK Tile Canvas (`#96` + `#97`) |
|---|---|---|
| **Process Isolation** | Headless `soffice` daemon via loopback UNO TCP / pipe | Dedicated `crates/veil-lok-worker` binary spawned by `veil-sandbox::SandboxExecutor` |
| **Transport** | Loopback TCP UNO socket or pipe | Bounded framed binary IPC (`"VSPC"`) strictly over `veil-sandbox::MemoryPipeChannel` (`stdin`/`stdout` anonymous OS pipes) |
| **Unsafe Boundary** | Zero `unsafe` in `veil-desktop` | `veil-desktop` remains `#![forbid(unsafe_code)]`; all `unsafe` dynamic loading & LOK C ABI vtable calls live exclusively in `crates/veil-lok-worker/src/ffi.rs` |
| **Rendering Surface** | Pure-Rust form/text DOM fallback | On-demand RGBA pixel tiles (`paintTile` / `paintPartTile`) painted onto `<canvas>` via `CanvasRenderingContext2D.putImageData` |
| **Host Escape Controls** | CLI flags + basic XCU | Dual-sided fail-closed UNO allowlist/denylist (`uno_guard.rs`), 18-key hardened `registrymodifications.xcu`, zero-network sandbox, and ignored `HYPERLINK_CLICKED` callbacks |

---

## 3. Architectural Decision

1. **Out-of-Process Worker Crate (`crates/veil-lok-worker`):**
   - LibreOfficeKit is **never** loaded in-process inside `veil-desktop`. All LOK calls run inside the isolated `veil-lok-worker` binary spawned by `veil-sandbox::SandboxExecutor` (Linux namespaces + `cgroups` v2 `memory.swap.max = 0` + `seccomp-bpf` + AppArmor/SELinux, macOS App Sandbox helper entitlements, Windows `AppContainer` / Job Object `KILL_ON_JOB_CLOSE`).
   - All `unsafe` code is isolated strictly inside `crates/veil-lok-worker/src/ffi.rs` (explicitly listed in `scripts/audit-unsafe.sh` `AUDITED_FILES`), adhering to workspace-enforced `undocumented_unsafe_blocks = "deny"`, `multiple_unsafe_ops_per_block = "deny"`, and zero `unwrap`/`expect`/`panic`. Every other module in `crates/veil-lok-worker` and the `veil-lok-worker` binary entrypoint enforces `#[forbid(unsafe_code)]` / `#![forbid(unsafe_code)]`.
   - `ffi.rs` duplicates process `stdout` (`FD 1` / `STD_OUTPUT_HANDLE`) to a private IPC writer and redirects `stdout` to `/dev/null` (`NUL` on Windows) before initializing LibreOffice so stray C++/GLib/fontconfig output can never corrupt `"VSPC"` binary frames.

2. **Zero Compile-Time SDK Dependency & Dynamic Runtime Loading:**
   - `crates/veil-lok-worker` defines the verified stable C ABI prefix of `LibreOfficeKitClass` (fields `0..=13` through `runLoop`) and `LibreOfficeKitDocumentClass` (fields `0..=33` through `paintPartTile`, preserving field `20` `paste`) with raw-pointer `n_size` + `offset_of!` bounds checks before reading any vtable slot.
   - At runtime, `ffi.rs` dynamically loads the platform shared library via `libc::dlopen` (Unix) or `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` (Windows) with primary-then-merged fallback (`libsofficeapp.so` -> `libmergedlo.so` on Linux, `libsofficeapp.dylib` -> `libmergedlo.dylib` on macOS, `sofficeapp.dll` -> `mergedlo.dll` on Windows). The loaded DSO handle is retained for process lifetime (never `dlclose`d, matching upstream `LibreOfficeKitInit.h`), and LOK-allocated strings are freed via `kit->pClass->freeError` for cross-CRT safety.
   - **Deterministic Binary Discovery Order (`discovery.rs`):**
     1. `VEIL_LOK_PROGRAM_PATH` environment variable (validated absolute, non-traversal directory containing a valid platform LOK shared library).
     2. Bundled application resource sidecar: `<app_resources>/libreoffice/program`.
     3. Verified OS system install paths:
        - Linux: `/usr/lib/libreoffice/program`, `/usr/lib64/libreoffice/program`
        - macOS: `/Applications/LibreOffice.app/Contents/Frameworks`
        - Windows: `C:\Program Files\LibreOffice\program`
   - **MPL-2.0 Compliance:** LibreOfficeKit is licensed under MPL-2.0 (file-level weak copyleft). Dynamic runtime loading of unmodified LibreOffice binaries/libraries in an out-of-process worker preserves clean license separation from Veil's `MIT OR Apache-2.0` Rust crates while allowing installers to bundle unmodified LibreOffice runtime sidecars with standard MPL-2.0 notices and source-offer links.

3. **Zero-Disk Memory-Only Pipeline & Hardened Ephemeral Profile:**
   - Decrypted document bytes (`.docx`, `.xlsx`, `.pptx`) and saved output bytes travel exclusively inside `IPC_FLAG_SENSITIVE_PAYLOAD` `"VSPC"` binary frames over `MemoryPipeChannel`, unpacked into `zeroize::Zeroizing<Vec<u8>>` with redacted `Debug` implementations. Plaintext is never passed via CLI arguments, environment variables, or host filesystem paths.
   - Because LibreOfficeKit's `documentLoadWithOptions` and `saveAs` APIs consume `file://` URLs with format extensions, the worker provisions an owner-only (`0o700`) `vlok-<16-hex>` ephemeral workspace inside RAM-backed `tmpfs` (`/dev/shm` on Linux, or `VEIL_LOK_SCRATCH_DIR` pointing to the sandbox's private `tmpfs` mount inside `pivot_root`, combined with `cgroups` v2 `memory.swap.max = 0`; `/private/tmp` on macOS to stay under the 104-byte `SUN_LEN` pipe socket cap; ephemeral sandbox scratch on Windows).
   - The workspace seeds `user/registrymodifications.xcu` (`0o600`) disabling all 18 persistence/network/macro keys: `AutoSave`, `UserAutoSaveEnabled`, `AutoSavePrompt`, `RecoveryInfo/Enabled`, `SessionData`, `CreateBackup`, `History/PickListSize`, `History/Size`, `MacroSecurityLevel = 3`, `DisableMacrosExecution = true`, `BlockUntrustedRefererLinks = true`, `UpdateCheck/AutoCheckEnabled = false`, `CollectUsageInformation = false`, `CrashReport = false`, `UseLocking = false`, and Calc/Writer external `Link = 2` (Never).
   - Process environment variables (`HOME`, `TMPDIR`, `TEMP`, `TMP`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, `XDG_DATA_HOME`, `SAL_USE_VCLPLUGIN=svp`, `SAL_DISABLE_RECOVERY=1`, `OOO_DISABLE_RECOVERY=1`, `SAL_ENABLE_FILE_LOCKING=0`) isolate LibreOffice completely from host `$HOME` and `/tmp`.
   - `libreofficekit_hook_2(install_path, user_profile_url)` is mandatory whenever an ephemeral profile is configured; falling back to legacy `libreofficekit_hook` (which writes into `$HOME`) is strictly rejected fail-closed.
   - Saved output files are read into bounded `Zeroizing<Vec<u8>>` buffers and immediately zero-overwritten + unlinked before returning; on `CloseDocument`, `Shutdown`, and `Drop`, all ephemeral files are symlink-safely zero-overwritten and recursively removed after LOK `destroy()` completes.

4. **Frozen Tauri Strict CSP via `<canvas>` `putImageData`:**
   - The worker converts `LOK_TILEMODE_BGRA` output into straight `RGBA` bytes (`width * height * 4`, strictly bounded by `MAX_TILE_DIMENSION_PX = 2048` and `MAX_TILE_RGBA_BYTES = 16 MiB`) and returns raw pixel buffers in the binary tail of `"VSPC"` frames (zero base64/JSON-array bloat).
   - Companion Story `#97` transfers RGBA tile bytes over typed Tauri IPC and draws them onto an HTML `<canvas>` using `ctx.putImageData(new ImageData(...), x, y)` beneath the `#44` tamper-resistant watermark `<canvas>`, keeping `tauri.conf.json`'s frozen CSP (`frame-src 'none'`, `connect-src 'self'`, zero `'unsafe-inline'`, zero `blob:`, zero `data:`, zero `<iframe>`) 100% untouched.

---

## 4. Packaging & Distribution Strategy

| Platform | Runtime Shared Library | Discovery Order | Sandbox & Swap Controls |
|---|---|---|---|
| **Linux (x86_64 / aarch64)** | `libsofficeapp.so` (fallback `libmergedlo.so`) | `VEIL_LOK_PROGRAM_PATH` -> `<app_resources>/libreoffice/program` -> `/usr/lib/libreoffice/program` -> `/usr/lib64/libreoffice/program` | `LinuxNamespaceSandboxExecutor` (`CLONE_NEWUSER\|NEWNS\|NEWPID\|NEWNET`), read-only `/usr/lib/libreoffice` + fonts, `tmpfs` ephemeral profile, `cgroups` v2 `memory.swap.max = 0`, `seccomp-bpf`, AppArmor/SELinux |
| **macOS (Universal arm64/x64)** | `libsofficeapp.dylib` (fallback `libmergedlo.dylib`) | `VEIL_LOK_PROGRAM_PATH` -> `<app_resources>/libreoffice/program` -> `/Applications/LibreOffice.app/Contents/Frameworks` | `MacOsAppSandboxExecutor` helper entitlements (zero network, no arbitrary FS writes), `/private/tmp/vlok-*` short path for `OSL_PIPE` |
| **Windows (x64 / ARM64)** | `sofficeapp.dll` (fallback `mergedlo.dll`) | `VEIL_LOK_PROGRAM_PATH` -> `<app_resources>/libreoffice/program` -> `C:\Program Files\LibreOffice\program` | `AppContainerSandboxExecutor` / Job Object `KILL_ON_JOB_CLOSE`, `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR \| LOAD_LIBRARY_SEARCH_DEFAULT_DIRS` (zero CWD DLL hijacking) |

When no LibreOffice runtime is installed on a user's machine, Veil gracefully retains `ADR-001`'s pure-Rust in-memory `.txt`/OOXML fallback engine and surfaces a non-blocking runtime status indicator (`lok_runtime_status` in `#97`).

---

## 5. Security Invariants Enforced

1. **Bounded Hybrid Binary IPC Protocol (`protocol.rs`):**
   - Rides inside `veil-sandbox::IpcFrame` with `LOK_IPC_MAX_FRAME_BYTES = 32 MiB` (strictly `<= ABSOLUTE_MAX_IPC_FRAME_BYTES = 64 MiB`), `MAX_DOCUMENT_BYTES = 24 MiB`, `MAX_TILE_DIMENSION_PX = 2048`, `MAX_TILE_RGBA_BYTES = 16 MiB`, `MAX_PREVIEW_DIMENSION_PX = 1024`, `MAX_JSON_META_BYTES = 256 KiB`, and `MAX_PARTS = 1024`.
   - Rejects oversized, truncated, or malformed frames fail-closed before allocation.
2. **Fail-Closed UNO Command Guard (`uno_guard.rs`):**
   - Enforces **both** a case-insensitive high-risk denylist (`.uno:Open`, `.uno:Save`, `.uno:SaveAs`, `.uno:SaveACopy`, `.uno:SaveAll`, `.uno:ExportTo*`, `.uno:Print*`, `.uno:RunMacro`, `.uno:BasicIDEAppear`, `.uno:MacroOrganizer`, `.uno:ScriptOrganizer`, `.uno:OpenHyperlinkOnCursor`, `.uno:OpenUrl`, `.uno:FollowHyperlink`, `.uno:InsertGraphic`, `.uno:InsertDoc`, `.uno:InsertFile`, `.uno:InsertObject*`, `.uno:LoadBasic`, `.uno:SendMail*`, `.uno:Quit`, `.uno:CloseDoc`, `.uno:CloseWin`, `.uno:Reload`, `.uno:NewDoc`, `.uno:OptionsTreeDialog`, etc.) **and** a strict fail-closed allowlist for Writer/Calc/Impress editing commands.
   - Rejects query-string smuggling (`?`), whitespace, control characters, non-`.uno:` prefixes, and URI/path schemes (`file://`, `http://`, `https://`, `ftp://`, `smb://`, `macro:`, `vnd.sun.star.script:`, `javascript:`, `data:`, UNC `\\`) recursively across `arguments_json`.
   - Exported publicly from `veil_lok_worker` so `#97`'s `lok_bridge.rs` enforces the identical guard on both host and worker sides.
3. **Callback Safety & Clipboard Isolation:**
   - LOK callback trampolines catch Rust panics (`std::panic::catch_unwind`, zero unwinding across C ABI), cap queued callbacks at `4096`, drop `LOK_CALLBACK_HYPERLINK_CLICKED` fail-closed, and strictly enforce `registerCallback(None)` -> `destroy()` -> `Arc::from_raw()` teardown ordering.
   - Host OS clipboard is never exposed to the worker (`allow_clipboard = false`); Cut/Copy/Paste remains strictly confined within the sandboxed LOK session.
4. **Pure-Safe Fallback & Testability (`MockLokEngine`):**
   - `LokEngine` trait cleanly separates `RealLokEngine` from deterministic `MockLokEngine` (`veil-lok-worker --mock`), enabling full cross-platform IPC/sandbox/UNO testing on Linux, macOS, and Windows without requiring LibreOffice installed on every developer or build host.

---

## 6. Verification & Integration Plan

1. **PR D (`#96` — Worker, FFI, Protocol & Linux Real-LOK CI):**
   - Cross-platform unit tests + `tests/mock_worker_integration.rs` (running on Linux, macOS, and Windows via both `MemoryPipePair` and `OsPipeSandboxExecutor` spawning `veil-lok-worker --mock`).
   - Real-LOK integration suite (`tests/real_lok_integration.rs`) running in a dedicated `ubuntu-latest` CI job with `libreoffice-core-nogui libreoffice-writer-nogui libreoffice-calc-nogui libreoffice-impress-nogui fonts-dejavu-core` verifying real `.docx` tile painting + text/bold editing + round-trip save, `.xlsx` `=SUM(A1:A2)` formula evaluation, `.pptx` multi-slide switching & distinct previews, dangerous UNO rejection, and zero host `/tmp`/`$HOME`/`/dev/shm` leakage.
2. **PR F (`#97` — Desktop Canvas UI & Bridge):**
   - Consumes `veil_lok_worker` (`LokWorkerClient`, `discover_libreoffice_program_path`, `validate_uno_command`, protocol types) inside `#![forbid(unsafe_code)]` `crates/veil-desktop/src/lok_bridge.rs`, enforcing session/claim expiry, `#44` watermark gating, `PurgeRegistry` teardown, HiDPI `<canvas>` `putImageData` rendering, LRU tile cache zeroization, Office Ribbon, Calc Formula Bar, and Impress Slide Rail.

---

## 7. Consequences & Trade-Offs

- **Positive:** Achieves genuine Word/Excel/PowerPoint WYSIWYG layout and formula calculation while keeping `veil-desktop` strictly `#![forbid(unsafe_code)]`, preserving frozen Tauri CSP, eliminating loopback UNO TCP ports, guaranteeing zero host disk persistence on Linux `tmpfs` + `memory.swap.max = 0`, requiring zero compile-time LibreOffice SDK headers, and maintaining clean MPL-2.0 boundaries.
- **Trade-Offs:**
  - Headless LibreOfficeKit carries a ~120–250 MB RSS footprint per active worker process and single-threaded VCL access serialization (`RealLokEngine` serializes calls behind a mutex and one worker process per sandboxed document session).
  - Real-LOK integration tests require headless LibreOffice packages (verified automatically in Linux CI), while macOS/Windows CI exercises `MockLokEngine` and `OsPipeSandboxExecutor` end-to-end without requiring multi-hundred-MB runner downloads.
