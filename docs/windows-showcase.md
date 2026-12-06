# Veil on Windows — Feature Showcase

This walkthrough showcases Veil's end-to-end zero-knowledge document workflow running locally on **Windows (`x86_64`)** against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated Docker PostgreSQL (`127.0.0.1:15432`).
- **Blind Storage (`Nextcloud` + local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Hardened Desktop Client (`veil-desktop`)** built with Tauri v2 + Windows WebView2, strict Content Security Policy (CSP), swap-pinned Rust memory (`VirtualLock` + `SecretBuffer` + `PurgeRegistry`), isolated in-memory document editing, view-only DLP canvas rendering, tamper-resistant dynamic watermarks, and native Windows OS display-capture protection (`WDA_MONITOR`).

> [!NOTE]
> **Why native OS screen capture is blocked on `veil-desktop`:** On Windows, Veil enforces `SetWindowDisplayAffinity(WDA_MONITOR)` fail-closed from frame 0 and re-verifies via `GetWindowDisplayAffinity` on window creation, focus, move, resize, and scale-factor changes (see [Section 7](#7-windows-os-display-capture-protection-appcontainer-windows-sandbox--vbs-enclave-verification)). Because Windows DWM renders protected windows as solid black to Snipping Tool, `BitBlt`, and screen-sharing apps, the UI screenshots below were captured from the live local Windows debug build via WebView2's built-in DevTools (`cfg!(debug_assertions)`) wired to the real `veil-desktop` Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `EditorRuntimeManager`, `EditorIoService`, `ViewerState`, `WatermarkState`) and live `veil-server` without weakening `WDA_MONITOR`.

---

## Feature Summary

| Capability | Implementation on Windows |
| :--- | :--- |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in Rust memory; strict CSP (`default-src 'none'; script-src 'self'`), navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **Mandatory TOTP MFA** | Password authentication transitions into `pending_totp`; workspace decryption remains locked until a live 6-digit RFC 6238 TOTP code (with replay protection) is verified. |
| **Encrypted VFS & Live Sync** | Client-side manifest decryption builds the virtual folder/file tree with effective `Edit` vs. `View-Only` capability badges while blind storage observes only opaque `ws_*` / `blob_*` files. |
| **Isolated In-Memory Editor** | Pure-safe OOXML and text editing for `.docx`, `.xlsx`, `.pptx`, and `.txt` streamed over an authenticated in-memory duplex pipe (`tokio_duplex_pipe`) with disk persistence, autosave, backups, lockfiles, and crash dumps disabled. |
| **Atomic Save & DEK Key Rotation** | Re-encrypts strictly in RAM with fresh CSPRNG nonces, optional DEK rotation (`key_v3 -> key_v4` via `POST /v1/keys/rotate`), and optimistic-concurrency blind storage commits. |
| **View-Only DLP Canvas Renderer** | Streams `.pdf` (PDF.js offline canvas) and `.png`/`.jpg`/`.webp` (WebGL2/Canvas) as raw binary `ArrayBuffer` bytes over IPC — zero Base64, zero `blob:` URLs, zero disk writes, with save/print/copy/context-menu/drag-drop/selection disabled. |
| **Dynamic Tamper-Resistant Watermark** | Server-verified diagonal overlay displaying user identity, client IP, capability mode, and live UTC timestamp inside a `MutationObserver`-guarded fail-closed overlay. |
| **Deterministic Memory Purge** | Session lock, logout, workspace switch, document close, or window exit triggers `PurgeRegistry` zeroization across all `VirtualLock`-pinned Rust `SecretBuffer` pages and wipes WebView canvases/inputs. |
| **Windows OS Hardening** | `SetWindowDisplayAffinity(WDA_MONITOR)` display-capture protection with readback verification, `VirtualLock` key pinning, zero-capability Windows `AppContainer` process isolation, ephemeral Windows Sandbox (`.wsb`) manifests, and VBS enclave bindings. |

---

## 1. Hardened Desktop Shell & Zero-Knowledge Runtime Boundary

Launching Veil on Windows initializes the Tauri v2 + WebView2 shell with strict CSP enforcement (`CSP Enforced · Rust Keys`), zero ambient network calls from WebView JavaScript, frame-0 `WDA_MONITOR` display-capture protection, and live runtime telemetry from `veil-desktop` and `veil-core`.

![Veil Desktop initial unauthenticated runtime status and login screen on Windows](./images/windows-showcase/01-login-and-runtime-status.png)

**What is shown:**
- **Runtime & Security Boundary card:** Reports host platform (`windows`), desktop/core version (`v0.1.0 / v0.1.0`), connected Orchestration Server (`http://127.0.0.1:8443`), supported AEAD cipher suites (`aes-256-gcm`, `chacha20-poly1305`), blind-storage sync root readiness (`Configured`), and active Rust-resident document session count (`0`).
- **Authentication card:** Password inputs are cleared synchronously in the DOM before IPC dispatch so credentials never linger in WebView state.

---

## 2. Mandatory RFC 6238 TOTP MFA Step-Up Authentication

After verifying the account password against `veil-server`, accounts with TOTP MFA enrolled enter `pending_totp` state. Workspace discovery, encrypted manifest decryption, and document access stay fail-closed until a fresh 6-digit RFC 6238 authenticator code is verified (with server-side per-timestep replay detection).

![Veil Desktop mandatory TOTP MFA challenge screen on Windows](./images/windows-showcase/02-totp-mfa-challenge.png)

**What is shown:**
- Top-bar lifecycle pill transitions to amber `pending_totp` and exposes **Lock Session** and **Logout & Purge** controls.
- The **Mandatory TOTP MFA Challenge** card displays the enrolled account (`admin-mxb3aofc@veil.local`), RBAC role (`admin`), active Windows X25519 device identifier (`dev_win_admin_01`), and pending step-up assertion status.
- Both the **Authenticated Workspace Browser** and **Active Rust-Resident Document Sessions** remain locked until MFA succeeds.

---

## 3. Zero-Knowledge Workspace Discovery, Encrypted VFS & Live Sync

Once TOTP MFA succeeds, Veil discovers mounted opaque workspaces (`ws_<uuid>`) and unlocks the selected workspace manifest strictly inside Rust using the local Argon2id-protected X25519 device keystore (`dev_win_admin_01`).

![Authenticated Workspace Browser showing decrypted virtual folder tree and live sync status on Windows](./images/windows-showcase/03-workspace-browser-tree.png)

**What is shown:**
- **Workspace discovery & decryption:** Discovers `ws_713a5823-aa04-47e6-9d34-05e6a31437eb` (*Project Phoenix Vault*) and decrypts the virtual folder hierarchy (`/Architecture`, `/Confidential`, `/Engineering`) strictly in Rust RAM; switching workspaces deterministically purges all active document sessions.
- **Live sync & capability classification:** Header reports `● SYNCED Watching · seq #0` alongside `Workspace Capability: Editable` and manifest summary (`rev 8 · 3 folder(s) · 4 file(s) (2 edit, 2 view-only)`).
- **Effective permission badges:** Editable OOXML/text formats (`.docx`, `.txt`) surface `Edit` and `Open (Edit)`, while view-only formats (`.png`, `.pdf`) automatically enforce `View-Only (Format)` and `Open (View-Only)`.

Meanwhile, inspecting the blind-storage sync directory on Windows (`.dev-data\nextcloud-sync\Veil\ws_713a5823-aa04-47e6-9d34-05e6a31437eb\`) confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk (and scanning all five blobs for filenames or plaintext sentinels returns **0 matches**):

```text
.\Veil\ws_713a5823-aa04-47e6-9d34-05e6a31437eb\blob_0b4afd84-364d-4ebc-bce8-61a280b09e6c    976 B
.\Veil\ws_713a5823-aa04-47e6-9d34-05e6a31437eb\blob_25ca026c-e6d4-4049-8a30-7f5c6bc9d4a7   1334 B
.\Veil\ws_713a5823-aa04-47e6-9d34-05e6a31437eb\blob_36313c33-bbc4-4f6b-bf64-2c81425168f9    738 B
.\Veil\ws_713a5823-aa04-47e6-9d34-05e6a31437eb\blob_8a540772-46fc-4a70-99c6-99a5dc32d0c9   3024 B
.\Veil\ws_713a5823-aa04-47e6-9d34-05e6a31437eb\blob_cfb6a3cf-8477-43c5-b818-d556c6bc530a 108187 B
```

---

## 4. Isolated In-Memory OOXML & Text Editor & Dynamic Watermark Overlay

Opening an editable document verifies the server's pinned Ed25519 capability claim (`cap_ed25519_67278de6195c6c33`), decrypts the AEAD payload strictly into `VirtualLock`-pinned Rust RAM, and streams it into Veil's isolated embedded editor over an authenticated in-memory duplex pipe (`tokio_duplex_pipe`). Autosave, backups, lockfiles, crash-recovery dumps, recent-file lists, and external networking are all disabled.

### 4.1 `.docx` Document Editing & Live Watermark Overlay

![Isolated in-memory DOCX editor with structured paragraphs and dynamic watermark overlay on Windows](./images/windows-showcase/04-embedded-editor-docx-watermark.png)

**What is shown:**
- **Runtime isolation telemetry:** `Runtime: Healthy`, `Loopback/IPC · Network Disabled (127.0.0.1:60328)`, `Restarts: 0/3`, `.DOCX`, `Rev #1 · Clean`, `Disk Persistence: Disabled`, and `Watermark Verified · 127.0.0.1`.
- **In-memory pipe transport:** Status banner confirms `Loaded "Windows_Security_Review.docx" (.DOCX) via in-memory pipe (tokio_duplex_pipe, 2302 B).` (`key_v1 · chacha20-poly1305`) with zero temporary files written to Windows NTFS or `%TEMP%`.
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`admin-mxb3aofc@veil.local`, user ID, client IP `127.0.0.1`, `EDITABLE` mode, and live UTC timestamp) across both the Active Document Session card and the editor viewport. Attempting to strip or hide the overlay triggers the `MutationObserver` fail-closed viewport lock.

### 4.2 `.txt` In-Memory Editing & Atomic Save with DEK Key Rotation

![In-memory TXT editor after atomic save and DEK key rotation from v3 to v4 on Windows](./images/windows-showcase/05-embedded-editor-txt-key-rotation.png)

**What is shown:**
- **In-memory text editing:** Editing `/Confidential/Q4_Secret_Brief.txt` updates the RAM buffer (`Rev #2 · Clean`, `374 B`, updated SHA-256 digest `fcf084403d46623c59238fe4…`) without touching the local filesystem.
- **Atomic Save & Key Rotation (`Save & Rotate Key`):** Re-encrypts the document in RAM using a fresh `AES-256-GCM` Data Encryption Key (`key_v3 -> key_v4`) and fresh CSPRNG nonces (`Fresh CSPRNG Nonce`), revokes prior envelopes via `POST /v1/keys/rotate`, re-wraps recipient envelopes for both authorized device keys (`Rotated v3→v4 (2 env)`), and commits an optimistic-concurrency write to blind storage (`Clean · Synced to Blind Storage`, `rev #4`).

---

## 5. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 5.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted PDF with dynamic watermark on Windows](./images/windows-showcase/06-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** `PDF.js Offline Canvas` and `DLP Locked · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Page navigation (`1 / 1`), zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), and single-click **Close & Zeroize** with zero filesystem or storage sync writes.
- **Server-verified watermark overlay:** Drawn directly over the rendered PDF canvas.

### 5.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying zero-knowledge lifecycle diagram with dynamic watermark on Windows](./images/windows-showcase/07-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/Architecture/Veil_Zero_Knowledge_Pipeline.png` (`107,802 B`, `sha256: 786110212383a6e7…`) routes through the `WebGL2 / Canvas Image Pipeline` under identical view-only DLP enforcement and tamper-resistant dynamic watermarking.

---

## 6. Deterministic Session Lock & `PurgeRegistry` Memory Zeroization

Clicking **Lock Session** (or logging out, closing the window, or exiting the app) immediately tears down all WebView viewports/canvases, stops live workspace sync watchers, and runs Rust `PurgeRegistry::on_file_close()` across every active document session and secret handle.

![Veil Desktop locked session state on Windows confirming purged document sessions and scrubbed secret targets](./images/windows-showcase/08-session-lock-memory-purge.png)

**What is shown:**
- Top-bar status transitions to `locked` and displays the deterministic purge confirmation banner:
  `Session locked. Purged 1 document session(s) and 2 secret target(s).`
- `OPEN RUST DOC SESSIONS` resets to `0`, all RAM session tokens and decrypted buffers are wiped (`No decrypted documents resident in Rust memory. All SecretBuffer pages clean.`), and re-authentication is required to re-unlock any workspace.

---

## 7. Windows OS Display-Capture Protection, AppContainer, Windows Sandbox & VBS Enclave Verification

Beyond the WebView UI, Veil enforces native Windows OS-level security boundaries via `crates/veil-sandbox` (see [docs/sandbox/windows-sandbox-and-vbs.md](./sandbox/windows-sandbox-and-vbs.md) for the full specification):

1. **OS Display-Capture Protection (`SetWindowDisplayAffinity` / `WDA_MONITOR`):**
   Launching `veil-desktop` natively on Windows applies Tauri's frame-0 `.content_protected(true)` and `veil-sandbox::display_capture::windows`'s `SetWindowDisplayAffinity(WDA_MONITOR)` (or `WDA_EXCLUDEFROMCAPTURE` via `VEIL_DISPLAY_CAPTURE_MODE=exclude_from_capture`) with `GetWindowDisplayAffinity` readback verification on window creation, focus, move, resize, and scale-factor changes. Invoking `verify_display_protection` on the live Windows session returns:

   ```json
   {
     "configured_mode": "monitor_only",
     "enforcement": "platform_adaptive",
     "host_platform": "windows",
     "sensitive_documents_allowed": true,
     "windows": [
       {
         "window_label": "main",
         "status": {
           "status": "protected",
           "mode": "monitor_only",
           "verified_readback": true
         },
         "compliant": true,
         "last_trigger": "ipc_verify",
         "apply_count": 3,
         "verified_apply_count": 3,
         "updated_at": "2026-12-06T01:03:59.582893800Z"
       }
     ]
   }
   ```

   If `GetWindowDisplayAffinity` readback ever drifts or fails, `DisplayProtectionManager` immediately fails closed and purges all active document sessions.

2. **Zero-Capability Windows `AppContainer`, Ephemeral `.wsb` Sandbox & VBS Enclave Integration Verification:**
   Running Veil's Windows sandbox integration suite locally verifies live zero-capability `AppContainer` profile isolation (`TokenIsAppContainer = 1`, `TokenCapabilities = 0`, 64-bit process mitigations, Job Object clipboard/UI denial), hardened `.wsb` manifest validation, and VBS enclave X25519 envelope unwrap/purge flows:

   ```text
   $ cargo test -p veil-sandbox --test windows_sandbox_integration
   running 24 tests
   test windows_live_tests::appcontainer_child_probe ... ok
   test windows_live_tests::windows_appcontainer_live_denial_integration_test ... ok
   test windows_live_tests::windows_live_vbs_and_wsb_probes_execute_cleanly ... ok
   ...
   test result: ok. 22 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out
   ```

   *(The 2 ignored hardware-gated tests require a VBS/VSM-enabled host with a signed VBS enclave DLL and the optional `Containers-DisposableClientVM` Windows Sandbox feature enabled.)*

3. **Windows Memory Pinning (`VirtualLock`):**
   `crates/veil-crypto/src/memory.rs` pins cryptographic key material (`LockedBuffer` / `SecretBuffer`) in physical RAM via Win32 `VirtualLock` so active WKEKs, DEKs, and X25519 private keys are kept out of the Windows pagefile (`pagefile.sys`) and deterministically zeroized on close/drop.

---

## 8. Reproducing Locally on Windows

```powershell
# 1. Start isolated Docker PostgreSQL (127.0.0.1:15432) and Nextcloud (127.0.0.1:8088)
make dev-up

# 2. Start the Veil Orchestration Server (127.0.0.1:8443)
make server-run

# 3. Build the desktop UI bundle and launch Veil natively on Windows
make desktop-run

# 4. Run the Windows AppContainer, .wsb, and VBS enclave integration suite
cargo test -p veil-sandbox --test windows_sandbox_integration
```
