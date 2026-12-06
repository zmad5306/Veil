# Veil on macOS — Feature Showcase

This walkthrough showcases Veil's end-to-end zero-knowledge document workflow running locally on **macOS (Apple Silicon `arm64`)** against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated Docker PostgreSQL (`127.0.0.1:54329`).
- **Blind Storage (`Nextcloud` + local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Hardened Desktop Client (`veil-desktop`)** built with Tauri v2, strict Content Security Policy (CSP), swap-pinned Rust memory (`SecretBuffer` + `PurgeRegistry`), isolated in-memory document editing, view-only DLP canvas rendering, tamper-resistant dynamic watermarks, and native macOS display-capture protection.

> [!NOTE]
> **Why native `screencapture` is blocked on `veil-desktop`:** On macOS, Veil enforces `NSWindow::setSharingType(NSWindowSharingNone)` fail-closed at window creation and on every focus/move/resize event (see [Section 7](#7-macos-os-display-capture-protection-app-sandbox--seatbelt-verification)). Because macOS WindowServer excludes protected windows from `screencapture`, `ScreenCaptureKit`, and screen-sharing tools, the UI screenshots below were captured directly from the live `crates/veil-desktop/ui` frontend wired to the real `veil-desktop` Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `EditorRuntimeManager`, `EditorIoService`, `ViewerState`, `WatermarkState`) and live `veil-server` without weakening `NSWindowSharingNone`.

---

## Feature Summary

| Capability | Implementation on macOS |
| :--- | :--- |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in Rust memory; strict CSP (`default-src 'none'; script-src 'self'`), navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **Mandatory TOTP MFA** | Password authentication transitions into `pending_totp`; workspace decryption remains locked until a live 6-digit RFC 6238 TOTP code (with replay protection) is verified. |
| **Encrypted VFS & Live Sync** | Client-side manifest decryption builds the virtual folder/file tree with effective `Edit` vs. `View-Only` capability badges while blind storage observes only opaque `ws_*` / `blob_*` files. |
| **Isolated In-Memory Editor** | Pure-safe OOXML editing for `.docx`, `.xlsx`, `.pptx`, and `.txt` streamed over an authenticated in-memory duplex pipe (`tokio_duplex_pipe`) with disk persistence, autosave, backups, lockfiles, and crash dumps disabled. |
| **Atomic Save & DEK Key Rotation** | Re-encrypts strictly in RAM with fresh CSPRNG nonces, optional DEK rotation (`key_v1 -> key_v2` via `POST /v1/keys/rotate`), and optimistic-concurrency blind storage commits. |
| **View-Only DLP Canvas Renderer** | Streams `.pdf` (PDF.js offline canvas) and `.png`/`.jpg`/`.webp` (WebGL2/Canvas) as raw binary `ArrayBuffer` bytes over IPC — zero Base64, zero `blob:` URLs, zero disk writes, with save/print/copy/context-menu/drag-drop/selection disabled. |
| **Dynamic Tamper-Resistant Watermark** | Server-verified diagonal overlay displaying user identity, client IP, capability mode, and live UTC timestamp inside a `MutationObserver`-guarded fail-closed overlay. |
| **Deterministic Memory Purge** | Session lock, logout, workspace switch, document close, or window exit triggers `PurgeRegistry` zeroization across all Rust `SecretBuffer` pages and wipes WebView canvases/inputs. |
| **macOS OS Hardening** | `NSWindowSharingNone` display-capture protection, two-tier App Sandbox entitlements, default-deny Seatbelt (`SBPL`) helper profile, and Apple Secure Enclave P-256 ↔ X25519 key binding. |

---

## 1. Hardened Desktop Shell & Zero-Knowledge Runtime Boundary

Launching Veil on macOS initializes the Tauri v2 shell with strict CSP enforcement (`CSP Enforced · Rust Keys`), zero ambient network calls from WebView JavaScript, and live runtime telemetry from `veil-desktop` and `veil-core`.

![Veil Desktop initial unauthenticated runtime status and login screen on macOS](./images/macos-showcase/01-login-and-runtime-status.png)

**What is shown:**
- **Runtime & Security Boundary card:** Reports host platform (`macos`), desktop/core version (`v0.1.0`), connected Orchestration Server (`http://127.0.0.1:8443`), supported AEAD cipher suites (`aes-256-gcm`, `chacha20-poly1305`), blind-storage sync root readiness (`Configured`), and active Rust-resident document session count (`0`).
- **Authentication card:** Password inputs are cleared synchronously in the DOM before IPC dispatch so credentials never linger in WebView state.

---

## 2. Mandatory RFC 6238 TOTP MFA Step-Up Authentication

After verifying the account password against `veil-server`, accounts with TOTP MFA enrolled enter `pending_totp` state. Workspace discovery, encrypted manifest decryption, and document access stay fail-closed until a fresh 6-digit RFC 6238 authenticator code is verified (with server-side per-timestep replay detection).

![Veil Desktop mandatory TOTP MFA challenge screen](./images/macos-showcase/02-totp-mfa-challenge.png)

**What is shown:**
- Top-bar lifecycle pill transitions to amber `pending_totp` and exposes **Lock Session** and **Logout & Purge** controls.
- The **Mandatory TOTP MFA Challenge** card displays the enrolled account (`alex.chen@veil-demo.local`), active X25519 device identifier (`macbook-pro-m3`), and pending step-up assertion status.
- Both the **Authenticated Workspace Browser** and **Active Rust-Resident Document Sessions** remain locked until MFA succeeds.

---

## 3. Zero-Knowledge Workspace Discovery, Encrypted VFS & Live Sync

Once TOTP MFA succeeds, Veil discovers mounted opaque workspaces (`ws_<uuid>`) and unlocks the selected workspace manifest strictly inside Rust using the local Argon2id-protected X25519 device keystore (`macbook-pro-m3`).

![Authenticated Workspace Browser showing decrypted virtual folder tree and live sync status](./images/macos-showcase/03-workspace-browser-tree.png)

**What is shown:**
- **Multi-workspace discovery:** Both `ws_ca85e980-ce59-47cc-934d-d56148a869f3` (*Executive Security Vault*, AES-256-GCM) and `ws_97327ab6-2177-4bf6-aa3e-dabd81451f74` (*Incident Response Playbooks*, ChaCha20-Poly1305) are discovered automatically; switching workspaces deterministically purges all active document sessions.
- **Live sync & capability classification:** Header reports `● SYNCED Watching` alongside `Workspace Capability: Editable` and manifest summary (`rev 7 · 6 folder(s) · 6 file(s) (4 edit, 2 view-only)`).
- **Effective permission badges:** Editable OOXML/text formats (`.docx`, `.xlsx`, `.pptx`, `.txt`) surface `Edit` and `Open (Edit)`, while view-only formats (`.pdf`, `.png`) automatically enforce `View-Only (Format)` and `Open (View-Only)`.

Meanwhile, inspecting the blind-storage sync directory on macOS confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk:

```text
./Veil
./Veil/ws_97327ab6-2177-4bf6-aa3e-dabd81451f74
./Veil/ws_97327ab6-2177-4bf6-aa3e-dabd81451f74/blob_37ee5649-b3cc-4e73-8b1a-9f5986edccfe
./Veil/ws_97327ab6-2177-4bf6-aa3e-dabd81451f74/blob_7686db29-e322-4c2b-9a32-293f133c3fde
./Veil/ws_ca85e980-ce59-47cc-934d-d56148a869f3
./Veil/ws_ca85e980-ce59-47cc-934d-d56148a869f3/blob_02462040-92e5-4d9a-bffb-e07cf9bc8684
./Veil/ws_ca85e980-ce59-47cc-934d-d56148a869f3/blob_1e685097-5bb9-4ee9-a1b7-e1170ea84eeb
./Veil/ws_ca85e980-ce59-47cc-934d-d56148a869f3/blob_4b1ffaab-2c7f-4bbf-a0c5-121116c993fe
./Veil/ws_ca85e980-ce59-47cc-934d-d56148a869f3/blob_612a1e90-d297-4160-a56a-3c5aa53222ac
./Veil/ws_ca85e980-ce59-47cc-934d-d56148a869f3/blob_96b1d77f-aa0a-4238-98f7-1b2d2aa2c0d6
./Veil/ws_ca85e980-ce59-47cc-934d-d56148a869f3/blob_e6f6ac39-0564-47a4-a752-cdb715196437
./Veil/ws_ca85e980-ce59-47cc-934d-d56148a869f3/blob_eea4cf90-72e0-4f99-ad81-59faab122a65
```

---

## 4. Isolated In-Memory OOXML Editor & Dynamic Watermark Overlay

Opening an editable document verifies the server's pinned Ed25519 capability claim, decrypts the AEAD payload strictly into swap-pinned Rust RAM, and streams it into Veil's isolated embedded editor over an authenticated in-memory duplex pipe (`tokio_duplex_pipe`). Autosave, backups, lockfiles, crash-recovery dumps, recent-file lists, and external networking are all disabled.

### 4.1 `.docx` Document Editing & Live Watermark Overlay

![Isolated in-memory DOCX editor with live paragraph edit and dynamic watermark overlay](./images/macos-showcase/04-embedded-editor-docx-watermark.png)

**What is shown:**
- **Runtime isolation telemetry:** `Runtime: Healthy`, `Loopback/IPC · Network Disabled (127.0.0.1:65340)`, `Restarts: 0/3`, `Disk Persistence: Disabled`, and `Watermark Verified · 127.0.0.1`.
- **In-memory revision tracking:** Editing Paragraph #2 updates the RAM buffer (`Rev #2 · Modified in RAM`, `Dirty · Unsaved RAM Edits`, updated SHA-256 digest) without touching the filesystem.
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`alex.chen@veil-demo.local`, user ID, client IP, `EDITABLE` mode, and live UTC timestamp). Attempting to strip or hide the overlay triggers the `MutationObserver` fail-closed viewport lock.

### 4.2 `.xlsx` Multi-Sheet Editing & Atomic Save with DEK Key Rotation

![In-memory XLSX spreadsheet editor after atomic save and DEK key rotation from v1 to v2](./images/macos-showcase/05-embedded-editor-xlsx-key-rotation.png)

**What is shown:**
- **Multi-sheet OOXML editing:** Editing cell `E5` (`In Progress` → `Verified (macOS)`) across the `Security_Budget` and `Headcount` sheets.
- **Atomic Save & Key Rotation (`Save & Rotate Key`):** Re-encrypts the workbook in RAM using a fresh Data Encryption Key (`key_v1 -> key_v2`) and fresh CSPRNG nonces (`Fresh CSPRNG Nonce`), revokes prior envelopes via `POST /v1/keys/rotate`, wraps new recipient envelopes (`Rotated v1->v2 (1 env)`), and commits an optimistic-concurrency write to blind storage (`Clean · Synced to Blind Storage`, `rev #2`).

### 4.3 `.pptx` Multi-Slide Presentation Editor

![In-memory PPTX slide deck editor with slide navigation and dynamic watermark overlay](./images/macos-showcase/06-embedded-editor-pptx-slides.png)

**What is shown:**
- Opening `/Board/Architecture-Review.pptx` automatically purges the previous editor session, streams the 4,778-byte presentation through `tokio_duplex_pipe`, and provides structured multi-slide editing (`1. Veil Zero-Knowledge Architecture`, `2. macOS Defense-in-Depth`, `3. In-Memory Editing & DLP`) protected by the live watermark overlay.

---

## 5. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 5.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted compliance brief with dynamic watermark](./images/macos-showcase/07-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** `PDF.js Offline Canvas` and `DLP Locked · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Multi-page navigation (`1 / 2`), zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), and single-click **Close & Zeroize** with zero filesystem or storage sync writes.
- **Server-verified watermark overlay:** Drawn directly over the rendered PDF canvas.

### 5.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying architecture diagram with dynamic watermark](./images/macos-showcase/08-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/Diagrams/Security-Boundary-Overview.png` routes through the `WebGL2 / Canvas Image Pipeline` under identical view-only DLP enforcement and tamper-resistant dynamic watermarking.

---

## 6. Deterministic Session Lock & `PurgeRegistry` Memory Zeroization

Clicking **Lock Session** (or logging out, closing the window, or exiting the app) immediately tears down all WebView viewports/canvases, stops live workspace sync watchers, and runs Rust `PurgeRegistry::on_file_close()` across every active document session and secret handle.

![Veil Desktop locked session state confirming purged document sessions and scrubbed secret targets](./images/macos-showcase/09-session-lock-memory-purge.png)

**What is shown:**
- Top-bar status transitions to `locked` and displays the deterministic purge confirmation banner:
  `Session locked. Purged 2 document session(s) and 4 secret target(s).`
- `OPEN RUST DOC SESSIONS` resets to `0`, and re-authentication is required to re-unlock any workspace.

---

## 7. macOS OS Display-Capture Protection, App Sandbox & Seatbelt Verification

Beyond the WebView UI, Veil enforces native macOS OS-level security boundaries via `crates/veil-sandbox` (see [docs/sandbox/macos-sandbox-and-secure-enclave.md](./sandbox/macos-sandbox-and-secure-enclave.md) for the full specification):

1. **OS Display-Capture Protection (`NSWindowSharingNone`):**
   Launching `veil-desktop` natively on macOS applies both Tauri's `.content_protected(true)` and `veil-sandbox::display_capture`'s `NSWindow::setSharingType(NSWindowSharingNone)` with readback verification on window creation, focus, move, resize, and scale-factor changes. Attempting to capture the native window fails closed at macOS WindowServer:

   ```text
   $ ./target/debug/veil-desktop &
   PID=5367 WindowID=17954 Bounds=1120x760 kCGWindowSharingState=0 (NSWindowSharingNone)

   $ screencapture -l 17954 -x /tmp/veil_capture_test.png
   could not create image from window
   (exit code 1 — capture blocked by macOS WindowServer)
   ```

   If `NSWindow::sharingType` readback ever drifts or fails, `DisplayProtectionManager` immediately fails closed and purges all active document sessions.

2. **Two-Tier App Sandbox Entitlements & Default-Deny Seatbelt (`SBPL`) Audit:**
   Running Veil's automated macOS entitlements and Seatbelt auditor locally on Apple Silicon verifies both shipped entitlements manifests and the helper Seatbelt profile against Veil's fail-closed allowlist:

   ```text
   $ bash scripts/verify-macos-entitlements.sh --manifest-only
   OK: entitlements audit passed for crates/veil-sandbox/profiles/macos/veil-desktop.entitlements (role=desktop, keys=['com.apple.security.app-sandbox', 'com.apple.security.network.client'])
   OK: entitlements audit passed for crates/veil-sandbox/profiles/macos/veil-helper.entitlements (role=helper, keys=['com.apple.security.app-sandbox', 'com.apple.security.inherit'])
   OK: Seatbelt profile audit passed for crates/veil-sandbox/profiles/macos/veil-helper.sb
   ```

3. **Apple Secure Enclave Hardware Key Binding:**
   `crates/veil-sandbox/src/macos/secure_enclave.rs` integrates directly with Apple `Security.framework` to seal device X25519 private keys under non-exportable Secure Enclave P-256 keys (`kSecAttrTokenIDSecureEnclave`) and authenticate ephemeral X25519 exchanges, with honest posture reporting on unsigned or virtualized hosts.

---

## 8. Reproducing Locally on macOS

```bash
# 1. Start isolated Docker PostgreSQL (127.0.0.1:54329) and Nextcloud (127.0.0.1:8088)
make dev-up

# 2. Start the Veil Orchestration Server (127.0.0.1:8443)
make server-run

# 3. Build the desktop UI bundle and launch Veil natively on macOS
make desktop-run

# 4. Audit macOS App Sandbox entitlements and Seatbelt SBPL profile
bash scripts/verify-macos-entitlements.sh --manifest-only
```
