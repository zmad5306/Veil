# Veil on macOS — Feature Showcase

This walkthrough showcases Veil's end-to-end zero-knowledge document workflow running locally on **macOS (Apple Silicon `arm64`)** against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated Docker PostgreSQL (`127.0.0.1:54329`).
- **Blind Storage (`Nextcloud` + local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Hardened Desktop Client (`veil-desktop`)** built with Tauri v2 + native `WKWebView`, strict Content Security Policy (CSP), Post-Quantum Hybrid (`X25519 + ML-KEM-768`, FIPS 203) device keystores, swap-pinned Rust memory (`SecretBuffer` + `PurgeRegistry`), sandboxed LibreOfficeKit (`veil-lok-worker`) WYSIWYG tile-canvas editing with in-memory CoreGraphics PDF rasterization, the Collectives Markdown Wiki, view-only DLP canvas rendering, tamper-resistant dynamic watermarks, and native macOS display-capture protection (`NSWindowSharingNone`).

> [!NOTE]
> **Why native `screencapture` is blocked on `veil-desktop`:** On macOS, Veil enforces `NSWindow::setSharingType(NSWindowSharingNone)` fail-closed at window creation and on every focus/move/resize event (see [Section 8](#8-macos-os-display-capture-protection-app-sandbox--seatbelt-verification)). Because macOS WindowServer excludes protected windows from `screencapture`, `ScreenCaptureKit`, and screen-sharing tools, the UI screenshots below were captured directly from the live native macOS `veil-desktop` `WKWebView` process wired to the real Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `LokBridgeManager` + `veil-lok-worker`, `MarkdownWikiController`, `ViewerState`, `WatermarkState`) and live `veil-server` without weakening `NSWindowSharingNone`.

---

## Feature Summary

| Capability | Implementation on macOS |
| :--- | :--- |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in Rust memory (`#![forbid(unsafe_code)]` in `veil-desktop`); strict CSP (`default-src 'none'; script-src 'self'`), navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **Post-Quantum Hybrid KEM** | Keystore v2 combines classical `X25519` with NIST FIPS 203 `ML-KEM-768` via HKDF-SHA256 (`x25519-mlkem768`), enforcing no-downgrade wrapping (`--require-pq`), pairing with Apple Secure Enclave P-256 key binding on signed hosts, and surfacing live `Post-Quantum Protected` posture in the desktop shell. |
| **Mandatory TOTP MFA** | Password authentication transitions into `Verification Required` (`pending_totp`); workspace discovery and manifest decryption remain locked until a live 6-digit RFC 6238 TOTP code (with replay protection) is verified. |
| **Encrypted VFS & Live Sync** | Client-side manifest decryption builds the virtual folder/file tree with effective `Edit` vs. `View-Only (Format)` badges while blind storage observes only opaque `ws_*` / `blob_*` files. |
| **Sandboxed LibreOfficeKit Editor** | Out-of-process `veil-lok-worker` dynamically loads `/Applications/LibreOffice.app/Contents/Frameworks/libsofficeapp.dylib` on the AppKit main thread via `lok_preinit_2`, pumps VCL events synchronously, and rasterizes twip-aligned RGBA tiles strictly in RAM via CoreGraphics PDF rendering — streaming `.docx`, `.xlsx`, and `.pptx` tiles over anonymous IPC with AutoRecovery, backups, MRU history, macros, and export/print UNO commands disabled. |
| **Atomic Save & DEK Key Rotation** | Re-encrypts strictly in RAM with fresh CSPRNG nonces, optional DEK rotation (`Key v1 -> Key v2` via `POST /v1/keys/rotate`), and optimistic-concurrency blind storage commits. |
| **Collectives Markdown Wiki** | Encrypted in-memory Markdown knowledge base supporting YAML frontmatter, callouts, tables, fenced code blocks, `[[wikilinks]]`, sidebar page hierarchy, Read/Split/Edit modes, and live key rotation. |
| **View-Only DLP Canvas Renderer** | Streams `.pdf` (PDF.js offline canvas) and `.png`/`.jpg`/`.webp` (WebGL2/Canvas) as raw binary `ArrayBuffer` bytes over IPC — zero Base64, zero `blob:` URLs, zero disk writes, with save/print/copy/context-menu/drag-drop/selection disabled. |
| **Dynamic Tamper-Resistant Watermark** | Server-verified diagonal overlay displaying user identity, client IP, capability mode, and live UTC timestamp inside a `MutationObserver`-guarded fail-closed overlay. |
| **Deterministic Memory Purge** | Session lock, logout, workspace switch, document close, or window exit terminates any active `veil-lok-worker`, runs `PurgeRegistry` zeroization across all Rust `SecretBuffer` pages, zero-overwrites ephemeral worker scratch, and wipes WebView canvases/inputs. |
| **macOS OS Hardening** | `NSWindowSharingNone` display-capture protection with readback verification, two-tier App Sandbox entitlements, default-deny Seatbelt (`SBPL`) helper profile, and Apple Secure Enclave P-256 ↔ X25519 key binding. |

---

## 1. Hardened Desktop Shell, Post-Quantum Posture & Zero-Knowledge Runtime Boundary

Launching Veil on macOS initializes the Tauri v2 + native `WKWebView` shell with strict CSP enforcement (`End-to-End Encrypted`), zero ambient network calls from WebView JavaScript, native `NSWindowSharingNone` capture locking, macOS App Sandbox detection, LibreOfficeKit discovery, and live runtime telemetry from `veil-desktop` and `veil-core`.

![Veil Desktop initial unauthenticated runtime status and login screen on macOS](./images/macos-showcase/01-login-and-runtime-status.png)

**What is shown:**
- **Security & Connection card:** Reports host platform (`macos`), desktop version (`v0.1.0`), connected Orchestration Server (`http://127.0.0.1:8443`), supported AEAD cipher suites (`aes-256-gcm`, `chacha20-poly1305`), blind-storage sync readiness (`Connected`), active macOS screen-capture lock (`Active (1/1 window protected)`), active process isolation (`Active (macos_app_sandbox)`), LibreOfficeKit runtime discovery (`Full Editor Ready`), Post-Quantum protection readiness (`Ready`), and open document count (`0`).
- **Sign In to Veil card:** Password inputs are cleared synchronously in the DOM before IPC dispatch so credentials never linger in WebView memory.

---

## 2. Mandatory RFC 6238 TOTP MFA Step-Up Authentication

After verifying the account password against `veil-server`, accounts with TOTP MFA enrolled enter `Verification Required` (`pending_totp`) state. Workspace discovery, encrypted manifest decryption, and document access stay fail-closed until a fresh 6-digit RFC 6238 authenticator code is verified (with server-side per-timestep replay detection).

![Veil Desktop mandatory TOTP MFA challenge screen on macOS](./images/macos-showcase/02-totp-mfa-challenge.png)

**What is shown:**
- Top-bar lifecycle pill transitions to amber `Verification Required` and exposes **Lock** and **Sign Out** controls.
- **Quantum Protection** updates immediately to green `Post-Quantum Protected — Hybrid quantum-resistant encryption active` for the enrolled `x25519-mlkem768` device keystore.
- The **Two-Factor Verification** card displays the enrolled account (`alex.chen@veil-demo.local`), RBAC role (`admin`), active macOS device identifier (`macbook-pro-m3`), and pending verification status while **Workspaces** and **Open Documents** remain locked.

---

## 3. Zero-Knowledge Workspace Discovery, Encrypted VFS & Live Sync

Once TOTP MFA succeeds, Veil discovers mounted opaque workspaces (`ws_<uuid>`) and unlocks the selected workspace manifest strictly inside Rust using the local Argon2id-protected Hybrid `X25519 + ML-KEM-768` device keystore (`macbook-pro-m3`).

![Authenticated Workspace Browser showing decrypted virtual folder tree and live sync status on macOS](./images/macos-showcase/03-workspace-browser-tree.png)

**What is shown:**
- **Multi-workspace discovery:** Both `ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f` (*Executive Security Vault*, AES-256-GCM) and `ws_b1226619-16ca-4fc6-836f-6aa67453c735` (*Incident Response Playbooks*, ChaCha20-Poly1305) are discovered automatically; switching workspaces deterministically purges all active document sessions.
- **Live sync & capability classification:** Header reports `● SYNCED Live Sync Active` alongside `Executive Security Vault` (`Editable`) and manifest summary (`7 folders · 9 files (7 editable, 2 view-only)`).
- **Effective permission badges:** Editable Office, Markdown, and text formats (`.docx`, `.xlsx`, `.pptx`, `.md`, `.txt`) surface `Edit` and `Open`, while view-only formats (`.pdf`, `.png`) automatically enforce `View-Only (Format)` and `View`.

Meanwhile, inspecting the blind-storage sync directory on macOS confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk, and scanning all 13 opaque blobs for filenames, plaintext sentinels, or OOXML/PDF magic headers returns **0 matches**:

```text
Veil/ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f/blob_021e3919-4de3-49b5-970c-ca88474c5b35  156609 B
Veil/ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f/blob_05a8ed3c-f530-4221-b46c-b721d931498f     687 B
Veil/ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f/blob_0c478347-0294-4e32-abce-d7ba3c264761   86410 B
Veil/ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f/blob_24cceb61-fdeb-4980-816f-6af101923ae2    2328 B
Veil/ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f/blob_3de9847e-fcad-4481-b717-bf3b68374191    1846 B
Veil/ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f/blob_5bc58aa3-401d-4d06-982b-19e9c318b794    8140 B
Veil/ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f/blob_892eb577-6b9a-45cd-8188-3d7789d7b2d2     668 B
Veil/ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f/blob_a5a0e8ed-208e-4c4b-a4b4-172ec3c413f4     628 B
Veil/ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f/blob_d70eeed3-5747-4afa-a7dc-fab2a4ec5dad    1428 B
Veil/ws_8d02bf87-d8c4-4dbb-b1c8-cc5c73f8af2f/blob_e3a848c3-581a-4f33-8413-e90e3c09f051    4696 B
Veil/ws_b1226619-16ca-4fc6-836f-6aa67453c735/blob_b70f85ae-2602-4cb9-836f-dfc2056807b0     566 B
Veil/ws_b1226619-16ca-4fc6-836f-6aa67453c735/blob_c03b762e-f53e-40f7-a927-f0bfb589a590     450 B
Veil/ws_b1226619-16ca-4fc6-836f-6aa67453c735/blob_ff6f709e-1c67-4dbb-b346-142741013486     434 B
```

---

## 4. Sandboxed LibreOfficeKit (LOK) WYSIWYG Tile Canvas Editor & Dynamic Watermark Overlay

Opening an editable Office document verifies the server's pinned Ed25519 capability claim, decrypts the AEAD payload strictly into swap-pinned Rust RAM, and spawns an isolated out-of-process `veil-lok-worker` on macOS. On macOS, `veil-lok-worker` initializes LibreOfficeKit on the AppKit main thread via `lok_preinit_2`, pumps VCL events synchronously, and rasterizes twip-aligned RGBA tiles strictly in memory via Apple CoreGraphics PDF rendering — streaming tiles over anonymous IPC directly into the `WKWebView` `<canvas>` while AutoRecovery, backups, MRU history, macros, and export/print UNO commands stay blocked fail-closed.

### 4.1 `.docx` Document Rendering & Live Watermark Overlay

![Sandboxed LibreOfficeKit DOCX tile canvas editor with formatting ribbon and dynamic watermark overlay on macOS](./images/macos-showcase/04-lok-editor-docx-watermark.png)

**What is shown:**
- **Open Documents session card:** Confirms `/Engineering/macOS_Security_Review.docx` (`1964 B · Editable`), `Encrypted · aes-256-gcm · Key v1`, `Watermark Verified`, and `Editing in Office` (with fallback access to `Basic Editor` and single-click `Close`).
- **LOK Writer canvas & ribbon:** Displays `DOCX`, green `Sandboxed`, purple `Watermark Verified`, `Saved`, rich formatting controls (`Liberation Sans`, `11`, bold/italic/underline/strikethrough, alignment, lists, table insert, zoom, `Fit Width`, `Page 1 / 3`), and crisp WYSIWYG CoreGraphics tile rendering of the decrypted document.
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`alex.chen@veil-demo.local`, user ID, client IP `127.0.0.1`, `EDITABLE` mode, and live UTC timestamp) guarded by a fail-closed `MutationObserver`.

### 4.2 `.xlsx` Multi-Sheet Editing & Atomic Save with DEK Key Rotation

![Sandboxed LibreOfficeKit XLSX spreadsheet editor after atomic save and DEK key rotation from v1 to v2 on macOS](./images/macos-showcase/05-lok-editor-xlsx-key-rotation.png)

**What is shown:**
- **Multi-sheet Calc rendering:** Renders `/Finance/Q4_Security_Budget.xlsx` (`7776 B · Editable`) with the live formula bar (`A1 fx Initiative`), styled column headers, evaluated `=SUM(...)` totals (`345000`, `321700`), number formatting buttons (`123`, `$`, `%`, `Wrap Text`), and sheet tabs (`Security_Budget`, `Platform_Matrix`).
- **Atomic Save & Key Rotation (`Save & Rotate Key`):** Re-encrypts the workbook strictly in RAM under a fresh `AES-256-GCM` Data Encryption Key (`Key v1 -> Key v2`) and fresh CSPRNG nonces, revokes prior envelopes via `POST /v1/keys/rotate`, and commits an optimistic-concurrency write to blind storage — confirmed immediately by `Saved & key rotated (v2)` in the editor bar and `Encrypted · aes-256-gcm · Key v2` in the Open Documents card.

### 4.3 `.pptx` Multi-Slide Presentation Editor

![Sandboxed LibreOfficeKit PPTX slide deck editor with slide thumbnails and dynamic watermark overlay on macOS](./images/macos-showcase/06-lok-editor-pptx-slides.png)

**What is shown:**
- Opening `/Board/Architecture_Review.pptx` purges the previous editor session, streams the presentation into the sandboxed `veil-lok-worker`, and renders interactive slide thumbnails (`1. Slide 1`, `2. Slide 2`, `3. Slide 3`), slide controls (`+ New Slide`, `Duplicate Slide`, `Delete Slide`, `Insert Text Box`), and `Fit Width` (`82%`) slide scaling protected by the live watermark overlay.

---

## 5. Collectives Markdown Wiki (Encrypted In-Memory Knowledge Base)

Markdown files (`.md` / `.markdown`) open directly inside Veil's **Collectives Markdown Wiki** with zero external network fetches and zero temporary disk writes.

![Collectives Markdown Wiki in Split mode displaying encrypted page tree, tags, callouts, wikilinks, and dynamic watermark on macOS](./images/macos-showcase/07-markdown-wiki-collectives.png)

**What is shown:**
- **Workspace wiki navigation:** Sidebar displays the decrypted page hierarchy (`macOS Security Wiki`, `macOS-Sandbox`, `Post-Quantum-KEM`) with `+ New Page`, `+ New Subpage`, breadcrumb trail (`Executive Security Vault / Wiki / macOS Security Wiki`), YAML frontmatter tags (`#macos #architecture #zero-knowledge`), and an auto-generated **On This Page** table of contents.
- **Live Split editing & rich rendering:** Simultaneous Markdown editor toolbar (`H1`–`H3`, formatting, code blocks, checklists, callouts, tables, links) and rendered preview featuring GitHub-style `Important` callouts, resolved `[[wikilinks]]`, atomic **Save**, and **Save & Rotate Key**, all overlaid with the verified dynamic watermark.

---

## 6. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 6.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted compliance brief with dynamic watermark on macOS](./images/macos-showcase/08-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** `PDF Document` and `Protected · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Multi-page navigation (`1 / 2`), zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), and single-click **Close** with zero filesystem or storage sync writes.
- **Server-verified watermark overlay:** Drawn directly over the rendered PDF canvas (`Zero_Knowledge_Brief.pdf`, `86025 B`).

### 6.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying macOS zero-knowledge pipeline diagram with dynamic watermark](./images/macos-showcase/09-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/Diagrams/macOS_Zero_Knowledge_Pipeline.png` (`156203 B`) routes through the `WebGL2 / Canvas Image Pipeline` under identical `Protected · View-Only` DLP enforcement and tamper-resistant dynamic watermarking.

---

## 7. Deterministic Session Lock & `PurgeRegistry` Memory Zeroization

Clicking **Lock** (or signing out, closing the window, or exiting the app) immediately tears down all WebView viewports/canvases, stops live workspace sync watchers, terminates any active sandboxed `veil-lok-worker`, and runs Rust `PurgeRegistry::on_file_close()` across every active document session and `SecretBuffer`.

![Veil Desktop locked session state on macOS confirming purged document sessions and scrubbed memory](./images/macos-showcase/10-session-lock-memory-purge.png)

**What is shown:**
- Top-bar status transitions to `Locked` and displays the deterministic purge confirmation banner:
  `Session locked. All open documents have been cleared from memory.`
- `OPEN DOCUMENTS` resets to `0`, all RAM session tokens and decrypted buffers are wiped, and re-authentication is required to re-unlock any workspace.

---

## 8. macOS OS Display-Capture Protection, App Sandbox & Seatbelt Verification

Beyond the `WKWebView` UI, Veil enforces native macOS OS-level security boundaries via `crates/veil-sandbox` (see [docs/sandbox/macos-sandbox-and-secure-enclave.md](./sandbox/macos-sandbox-and-secure-enclave.md) and [docs/libreofficekit-setup.md](./libreofficekit-setup.md) for the full specifications):

1. **OS Display-Capture Protection (`NSWindowSharingNone`):**
   Launching `veil-desktop` natively on macOS applies both Tauri's `.content_protected(true)` and `veil-sandbox::display_capture`'s `NSWindow::setSharingType(NSWindowSharingNone)` with readback verification on window creation, focus, move, resize, and scale-factor changes (`SCREEN PROTECTION: Active (1/1 window protected)`). Attempting to capture the native window fails closed at macOS WindowServer:

   ```text
   $ screencapture -l <window_id> -x /tmp/veil_capture_test.png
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

## 9. Reproducing Locally on macOS

```bash
# 1. Start isolated Docker PostgreSQL (127.0.0.1:54329) and Nextcloud (127.0.0.1:8088)
make dev-up

# 2. Start the Veil Orchestration Server (127.0.0.1:8443)
make server-run

# 3. Build the desktop UI bundle, veil-lok-worker, and launch Veil natively on macOS
#    (Ensure LibreOffice is installed at /Applications/LibreOffice.app;
#     see docs/libreofficekit-setup.md)
make desktop-run

# 4. Audit macOS App Sandbox entitlements and Seatbelt SBPL profile
bash scripts/verify-macos-entitlements.sh --manifest-only
```
