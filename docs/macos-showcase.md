# Veil on macOS — Feature Showcase

This walkthrough showcases Veil's redesigned desktop workspace and end-to-end zero-knowledge document workflow running locally on **macOS (`arm64`, Apple Silicon)** against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated Docker PostgreSQL (`127.0.0.1:54329`).
- **Blind Storage (`Nextcloud` / local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Redesigned Hardened Desktop Client (`veil-desktop`)** built with Tauri v2 + native `WKWebView`, strict Content Security Policy (CSP), minimalist geometric faceted **V** branding, a 3-step **Sign-In Wizard** & calm **Lock Screen**, a light-first **Workspace Hub** with single-click document opening and ambient **Security & Settings**, **Just-in-Time (JIT) TOTP** step-up verification, a **single-window tabbed multi-document workspace** with **Split View (`◫`)** and **Full-Screen Focus Mode (`⤢`)**, Post-Quantum Hybrid (`X25519 + ML-KEM-768`, FIPS 203) device keystores, swap-pinned Rust memory (`SecretBuffer` + `PurgeRegistry`), sandboxed LibreOfficeKit (`veil-lok-worker`) WYSIWYG tile-canvas editing with in-memory CoreGraphics PDF rasterization, the Collectives Markdown Wiki, view-only DLP canvas rendering, tamper-resistant dynamic watermarks, Apple Secure Enclave P-256 key binding, and native macOS display-capture protection (`NSWindowSharingNone`).

> [!NOTE]
> **Why native `screencapture` is blocked on `veil-desktop`:** On macOS, Veil enforces `NSWindow::setSharingType(NSWindowSharingNone)` fail-closed at window creation and on every focus/move/resize event (see [Section 8](#8-macos-os-display-capture-protection-app-sandbox-seatbelt--apple-secure-enclave)). Because macOS WindowServer excludes protected windows from `screencapture`, `ScreenCaptureKit`, and screen-sharing tools, all 14 UI screenshots below (`1280×840`, 2× Retina) were captured directly from the live `crates/veil-desktop/ui` frontend wired to the real `veil-desktop` Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `LokBridgeManager` + `veil-lok-worker`, `MarkdownWikiController`, `ViewerState`, `WatermarkState`) and live `veil-server` without weakening `NSWindowSharingNone`.

---

## Feature Summary

| Capability | Implementation on macOS |
| :--- | :--- |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in Rust memory (`#![forbid(unsafe_code)]` in `veil-desktop`); strict CSP (`default-src 'none'; script-src 'self'`), zero inline styles or `localStorage`, navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **3-Step Sign-In Wizard & Lock Screen** | Step-by-step authentication (*Sign in* → *6-digit Two-Factor Verification* → *Unlock Vault once per session*) replaces all persistent credential inputs across the workspace; locking Veil scrubs RAM and transitions cleanly to *Welcome back — Unlock Veil*. |
| **Light-First Workspace Hub & Ambient Security** | Clean productivity shell with geometric faceted **V** emblem, multi-workspace switcher, *My Files* / *Recent* / *Wiki* / *Shared with me* navigation, `⌘K` search, single-click filename opening in List and Grid views, color-coded SVG file icons, collapsible **Details** inspector drawer, and an ambient **Security & Settings** modal (*Security & Encryption*, *Devices*, *Storage*, *Appearance* Light/Dark theme) opened from the quiet bottom-left **`Protected`** pill. |
| **Post-Quantum Hybrid KEM & Secure Enclave** | Keystore v2 combines classical `X25519` with NIST FIPS 203 `ML-KEM-768` via HKDF-SHA256 (`x25519-mlkem768`), enforcing no-downgrade wrapping (`--require-pq`), pairing with verified Apple Secure Enclave P-256 hardware key binding via `Security.framework`, and surfacing live `Post-Quantum Protected` posture inside **Security & Settings**. |
| **Just-in-Time (JIT) TOTP Step-Up** | Elevated actions (*Save & Rotate Key*, *Share*, verification refresh) prompt a focused *"Verify it’s you"* modal with 6 individual RFC 6238 digit boxes, replay protection, and a 5-minute scoped session window that auto-resumes the pending action. |
| **Tabbed Multi-Document Workspace & Split View** | Pinned **`Files`** tab alongside concurrent document tabs (`.docx`, `.xlsx`, `.pptx`, `.md`, `.pdf`, images) inside a single protected window, supporting **Side-by-Side Split View (`◫`)**, **Full-Screen Focus Mode (`⤢`)**, dirty-close protection, and tab-scoped `LokBridgeManager` & `PurgeRegistry` zeroization. |
| **Sandboxed LibreOfficeKit Editor** | Out-of-process `veil-lok-worker` dynamically loads `/Applications/LibreOffice.app/Contents/Frameworks/libsofficeapp.dylib` on the AppKit main thread via `lok_preinit_2`, pumps VCL events synchronously, and rasterizes twip-aligned RGBA tiles strictly in RAM via CoreGraphics PDF rendering — streaming `.docx`, `.xlsx`, and `.pptx` tiles over anonymous IPC with AutoRecovery, backups, MRU history, macros, and export/print UNO commands disabled. |
| **Atomic Save & DEK Key Rotation** | Re-encrypts strictly in RAM with fresh CSPRNG nonces, optional DEK rotation (`POST /v1/keys/rotate`), and optimistic-concurrency blind storage commits with quiet toast confirmation. |
| **Collectives Markdown Wiki** | Encrypted in-memory Markdown knowledge base supporting YAML frontmatter, callouts, tables, fenced code blocks, `[[wikilinks]]`, sidebar page hierarchy, Read/Split/Edit modes, and live key rotation. |
| **View-Only DLP Canvas Renderer** | Streams `.pdf` (PDF.js offline canvas) and `.png`/`.jpg`/`.webp` (WebGL2/Canvas) as raw binary `ArrayBuffer` bytes over IPC — zero Base64, zero `blob:` URLs, zero disk writes, with save/print/copy/context-menu/drag-drop/selection disabled. |
| **Dynamic Tamper-Resistant Watermark** | Server-verified diagonal overlay displaying user identity, client IP, capability mode, and live UTC timestamp inside a `MutationObserver`-guarded fail-closed overlay across every active tab and Split View pane. |
| **macOS OS Hardening & Memory Purge** | `NSWindowSharingNone` display-capture protection with readback verification, two-tier App Sandbox entitlements, default-deny Seatbelt (`SBPL`) helper profile, Apple Secure Enclave integration, and deterministic `PurgeRegistry` scrubbing on tab close, lock, logout, workspace switch, or window exit. |

---

## 1. Step-by-Step Sign-In Wizard (Password, Mandatory TOTP MFA & Session Vault Unlock)

Launching Veil on macOS opens the hardened Tauri v2 + native `WKWebView` shell with strict CSP enforcement, zero ambient network calls from WebView JavaScript, native `NSWindowSharingNone` capture locking, and a calm, centered **Sign-In Wizard** branded with Veil's geometric faceted **V** emblem.

### 1.1 Step 1 — Account Sign-In & Connection Settings

![Veil Desktop Sign-In Wizard Step 1 with expandable Connection settings disclosure on macOS](./images/macos-showcase/01-signin-wizard-and-connection.png)

**What is shown:**
- **Minimalist Sign-In card:** Email and password inputs clear synchronously in the DOM before IPC dispatch so credentials never linger in WebView memory.
- **Expandable `Connection settings` disclosure:** Keeps endpoint details cleanly tucked away until inspected, confirming the connected Orchestration Server (`127.0.0.1:8443`) and blind storage readiness (`Nextcloud (Local Folder) — Connected`).
- **Quiet ambient posture:** Bottom **`Protected`** pill opens **Security & Settings** on demand without cluttering the sign-in flow.

### 1.2 Step 2 of 3 — Mandatory RFC 6238 Two-Factor Verification

After verifying the account password against `veil-server`, accounts with TOTP MFA enrolled advance directly to **Step 2 of 3**. Workspace discovery, encrypted manifest decryption, and document access stay fail-closed until a fresh 6-digit RFC 6238 authenticator code is verified (with server-side per-timestep replay detection).

![Veil Desktop Sign-In Wizard Step 2 of 3 showing 6-digit TOTP authenticator verification boxes on macOS](./images/macos-showcase/02-totp-mfa-challenge.png)

**What is shown:**
- **6 individual digit inputs:** Supports direct typing, paste, Backspace navigation, and automatic single-flight submission on the 6th digit, alongside **Verify & Continue** and **Sign Out**.

### 1.3 Step 3 of 3 — Unlock Vault (Once Per Session)

Once TOTP MFA succeeds, Veil prompts once to decrypt the local Argon2id-protected Post-Quantum Hybrid `X25519 + ML-KEM-768` device keystore (`macbook-pro-m3`) into swap-pinned Rust RAM. Once unlocked, the vault prompt disappears completely — no persistent passphrase boxes exist anywhere on the unlocked workspace.

![Veil Desktop Sign-In Wizard Step 3 of 3 Unlock Vault prompt on macOS](./images/macos-showcase/03-unlock-vault-session.png)

**What is shown:**
- **RAM-only session vault unlock:** Clear explanation (*"Enter your vault passphrase once for this session. You won't be asked again until Veil locks."*) with optional **Device options** tucked inside a collapsed disclosure.

---

## 2. Redesigned Workspace Hub, Details Inspector & Ambient Security Modal

Unlocking the vault opens the light-first **Workspace Hub** inside Veil's single-window tabbed shell (pinned **`Files`** tab). Client-side manifest decryption builds the virtual folder/file hierarchy strictly inside Rust while blind storage observes only opaque `ws_*` / `blob_*` files.

### 2.1 Workspace Hub & Collapsible Details Inspector Drawer

![Redesigned Veil Workspace Hub on macOS showing geometric V branding, left navigation rail, color-coded file list, access badges, and open Details Inspector drawer](./images/macos-showcase/04-workspace-hub-and-details.png)

**What is shown:**
- **Left Navigation Rail:** Geometric faceted **V** + **Veil** wordmark, multi-workspace switcher (`Executive Security Vault` [AES-256-GCM] and `Incident Response Playbooks` [ChaCha20-Poly1305]), navigation links (*My Files*, *Recent*, *Wiki*, *Shared with me*), and a quiet bottom-pinned **`Protected`** pill + **Lock** button.
- **Top Command Bar:** Interactive folder breadcrumbs, centered search (`Search files and wiki...` with macOS `⌘K` shortcut), prominent blue **`+ New`** menu (*Folder*, *Document*, *Spreadsheet*, *Presentation*, *Wiki Page*), **`Upload`**, `Reload`, `Close Workspace`, List/Grid view toggle, and Info drawer toggle.
- **Color-coded file table & single-click opening:** Amber folders (`Board`, `Engineering`, `Finance`, `Wiki`), teal image (`macOS_Zero_Knowledge_Pipeline.png`), slate text (`Release_Checklist.txt`), and red PDF (`Zero_Knowledge_Brief.pdf`) with clear `Editable` vs. `View only` badges and single-click filename opening.
- **Collapsible Details Inspector Drawer:** Toggles open on the right to inspect selected file metadata (`Zero_Knowledge_Brief.pdf`, `210.5 KB`, `Workspace rev. 10`, `Executive Security Vault · alex.chen@veil-demo.local`, `/Zero_Knowledge_Brief.pdf`, `Synced`) with a green `End-to-end encrypted` badge and one-click **Open File**.

Meanwhile, inspecting the blind-storage sync directory on macOS confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk, and scanning all 13 opaque blobs for filenames, plaintext sentinels, or OOXML/PDF/PNG magic headers returns **0 matches**:

```text
Veil/ws_8f9fd467-7b24-4a94-b89b-2f3a237b8300/blob_a4055fc4-aec2-4953-9727-0dc7595560ef     691 B
Veil/ws_8f9fd467-7b24-4a94-b89b-2f3a237b8300/blob_b3107377-d145-4374-9fe0-5afbb05fa946     566 B
Veil/ws_8f9fd467-7b24-4a94-b89b-2f3a237b8300/blob_f8972d0e-2aac-44f5-9bc7-7facb2930746     787 B
Veil/ws_edfd6743-d7a2-415c-8296-230c5a85adec/blob_0ab42fc8-e278-4fc4-82a6-925dd773067f     787 B
Veil/ws_edfd6743-d7a2-415c-8296-230c5a85adec/blob_3265d12d-c524-4d34-b166-c6fc9a14a280    1597 B
Veil/ws_edfd6743-d7a2-415c-8296-230c5a85adec/blob_3f4749bd-957c-486b-837e-d8429ac22745  215530 B
Veil/ws_edfd6743-d7a2-415c-8296-230c5a85adec/blob_56627ca1-e328-4034-9511-6cd401009c0a    2684 B
Veil/ws_edfd6743-d7a2-415c-8296-230c5a85adec/blob_b5708264-8aba-47fc-ae61-6c8c302cb621     702 B
Veil/ws_edfd6743-d7a2-415c-8296-230c5a85adec/blob_c3fbf3ac-6e18-4e61-96d5-0c9eb9dabe72    4543 B
Veil/ws_edfd6743-d7a2-415c-8296-230c5a85adec/blob_c6b85b66-16a3-44c8-93cb-825fcf71af03  117924 B
Veil/ws_edfd6743-d7a2-415c-8296-230c5a85adec/blob_dcb68f7d-55d0-46ee-aa3f-3148b701ac08    1846 B
Veil/ws_edfd6743-d7a2-415c-8296-230c5a85adec/blob_dfe2f3f2-82be-4f6f-bb41-b37b45edbc4b     691 B
Veil/ws_edfd6743-d7a2-415c-8296-230c5a85adec/blob_f9e85773-e29f-4943-87e7-4ad3b8fa9ec5    8542 B
Total opaque blobs: 13, plaintext/magic sentinel matches: 0
```

### 2.2 Ambient Security & Settings Modal

All security telemetry cards are removed from the primary workspace canvas and consolidated into a tabbed **Security & Settings** modal opened on demand via the bottom-left **`Protected`** pill (or the ambient shield icon inside any document tab).

![Ambient Security and Settings modal on macOS displaying Post-Quantum Protected status, Active screen protection, macos_app_sandbox isolation, and LibreOfficeKit readiness](./images/macos-showcase/05-ambient-security-settings-modal.png)

**What is shown:**
- **Four focused tabs:** *Security & Encryption*, *Devices*, *Storage*, and *Appearance* (Light/Dark theme toggle with zero `localStorage`).
- **Live macOS security posture:** Green **`Post-Quantum Protected`** (`Hybrid quantum-resistant encryption active`), `End-to-end encrypted (aes-256-gcm, chacha20-poly1305)`, `Active (1/1 window protected)`, `Active (macos_app_sandbox)`, `Full Editor Ready`, `Open Documents: 0`, on-demand **Verify Screen Protection**, and live **Two-Factor Verification** window status with **Refresh Verification**.

---

## 3. Single-Window Tabbed Multi-Document Workspace, Sandboxed LOK Editor & JIT TOTP

Opening any document creates a color-coded tab in the top tab strip beside the pinned **`Files`** tab, hides the file-browser sidebar, and presents a distraction-free Office-style document header (filename, `Saved` badge, in-document search, ambient shield, **`Share`**, zoom, **Split View `◫`**, and **Full-Screen Focus `⤢`**) plus a minimal bottom status bar. Each Office tab runs inside its own isolated `LokBridgeManager` session backed by an out-of-process `veil-lok-worker` on macOS loading `/Applications/LibreOffice.app/Contents/Frameworks/libsofficeapp.dylib` on the AppKit main thread with CoreGraphics PDF tile rasterization.

### 3.1 `.docx` Sandboxed Writer Canvas & Dynamic Watermark Overlay

![Tabbed sandboxed LibreOfficeKit DOCX editor with formatting ribbon, WYSIWYG canvas, and dynamic watermark overlay on macOS](./images/macos-showcase/06-tabbed-lok-docx-watermark.png)

**What is shown:**
- **Tabbed distraction-free shell:** Top tab bar (`Files` | `macOS_Security_Revie...`), clean document header (`Saved`, search, shield, **`Share`**, `100%`, Split View `◫`, Focus Mode `⤢`), and bottom status bar (`Page 1 of 2 · 100% End-to-end encrypted`).
- **LOK Writer canvas & ribbon:** `DOCX`, green `Sandboxed`, purple `Watermark Verified`, `Save`, `Save & Rotate Key`, formatting controls (`Liberation Sans`, `11`, styling, alignment, lists, table insert, zoom, `Fit Width`), and crisp WYSIWYG CoreGraphics tile rendering of `/Engineering/macOS_Security_Review.docx`.
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`alex.chen@veil-demo.local`, user ID, client IP `127.0.0.1`, `EDITABLE` mode, and live UTC timestamp) guarded by a fail-closed `MutationObserver`.

### 3.2 `.xlsx` Multi-Sheet Calc Editor & Atomic Save with DEK Key Rotation

![Tabbed sandboxed LibreOfficeKit XLSX spreadsheet editor after atomic save and DEK key rotation on macOS](./images/macos-showcase/07-tabbed-lok-xlsx-key-rotation.png)

**What is shown:**
- **Concurrent multi-document tabs:** `Q4_Security_Budget.xlsx` opens in a second tab beside `macOS_Security_Review.docx` without disturbing the sibling document's session.
- **Multi-sheet Calc rendering:** Formula bar (`A1 fx Initiative`), styled navy column headers, live evaluated `=SUM(...)` totals (`345,000`, `321,700`, `23,300`, `Under Budget`), number formatting controls (`123`, `$`, `%`, `Wrap Text`), and status bar (`Security_Budget · 2 sheets · 100% End-to-end encrypted`).
- **Atomic Save & Key Rotation (`Save & Rotate Key`):** Re-encrypts the workbook strictly in RAM under a fresh `AES-256-GCM` Data Encryption Key and fresh CSPRNG nonces, revokes prior envelopes via `POST /v1/keys/rotate`, and commits an optimistic-concurrency write to blind storage — confirmed immediately by `Saved & key rotated` in the editor bar and the quiet green toast.

### 3.3 Just-in-Time (JIT) TOTP Step-Up Verification Modal

Elevated security actions (such as refreshing the elevated window, sharing a document, or rotating keys when the 5-minute window has elapsed) never ask for persistent TOTP inputs in the workspace. Instead, Veil opens a focused **"Verify it’s you"** modal over a dimmed/blurred backdrop, auto-submits on the 6th digit, and resumes the pending action immediately.

![Just-in-Time TOTP step-up verification modal floating over the dimmed active spreadsheet canvas on macOS](./images/macos-showcase/08-jit-totp-step-up-modal.png)

**What is shown:**
- **Focused JIT step-up dialog:** Explains the exact pending action, renders 6 individual digit boxes with auto-focus on Digit 1, confirms *"Applies for 5 minutes across elevated actions."*, and never exposes a passphrase box.

### 3.4 `.pptx` Multi-Slide Presentation Editor

![Tabbed sandboxed LibreOfficeKit PPTX slide deck editor with slide thumbnails and dynamic watermark overlay on macOS](./images/macos-showcase/09-tabbed-lok-pptx-slides.png)

**What is shown:**
- Opening `/Board/Architecture_Review.pptx` opens a third concurrent tab inside the single window, streaming the presentation into its own sandboxed `veil-lok-worker` with interactive slide thumbnails (`1. Slide 1`, `2. Slide 2`, `3. Slide 3`), slide controls (`+ New Slide`, `Duplicate Slide`, `Delete Slide`, `Insert Text Box`), `Slide 1 of 3 · 100% End-to-end encrypted` status bar, and continuous dynamic watermark protection.

---

## 4. Collectives Markdown Wiki (Encrypted In-Memory Knowledge Base)

Markdown files (`.md` / `.markdown`) open in their own tab inside Veil's **Collectives Markdown Wiki** with zero external network fetches and zero temporary disk writes.

![Collectives Markdown Wiki open in Split mode inside a workspace tab on macOS showing page hierarchy, frontmatter tags, callouts, TOC, and dynamic watermark](./images/macos-showcase/10-markdown-wiki-collectives.png)

**What is shown:**
- **Workspace wiki navigation:** Sidebar displays the decrypted page hierarchy (`macOS Security Wiki`, `macOS-Sandbox`, `Post-Quantum-KEM`) with `+ New Page`, `+ New Subpage`, breadcrumb trail (`Executive Security Vault / Wiki / macOS Security Wiki`), YAML frontmatter tags (`#macos #architecture #zero-knowledge`), and an auto-generated **ON THIS PAGE** table of contents.
- **Live Split editing & rich rendering:** Simultaneous Markdown editor toolbar (`H1`–`H3`, formatting, code blocks, checklists, callouts, tables, links) and rendered preview featuring GitHub-style `Important` callouts, resolved `[[wikilinks]]`, atomic **Save**, and **Save & Rotate Key**, plus `173 words · Split · End-to-end encrypted` status bar and verified dynamic watermark.

---

## 5. Side-by-Side Split View (`◫`) Inside a Single Protected Window

Clicking **Split View (`◫`)** displays two open document tabs side-by-side inside Veil's single protected macOS window (`NSWindowSharingNone`) with a CSP-safe draggable divider and fully independent toolbars, zoom levels, DLP controls, and dynamic watermarks — even when pairing a **View-Only DLP** document next to an **Editable LOK** document.

![Side-by-side Split View on macOS pairing a View-Only DLP PDF on the left with an Editable sandboxed LOK DOCX document on the right](./images/macos-showcase/11-split-view-side-by-side.png)

**What is shown:**
- **Left pane (`Zero_Knowledge_Brief.pdf`):** `PDF Document`, `Protected · View-Only` DLP lockdown, offline PDF.js canvas, and bottom status `Page 1 of 2 · View only · 100% End-to-end encrypted`.
- **Right pane (`macOS_Security_Review.docx`):** `DOCX`, `Sandboxed`, `Watermark Verified`, full LOK Writer formatting ribbon, and bottom status `Page 1 of 2 · 100% End-to-end encrypted`.
- **Single-window security invariant:** Both panes share the single `"main"` Tauri capability boundary (`capabilities/desktop-core.json`) and single `NSWindowSharingNone` display-capture lock while keeping independent per-tab session teardown epochs and ref-counted DLP/PDF isolation.

---

## 6. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 6.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted compliance brief with dynamic watermark on macOS](./images/macos-showcase/12-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** `PDF Document` and `Protected · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), page navigation (`1 / 2`), bottom status `Page 1 of 2 · View only · 100% End-to-end encrypted`, quiet confirmation toast (`Opened "Zero_Knowledge_Brief.pdf" in protected view-only mode.`), and single-click **Close** with zero filesystem or storage sync writes.
- **Server-verified watermark overlay:** Drawn directly over the rendered PDF canvas (`215,103 B`).

### 6.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying macOS zero-knowledge pipeline diagram with dynamic watermark](./images/macos-showcase/13-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/macOS_Zero_Knowledge_Pipeline.png` (`117,539 B`, `1280×720`) routes through the `WebGL2 / Canvas Image Pipeline` under identical `Protected · View-Only` DLP enforcement, quiet toast confirmation, and tamper-resistant dynamic watermarking.

---

## 7. Calm Lock Screen & Deterministic `PurgeRegistry` Memory Zeroization

Clicking **Lock** (or signing out, idle timeout, closing the window, or exiting the app) immediately exits Focus Mode and Split View, closes all open document tabs, tears down all WebView viewports/canvases, stops live workspace sync watchers, terminates every active sandboxed `veil-lok-worker`, and runs Rust `PurgeRegistry::on_file_close()` across every active document session, unlocked vault keypair, and `SecretBuffer`.

![Veil Desktop calm Lock Screen on macOS confirming all decrypted documents have been cleared from memory](./images/macos-showcase/14-lock-screen-memory-purge.png)

**What is shown:**
- **Calm Lock Screen (`Welcome back — Unlock Veil`):** Confirms *"Veil is locked and decrypted documents have been cleared from memory."* alongside the quiet `Veil locked` toast.
- **Frictionless re-entry:** Remembers the account email (`alex.chen@veil-demo.local`), auto-focuses the password field for **Continue to Unlock**, and provides **Switch account** to sign in as another user.

---

## 8. macOS OS Display-Capture Protection, App Sandbox, Seatbelt & Apple Secure Enclave

Beyond the `WKWebView` UI, Veil enforces native macOS OS-level security boundaries via `crates/veil-sandbox` (see [docs/sandbox/macos-sandbox-and-secure-enclave.md](./sandbox/macos-sandbox-and-secure-enclave.md) and [docs/libreofficekit-setup.md](./libreofficekit-setup.md) for the full specifications):

1. **OS Display-Capture Protection (`NSWindowSharingNone`):**
   Launching `veil-desktop` natively on macOS applies both Tauri's `.content_protected(true)` and `veil-sandbox::display_capture`'s `NSWindow::setSharingType(NSWindowSharingNone)` with readback verification on window creation, focus, move, resize, and scale-factor changes (`SCREEN PROTECTION: Active (1/1 window protected)`). Attempting to capture the native window fails closed at macOS WindowServer:

   ```text
   $ ./target/debug/veil-desktop &
   PID=55341 WindowID=23911 Bounds=1120x760 kCGWindowSharingState=0 (NSWindowSharingNone)

   $ screencapture -l 23911 -x /tmp/veil_capture_test.png
   could not create image from window
   (exit code 1 — capture blocked by macOS WindowServer)
   ```

   If `NSWindow::sharingType` readback ever drifts or fails, `DisplayProtectionManager` immediately fails closed, exits full-screen, and purges all active document sessions.

2. **Two-Tier App Sandbox Entitlements & Default-Deny Seatbelt (`SBPL`) Audit:**
   Running Veil's automated macOS entitlements and Seatbelt auditor locally on Apple Silicon verifies both shipped entitlements manifests and the helper Seatbelt profile against Veil's fail-closed allowlist:

   ```text
   $ bash scripts/verify-macos-entitlements.sh --manifest-only
   OK: entitlements audit passed for crates/veil-sandbox/profiles/macos/veil-desktop.entitlements (role=desktop, keys=['com.apple.security.app-sandbox', 'com.apple.security.network.client'])
   OK: entitlements audit passed for crates/veil-sandbox/profiles/macos/veil-helper.entitlements (role=helper, keys=['com.apple.security.app-sandbox', 'com.apple.security.inherit'])
   OK: Seatbelt profile audit passed for crates/veil-sandbox/profiles/macos/veil-helper.sb
   ```

3. **Apple Secure Enclave Hardware Key Binding:**
   `crates/veil-sandbox/src/macos/secure_enclave.rs` integrates directly with Apple `Security.framework` to seal device keys under non-exportable Secure Enclave P-256 keys (`kSecAttrTokenIDSecureEnclave`) and authenticate ephemeral key exchanges. On this Apple Silicon Mac, live `get_security_posture` reports:

   ```json
   "hardware_attestation": {
     "posture": "apple_secure_enclave",
     "verified": true,
     "platform": "macos",
     "key_algorithm": "p256-secure-enclave",
     "details": "Apple Secure Enclave P-256 hardware key probe and non-exportability check succeeded"
   }
   ```

---

## 9. Reproducing Locally on macOS

```bash
# 1. Start isolated Docker PostgreSQL and Nextcloud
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
