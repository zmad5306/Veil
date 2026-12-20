# Veil on macOS — Feature Showcase

This walkthrough showcases Veil's complete desktop workspace and end-to-end zero-knowledge document workflow running live on **macOS (`arm64`, Apple Silicon)** against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated Docker PostgreSQL (`127.0.0.1:54329`).
- **Blind Storage (`Nextcloud` / local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Hardened Desktop Client (`veil-desktop`)** built with Tauri v2 + native `WKWebView`, strict Content Security Policy (CSP), minimalist geometric faceted **V** branding, a 3-step **Sign-In Wizard** & calm **Lock Screen**, a light-first **Workspace Hub** with nested folder CRUD, Move Modal, native file upload, blank Office document creation, and zero-knowledge per-document **Share Modal**, **ADR-005 Active-Adversary Hardening** (Keystore v3 with `X25519 + ML-KEM-768` + per-request `Ed25519` DPoP, signed `DeviceRosterStatement` pairing approval & revocation, signed `WorkspaceAuthorityStatement` & `WkekEpochCommitment`, mandatory stale-WKEK Refresh Workspace Keys modal, blob freshness pins & external audit checkpoints), **Post-Quantum Encrypted Drafts (`SealedDraft`, `.vdraft`)** with quiet 10s autosave and crash recovery, **Actionable Conflict Resolution**, **Zero-Knowledge Soft Edit Leases & Presence Banners**, **Just-in-Time (JIT) TOTP** step-up verification, a **single-window tabbed multi-document workspace** with **Split View (`◫`)** and **Full-Screen Focus Mode (`⤢`)**, sandboxed LibreOfficeKit (`veil-lok-worker`) WYSIWYG tile-canvas editing with in-memory CoreGraphics PDF rasterization, the Collectives Markdown Wiki, view-only DLP canvas rendering, tamper-resistant dynamic watermarks, Apple Secure Enclave P-256 key binding, and native macOS display-capture protection (`NSWindowSharingNone`).

> [!NOTE]
> **Why native `screencapture` is blocked on `veil-desktop`:** On macOS, Veil enforces `NSWindow::setSharingType(NSWindowSharingNone)` fail-closed at window creation and on every focus/move/resize event (see [Section 11](#11-macos-os-display-capture-protection-app-sandbox-seatbelt--apple-secure-enclave)). Because macOS WindowServer excludes protected windows from `screencapture`, `ScreenCaptureKit`, and screen-sharing tools, all 23 UI screenshots below (`1280×840`, 2× Retina) were captured directly from the live `crates/veil-desktop/ui` frontend wired to the real `veil-desktop` Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `LokBridgeManager` + `veil-lok-worker`, `MarkdownWikiController`, `ViewerState`, `WatermarkState`, `DraftAutosaveManager`, `EditLeaseManager`) and live `veil-server` without weakening `NSWindowSharingNone`.

---

## Feature Summary

| Capability | Implementation on macOS |
| :--- | :--- |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in Rust memory (`#![forbid(unsafe_code)]` in `veil-desktop`); strict CSP (`default-src 'none'; script-src 'self'`), zero inline styles or `localStorage`, navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **3-Step Sign-In Wizard & Lock Screen** | Step-by-step authentication (*Sign in* → *6-digit Two-Factor Verification* → *Unlock Vault once per session*) replaces all persistent credential inputs across the workspace; locking Veil scrubs RAM and transitions cleanly to *Welcome back — Unlock Veil*. |
| **ADR-005 Keystore v3, DPoP & Signed Device Rosters** | Keystore v3 combines classical `X25519` + NIST FIPS 203 `ML-KEM-768` (`x25519-mlkem768`) with an `Ed25519` per-request DPoP signing key, verified Apple Secure Enclave P-256 hardware key binding, out-of-band SAS device pairing approval (`DeviceRosterStatement`), signed `WorkspaceAuthorityStatement` / `WkekEpochCommitment` chains, blob freshness pins, and signed external Audit Checkpoints (`veil-cli admin audit-checkpoint verify`). |
| **Stale-WKEK Detection & Guided Key Refresh** | Revoking a device or member immediately flags workspace encryption keys as stale (`WKEK_EPOCH_STALE`), surfaces a Hub attention banner, and guides admins through the **Refresh Workspace Keys** modal (`POST /v1/keys/rotate`) with atomic 100% signed-roster coverage and optional strict post-quantum enforcement. |
| **Workspace Hub, Nested Folders, Upload & Blank Office** | Light-first productivity shell with geometric faceted **V** emblem, multi-workspace switcher, *My Files* / *Recent* / *Wiki* / *Shared with me* views, `⌘K` search, List/Grid toggle, collapsible **Details** drawer, nested folder creation/rename/delete, interactive **Move Modal**, native OS file upload (client-side AEAD encrypted before upload), and `+ New` blank `.docx`/`.xlsx`/`.pptx`/Wiki Page creation. |
| **Zero-Knowledge Document Share Modal** | Per-document sharing for `--restricted` resources wraps the document DEK client-side strictly for verified signed-roster recipient devices (`x25519-mlkem768`), lists direct grants alongside inherited workspace members, supports live access revocation, and fails closed on team-pool resources. |
| **Sandboxed LibreOfficeKit Editor & JIT TOTP** | Out-of-process `veil-lok-worker` dynamically loads `/Applications/LibreOffice.app/Contents/Frameworks/libsofficeapp.dylib` on the AppKit main thread via `lok_preinit_2`, streams `.docx`, `.xlsx`, and `.pptx` tiles strictly in RAM over anonymous IPC, and prompts a focused *"Verify it’s you"* JIT 6-digit TOTP modal on elevated actions (*Save & Rotate Key*, *Share*, *Refresh Keys*). |
| **Collectives Markdown Wiki** | Encrypted in-memory Markdown knowledge base supporting YAML frontmatter, callouts, tables, fenced code blocks, `[[wikilinks]]`, sidebar page hierarchy, Read/Split/Edit modes, internal constrained scrolling under `overflow: clip` watermark protection, and live key rotation. |
| **Encrypted Drafts & Crash Recovery (`SealedDraft`)** | Quiet 10-second debounced autosave seals unsaved edits into handle-anchored post-quantum `SealedDraft` files (`drf_<hmac>.vdraft`, mode `0600`, zero plaintext filenames or content on disk), detects recoverable drafts on reload, verifies live server `Editable` permission before restoring, and deletes drafts immediately on save/discard/logout. |
| **Actionable Conflict Resolution & Soft Edit Leases** | Concurrent saves surface an inline **Conflict Bar** (*Save as Copy*, *Reload Latest*, TOTP-confirmed *Overwrite*) preserving local edits without data loss; zero-knowledge **Soft Edit Leases** show collaborator presence pills in the Hub, prompt an **Edit Lease Check-Out Modal** (*Open Read-Only*, *Edit Anyway*, Admin *Release Lock*), and display a live read-only presence banner without leaking document titles to the server. |
| **Tabbed Workspace, Split View & View-Only DLP** | Single-window tabbed shell with **Split View (`◫`)**, **Full-Screen Focus Mode (`⤢`)**, raw-binary `ArrayBuffer` PDF.js & WebGL2/Canvas View-Only DLP rendering (zero Base64, zero `blob:` URLs, zero disk writes), tamper-resistant dynamic diagonal watermarks, `NSWindowSharingNone`, two-tier App Sandbox/Seatbelt profiles, and deterministic `PurgeRegistry` memory scrubbing. |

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

Once TOTP MFA succeeds, Veil prompts once to decrypt the local Argon2id-protected **Keystore v3** (`X25519 + ML-KEM-768` + `Ed25519` DPoP signing key, device `macbook-pro-m3`) into swap-pinned Rust RAM. Once unlocked, the vault prompt disappears completely — no persistent passphrase boxes exist anywhere on the unlocked workspace.

![Veil Desktop Sign-In Wizard Step 3 of 3 Unlock Vault prompt on macOS](./images/macos-showcase/03-unlock-vault-session.png)

**What is shown:**
- **RAM-only session vault unlock:** Clear explanation (*"Enter your vault passphrase once for this session. You won't be asked again until Veil locks."*) with optional **Device options** tucked inside a collapsed disclosure.

---

## 2. Workspace Hub, Details Inspector & Ambient Security Settings

Unlocking the vault opens the light-first **Workspace Hub** inside Veil's single-window tabbed shell (pinned **`Files`** tab). Client-side manifest decryption builds the virtual folder/file hierarchy strictly inside Rust while blind storage observes only opaque `ws_*` / `blob_*` files.

### 2.1 Workspace Hub & Collapsible Details Inspector Drawer

![Veil Workspace Hub on macOS showing geometric V branding, left navigation rail, fixed-layout file table with clean truncation, access badges, and open Details Inspector drawer](./images/macos-showcase/04-workspace-hub-and-details.png)

**What is shown:**
- **Left Navigation Rail:** Geometric faceted **V** + **Veil** wordmark, multi-workspace switcher (`Executive Security Vault` [AES-256-GCM] and `Incident Response Playbooks` [ChaCha20-Poly1305]), navigation links (*My Files*, *Recent*, *Wiki*, *Shared with me*), and a quiet bottom-pinned **`Protected`** pill + **Lock** button.
- **Top Command Bar:** Interactive folder breadcrumbs, centered search (`Search files and wiki...` with macOS `⌘K` shortcut), prominent blue **`+ New`** menu (*Folder*, *Document*, *Spreadsheet*, *Presentation*, *Wiki Page*), **`Upload`**, `Reload`, `Close Workspace`, List/Grid view toggle, and Info drawer toggle.
- **Fixed-layout color-coded file table:** Amber nested folders (`Board`, `Compliance`, `Engineering`, `Finance`, `Wiki`), teal image, blue `.docx` (`Q4_Board_Memo.docx` created via `+ New`), slate `.txt` (including conflict copies), and red PDF (`Zero_Knowledge_Brief.pdf`) with clean ellipsis truncation and zero overlap against the Details drawer.
- **Collapsible Details Inspector Drawer:** Displays selected file metadata (`Zero_Knowledge_Brief.pdf`, `40.8 KB`, `Workspace rev. 23`, `Executive Security Vault · alex.chen@veil-demo.local`, `/Zero_Knowledge_Brief.pdf`, `Synced`) with green `End-to-end encrypted` badge, **Open File**, and **Share…**.

Meanwhile, inspecting the blind-storage sync directory on macOS confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk, and scanning all 16 opaque blobs for filenames, plaintext sentinels, or OOXML/PDF/PNG magic headers returns **0 matches**:

```text
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_0d72f92e-47b0-4d49-b1f0-ccc7215b0b5d       443 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_186098ac-cf8d-44ef-881d-7d16562447d9       677 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_317a45a8-4ec5-49fd-b3f0-cc60d9c8abc3       644 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_32c6c981-def1-4e13-9523-21a515d83ff4      1053 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_4c65c970-a8c5-45da-812e-d71751bcb8c1      8156 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_6ef92125-c1c1-4488-b65f-37c428f83819      3539 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_72578ddd-4fa0-4e6d-b6ec-974275251fb6      4746 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_9155f50d-8dff-4658-8f1b-7ffb73135ab2     41747 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_9fe37657-3d32-41df-8095-f49e18ea4937       475 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_a222eabc-10c7-4ce9-9338-fa39609b9f5d    129295 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_c497168e-f266-484f-aad0-8a7aed9a1e38      1273 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_d124252e-32fe-4d56-bb67-141f3fade009       556 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_e9c8eb1c-2fd5-46df-b96b-1307b72473c4      1593 B
Veil/ws_74de450e-68fd-4f01-ac78-5c3a8f17afaf/blob_fa4a42ec-a5bc-47b5-912e-1f1888fa5e72      2614 B
Veil/ws_8853ce34-6478-4078-a88f-9fe301468ff5/blob_e27a63f6-850f-42b8-860e-beea504f8cb0       721 B
Veil/ws_8853ce34-6478-4078-a88f-9fe301468ff5/blob_f38964b1-0591-411a-b7b0-bafcfc854c1c       566 B
Audited 16 opaque ciphertext files in blind storage: 0 plaintext/magic-byte matches.
```

### 2.2 Ambient Security & Settings Modal

All security telemetry cards are consolidated into a tabbed **Security & Settings** modal opened on demand via the bottom-left **`Protected`** pill (or the ambient shield icon inside any document tab).

![Ambient Security and Settings modal on macOS displaying Post-Quantum Protected status, Active screen protection, macos_app_sandbox isolation, and LibreOfficeKit readiness](./images/macos-showcase/05-ambient-security-settings-modal.png)

**What is shown:**
- **Four focused tabs:** *Security & Encryption*, *Devices*, *Storage*, and *Appearance* (Light/Dark theme toggle with zero `localStorage`).
- **Live macOS security posture:** Green **`Post-Quantum Protected`** (`Hybrid quantum-resistant encryption active`), `End-to-end encrypted (aes-256-gcm, chacha20-poly1305)`, `Active (1/1 window protected)`, `Active (macos_app_sandbox)`, `Full Editor Ready`, on-demand **Verify Screen Protection**, live **Session** timer with **Extend Session**, and **Two-Factor Verification** status.

### 2.3 Signed Device Roster & Out-of-Band SAS Pairing Approval (ADR-005)

Under **Security & Settings → Devices**, Veil displays the user's cryptographically verified `DeviceRosterStatement` chain. Newly enrolled devices (`veil-cli device pair-init`) remain `Pending approval` until an existing trusted device verifies their out-of-band Short Authentication String (SAS) and signs the next monotonic `DeviceRosterStatement` with the account's root signing key (`RSK_u`).

![Security and Settings Devices tab showing active verified Post-Quantum device and a second MacBook Air pending out-of-band pairing approval](./images/macos-showcase/06-devices-signed-roster-and-pairing.png)

![Inline SAS verification code entry approving MacBook Air M3 Travel into the signed ADR-005 device roster](./images/macos-showcase/07-device-pairing-sas-approval.png)

**What is shown:**
- **Hardware-verified active device:** `MacBook Pro M3 (Primary)` displays `Post-Quantum Protected`, `Verified`, `This Device`, `Active`, and `Hardware verified` (Apple Secure Enclave P-256).
- **Pending pairing approval with SAS:** `MacBook Air M3 (Travel)` expands inline to accept the 32-character out-of-band verification code (`MZ53-3ORX-F4QQ-LLD4-Y4P2-JLKT-2ILF-WLWL`) before signing `DeviceRosterStatement[roster_seq=2]` and wrapping workspace keys strictly for the approved device's PQ public key.

---

## 3. Nested Folders, Move Modal, Native Upload & Zero-Knowledge Sharing

### 3.1 Nested Folders CRUD & Interactive Move Modal

Users can create nested folder hierarchies (e.g., `/Compliance/Q4 Audits`), upload local files natively (encrypted client-side into opaque blobs before touching storage), create blank `.docx`/`.xlsx`/`.pptx`/Wiki pages directly from `+ New`, rename or delete folders/files with confirmation guards, and reorganize files using the interactive **Move Modal**.

![Interactive Move Modal showing nested folder hierarchy Compliance / Q4 Audits inside Executive Security Vault on macOS](./images/macos-showcase/08-nested-folders-move-modal.png)

**What is shown:**
- **Encrypted manifest tree navigation:** Moving `Q4_Audit_Summary.txt` from root into `Compliance → Q4 Audits` updates only the AEAD-encrypted workspace manifest — blind storage never sees folder names, filenames, or hierarchy moves.

### 3.2 Zero-Knowledge Per-Document Share Modal

Opening **Share…** on a restricted document (`/Board/Board_Audit_Restricted.txt`) lets workspace owners/admins grant or revoke direct access while strictly preserving zero-knowledge wrapping invariants.

![Zero-Knowledge Share Modal for Board_Audit_Restricted.txt showing direct per-user Can view grant with Remove button and collapsible inherited workspace members](./images/macos-showcase/09-zero-knowledge-share-modal.png)

**What is shown:**
- **Client-side PQ DEK wrapping:** Adding external auditor `usr_b74b0346189d4cab86b33ccfbf559f1f` (`Can view`) verifies the recipient's signed device roster against `IdentityPinStore`, unwraps the DEK into swap-pinned Rust RAM, wraps a fresh `x25519-mlkem768` envelope per active recipient device, immediately zeroes the DEK, and lists the recipient under **People with direct access** with one-click **Remove** revocation alongside collapsible **Workspace members (inherited) (2)**.

---

## 4. Single-Window Tabbed Multi-Document Workspace, Sandboxed LOK Editor & JIT TOTP

Opening any document creates a color-coded tab in the top tab strip beside the pinned **`Files`** tab, hides the file-browser sidebar, and presents a distraction-free Office-style document header (filename, `Saved` badge, in-document search, ambient shield, **`Share`**, zoom, **Split View `◫`**, and **Full-Screen Focus `⤢`**) plus a minimal bottom status bar. Each Office tab runs inside its own isolated `LokBridgeManager` session backed by an out-of-process `veil-lok-worker` on macOS loading `/Applications/LibreOffice.app/Contents/Frameworks/libsofficeapp.dylib` on the AppKit main thread with CoreGraphics PDF tile rasterization.

### 4.1 `.docx` Sandboxed Writer Canvas & Dynamic Watermark Overlay

![Tabbed sandboxed LibreOfficeKit DOCX editor with formatting ribbon, WYSIWYG canvas, and dynamic watermark overlay on macOS](./images/macos-showcase/10-tabbed-lok-docx-watermark.png)

**What is shown:**
- **Tabbed distraction-free shell:** Top tab bar (`Files` | `macOS_Security_Revi...`), clean document header (`Saved`, search, shield, **`Share`**, `100%`, Split View `◫`, Focus Mode `⤢`), and bottom status bar (`Page 1 of 3 · 100% End-to-end encrypted`).
- **LOK Writer canvas & ribbon:** `DOCX`, green `Sandboxed`, purple `Watermark Verified`, `Save`, `Save & Rotate Key`, formatting controls, and crisp WYSIWYG CoreGraphics tile rendering of `/Engineering/macOS_Security_Review.docx`.
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`alex.chen@veil-demo.local`, user ID, client IP `127.0.0.1`, `EDITABLE` mode, and live UTC timestamp) guarded by a fail-closed `MutationObserver`.

### 4.2 `.xlsx` Multi-Sheet Calc Editor & Atomic Save with DEK Key Rotation

![Tabbed sandboxed LibreOfficeKit XLSX spreadsheet editor after atomic save and DEK key rotation on macOS](./images/macos-showcase/11-tabbed-lok-xlsx-key-rotation.png)

**What is shown:**
- **Concurrent multi-document tabs:** `Q4_Security_Budget.xlsx` opens in a second tab beside `macOS_Security_Review.docx` without disturbing the sibling document's session.
- **Multi-sheet Calc rendering & DEK rotation (`Save & Rotate Key`):** Formula bar (`A1 fx Initiative`), live evaluated totals, and atomic RAM-only re-encryption under a fresh `AES-256-GCM` DEK (`Saved & key rotated (v2)`) with prior envelopes revoked via `POST /v1/keys/rotate`.

### 4.3 Just-in-Time (JIT) TOTP Step-Up Verification Modal

Elevated security actions (such as refreshing the elevated window, sharing a document, or rotating keys when the 5-minute window has elapsed) open a focused **"Verify it’s you"** modal over a dimmed/blurred backdrop, auto-submit on the 6th digit, and resume the pending action immediately.

![Just-in-Time TOTP step-up verification modal floating over the dimmed active spreadsheet canvas on macOS](./images/macos-showcase/12-jit-totp-step-up-modal.png)

**What is shown:**
- **Focused JIT step-up dialog:** Explains the exact pending action, renders 6 individual digit boxes with auto-focus on Digit 1, confirms *"Applies for 5 minutes across elevated actions."*, and never exposes a passphrase box.

### 4.4 `.pptx` Multi-Slide Presentation Editor

![Tabbed sandboxed LibreOfficeKit PPTX slide deck editor with slide thumbnails and dynamic watermark overlay on macOS](./images/macos-showcase/13-tabbed-lok-pptx-slides.png)

**What is shown:**
- Opening `/Board/Architecture_Review.pptx` streams the presentation into its own sandboxed `veil-lok-worker` with interactive slide thumbnails (`1. Slide 1`, `2. Slide 2`, `3. Slide 3`), slide controls (`+ New Slide`, `Duplicate Slide`, `Delete Slide`, `Insert Text Box`), `Slide 1 of 3 · 100% End-to-end encrypted` status bar, and continuous dynamic watermark protection.

---

## 5. Collectives Markdown Wiki & Post-Quantum Encrypted Drafts (`SealedDraft`)

### 5.1 Collectives Markdown Wiki (Encrypted In-Memory Knowledge Base)

Markdown files (`.md` / `.markdown`) open in their own tab inside Veil's **Collectives Markdown Wiki** with zero external network fetches and zero temporary disk writes.

![Collectives Markdown Wiki open in Split mode inside a workspace tab on macOS showing page hierarchy, frontmatter tags, callouts, TOC, and dynamic watermark](./images/macos-showcase/14-markdown-wiki-collectives.png)

**What is shown:**
- **Workspace wiki navigation:** Sidebar displays the decrypted page hierarchy (`macOS Security Wiki`, `macOS-Sandbox`, `Post-Quantum-KEM`) with `+ New Page`, `+ New Subpage`, breadcrumb trail, YAML frontmatter tags (`#macos #architecture #adr-005 #zero-knowledge`), and an auto-generated **ON THIS PAGE** table of contents.
- **Live Split editing & rich rendering:** Simultaneous Markdown editor toolbar (`H1`–`H3`, formatting, code blocks, checklists, callouts, tables, links) and rendered preview with GitHub-style `Important` callouts, resolved `[[wikilinks]]`, atomic **Save**, **Save & Rotate Key**, and continuous verified watermark protection.

### 5.2 Encrypted Draft Autosave & Crash Recovery Banner

While editing any document, Veil's `DraftAutosaveManager` quietly seals unsaved changes after a 10-second debounce into an opaque, owner-only (`0600`) post-quantum `SealedDraft` file (`drf_<hmac>.vdraft`) bound to the unlocked device keypair handle — leaking zero plaintext filenames or document content to disk:

```text
[VDRAFT AUDIT] file=drf_983ab907dc3f0c63e7ff292bc1b829201af0d3658fa1631546e5462e9b6a0816.vdraft mode=0600 size=3005B plaintext_leaked=false
```

If Veil closes or reloads unexpectedly before saving, reopening the document displays the **Draft Recovery Banner** and re-verifies live server `Editable` capability before decrypting and restoring the unsaved draft in RAM. Saving or discarding immediately removes the `.vdraft` file from disk.

![Encrypted Draft Recovery Banner displayed above the Markdown Wiki after reload offering Restore Draft and Discard Draft actions](./images/macos-showcase/15-encrypted-draft-recovery-banner.png)

**What is shown:**
- **Recovery Banner:** *"Unsaved local draft available (saved Dec 20, 3:12 PM)"* with primary **Restore Draft** and secondary **Discard Draft** controls; clicking **Restore Draft** restores unsaved edits live in memory, and clicking **Save** cleans up the `.vdraft` file (`remaining .vdraft files: []`).

---

## 6. Actionable Conflict Resolution & Zero-Knowledge Soft Edit Leases

### 6.1 Actionable Conflict Resolution Bar (`HTTP 409`)

When two collaborators edit the same encrypted document concurrently and a save collides with a newer remote revision (`HTTP 409 Conflict`), Veil preserves the user's unsaved work in RAM, pauses draft autosave, and presents an actionable inline **Conflict Bar**.

![Actionable Conflict Resolution Bar inside the Document Editor offering Save as Copy, Reload Latest, and Overwrite while preserving local edits](./images/macos-showcase/16-conflict-resolution-bar.png)

**What is shown:**
- **Three non-destructive/explicit recovery paths:** *"This document was changed elsewhere. Your local changes have been preserved."* with **Save as Copy** (creates a timestamped sibling encrypted conflict copy and opens it cleanly), **Reload Latest** (inline confirmation to discard local edits and pull latest ciphertext), and **Overwrite** (explicit confirmation modal with TOTP step-up verification).

### 6.2 Zero-Knowledge Soft Edit Leases & Read-Only Presence Banner

When a collaborator (`usr_955711e9f8f8448a848bd85b96656385`) opens an editable document, Veil acquires an advisory **Soft Edit Lease** keyed strictly by opaque `(workspace_id, resource_id)` — never revealing filenames or titles to the server. Other workspace members immediately see a purple presence pill (`Being edited by usr_955711e9f...`) in the Hub and are prompted with the **Edit Lease Check-Out Modal** before opening.

![Soft Edit Lease Check-Out Modal over Workspace Hub showing purple active-editor presence pill and Open Read-Only, Edit Anyway, Cancel, and Admin Release Lock actions](./images/macos-showcase/17-soft-edit-lease-modal.png)

![Sandboxed DOCX editor opened via Open Read-Only displaying the live collaborator presence banner, Read-Only badge, and VIEW-ONLY forensic watermark](./images/macos-showcase/18-edit-lease-presence-banner.png)

**What is shown:**
- **Edit Lease Check-Out Modal:** Lets collaborators choose **Open Read-Only** (safe review without creating conflicts), **Edit Anyway** (explicit concurrent edit), **Cancel**, or admin-only **Release Lock** (force-releases a stale lease with confirmation + TOTP step-up).
- **Read-Only Presence Banner:** Opening read-only displays *"Being edited by usr_955711e9f8f8448a848bd85b96656385 — opened read-only"* above the sandboxed DOCX canvas alongside a `Read-Only` badge and `VIEW-ONLY` forensic diagonal watermark.

---

## 7. ADR-005 Stale-WKEK Enforcement & Guided "Refresh Workspace Keys" Modal

When an account revokes a lost or retired device (signing `DeviceRosterStatement[roster_seq=3]`), `veil-server` transitions affected workspaces to `WKEK_EPOCH_STALE`, blocking new writes until an authorized admin rotates the Workspace Key Encryption Key (WKEK) across 100% of remaining verified active devices.

![Stale-WKEK Workspace Hub attention banner and guided Refresh Workspace Keys modal showing Post-Quantum Protected posture and strict PQ checkbox](./images/macos-showcase/19-stale-wkek-refresh-keys-modal.png)

**What is shown:**
- **Ambient attention state:** Bottom-left pill shifts cleanly to amber **`Attention`** and a top Workspace Hub banner explains *"A device or team member was recently removed. Refresh workspace encryption keys to resume new uploads and shared edits."*
- **Guided Refresh Workspace Keys Modal:** Displays `All active workspace members`, green **`Post-Quantum Protected`** posture, live TOTP verification status, optional *"Require post-quantum protection for all devices"* toggle, and one-click **Refresh Workspace Keys** (`wk_version: 1 → 2`, wrapping atomically for every verified roster device).

---

## 8. Side-by-Side Split View (`◫`) Inside a Single Protected Window

Clicking **Split View (`◫`)** displays two open document tabs side-by-side inside Veil's single protected macOS window (`NSWindowSharingNone`) with a CSP-safe draggable divider and fully independent toolbars, zoom levels, DLP controls, and dynamic watermarks — even when pairing a **View-Only DLP** document next to an **Editable LOK** document.

![Side-by-side Split View on macOS pairing a View-Only DLP PDF on the left with an Editable sandboxed LOK DOCX document on the right](./images/macos-showcase/20-split-view-side-by-side.png)

**What is shown:**
- **Left pane (`Zero_Knowledge_Brief.pdf`):** `PDF Document`, `Protected · View-Only` DLP lockdown, offline PDF.js canvas, and bottom status `Page 1 of 2 · View only · 100% End-to-end encrypted`.
- **Right pane (`macOS_Security_Review.docx`):** `DOCX`, `Sandboxed`, `Watermark Verified`, full LOK Writer formatting ribbon, and bottom status `Page 1 of 3 · 100% End-to-end encrypted`.
- **Single-window security invariant:** Both panes share the single `"main"` Tauri capability boundary (`capabilities/desktop-core.json`) and single `NSWindowSharingNone` display-capture lock while keeping independent per-tab session teardown epochs and ref-counted DLP/PDF isolation.

---

## 9. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 9.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted compliance brief with dynamic watermark on macOS](./images/macos-showcase/21-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** `PDF Document` and `Protected · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), page navigation (`1 / 2`), bottom status `Page 1 of 2 · View only · 100% End-to-end encrypted`, and server-verified diagonal watermark drawn directly over the rendered PDF canvas (`41,383 B`).

### 9.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying macOS zero-knowledge and ADR-005 security pipeline diagram with dynamic watermark](./images/macos-showcase/22-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/macOS_Zero_Knowledge_Pipeline.png` (`128,910 B`, `1280×720`) routes through the `WebGL2 / Canvas Image Pipeline` under identical `Protected · View-Only` DLP enforcement, quiet toast confirmation, and tamper-resistant dynamic watermarking.

---

## 10. Calm Lock Screen & Deterministic `PurgeRegistry` Memory Zeroization

Clicking **Lock** (or signing out, idle timeout, closing the window, or exiting the app) immediately exits Focus Mode and Split View, closes all open document tabs, tears down all WebView viewports/canvases, stops live workspace sync watchers, terminates every active sandboxed `veil-lok-worker`, and runs Rust `PurgeRegistry::on_file_close()` across every active document session, unlocked vault keypair, and `SecretBuffer`.

![Veil Desktop calm Lock Screen on macOS confirming all decrypted documents have been cleared from memory](./images/macos-showcase/23-lock-screen-memory-purge.png)

**What is shown:**
- **Calm Lock Screen (`Welcome back — Unlock Veil`):** Confirms *"Veil is locked and decrypted documents have been cleared from memory."* alongside the quiet `Veil locked` toast.
- **Frictionless re-entry:** Remembers the account email (`alex.chen@veil-demo.local`), auto-focuses the password field for **Continue to Unlock**, and provides **Switch account** to sign in as another user.

---

## 11. macOS OS Display-Capture Protection, App Sandbox, Seatbelt & Apple Secure Enclave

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

4. **External Signed Audit Checkpoint Verification (ADR-005 §3.5.4):**
   Administrators can pin and verify the server's signed tamper-evident audit hash-chain checkpoints offline using `veil-cli admin audit-checkpoint verify`:

   ```text
   status=verified signer_key_id=audit-ckpt-v1 verified_checkpoint_id=6 head_seq=227
   verified_checkpoint_hash_hex=6b1dc7955ee07b6e01cee458ed0ebe431107b1501fec946d0f4fa1a9c7917af1
   ```

---

## 12. Reproducing Locally on macOS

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
