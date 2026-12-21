# Veil on Windows — Feature Showcase

This walkthrough showcases Veil's complete desktop workspace and end-to-end zero-knowledge document workflow running live on **Windows 11 (`x86_64`)** against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated Docker PostgreSQL (`127.0.0.1:15432`).
- **Blind Storage (`Nextcloud` / local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Hardened Desktop Client (`veil-desktop.exe`)** built with Tauri v2 + Windows WebView2, strict Content Security Policy (CSP), minimalist geometric faceted **V** branding, a 3-step **Sign-In Wizard** & calm **Lock Screen**, a light-first **Workspace Hub** with nested folder CRUD, interactive **Move Modal**, native file upload, blank Office document creation, and zero-knowledge per-document **Share Modal**, **ADR-005 Active-Adversary Hardening** (Keystore v3 with `X25519 + ML-KEM-768` + per-request `Ed25519` DPoP, signed `DeviceRosterStatement` out-of-band SAS pairing approval & revocation, signed `WorkspaceAuthorityStatement` & `WkekEpochCommitment`, mandatory stale-WKEK **Refresh Workspace Keys** modal, blob freshness pins & signed external audit checkpoints), **Post-Quantum Encrypted Drafts (`SealedDraft`, `.vdraft`)** with quiet 10s autosave and crash recovery, **Actionable Conflict Resolution**, **Zero-Knowledge Soft Edit Leases & Presence Banners**, **Just-in-Time (JIT) TOTP** step-up verification, a **single-window tabbed multi-document workspace** with **Split View (`◫`)** and **Full-Screen Focus Mode (`⤢`)**, zero-capability Windows `AppContainer`-isolated LibreOfficeKit (`veil-lok-worker.exe`) WYSIWYG tile-canvas editing, the Collectives Markdown Wiki, view-only DLP canvas rendering, tamper-resistant dynamic watermarks, `VirtualLock`-pinned RAM (`SecretBuffer` + `PurgeRegistry`), and native Windows OS display-capture protection (`WDA_MONITOR`).

> [!NOTE]
> **Why native OS screen capture is blocked on `veil-desktop`:** On Windows, Veil enforces `SetWindowDisplayAffinity(WDA_MONITOR)` fail-closed from frame 0 and re-verifies via `GetWindowDisplayAffinity` (`0x1`) on window creation, focus, move, resize, and scale-factor changes (see [Section 11](#11-windows-os-display-capture-protection-appcontainer-windows-sandbox--vbs-enclave-verification)). Because Windows DWM renders protected windows as solid black to Snipping Tool, `BitBlt`, and screen-sharing apps, all 23 UI screenshots below (`1280×840`) were captured directly from the live local Windows debug build via WebView2's built-in DevTools (`cfg!(debug_assertions)`) wired to the real `veil-desktop` Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `LokBridgeManager` + `veil-lok-worker.exe`, `MarkdownWikiController`, `ViewerState`, `WatermarkState`, `DraftAutosaveManager`, `EditLeaseManager`) and live `veil-server` without weakening `WDA_MONITOR`.

---

## Feature Summary

| Capability | Implementation on Windows |
| :--- | :--- |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in `VirtualLock`-pinned Rust memory (`#![forbid(unsafe_code)]` in `veil-desktop`); strict CSP (`default-src 'none'; script-src 'self'`), zero inline styles or `localStorage`, incognito WebView2 profile, navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **3-Step Sign-In Wizard & Lock Screen** | Step-by-step authentication (*Sign in* → *6-digit Two-Factor Verification* → *Unlock Vault once per session*) replaces all persistent credential inputs across the workspace; locking Veil scrubs `VirtualLock`-pinned RAM and transitions cleanly to *Welcome back — Unlock Veil*. |
| **ADR-005 Keystore v3, DPoP & Signed Device Rosters** | Keystore v3 combines classical `X25519` + NIST FIPS 203 `ML-KEM-768` (`x25519-mlkem768`) with an `Ed25519` per-request DPoP signing key, out-of-band 32-character SAS device pairing approval (`DeviceRosterStatement`), signed `WorkspaceAuthorityStatement` / `WkekEpochCommitment` chains, blob freshness pins, and signed external Audit Checkpoints (`veil-cli admin audit-checkpoint verify`). |
| **Stale-WKEK Detection & Guided Key Refresh** | Revoking a device or member immediately flags workspace encryption keys as stale (`WKEK_EPOCH_STALE`), surfaces an amber Hub attention banner and `Attention` status pill, and guides admins through the **Refresh Workspace Keys** modal (`POST /v1/keys/rotate`) with atomic 100% signed-roster coverage and optional strict post-quantum enforcement. |
| **Workspace Hub, Nested Folders, Upload & Blank Office** | Light-first productivity shell with geometric faceted **V** emblem, multi-workspace switcher, *My Files* / *Recent* / *Wiki* / *Shared with me* views, `Ctrl+K` recursive search, List/Grid toggle, collapsible **Details** drawer, nested folder creation/rename/delete, interactive **Move Modal**, native OS file upload (client-side AEAD encrypted before upload), and `+ New` blank `.docx`/`.xlsx`/`.pptx`/Wiki Page creation. |
| **Zero-Knowledge Document Share Modal** | Per-document sharing for `--restricted` resources wraps the document DEK client-side strictly for verified signed-roster recipient devices (`x25519-mlkem768`), lists direct grants alongside inherited workspace members, supports live access revocation, and fails closed on team-pool resources. |
| **AppContainer LibreOfficeKit Editor & JIT TOTP** | Out-of-process `veil-lok-worker.exe` dynamically loads `C:\Program Files\LibreOffice\program\mergedlo.dll` inside a zero-capability Windows `AppContainer` (`TokenIsAppContainer = 1`, `TokenCapabilities = 0`, isolated hidden Win32 desktop, Job Object `KILL_ON_JOB_CLOSE`), streams `.docx`, `.xlsx`, and `.pptx` RGBA tiles strictly in RAM over anonymous IPC, and prompts a focused *"Verify it’s you"* JIT 6-digit TOTP modal on elevated actions (*Save & Rotate Key*, *Share*, *Refresh Keys*). |
| **Collectives Markdown Wiki** | Encrypted in-memory Markdown knowledge base supporting YAML frontmatter, callouts, tables, fenced code blocks, `[[wikilinks]]`, sidebar page hierarchy, Read/Split/Edit modes, internal constrained scrolling under `overflow: clip` watermark protection, and live key rotation. |
| **Encrypted Drafts & Crash Recovery (`SealedDraft`)** | Quiet 10-second debounced autosave seals unsaved edits into handle-anchored post-quantum `SealedDraft` files (`drf_<hmac>.vdraft`, zero plaintext filenames or content on disk), detects recoverable drafts after crash/restart, verifies live server `Editable` permission before restoring, and deletes drafts immediately on save/discard/logout. |
| **Actionable Conflict Resolution & Soft Edit Leases** | Concurrent saves surface an inline **Conflict Bar** (*Save as Copy*, *Reload Latest*, TOTP-confirmed *Overwrite*) preserving local edits without data loss; zero-knowledge **Soft Edit Leases** show collaborator presence pills in the Hub, prompt an **Edit Lease Check-Out Modal** (*Open Read-Only*, *Edit Anyway*, Admin *Release Lock*), and display a live read-only presence banner without leaking document titles to the server. |
| **Tabbed Workspace, Split View & View-Only DLP** | Single-window tabbed shell with responsive **Split View (`◫`)** (`ResizeObserver`-synced LOK canvases), **Full-Screen Focus Mode (`⤢`)**, raw-binary `ArrayBuffer` PDF.js & WebGL2/Canvas View-Only DLP rendering (zero Base64, zero `blob:` URLs, zero disk writes), tamper-resistant dynamic diagonal watermarks, `WDA_MONITOR`, Windows `AppContainer`/`.wsb`/VBS hardening, and deterministic `PurgeRegistry` memory scrubbing. |

---

## 1. Step-by-Step Sign-In Wizard (Password, Mandatory TOTP MFA & Session Vault Unlock)

Launching Veil on Windows opens the hardened Tauri v2 + WebView2 shell with strict CSP enforcement, incognito browser storage, zero ambient network calls from WebView JavaScript, frame-0 `WDA_MONITOR` (`0x1`) display-capture locking, and a calm, centered **Sign-In Wizard** branded with Veil's geometric faceted **V** emblem.

### 1.1 Step 1 — Account Sign-In & Connection Settings

![Veil Desktop Sign-In Wizard Step 1 with expandable Connection settings disclosure on Windows](./images/windows-showcase/01-signin-wizard-and-connection.png)

**What is shown:**
- **Minimalist Sign-In card:** Email and password inputs clear synchronously in the DOM before IPC dispatch so credentials never linger in WebView2 memory.
- **Expandable `Connection settings` disclosure:** Keeps endpoint details cleanly tucked away until inspected, confirming the connected Orchestration Server (`127.0.0.1:8443`) and blind storage readiness (`Nextcloud (Local Folder) — Connected`).
- **Quiet ambient posture:** Bottom **`Protected`** pill confirms native `WDA_MONITOR` screen protection is verified from frame 0 and opens **Security & Settings** on demand.

### 1.2 Step 2 of 3 — Mandatory RFC 6238 Two-Factor Verification

After verifying the account password against `veil-server`, accounts with TOTP MFA enrolled advance directly to **Step 2 of 3**. Workspace discovery, encrypted manifest decryption, and document access stay fail-closed until a fresh 6-digit RFC 6238 authenticator code is verified (with server-side per-timestep replay detection).

![Veil Desktop Sign-In Wizard Step 2 of 3 showing 6-digit TOTP authenticator verification boxes on Windows](./images/windows-showcase/02-totp-mfa-challenge.png)

**What is shown:**
- **6 individual digit inputs:** Supports direct typing, paste, Backspace navigation, and automatic single-flight submission on the 6th digit, alongside **Verify & Continue** and **Sign Out**.

### 1.3 Step 3 of 3 — Unlock Vault (Once Per Session)

Once TOTP MFA succeeds, Veil prompts once to decrypt the local Argon2id-protected **Keystore v3** (`X25519 + ML-KEM-768` + `Ed25519` DPoP signing key, device `win11-workstation-x64`) into `VirtualLock`-pinned Rust RAM. Once unlocked, the vault prompt disappears completely — no persistent passphrase boxes exist anywhere on the unlocked workspace.

![Veil Desktop Sign-In Wizard Step 3 of 3 Unlock Vault prompt on Windows](./images/windows-showcase/03-unlock-vault-session.png)

**What is shown:**
- **RAM-only session vault unlock:** Clear explanation (*"Enter your vault passphrase once for this session. You won't be asked again until Veil locks."*) with optional **Device options** tucked inside a collapsed disclosure.

---

## 2. Workspace Hub, Details Inspector & Ambient Security Settings

Unlocking the vault opens the light-first **Workspace Hub** inside Veil's single-window tabbed shell (pinned **`Files`** tab). Client-side manifest decryption builds the virtual folder/file hierarchy strictly inside Rust while blind storage observes only opaque `ws_*` / `blob_*` files.

### 2.1 Workspace Hub & Collapsible Details Inspector Drawer

![Veil Workspace Hub on Windows showing geometric V branding, left navigation rail, fixed-layout file table with clean truncation, access badges, and open Details Inspector drawer](./images/windows-showcase/04-workspace-hub-and-details.png)

**What is shown:**
- **Left Navigation Rail:** Geometric faceted **V** + **Veil** wordmark, multi-workspace switcher (`Windows Security Vault` [AES-256-GCM] and `Incident Response Playbooks` [ChaCha20-Poly1305]), navigation links (*My Files*, *Recent*, *Wiki*, *Shared with me*), and a quiet bottom-pinned **`Protected`** pill + **Lock** button.
- **Top Command Bar:** Interactive folder breadcrumbs, centered search (`Search files and wiki...` with Windows `Ctrl+K` shortcut), prominent blue **`+ New`** menu (*Folder*, *Document*, *Spreadsheet*, *Presentation*, *Wiki Page*), **`Upload`**, `Reload`, `Close Workspace`, List/Grid view toggle, and Info drawer toggle.
- **Fixed-layout color-coded file table:** Amber nested folders (`Board`, `Compliance`, `Engineering`, `Finance`, `Wiki`), blue `.docx` (`Q4_Board_Memo.docx` created via `+ New`), slate `.txt`, teal image (`Windows_Zero_Knowledge_Pipeline.png`), and red PDF (`Zero_Knowledge_Brief.pdf`) with clean ellipsis truncation and zero overlap against the Details drawer.
- **Collapsible Details Inspector Drawer:** Displays selected file metadata (`Zero_Knowledge_Brief.pdf`, `50.4 KB`, `Workspace rev. 17`, `Windows Security Vault · elena.vance@veil-demo.local`, `/Zero_Knowledge_Brief.pdf`, `Synced`) with green `End-to-end encrypted` badge, **Open File**, and **Share…**.

Meanwhile, inspecting the blind-storage sync directory on Windows (`.dev-data\nextcloud-sync\Veil\`) confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk, and scanning all 15 opaque blobs for filenames, workspace names, emails, plaintext sentinels, or OOXML/PDF/PNG magic headers returns **0 matches**:

```text
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_24a25e28-49c5-4aea-9791-7e7f3fa34b04      634 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_405b8c40-f5a7-453b-a4c6-284708f8a424     8686 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_516feab9-8470-4137-a15d-4c26db9176fb      704 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_584d1b3d-a79e-44c2-95b6-1073b36e72ae    51623 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_5f2819b5-0309-4dae-bdb7-d26d79dfe10b     1273 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_731e90ac-5210-4359-b80e-6387464eb796     3881 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_7450d517-7264-4e3d-b354-ec4c6b6d266e      778 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_7f75b593-3ff3-433e-9d8b-ab12ce6d312c     1618 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_a1d78635-2ac5-43bd-8a25-9819bea166f1      507 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_afd8eb99-7cc5-4d18-978a-10919b37110e      715 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_bec8ad6b-59fd-47d6-b2ac-e80c63dfb3f9    98996 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_db13c047-eeba-41be-bbb7-45d6327b4d24     5028 B
Veil\ws_82b45c2c-fb67-4bb9-814b-676b3d4c4265\blob_ee4090fd-afe7-4a89-9814-a1542d3eb0ff     2614 B
Veil\ws_9023c8c5-894f-4dca-bf42-64ef5c66655c\blob_45a3bd34-636c-4434-a0a6-4ddc7a164483      566 B
Veil\ws_9023c8c5-894f-4dca-bf42-64ef5c66655c\blob_52e59c6f-618f-4a2f-b028-5310f2891c6d      797 B
Audited 15 opaque ciphertext files in blind storage: 0 plaintext/magic-byte matches.
```

### 2.2 Ambient Security & Settings Modal

All security telemetry cards are consolidated into a tabbed **Security & Settings** modal opened on demand via the bottom-left **`Protected`** pill (or the ambient shield icon inside any document tab).

![Ambient Security and Settings modal on Windows displaying Post-Quantum Protected status, Active WDA_MONITOR screen protection, windows_app_container isolation, and LibreOfficeKit readiness](./images/windows-showcase/05-ambient-security-settings-modal.png)

**What is shown:**
- **Four focused tabs:** *Security & Encryption*, *Devices*, *Storage*, and *Appearance* (Light/Dark theme toggle with zero `localStorage`).
- **Live Windows security posture:** Green **`Post-Quantum Protected`** (`Hybrid quantum-resistant encryption active`), `End-to-end encrypted (aes-256-gcm, chacha20-poly1305)`, `Active (1/1 window protected)`, `Active (windows_app_container)`, `Full Editor Ready`, on-demand **Verify Screen Protection** (confirmed via `Screen protection verified` toast), live **Session** timer with **Extend Session**, and **Two-Factor Verification** status.

### 2.3 Signed Device Roster & Out-of-Band SAS Pairing Approval (ADR-005)

Under **Security & Settings → Devices**, Veil displays the user's cryptographically verified `DeviceRosterStatement` chain. Newly enrolled devices (`veil-cli device pair-init`) remain `Pending approval` until an existing trusted device verifies their out-of-band 32-character Short Authentication String (SAS) and signs the next monotonic `DeviceRosterStatement` with the account's root signing key (`RSK_u`).

![Security and Settings Devices tab on Windows showing active verified Post-Quantum workstation and a second Surface device pending out-of-band pairing approval](./images/windows-showcase/06-devices-signed-roster-and-pairing.png)

![Inline SAS verification code entry approving a new Windows Surface device into the signed ADR-005 device roster](./images/windows-showcase/07-device-pairing-sas-approval.png)

**What is shown:**
- **Verified active workstation:** `Windows 11 Workstation (Primary)` displays `Post-Quantum Protected`, `Verified`, `This Device`, and `Active`.
- **Pending pairing approval with inline SAS:** Expanding **Approve** reveals the 32-character out-of-band verification code input cleanly inside the single-scroll modal body before signing the updated `DeviceRosterStatement` and authorizing workspace key wrapping strictly for the approved device's PQ public key.

---

## 3. Nested Folders, Move Modal, Native Upload & Zero-Knowledge Sharing

### 3.1 Nested Folders CRUD & Interactive Move Modal

Users can create nested folder hierarchies (e.g., `/Compliance/Q4 Audits`), upload local files natively (encrypted client-side into opaque blobs before touching storage), create blank `.docx`/`.xlsx`/`.pptx`/Wiki pages directly from `+ New`, rename or delete folders/files with confirmation guards, and reorganize files using the interactive **Move Modal**.

![Interactive Move Modal showing nested folder hierarchy Compliance / Q4 Audits inside Windows Security Vault on Windows](./images/windows-showcase/08-nested-folders-move-modal.png)

**What is shown:**
- **Encrypted manifest tree navigation:** Moving `Q4_Audit_Summary.txt` from root into `Compliance → Q4 Audits` updates only the AEAD-encrypted workspace manifest — blind storage never sees folder names, filenames, or hierarchy moves.

### 3.2 Zero-Knowledge Per-Document Share Modal

Opening **Share…** on a restricted document (`/Board/Board_Audit_Restricted.txt`) lets workspace owners/admins grant or revoke direct access while strictly preserving zero-knowledge wrapping invariants.

![Zero-Knowledge Share Modal for Board_Audit_Restricted.txt showing direct per-user Can view grant with Remove button and collapsible inherited workspace members on Windows](./images/windows-showcase/09-zero-knowledge-share-modal.png)

**What is shown:**
- **Client-side PQ DEK wrapping:** Adding external auditor `usr_0fe46ae5605a448e870bbc8247a91cae` (`Can view`) verifies the recipient's signed device roster against `IdentityPinStore`, unwraps the DEK into `VirtualLock`-pinned Rust RAM, wraps a fresh `x25519-mlkem768` envelope per active recipient device, immediately zeroes the DEK, and lists the recipient under **People with direct access** with one-click **Remove** revocation alongside collapsible **Workspace members (inherited) (2)**.

---

## 4. Single-Window Tabbed Multi-Document Workspace, AppContainer LOK Editor & JIT TOTP

Opening any editable Office document verifies the server's pinned Ed25519 capability claim, decrypts the AEAD payload strictly into `VirtualLock`-pinned Rust RAM, and creates a color-coded tab in the top tab strip beside the pinned **`Files`** tab. Each Office tab runs inside its own isolated `LokBridgeManager` session backed by an out-of-process `veil-lok-worker.exe` executing inside a zero-capability Windows `AppContainer` (`TokenIsAppContainer = 1`, `TokenCapabilities = 0`, private hidden Win32 desktop, Job Object `KILL_ON_JOB_CLOSE`) loading `C:\Program Files\LibreOffice\program\mergedlo.dll`.

### 4.1 `.docx` Sandboxed Writer Canvas & Dynamic Watermark Overlay

![Tabbed AppContainer LibreOfficeKit DOCX editor with formatting ribbon, WYSIWYG canvas, and dynamic watermark overlay on Windows](./images/windows-showcase/10-tabbed-lok-docx-watermark.png)

**What is shown:**
- **Tabbed distraction-free shell:** Top tab bar (`Files` | `Windows_Security_Re...`), clean document header (`Saved`, search, shield, **`Share`**, `100%`, Split View `◫`, Focus Mode `⤢`), and bottom status bar (`Page 1 of 4 · 100% End-to-end encrypted`).
- **AppContainer LOK Writer canvas & ribbon:** `DOCX`, green `Sandboxed`, purple `Watermark Verified`, `Save`, `Save & Rotate Key`, formatting controls, and crisp WYSIWYG RGBA tile rendering of `/Engineering/Windows_Security_Review.docx`.
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`elena.vance@veil-demo.local`, user ID, client IP `127.0.0.1`, `EDITABLE` mode, and live UTC timestamp) guarded by a fail-closed `MutationObserver`.

### 4.2 `.xlsx` Multi-Sheet Calc Editor & Atomic Save with DEK Key Rotation

![Tabbed AppContainer LibreOfficeKit XLSX spreadsheet editor after atomic save and DEK key rotation on Windows](./images/windows-showcase/11-tabbed-lok-xlsx-key-rotation.png)

**What is shown:**
- **Concurrent multi-document AppContainer tabs:** `Q4_Security_Budget.xlsx` opens in a second tab beside `Windows_Security_Review.docx` without disturbing the sibling document's worker or memory state.
- **Multi-sheet Calc rendering & DEK rotation (`Save & Rotate Key`):** Formula bar (`A1 fx Control`), styled column headers across `Security_Budget` and `Platform_Matrix` (`2 sheets`), and atomic RAM-only re-encryption under a fresh `AES-256-GCM` DEK (`Saved & key rotated (v5)` + `Saved & key rotated` toast) with prior envelopes revoked via `POST /v1/keys/rotate`.

### 4.3 Just-in-Time (JIT) TOTP Step-Up Verification Modal

Elevated security actions (such as rotating keys, sharing a document, or refreshing workspace keys when the 5-minute elevated window has elapsed) open a focused **"Verify it’s you"** modal over a dimmed/blurred backdrop, auto-submit on the 6th digit, and resume the pending action immediately.

![Just-in-Time TOTP step-up verification modal floating over the dimmed active spreadsheet canvas on Windows](./images/windows-showcase/12-jit-totp-step-up-modal.png)

**What is shown:**
- **Focused JIT step-up dialog:** Explains the exact pending action (*"Enter the 6-digit code from your authenticator app to save and rotate the encryption key for ‘Q4_Security_Budget.xlsx’."*), renders 6 individual digit boxes with auto-focus on Digit 1, confirms *"Applies for 5 minutes across elevated actions."*, and never exposes a passphrase box.

### 4.4 `.pptx` Multi-Slide Presentation Editor

![Tabbed AppContainer LibreOfficeKit PPTX slide deck editor with slide thumbnails, Fit Width scaling, and dynamic watermark overlay on Windows](./images/windows-showcase/13-tabbed-lok-pptx-slides.png)

**What is shown:**
- Opening `/Board/Architecture_Review.pptx` streams the presentation into a third concurrent AppContainer-isolated `veil-lok-worker.exe` with interactive slide thumbnails (`1. Slide 1`, `2. Slide 2`, `3. Slide 3`), slide controls (`+ New Slide`, `Duplicate Slide`, `Delete Slide`, `Insert Text Box`), `Fit Width` (`74%`) scaling, `Slide 1 of 3 · 74% End-to-end encrypted` status bar, and continuous dynamic watermark protection.

---

## 5. Collectives Markdown Wiki & Post-Quantum Encrypted Drafts (`SealedDraft`)

### 5.1 Collectives Markdown Wiki (Encrypted In-Memory Knowledge Base)

Markdown files (`.md` / `.markdown`) open in their own tab inside Veil's **Collectives Markdown Wiki** with zero external network fetches and zero temporary disk writes.

![Collectives Markdown Wiki open in Split mode inside a workspace tab on Windows showing page hierarchy, frontmatter tags, callouts, TOC, and dynamic watermark](./images/windows-showcase/14-markdown-wiki-collectives.png)

**What is shown:**
- **Workspace wiki navigation:** Sidebar displays the decrypted page hierarchy (`Post-Quantum-KEM`, `Windows Security Wiki`, `Windows-AppContainer`) with `+ New Page`, `+ New Subpage`, breadcrumb trail (`Windows Security Vault / Wiki / Windows Security Wiki`), YAML frontmatter tags (`#windows #architecture #adr-005 #zero-knowledge`), and an auto-generated **ON THIS PAGE** table of contents.
- **Live Split editing & rich rendering:** Simultaneous Markdown editor toolbar (`H1`–`H3`, formatting, code blocks, checklists, callouts, tables, links) and rendered preview with GitHub-style `Important` callouts, resolved `[[wikilinks]]`, atomic **Save**, **Save & Rotate Key**, and continuous verified watermark protection.

### 5.2 Encrypted Draft Autosave & Crash Recovery Banner

While editing any document, Veil's `DraftAutosaveManager` quietly seals unsaved changes after a 10-second debounce into an opaque post-quantum `SealedDraft` file (`drf_<hmac>.vdraft`) bound to the unlocked device keypair handle — leaking zero plaintext filenames or document content to disk:

```text
[VDRAFT AUDIT] file=drf_ce8748c32d31b29d44bc73c03f0ccf86419f961fbb9efbe0bdb33ee65e0c2e8e.vdraft size=3037B plaintext_leaked=false
```

If Veil closes or crashes unexpectedly before saving, reopening the document displays the **Draft Recovery Banner** and re-verifies live server `Editable` capability before decrypting and restoring the unsaved draft in RAM. Saving or discarding immediately removes the `.vdraft` file from disk.

![Encrypted Draft Recovery Banner displayed above the Markdown Wiki after restart offering Restore Draft and Discard Draft actions on Windows](./images/windows-showcase/15-encrypted-draft-recovery-banner.png)

**What is shown:**
- **Recovery Banner:** *"Unsaved local draft available (saved Dec 21, 9:06 AM)"* with primary **Restore Draft** and secondary **Discard Draft** controls; clicking **Restore Draft** restores unsaved edits live in memory, and clicking **Save** deletes the `.vdraft` file immediately (`Remaining .vdraft files after Save: []`).

---

## 6. Actionable Conflict Resolution & Zero-Knowledge Soft Edit Leases

### 6.1 Actionable Conflict Resolution Bar (`HTTP 409`)

When two collaborators edit the same encrypted document concurrently and a save collides with a newer remote revision (`HTTP 409 Conflict`), Veil preserves the user's unsaved work in RAM, pauses draft autosave, and presents an actionable inline **Conflict Bar**.

![Actionable Conflict Resolution Bar inside the Document Editor offering Save as Copy, Reload Latest, and Overwrite while preserving local edits on Windows](./images/windows-showcase/16-conflict-resolution-bar.png)

**What is shown:**
- **Three explicit recovery paths:** *"This document was changed elsewhere. Your local changes have been preserved."* with **Save as Copy** (creates a timestamped sibling encrypted conflict copy and opens it cleanly), **Reload Latest** (inline confirmation to discard local edits and pull latest ciphertext), and **Overwrite** (explicit confirmation modal with TOTP step-up verification).

### 6.2 Zero-Knowledge Soft Edit Leases & Read-Only Presence Banner

When a collaborator (`usr_129db00144b74638b7e2b3c83eae3f08`) holds an advisory **Soft Edit Lease** keyed strictly by opaque `(workspace_id, resource_id)` — never revealing filenames or titles to the server — other workspace members immediately see a purple presence pill (`Being edited by usr_129db00144b...`) in the Hub and are prompted with the **Edit Lease Check-Out Modal** before opening.

![Soft Edit Lease Check-Out Modal over Workspace Hub on Windows showing purple active-editor presence pill and Open Read-Only, Edit Anyway, Cancel, and Admin Release Lock actions](./images/windows-showcase/17-soft-edit-lease-modal.png)

![AppContainer DOCX editor opened via Open Read-Only on Windows displaying the live collaborator presence banner, Read-Only badge, and VIEW-ONLY forensic watermark](./images/windows-showcase/18-edit-lease-presence-banner.png)

**What is shown:**
- **Edit Lease Check-Out Modal:** Lets collaborators choose **Open Read-Only** (safe review without creating conflicts), **Edit Anyway** (explicit concurrent edit), **Cancel**, or admin-only **Release Lock** (force-releases a stale lease with confirmation + TOTP step-up).
- **Read-Only Presence Banner:** Opening read-only displays *"Being edited by usr_129db00144b74638b7e2b3c83eae3f08 — opened read-only"* above the AppContainer DOCX canvas alongside a `Read-Only` badge and `VIEW-ONLY` forensic diagonal watermark.

---

## 7. ADR-005 Stale-WKEK Enforcement & Guided "Refresh Workspace Keys" Modal

When an account revokes a lost or retired device (signing `DeviceRosterStatement[roster_seq=3]`), `veil-server` transitions affected workspaces to `WKEK_EPOCH_STALE`, blocking new writes until an authorized admin rotates the Workspace Key Encryption Key (WKEK) across 100% of remaining verified active devices.

![Stale-WKEK Workspace Hub attention banner and guided Refresh Workspace Keys modal on Windows showing Post-Quantum Protected posture and strict PQ checkbox](./images/windows-showcase/19-stale-wkek-refresh-keys-modal.png)

**What is shown:**
- **Ambient attention state:** Bottom-left pill shifts cleanly to amber **`Attention`** and a top Workspace Hub banner explains *"A device or team member was recently removed. Refresh workspace encryption keys to resume new uploads and shared edits."*
- **Guided Refresh Workspace Keys Modal:** Displays `All active workspace members`, green **`Post-Quantum Protected`** posture, live TOTP verification status, optional *"Require post-quantum protection for all devices"* toggle, and one-click **Refresh Workspace Keys** (`wk_version: 1 → 2`, wrapping atomically for every verified roster device and restoring the green **`Protected`** pill).

---

## 8. Side-by-Side Split View (`◫`) Inside a Single Protected Window

Clicking **Split View (`◫`)** displays two open document tabs side-by-side inside Veil's single `WDA_MONITOR`-protected Windows HWND with a CSP-safe draggable divider, `ResizeObserver`-synchronized LOK tile canvases (zero horizontal distortion), and fully independent toolbars, zoom levels, DLP controls, and dynamic watermarks — even when pairing a **View-Only DLP** document next to an **Editable AppContainer LOK** document.

![Side-by-side Split View on Windows pairing a View-Only DLP PDF on the left with an Editable AppContainer LOK DOCX document on the right](./images/windows-showcase/20-split-view-side-by-side.png)

**What is shown:**
- **Left pane (`Zero_Knowledge_Brief.pdf`):** `PDF Document`, `Protected · View-Only` DLP lockdown, offline PDF.js canvas, and bottom status `Page 1 of 2 · View only · 100% End-to-end encrypted`.
- **Right pane (`Windows_Security_Review.docx`):** `DOCX`, `Sandboxed`, `Watermark Verified`, full LOK Writer formatting ribbon, crisp 1:1 `ResizeObserver`-matched tile canvas, and bottom status `Page 1 of 4 · 100% End-to-end encrypted`.
- **Single-window security invariant:** Both panes share the single `"main"` Tauri capability boundary (`capabilities/desktop-core.json`) and single `WDA_MONITOR` display-capture lock while keeping independent per-tab session teardown epochs and ref-counted DLP/PDF isolation.

---

## 9. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 9.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted compliance brief with dynamic watermark on Windows](./images/windows-showcase/21-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** `PDF Document` and `Protected · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), page navigation (`1 / 2`), bottom status `Page 1 of 2 · View only · 100% End-to-end encrypted`, and server-verified diagonal watermark drawn directly over the rendered PDF canvas (`51,259 B`).

### 9.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying Windows zero-knowledge and ADR-005 security pipeline diagram with dynamic watermark](./images/windows-showcase/22-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/Windows_Zero_Knowledge_Pipeline.png` (`98,611 B`, `1280×720`) routes through the `WebGL2 / Canvas Image Pipeline` under identical `Protected · View-Only` DLP enforcement, bottom status `1280×720 · View only · 100% End-to-end encrypted`, and tamper-resistant dynamic watermarking.

---

## 10. Calm Lock Screen & Deterministic `PurgeRegistry` Memory Zeroization

Clicking **Lock** (or signing out, idle timeout, closing the window, or exiting the app) immediately exits Focus Mode and Split View, closes all open document tabs, tears down all WebView2 viewports/canvases, stops live workspace sync watchers, terminates every active AppContainer `veil-lok-worker.exe`, and runs Rust `PurgeRegistry::on_file_close()` across every active document session, unlocked vault keypair, and `VirtualLock`-pinned `SecretBuffer`.

![Veil Desktop calm Lock Screen on Windows confirming all decrypted documents have been cleared from memory](./images/windows-showcase/23-lock-screen-memory-purge.png)

**What is shown:**
- **Calm Lock Screen (`Welcome back — Unlock Veil`):** Confirms *"Veil is locked and decrypted documents have been cleared from memory."* alongside the quiet `Veil locked` toast and active green `Protected` shield pill.
- **Frictionless re-entry:** Remembers only the account email (`elena.vance@veil-demo.local`), auto-focuses the empty password field for **Continue to Unlock**, and provides **Switch account** to sign in as another user.

---

## 11. Windows OS Display-Capture Protection, AppContainer, Windows Sandbox & VBS Enclave Verification

Beyond the WebView2 UI, Veil enforces native Windows OS-level security boundaries via `crates/veil-sandbox` (see [docs/sandbox/windows-sandbox-and-vbs.md](./sandbox/windows-sandbox-and-vbs.md) and [docs/libreofficekit-setup.md](./libreofficekit-setup.md) for the full specifications):

1. **OS Display-Capture Protection (`SetWindowDisplayAffinity` / `WDA_MONITOR`):**
   Launching `veil-desktop.exe` natively on Windows applies Tauri's frame-0 `.content_protected(true)` and `veil-sandbox::display_capture::windows`'s `SetWindowDisplayAffinity(WDA_MONITOR)` (`0x1`, or `WDA_EXCLUDEFROMCAPTURE` via `VEIL_DISPLAY_CAPTURE_MODE=exclude_from_capture`) with `GetWindowDisplayAffinity` readback verification on window creation, focus, move, resize, and scale-factor changes (`SCREEN PROTECTION: Active (1/1 window protected)`):

   ```text
   PID=23184 HWND=434244952 DisplayAffinity=0x1 (WDA_MONITOR)
   ```

   If `GetWindowDisplayAffinity` readback ever drifts or fails, `DisplayProtectionManager` immediately fails closed, exits full-screen, and purges all active document sessions.

2. **Zero-Capability Windows `AppContainer`, Isolated Desktop, Ephemeral `.wsb` Sandbox & VBS Enclave Integration Verification:**
   Running Veil's Windows sandbox integration suite locally verifies live zero-capability `AppContainer` profile isolation (`TokenIsAppContainer = 1`, `TokenCapabilities = 0`, per-session hidden Win32 desktop, per-session scratch DACLs, 64-bit process mitigations, Job Object clipboard/UI denial), hardened `.wsb` manifest validation, and VBS enclave X25519 envelope unwrap/purge flows:

   ```text
   $ cargo test -p veil-sandbox --test windows_sandbox_integration
   running 30 tests
   test windows_live_tests::appcontainer_child_probe ... ok
   test windows_live_tests::appcontainer_desktop_and_scratch_child_probe ... ok
   test windows_live_tests::windows_appcontainer_scratch_dacl_is_protected_and_excludes_broad_principals ... ok
   test windows_live_tests::windows_appcontainer_isolated_desktop_and_per_session_scratch_isolation_test ... ok
   test windows_live_tests::windows_appcontainer_live_denial_integration_test ... ok
   test windows_live_tests::windows_live_vbs_and_wsb_probes_execute_cleanly ... ok
   ...
   test result: ok. 28 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out
   ```

   *(The 2 ignored hardware-gated tests require a VBS/VSM-enabled host with a signed VBS enclave DLL and the optional `Containers-DisposableClientVM` Windows Sandbox feature enabled.)*

3. **Real Windows `LibreOfficeKit` Integration Verification (`.docx`, `.xlsx`, `.pptx` & `AppContainer`):**
   Running `real_lok_integration` locally against 64-bit LibreOffice (`C:\Program Files\LibreOffice\program`) verifies end-to-end `.docx`, `.xlsx` (including formula evaluation `=SUM(A1:A2)` -> `30`), `.pptx` multi-slide previews, fail-closed UNO command guards, zero disk leakage, and live `AppContainer` execution:

   ```text
   $ $env:VEIL_LOK_PROGRAM_PATH="C:\Program Files\LibreOffice\program"; $env:VEIL_LOK_REQUIRE_REAL="1"; cargo test -p veil-lok-worker --test real_lok_integration
   running 2 tests
   test real_lok_worker_executes_inside_windows_appcontainer_with_isolated_desktop ... ok
   test real_lok_end_to_end_docx_xlsx_pptx_uno_guard_and_zero_disk_leakage ... ok

   test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
   ```

4. **External Signed Audit Checkpoint Verification (ADR-005 §3.5.4):**
   Administrators can pin and verify the server's signed tamper-evident audit hash-chain checkpoints offline using `veil-cli admin audit-checkpoint pin` and `veil-cli admin audit-checkpoint verify`:

   ```text
   Audit checkpoint pinned: server=http://127.0.0.1:8443 signer_key_id=audit-ckpt-v1 head_seq=276 checkpoint_id=56 checkpoints_verified=56 entries_verified=276 pin_updated=true
   Audit checkpoint verified: server=http://127.0.0.1:8443 signer_key_id=audit-ckpt-v1 head_seq=276 checkpoint_id=56 checkpoints_verified=1 entries_verified=0 pin_updated=false
   ```

5. **Windows Memory Pinning (`VirtualLock`):**
   `crates/veil-crypto/src/memory.rs` pins cryptographic key material (`LockedBuffer` / `SecretBuffer`) in physical RAM via Win32 `VirtualLock` (expanding the process working-set quota as needed) so active WKEKs, DEKs, and Hybrid `X25519 + ML-KEM-768` private keys are kept out of the Windows pagefile (`pagefile.sys`) and deterministically zeroized on close/drop.

---

## 12. Reproducing Locally on Windows

```powershell
# 1. Start isolated Docker PostgreSQL (127.0.0.1:15432) and Nextcloud (127.0.0.1:8088)
make dev-up

# 2. Start the Veil Orchestration Server (127.0.0.1:8443)
make server-run

# 3. Build the desktop UI bundle, veil-lok-worker.exe, and launch Veil natively on Windows
#    (Ensure 64-bit LibreOffice is installed at C:\Program Files\LibreOffice\program;
#     see docs/libreofficekit-setup.md. To use the local sync folder directly without WebDAV,
#     set VEIL_STORAGE_BACKEND=nextcloud-local and VEIL_SYNC_ROOT=.dev-data\nextcloud-sync.)
make desktop-run

# 4. Run the Windows AppContainer, .wsb, and VBS enclave integration suite
cargo test -p veil-sandbox --test windows_sandbox_integration

# 5. Run the real Windows LibreOfficeKit (.docx, .xlsx, .pptx, AppContainer) suite
$env:VEIL_LOK_PROGRAM_PATH = "C:\Program Files\LibreOffice\program"
$env:VEIL_LOK_REQUIRE_REAL = "1"
cargo test -p veil-lok-worker --test real_lok_integration
```
