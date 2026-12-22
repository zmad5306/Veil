# Veil on Linux — Feature Showcase

This walkthrough showcases Veil's complete desktop workspace and end-to-end zero-knowledge document workflow running live on **Linux (`Fedora Linux 45 Workstation Edition`, `x86_64`, Kernel `7.2.11`)** against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated containerized PostgreSQL 16 (`127.0.0.1:15432`).
- **Blind Storage (`Nextcloud` / local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Hardened Desktop Client (`veil-desktop`)** built with Tauri v2 + native WebKitGTK (`2.54.1`), strict Content Security Policy (CSP), minimalist geometric faceted **V** branding, a 3-step **Sign-In Wizard** & calm **Lock Screen**, a light-first **Workspace Hub** with nested folder CRUD, interactive **Move Modal**, native file upload, blank Office document creation, and zero-knowledge per-document **Share Modal**, **ADR-005 Active-Adversary Hardening** (Keystore v3 with `X25519 + ML-KEM-768` + per-request `Ed25519` DPoP, signed `DeviceRosterStatement` out-of-band SAS pairing approval & revocation, signed `WorkspaceAuthorityStatement` & `WkekEpochCommitment`, mandatory stale-WKEK **Refresh Workspace Keys** modal, blob freshness pins & signed external audit checkpoints), **Post-Quantum Encrypted Drafts (`SealedDraft`, `.vdraft`)** with quiet 10s autosave and crash recovery, **Actionable Conflict Resolution (`HTTP 409`)**, **Zero-Knowledge Soft Edit Leases & Presence Banners**, **Just-in-Time (JIT) TOTP** step-up verification, a **single-window tabbed multi-document workspace** with responsive **Split View (`◫`)** and **Full-Screen Focus Mode (`⤢`)**, Linux namespace & `seccomp-bpf` isolated LibreOfficeKit (`veil-lok-worker`) WYSIWYG tile-canvas editing, the Collectives Markdown Wiki, view-only DLP canvas rendering, tamper-resistant dynamic watermarks, and `mlock` + `MADV_DONTDUMP` swap-pinned Rust memory (`SecretBuffer` + `PurgeRegistry`).

> [!NOTE]
> **How these Linux screenshots were captured:** Unlike Windows (`SetWindowDisplayAffinity(WDA_MONITOR)`) and macOS (`NSWindowSharingNone`), Linux Wayland compositors and X11 servers do not expose a universal kernel-enforced window capture-masking API, so `veil-sandbox::display_capture` honestly reports `UnsupportedOnPlatform` underneath `DisplayProtectionEnforcement::PlatformAdaptive` (while still supporting `VEIL_DISPLAY_CAPTURE_ENFORCEMENT=strict` for fail-closed deployments). All 23 UI screenshots below (`1280×840`) were captured directly from the live native Linux `veil-desktop` WebKitGTK process wired to the real Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `LokBridgeManager` + `veil-lok-worker`, `MarkdownWikiController`, `ViewerState`, `WatermarkState`, `DraftAutosaveManager`, `EditLeaseManager`) and live `veil-server`.

---

## Feature Summary

| Capability | Implementation on Linux |
| :--- | :--- |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in `mlock` + `MADV_DONTDUMP` Rust memory (`#![forbid(unsafe_code)]` in `veil-desktop`); strict CSP (`default-src 'none'; script-src 'self'`), zero inline styles or `localStorage`, incognito WebKitGTK profile, navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **3-Step Sign-In Wizard & Lock Screen** | Step-by-step authentication (*Sign in* → *6-digit Two-Factor Verification* → *Unlock Vault once per session*) replaces all persistent credential inputs across the workspace; locking Veil scrubs RAM and transitions cleanly to *Welcome back — Unlock Veil*. |
| **ADR-005 Keystore v3, DPoP & Signed Device Rosters** | Keystore v3 packs classical `X25519` + NIST FIPS 203 `ML-KEM-768` (`x25519-mlkem768`) and an `Ed25519` per-request DPoP signing key inside a 128-byte page-locked secret region, paired with Linux kernel isolation attestation (`LinuxKernelHardened`), out-of-band 32-character SAS device pairing approval (`DeviceRosterStatement`), signed `WorkspaceAuthorityStatement` / `WkekEpochCommitment` chains, blob freshness pins, and signed external Audit Checkpoints (`veil-cli admin audit-checkpoint verify`). |
| **Stale-WKEK Detection & Guided Key Refresh** | Revoking a device holding an active wrapped WKEK immediately flags affected workspaces as stale (`WKEK_EPOCH_STALE`), shifts the ambient status pill to amber `Attention`, surfaces a Hub attention banner, and guides admins through the **Refresh Workspace Keys** modal (`POST /v1/keys/rotate`) with atomic 100% signed-roster coverage and optional strict post-quantum enforcement. |
| **Workspace Hub, Nested Folders, Upload & Blank Office** | Light-first productivity shell with geometric faceted **V** emblem, multi-workspace switcher, *My Files* / *Recent* / *Wiki* / *Shared with me* views, `Ctrl+K` recursive search, List/Grid toggle, collapsible **Details** drawer, nested folder creation/rename/delete, interactive **Move Modal**, native OS file upload (client-side AEAD encrypted before upload), and `+ New` blank `.docx`/`.xlsx`/`.pptx`/Wiki Page creation. |
| **Zero-Knowledge Document Share Modal** | Per-document sharing for `--restricted` resources wraps the document DEK client-side strictly for verified signed-roster recipient devices (`x25519-mlkem768`), lists direct grants alongside collapsible inherited workspace members, supports live access revocation, and fails closed on team-pool resources. |
| **Sandboxed LibreOfficeKit Editor & JIT TOTP** | Out-of-process `veil-lok-worker` dynamically loads `/usr/lib64/libreoffice/program/libsofficeapp.so` inside Linux namespaces (`CLONE_NEWUSER`, `CLONE_NEWNS` + `pivot_root`, `CLONE_NEWPID`, empty `CLONE_NEWNET`, `seccomp-bpf`), streams `.docx`, `.xlsx`, and `.pptx` RGBA tiles strictly in RAM over anonymous IPC, and prompts a focused *"Verify it’s you"* JIT 6-digit TOTP modal on elevated actions (*Save & Rotate Key*, *Share*, *Refresh Keys*). |
| **Collectives Markdown Wiki** | Encrypted in-memory Markdown knowledge base supporting YAML frontmatter, callouts, tables, fenced code blocks, `[[wikilinks]]`, sidebar page hierarchy, Read/Split/Edit modes, internal constrained scrolling under `overflow: clip` watermark protection, and live key rotation. |
| **Encrypted Drafts & Crash Recovery (`SealedDraft`)** | Quiet 10-second debounced autosave seals unsaved edits into handle-anchored post-quantum `SealedDraft` files (`drf_<hmac>.vdraft`, mode `0600`, zero plaintext filenames or content on disk), detects recoverable drafts after crash/restart, verifies live server `Editable` permission before restoring, and deletes drafts immediately on save/discard/logout. |
| **Actionable Conflict Resolution & Soft Edit Leases** | Concurrent saves surface an inline **Conflict Bar** (*Save as Copy*, *Reload Latest*, TOTP-confirmed *Overwrite*) preserving local edits without data loss; zero-knowledge **Soft Edit Leases** show collaborator presence pills in the Hub, prompt an **Edit Lease Check-Out Modal** (*Open Read-Only*, *Edit Anyway*, Admin *Release Lock*), and display a live read-only presence banner without leaking document titles to the server. |
| **Tabbed Workspace, Split View & View-Only DLP** | Single-window tabbed shell with responsive **Split View (`◫`)** (`ResizeObserver`-synced LOK canvases and compact split headers), **Full-Screen Focus Mode (`⤢`)**, raw-binary `ArrayBuffer` PDF.js & WebGL2/Canvas View-Only DLP rendering (zero Base64, zero `blob:` URLs, zero disk writes), tamper-resistant dynamic diagonal watermarks, Linux kernel isolation, and deterministic `PurgeRegistry` memory scrubbing verified with Valgrind `memcheck` and `/proc/self/mem` sentinel scanning. |

---

## 1. Step-by-Step Sign-In Wizard (Password, Mandatory TOTP MFA & Session Vault Unlock)

Launching Veil on Linux opens the hardened Tauri v2 + WebKitGTK shell with strict CSP enforcement, incognito browser storage, zero ambient network calls from WebView JavaScript, and a calm, centered **Sign-In Wizard** branded with Veil's geometric faceted **V** emblem.

### 1.1 Step 1 — Account Sign-In & Connection Settings

![Veil Desktop Sign-In Wizard Step 1 with expandable Connection settings disclosure on Linux](./images/linux-showcase/01-signin-wizard-and-connection.png)

**What is shown:**
- **Minimalist Sign-In card:** Email and password inputs clear synchronously in the DOM before IPC dispatch so credentials never linger in WebKitGTK memory.
- **Expandable `Connection settings` disclosure:** Keeps endpoint details cleanly tucked away until inspected, confirming the connected Orchestration Server (`127.0.0.1:8443`) and blind storage readiness (`Nextcloud (Local Folder) — Connected`).
- **Quiet ambient posture:** Bottom **`Protected`** pill opens **Security & Settings** on demand without cluttering the sign-in flow.

### 1.2 Step 2 of 3 — Mandatory RFC 6238 Two-Factor Verification

After verifying the account password against `veil-server`, accounts with TOTP MFA enrolled advance directly to **Step 2 of 3**. Workspace discovery, encrypted manifest decryption, and document access stay fail-closed until a fresh 6-digit RFC 6238 authenticator code is verified (with server-side per-timestep replay protection).

![Veil Desktop Sign-In Wizard Step 2 of 3 showing 6-digit TOTP authenticator verification boxes on Linux](./images/linux-showcase/02-totp-mfa-challenge.png)

**What is shown:**
- **6 individual digit inputs:** Supports direct typing, paste, Backspace navigation, and automatic single-flight submission on the 6th digit, alongside **Verify & Continue** and **Sign Out**.

### 1.3 Step 3 of 3 — Unlock Vault (Once Per Session)

Once TOTP MFA succeeds, Veil prompts once to decrypt the local Argon2id-protected **Keystore v3** (`X25519 + ML-KEM-768` + `Ed25519` DPoP signing key, device `fedora-workstation-x64`) into swap-pinned Rust RAM (`mlock` + `MADV_DONTDUMP`). Once unlocked, the vault prompt disappears completely — no persistent passphrase boxes exist anywhere on the unlocked workspace.

![Veil Desktop Sign-In Wizard Step 3 of 3 Unlock Vault prompt on Linux](./images/linux-showcase/03-unlock-vault-session.png)

**What is shown:**
- **RAM-only session vault unlock:** Clear explanation (*"Enter your vault passphrase once for this session. You won't be asked again until Veil locks."*) with optional **Device options** tucked inside a collapsed disclosure.

---

## 2. Workspace Hub, Details Inspector & Ambient Security Settings

Unlocking the vault opens the light-first **Workspace Hub** inside Veil's single-window tabbed shell (pinned **`Files`** tab). Client-side manifest decryption builds the virtual folder/file hierarchy strictly inside Rust while blind storage observes only opaque `ws_*` / `blob_*` files.

### 2.1 Workspace Hub & Collapsible Details Inspector Drawer

![Veil Workspace Hub on Linux showing geometric V branding, left navigation rail, fixed-layout file table with clean truncation, access badges, and open Details Inspector drawer](./images/linux-showcase/04-workspace-hub-and-details.png)

**What is shown:**
- **Left Navigation Rail:** Geometric faceted **V** + **Veil** wordmark, multi-workspace switcher (`Platform Security Vault` [AES-256-GCM] and `Incident Response Playbooks` [ChaCha20-Poly1305]), navigation links (*My Files*, *Recent*, *Wiki*, *Shared with me*), and a quiet bottom-pinned **`Protected`** pill + **Lock** button.
- **Top Command Bar:** Interactive folder breadcrumbs, centered search (`Search files and wiki...` with Linux `Ctrl+K` shortcut), prominent blue **`+ New`** menu (*Folder*, *Document*, *Spreadsheet*, *Presentation*, *Wiki Page*), **`Upload`**, `Reload`, `Close Workspace`, List/Grid view toggle, and Info drawer toggle.
- **Fixed-layout color-coded file table:** Amber nested folders (`Board`, `Compliance`, `Engineering`, `Finance`, `Wiki`), teal image (`Linux_Zero_Knowledge_Pipeline.png`), blue `.docx` (`Q4_Board_Memo.docx` created via `+ New`), slate `.txt` files, and red PDF (`Zero_Knowledge_Brief.pdf`) with clean ellipsis truncation and zero overlap against the Details drawer.
- **Collapsible Details Inspector Drawer:** Displays selected file metadata (`Zero_Knowledge_Brief.pdf`, `61.9 KB`, `Workspace rev. 14`, `Platform Security Vault · maya.lin@veil-demo.local`, `/Zero_Knowledge_Brief.pdf`, `Synced`) with green `End-to-end encrypted` badge, **Open File**, and **Share…**.

Meanwhile, inspecting the blind-storage sync directory on Linux (`.dev-data/nextcloud-sync/Veil/`) confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk, and scanning all 17 opaque blobs for filenames, workspace names, emails, plaintext sentinels, or OOXML/PDF/PNG magic headers returns **0 matches**:

```text
Veil/ws_3d76c246-b617-4229-ad2f-17ac4292b3a0/blob_73f93a6d-1e72-471d-8a0a-90f32c4ccd43      763 B
Veil/ws_3d76c246-b617-4229-ad2f-17ac4292b3a0/blob_b5f7a2fc-cf45-4b51-80ad-d38e3f836e43      566 B
Veil/ws_3d76c246-b617-4229-ad2f-17ac4292b3a0/blob_ff0b2a6f-82b2-40d9-88e3-8904c96ad457      536 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_024db378-330e-41fe-8354-11e197f85935     8355 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_08ac320a-9bbc-47f4-b89c-b0aeef4602cc     9646 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_18b90caf-61de-436d-a77e-4145555c115e      463 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_194f533c-43f2-4537-afff-0016054901b8    98978 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_2a45df4c-5d0c-484d-b268-12719961b720      879 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_2d42dcf9-d385-4e85-b6bd-dda54a1e0df4     8294 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_2df9b81a-04fb-49d1-b3c4-536eddb6591e     2614 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_423277b6-61a8-44ee-80c8-9e0489219f19     1273 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_7184775e-5994-4bba-84d6-5c3076ee960b    63342 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_7d2d8e08-fd10-4f19-9558-f1ba8a365978      753 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_7efe256a-c75a-4c81-92ae-6c52aacb45a1      536 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_83a76420-108f-44ae-9fbf-5e36ea30f51e     1584 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_d1685ab5-acbf-4be6-b2ff-286735055fdd      815 B
Veil/ws_8b2e6dcd-bd10-427b-bd2e-c9e36cddf5c0/blob_e2907fd2-5f36-4a13-aee3-7ae293cc0fab      630 B
Audited 17 opaque ciphertext files in blind storage: 0 plaintext/magic-byte matches.
```

### 2.2 Ambient Security & Settings Modal

All security telemetry cards are consolidated into a tabbed **Security & Settings** modal opened on demand via the bottom-left **`Protected`** pill (or the ambient shield icon inside any document tab).

![Ambient Security and Settings modal on Linux displaying Post-Quantum Protected status, linux_namespaces isolation, and LibreOfficeKit readiness](./images/linux-showcase/05-ambient-security-settings-modal.png)

**What is shown:**
- **Four focused tabs:** *Security & Encryption*, *Devices*, *Storage*, and *Appearance* (Light/Dark theme toggle with zero `localStorage`).
- **Live Linux security posture:** Green **`Post-Quantum Protected`** (`Hybrid quantum-resistant encryption active`), `End-to-end encrypted (aes-256-gcm, chacha20-poly1305)`, `Active (1/1 window protected)`, `Active (linux_namespaces)`, `Full Editor Ready`, on-demand **Verify Screen Protection** (confirmed via `Screen protection verified` toast), live **Session** timer with **Extend Session**, and **Two-Factor Verification** status.

### 2.3 Signed Device Roster & Out-of-Band SAS Pairing Approval (ADR-005)

Under **Security & Settings → Devices**, Veil displays the user's cryptographically verified `DeviceRosterStatement` chain. Newly enrolled devices (`veil-cli device pair-init`) remain `Pending approval` until an existing trusted device verifies their out-of-band 32-character Short Authentication String (SAS) and signs the next monotonic `DeviceRosterStatement` with the account's root signing key (`RSK_u`).

![Security and Settings Devices tab on Linux showing active verified Post-Quantum workstation and a second ThinkPad device pending out-of-band pairing approval](./images/linux-showcase/06-devices-signed-roster-and-pairing.png)

![Inline SAS verification code entry approving a new ThinkPad X1 Carbon device into the signed ADR-005 device roster](./images/linux-showcase/07-device-pairing-sas-approval.png)

**What is shown:**
- **Kernel-hardened active workstation:** `Fedora Workstation (Primary)` displays `Post-Quantum Protected`, `Verified`, `This Device`, and `Active`, alongside verified Linux kernel isolation posture (`LinuxKernelHardened`).
- **Pending pairing approval with inline SAS:** Expanding **Approve** reveals the 32-character out-of-band verification code input (`ICM7-REQC-ATIP-U3LO-4QZH-UZBY-TGAB-YKVK`) cleanly inside the single-scroll modal body before prompting for the Root Passphrase to sign `DeviceRosterStatement[roster_seq=2]` and authorize workspace key wrapping strictly for the approved device's PQ public key.

---

## 3. Nested Folders, Move Modal, Native Upload & Zero-Knowledge Sharing

### 3.1 Nested Folders CRUD & Interactive Move Modal

Users can create nested folder hierarchies (e.g., `/Compliance/Q4 Audits`), upload local files natively (encrypted client-side into opaque blobs before touching storage), create blank `.docx`/`.xlsx`/`.pptx`/Wiki pages directly from `+ New`, rename or delete folders/files with confirmation guards, and reorganize files using the interactive **Move Modal**.

![Interactive Move Modal showing nested folder hierarchy Compliance / Q4 Audits inside Platform Security Vault on Linux](./images/linux-showcase/08-nested-folders-move-modal.png)

**What is shown:**
- **Encrypted manifest tree navigation:** Moving `Q4_Audit_Summary.txt` from root into `Compliance → Q4 Audits` updates only the AEAD-encrypted workspace manifest — blind storage never sees folder names, filenames, or hierarchy moves.

### 3.2 Zero-Knowledge Per-Document Share Modal

Opening **Share…** on a restricted document (`/Board/Board_Audit_Restricted.txt`) lets workspace owners/admins grant or revoke direct access while strictly preserving zero-knowledge wrapping invariants.

![Zero-Knowledge Share Modal for Board_Audit_Restricted.txt showing direct per-user Can view grant with Remove button, collapsible inherited workspace members, and clean footer padding on Linux](./images/linux-showcase/09-zero-knowledge-share-modal.png)

**What is shown:**
- **Client-side PQ DEK wrapping:** Adding external auditor `usr_fbfb6d80baee43ae8b2d29aa54a1738c` (`Can view`) verifies the recipient's signed device roster against `IdentityPinStore`, unwraps the DEK into `mlock`-pinned Rust RAM, wraps a fresh `x25519-mlkem768` envelope per active recipient device, immediately zeroes the DEK, and lists the recipient under **People with direct access** with one-click **Remove** revocation alongside collapsible **Workspace members (inherited) (2)**.

---

## 4. Single-Window Tabbed Multi-Document Workspace, Sandboxed LOK Editor & JIT TOTP

Opening any editable Office document verifies the server's pinned Ed25519 capability claim, decrypts the AEAD payload strictly into `mlock`-pinned Rust RAM, and creates a color-coded tab in the top tab strip beside the pinned **`Files`** tab. Each Office tab runs inside its own isolated `LokBridgeManager` session backed by an out-of-process `veil-lok-worker` executing inside Linux namespaces (`CLONE_NEWUSER`, `CLONE_NEWNS` + `pivot_root`, `CLONE_NEWPID`, empty `CLONE_NEWNET`, `seccomp-bpf`) dynamically loading `/usr/lib64/libreoffice/program/libsofficeapp.so`.

### 4.1 `.docx` Sandboxed Writer Canvas & Dynamic Watermark Overlay

![Tabbed sandboxed LibreOfficeKit DOCX editor with formatting ribbon, WYSIWYG canvas, and dynamic watermark overlay on Linux](./images/linux-showcase/10-tabbed-lok-docx-watermark.png)

**What is shown:**
- **Tabbed distraction-free shell:** Top tab bar (`Files` | `Linux_Security_Review…`), clean document header (`Saved`, search, shield, **`Share`**, `100%`, Split View `◫`, Focus Mode `⤢`), and bottom status bar (`Page 1 of 3 · 100% End-to-end encrypted`).
- **Linux namespace-isolated LOK Writer canvas & ribbon:** `DOCX`, green `Sandboxed`, purple `Watermark Verified`, `Save`, `Save & Rotate Key`, formatting controls (`Liberation Sans`, `11`, styling, alignment, lists, table insert, zoom, `Fit Width`), and crisp WYSIWYG RGBA tile rendering of `/Engineering/Linux_Security_Review.docx`.
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`maya.lin@veil-demo.local`, user ID, client IP `127.0.0.1`, `EDITABLE` mode, and live UTC timestamp) guarded by a fail-closed `MutationObserver`.

### 4.2 `.xlsx` Multi-Sheet Calc Editor & Atomic Save with DEK Key Rotation

![Tabbed sandboxed LibreOfficeKit XLSX spreadsheet editor after atomic save and DEK key rotation on Linux](./images/linux-showcase/11-tabbed-lok-xlsx-key-rotation.png)

**What is shown:**
- **Concurrent multi-document sandboxed tabs:** `Q4_Security_Budget.xlsx` opens in a second tab beside `Linux_Security_Review.docx` without disturbing the sibling document's worker or memory state.
- **Multi-sheet Calc rendering & DEK rotation (`Save & Rotate Key`):** Formula bar (`A1 fx Initiative`), styled navy column headers across `Security_Budget` and `Platform_Matrix` (`2 sheets`), live evaluated `=SUM(...)` totals (`345,000` / `321,700` / `On Track`), and atomic RAM-only re-encryption under a fresh `AES-256-GCM` DEK (`Saved & key rotated (v3)` + green `Verified for 5 minutes` and `Saved & key rotated` toasts) with prior envelopes revoked via `POST /v1/keys/rotate`.

### 4.3 Just-in-Time (JIT) TOTP Step-Up Verification Modal

Elevated security actions (such as rotating keys, sharing a document, or refreshing workspace keys when the 5-minute elevated window has elapsed) open a focused **"Verify it’s you"** modal over a dimmed/blurred backdrop, auto-submit on the 6th digit, and resume the pending action immediately.

![Just-in-Time TOTP step-up verification modal floating over the dimmed active spreadsheet canvas on Linux](./images/linux-showcase/12-jit-totp-step-up-modal.png)

**What is shown:**
- **Focused JIT step-up dialog:** Explains the exact pending action (*"Enter the 6-digit code from your authenticator app to save and rotate the encryption key for ‘Q4_Security_Budget.xlsx’."*), renders 6 individual digit boxes with auto-focus on Digit 1, confirms *"Applies for 5 minutes across elevated actions."*, and never exposes a passphrase box.

### 4.4 `.pptx` Multi-Slide Presentation Editor

![Tabbed sandboxed LibreOfficeKit PPTX slide deck editor with slide thumbnails, 75% scaling, and dynamic watermark overlay on Linux](./images/linux-showcase/13-tabbed-lok-pptx-slides.png)

**What is shown:**
- Opening `/Board/Architecture_Review.pptx` streams the presentation into a third concurrent namespace-isolated `veil-lok-worker` with interactive slide thumbnails (`1. Slide 1`, `2. Slide 2`, `3. Slide 3`), slide controls (`+ New Slide`, `Duplicate Slide`, `Delete Slide`, `Insert Text Box`), `75%` full-slide scaling, `Slide 1 of 3 · 75% End-to-end encrypted` status bar, and continuous dynamic watermark protection.

---

## 5. Collectives Markdown Wiki & Post-Quantum Encrypted Drafts (`SealedDraft`)

### 5.1 Collectives Markdown Wiki (Encrypted In-Memory Knowledge Base)

Markdown files (`.md` / `.markdown`) open in their own tab inside Veil's **Collectives Markdown Wiki** with zero external network fetches and zero temporary disk writes.

![Collectives Markdown Wiki open in Split mode inside a workspace tab on Linux showing page hierarchy, frontmatter tags, callouts, TOC, and dynamic watermark](./images/linux-showcase/14-markdown-wiki-collectives.png)

**What is shown:**
- **Workspace wiki navigation:** Sidebar displays the decrypted page hierarchy (`Linux-Sandbox`, `Platform Security Wiki`, `Post-Quantum-KEM`) with `+ New Page`, `+ New Subpage`, breadcrumb trail (`Platform Security Vault / Wiki / Platform Security Wiki`), YAML frontmatter tags (`#linux #architecture #adr-005 #zero-knowledge`), and an auto-generated **ON THIS PAGE** table of contents.
- **Live Split editing & rich rendering:** Simultaneous Markdown editor toolbar (`H1`–`H3`, formatting, code blocks, checklists, callouts, tables, links) and rendered preview with GitHub-style `Important` callouts, resolved `[[wikilinks]]`, internal scroll-safe watermark protection (`overflow: clip`), atomic **Save**, and **Save & Rotate Key**.

### 5.2 Encrypted Draft Autosave & Crash Recovery Banner

While editing any document, Veil's `DraftAutosaveManager` quietly seals unsaved changes after a 10-second debounce into an opaque, owner-only (`0600`) post-quantum `SealedDraft` file (`drf_<hmac>.vdraft`) bound to the unlocked device keypair handle — leaking zero plaintext filenames or document content to disk:

```text
[VDRAFT AUDIT] file=drf_17c630f13aab332dc01f31a1266c48b31f1a4914ba049322c16bdf92188017d7.vdraft mode=0600 size=3004B plaintext_leaked=false
```

If Veil closes or crashes unexpectedly before saving, reopening the document displays the **Draft Recovery Banner** and re-verifies live server `Editable` capability before decrypting and restoring the unsaved draft in RAM. Saving or discarding immediately removes the `.vdraft` file from disk.

![Encrypted Draft Recovery Banner displayed above the Markdown Wiki after restart offering Restore Draft and Discard Draft actions on Linux](./images/linux-showcase/15-encrypted-draft-recovery-banner.png)

**What is shown:**
- **Recovery Banner:** *"Unsaved local draft available (saved Dec 21, 6:44 PM)"* with primary **Restore Draft** and secondary **Discard Draft** controls; clicking **Restore Draft** restores unsaved edits live in memory, and clicking **Save** deletes the `.vdraft` file immediately (`Remaining .vdraft files after Save: []`).

---

## 6. Actionable Conflict Resolution & Zero-Knowledge Soft Edit Leases

### 6.1 Actionable Conflict Resolution Bar (`HTTP 409`)

When two collaborators edit the same encrypted document concurrently and a save collides with a newer remote revision (`HTTP 409 Conflict`), Veil preserves the user's unsaved work in RAM, pauses draft autosave, and presents an actionable inline **Conflict Bar**.

![Actionable Conflict Resolution Bar inside the Document Editor offering Save as Copy, Reload Latest, and Overwrite while preserving local edits on Linux](./images/linux-showcase/16-conflict-resolution-bar.png)

**What is shown:**
- **Three explicit recovery paths:** *"This document was changed elsewhere. Your local changes have been preserved."* with **Save as Copy** (creates a timestamped sibling encrypted conflict copy `Release_Checklist (Conflict Copy 2026-12-21 23-46).txt` and opens it cleanly), **Reload Latest** (inline confirmation to discard local edits and pull latest ciphertext), and **Overwrite** (explicit confirmation modal with TOTP step-up verification).

### 6.2 Zero-Knowledge Soft Edit Leases & Read-Only Presence Banner

When a collaborator (`usr_d6509da54bdf4d87870e1445d5f3b217`) holds an advisory **Soft Edit Lease** keyed strictly by opaque `(workspace_id, resource_id)` — never revealing filenames or titles to the server — other workspace members immediately see a purple presence pill (`Being edited by usr_d6509da54b…`) in the Hub and Details Inspector, and are prompted with the **Edit Lease Check-Out Modal** before opening.

![Soft Edit Lease Check-Out Modal over Workspace Hub on Linux showing purple active-editor presence pill and Open Read-Only, Edit Anyway, Cancel, and Admin Release Lock actions](./images/linux-showcase/17-soft-edit-lease-modal.png)

![Sandboxed DOCX editor opened via Open Read-Only on Linux displaying the live collaborator presence banner, Read-Only badge, and VIEW-ONLY forensic watermark](./images/linux-showcase/18-edit-lease-presence-banner.png)

**What is shown:**
- **Edit Lease Check-Out Modal:** Lets collaborators choose **Open Read-Only** (safe review without creating conflicts), **Edit Anyway** (explicit concurrent edit), **Cancel**, or admin-only **Release Lock** (force-releases a stale lease with confirmation + TOTP step-up).
- **Read-Only Presence Banner:** Opening read-only displays *"Being edited by usr_d6509da54bdf4d87870e1445d5f3b217 — opened read-only"* above the sandboxed DOCX canvas alongside a `Read-Only` badge and `VIEW-ONLY` forensic diagonal watermark.

---

## 7. ADR-005 Stale-WKEK Enforcement & Guided "Refresh Workspace Keys" Modal

When an account revokes a lost or retired device that holds an active wrapped workspace key (signing the next `DeviceRosterStatement`), `veil-server` transitions affected workspaces to `WKEK_EPOCH_STALE`, blocking new writes until an authorized admin rotates the Workspace Key Encryption Key (WKEK) across 100% of remaining verified active devices.

![Stale-WKEK Workspace Hub attention banner and guided Refresh Workspace Keys modal on Linux showing Post-Quantum Protected posture and strict PQ checkbox](./images/linux-showcase/19-stale-wkek-refresh-keys-modal.png)

**What is shown:**
- **Ambient attention state:** Bottom-left pill shifts cleanly to amber **`Attention`** and a top Workspace Hub banner explains *"A device or team member was recently removed. Refresh workspace encryption keys to resume new uploads and shared edits."*
- **Guided Refresh Workspace Keys Modal:** Displays `All active workspace members`, green **`Post-Quantum Protected`** posture, live TOTP verification status, optional *"Require post-quantum protection for all devices"* toggle, and one-click **Refresh Workspace Keys** (`wk_version: 1 → 2`, wrapping atomically for every verified roster device and restoring the green **`Protected`** pill).

---

## 8. Side-by-Side Split View (`◫`) Inside a Single Protected Window

Clicking **Split View (`◫`)** displays two open document tabs side-by-side inside Veil's single protected window with a CSP-safe draggable divider, responsive split pane headers (unclipped filenames, crisp `View only` / `Saved` badges, and compact in-document search), `ResizeObserver`-synchronized LOK tile canvases, and fully independent toolbars, zoom levels, DLP controls, and dynamic watermarks — even when pairing a **View-Only DLP** document next to an **Editable sandboxed LOK** document.

![Side-by-side Split View on Linux pairing a View-Only DLP PDF on the left with an Editable sandboxed LOK DOCX document on the right](./images/linux-showcase/20-split-view-side-by-side.png)

**What is shown:**
- **Left pane (`Zero_Knowledge_Brief.pdf`):** Crisp `View only` header pill, `PDF Document`, `Protected · View-Only` DLP lockdown, offline PDF.js canvas, and bottom status `Page 1 of 1 · View only · 100% End-to-end encrypted`.
- **Right pane (`Linux_Security_Review.docx`):** Crisp `Saved` header pill, `DOCX`, `Sandboxed`, `Watermark Verified`, full LOK Writer formatting ribbon, 1:1 `ResizeObserver`-matched tile canvas, and bottom status `Page 1 of 3 · 100% End-to-end encrypted`.
- **Single-window security invariant:** Both panes share the single `"main"` Tauri capability boundary (`capabilities/desktop-core.json`) while keeping independent per-tab session teardown epochs and ref-counted DLP/PDF isolation.

---

## 9. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 9.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted compliance brief with View only header badge and dynamic watermark on Linux](./images/linux-showcase/21-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** Header `View only` pill, `PDF Document`, and `Protected · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), page navigation, bottom status `Page 1 of 1 · View only · 100% End-to-end encrypted`, and server-verified diagonal watermark drawn directly over the rendered PDF canvas (`62,978 B`).

### 9.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying Linux zero-knowledge and ADR-005 security pipeline diagram with dynamic watermark](./images/linux-showcase/22-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/Linux_Zero_Knowledge_Pipeline.png` (`98,593 B`, `1280×720`) routes through the `WebGL2 / Canvas Image Pipeline` under identical `View only` and `Protected · View-Only` DLP enforcement, bottom status `1280×720 · View only · 100% End-to-end encrypted`, quiet toast confirmation, and tamper-resistant dynamic watermarking.

---

## 10. Calm Lock Screen & Deterministic `PurgeRegistry` Memory Zeroization

Clicking **Lock** (or signing out, idle timeout, closing the window, or exiting the app) immediately exits Focus Mode and Split View, closes all open document tabs, tears down all WebKitGTK viewports/canvases, stops live workspace sync watchers, terminates every active sandboxed `veil-lok-worker` (`0` lingering worker processes), and runs Rust `DesktopAppState::purge_all_sessions()` (`PurgeRegistry::on_file_close()`) across every active document session, unlocked vault keypair, and `SecretBuffer`.

![Veil Desktop calm Lock Screen on Linux confirming all decrypted documents have been cleared from memory](./images/linux-showcase/23-lock-screen-memory-purge.png)

**What is shown:**
- **Calm Lock Screen (`Welcome back — Unlock Veil`):** Confirms *"Veil is locked and decrypted documents have been cleared from memory."* alongside the quiet `Veil locked` toast and active green `Protected` shield pill.
- **Frictionless re-entry:** Remembers only the account email (`maya.lin@veil-demo.local`), auto-focuses the empty password field for **Continue to Unlock**, and provides **Switch account** to sign in as another user.

---

## 11. Linux OS Sandbox, Real LibreOfficeKit, Valgrind Memory-Scrubbing & Audit Checkpoints

Beyond the WebKitGTK UI, Veil enforces native Linux kernel security boundaries via `crates/veil-sandbox`, verifies real LibreOfficeKit isolation via `crates/veil-lok-worker` + `crates/veil-desktop`, proves deterministic memory hygiene across all 9 scenarios via `crates/veil-crypto`, and verifies signed external audit checkpoints offline via `veil-cli` (see [docs/sandbox/linux-sandbox-and-mac.md](./sandbox/linux-sandbox-and-mac.md) and [docs/libreofficekit-setup.md](./libreofficekit-setup.md) for the full specifications):

1. **Linux Namespaces (`pivot_root`), `seccomp-bpf`, `cgroups v2` & AppArmor/SELinux Integration Suite:**
   Running Veil's live unprivileged Linux kernel sandbox integration suite on Fedora Linux 45 (`x86_64`, Kernel `7.2.11`) verifies `CLONE_NEWUSER`/`CLONE_NEWNS` + `pivot_root` read-only rootfs, `CLONE_NEWPID`, empty `CLONE_NEWNET`, non-`O_CLOEXEC` FD hygiene, two-stage `seccomp-bpf` (`PreExecLauncher -> StrictWorker`) syscall enforcement (`EPERM` and `SIGSYS`), `PurgeRegistry` worker termination + shared-memory scrubbing, and shipped AppArmor/SELinux MAC profile validation:

   ```text
   $ cargo test --locked -p veil-sandbox --test linux_sandbox_integration
   running 17 tests
   test cgroups_required_mode_fails_closed_on_missing_or_unwritable_parent ... ok
   test cgroups_required_mode_fails_closed_on_writable_non_cgroup2fs_directory ... ok
   test cgroups_v2_limits_rendering_validation_and_simulated_guard_lifecycle ... ok
   test linux_isolation_posture_assessment_and_lsm_detection ... ok
   test linux_kernel_tests::linux_namespace_executor_closes_non_cloexec_parent_fds_across_execve ... ok
   test linux_kernel_tests::linux_namespace_executor_enforces_pid_mount_net_isolation_and_vfs_readonly ... ok
   test linux_kernel_tests::linux_namespace_executor_purge_registry_terminates_worker_and_scrubs_shm ... ok
   test linux_kernel_tests::linux_namespace_executor_recursive_ro_directory_mount_and_clean_child_b_teardown ... ok
   test linux_kernel_tests::linux_namespace_executor_rejects_symlink_escape_special_files_and_reserved_readonly_mounts ... ok
   test linux_kernel_tests::linux_namespace_executor_with_default_pre_exec_seccomp_and_readonly_mount ... ok
   test linux_kernel_tests::linux_privileged_cgroup_and_mac_enforcement_smoke ... ignored
   test linux_kernel_tests::linux_seccomp_strict_worker_blocks_prohibited_syscalls_with_eperm ... ok
   test linux_kernel_tests::linux_seccomp_strict_worker_kill_process_terminates_socket_and_openat_write_with_sigsys ... ok
   test linux_kernel_tests::linux_seccomp_two_stage_stacking_pre_exec_launcher_to_strict_worker ... ok
   test mac_profiles_shipped_validate_and_reject_tampering ... ok
   test seccomp_compiler_and_evaluator_enforce_strict_allowlist_x86_64_and_aarch64 ... ok
   test selinux_shipped_profile_declares_and_validates_process2_nnp_nosuid_transitions ... ok

   test result: ok. 16 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.18s
   ```

   *(The 1 ignored test requires delegated `cgroups v2` controllers or active host AppArmor/SELinux enforcement.)*

2. **Real Linux `LibreOfficeKit` Worker & Desktop Bridge Verification (`.docx`, `.xlsx`, `.pptx`):**
   Running both `real_lok_integration` and `lok_bridge_integration` against Fedora 45's LibreOffice 26.8 (`/usr/lib64/libreoffice/program/libsofficeapp.so`) verifies end-to-end OOXML validation, multi-tab isolation, async cancellation, fail-closed UNO command guards, zero host disk leakage, and deterministic worker reaping:

   ```text
   $ VEIL_LOK_PROGRAM_PATH=/usr/lib64/libreoffice/program VEIL_LOK_REQUIRE_REAL=1 \
       cargo test --locked -p veil-lok-worker --test real_lok_integration
   running 1 test
   test real_lok_end_to_end_docx_xlsx_pptx_uno_guard_and_zero_disk_leakage ... ok
   test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.53s

   $ VEIL_LOK_PROGRAM_PATH=/usr/lib64/libreoffice/program VEIL_LOK_REQUIRE_REAL=1 \
       cargo test --locked -p veil-desktop --test lok_bridge_integration
   running 15 tests
   ...
   test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.90s
   ```

3. **Linux Memory Pinning (`mlock` + `MADV_DONTDUMP`), `/proc/self/mem` Sentinel Audit & Valgrind `memcheck`:**
   Running `bash scripts/verify-memory-scrubbing.sh` (`make verify-memory`) on Linux calibrates the `/proc/self/mem` leak detector, exercises all **9 cryptographic lifecycle scenarios** — including **Scenario 7 (Hybrid `X25519 + ML-KEM-768` FIPS 203 KEM)**, **Scenario 8 (Ed25519 signing & packed 128B Keystore v3 page budget)**, and **Scenario 9 (Post-Quantum Hybrid `SealedDraft` `.vdraft` seal/open)** — and audits every allocation under Valgrind `memcheck`:

   ```text
   Host OS:   Linux 7.2.11-300.fc45.x86_64 x86_64
   Valgrind:  valgrind-3.28.1
   Cargo:     cargo 1.100.1 (3acc79c0c 2026-11-05)

   [Scenario 1] Argon2id master key derivation & X25519 keypair lifecycle ... 0 residual sentinel bytes
   [Scenario 2] Full key unwrap -> SealedBlob decrypt -> close/drop lifecycle ... 0 residual sentinel bytes
   [Scenario 3] Streaming AEAD, key/suite rotation, and ChunkEncryptor/ChunkDecryptor ... 0 residual sentinel bytes
   [Scenario 4] Multi-chunk tamper/auth-failure scrubbing verification ... 0 residual sentinel bytes
   [Scenario 5] SignalPurgeGuard & TerminationPurgeGuard RAII teardown ... 0 residual sentinel bytes
   [Scenario 6] Versioned WKEK chain -> resolve_workspace_key_version -> WorkspaceWrappedDek ... 0 residual sentinel bytes
   [Scenario 7] Hybrid X25519 + ML-KEM-768 (FIPS 203) KEM wrap/unwrap, tamper & purge scrubbing ... 0 residual sentinel bytes
   [Scenario 8] Ed25519 signing, strict verify, packed 128B Keystore v3 page budget & purge scrubbing ... 0 residual sentinel bytes
   [Scenario 9] Post-Quantum Hybrid SealedDraft seal/open, CSPRNG DEK & metadata scrubbing ... 0 residual sentinel bytes
   === ALL 9 MEMORY-SCRUBBING SCENARIOS PASSED (0 residual secret bytes) ===

   [Step 4/4] Running Valgrind memcheck (zero uninitialized reads, zero secret leaks)...
   === ALL 9 VALGRIND LIFECYCLE SCENARIOS COMPLETED CLEANLY ===
   == LEAK SUMMARY:
   ==    definitely lost: 0 bytes in 0 blocks
   ==    indirectly lost: 0 bytes in 0 blocks
   ==      possibly lost: 0 bytes in 0 blocks
   == ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)

   [Bonus] veil-crypto memory_scrub_verification: 12 passed; 0 failed
   ```

4. **External Signed Audit Checkpoint Verification (ADR-005 §3.5.4):**
   Administrators can pin and verify the server's signed tamper-evident audit hash-chain checkpoints offline using `veil-cli admin audit-checkpoint pin` and `veil-cli admin audit-checkpoint verify`:

   ```text
   Audit checkpoint pinned: server=http://127.0.0.1:8443 signer_key_id=audit-ckpt-v1 head_seq=294 checkpoint_id=64 checkpoints_verified=64 entries_verified=294 pin_updated=true
   Audit checkpoint verified: server=http://127.0.0.1:8443 signer_key_id=audit-ckpt-v1 head_seq=294 checkpoint_id=64 checkpoints_verified=1 entries_verified=3 pin_updated=false
   ```

5. **Linux Display-Capture Policy (`PlatformAdaptive` vs. `StrictFailClosed`):**
   `crates/veil-sandbox/src/display_capture/stub.rs` explicitly reports `DisplayCaptureStatus::UnsupportedOnPlatform { platform: "linux" }` on Wayland/X11 hosts rather than faking hardware capture guarantees. Under default `PlatformAdaptive` enforcement, Veil applies Tauri's `.content_protected(true)` alongside dynamic tamper-resistant watermarking and view-only DLP canvas controls; high-security deployments can opt into `VEIL_DISPLAY_CAPTURE_ENFORCEMENT=strict` to fail closed whenever OS-enforced capture masking is absent.

---

## 12. Reproducing Locally on Linux

```bash
# 1. Start isolated PostgreSQL (127.0.0.1:15432) and Nextcloud (127.0.0.1:8088)
make dev-up

# 2. Start the Veil Orchestration Server (127.0.0.1:8443)
make server-run

# 3. Build the desktop UI bundle, veil-lok-worker, and launch Veil natively on Linux
#    (Ensure LibreOffice is installed, e.g. /usr/lib64/libreoffice/program on Fedora
#     or /usr/lib/libreoffice/program on Ubuntu/Debian; see docs/libreofficekit-setup.md)
#    Set VEIL_STORAGE_BACKEND=nextcloud-local VEIL_SYNC_ROOT=.dev-data/nextcloud-sync
#    when using the local Nextcloud sync directory backend.
make desktop-run

# 4. Run the Linux kernel namespace, seccomp-bpf, cgroups v2, and MAC integration suite
cargo test --locked -p veil-sandbox --test linux_sandbox_integration

# 5. Run the real Linux LibreOfficeKit (.docx, .xlsx, .pptx) suites
VEIL_LOK_PROGRAM_PATH=/usr/lib64/libreoffice/program VEIL_LOK_REQUIRE_REAL=1 \
  cargo test --locked -p veil-lok-worker --test real_lok_integration
VEIL_LOK_PROGRAM_PATH=/usr/lib64/libreoffice/program VEIL_LOK_REQUIRE_REAL=1 \
  cargo test --locked -p veil-desktop --test lok_bridge_integration

# 6. Run the automated Valgrind memcheck & Linux /proc/self/mem memory-scrubbing suite
make verify-memory
```
