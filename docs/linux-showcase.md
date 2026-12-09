# Veil on Linux — Feature Showcase

This walkthrough showcases Veil's redesigned desktop workspace and end-to-end zero-knowledge document workflow running locally on **Linux (`Fedora Linux 45 Workstation Edition`, `x86_64`, Kernel `7.2.11`)** against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated containerized PostgreSQL (`127.0.0.1:15432`).
- **Blind Storage (`Nextcloud` / local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Redesigned Hardened Desktop Client (`veil-desktop`)** built with Tauri v2 + WebKitGTK, strict Content Security Policy (CSP), minimalist geometric **V** branding, a 3-step **Sign-In Wizard** & calm **Lock Screen**, a light-first **Workspace Hub** with ambient **Security & Settings**, **Just-in-Time (JIT) TOTP** step-up verification, a **single-window tabbed multi-document workspace** with **Split View** and **Full-Screen Focus Mode**, Post-Quantum Hybrid (`X25519 + ML-KEM-768`, FIPS 203) device keystores, `mlock` + `MADV_DONTDUMP` swap-pinned Rust memory (`SecretBuffer` + `PurgeRegistry`), Linux namespace-isolated LibreOfficeKit (`veil-lok-worker`) WYSIWYG tile-canvas editing, the Collectives Markdown Wiki, view-only DLP canvas rendering, and tamper-resistant dynamic watermarks.

> [!NOTE]
> **How these Linux screenshots were captured:** Unlike Windows (`SetWindowDisplayAffinity(WDA_MONITOR)`) and macOS (`NSWindowSharingNone`), Linux Wayland compositors and X11 servers do not expose a universal kernel-enforced window capture-masking API, so `veil-sandbox::display_capture` honestly reports `UnsupportedOnPlatform` underneath `DisplayProtectionEnforcement::PlatformAdaptive` (while still supporting `VEIL_DISPLAY_CAPTURE_ENFORCEMENT=strict` for fail-closed deployments). All 14 UI screenshots below (`1280×840`) were captured directly from the live native Linux `veil-desktop` WebKitGTK process wired to the real Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `LokBridgeManager` + `veil-lok-worker`, `MarkdownWikiController`, `ViewerState`, `WatermarkState`) and live `veil-server`.

---

## Feature Summary

| Capability | Implementation on Linux |
| :--- | :--- |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in Rust memory (`#![forbid(unsafe_code)]` in `veil-desktop`); strict CSP (`default-src 'none'; script-src 'self'`), zero inline styles or `localStorage`, navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **3-Step Sign-In Wizard & Lock Screen** | Step-by-step authentication (*Sign in* → *6-digit Two-Factor Verification* → *Unlock Vault once per session*) replaces all persistent credential inputs across the workspace; locking Veil scrubs RAM and transitions cleanly to *Welcome back — Unlock Veil*. |
| **Light-First Workspace Hub & Ambient Security** | Clean productivity shell with geometric **V** emblem, workspace switcher, *My Files* / *Recent* / *Wiki* / *Shared with me* navigation, color-coded SVG file icons, collapsible **Details** inspector drawer, and an ambient **Security & Settings** modal (*Security & Encryption*, *Devices*, *Storage*, *Appearance* Light/Dark theme) opened from the quiet bottom-left **`Protected`** pill. |
| **Post-Quantum Hybrid KEM** | Keystore v2 combines classical `X25519` with NIST FIPS 203 `ML-KEM-768` via HKDF-SHA256 (`x25519-mlkem768`), enforcing no-downgrade wrapping (`--require-pq`) and surfacing live `Post-Quantum Protected` posture inside **Security & Settings**. |
| **Just-in-Time (JIT) TOTP Step-Up** | Elevated actions (*Save & Rotate Key*, *Share*, verification refresh) prompt a focused *"Verify it's you"* modal with 6 individual RFC 6238 digit boxes, replay protection, and a 5-minute scoped session window that auto-resumes the pending action. |
| **Tabbed Multi-Document Workspace & Split View** | Pinned **`Files`** tab alongside concurrent document tabs (`.docx`, `.xlsx`, `.pptx`, `.md`, `.pdf`, images) inside a single protected window, supporting **Side-by-Side Split View (`◫`)**, **Full-Screen Focus Mode (`⤢`)**, dirty-close protection, and tab-scoped `LokBridgeManager` & `PurgeRegistry` zeroization. |
| **Sandboxed LibreOfficeKit Editor** | Out-of-process `veil-lok-worker` dynamically loads `/usr/lib64/libreoffice/program/libsofficeapp.so` inside Linux namespaces (`CLONE_NEWUSER`, `CLONE_NEWNS` + `pivot_root`, `CLONE_NEWPID`, empty `CLONE_NEWNET`, `cgroups v2` `memory.swap.max=0`), streaming RGBA tiles for `.docx`, `.xlsx`, and `.pptx` with AutoRecovery, backups, macros, and export/print UNO commands disabled. |
| **Atomic Save & DEK Key Rotation** | Re-encrypts strictly in RAM with fresh CSPRNG nonces, optional DEK rotation (`POST /v1/keys/rotate`), and optimistic-concurrency blind storage commits with quiet toast confirmation. |
| **Collectives Markdown Wiki** | Encrypted in-memory Markdown knowledge base supporting YAML frontmatter, callouts, tables, fenced code blocks, `[[wikilinks]]`, sidebar page hierarchy, Read/Split/Edit modes, and live key rotation. |
| **View-Only DLP Canvas Renderer** | Streams `.pdf` (PDF.js offline canvas) and `.png`/`.jpg`/`.webp` (WebGL2/Canvas) as raw binary `ArrayBuffer` bytes over IPC — zero Base64, zero `blob:` URLs, zero disk writes, with save/print/copy/context-menu/drag-drop/selection disabled. |
| **Dynamic Tamper-Resistant Watermark** | Server-verified diagonal overlay displaying user identity, client IP, capability mode, and live UTC timestamp inside a `MutationObserver`-guarded fail-closed overlay across every active tab and Split View pane. |
| **Deterministic Memory Purge & Audit** | Closing a tab zeroizes that document's Rust session and LOK worker; session lock, logout, workspace switch, or window exit triggers global `PurgeRegistry` zeroization across `mlock` + `MADV_DONTDUMP` `SecretBuffer` pages, continuously verified on Linux with Valgrind `memcheck` and `/proc/self/mem` sentinel scanning. |

---

## 1. Step-by-Step Sign-In Wizard (Password, Mandatory TOTP MFA & Session Vault Unlock)

Launching Veil on Linux opens the hardened Tauri v2 + WebKitGTK shell with strict CSP enforcement, zero ambient network calls from WebView JavaScript, and a calm, centered **Sign-In Wizard** branded with Veil's inline geometric **V** emblem.

### 1.1 Step 1 — Account Sign-In & Connection Settings

![Veil Desktop Sign-In Wizard Step 1 with expandable Connection settings disclosure on Linux](./images/linux-showcase/01-signin-wizard-and-connection.png)

**What is shown:**
- **Minimalist Sign-In card:** Email and password inputs clear synchronously in the DOM before IPC dispatch so credentials never linger in WebView memory.
- **Expandable `Connection settings` disclosure:** Keeps endpoint details cleanly tucked away until inspected, confirming the connected Orchestration Server (`127.0.0.1:8443`) and blind storage readiness (`Nextcloud (Local Folder) — Connected`).
- **Quiet ambient posture:** Bottom **`Protected`** pill opens **Security & Settings** on demand without cluttering the sign-in flow.

### 1.2 Step 2 of 3 — Mandatory RFC 6238 Two-Factor Verification

After verifying the account password against `veil-server`, accounts with TOTP MFA enrolled advance directly to **Step 2 of 3**. Workspace discovery, encrypted manifest decryption, and document access stay fail-closed until a fresh 6-digit RFC 6238 authenticator code is verified (with server-side per-timestep replay protection).

![Veil Desktop Sign-In Wizard Step 2 of 3 showing 6-digit TOTP authenticator verification boxes on Linux](./images/linux-showcase/02-totp-mfa-challenge.png)

**What is shown:**
- **6 individual digit inputs:** Supports direct typing, paste, Backspace navigation, and automatic single-flight submission on the 6th digit, alongside **Verify & Continue** and **Sign Out**.

### 1.3 Step 3 of 3 — Unlock Vault (Once Per Session)

Once TOTP MFA succeeds, Veil prompts once to decrypt the local Argon2id-protected Hybrid `X25519 + ML-KEM-768` device keystore (`fedora-workstation-x64`) into swap-pinned Rust RAM (`mlock` + `MADV_DONTDUMP`). Once unlocked, the vault prompt disappears completely — no persistent passphrase boxes exist anywhere on the unlocked workspace.

![Veil Desktop Sign-In Wizard Step 3 of 3 Unlock Vault prompt on Linux](./images/linux-showcase/03-unlock-vault-session.png)

**What is shown:**
- **RAM-only session vault unlock:** Clear explanation (*"Enter your vault passphrase once for this session. You won't be asked again until Veil locks."*) with optional **Device options** tucked inside a collapsed disclosure.

---

## 2. Redesigned Workspace Hub, Details Inspector & Ambient Security Modal

Unlocking the vault opens the light-first **Workspace Hub** inside Veil's single-window tabbed shell (pinned **`Files`** tab). Client-side manifest decryption builds the virtual folder/file hierarchy strictly inside Rust while blind storage observes only opaque `ws_*` / `blob_*` files.

### 2.1 Workspace Hub & Collapsible Details Inspector Drawer

![Redesigned Veil Workspace Hub on Linux showing left navigation rail, color-coded file list, access badges, and open Details Inspector drawer](./images/linux-showcase/04-workspace-hub-and-details.png)

**What is shown:**
- **Left Navigation Rail:** Geometric **V** + **Veil** wordmark, multi-workspace switcher (`Platform Security Vault` [AES-256-GCM] and `Incident Response Playbooks` [ChaCha20-Poly1305]), navigation links (*My Files*, *Recent*, *Wiki*, *Shared with me*), and a quiet bottom-pinned **`Protected`** pill + **Lock** button.
- **Top Command Bar:** Interactive folder breadcrumbs, centered search (`Search files and wiki...` with `Ctrl+K`), prominent blue **`+ New`** menu (*Folder*, *Document*, *Spreadsheet*, *Presentation*, *Wiki Page*), **`Upload`**, `Reload`, `Close Workspace`, List/Grid view toggle, and Info drawer toggle.
- **Color-coded file table & effective access pills:** Amber folders (`Board`, `Engineering`, `Finance`, `Wiki`), teal image (`Linux_Zero_Knowledge_Pipeline.png`), slate text (`Release_Checklist.txt`), and red PDF (`Zero_Knowledge_Brief.pdf`) with clear `Editable` vs. `View only` badges.
- **Collapsible Details Inspector Drawer:** Toggles open on the right to inspect selected file metadata (`Zero_Knowledge_Brief.pdf`, `76.0 KB`, `Workspace rev. 10`, `Platform Security Vault · maya.lin@veil-demo.local`, `/Zero_Knowledge_Brief.pdf`, `Synced`) with a subtle green `End-to-end encrypted` badge and one-click **Open File**.

Meanwhile, inspecting the blind-storage sync directory on Linux (`.dev-data/nextcloud-sync/Veil/`) confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk, and scanning all 13 opaque blobs for filenames or plaintext sentinels returns **0 matches**:

```text
.dev-data/nextcloud-sync/Veil/ws_254d3f8d-6752-4ebc-a0f7-8d7159357a86/blob_87af0556-4a36-4c6a-9a78-e39475f90c74    735 B
.dev-data/nextcloud-sync/Veil/ws_254d3f8d-6752-4ebc-a0f7-8d7159357a86/blob_db7bf827-f4b1-4b2d-bf6b-a401c03d79dd    566 B
.dev-data/nextcloud-sync/Veil/ws_254d3f8d-6752-4ebc-a0f7-8d7159357a86/blob_faef1213-4972-4763-9dec-7ddfb72aba37    650 B
.dev-data/nextcloud-sync/Veil/ws_700a6bc1-0da2-4fd9-b787-92f567967776/blob_1b69e37a-2917-4f1e-92ad-b01fc2e8fab8   8492 B
.dev-data/nextcloud-sync/Veil/ws_700a6bc1-0da2-4fd9-b787-92f567967776/blob_1d4d24f6-8d17-432b-a340-dc989f4e84ed  77842 B
.dev-data/nextcloud-sync/Veil/ws_700a6bc1-0da2-4fd9-b787-92f567967776/blob_6ce6af94-6d39-4236-9962-f3e898a92ba3    807 B
.dev-data/nextcloud-sync/Veil/ws_700a6bc1-0da2-4fd9-b787-92f567967776/blob_7a76bfba-22cf-49e5-84c7-5267ddc6e3e5   8597 B
.dev-data/nextcloud-sync/Veil/ws_700a6bc1-0da2-4fd9-b787-92f567967776/blob_7f37126d-3f53-4e4b-bbc2-9d44fc377049 111865 B
.dev-data/nextcloud-sync/Veil/ws_700a6bc1-0da2-4fd9-b787-92f567967776/blob_8318e137-6d3e-4f38-872e-98f3bbffe8f5   1846 B
.dev-data/nextcloud-sync/Veil/ws_700a6bc1-0da2-4fd9-b787-92f567967776/blob_8a448b91-7963-49bf-8eec-e172f85d9f33    765 B
.dev-data/nextcloud-sync/Veil/ws_700a6bc1-0da2-4fd9-b787-92f567967776/blob_a5dc77dc-7ad4-4110-905b-5ee51f7fc1bd   8829 B
.dev-data/nextcloud-sync/Veil/ws_700a6bc1-0da2-4fd9-b787-92f567967776/blob_af2feee5-8b6c-4269-a2c7-077baada16b9   1584 B
.dev-data/nextcloud-sync/Veil/ws_700a6bc1-0da2-4fd9-b787-92f567967776/blob_d28927c2-787d-4593-9c9e-a183f78e7799    861 B
```

### 2.2 Ambient Security & Settings Modal

All security telemetry cards are removed from the primary workspace canvas and consolidated into a tabbed **Security & Settings** modal opened on demand via the bottom-left **`Protected`** pill (or the ambient shield icon inside any document tab).

![Ambient Security and Settings modal on Linux displaying Post-Quantum Protected status, Linux namespace isolation, and LibreOfficeKit readiness](./images/linux-showcase/05-ambient-security-settings-modal.png)

**What is shown:**
- **Four focused tabs:** *Security & Encryption*, *Devices*, *Storage*, and *Appearance* (Light/Dark theme toggle with zero `localStorage`).
- **Live Linux security posture:** Green **`Post-Quantum Protected`** (`Hybrid quantum-resistant encryption active`), `End-to-end encrypted (aes-256-gcm, chacha20-poly1305)`, `Active (1/1 window protected)`, `Active (linux_namespaces)`, `Full Editor Ready`, `Open Documents: 0`, on-demand **Verify Screen Protection**, and live **Two-Factor Verification** window status with **Refresh Verification**.

---

## 3. Single-Window Tabbed Multi-Document Workspace, Sandboxed LOK Editor & JIT TOTP

Opening any document opens a color-coded tab in the top tab strip beside the pinned **`Files`** tab, hides the file-browser sidebar, and presents a distraction-free Office-style document header (filename, `Saved` badge, in-document search, ambient shield, **`Share`**, zoom, **Split View `◫`**, and **Full-Screen Focus `⤢`**) plus a minimal bottom status bar. Each Office tab runs inside its own isolated `LokBridgeManager` session backed by an out-of-process `veil-lok-worker` inside Linux namespaces (`CLONE_NEWUSER`, `CLONE_NEWNS` + `pivot_root`, `CLONE_NEWPID`, empty `CLONE_NEWNET`, `cgroups v2` `memory.swap.max=0`).

### 3.1 `.docx` Sandboxed Writer Canvas & Dynamic Watermark Overlay

![Tabbed sandboxed LibreOfficeKit DOCX editor with formatting ribbon, WYSIWYG canvas, and dynamic watermark overlay on Linux](./images/linux-showcase/06-tabbed-lok-docx-watermark.png)

**What is shown:**
- **Tabbed distraction-free shell:** Top tab bar (`Files` | `Linux_Security_Review...`), clean document header (`Saved`, search, shield, **`Share`**, `100%`, Split View `◫`, Focus Mode `⤢`), and bottom status bar (`Page 1 of 2 · 100% End-to-end encrypted`).
- **LOK Writer canvas & ribbon:** `DOCX`, green `Sandboxed`, purple `Watermark Verified`, `Save`, `Save & Rotate Key`, formatting controls (`Liberation Sans`, `11`, styling, alignment, lists, table insert, zoom, `Fit Width`), and crisp WYSIWYG rendering of `/Engineering/Linux_Security_Review.docx`.
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`maya.lin@veil-demo.local`, user ID, client IP `127.0.0.1`, `EDITABLE` mode, and live UTC timestamp) guarded by a fail-closed `MutationObserver`.

### 3.2 `.xlsx` Multi-Sheet Calc Editor & Atomic Save with DEK Key Rotation

![Tabbed sandboxed LibreOfficeKit XLSX spreadsheet editor after atomic save and DEK key rotation on Linux](./images/linux-showcase/07-tabbed-lok-xlsx-key-rotation.png)

**What is shown:**
- **Concurrent multi-document tabs:** `Q4_Security_Budget.xlsx` opens in a second tab beside `Linux_Security_Review.docx` without disturbing the sibling document's session.
- **Multi-sheet Calc rendering:** Formula bar (`A1 fx Initiative`), styled navy column headers, live evaluated `=SUM(...)` totals (`345000`, `321700`, `On Track`), number formatting controls (`123`, `$`, `%`, `Wrap Text`), and status bar (`Security_Budget · 2 sheets · 100% End-to-end encrypted`).
- **Atomic Save & Key Rotation (`Save & Rotate Key`):** Re-encrypts the workbook strictly in RAM under a fresh `AES-256-GCM` Data Encryption Key and fresh CSPRNG nonces, revokes prior envelopes via `POST /v1/keys/rotate`, and commits an optimistic-concurrency write to blind storage — confirmed immediately by `Saved & key rotated (v3)` in the editor bar and the quiet green `Saved & key rotated` toast.

### 3.3 Just-in-Time (JIT) TOTP Step-Up Verification Modal

Elevated security actions (such as refreshing the elevated window, sharing a document, or rotating keys when the 5-minute window has elapsed) never ask for persistent TOTP inputs in the workspace. Instead, Veil opens a focused **"Verify it's you"** modal over a dimmed/blurred backdrop, auto-submits on the 6th digit, and resumes the pending action immediately.

![Just-in-Time TOTP step-up verification modal floating over the dimmed active spreadsheet canvas on Linux](./images/linux-showcase/08-jit-totp-step-up-modal.png)

**What is shown:**
- **Focused JIT step-up dialog:** Explains the exact pending action, renders 6 individual digit boxes with auto-focus on Digit 1, confirms *"Applies for 5 minutes across elevated actions."*, and never exposes a passphrase box.

### 3.4 `.pptx` Multi-Slide Presentation Editor

![Tabbed sandboxed LibreOfficeKit PPTX slide deck editor with slide thumbnails and dynamic watermark overlay on Linux](./images/linux-showcase/09-tabbed-lok-pptx-slides.png)

**What is shown:**
- Opening `/Board/Architecture_Review.pptx` opens a third concurrent tab inside the single window, streaming the presentation into its own sandboxed `veil-lok-worker` with interactive slide thumbnails (`1. Slide 1`, `2. Slide 2`, `3. Slide 3`), slide controls (`+ New Slide`, `Duplicate Slide`, `Delete Slide`, `Insert Text Box`), `Fit Width` (`75%`) scaling, and continuous dynamic watermark protection.

---

## 4. Collectives Markdown Wiki (Encrypted In-Memory Knowledge Base)

Markdown files (`.md` / `.markdown`) open in their own tab inside Veil's **Collectives Markdown Wiki** with zero external network fetches and zero temporary disk writes.

![Collectives Markdown Wiki open in Split mode inside a workspace tab on Linux showing page hierarchy, frontmatter tags, callouts, TOC, and dynamic watermark](./images/linux-showcase/10-markdown-wiki-collectives.png)

**What is shown:**
- **Workspace wiki navigation:** Sidebar displays the decrypted page hierarchy (`Linux-Sandbox`, `Platform Security Wiki`, `Post-Quantum-KEM`) with `+ New Page`, `+ New Subpage`, breadcrumb trail (`Platform Security Vault / Wiki / Platform Security Wiki`), YAML frontmatter tags (`#linux #architecture #zero-knowledge`), and an auto-generated **On This Page** table of contents.
- **Live Split editing & rich rendering:** Simultaneous Markdown editor toolbar (`H1`–`H3`, formatting, code blocks, checklists, callouts, tables, links) and rendered preview featuring GitHub-style `Important` callouts, resolved `[[wikilinks]]`, atomic **Save**, and **Save & Rotate Key**, plus `173 words · Split · End-to-end encrypted` status bar and verified dynamic watermark.

---

## 5. Side-by-Side Split View (`◫`) Inside a Single Protected Window

Clicking **Split View (`◫`)** displays two open document tabs side-by-side inside Veil's single protected window with a CSP-safe draggable divider and fully independent toolbars, zoom levels, DLP controls, and dynamic watermarks — even when pairing a **View-Only DLP** document next to an **Editable LOK** document.

![Side-by-side Split View on Linux pairing a View-Only DLP PDF on the left with an Editable sandboxed LOK DOCX document on the right](./images/linux-showcase/11-split-view-side-by-side.png)

**What is shown:**
- **Left pane (`Zero_Knowledge_Brief.pdf`):** `PDF Document`, `Protected · View-Only` DLP lockdown, offline PDF.js canvas, and bottom status `Page 1 of 1 · View only · 100% End-to-end encrypted`.
- **Right pane (`Linux_Security_Review.docx`):** `DOCX`, `Sandboxed`, `Watermark Verified`, full LOK Writer formatting ribbon, and bottom status `Page 1 of 2 · 100% End-to-end encrypted`.
- **Single-window security invariant:** Both panes share the single `"main"` Tauri capability boundary (`capabilities/desktop-core.json`) while keeping independent per-tab session teardown epochs and ref-counted DLP/PDF isolation.

---

## 6. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 6.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted compliance brief with dynamic watermark on Linux](./images/linux-showcase/12-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** `PDF Document` and `Protected · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), page navigation, bottom status `Page 1 of 1 · View only · 100% End-to-end encrypted`, and single-click **Close** with zero filesystem or storage sync writes.
- **Server-verified watermark overlay:** Drawn directly over the rendered PDF canvas.

### 6.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying Linux zero-knowledge pipeline diagram with dynamic watermark](./images/linux-showcase/13-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/Linux_Zero_Knowledge_Pipeline.png` (`111,480 B`, `1280×720`) routes through the `WebGL2 / Canvas Image Pipeline` under identical `Protected · View-Only` DLP enforcement, quiet toast confirmation (`Opened "Linux_Zero_Knowledge_Pipeline.png" in protected view-only mode.`), and tamper-resistant dynamic watermarking.

---

## 7. Calm Lock Screen & Deterministic `PurgeRegistry` Memory Zeroization

Clicking **Lock** (or signing out, idle timeout, closing the window, or exiting the app) immediately exits Focus Mode and Split View, closes all open document tabs, tears down all WebView viewports/canvases, stops live workspace sync watchers, terminates every active sandboxed `veil-lok-worker`, and runs Rust `DesktopAppState::purge_all_sessions()` (`PurgeRegistry::on_file_close()`) across every active document session, unlocked vault keypair, and `SecretBuffer`.

![Veil Desktop calm Lock Screen on Linux confirming all decrypted documents have been cleared from memory](./images/linux-showcase/14-lock-screen-memory-purge.png)

**What is shown:**
- **Calm Lock Screen (`Welcome back — Unlock Veil`):** Confirms *"Veil is locked and decrypted documents have been cleared from memory."* alongside the quiet `Veil locked` toast.
- **Frictionless re-entry:** Remembers the account email (`maya.lin@veil-demo.local`), auto-focuses the password field for **Continue to Unlock**, and provides **Switch account** to sign in as another user.

---

## 8. Linux OS Sandbox, `seccomp-bpf`, `cgroups v2`, MAC & Valgrind Memory-Scrubbing Verification

Beyond the WebKitGTK UI, Veil enforces native Linux kernel security boundaries via `crates/veil-sandbox` and proves deterministic memory hygiene via `crates/veil-crypto` (see [docs/sandbox/linux-sandbox-and-mac.md](./sandbox/linux-sandbox-and-mac.md) and [docs/libreofficekit-setup.md](./libreofficekit-setup.md) for the full specifications):

1. **Linux Namespaces (`pivot_root`), `seccomp-bpf`, `cgroups v2` & AppArmor/SELinux Integration Suite:**
   Running Veil's live unprivileged Linux kernel sandbox integration suite on Fedora Linux 45 (`x86_64`) verifies `CLONE_NEWUSER`/`CLONE_NEWNS` + `pivot_root` read-only rootfs, `CLONE_NEWPID`, empty `CLONE_NEWNET`, non-`O_CLOEXEC` FD hygiene, two-stage `seccomp-bpf` (`PreExecLauncher -> StrictWorker`) syscall enforcement (`EPERM` and `SIGSYS`), `PurgeRegistry` worker termination + shared-memory scrubbing, and shipped AppArmor/SELinux MAC profile validation:

   ```text
   $ cargo test -p veil-sandbox --test linux_sandbox_integration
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

   test result: ok. 16 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out
   ```

   *(The 1 ignored test requires delegated `cgroups v2` controllers or active host AppArmor/SELinux enforcement.)*

2. **Linux Memory Pinning (`mlock` + `MADV_DONTDUMP`), `/proc/self/mem` Sentinel Audit & Valgrind `memcheck`:**
   Running `bash scripts/verify-memory-scrubbing.sh` (`make verify-memory`) on Linux calibrates the `/proc/self/mem` leak detector, exercises all 7 cryptographic lifecycle scenarios — including **Scenario 7 (Hybrid `X25519 + ML-KEM-768` FIPS 203 KEM wrap/unwrap, tamper, and purge scrubbing)** — and audits every allocation under Valgrind `memcheck`:

   ```text
   Host OS:   Linux 7.2.11-300.fc45.x86_64 x86_64
   Valgrind:  valgrind-3.28.0

   [Step 2/4] Calibrating /proc/self/mem scanner (intentional freed-heap leak check)...
     [PASS] Scanner calibration verified: unzeroized freed heap bytes reliably detected (exit 2).

   [Step 3/4] Running native Linux memory-pinning & sentinel-scrubbing audit...
   [Scenario 1] Argon2id master key derivation & X25519 keypair lifecycle ... 0 residual sentinel bytes
   [Scenario 2] Full key unwrap -> SealedBlob decrypt -> close/drop lifecycle ... 0 residual sentinel bytes
   [Scenario 3] Streaming AEAD, key/suite rotation, and ChunkEncryptor/ChunkDecryptor ... 0 residual sentinel bytes
   [Scenario 4] Multi-chunk tamper/auth-failure scrubbing verification ... 0 residual sentinel bytes
   [Scenario 5] SignalPurgeGuard & TerminationPurgeGuard RAII teardown ... 0 residual sentinel bytes
   [Scenario 6] Versioned WKEK chain -> resolve_workspace_key_version -> WorkspaceWrappedDek ... 0 residual sentinel bytes
   [Scenario 7] Hybrid X25519 + ML-KEM-768 (FIPS 203) KEM wrap/unwrap, tamper & purge scrubbing ... 0 residual sentinel bytes
   === ALL 7 MEMORY-SCRUBBING SCENARIOS PASSED (0 residual secret bytes) ===

   [Step 4/4] Running Valgrind memcheck (zero uninitialized reads, zero secret leaks)...
   === ALL 7 VALGRIND LIFECYCLE SCENARIOS COMPLETED CLEANLY ===
   == LEAK SUMMARY:
   ==    definitely lost: 0 bytes in 0 blocks
   ==    indirectly lost: 0 bytes in 0 blocks
   ==      possibly lost: 0 bytes in 0 blocks
   == ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
   ```

3. **Linux Display-Capture Policy (`PlatformAdaptive` vs. `StrictFailClosed`):**
   `crates/veil-sandbox/src/display_capture/stub.rs` explicitly reports `DisplayCaptureStatus::UnsupportedOnPlatform { platform: "linux" }` on Wayland/X11 hosts rather than faking hardware capture guarantees. Under default `PlatformAdaptive` enforcement, Veil applies Tauri's `.content_protected(true)` alongside dynamic tamper-resistant watermarking and view-only DLP canvas controls; high-security deployments can opt into `VEIL_DISPLAY_CAPTURE_ENFORCEMENT=strict` to fail closed whenever OS-enforced capture masking is absent.

---

## 9. Reproducing Locally on Linux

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
cargo test -p veil-sandbox --test linux_sandbox_integration

# 5. Run the automated Valgrind memcheck & Linux /proc/self/mem memory-scrubbing suite
make verify-memory
```
