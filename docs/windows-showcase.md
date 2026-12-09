# Veil on Windows — Feature Showcase

This walkthrough showcases Veil's end-to-end zero-knowledge document workflow running locally on **Windows 11 (`x86_64`)** after the desktop UI overhaul (light-first Workspace Hub, geometric **V** emblem, 3-step Sign-In Wizard, Ambient Security & Settings modal, single-window tabbed multi-document workspace, Side-by-Side Split View, and Calm Lock Screen) against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated Docker PostgreSQL (`127.0.0.1:15432`).
- **Blind Storage (`Nextcloud` / local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Hardened Desktop Client (`veil-desktop`)** built with Tauri v2 + Windows WebView2, strict Content Security Policy (CSP), Post-Quantum Hybrid (`X25519 + ML-KEM-768`, FIPS 203) device keystores, swap-pinned Rust memory (`VirtualLock` + `SecretBuffer` + `PurgeRegistry`), zero-capability Windows `AppContainer`-isolated LibreOfficeKit (`veil-lok-worker`) WYSIWYG tile-canvas editing, the Collectives Markdown Wiki, view-only DLP canvas rendering, tamper-resistant dynamic watermarks, and native Windows OS display-capture protection (`WDA_MONITOR`).

> [!NOTE]
> **Why native OS screen capture is blocked on `veil-desktop`:** On Windows, Veil enforces `SetWindowDisplayAffinity(WDA_MONITOR)` fail-closed from frame 0 and re-verifies via `GetWindowDisplayAffinity` on window creation, focus, move, resize, and scale-factor changes (see [Section 10](#10-windows-os-display-capture-protection-appcontainer-windows-sandbox--vbs-enclave-verification)). Because Windows DWM renders protected windows as solid black to Snipping Tool, `BitBlt`, and screen-sharing apps, the UI screenshots below were captured from the live local Windows debug build via WebView2's built-in DevTools (`cfg!(debug_assertions)`) wired to the real `veil-desktop` Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `LokBridgeManager` + `veil-lok-worker`, `MarkdownWikiController`, `ViewerState`, `WatermarkState`) and live `veil-server` without weakening `WDA_MONITOR`.

---

## Feature Summary

| Capability | Implementation on Windows |
| :--- | :--- |
| **Focused 3-Step Sign-In Wizard & Unlock-Once Vault** | Progressive disclosure guides users through Email & Password -> 6-digit RFC 6238 TOTP MFA -> local vault passphrase unlock once per session (`SecretBuffer` cached in swap-pinned Rust RAM); no raw keys or passphrases linger in WebView DOM inputs. |
| **Light-First Workspace Hub & Details Drawer** | Distraction-free two-column file browser featuring Veil's geometric **V** emblem, workspace switcher, `My Files` / `Recent` / `Wiki` / `Shared with me` navigation, color-coded file icons, `Editable` vs. `View only` access badges, `Ctrl+K` quick search, and a collapsible Details inspector drawer. |
| **Ambient Security & Settings Modal** | Compact `Protected` shield pill surfaces real-time Post-Quantum protection posture, cipher suites, `WDA_MONITOR` status (`Active (1/1 window protected)`), `windows_app_container` isolation, LibreOfficeKit readiness, and elevated TOTP verification status without cluttering the primary workspace. |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in Rust memory (`#![forbid(unsafe_code)]` in `veil-desktop`); strict CSP (`default-src 'none'; script-src 'self'`), navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **Post-Quantum Hybrid KEM** | Keystore v2 combines classical `X25519` with NIST FIPS 203 `ML-KEM-768` via HKDF-SHA256 (`x25519-mlkem768`), enforcing no-downgrade wrapping (`--require-pq`) and surfacing live `Post-Quantum Protected` posture in Security & Settings. |
| **Single-Window Tabbed Workspace & Split View** | Open multiple encrypted `.docx`, `.xlsx`, `.pptx`, `.md`, `.pdf`, and image files simultaneously inside one hardened `WDA_MONITOR`-protected window with persistent top tabs, Focus Mode, and Side-by-Side Split View across independent rendering engines. |
| **Sandboxed LibreOfficeKit Editor** | Out-of-process `veil-lok-worker.exe` dynamically loads `C:\Program Files\LibreOffice\program\mergedlo.dll` inside a zero-capability Windows `AppContainer` (`TokenIsAppContainer = 1`, `TokenCapabilities = 0`, isolated hidden Win32 desktop, Job Object `KILL_ON_JOB_CLOSE`), streaming RGBA tiles for `.docx`, `.xlsx`, and `.pptx` with AutoRecovery, backups, macros, and export/print UNO commands disabled. |
| **Atomic Save & DEK Key Rotation** | Re-encrypts strictly in RAM with fresh CSPRNG nonces, optional DEK rotation (`POST /v1/keys/rotate`) with RAM-cached vault credentials (and JIT TOTP step-up when required), and optimistic-concurrency blind storage commits. |
| **Collectives Markdown Wiki** | Encrypted in-memory Markdown knowledge base supporting YAML frontmatter, callouts, tables, fenced code blocks, `[[wikilinks]]`, sidebar page hierarchy, Read/Split/Edit modes, and live key rotation. |
| **View-Only DLP Canvas Renderer** | Streams `.pdf` (PDF.js offline canvas) and `.png`/`.jpg`/`.webp` (WebGL2/Canvas) as raw binary `ArrayBuffer` bytes over IPC — zero Base64, zero `blob:` URLs, zero disk writes, with save/print/copy/context-menu/drag-drop/selection disabled. |
| **Dynamic Tamper-Resistant Watermark** | Server-verified diagonal overlay displaying user identity, client IP, capability mode, and live UTC timestamp inside a `MutationObserver`-guarded fail-closed overlay. |
| **Calm Lock Screen & Deterministic Memory Purge** | Clicking **Lock** (or signing out, switching workspaces, closing tabs, or exiting) tears down WebView canvases/workers and runs `PurgeRegistry` zeroization across all `VirtualLock`-pinned Rust `SecretBuffer` pages. |
| **Windows OS Hardening** | `SetWindowDisplayAffinity(WDA_MONITOR)` display-capture protection with readback verification, `VirtualLock` key pinning, zero-capability Windows `AppContainer` process isolation with per-session hidden desktop and scratch ACLs, ephemeral Windows Sandbox (`.wsb`) manifests, and VBS enclave bindings. |

---

## 1. Focused Sign-In Wizard & Zero-Knowledge Runtime Boundary

Launching Veil on Windows opens a calm, centered **Sign-In Wizard** inside the hardened Tauri v2 + WebView2 shell with strict CSP enforcement, zero ambient WebView network calls, frame-0 `WDA_MONITOR` display-capture protection, and an expandable **Connection settings** disclosure for server and blind-storage diagnostics.

![Veil Desktop Sign-In Wizard Step 1 with expanded Connection settings and active Protected pill on Windows](./images/windows-showcase/01-signin-wizard.png)

**What is shown:**
- **Minimalist authentication card:** Pairs Veil's geometric **V** mark with Email and Password inputs that clear synchronously from DOM memory before IPC dispatch.
- **Expandable Connection settings:** Shows the live Orchestration Server (`http://127.0.0.1:8443`), connected blind-storage backend (`Nextcloud (Local Folder) — Connected`), and active storage folder path without exposing technical jargon by default.
- **Ambient protection status:** Bottom-left green `Protected` shield pill confirms native Windows screen-capture protection (`WDA_MONITOR`) is verified from frame 0.

---

## 2. Mandatory RFC 6238 TOTP MFA Verification

After verifying the account password against `veil-server`, accounts with TOTP MFA enrolled advance automatically to **Step 2 of 3** in the Sign-In Wizard. Workspace discovery, encrypted manifest decryption, and document access stay fail-closed until a fresh 6-digit RFC 6238 authenticator code (with server-side per-timestep replay detection) is entered, followed by a single vault passphrase unlock (**Step 3 of 3**) that caches the unlocked keystore strictly in `VirtualLock`-pinned Rust RAM for the session.

![Veil Desktop Sign-In Wizard Step 2 showing 6-digit RFC 6238 TOTP verification boxes on Windows](./images/windows-showcase/02-totp-mfa-challenge.png)

**What is shown:**
- **Step progress indicator (`Step 2 of 3`):** Guides users through **Two-factor verification** with six dedicated numeric OTP inputs (`elena.vance@veil-demo.local`) and auto-advance/auto-submit ergonomics.
- **Fail-closed progression:** Workspaces and files remain completely inaccessible until TOTP verification and local Hybrid `X25519 + ML-KEM-768` keystore unlock succeed.

---

## 3. Light-First Workspace Hub, Encrypted VFS & Details Inspector

Once unlocked, Veil opens the redesigned light-first **Workspace Hub**, decrypting the selected workspace manifest strictly inside Rust via the local Argon2id-protected Post-Quantum Hybrid (`x25519-mlkem768`) device keystore (`win11-workstation-x64`).

![Redesigned Light-First Veil Workspace Hub with geometric V rail, color-coded file list, and Details inspector drawer on Windows](./images/windows-showcase/03-workspace-hub.png)

**What is shown:**
- **Left navigation rail:** Displays Veil's **V** mark, active workspace selector (`Windows Security Vault` with instant switching to `Incident Response Playbooks`), `My Files`, `Recent`, `Wiki`, and `Shared with me` views, plus quick access to the ambient `Protected` security modal and one-click `Lock`.
- **Clean, scannable file table:** Renders folder and file rows with color-coded format icons (`Wiki` folder, `.pptx`, `.txt`, `.xlsx`, `.docx`, `.png`, `.pdf`), sync status (`Synced`), human-readable sizes, effective `Editable` vs. `View only` access pills, `Ctrl+K` quick search, and `New` / `Upload` / `Reload` actions.
- **Collapsible Details inspector drawer:** Selecting `Windows_Security_Review.docx` opens a structured metadata sidebar showing the `End-to-end encrypted` badge, size (`3.8 KB`), manifest revision (`Workspace rev. 11`), workspace & owner (`Windows Security Vault · elena.vance@veil-demo.local`), effective access (`Editable`), virtual path (`/Windows_Security_Review.docx`), sync state, and primary `Open File` action.

Meanwhile, inspecting the blind-storage sync directory on Windows (`.dev-data\nextcloud-sync\Veil\`) confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk, and scanning all 13 opaque blobs for filenames, workspace names, emails, or plaintext sentinels returns **0 matches**:

```text
.dev-data\nextcloud-sync\Veil\ws_c2de2f95-4ea1-47ac-a668-59011c2a415a\blob_355adb71-ed92-48b5-872b-27b45c50b1f8     691 B
.dev-data\nextcloud-sync\Veil\ws_c2de2f95-4ea1-47ac-a668-59011c2a415a\blob_a83cc215-ad79-4f67-8713-0daedd51d84c     566 B
.dev-data\nextcloud-sync\Veil\ws_c2de2f95-4ea1-47ac-a668-59011c2a415a\blob_fa490d1f-8068-4ce1-bf31-66859a065954     555 B
.dev-data\nextcloud-sync\Veil\ws_f9e082b3-ea1e-499c-893b-8e48943b312b\blob_0906af8b-909c-41cb-b3a4-d43348a999cd    1590 B
.dev-data\nextcloud-sync\Veil\ws_f9e082b3-ea1e-499c-893b-8e48943b312b\blob_1d5d30ef-3e8c-45bd-86b3-00ab163ecbf1    3870 B
.dev-data\nextcloud-sync\Veil\ws_f9e082b3-ea1e-499c-893b-8e48943b312b\blob_2ad3c5c7-eef8-4651-aab2-c1cb72022d74     743 B
.dev-data\nextcloud-sync\Veil\ws_f9e082b3-ea1e-499c-893b-8e48943b312b\blob_2ebb18ce-b508-4f56-9b94-d76375491d43    8651 B
.dev-data\nextcloud-sync\Veil\ws_f9e082b3-ea1e-499c-893b-8e48943b312b\blob_367a5bcf-9afc-4e7f-b480-cc7ff56e06f2     708 B
.dev-data\nextcloud-sync\Veil\ws_f9e082b3-ea1e-499c-893b-8e48943b312b\blob_476fddbc-0a61-4a7c-adc1-c7177f21e779    8635 B
.dev-data\nextcloud-sync\Veil\ws_f9e082b3-ea1e-499c-893b-8e48943b312b\blob_79490803-9215-422d-a875-315991cd793d     846 B
.dev-data\nextcloud-sync\Veil\ws_f9e082b3-ea1e-499c-893b-8e48943b312b\blob_88e8de2d-ed84-416e-a455-b816be4e6349  121320 B
.dev-data\nextcloud-sync\Veil\ws_f9e082b3-ea1e-499c-893b-8e48943b312b\blob_d93e8b6e-4549-4ffa-a091-0d94dbc72a51    1463 B
.dev-data\nextcloud-sync\Veil\ws_f9e082b3-ea1e-499c-893b-8e48943b312b\blob_eaf20b74-f8fe-4946-9dd4-26756828e23b    5258 B
```

---

## 4. Ambient Security & Settings Modal

Clicking the ambient `Protected` pill anywhere in the Workspace Hub opens the unified **Security & Settings** modal (`Security & Encryption`, `Devices`, `Storage`, and `Appearance`), replacing wall-to-wall diagnostic banners with on-demand cryptographic and OS-hardening verification.

![Ambient Security & Settings modal verifying Post-Quantum protection, WDA_MONITOR screen protection, Windows AppContainer isolation, and Full Editor readiness](./images/windows-showcase/04-security-settings-modal.png)

**What is shown:**
- **Quantum Protection:** Green `Post-Quantum Protected` (`Hybrid quantum-resistant encryption active`) for the enrolled `x25519-mlkem768` keystore.
- **Encryption & OS Hardening:** Live status for `End-to-end encrypted (aes-256-gcm, chacha20-poly1305)`, `SCREEN PROTECTION: Active (1/1 window protected)`, `PROCESS ISOLATION: Active (windows_app_container)`, `DOCUMENT EDITOR: Full Editor Ready`, and active `OPEN DOCUMENTS` count, plus an on-demand **Verify Screen Protection** button.
- **Two-Factor Verification:** Reports active elevated verification window (`Active — elevated verification window is valid for 5 minutes`) with **Refresh Verification** for step-up operations.

---

## 5. Tabbed Sandboxed LibreOfficeKit (LOK) WYSIWYG Editor & Dynamic Watermark Overlay

Opening any editable Office document verifies the server's pinned Ed25519 capability claim, decrypts the AEAD payload strictly into `VirtualLock`-pinned Rust RAM, and opens a dedicated tab inside the single hardened desktop window backed by an isolated out-of-process `veil-lok-worker.exe` running inside a zero-capability Windows `AppContainer` (`TokenIsAppContainer = 1`, `TokenCapabilities = 0`, private hidden Win32 desktop, per-session scratch ACL, Job Object `KILL_ON_JOB_CLOSE`). LibreOfficeKit streams rendered RGBA tiles over anonymous IPC directly into the WebView2 `<canvas>` while AutoRecovery, backups, MRU history, macros, and export/print UNO commands stay blocked fail-closed.

### 5.1 `.docx` Document Rendering & Live Watermark Overlay

![Tabbed AppContainer LibreOfficeKit DOCX tile canvas editor with distraction-free header, formatting ribbon, and dynamic watermark overlay on Windows](./images/windows-showcase/05-lok-editor-docx-watermark.png)

**What is shown:**
- **Persistent top tab bar & distraction-free header:** Displays `Files | Windows_Security_Review.docx`, inline `Saved` status, `Find in document…`, ambient protection shield, `Share`, zoom selector, Split View toggle, and Focus Mode toggle.
- **LOK Writer canvas & ribbon:** Shows `DOCX`, green `Sandboxed`, purple `Watermark Verified`, `Save`, `Save & Rotate Key`, full formatting toolbar (`Liberation Sans`, `11`, bold/italic/underline/strikethrough, alignment, lists, table insert, zoom, `Fit Width`, `Page 1 / 3`), and a minimal bottom status bar (`Page 1 of 3 · 100%`, `End-to-end encrypted`, zoom slider).
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`elena.vance@veil-demo.local`, user ID, client IP `127.0.0.1`, `EDITABLE` mode, and live UTC timestamp) guarded by a fail-closed `MutationObserver`.

### 5.2 `.xlsx` Multi-Sheet Editing & Atomic Save with DEK Key Rotation

![Tabbed AppContainer LibreOfficeKit XLSX spreadsheet editor after atomic save and DEK key rotation on Windows](./images/windows-showcase/06-lok-editor-xlsx-key-rotation.png)

**What is shown:**
- **Multi-sheet Calc rendering in its own tab:** Opens `/Q4_Security_Budget.xlsx` alongside `Windows_Security_Review.docx` in the top tab strip, rendering the formula bar (`A1 fx Initiative`), styled column headers, evaluated `=SUM(...)` totals (`345,000`, `321,700`), number formatting buttons (`123`, `$`, `%`, `Wrap Text`), and sheet tabs (`Security_Budget`, `Platform_Matrix`).
- **Atomic Save & Key Rotation (`Save & Rotate Key`):** Re-encrypts the workbook strictly in RAM under a fresh `AES-256-GCM` Data Encryption Key (`Key v2 -> Key v3`) and fresh CSPRNG nonces using the RAM-cached vault session (zero repetitive passphrase prompts), revokes prior envelopes via `POST /v1/keys/rotate`, and commits an optimistic-concurrency write to blind storage — confirmed immediately by `Saved & key rotated (v3)` in the editor toolbar and the `Saved & key rotated` toast.

### 5.3 `.pptx` Multi-Slide Presentation Editor

![Tabbed AppContainer LibreOfficeKit PPTX slide deck editor with slide thumbnails and dynamic watermark overlay on Windows](./images/windows-showcase/07-lok-editor-pptx-slides.png)

**What is shown:**
- Opening `/Architecture_Review.pptx` in a third document tab spawns a fresh AppContainer-isolated `veil-lok-worker.exe` and renders interactive slide thumbnails (`1. Slide 1`, `2. Slide 2`, `3. Slide 3`), slide controls (`+ New Slide`, `Duplicate Slide`, `Delete Slide`, `Insert Text Box`), `Fit Width` (`75%`) slide scaling, and the bottom status bar (`Slide 1 of 3 · 75%`, `End-to-end encrypted`), protected throughout by the live dynamic watermark overlay.

---

## 6. Collectives Markdown Wiki (Encrypted In-Memory Knowledge Base)

Markdown files (`.md` / `.markdown`) open inside Veil's **Collectives Markdown Wiki** in their own document tab with zero external network fetches and zero temporary disk writes.

![Collectives Markdown Wiki in Split mode displaying encrypted page tree, tags, callouts, wikilinks, TOC, and dynamic watermark on Windows](./images/windows-showcase/08-markdown-wiki-collectives.png)

**What is shown:**
- **Workspace wiki navigation:** Sidebar displays the decrypted page hierarchy (`Post-Quantum-KEM`, `Windows Security Wiki`, `Windows-AppContainer`) with `+ New Page`, `+ New Subpage`, breadcrumb trail (`Windows Security Vault / Wiki / Windows Security Wiki`), YAML frontmatter tags (`#windows #architecture #zero-knowledge`), and an auto-generated **On This Page** table of contents.
- **Live Split editing & rich rendering:** Simultaneous Markdown editor toolbar (`H1`–`H3`, formatting, code blocks, checklists, callouts, tables, links) and rendered preview featuring GitHub-style `Important` callouts, resolved `[[wikilinks]]`, atomic **Save**, **Save & Rotate Key**, and bottom status bar (`145 words · Split`, `End-to-end encrypted`), all overlaid with the verified dynamic watermark.

---

## 7. Multi-Document Tab Bar & Side-by-Side Split View

Toggling **Split View** from the document header renders two live encrypted documents side-by-side inside the same `WDA_MONITOR`-protected window—even across completely different security engines—while keeping independent scrollbars, toolbars, watermarks, zoom controls, and status bars in each pane.

![Side-by-Side Split View rendering View-Only DLP PDF.js canvas alongside AppContainer LibreOfficeKit DOCX editor in one window on Windows](./images/windows-showcase/09-split-view-multi-document.png)

**What is shown:**
- **Unified multi-document tab strip:** `Files | Windows_Security_Review.docx | Zero_Knowledge_Compliance_Brief.pdf` remains accessible at the top of the single hardened desktop window.
- **Left pane (View-Only DLP PDF.js canvas):** Displays `Zero_Knowledge_Compliance_Brief.pdf` (`PDF Document`, `Protected · View-Only`, `1 / 2`, `Page 1 of 2 · View only · 100%`, `End-to-end encrypted`) with live watermark overlay.
- **Right pane (Sandboxed AppContainer LibreOfficeKit editor):** Simultaneously displays `Windows_Security_Review.docx` (`DOCX`, `Sandboxed`, `Watermark Verified`, `Fit Width` at `60%`, `Page 1 of 3 · 60%`, `End-to-end encrypted`) with its full formatting ribbon and independent save/key-rotation controls.

---

## 8. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 8.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted compliance brief with dynamic watermark on Windows](./images/windows-showcase/10-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** `PDF Document` and `Protected · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Multi-page navigation (`1 / 2`), zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), bottom status bar (`Page 1 of 2 · View only · 100%`, `End-to-end encrypted`), and single-click **Close** with zero filesystem or storage sync writes.
- **Server-verified watermark overlay:** Drawn directly over the rendered PDF canvas.

### 8.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying Windows zero-knowledge pipeline diagram with dynamic watermark](./images/windows-showcase/11-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/Windows_Zero_Knowledge_Pipeline.png` (`120,935 B`) routes through the `WebGL2 / Canvas Image Pipeline` under identical `Protected · View-Only` DLP enforcement, bottom status indicator (`Image · View only · 100%`, `End-to-end encrypted`), and tamper-resistant dynamic watermarking.

---

## 9. Calm Lock Screen & Deterministic `PurgeRegistry` Memory Zeroization

Clicking **Lock** (or signing out, closing the window, or exiting the app) immediately closes all document tabs, tears down WebView2 viewports/canvases, stops live workspace sync watchers, terminates every active sandboxed `veil-lok-worker.exe`, and runs Rust `PurgeRegistry::on_file_close()` across every active document session and `VirtualLock`-pinned `SecretBuffer`.

![Veil Desktop Calm Lock Screen on Windows confirming all decrypted documents have been cleared from memory](./images/windows-showcase/12-lock-screen-memory-purge.png)

**What is shown:**
- **Calm Lock Screen (`Welcome back — Unlock Veil`):** Displays the deterministic purge confirmation (`Veil is locked and decrypted documents have been cleared from memory.`), pre-fills only the account identity (`elena.vance@veil-demo.local`) with an empty password field, and offers **Continue to Unlock** or **Switch account**.
- **Active protection & purge confirmation:** The bottom-left `Protected` pill confirms `WDA_MONITOR` remains active while locked, paired with the `Veil locked` confirmation toast.

---

## 10. Windows OS Display-Capture Protection, AppContainer, Windows Sandbox & VBS Enclave Verification

Beyond the WebView2 UI, Veil enforces native Windows OS-level security boundaries via `crates/veil-sandbox` (see [docs/sandbox/windows-sandbox-and-vbs.md](./sandbox/windows-sandbox-and-vbs.md) and [docs/libreofficekit-setup.md](./libreofficekit-setup.md) for the full specifications):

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
         "updated_at": "2026-12-09T14:12:50.007957200Z"
       }
     ]
   }
   ```

   If `GetWindowDisplayAffinity` readback ever drifts or fails, `DisplayProtectionManager` immediately fails closed and purges all active document sessions.

2. **Zero-Capability Windows `AppContainer`, Isolated Desktop, Ephemeral `.wsb` Sandbox & VBS Enclave Integration Verification:**
   Running Veil's Windows sandbox integration suite locally verifies live zero-capability `AppContainer` profile isolation (`TokenIsAppContainer = 1`, `TokenCapabilities = 0`, per-session hidden Win32 desktop, per-session scratch ACLs, 64-bit process mitigations, Job Object clipboard/UI denial), hardened `.wsb` manifest validation, and VBS enclave X25519 envelope unwrap/purge flows:

   ```text
   $ cargo test -p veil-sandbox --test windows_sandbox_integration
   running 29 tests
   test windows_live_tests::appcontainer_child_probe ... ok
   test windows_live_tests::appcontainer_desktop_and_scratch_child_probe ... ok
   test windows_live_tests::windows_appcontainer_isolated_desktop_and_per_session_scratch_isolation_test ... ok
   test windows_live_tests::windows_appcontainer_live_denial_integration_test ... ok
   test windows_live_tests::windows_live_vbs_and_wsb_probes_execute_cleanly ... ok
   ...
   test result: ok. 27 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out
   ```

   *(The 2 ignored hardware-gated tests require a VBS/VSM-enabled host with a signed VBS enclave DLL and the optional `Containers-DisposableClientVM` Windows Sandbox feature enabled.)*

3. **Real Windows `LibreOfficeKit` Integration Verification (`.docx`, `.xlsx`, `.pptx` & `AppContainer`):**
   Running `real_lok_integration` locally against 64-bit LibreOffice 26 (`C:\Program Files\LibreOffice\program`) verifies end-to-end `.docx`, `.xlsx` (including formula evaluation `=SUM(A1:A2)` -> `30`), `.pptx` multi-slide previews, fail-closed UNO command guards, zero disk leakage, and live `AppContainer` execution:

   ```text
   $ $env:VEIL_LOK_PROGRAM_PATH="C:\Program Files\LibreOffice\program"; $env:VEIL_LOK_REQUIRE_REAL="1"; cargo test -p veil-lok-worker --test real_lok_integration
   running 2 tests
   test real_lok_worker_executes_inside_windows_appcontainer_with_isolated_desktop ... ok
   test real_lok_end_to_end_docx_xlsx_pptx_uno_guard_and_zero_disk_leakage ... ok

   test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
   ```

4. **Windows Memory Pinning (`VirtualLock`):**
   `crates/veil-crypto/src/memory.rs` pins cryptographic key material (`LockedBuffer` / `SecretBuffer`) in physical RAM via Win32 `VirtualLock` (expanding the process working-set quota as needed) so active WKEKs, DEKs, and Hybrid `X25519 + ML-KEM-768` private keys are kept out of the Windows pagefile (`pagefile.sys`) and deterministically zeroized on close/drop.

---

## 11. Reproducing Locally on Windows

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
