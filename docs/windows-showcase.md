# Veil on Windows — Feature Showcase

This walkthrough showcases Veil's end-to-end zero-knowledge document workflow running locally on **Windows 11 (`x86_64`)** against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated Docker PostgreSQL (`127.0.0.1:15432`).
- **Blind Storage (`Nextcloud` + local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Hardened Desktop Client (`veil-desktop`)** built with Tauri v2 + Windows WebView2, strict Content Security Policy (CSP), Post-Quantum Hybrid (`X25519 + ML-KEM-768`, FIPS 203) device keystores, swap-pinned Rust memory (`VirtualLock` + `SecretBuffer` + `PurgeRegistry`), zero-capability Windows `AppContainer`-isolated LibreOfficeKit (`veil-lok-worker`) WYSIWYG tile-canvas editing, the Collectives Markdown Wiki, view-only DLP canvas rendering, tamper-resistant dynamic watermarks, and native Windows OS display-capture protection (`WDA_MONITOR`).

> [!NOTE]
> **Why native OS screen capture is blocked on `veil-desktop`:** On Windows, Veil enforces `SetWindowDisplayAffinity(WDA_MONITOR)` fail-closed from frame 0 and re-verifies via `GetWindowDisplayAffinity` on window creation, focus, move, resize, and scale-factor changes (see [Section 8](#8-windows-os-display-capture-protection-appcontainer-windows-sandbox--vbs-enclave-verification)). Because Windows DWM renders protected windows as solid black to Snipping Tool, `BitBlt`, and screen-sharing apps, the UI screenshots below were captured from the live local Windows debug build via WebView2's built-in DevTools (`cfg!(debug_assertions)`) wired to the real `veil-desktop` Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `LokBridgeManager` + `veil-lok-worker`, `MarkdownWikiController`, `ViewerState`, `WatermarkState`) and live `veil-server` without weakening `WDA_MONITOR`.

---

## Feature Summary

| Capability | Implementation on Windows |
| :--- | :--- |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in Rust memory (`#![forbid(unsafe_code)]` in `veil-desktop`); strict CSP (`default-src 'none'; script-src 'self'`), navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **Post-Quantum Hybrid KEM** | Keystore v2 combines classical `X25519` with NIST FIPS 203 `ML-KEM-768` via HKDF-SHA256 (`x25519-mlkem768`), enforcing no-downgrade wrapping (`--require-pq`) and surfacing live `Post-Quantum Protected` posture in the desktop shell. |
| **Mandatory TOTP MFA** | Password authentication transitions into `Verification Required` (`pending_totp`); workspace discovery and manifest decryption remain locked until a live 6-digit RFC 6238 TOTP code (with replay protection) is verified. |
| **Encrypted VFS & Live Sync** | Client-side manifest decryption builds the virtual folder/file tree with effective `Edit` vs. `View-Only (Format)` badges while blind storage observes only opaque `ws_*` / `blob_*` files. |
| **Sandboxed LibreOfficeKit Editor** | Out-of-process `veil-lok-worker.exe` dynamically loads `C:\Program Files\LibreOffice\program\mergedlo.dll` inside a zero-capability Windows `AppContainer` (`TokenIsAppContainer = 1`, `TokenCapabilities = 0`, isolated hidden Win32 desktop, Job Object `KILL_ON_JOB_CLOSE`), streaming RGBA tiles for `.docx`, `.xlsx`, and `.pptx` with AutoRecovery, backups, macros, and export/print UNO commands disabled. |
| **Atomic Save & DEK Key Rotation** | Re-encrypts strictly in RAM with fresh CSPRNG nonces, optional DEK rotation (`Key v1 -> Key v2` via `POST /v1/keys/rotate`), and optimistic-concurrency blind storage commits. |
| **Collectives Markdown Wiki** | Encrypted in-memory Markdown knowledge base supporting YAML frontmatter, callouts, tables, fenced code blocks, `[[wikilinks]]`, sidebar page hierarchy, Read/Split/Edit modes, and live key rotation. |
| **View-Only DLP Canvas Renderer** | Streams `.pdf` (PDF.js offline canvas) and `.png`/`.jpg`/`.webp` (WebGL2/Canvas) as raw binary `ArrayBuffer` bytes over IPC — zero Base64, zero `blob:` URLs, zero disk writes, with save/print/copy/context-menu/drag-drop/selection disabled. |
| **Dynamic Tamper-Resistant Watermark** | Server-verified diagonal overlay displaying user identity, client IP, capability mode, and live UTC timestamp inside a `MutationObserver`-guarded fail-closed overlay. |
| **Deterministic Memory Purge** | Session lock, logout, workspace switch, document close, or window exit triggers `PurgeRegistry` zeroization across all `VirtualLock`-pinned Rust `SecretBuffer` pages and wipes WebView canvases/inputs. |
| **Windows OS Hardening** | `SetWindowDisplayAffinity(WDA_MONITOR)` display-capture protection with readback verification, `VirtualLock` key pinning, zero-capability Windows `AppContainer` process isolation with per-session hidden desktop and scratch ACLs, ephemeral Windows Sandbox (`.wsb`) manifests, and VBS enclave bindings. |

---

## 1. Hardened Desktop Shell, Post-Quantum Posture & Zero-Knowledge Runtime Boundary

Launching Veil on Windows initializes the Tauri v2 + WebView2 shell with strict CSP enforcement (`End-to-End Encrypted`), zero ambient network calls from WebView JavaScript, frame-0 `WDA_MONITOR` display-capture protection, live Windows `AppContainer` isolation detection, LibreOfficeKit discovery, and runtime telemetry from `veil-desktop` and `veil-core`.

![Veil Desktop initial unauthenticated runtime status and login screen on Windows](./images/windows-showcase/01-login-and-runtime-status.png)

**What is shown:**
- **Security & Connection card:** Reports host platform (`windows`), desktop version (`v0.1.0`), connected Orchestration Server (`http://127.0.0.1:8443`), supported AEAD cipher suites (`aes-256-gcm`, `chacha20-poly1305`), blind-storage sync readiness (`Connected`), active OS screen protection (`Active (1/1 window protected)`), active process isolation (`Active (windows_app_container)`), LibreOfficeKit runtime discovery (`Full Editor Ready`), Post-Quantum protection readiness (`Ready`), and open document count (`0`).
- **Sign In to Veil card:** Password inputs are cleared synchronously in the DOM before IPC dispatch so credentials never linger in WebView memory.

---

## 2. Mandatory RFC 6238 TOTP MFA Step-Up Authentication

After verifying the account password against `veil-server`, accounts with TOTP MFA enrolled enter `Verification Required` (`pending_totp`) state. Workspace discovery, encrypted manifest decryption, and document access stay fail-closed until a fresh 6-digit RFC 6238 authenticator code is verified (with server-side per-timestep replay detection).

![Veil Desktop mandatory TOTP MFA challenge screen on Windows](./images/windows-showcase/02-totp-mfa-challenge.png)

**What is shown:**
- Top-bar lifecycle pill transitions to amber `Verification Required` and exposes **Lock** and **Sign Out** controls.
- **Quantum Protection** updates immediately to green `Post-Quantum Protected — Hybrid quantum-resistant encryption active` for the enrolled `x25519-mlkem768` device keystore.
- The **Two-Factor Verification** card displays the enrolled account (`elena.vance@veil-demo.local`), RBAC role (`admin`), active Windows device identifier (`win11-workstation-x64`), and pending verification status while **Workspaces** and **Open Documents** remain locked.

---

## 3. Zero-Knowledge Workspace Discovery, Encrypted VFS & Live Sync

Once TOTP MFA succeeds, Veil discovers mounted opaque workspaces (`ws_<uuid>`) and unlocks the selected workspace manifest strictly inside Rust using the local Argon2id-protected Hybrid `X25519 + ML-KEM-768` device keystore (`win11-workstation-x64`).

![Authenticated Workspace Browser showing decrypted virtual folder tree and live sync status on Windows](./images/windows-showcase/03-workspace-browser-tree.png)

**What is shown:**
- **Multi-workspace discovery:** Both `ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace` (*Windows Security Vault*, AES-256-GCM) and `ws_81b6918d-a204-48b4-bdbc-a4f723629e1f` (*Incident Response Playbooks*, ChaCha20-Poly1305) are discovered automatically; switching workspaces deterministically purges all active document sessions.
- **Live sync & capability classification:** Header reports `● SYNCED Live Sync Active` alongside `Windows Security Vault` (`Editable`) and manifest summary (`7 folders · 9 files (7 editable, 2 view-only)`).
- **Effective permission badges:** Editable Office, Markdown, and text formats (`.docx`, `.xlsx`, `.pptx`, `.md`, `.txt`) surface `Edit` and `Open`, while view-only formats (`.pdf`, `.png`) automatically enforce `View-Only (Format)` and `View`.

Meanwhile, inspecting the blind-storage sync directory on Windows (`.dev-data\nextcloud-sync\Veil\`) confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk, and scanning all 13 opaque blobs for filenames or plaintext sentinels returns **0 matches**:

```text
.dev-data\nextcloud-sync\Veil\ws_81b6918d-a204-48b4-bdbc-a4f723629e1f\blob_32c3d162-a6b3-4a2d-b906-8b0c39835159     566 B
.dev-data\nextcloud-sync\Veil\ws_81b6918d-a204-48b4-bdbc-a4f723629e1f\blob_3849f336-7b7e-4415-b57c-8791a902dc35     555 B
.dev-data\nextcloud-sync\Veil\ws_81b6918d-a204-48b4-bdbc-a4f723629e1f\blob_4142cb05-7e99-4239-a306-ec7c79325bfa     691 B
.dev-data\nextcloud-sync\Veil\ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace\blob_00a9ee3b-4e00-44bb-b178-db2d58f6205f     743 B
.dev-data\nextcloud-sync\Veil\ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace\blob_07a07cb8-4fb8-435e-8adb-0ca412194bcd    1463 B
.dev-data\nextcloud-sync\Veil\ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace\blob_302e7bbb-25a1-4176-887f-3c661a762bbe     708 B
.dev-data\nextcloud-sync\Veil\ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace\blob_7e6c6320-2b6c-4fbb-ac5a-cf21eec508a2    8635 B
.dev-data\nextcloud-sync\Veil\ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace\blob_900043e9-405c-46a9-9494-208328aae5cc    8336 B
.dev-data\nextcloud-sync\Veil\ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace\blob_982a873c-14e8-43b2-ac25-9598fcbea163    1846 B
.dev-data\nextcloud-sync\Veil\ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace\blob_dbb6e5d0-cd66-4447-b0d0-25faaa566d53     846 B
.dev-data\nextcloud-sync\Veil\ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace\blob_dbfd73dc-0ce6-485d-97d0-a4fe78123004    5258 B
.dev-data\nextcloud-sync\Veil\ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace\blob_e6af5806-8328-49ea-9e8d-43f774b40d03    3870 B
.dev-data\nextcloud-sync\Veil\ws_fa4e2405-2fb4-4d9c-904e-1064769d2ace\blob_f645a609-9a0a-4a2f-949f-9512b20e2977  121320 B
```

---

## 4. Sandboxed LibreOfficeKit (LOK) WYSIWYG Tile Canvas Editor & Dynamic Watermark Overlay

Opening an editable Office document verifies the server's pinned Ed25519 capability claim, decrypts the AEAD payload strictly into `VirtualLock`-pinned Rust RAM, and spawns an isolated out-of-process `veil-lok-worker.exe` inside a zero-capability Windows `AppContainer` (`TokenIsAppContainer = 1`, `TokenCapabilities = 0`, private hidden Win32 desktop, per-session scratch ACL, Job Object `KILL_ON_JOB_CLOSE`). LibreOfficeKit streams rendered RGBA tiles over anonymous IPC directly into the WebView2 `<canvas>` while AutoRecovery, backups, MRU history, macros, and export/print UNO commands stay blocked fail-closed.

### 4.1 `.docx` Document Rendering & Live Watermark Overlay

![Sandboxed LibreOfficeKit DOCX tile canvas editor with formatting ribbon and dynamic watermark overlay on Windows](./images/windows-showcase/04-lok-editor-docx-watermark.png)

**What is shown:**
- **Open Documents session card:** Confirms `/Engineering/Windows_Security_Review.docx` (`3506 B · Editable`), `Encrypted · aes-256-gcm · Key v1`, `Watermark Verified`, and `Editing in Office` (with fallback access to `Basic Editor` and single-click `Close`).
- **LOK Writer canvas & ribbon:** Displays `DOCX`, green `Sandboxed`, purple `Watermark Verified`, `Saved`, rich formatting controls (`Liberation Sans`, `11`, bold/italic/underline/strikethrough, alignment, lists, table insert, zoom, `Fit Width`, `Page 1 / 3`), and crisp WYSIWYG rendering of the decrypted document.
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`elena.vance@veil-demo.local`, user ID, client IP `127.0.0.1`, `EDITABLE` mode, and live UTC timestamp) guarded by a fail-closed `MutationObserver`.

### 4.2 `.xlsx` Multi-Sheet Editing & Atomic Save with DEK Key Rotation

![Sandboxed LibreOfficeKit XLSX spreadsheet editor after atomic save and DEK key rotation from v1 to v2 on Windows](./images/windows-showcase/05-lok-editor-xlsx-key-rotation.png)

**What is shown:**
- **Multi-sheet Calc rendering:** Renders `/Finance/Q4_Security_Budget.xlsx` with the live formula bar (`A1 fx Initiative`), styled column headers, evaluated `=SUM(...)` totals (`345,000`, `321,700`), number formatting buttons (`123`, `$`, `%`, `Wrap Text`), and sheet tabs (`Security_Budget`, `Platform_Matrix`).
- **Atomic Save & Key Rotation (`Save & Rotate Key`):** Re-encrypts the workbook strictly in RAM under a fresh `AES-256-GCM` Data Encryption Key (`Key v1 -> Key v2`) and fresh CSPRNG nonces, revokes prior envelopes via `POST /v1/keys/rotate`, and commits an optimistic-concurrency write to blind storage — confirmed immediately by `Saved & key rotated (v2)` in the editor bar and `Encrypted · aes-256-gcm · Key v2` in the Open Documents card.

### 4.3 `.pptx` Multi-Slide Presentation Editor

![Sandboxed LibreOfficeKit PPTX slide deck editor with slide thumbnails and dynamic watermark overlay on Windows](./images/windows-showcase/06-lok-editor-pptx-slides.png)

**What is shown:**
- Opening `/Board/Architecture_Review.pptx` streams the presentation into a fresh AppContainer-isolated `veil-lok-worker.exe` and renders interactive slide thumbnails (`1. Slide 1`, `2. Slide 2`, `3. Slide 3`), slide controls (`+ New Slide`, `Duplicate Slide`, `Delete Slide`, `Insert Text Box`), and `Fit Width` (`60%`) slide scaling protected by the live watermark overlay.

---

## 5. Collectives Markdown Wiki (Encrypted In-Memory Knowledge Base)

Markdown files (`.md` / `.markdown`) open directly inside Veil's **Collectives Markdown Wiki** with zero external network fetches and zero temporary disk writes.

![Collectives Markdown Wiki in Split mode displaying encrypted page tree, tags, callouts, wikilinks, and dynamic watermark on Windows](./images/windows-showcase/07-markdown-wiki-collectives.png)

**What is shown:**
- **Workspace wiki navigation:** Sidebar displays the decrypted page hierarchy (`Post-Quantum-KEM`, `Windows Security Wiki`, `Windows-AppContainer`) with `+ New Page`, `+ New Subpage`, breadcrumb trail (`Windows Security Vault / Wiki / Windows Security Wiki`), YAML frontmatter tags (`#windows #architecture #zero-knowledge`), and an auto-generated **On This Page** table of contents.
- **Live Split editing & rich rendering:** Simultaneous Markdown editor toolbar (`H1`–`H3`, formatting, code blocks, checklists, callouts, tables, links) and rendered preview featuring GitHub-style `Important` callouts, resolved `[[wikilinks]]`, atomic **Save**, and **Save & Rotate Key**, all overlaid with the verified dynamic watermark.

---

## 6. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 6.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted compliance brief with dynamic watermark on Windows](./images/windows-showcase/08-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** `PDF Document` and `Protected · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Multi-page navigation (`1 / 2`), zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), and single-click **Close** with zero filesystem or storage sync writes.
- **Server-verified watermark overlay:** Drawn directly over the rendered PDF canvas.

### 6.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying Windows zero-knowledge pipeline diagram with dynamic watermark](./images/windows-showcase/09-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/Diagrams/Windows_Zero_Knowledge_Pipeline.png` (`120,935 B`) routes through the `WebGL2 / Canvas Image Pipeline` under identical `Protected · View-Only` DLP enforcement and tamper-resistant dynamic watermarking.

---

## 7. Deterministic Session Lock & `PurgeRegistry` Memory Zeroization

Clicking **Lock** (or signing out, closing the window, or exiting the app) immediately tears down all WebView2 viewports/canvases, stops live workspace sync watchers, terminates any active sandboxed `veil-lok-worker.exe`, and runs Rust `PurgeRegistry::on_file_close()` across every active document session and `VirtualLock`-pinned `SecretBuffer`.

![Veil Desktop locked session state on Windows confirming purged document sessions and scrubbed memory](./images/windows-showcase/10-session-lock-memory-purge.png)

**What is shown:**
- Top-bar status transitions to `Locked` and displays the deterministic purge confirmation banner:
  `Session locked. All open documents have been cleared from memory.`
- `OPEN DOCUMENTS` resets to `0`, all RAM session tokens and decrypted buffers are wiped, and re-authentication is required to re-unlock any workspace.

---

## 8. Windows OS Display-Capture Protection, AppContainer, Windows Sandbox & VBS Enclave Verification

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
         "updated_at": "2026-12-08T20:22:39.580540300Z"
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

## 9. Reproducing Locally on Windows

```powershell
# 1. Start isolated Docker PostgreSQL (127.0.0.1:15432) and Nextcloud (127.0.0.1:8088)
make dev-up

# 2. Start the Veil Orchestration Server (127.0.0.1:8443)
make server-run

# 3. Build the desktop UI bundle, veil-lok-worker.exe, and launch Veil natively on Windows
#    (Ensure 64-bit LibreOffice is installed at C:\Program Files\LibreOffice\program;
#     see docs/libreofficekit-setup.md)
make desktop-run

# 4. Run the Windows AppContainer, .wsb, and VBS enclave integration suite
cargo test -p veil-sandbox --test windows_sandbox_integration

# 5. Run the real Windows LibreOfficeKit (.docx, .xlsx, .pptx, AppContainer) suite
$env:VEIL_LOK_PROGRAM_PATH = "C:\Program Files\LibreOffice\program"
$env:VEIL_LOK_REQUIRE_REAL = "1"
cargo test -p veil-lok-worker --test real_lok_integration
```
