# Veil on Linux — Feature Showcase

This walkthrough showcases Veil's end-to-end zero-knowledge document workflow running locally on **Linux (`Fedora Linux 45 Workstation Edition`, `x86_64`, Kernel `7.2.11`)** against the full local stack:

- **Orchestration & Key Management Server (`veil-server`)** listening on `http://127.0.0.1:8443` backed by isolated containerized PostgreSQL (`127.0.0.1:15432`).
- **Blind Storage (`Nextcloud` + local sync directory)** storing exclusively opaque workspace directories (`ws_<uuid>`) and AEAD-encrypted blobs (`blob_<uuid>`) with zero plaintext filenames or extensions on disk.
- **Hardened Desktop Client (`veil-desktop`)** built with Tauri v2 + WebKitGTK, strict Content Security Policy (CSP), Post-Quantum Hybrid (`X25519 + ML-KEM-768`, FIPS 203) device keystores, `mlock` + `MADV_DONTDUMP` swap-pinned Rust memory (`SecretBuffer` + `PurgeRegistry`), Linux namespace-isolated LibreOfficeKit (`veil-lok-worker`) WYSIWYG tile-canvas editing, the Collectives Markdown Wiki, view-only DLP canvas rendering, and tamper-resistant dynamic watermarks.

> [!NOTE]
> **How these Linux screenshots were captured:** Unlike Windows (`SetWindowDisplayAffinity(WDA_MONITOR)`) and macOS (`NSWindowSharingNone`), Linux Wayland compositors and X11 servers do not expose a universal kernel-enforced window capture-masking API, so `veil-sandbox::display_capture` honestly reports `UnsupportedOnPlatform` underneath `DisplayProtectionEnforcement::PlatformAdaptive` (while still supporting `VEIL_DISPLAY_CAPTURE_ENFORCEMENT=strict` for fail-closed deployments). All UI screenshots below were captured directly from the live native Linux `veil-desktop` WebKitGTK process wired to the real Rust backend (`DesktopAppState`, `WorkspaceSyncManager`, `LokBridgeManager` + `veil-lok-worker`, `MarkdownWikiController`, `ViewerState`, `WatermarkState`) and live `veil-server`.

---

## Feature Summary

| Capability | Implementation on Linux |
| :--- | :--- |
| **Zero-Knowledge IPC Boundary** | Raw keys, passphrases, auth tokens, and decrypted document plaintexts stay in Rust memory (`#![forbid(unsafe_code)]` in `veil-desktop`); strict CSP (`default-src 'none'; script-src 'self'`), navigation lockdown, and popup denial (`NewWindowResponse::Deny`). |
| **Post-Quantum Hybrid KEM** | Keystore v2 combines classical `X25519` with NIST FIPS 203 `ML-KEM-768` via HKDF-SHA256 (`x25519-mlkem768`), enforcing no-downgrade wrapping (`--require-pq`) and surfacing live `Post-Quantum Protected` posture in the desktop shell. |
| **Mandatory TOTP MFA** | Password authentication transitions into `Verification Required` (`pending_totp`); workspace discovery and manifest decryption remain locked until a live 6-digit RFC 6238 TOTP code (with replay protection) is verified. |
| **Encrypted VFS & Live Sync** | Client-side manifest decryption builds the virtual folder/file tree with effective `Edit` vs. `View-Only (Format)` badges while blind storage observes only opaque `ws_*` / `blob_*` files. |
| **Sandboxed LibreOfficeKit Editor** | Out-of-process `veil-lok-worker` dynamically loads `/usr/lib64/libreoffice/program/libsofficeapp.so` inside Linux namespaces (`CLONE_NEWUSER`, `CLONE_NEWNS` + `pivot_root`, `CLONE_NEWPID`, empty `CLONE_NEWNET`, `cgroups v2` `memory.swap.max=0`), streaming RGBA tiles for `.docx`, `.xlsx`, and `.pptx` with AutoRecovery, backups, macros, and export/print UNO commands disabled. |
| **Atomic Save & DEK Key Rotation** | Re-encrypts strictly in RAM with fresh CSPRNG nonces, optional DEK rotation (`Key v1 -> Key v2` via `POST /v1/keys/rotate`), and optimistic-concurrency blind storage commits. |
| **Collectives Markdown Wiki** | Encrypted in-memory Markdown knowledge base supporting YAML frontmatter, callouts, tables, fenced code blocks, `[[wikilinks]]`, sidebar page hierarchy, Read/Split/Edit modes, and live key rotation. |
| **View-Only DLP Canvas Renderer** | Streams `.pdf` (PDF.js offline canvas) and `.png`/`.jpg`/`.webp` (WebGL2/Canvas) as raw binary `ArrayBuffer` bytes over IPC — zero Base64, zero `blob:` URLs, zero disk writes, with save/print/copy/context-menu/drag-drop/selection disabled. |
| **Dynamic Tamper-Resistant Watermark** | Server-verified diagonal overlay displaying user identity, client IP, capability mode, and live UTC timestamp inside a `MutationObserver`-guarded fail-closed overlay. |
| **Deterministic Memory Purge & Audit** | Session lock, logout, workspace switch, document close, or window exit triggers `PurgeRegistry` zeroization across `mlock` + `MADV_DONTDUMP` Rust `SecretBuffer` pages, continuously verified on Linux with Valgrind `memcheck` and `/proc/self/mem` sentinel scanning. |

---

## 1. Hardened Desktop Shell, Post-Quantum Posture & Zero-Knowledge Runtime Boundary

Launching Veil on Linux initializes the Tauri v2 + WebKitGTK shell with strict CSP enforcement (`End-to-End Encrypted`), zero ambient network calls from WebView JavaScript, live Linux namespace isolation detection, LibreOfficeKit discovery, and runtime telemetry from `veil-desktop` and `veil-core`.

![Veil Desktop initial unauthenticated runtime status and login screen on Linux](./images/linux-showcase/01-login-and-runtime-status.png)

**What is shown:**
- **Security & Connection card:** Reports host platform (`linux`), desktop version (`v0.1.0`), connected Orchestration Server (`http://127.0.0.1:8443`), supported AEAD cipher suites (`aes-256-gcm`, `chacha20-poly1305`), blind-storage sync readiness (`Connected`), active process isolation (`Active (linux_namespaces)`), LibreOfficeKit runtime discovery (`Full Editor Ready`), Post-Quantum protection readiness (`Ready`), and open document count (`0`).
- **Sign In to Veil card:** Password inputs are cleared synchronously in the DOM before IPC dispatch so credentials never linger in WebView memory.

---

## 2. Mandatory RFC 6238 TOTP MFA Step-Up Authentication

After verifying the account password against `veil-server`, accounts with TOTP MFA enrolled enter `Verification Required` (`pending_totp`) state. Workspace discovery, encrypted manifest decryption, and document access stay fail-closed until a fresh 6-digit RFC 6238 authenticator code is verified (with server-side per-timestep replay detection).

![Veil Desktop mandatory TOTP MFA challenge screen on Linux](./images/linux-showcase/02-totp-mfa-challenge.png)

**What is shown:**
- Top-bar lifecycle pill transitions to amber `Verification Required` and exposes **Lock** and **Sign Out** controls.
- **Quantum Protection** updates immediately to green `Post-Quantum Protected — Hybrid quantum-resistant encryption active` for the enrolled `x25519-mlkem768` device keystore.
- The **Two-Factor Verification** card displays the enrolled account (`maya.lin@veil-demo.local`), RBAC role (`admin`), active Linux device identifier (`fedora-workstation-x64`), and pending verification status while **Workspaces** and **Open Documents** remain locked.

---

## 3. Zero-Knowledge Workspace Discovery, Encrypted VFS & Live Sync

Once TOTP MFA succeeds, Veil discovers mounted opaque workspaces (`ws_<uuid>`) and unlocks the selected workspace manifest strictly inside Rust using the local Argon2id-protected Hybrid `X25519 + ML-KEM-768` device keystore (`fedora-workstation-x64`).

![Authenticated Workspace Browser showing decrypted virtual folder tree and live sync status on Linux](./images/linux-showcase/03-workspace-browser-tree.png)

**What is shown:**
- **Multi-workspace discovery:** Both `ws_6c7e02ec-48e5-475b-b329-1383ac7117a2` (*Platform Security Vault*, AES-256-GCM) and `ws_cebd8030-eeda-44e7-bdea-25aae9b42425` (*Incident Response Playbooks*, ChaCha20-Poly1305) are discovered automatically; switching workspaces deterministically purges all active document sessions.
- **Live sync & capability classification:** Header reports `● SYNCED Live Sync Active` alongside `Platform Security Vault` (`Editable`) and manifest summary (`7 folders · 9 files (7 editable, 2 view-only)`).
- **Effective permission badges:** Editable Office, Markdown, and text formats (`.docx`, `.xlsx`, `.pptx`, `.md`, `.txt`) surface `Edit` and `Open`, while view-only formats (`.pdf`, `.png`) automatically enforce `View-Only (Format)` and `View`.

Meanwhile, inspecting the blind-storage sync directory on Linux (`.dev-data/nextcloud-sync/Veil/`) confirms that **zero plaintext folder names, filenames, or extensions** ever exist on disk, and scanning all 13 opaque blobs for filenames or plaintext sentinels returns **0 matches**:

```text
.dev-data/nextcloud-sync/Veil/ws_6c7e02ec-48e5-475b-b329-1383ac7117a2/blob_02391032-826f-4e40-9c1b-8b85eeba6f5c     760 B
.dev-data/nextcloud-sync/Veil/ws_6c7e02ec-48e5-475b-b329-1383ac7117a2/blob_20a19ee8-9227-4a9c-b938-9e05875161e3    1635 B
.dev-data/nextcloud-sync/Veil/ws_6c7e02ec-48e5-475b-b329-1383ac7117a2/blob_2d1c46a2-a754-40c9-95c0-beace7da9b83    3078 B
.dev-data/nextcloud-sync/Veil/ws_6c7e02ec-48e5-475b-b329-1383ac7117a2/blob_3ca165a2-b1bb-4df2-b174-6eb4cf5b2541    5058 B
.dev-data/nextcloud-sync/Veil/ws_6c7e02ec-48e5-475b-b329-1383ac7117a2/blob_64a303ad-72b8-4a38-8f07-453a8dc71c47   20948 B
.dev-data/nextcloud-sync/Veil/ws_6c7e02ec-48e5-475b-b329-1383ac7117a2/blob_6af734a0-2d50-443d-9bf1-35fe709472ff  125561 B
.dev-data/nextcloud-sync/Veil/ws_6c7e02ec-48e5-475b-b329-1383ac7117a2/blob_959f76c4-4d95-4ee0-b670-4e9e4056ff61     937 B
.dev-data/nextcloud-sync/Veil/ws_6c7e02ec-48e5-475b-b329-1383ac7117a2/blob_cffd2014-a1c2-4434-b14c-b577b06a60cf    8232 B
.dev-data/nextcloud-sync/Veil/ws_6c7e02ec-48e5-475b-b329-1383ac7117a2/blob_f26141e3-ec2d-4e57-8174-ea061fdd936c    1846 B
.dev-data/nextcloud-sync/Veil/ws_6c7e02ec-48e5-475b-b329-1383ac7117a2/blob_faa71587-bc80-4bfe-90ac-4bf44719964d     714 B
.dev-data/nextcloud-sync/Veil/ws_cebd8030-eeda-44e7-bdea-25aae9b42425/blob_020f77c1-6fb3-47d2-97da-0de5af0ec769     620 B
.dev-data/nextcloud-sync/Veil/ws_cebd8030-eeda-44e7-bdea-25aae9b42425/blob_14ced550-4107-4a02-b239-3511b1c1226e     566 B
.dev-data/nextcloud-sync/Veil/ws_cebd8030-eeda-44e7-bdea-25aae9b42425/blob_4c441829-a3bf-43e1-a520-2c1c51350f39     630 B
```

---

## 4. Sandboxed LibreOfficeKit (LOK) WYSIWYG Tile Canvas Editor & Dynamic Watermark Overlay

Opening an editable Office document verifies the server's pinned Ed25519 capability claim, decrypts the AEAD payload strictly into `mlock`-pinned Rust RAM, and spawns an isolated out-of-process `veil-lok-worker` inside Linux namespaces (`CLONE_NEWUSER`, `CLONE_NEWNS` + `pivot_root`, `CLONE_NEWPID`, empty `CLONE_NEWNET`, `cgroups v2` `memory.swap.max=0`). LibreOfficeKit streams rendered RGBA tiles over anonymous IPC directly into the WebView `<canvas>` while AutoRecovery, backups, MRU history, macros, and export/print UNO commands stay blocked fail-closed.

### 4.1 `.docx` Document Rendering & Live Watermark Overlay

![Sandboxed LibreOfficeKit DOCX tile canvas editor with formatting ribbon and dynamic watermark overlay on Linux](./images/linux-showcase/04-lok-editor-docx-watermark.png)

**What is shown:**
- **Open Documents session card:** Confirms `/Engineering/Linux_Security_Review.docx` (`2714 B · Editable`), `Encrypted · aes-256-gcm · Key v1`, `Watermark Verified`, and `Editing in Office` (with fallback access to `Basic Editor` and single-click `Close`).
- **LOK Writer canvas & ribbon:** Displays `DOCX`, green `Sandboxed`, purple `Watermark Verified`, `Saved`, rich formatting controls (`Liberation Sans`, `11`, bold/italic/underline/strikethrough, alignment, lists, table insert, zoom, `Fit Width`, `Page 1 / 2`), and crisp WYSIWYG rendering of the decrypted document.
- **Dynamic tamper-resistant watermark:** Diagonal overlay renders the server-verified identity (`maya.lin@veil-demo.local`, user ID, client IP `127.0.0.1`, `EDITABLE` mode, and live UTC timestamp) guarded by a fail-closed `MutationObserver`.

### 4.2 `.xlsx` Multi-Sheet Editing & Atomic Save with DEK Key Rotation

![Sandboxed LibreOfficeKit XLSX spreadsheet editor after atomic save and DEK key rotation from v1 to v2 on Linux](./images/linux-showcase/05-lok-editor-xlsx-key-rotation.png)

**What is shown:**
- **Multi-sheet Calc rendering:** Renders `/Finance/Q4_Security_Budget.xlsx` with the live formula bar (`A1 fx Initiative`), styled column headers, evaluated `=SUM(...)` totals (`345000`, `321700`), number formatting buttons (`123`, `$`, `%`, `Wrap Text`), and sheet tabs (`Security_Budget`, `Platform_Matrix`).
- **Atomic Save & Key Rotation (`Save & Rotate Key`):** Re-encrypts the workbook strictly in RAM under a fresh `AES-256-GCM` Data Encryption Key (`Key v1 -> Key v2`) and fresh CSPRNG nonces, revokes prior envelopes via `POST /v1/keys/rotate`, and commits an optimistic-concurrency write to blind storage — confirmed immediately by `Saved & key rotated (v2)` in the editor bar and `Encrypted · aes-256-gcm · Key v2` in the Open Documents card.

### 4.3 `.pptx` Multi-Slide Presentation Editor

![Sandboxed LibreOfficeKit PPTX slide deck editor with slide thumbnails and dynamic watermark overlay on Linux](./images/linux-showcase/06-lok-editor-pptx-slides.png)

**What is shown:**
- Opening `/Board/Architecture_Review.pptx` purges the previous editor session, streams the presentation into the sandboxed `veil-lok-worker`, and renders interactive slide thumbnails (`1. Slide 1`, `2. Slide 2`, `3. Slide 3`), slide controls (`+ New Slide`, `Duplicate Slide`, `Delete Slide`, `Insert Text Box`), and `Fit Width` (`61%`) slide scaling protected by the live watermark overlay.

---

## 5. Collectives Markdown Wiki (Encrypted In-Memory Knowledge Base)

Markdown files (`.md` / `.markdown`) open directly inside Veil's **Collectives Markdown Wiki** with zero external network fetches and zero temporary disk writes.

![Collectives Markdown Wiki in Split mode displaying encrypted page tree, tags, callouts, wikilinks, and dynamic watermark on Linux](./images/linux-showcase/07-markdown-wiki-collectives.png)

**What is shown:**
- **Workspace wiki navigation:** Sidebar displays the decrypted page hierarchy (`Linux-Sandbox`, `Platform Security Wiki`, `Post-Quantum-KEM`) with `+ New Page`, `+ New Subpage`, breadcrumb trail (`Platform Security Vault / Wiki / Platform Security Wiki`), YAML frontmatter tags (`#linux #architecture #zero-knowledge`), and an auto-generated **On This Page** table of contents.
- **Live Split editing & rich rendering:** Simultaneous Markdown editor toolbar (`H1`–`H3`, formatting, code blocks, checklists, callouts, tables, links) and rendered preview featuring GitHub-style `Important` callouts, resolved `[[wikilinks]]`, atomic **Save**, and **Save & Rotate Key**, all overlaid with the verified dynamic watermark.

---

## 6. View-Only DLP Canvas Renderer (`.pdf` & Images)

View-only documents (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`) never enter the editor runtime and are never written to disk, browser caches, `blob:` URLs, or Base64 strings. Rust validates the extension, MIME type, and payload magic bytes, then streams raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is zeroed (`fill(0)`) immediately after canvas decode.

### 6.1 PDF.js Offline Canvas Viewer with DLP Controls

![Secure View-Only PDF.js offline canvas renderer displaying encrypted compliance brief with dynamic watermark on Linux](./images/linux-showcase/08-view-only-pdf-dlp-canvas.png)

**What is shown:**
- **DLP lockdown badges:** `PDF Document` and `Protected · View-Only` — save, print, clipboard copy, context menu, drag-and-drop, and text selection are blocked across the viewport.
- **Interactive pagination & zoom:** Multi-page navigation (`1 / 2`), zoom controls (`Zoom -`, `100%`, `Zoom +`, `Reset`), and single-click **Close** with zero filesystem or storage sync writes.
- **Server-verified watermark overlay:** Drawn directly over the rendered PDF canvas.

### 6.2 WebGL2 / Canvas Image Pipeline

![Secure View-Only WebGL2 and Canvas image renderer displaying Linux zero-knowledge pipeline diagram with dynamic watermark](./images/linux-showcase/09-view-only-image-webgl-canvas.png)

**What is shown:**
- Opening `/Diagrams/Linux_Zero_Knowledge_Pipeline.png` (`125,176 B`) routes through the `WebGL2 / Canvas Image Pipeline` under identical `Protected · View-Only` DLP enforcement and tamper-resistant dynamic watermarking.

---

## 7. Deterministic Session Lock & `PurgeRegistry` Memory Zeroization

Clicking **Lock** (or signing out, closing the window, or exiting the app) immediately tears down all WebView viewports/canvases, stops live workspace sync watchers, terminates any active sandboxed `veil-lok-worker`, and runs Rust `PurgeRegistry::on_file_close()` across every active document session and `SecretBuffer`.

![Veil Desktop locked session state on Linux confirming purged document sessions and scrubbed memory](./images/linux-showcase/10-session-lock-memory-purge.png)

**What is shown:**
- Top-bar status transitions to `Locked` and displays the deterministic purge confirmation banner:
  `Session locked. All open documents have been cleared from memory.`
- `OPEN DOCUMENTS` resets to `0`, all RAM session tokens and decrypted buffers are wiped, and re-authentication is required to re-unlock any workspace.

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
make desktop-run

# 4. Run the Linux kernel namespace, seccomp-bpf, cgroups v2, and MAC integration suite
cargo test -p veil-sandbox --test linux_sandbox_integration

# 5. Run the automated Valgrind memcheck & Linux /proc/self/mem memory-scrubbing suite
make verify-memory
```
