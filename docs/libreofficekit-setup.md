# LibreOfficeKit (LOK) Local Development & Sidecar Packaging Setup

Veil Desktop renders `.docx`, `.xlsx`, and `.pptx` documents inside an interactive WYSIWYG tiled `<canvas>` surface powered by an out-of-process, OS-sandboxed `veil-lok-worker` binary (`crates/veil-lok-worker`, see `docs/adr/ADR-002-libreofficekit-tile-canvas-editor.md`).

- **`crates/veil-desktop` remains strictly `#![forbid(unsafe_code)]`** — all dynamic library loading (`dlopen` / `LoadLibraryExW`) and `LibreOfficeKit` C ABI calls stay quarantined inside `crates/veil-lok-worker/src/ffi.rs`.
- **Zero compile-time LibreOffice SDK dependency** — `veil-lok-worker` dynamically loads `libsofficeapp` / `libmergedlo` (`sofficeapp.dll` / `mergedlo.dll` on Windows) at runtime.
- **Zero LibreOffice dependency for `.txt` / `.md` / `.pdf` / images** — plain text files use the lightweight in-memory text editor, `.md`/`.markdown` files use the Collectives Markdown Wiki, and view-only PDF/images use the DLP Secure Viewer.
- **Graceful fallback when LibreOffice is absent** — if no LibreOffice runtime is installed on a workstation, Veil displays a non-blocking setup posture notice and allows editing `.docx`/`.xlsx`/`.pptx` via the pure-Rust in-memory OOXML fallback engine.

---

## 1. Runtime & Worker Discovery Precedence

### LibreOfficeKit `program` Directory (`veil_lok_worker::discover_libreoffice_program_path`)
1. **`VEIL_LOK_PROGRAM_PATH` environment variable** (explicit override; validated absolute, non-traversal, non-symlink directory containing `libsofficeapp.*` or `libmergedlo.*`). **Fails closed** if set to an invalid path (never silently falls back).
2. **Bundled application resource sidecar:** `<app_resources>/libreoffice/program` (resolved via Tauri's `app.path().resource_dir()`).
3. **Verified OS system install locations:**
   - **Linux:** `/usr/lib/libreoffice/program`, `/usr/lib64/libreoffice/program`
   - **macOS:** `/Applications/LibreOffice.app/Contents/Frameworks`
   - **Windows:** `C:\Program Files\LibreOffice\program`

### `veil-lok-worker` Executable (`veil_desktop::lok_bridge::discover_worker_binary`)
1. **`VEIL_LOK_WORKER_BIN` environment variable** (validated absolute, non-traversal, non-symlink executable; **fails closed** if invalid).
2. **Bundled application resources:** `<app_resources>/bin/veil-lok-worker[.exe]` or `<app_resources>/veil-lok-worker[.exe]`.
3. **Sibling of `veil-desktop` executable:** `<exe_dir>/veil-lok-worker[.exe]` (and `<exe_dir>/../veil-lok-worker[.exe]` during `cargo test`).

---

## 2. Local Development Setup

### Linux (Ubuntu / Debian)
Install headless LibreOffice packages and core fonts (no X11/Wayland GUI desktop dependencies required):

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  libreoffice-core-nogui \
  libreoffice-writer-nogui \
  libreoffice-calc-nogui \
  libreoffice-impress-nogui \
  fonts-dejavu-core
```

Verify the runtime library is present:
```bash
ls -lh /usr/lib/libreoffice/program/libmergedlo.so /usr/lib/libreoffice/program/libsofficeapp.so
```

Build both `veil-lok-worker` and `veil-desktop`:
```bash
npm --prefix crates/veil-desktop/ui ci
npm --prefix crates/veil-desktop/ui run build
cargo build -p veil-lok-worker --bins
cargo build -p veil-desktop
```

Run with explicit or automatic discovery:
```bash
VEIL_LOK_PROGRAM_PATH=/usr/lib/libreoffice/program cargo run -p veil-desktop
```

### Linux (Fedora / RHEL / Arch)
- **Fedora / RHEL:** `sudo dnf install libreoffice-core libreoffice-writer libreoffice-calc libreoffice-impress dejavu-sans-fonts` (typically `/usr/lib64/libreoffice/program`)
- **Arch Linux:** `sudo pacman -S libreoffice-fresh ttf-dejavu` (typically `/usr/lib/libreoffice/program`)

### macOS (Apple Silicon & Intel)
1. Install LibreOffice:
   ```bash
   brew install --cask libreoffice
   ```
   Or download the signed `.dmg` from `https://www.libreoffice.org` and drag `LibreOffice.app` into `/Applications/`.
2. Verify the frameworks directory (official macOS LibreOffice ships `libmergedlo.dylib`; custom builds may ship `libsofficeapp.dylib`):
   ```bash
   ls -lh /Applications/LibreOffice.app/Contents/Frameworks/libmergedlo.dylib
   ```
3. Build and run Veil Desktop:
   ```bash
   npm --prefix crates/veil-desktop/ui ci && npm --prefix crates/veil-desktop/ui run build
   cargo build -p veil-lok-worker --bins
   cargo run -p veil-desktop
   ```
   *(If installed to a custom directory, export `VEIL_LOK_PROGRAM_PATH=/path/to/LibreOffice.app/Contents/Frameworks`.)*

### Windows (10 / 11 x64)
1. Install 64-bit LibreOffice:
   ```powershell
   winget install TheDocumentFoundation.LibreOffice
   ```
   Default verified install directory: `C:\Program Files\LibreOffice\program` (containing `sofficeapp.dll` / `mergedlo.dll`).
2. Build the frontend, `veil-lok-worker.exe`, and `veil-desktop.exe`:
   ```powershell
   npm --prefix crates/veil-desktop/ui ci
   npm --prefix crates/veil-desktop/ui run build
   cargo build -p veil-lok-worker --bins
   cargo build -p veil-desktop
   ```
3. Launch Veil Desktop:
   ```powershell
   $env:VEIL_LOK_PROGRAM_PATH = "C:\Program Files\LibreOffice\program"
   cargo run -p veil-desktop
   ```

---

## 3. Sidecar Packaging (`<app_resources>/libreoffice/program`)

For standalone enterprise installers where end users should not separately install LibreOffice:

1. Build a stripped, headless LibreOffice distribution (or stage the platform LibreOffice runtime without GUI launchers, Python scripting engines, or network extensions) into the application's resource bundle directory:
   - **Linux AppImage / `.deb` / `.rpm`:** `<app_resources>/libreoffice/program` + `<app_resources>/bin/veil-lok-worker`
   - **macOS `.app` bundle:** `Veil.app/Contents/Resources/libreoffice/program` (or symlink-free `Frameworks` layout) + `Veil.app/Contents/MacOS/veil-lok-worker` (signed with hardened runtime and `crates/veil-sandbox/profiles/macos/veil-helper.entitlements`)
   - **Windows MSI / NSIS installer:** `<install_dir>\resources\libreoffice\program` + `<install_dir>\veil-lok-worker.exe`
2. Ensure all bundled shared libraries and executables are regular files (no symlinks or `..` traversal) and properly code-signed for the target platform.
3. `veil-desktop` automatically registers Tauri's `app.path().resource_dir()` with `LokBridgeManager` during startup, so bundled sidecars take precedence over system installs while still honoring explicit `VEIL_LOK_PROGRAM_PATH` / `VEIL_LOK_WORKER_BIN` overrides.

---

## 4. OS Sandbox Posture Tiers & Hardening

`veil-desktop` spawns `veil-lok-worker` exclusively through `veil-sandbox::SandboxExecutor` on a dedicated persistent supervisor OS thread (`veil-lok-worker-supervisor`):

| Platform | Preferred Native Sandbox Tier | Real-LOK Confinement Details | `PlatformAdaptive` Fallback | `StrictFailClosed` (`VEIL_SANDBOX_STRICT=1`) |
|---|---|---|---|---|
| **Linux** | `linux_namespaces` | User, mount (`pivot_root`), PID, IPC, empty network ns; read-only `/usr` + fontconfig (`/etc/fonts`, `/etc/libreoffice`, `/var/cache/fontconfig`); ephemeral 128 MiB `noexec,nosuid,nodev` `/tmp` `tmpfs` (`VEIL_LOK_SCRATCH_DIR=/tmp`); cgroups v2 `memory.swap.max=0`; `NO_NEW_PRIVS`; `PR_SET_PDEATHSIG(SIGKILL)`; `RLIMIT_CORE=0`. *(Note: real LibreOfficeKit relaxes `seccomp-bpf` via `with_seccomp(None)` — honestly reported as `syscall_filtering: false` in capabilities — whereas `--mock` workers retain `seccomp-bpf`.)* | `os_pipe_only` (`OsPipeSandboxExecutor` + host-tracked `0o700` ephemeral scratch wiped post-reap, honestly reported in `lok_runtime_status`) | Fails closed (`SecurityPolicyViolation`) if native namespaces fail |
| **macOS** | `macos_app_sandbox` | Hardened Seatbelt profile + zero-network helper entitlements (`veil-helper.entitlements`) + `RLIMIT_CORE=0` + host-tracked `0o700` ephemeral scratch wiped post-reap | `os_pipe_only` if Seatbelt denies LibreOfficeKit scratch writes | Fails closed (`SecurityPolicyViolation`) |
| **Windows** | `windows_appcontainer` | Zero-capability AppContainer + Job Object `KILL_ON_JOB_CLOSE` + `DETACHED_PROCESS` + host-tracked ephemeral scratch wiped post-reap | `os_pipe_only` (retains Job Object `KILL_ON_JOB_CLOSE`, `env_clear`, and post-reap scratch wipe) | Fails closed (`SecurityPolicyViolation`) |

Inside `veil-lok-worker`, every document session enforces:
- Ephemeral hardened `registrymodifications.xcu` disabling AutoRecovery, backups, MRU history, macros, and external links.
- Dual host + worker fail-closed UNO command allowlist/denylist (blocking `.uno:Open`, `.uno:SaveAs`, `.uno:ExportToPDF`, `.uno:Print`, `.uno:RunMacro`, `.uno:BasicIDEAppear`, `.uno:OpenHyperlinkOnCursor`, and file/network URI arguments).
- Deterministic process-tree termination, guaranteed post-reap zero-overwrite removal of any host-tracked scratch directory (even after `SIGKILL`, crash, or OOM), and memory zeroization on close, lock, logout, window close, app exit, session/claim expiry, display-capture loss, and `#44` watermark tamper.

---

## 5. Running Real LibreOfficeKit Integration Tests Locally & in CI

When `VEIL_LOK_REQUIRE_REAL=1` is set, tests fail hard if LibreOfficeKit is missing (zero vacuous skips):

```bash
# Build worker binary & bundled UI assets
npm --prefix crates/veil-desktop/ui ci
npm --prefix crates/veil-desktop/ui run build
cargo build -p veil-lok-worker --bins

# Run low-level worker real-LOK tests (.docx, .xlsx, .pptx)
VEIL_LOK_PROGRAM_PATH=/usr/lib/libreoffice/program VEIL_LOK_REQUIRE_REAL=1 \
  cargo test -p veil-lok-worker --test real_lok_integration -- --nocapture

# Run full veil-desktop LOK bridge + encryption + watermark + real-LOK tests
VEIL_LOK_PROGRAM_PATH=/usr/lib/libreoffice/program VEIL_LOK_REQUIRE_REAL=1 \
  cargo test -p veil-desktop --test lok_bridge_integration -- --nocapture
```

GitHub Actions executes both suites automatically on every push and pull request in the `lok-worker-real-integration` job (`.github/workflows/ci.yml`).
