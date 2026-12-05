# Windows Security Posture: AppContainer, Ephemeral Windows Sandbox (`.wsb`), and VBS Enclave

This document describes the architecture, deployment prerequisites, enterprise fallback policies, ABAC server integration, and verification procedures for Veil's Windows isolation stack implemented in `crates/veil-sandbox/src/windows/` (Phase 3 Feature `#51`: Stories `#52`, `#53`, and `#54`).

---

## 1. Windows `AppContainer` Process Sandbox (`#52`)

`AppContainerSandboxExecutor` (`crates/veil-sandbox/src/windows/appcontainer.rs`) launches every isolated document worker inside a fresh per-session Windows `AppContainer` boundary with zero ambient privileges.

### 1.1 Isolation Architecture

| Layer | Win32 Mechanism | Security Invariant |
|---|---|---|
| Per-session SID | `CreateAppContainerProfile` (`pcapabilities = NULL`, `dwcapabilitycount = 0`) | Unique CSPRNG-suffixed profile name (`<= 64` chars; label restricted to `[A-Za-z0-9_-]` so `".."` can never occur; retries with fresh CSPRNG names on `HRESULT_ALREADY_EXISTS` instead of reusing an existing profile SID); **zero** capabilities (`internetClient`, `privateNetworkClientServer`, `documentsLibrary`, etc. are never granted). Primary token is a stripped LowBox token (`TokenIsAppContainer = 1`, `TokenCapabilities = 0`). |
| Explicit handle inheritance | `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (`[child_read, child_write]`) | Only the 2 anonymous/overlapped IPC pipe handles are inherited (`policy.allowed_inherited_fds >= 2`); no ambient file, socket, or registry handles leak into the child. |
| Clean environment | `CREATE_UNICODE_ENVIRONMENT` | Built strictly from `SandboxSpawnSpec.env_allowlist` (sorted Unicode case-insensitively, double-NUL terminated, rejecting `=`, control chars in keys, NULs, and duplicate keys upfront) plus only the 7 deterministic non-secret OS baseline keys (`SystemRoot`, `WINDIR`, `SystemDrive`, `USERPROFILE`, `LOCALAPPDATA`, `TEMP`, `TMP` derived from `GetSystemWindowsDirectoryW` when absent) required by `BasepAppContainerEnvironmentExtension`. Ambient parent environment variables are never inherited. |
| 64-bit process mitigations | `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` (`u64`) + `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` (`PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`) | Always enables Heap Terminate, Bottom-Up ASLR, High-Entropy ASLR, Extension Point Disable, and Image Load No-Remote (`WinBase.h` 64-bit flags `bits 12..=52`, avoiding 32-bit `DEP_ENABLE`/`SEHOP_ENABLE` collisions on x64). Conditionally enables Strict Handle Checks, Prohibit Dynamic Code, Win32k Syscall Disable, Block Non-Microsoft Binaries, and Child Process Restriction according to `ProcessMitigationPolicy`. |
| Job Object enforcement | `CreateJobObjectW` + `AssignProcessToJobObject` **before** `ResumeThread` | Enforces `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `JOB_OBJECT_LIMIT_JOB_MEMORY`, `JOB_OBJECT_LIMIT_PROCESS_MEMORY`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` (`1` when child creation is disallowed), `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`, optional `JobObjectCpuRateControlInformation` hard cap, and `JobObjectBasicUIRestrictions` (`READCLIPBOARD`, `WRITECLIPBOARD`, `HANDLES`, `GLOBALATOMS`, `DESKTOP`, `DISPLAYSETTINGS`, `EXITWINDOWS`, `SYSTEMPARAMETERS`) for kernel-enforced clipboard denial (`ERROR_ACCESS_DENIED`). |
| Fail-closed teardown | `AppContainerProcess` + `PurgeRegistry` hook + RAII `Drop` | Any setup failure terminates and reaps the child, closes handles, deletes the profile (`DeleteAppContainerProfile` + `FreeSid`), and scrubs `SharedMemoryRegion` — never silently falling back to an unsandboxed spawn. On normal or purge teardown, child reaping strictly precedes profile deletion and final shared-memory scrubbing. |

### 1.2 NTFS Installation Prerequisites (`ALL APPLICATION PACKAGES`)

Because `AppContainer` tokens are denied access to arbitrary host directories, the worker executable and any read-only runtime directories MUST grant `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) **Read & Execute** (`FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`) — and **never** Write permissions.

- Standard installation directories (`C:\Program Files\Veil\...` and `C:\Windows\System32`) inherit `ALL APPLICATION PACKAGES:(RX)` by default on Windows 10/11.
- For custom runtime directories or integration test staging directories, Veil provides the audited helper `veil_sandbox::windows::grant_all_app_packages_read_execute(path)` (or administrators may apply `icacls "<runtime_dir>" /grant "*S-1-15-2-1:(OI)(CI)(RX)"`).
- User document folders, `%TEMP%`, and `%USERPROFILE%` must **not** grant `ALL APPLICATION PACKAGES` access so sandboxed workers are denied arbitrary host filesystem reads and writes.

---

## 2. Ephemeral Windows Sandbox (`.wsb`) Integration (`#53`)

For high-risk or complex document tasks where full disposable VM isolation is desired, `WindowsSandboxExecutor` (`crates/veil-sandbox/src/windows/wsb.rs`) detects Windows Sandbox availability, generates and validates a hardened `.wsb` manifest, launches `WindowsSandbox.exe`, and deterministically terminates the instance and deletes the ephemeral `.wsb` manifest upon document close or `PurgeRegistry` purge.

### 2.1 Host Prerequisites

1. **Windows Edition:** Windows 10/11 **Pro, Enterprise, or Education** (build 18305 / 1903 or later; Windows Home is not supported).
2. **CPU & Firmware:** 64-bit (x64 or ARM64) processor with hardware virtualization (`Intel VT-x` / `AMD-V` + SLAT) enabled in BIOS/UEFI.
3. **Optional Feature Enabled (elevated PowerShell):**
   ```powershell
   Enable-WindowsOptionalFeature -Online -FeatureName "Containers-DisposableClientVM" -All
   ```
   After reboot, verify `System32\WindowsSandbox.exe` is present. `OsWsbHostProbe` resolves `System32\WindowsSandbox.exe` strictly via Win32 `GetSystemDirectoryW` (never trusting ambient `WINDOWS_SANDBOX_EXE` or `SystemRoot` environment variables); deterministic tests inject `MockWsbHostProbe`.

### 2.2 Hardened `.wsb` Manifest Policy

`WsbConfig::from_policy(...)` and `validate_hardened_wsb_xml(...)` strictly enforce all fail-closed `.wsb` controls:

```xml
<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>Disable</Networking>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MemoryInMB>1024</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>C:\Program Files\Veil\Runtime</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\VeilRuntime</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
</Configuration>
```

Hardening guarantees enforced at both build and validation time:
- `validate_hardened_wsb_xml` uses a strict XML tokenizer and schema validator that forbids XML comments (`<!--`), CDATA (`<![CDATA[`), `<!DOCTYPE>`/`<!ENTITY>` declarations, processing instructions (`<?...?>`), tag attributes, tag-bracket whitespace, self-closing tags, unknown or case-variant tags, duplicate tags, multiple `<Configuration>` roots, and numeric/non-standard entities (`&#...;`).
- `VGpu`, `Networking`, `AudioInput`, `VideoInput`, `PrinterRedirection`, and `ClipboardRedirection` MUST be `Disable` (neither `Enable` nor `Default` is accepted).
- `ProtectedClient` MUST be `Enable`.
- `MemoryInMB` MUST be strictly ASCII digits within `128..=65536` (`WsbConfig::from_policy` clamps `policy.memory_limit_bytes` with a practical `1024` MiB VM startup floor).
- Every `<MappedFolder>` MUST declare `<ReadOnly>true</ReadOnly>`, an absolute non-UNC local `HostFolder` (rejecting `\\`, `//`, `/\`, `\/`, drive-relative paths, NTFS ADS colons, `..` / trailing dot or space segments, control chars, and Unicode bidi format chars), optional validated `SandboxFolder`, and strict XML escaping (`&`, `<`, `>`, `"`, `'`) on all text nodes.
- Ephemeral `.wsb` manifest files never contain decrypted document plaintext or keys, are created exclusively (`create_new(true)`) with CSPRNG suffixes, and are deleted immediately on `is_alive()` exit observation, `terminate_and_reap()`, `PurgeRegistry::trigger()`, or `Drop`.

### 2.3 Enterprise Fallback Policy

When `WsbHostProbe::probe()` reports `WsbAvailability::Unavailable` (for example on Windows Home, nested VMs without virtualization extensions, or hosts without `Containers-DisposableClientVM`), `WindowsSandboxExecutor` strictly follows `SandboxPolicy.fallback` (`SandboxFallbackPolicy`):

| Policy Value | Behavior When Windows Sandbox Is Unavailable | Recommended Deployment |
|---|---|---|
| `SandboxFallbackPolicy::FailClosed` *(default)* | Refuses to spawn and returns `Err(SandboxError::SpawnFailed(...))`. Zero silent degradation. | High-assurance / top-secret workspaces requiring full disposable VM isolation. |
| `SandboxFallbackPolicy::DegradeToAppContainer` | Delegates to the configured fallback executor (defaulting to `AppContainerSandboxExecutor`) and increments `WindowsSandboxExecutor::fallback_invocations()` telemetry. | General enterprise fleets mixing Windows Pro/Enterprise and workstations without nested Hyper-V. |

---

## 3. Windows VBS / Enclave Key Isolation (`#54`)

`crates/veil-sandbox/src/windows/vbs_enclave.rs` provides runtime VBS enclave capability detection, Win32 VBS enclave ABI bindings, a `HardwareKeyProvider` + envelope-unwrapping abstraction (`VbsEnclaveKeyProvider`), and schema-locked `veil-server` ABAC posture update payloads.

### 3.1 Host & Hardware Prerequisites

1. **OS Version:** Windows 10 1803+, Windows 11, or Windows Server 2019+.
2. **Firmware & Security Features:** UEFI Secure Boot, hardware virtualization (`VT-x` / `AMD-V` + IOMMU), and Virtualization-Based Security (VBS / VSM) + HVCI enabled.
3. **Runtime Verification (PowerShell):**
   ```powershell
   Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
     Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning
   ```
   `VirtualizationBasedSecurityStatus == 2` indicates VBS is running and `IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS)` returns `TRUE`.

### 3.2 VBS Enclave DLL Signing & Deployment Prerequisites

Windows VSM enforces strict code integrity before `LoadEnclaveImageW` and `InitializeEnclave` will load an enclave DLL into VTL1 isolated memory:

1. **Link with Enclave Configuration:** Build the native VBS enclave DLL with `/ENCLAVE` and an embedded `IMAGE_ENCLAVE_CONFIG` header (`ENCLAVE_TYPE_VBS`, unique 32-byte `OwnerID` matching `EnclaveCreateInfoVbs.owner_id`, and `IMAGE_ENCLAVE_FLAG_PRIMARY_IMAGE`).
2. **Production Debug Prohibition:** `VbsEnclaveConfig::validate_production()` strictly rejects `allow_debug = true` (`ENCLAVE_VBS_FLAG_DEBUG`). Debug enclaves are never permitted in production builds.
3. **Signing Requirements:**
   - Sign the VBS enclave DLL with a Microsoft-trusted VBS Enclave signing certificate (`signtool sign /fd SHA256 /ph /as ...` + Microsoft VBS Enclave Signing EKU `1.3.6.1.4.1.311.76.57.1.15` / `veid` metadata) as required by Windows VSM.
   - For local pre-production test hosts only, test signing requires BCD `testsigning on` and an enrolled test root certificate — never enable `testsigning` on production endpoints.
4. **Dynamic Loader Hygiene:** `Win32VbsEnclaveBackend` statically links only core `kernel32.dll` APIs (`IsEnclaveTypeSupported`, `CreateEnclave`, `LoadEnclaveData`, `InitializeEnclave`) and dynamically resolves `LoadEnclaveImageW` / `DeleteEnclave` (`kernelbase.dll` / `api-ms-win-core-enclave-l1-1-1.dll`) and `CallEnclave` / `TerminateEnclave` (`vertdll.dll`) via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` / `GetProcAddress`. This prevents DLL search-order hijacking and guarantees binaries never fail to start with `0xC0000135` (`STATUS_DLL_NOT_FOUND`) on stripped Windows Server or CI runners.
5. **Fail-Closed Production Default & Anti-Spoofing:** `VbsEnclaveKeyProvider::system_default()` always binds to `Win32VbsEnclaveBackend`. If VBS is unsupported, debug mode (`allow_debug = true`) is set, or no signed VBS enclave DLL is loaded and initialized, key operations fail closed with `SandboxError::HardwareKeyUnavailable` and `detect_capability()`, `posture_report()`, and `server_posture_update_payload()` all fail closed to `HardwareIsolationPosture::SoftwareOnly` (`verified = false`). `SimulatedVbsEnclaveBackend` is strictly a software test double and **always** reports `is_hardware_backed() = false`, `HardwareAttestationReport.verified = false`, and `HardwareIsolationPosture::SoftwareOnly`.

### 3.3 Orchestration Server ABAC Posture Integration

Veil enforces a strict **no self-escalation** invariant between clients and `veil-server`:

1. **Device Enrollment (`POST /v1/devices/enroll`):** Newly enrolled devices always initialize with `hardware_isolation_posture = "software_only"`. Clients cannot self-assert `"windows_vbs_enclave"`.
2. **Attested Posture Promotion (`PUT /v1/admin/devices/{device_id}/hardware-posture`):** After verifying the host's VBS attestation evidence, an Administrator with TOTP step-up updates the device's posture using the schema produced by `ServerHardwarePostureUpdatePayload`:
   ```json
   {
     "hardware_isolation_posture": "windows_vbs_enclave",
     "attestation_reference": "vbs-att-2026-12-05-host01"
   }
   ```
   (`attestation_reference` is optional, trimmed, at most 64 bytes, and must contain zero ASCII/Unicode control characters.)
3. **ABAC Policy Enforcement:** Top-secret workspaces require hardware-isolated keys via `AbacCondition::HardwareIsolationIn`:
   ```json
   {
     "type": "hardware_isolation_in",
     "postures": ["windows_vbs_enclave"]
   }
   ```
   `veil-server` evaluates this condition fail-closed against `device_hardware_isolation`, rejecting access if the device is `software_only` or unattested, and records `"device_hardware_isolation"` in the policy evaluation audit log.

---

## 4. Verification & Test Harness Commands

### 4.1 Cross-Platform & Live Windows CI Tests

Run on Linux, macOS, and Windows (Windows runs the live 9-assertion `AppContainer` denial test automatically):

```bash
cargo test -p veil-sandbox --test windows_sandbox_integration
```

On Windows hosts, `windows_live_tests::windows_appcontainer_live_denial_integration_test` spawns a real zero-capability `AppContainer` child process and asserts live OS denial of:
1. `TokenIsAppContainer == 1` with `TokenCapabilities == 0` and valid `AppContainer` SID
2. Stripped ambient environment variables
3. Loopback TCP socket connection (`WSAEACCES` / `PermissionDenied`)
4. Outbound external TCP socket connection (`WSAEACCES` / `PermissionDenied`)
5. Clipboard access (`ERROR_ACCESS_DENIED` via `JobObjectBasicUIRestrictions`)
6. Host secret file read outside `ALL APPLICATION PACKAGES` ACL (`ERROR_ACCESS_DENIED`)
7. File write inside an RX-only directory (`ERROR_ACCESS_DENIED`)
8. Child process spawning (`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` + Job `ActiveProcessLimit = 1`)
9. Deterministic reaping and `SharedMemoryRegion` scrubbing

### 4.2 Hardware-Only Verification Tests (`#[ignore]`)

On a provisioned Windows 10/11 Pro/Enterprise host with VBS enabled and/or Windows Sandbox installed:

```powershell
# 1. Verify Windows Sandbox optional feature availability
cargo test -p veil-sandbox --test windows_sandbox_integration hardware_windows_sandbox_feature_available -- --ignored --nocapture

# 2. Verify live VBS capability probe (and optionally signed enclave DLL initialization)
$env:VEIL_VBS_ENCLAVE_DLL = "C:\Program Files\Veil\veil_vbs_enclave.dll"
cargo test -p veil-sandbox --test windows_sandbox_integration hardware_vbs_enclave_probe_and_initialization -- --ignored --nocapture
```
