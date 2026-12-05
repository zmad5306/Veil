//! Windows `AppContainer` sandbox process launcher (Phase 3 Story `#52`).
//!
//! Launches isolated child worker processes inside a per-session Windows
//! `AppContainer` security boundary with:
//! - Zero `AppContainer` capabilities (no internet, private network, or ambient capability SIDs).
//! - Explicit handle inheritance restricted strictly to the 2 IPC pipe handles via
//!   `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
//! - Clean environment allowlisting via `CREATE_UNICODE_ENVIRONMENT`.
//! - 64-bit `WinBase.h` exploit mitigation policies via `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`
//!   and optional `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`.
//! - Win32 Job Object enforcement (`KILL_ON_JOB_CLOSE`, hard memory cap, active process limit,
//!   optional CPU hard cap, and kernel-enforced `JobObjectBasicUIRestrictions` clipboard denial).
//! - Fail-closed rollback on any setup error (never falls back to an unsandboxed spawn).
//! - Deterministic `PurgeRegistry` and RAII `Drop` teardown that terminates and reaps the child
//!   process strictly BEFORE deleting the per-session `AppContainer` profile and re-scrubbing
//!   the associated [`SharedMemoryRegion`].

use core::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use veil_crypto::{MemoryLockPolicy, PurgeRegistry, generate_symmetric_key};

use crate::error::SandboxError;
use crate::executor::{
    DEFAULT_WORKER_SHM_BYTES, SandboxCapabilities, SandboxExecutor, SandboxPlatform, SandboxProcess,
};
use crate::policy::{ProcessMitigationPolicy, SandboxPolicy, SandboxSpawnSpec};

/// Maximum length in UTF-16 code units / ASCII characters permitted for a Windows
/// `AppContainer` profile name by `CreateAppContainerProfile`.
pub const MAX_APPCONTAINER_PROFILE_NAME_LEN: usize = 64;

/// Maximum UTF-16 code units (including terminating NUL) accepted by Win32 `CreateProcessW`
/// for `lpCommandLine`.
pub const MAX_WINDOWS_COMMAND_LINE_UTF16: usize = 32_767;

/// `PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON` (`WinBase.h`).
pub const MITIGATION_HEAP_TERMINATE_ALWAYS_ON: u64 = 0x01 << 12;

/// `PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON` (`WinBase.h`).
pub const MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON: u64 = 0x01 << 16;

/// `PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON` (`WinBase.h`).
pub const MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON: u64 = 0x01 << 20;

/// `PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON` (`WinBase.h`).
pub const MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON: u64 = 0x01 << 24;

/// `PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON` (`WinBase.h`).
pub const MITIGATION_WIN32K_SYSCALL_DISABLE_ALWAYS_ON: u64 = 0x01 << 28;

/// `PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON` (`WinBase.h`).
pub const MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON: u64 = 0x01 << 32;

/// `PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON` (`WinBase.h`).
pub const MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON: u64 = 0x01 << 36;

/// `PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON` (`WinBase.h`).
pub const MITIGATION_BLOCK_NON_MS_BINARIES_ALWAYS_ON: u64 = 0x01 << 44;

/// `PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON` (`WinBase.h`).
pub const MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 0x01 << 52;

static PROFILE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Controls how the 2 explicitly inherited IPC pipe handles are exposed to the
/// `AppContainer` child process.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AppContainerIpcBinding {
    /// Bind the child's read and write IPC handles to `hStdInput` and `hStdOutput`
    /// (`hStdError = NULL`) with `STARTF_USESTDHANDLES`.
    #[default]
    Stdio,
    /// Keep `hStdInput`/`hStdOutput`/`hStdError` set to `NULL` and pass the exact
    /// inherited decimal `HANDLE` values in two explicit environment variables.
    ///
    /// Useful for runtimes or test harnesses that emit diagnostic text to standard
    /// output while keeping the framed `VSPC` IPC channel strictly isolated.
    InheritedHandleEnv {
        /// Environment variable name receiving the inherited read pipe `HANDLE` value.
        read_handle_env: String,
        /// Environment variable name receiving the inherited write pipe `HANDLE` value.
        write_handle_env: String,
    },
}

/// Token inspection metadata for an active Windows process token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppContainerTokenInfo {
    /// `true` when `TokenIsAppContainer` is non-zero.
    pub is_appcontainer: bool,
    /// Number of capability SIDs granted in `TokenCapabilities` (`0` for Veil workers).
    pub capability_count: usize,
    /// String form (`S-1-15-2-...`) of `TokenAppContainerSid` when running in an `AppContainer`.
    pub appcontainer_sid: Option<String>,
}

/// Computes the 64-bit `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` bitmask from a
/// [`ProcessMitigationPolicy`].
///
/// Uses exclusively the 64-bit `WinBase.h` `*_ALWAYS_ON` policy flags (bits `12..=60`)
/// and intentionally omits the legacy 32-bit `DEP_ENABLE` / `SEHOP_ENABLE` flags so x64
/// `CreateProcessW` calls never collide with 32-bit flag validation.
#[must_use]
pub const fn compute_mitigation_flags(policy: &ProcessMitigationPolicy) -> u64 {
    let mut flags = MITIGATION_HEAP_TERMINATE_ALWAYS_ON
        | MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON
        | MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON
        | MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON
        | MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON;

    if policy.enforce_strict_handle_checks {
        flags |= MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON;
    }
    if policy.disallow_win32k_system_calls {
        flags |= MITIGATION_WIN32K_SYSCALL_DISABLE_ALWAYS_ON;
    }
    if policy.disable_dynamic_code {
        flags |= MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON;
    }
    if policy.block_non_microsoft_binaries {
        flags |= MITIGATION_BLOCK_NON_MS_BINARIES_ALWAYS_ON;
    }

    flags
}

/// Generates a unique, CSPRNG-suffixed Windows `AppContainer` profile name guaranteed
/// to be at most [`MAX_APPCONTAINER_PROFILE_NAME_LEN`] (64) characters, restricted
/// strictly to `[A-Za-z0-9._-]`, and never containing consecutive dots (`".."`).
pub fn generate_appcontainer_profile_name(label: &str) -> Result<String, SandboxError> {
    let random_key = generate_symmetric_key(MemoryLockPolicy::NoLock)?;
    let random_bytes = random_key.try_as_slice()?;
    let mut hex_suffix = String::with_capacity(16);
    for byte in random_bytes.iter().take(8) {
        let _ = fmt::Write::write_fmt(&mut hex_suffix, format_args!("{byte:02x}"));
    }

    // Restrict the caller-derived label segment strictly to `[A-Za-z0-9_-]` (excluding `.`)
    // so joining segments with `.` can never produce `".."`, leading dots, or trailing dots
    // rejected by `CreateAppContainerProfile` (`E_INVALIDARG`).
    let sanitized_label: String = label
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
        .take(12)
        .collect();
    let label_segment = if sanitized_label.is_empty() {
        "worker"
    } else {
        sanitized_label.as_str()
    };

    let pid = std::process::id();
    let seq = PROFILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let candidate = format!("veil.ac.{label_segment}.{pid}.{seq}.{hex_suffix}");

    if candidate.len() <= MAX_APPCONTAINER_PROFILE_NAME_LEN {
        return Ok(candidate);
    }

    // Preserve the full CSPRNG suffix + sequence if PID or label makes the prefix long.
    let fallback = format!("veil.ac.{pid}.{seq}.{hex_suffix}");
    if fallback.len() <= MAX_APPCONTAINER_PROFILE_NAME_LEN {
        return Ok(fallback);
    }

    Ok(format!("veil.ac.{hex_suffix}"))
}

/// Builds a NUL-terminated UTF-16 command line following Microsoft `CommandLineToArgvW`
/// quoting and backslash-escaping rules, enforcing Win32's 32,767 UTF-16 code-unit limit.
///
/// `argv[0]` (`program`) rejects embedded `"` and control characters and is quoted without
/// backslash-doubling to match Win32 `CommandLineToArgvW` `argv[0]` parsing semantics.
pub fn build_windows_command_line(
    program: &Path,
    args: &[String],
) -> Result<Vec<u16>, SandboxError> {
    let program_str = program.to_str().ok_or_else(|| {
        SandboxError::InvalidSpawnSpec(
            "program path must be valid UTF-8 for command-line encoding".to_owned(),
        )
    })?;
    if program_str.is_empty()
        || program_str.contains('"')
        || program_str.chars().any(char::is_control)
    {
        return Err(SandboxError::InvalidSpawnSpec(
            "program path must be non-empty and free of quotes and control characters".to_owned(),
        ));
    }

    // Fail fast before allocating unbounded memory on pathological inputs.
    let program_utf16_len = program_str.encode_utf16().count();
    if program_utf16_len.saturating_add(3) > MAX_WINDOWS_COMMAND_LINE_UTF16 {
        return Err(SandboxError::InvalidSpawnSpec(format!(
            "Windows command line exceeds maximum {MAX_WINDOWS_COMMAND_LINE_UTF16} UTF-16 code units"
        )));
    }

    let mut command_line = String::with_capacity(program_str.len().saturating_add(2));
    // Per Win32 `CommandLineToArgvW` rules, `argv[0]` does NOT treat `\` as an escape before `"`.
    // Because `program_str` is strictly free of `"` and control characters, quoting directly
    // preserves trailing backslashes (e.g. `C:\dir\`) without argument injection.
    command_line.push('"');
    command_line.push_str(program_str);
    command_line.push('"');

    let mut utf16_units = program_utf16_len.saturating_add(2);
    for arg in args {
        if arg.contains('\0') {
            return Err(SandboxError::InvalidSpawnSpec(
                "command-line arguments must not contain NUL characters".to_owned(),
            ));
        }
        if arg.len() > MAX_WINDOWS_COMMAND_LINE_UTF16.saturating_mul(4) {
            return Err(SandboxError::InvalidSpawnSpec(format!(
                "Windows command line exceeds maximum {MAX_WINDOWS_COMMAND_LINE_UTF16} UTF-16 code units"
            )));
        }
        let start_byte = command_line.len();
        command_line.push(' ');
        append_windows_quoted_arg(&mut command_line, arg);
        let added_units = command_line[start_byte..].encode_utf16().count();
        utf16_units = utf16_units.saturating_add(added_units);
        if utf16_units.saturating_add(1) > MAX_WINDOWS_COMMAND_LINE_UTF16 {
            return Err(SandboxError::InvalidSpawnSpec(format!(
                "Windows command line exceeds maximum {MAX_WINDOWS_COMMAND_LINE_UTF16} UTF-16 code units"
            )));
        }
    }

    let mut wide: Vec<u16> = command_line.encode_utf16().collect();
    wide.push(0);
    if wide.len() > MAX_WINDOWS_COMMAND_LINE_UTF16 {
        return Err(SandboxError::InvalidSpawnSpec(format!(
            "Windows command line exceeds maximum {MAX_WINDOWS_COMMAND_LINE_UTF16} UTF-16 code units"
        )));
    }
    Ok(wide)
}

fn append_windows_quoted_arg(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|ch| matches!(ch, ' ' | '\t' | '"' | '\n' | '\r' | '\x0b'));

    if !needs_quotes {
        out.push_str(arg);
        return;
    }

    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..=(backslashes * 2) {
                    out.push('\\');
                }
                backslashes = 0;
                out.push('"');
            }
            other => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(other);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

/// Builds a double-NUL-terminated UTF-16 environment block suitable for Win32
/// `CreateProcessW` with `CREATE_UNICODE_ENVIRONMENT`.
///
/// Entries are strictly validated (non-empty keys without `'='` or control characters,
/// values without NUL, no duplicate Unicode case-insensitive keys) and sorted
/// case-insensitively by key as required by Windows `CreateProcessW`.
pub fn build_unicode_environment_block(
    allowlist: &[(String, String)],
) -> Result<Vec<u16>, SandboxError> {
    if allowlist.is_empty() {
        return Ok(vec![0, 0]);
    }

    let mut entries: Vec<(&str, &str, Vec<u16>)> = Vec::with_capacity(allowlist.len());
    for (key, value) in allowlist {
        validate_env_entry(key, value)?;
        let sort_key: Vec<u16> = key.to_uppercase().encode_utf16().collect();
        entries.push((key.as_str(), value.as_str(), sort_key));
    }

    entries.sort_by(|a, b| a.2.cmp(&b.2));

    for pair in entries.windows(2) {
        if pair[0].2 == pair[1].2 {
            return Err(SandboxError::InvalidSpawnSpec(format!(
                "duplicate environment key `{}` (case-insensitive) in allowlist",
                pair[1].0
            )));
        }
    }

    let mut block = Vec::new();
    for (key, value, _) in entries {
        block.extend(key.encode_utf16());
        block.push(u16::from(b'='));
        block.extend(value.encode_utf16());
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

fn validate_env_entry(key: &str, value: &str) -> Result<(), SandboxError> {
    if key.is_empty()
        || key.contains('=')
        || key.chars().any(char::is_control)
        || value.contains('\0')
    {
        return Err(SandboxError::InvalidSpawnSpec(
            "environment entries must have non-empty keys without '=' or control characters and values without NUL"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Seeds only the 7 deterministic, non-secret OS baseline environment keys required by
/// Windows `kernelbase!BasepAppContainerEnvironmentExtension` when launching an
/// `AppContainer` child with a custom `CREATE_UNICODE_ENVIRONMENT` block, without ever
/// inheriting ambient parent environment variables.
///
/// Any key already present (Unicode case-insensitively) in `env_entries` is preserved.
#[cfg(any(target_os = "windows", test))]
fn seed_appcontainer_baseline_env(env_entries: &mut Vec<(String, String)>, windows_dir: &str) {
    let trimmed_win_dir = windows_dir.trim().trim_end_matches(['\\', '/']);
    let win_dir = if trimmed_win_dir.is_empty() {
        r"C:\Windows"
    } else {
        trimmed_win_dir
    };
    let drive_bytes = win_dir.as_bytes();
    let system_drive =
        if drive_bytes.len() >= 2 && drive_bytes[0].is_ascii_alphabetic() && drive_bytes[1] == b':'
        {
            &win_dir[..2]
        } else {
            "C:"
        };

    let baseline = [
        ("SystemRoot", win_dir.to_owned()),
        ("WINDIR", win_dir.to_owned()),
        ("SystemDrive", system_drive.to_owned()),
        ("USERPROFILE", format!(r"{system_drive}\Users\Default")),
        (
            "LOCALAPPDATA",
            format!(r"{system_drive}\Users\Default\AppData\Local"),
        ),
        ("TEMP", format!(r"{win_dir}\Temp")),
        ("TMP", format!(r"{win_dir}\Temp")),
    ];

    for (key, value) in baseline {
        let key_upper = key.to_uppercase();
        let already_present = env_entries
            .iter()
            .any(|(existing, _)| existing.to_uppercase() == key_upper);
        if !already_present {
            env_entries.push((key.to_owned(), value));
        }
    }
}

/// Parses the leading `GroupCount: u32` field from a pointer-aligned `GetTokenInformation`
/// (`TokenCapabilities`) buffer.
///
/// On Windows, zero-capability `AppContainer` tokens return only `FIELD_OFFSET(TOKEN_GROUPS, Groups)`
/// (4–8 bytes), which is smaller than `size_of::<TOKEN_GROUPS>()` (24 bytes on x64). Reading only
/// the leading `u32` safely handles zero-capability tokens without over-reading `Groups[0]`.
#[cfg(any(target_os = "windows", test))]
fn parse_token_groups_count(buf: &[usize], byte_len: usize) -> Result<usize, SandboxError> {
    if byte_len < core::mem::size_of::<u32>() || buf.is_empty() {
        return Err(SandboxError::SpawnFailed(
            "TokenCapabilities buffer smaller than TOKEN_GROUPS.GroupCount (4 bytes)".to_owned(),
        ));
    }
    let word_bytes = buf[0].to_ne_bytes();
    let group_count =
        u32::from_ne_bytes([word_bytes[0], word_bytes[1], word_bytes[2], word_bytes[3]]);
    usize::try_from(group_count)
        .map_err(|_| SandboxError::SpawnFailed("TokenCapabilities GroupCount overflow".to_owned()))
}

/// Windows `AppContainer` sandbox process launcher implementing [`SandboxExecutor`].
///
/// On Windows hosts (`target_os = "windows"`), spawns each worker inside a fresh
/// per-session `AppContainer` profile with zero capabilities, explicit 2-handle
/// inheritance, 64-bit process mitigation policies, and a Job Object enforcing memory,
/// active-process, CPU, and UI clipboard denial.
///
/// On non-Windows hosts, [`SandboxExecutor::spawn`] validates policy and spawn
/// specifications and then fails closed with [`SandboxError::UnsupportedPlatform`].
#[derive(Debug, Clone)]
pub struct AppContainerSandboxExecutor {
    shared_memory_bytes: usize,
    io_timeout_override: Option<Duration>,
    ipc_binding: AppContainerIpcBinding,
}

impl Default for AppContainerSandboxExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl AppContainerSandboxExecutor {
    /// Creates a new [`AppContainerSandboxExecutor`] with default 64 KiB shared memory
    /// and standard `Stdio` IPC handle binding.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            shared_memory_bytes: DEFAULT_WORKER_SHM_BYTES,
            io_timeout_override: None,
            ipc_binding: AppContainerIpcBinding::Stdio,
        }
    }

    /// Configures the byte capacity of the anonymous [`crate::SharedMemoryRegion`]
    /// attached to each spawned worker.
    #[must_use]
    pub const fn with_shared_memory_bytes(mut self, bytes: usize) -> Self {
        self.shared_memory_bytes = bytes;
        self
    }

    /// Overrides the IPC channel I/O timeout.
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout_override = Some(timeout);
        self
    }

    /// Configures how the 2 explicitly inherited IPC pipe handles are bound in the child.
    #[must_use]
    pub fn with_ipc_binding(mut self, binding: AppContainerIpcBinding) -> Self {
        self.ipc_binding = binding;
        self
    }

    /// Returns the active [`AppContainerIpcBinding`].
    #[must_use]
    pub const fn ipc_binding(&self) -> &AppContainerIpcBinding {
        &self.ipc_binding
    }
}

impl SandboxExecutor for AppContainerSandboxExecutor {
    fn name(&self) -> &'static str {
        "windows-appcontainer"
    }

    fn platform(&self) -> SandboxPlatform {
        SandboxPlatform::Windows
    }

    fn capabilities(&self) -> SandboxCapabilities {
        SandboxCapabilities {
            network_isolation: true,
            filesystem_isolation: true,
            pid_isolation: true,
            memory_limit: true,
            cpu_quota: true,
            syscall_filtering: true,
            hardware_key_isolation: false,
            anonymous_memory_pipe: true,
        }
    }

    fn spawn(
        &self,
        spec: SandboxSpawnSpec,
        policy: &SandboxPolicy,
        purge_registry: &PurgeRegistry,
    ) -> Result<Box<dyn SandboxProcess>, SandboxError> {
        policy.validate_hardened()?;
        if policy.allowed_inherited_fds < 2 {
            return Err(SandboxError::InvalidPolicy(format!(
                "AppContainerSandboxExecutor requires at least 2 inherited IPC handles, got {}",
                policy.allowed_inherited_fds
            )));
        }
        spec.validate()?;
        let _ = build_windows_command_line(&spec.program, &spec.args)?;

        let mut env_preview = spec.env_allowlist.clone();
        if let AppContainerIpcBinding::InheritedHandleEnv {
            read_handle_env,
            write_handle_env,
        } = &self.ipc_binding
        {
            validate_env_entry(read_handle_env, "0")?;
            validate_env_entry(write_handle_env, "0")?;
            if read_handle_env.to_uppercase() == write_handle_env.to_uppercase() {
                return Err(SandboxError::InvalidSpawnSpec(
                    "read_handle_env and write_handle_env must be distinct variable names"
                        .to_owned(),
                ));
            }
            env_preview.push((read_handle_env.clone(), "0".to_owned()));
            env_preview.push((write_handle_env.clone(), "0".to_owned()));
        }
        let _ = build_unicode_environment_block(&env_preview)?;

        #[cfg(target_os = "windows")]
        {
            win32_appcontainer::spawn_appcontainer_process(
                spec,
                policy,
                purge_registry,
                self.shared_memory_bytes,
                self.io_timeout_override,
                &self.ipc_binding,
            )
        }

        #[cfg(not(target_os = "windows"))]
        {
            let _ = purge_registry;
            Err(SandboxError::UnsupportedPlatform(
                "Windows AppContainer sandbox execution requires target_os = \"windows\""
                    .to_owned(),
            ))
        }
    }
}

/// Grants `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) read and execute permissions
/// (`FILE_GENERIC_READ | FILE_GENERIC_EXECUTE`) on `path` so an `AppContainer` worker
/// can load its executable or read-only runtime directory.
///
/// Never grants write permissions. Fails closed with [`SandboxError::UnsupportedPlatform`]
/// on non-Windows targets.
#[cfg(target_os = "windows")]
pub fn grant_all_app_packages_read_execute(path: &Path) -> Result<(), SandboxError> {
    win32_appcontainer::grant_all_app_packages_read_execute_impl(path)
}

/// Non-Windows fallback returning [`SandboxError::UnsupportedPlatform`].
#[cfg(not(target_os = "windows"))]
pub fn grant_all_app_packages_read_execute(_path: &Path) -> Result<(), SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "grant_all_app_packages_read_execute requires target_os = \"windows\"".to_owned(),
    ))
}

/// Queries the current process token for `AppContainer` isolation status, granted
/// capability count, and `AppContainer` package SID string.
#[cfg(target_os = "windows")]
pub fn query_current_process_appcontainer_status() -> Result<AppContainerTokenInfo, SandboxError> {
    win32_appcontainer::query_current_process_appcontainer_status_impl()
}

/// Non-Windows fallback returning [`SandboxError::UnsupportedPlatform`].
#[cfg(not(target_os = "windows"))]
pub fn query_current_process_appcontainer_status() -> Result<AppContainerTokenInfo, SandboxError> {
    Err(SandboxError::UnsupportedPlatform(
        "query_current_process_appcontainer_status requires target_os = \"windows\"".to_owned(),
    ))
}

/// Active Windows `AppContainer` child process handle (re-exported on Windows targets).
#[cfg(target_os = "windows")]
pub use win32_appcontainer::AppContainerProcess;

#[cfg(target_os = "windows")]
mod win32_appcontainer {
    use core::ffi::c_void;
    use core::fmt;
    use core::mem::{MaybeUninit, size_of};
    use core::ptr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use veil_crypto::{PurgeRegistry, SharedSecretHandle};
    use windows_sys::Win32::Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE,
        HANDLE_FLAG_INHERIT, HLOCAL, LocalFree, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW,
        NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW,
        TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::Isolation::{
        CreateAppContainerProfile, DeleteAppContainerProfile,
    };
    use windows_sys::Win32::Security::{
        ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, FreeSid, GetTokenInformation,
        NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_APPCONTAINER_INFORMATION, TOKEN_GROUPS,
        TOKEN_QUERY, TokenAppContainerSid, TokenCapabilities, TokenIsAppContainer,
        WinBuiltinAnyPackageSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
        JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
        JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
        DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
        GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
        LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcessToken, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread,
        STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
        UpdateProcThreadAttribute, WaitForSingleObject,
    };
    use windows_sys::Win32::System::WindowsProgramming::PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;

    use crate::error::SandboxError;
    use crate::executor::{SandboxExitStatus, SandboxProcess};
    use crate::ipc::{MemoryPipeChannel, MemoryPipeConfig, SharedMemoryRegion};
    use crate::policy::{SandboxPolicy, SandboxSpawnSpec};

    use super::{
        AppContainerIpcBinding, AppContainerTokenInfo, build_unicode_environment_block,
        build_windows_command_line, compute_mitigation_flags, generate_appcontainer_profile_name,
        parse_token_groups_count, seed_appcontainer_baseline_env,
    };

    const STILL_ACTIVE_EXIT_CODE: u32 = 259;
    const MAX_PROFILE_CREATE_ATTEMPTS: usize = 4;
    const HRESULT_ALREADY_EXISTS: i32 =
        i32::from_ne_bytes((0x8007_0000_u32 | ERROR_ALREADY_EXISTS).to_ne_bytes());

    const _: () = assert!(core::mem::offset_of!(STARTUPINFOEXW, StartupInfo) == 0);
    const _: () = assert!(core::mem::offset_of!(TOKEN_GROUPS, GroupCount) == 0);
    const _: () = assert!(core::mem::align_of::<usize>() >= core::mem::align_of::<TOKEN_GROUPS>());

    /// Owned Win32 `PSID` allocated by `userenv.dll` and freed strictly via `FreeSid`.
    struct OwnedAppContainerSid {
        raw: PSID,
    }

    // SAFETY: A Windows SID allocated by `CreateAppContainerProfile` is an immutable heap
    // allocation that may be passed across threads and freed via `FreeSid` on any thread.
    #[allow(unsafe_code)]
    unsafe impl Send for OwnedAppContainerSid {}

    impl fmt::Debug for OwnedAppContainerSid {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("OwnedAppContainerSid")
                .field("allocated", &(!self.raw.is_null()))
                .finish_non_exhaustive()
        }
    }

    impl Drop for OwnedAppContainerSid {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.raw.is_null() {
                let sid = self.raw;
                self.raw = ptr::null_mut();
                // SAFETY: `sid` was allocated by `CreateAppContainerProfile` and has not been
                // freed yet.
                let _ = unsafe { FreeSid(sid) };
            }
        }
    }

    /// RAII guard for a per-session Windows `AppContainer` profile.
    ///
    /// Deletes the profile via `DeleteAppContainerProfile` and frees its SID via `FreeSid`
    /// upon cleanup/drop (invoked strictly AFTER child process termination and reaping).
    #[derive(Debug)]
    struct AppContainerProfileGuard {
        profile_name: String,
        profile_name_wide: Vec<u16>,
        sid: Option<OwnedAppContainerSid>,
        deleted: bool,
    }

    impl AppContainerProfileGuard {
        fn create(label: &str) -> Result<Self, SandboxError> {
            let display_wide = encode_wide_nul("Veil Isolated Document Worker");
            let desc_wide = encode_wide_nul("Per-session zero-capability Veil AppContainer");

            for _attempt in 0..MAX_PROFILE_CREATE_ATTEMPTS {
                let profile_name = generate_appcontainer_profile_name(label)?;
                let profile_name_wide = encode_wide_nul(&profile_name);
                match os_create_appcontainer_profile(
                    &profile_name_wide,
                    &display_wide,
                    &desc_wide,
                    &profile_name,
                )? {
                    Some(sid) => {
                        return Ok(Self {
                            profile_name,
                            profile_name_wide,
                            sid: Some(sid),
                            deleted: false,
                        });
                    }
                    None => {
                        // Profile name collided (`HRESULT_ALREADY_EXISTS`); retry with a
                        // fresh CSPRNG profile name rather than reusing an existing SID.
                    }
                }
            }

            Err(SandboxError::SpawnFailed(format!(
                "CreateAppContainerProfile collided across {MAX_PROFILE_CREATE_ATTEMPTS} fresh CSPRNG names for `{label}`"
            )))
        }

        fn sid_ptr(&self) -> Result<PSID, SandboxError> {
            self.sid.as_ref().map(|s| s.raw).ok_or_else(|| {
                SandboxError::SpawnFailed("AppContainer SID already released".to_owned())
            })
        }

        fn cleanup(&mut self) {
            drop(self.sid.take());
            if !self.deleted {
                self.deleted = true;
                os_delete_appcontainer_profile(&self.profile_name_wide);
            }
        }
    }

    impl Drop for AppContainerProfileGuard {
        fn drop(&mut self) {
            self.cleanup();
        }
    }

    /// RAII guard for an allocation returned by Win32 APIs that require `LocalFree`.
    struct LocalFreeGuard {
        ptr: HLOCAL,
    }

    impl Drop for LocalFreeGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                let ptr = self.ptr;
                self.ptr = ptr::null_mut();
                // SAFETY: `ptr` was allocated by a Win32 API documented to require `LocalFree`.
                let _ = unsafe { LocalFree(ptr) };
            }
        }
    }

    /// Pointer-aligned RAII owner for a Win32 `PROC_THREAD_ATTRIBUTE_LIST`.
    struct ProcThreadAttributeListGuard {
        _backing: Vec<usize>,
        list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
        initialized: bool,
    }

    impl ProcThreadAttributeListGuard {
        fn new(attribute_count: u32) -> Result<Self, SandboxError> {
            let mut required_bytes: usize = 0;
            os_query_attribute_list_size(attribute_count, &mut required_bytes)?;

            let word_count = required_bytes.div_ceil(size_of::<usize>()).max(1);
            let mut backing = vec![0usize; word_count];
            let list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST = backing.as_mut_ptr().cast();
            os_init_attribute_list(list_ptr, attribute_count, &mut required_bytes)?;

            Ok(Self {
                _backing: backing,
                list_ptr,
                initialized: true,
            })
        }

        fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
            self.list_ptr
        }

        fn update_attribute(
            &mut self,
            attribute: u32,
            value_ptr: *const c_void,
            value_size: usize,
        ) -> Result<(), SandboxError> {
            os_update_attribute(self.list_ptr, attribute, value_ptr, value_size)
        }
    }

    impl Drop for ProcThreadAttributeListGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if self.initialized {
                self.initialized = false;
                // SAFETY: `self.list_ptr` was successfully initialized by
                // `InitializeProcThreadAttributeList` and has not yet been deleted.
                unsafe { DeleteProcThreadAttributeList(self.list_ptr) };
            }
        }
    }

    #[derive(Debug)]
    struct AppContainerChildState {
        process_handle: Option<OwnedHandle>,
        job_handle: Option<OwnedHandle>,
        profile: Option<AppContainerProfileGuard>,
        pid: u32,
        exit_status: Option<SandboxExitStatus>,
    }

    /// Active Windows `AppContainer` child process handle with deterministic RAII and
    /// [`PurgeRegistry`] reaping, profile deletion, and shared-memory scrubbing.
    pub struct AppContainerProcess {
        label: String,
        profile_name: String,
        pid: u32,
        channel: MemoryPipeChannel,
        shared_memory: SharedSecretHandle<SharedMemoryRegion>,
        child_state: Arc<Mutex<AppContainerChildState>>,
        purge_registry: PurgeRegistry,
        purge_hook_id: Option<u64>,
    }

    impl AppContainerProcess {
        /// Returns the ephemeral per-session `AppContainer` profile name created for this worker.
        #[must_use]
        pub fn profile_name(&self) -> &str {
            &self.profile_name
        }
    }

    impl fmt::Debug for AppContainerProcess {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("AppContainerProcess")
                .field("label", &self.label)
                .field("profile_name", &self.profile_name)
                .field("pid", &self.pid)
                .field("channel_closed", &self.channel.is_closed())
                .finish_non_exhaustive()
        }
    }

    impl SandboxProcess for AppContainerProcess {
        fn pid(&self) -> Option<u32> {
            Some(self.pid)
        }

        fn channel(&mut self) -> &mut MemoryPipeChannel {
            &mut self.channel
        }

        fn shared_memory(&self) -> Option<&SharedSecretHandle<SharedMemoryRegion>> {
            Some(&self.shared_memory)
        }

        fn is_alive(&mut self) -> Result<bool, SandboxError> {
            let mut guard = match self.child_state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if guard.exit_status.is_some() {
                return Ok(false);
            }
            let Some(proc_handle) = guard.process_handle.as_ref() else {
                return Ok(false);
            };
            let wait_result = os_wait_for_single_object(proc_handle.as_raw_handle().cast(), 0);
            if wait_result == WAIT_TIMEOUT {
                return Ok(true);
            }
            if wait_result == WAIT_OBJECT_0 {
                let code = os_get_exit_code_process(proc_handle.as_raw_handle().cast())?;
                guard.exit_status = Some(SandboxExitStatus {
                    code,
                    terminated_by_signal: None,
                    forced_termination: false,
                    reaped: true,
                });
                drop(guard.process_handle.take());
                drop(guard.job_handle.take());
                if let Some(mut profile) = guard.profile.take() {
                    profile.cleanup();
                }
                drop(guard);

                self.channel.close();
                self.shared_memory.with_lock(SharedMemoryRegion::scrub);
                if let Some(hook_id) = self.purge_hook_id.take() {
                    self.purge_registry.unregister_hook(hook_id);
                }
                return Ok(false);
            }
            Err(SandboxError::ProcessTerminationFailed(format!(
                "WaitForSingleObject failed for AppContainer pid {}: {}",
                self.pid,
                io::Error::last_os_error()
            )))
        }

        fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
            self.channel.close();

            let status = {
                let mut guard = match self.child_state.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                reap_appcontainer_child_locked(&mut guard, true)
            };

            self.shared_memory.with_lock(SharedMemoryRegion::scrub);

            if let Some(hook_id) = self.purge_hook_id.take() {
                self.purge_registry.unregister_hook(hook_id);
            }

            status
        }
    }

    impl Drop for AppContainerProcess {
        fn drop(&mut self) {
            let _ = self.terminate_and_reap();
        }
    }

    pub(super) fn spawn_appcontainer_process(
        spec: SandboxSpawnSpec,
        policy: &SandboxPolicy,
        purge_registry: &PurgeRegistry,
        shared_memory_bytes: usize,
        io_timeout_override: Option<Duration>,
        ipc_binding: &AppContainerIpcBinding,
    ) -> Result<Box<dyn SandboxProcess>, SandboxError> {
        let mut pipe_config = MemoryPipeConfig::from_policy(policy)?;
        if let Some(timeout) = io_timeout_override {
            pipe_config.io_timeout = timeout;
            pipe_config.validate()?;
        }

        let shm = SharedMemoryRegion::allocate(shared_memory_bytes)?;
        let shared_memory = shm.register_with_purge_registry(purge_registry);

        let spawned = match spawn_appcontainer_inner(spec, policy, pipe_config, ipc_binding) {
            Ok(s) => s,
            Err(err) => {
                shared_memory.with_lock(SharedMemoryRegion::scrub);
                return Err(err);
            }
        };

        let pid = spawned.pid;
        let label = spawned.label;
        let profile_name = spawned.profile.profile_name.clone();
        let child_state = Arc::new(Mutex::new(AppContainerChildState {
            process_handle: Some(spawned.process_handle),
            job_handle: Some(spawned.job_handle),
            profile: Some(spawned.profile),
            pid,
            exit_status: None,
        }));

        let weak_child = Arc::downgrade(&child_state);
        let hook_shm = shared_memory.clone();
        let hook_id = purge_registry.register_hook(move |_reason| {
            if let Some(state_arc) = weak_child.upgrade() {
                let mut guard = match state_arc.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let _ = reap_appcontainer_child_locked(&mut guard, true);
            }
            // Re-scrub shared memory strictly AFTER child termination/reaping completes.
            hook_shm.with_lock(SharedMemoryRegion::scrub);
        });

        Ok(Box::new(AppContainerProcess {
            label,
            profile_name,
            pid,
            channel: spawned.channel,
            shared_memory,
            child_state,
            purge_registry: purge_registry.clone(),
            purge_hook_id: Some(hook_id),
        }))
    }

    struct SpawnedAppContainer {
        label: String,
        pid: u32,
        process_handle: OwnedHandle,
        job_handle: OwnedHandle,
        profile: AppContainerProfileGuard,
        channel: MemoryPipeChannel,
    }

    struct CreateProcessInputs<'a> {
        application_name: *const u16,
        command_line: *mut u16,
        creation_flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup_ex: &'a STARTUPINFOEXW,
        label: &'a str,
    }

    fn spawn_suspended_appcontainer_child(
        spec: &SandboxSpawnSpec,
        policy: &SandboxPolicy,
        appcontainer_sid: PSID,
        child_read_raw: HANDLE,
        child_write_raw: HANDLE,
        ipc_binding: &AppContainerIpcBinding,
    ) -> Result<PROCESS_INFORMATION, SandboxError> {
        let mut env_entries = spec.env_allowlist.clone();
        if let AppContainerIpcBinding::InheritedHandleEnv {
            read_handle_env,
            write_handle_env,
        } = ipc_binding
        {
            env_entries.push((read_handle_env.clone(), child_read_raw.addr().to_string()));
            env_entries.push((write_handle_env.clone(), child_write_raw.addr().to_string()));
        }

        // Seed only the 7 deterministic, non-secret OS baseline keys required by
        // `kernelbase!BasepAppContainerEnvironmentExtension` so custom `CREATE_UNICODE_ENVIRONMENT`
        // blocks succeed without leaking ambient parent environment variables.
        let windows_dir = os_system_windows_directory();
        seed_appcontainer_baseline_env(&mut env_entries, &windows_dir);

        let application_wide = encode_os_str_wide_nul(spec.program.as_os_str());
        let mut command_line_wide = build_windows_command_line(&spec.program, &spec.args)?;
        let env_block = build_unicode_environment_block(&env_entries)?;
        let working_dir_wide = spec
            .working_dir
            .as_ref()
            .map(|dir| encode_os_str_wide_nul(dir.as_os_str()));

        // Backing values MUST outlive `attr_list` and `CreateProcessW`.
        let security_capabilities = SECURITY_CAPABILITIES {
            AppContainerSid: appcontainer_sid,
            Capabilities: ptr::null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        let inherit_handles: [HANDLE; 2] = [child_read_raw, child_write_raw];
        let mitigation_flags: u64 = compute_mitigation_flags(&policy.mitigations);
        let child_process_policy: u32 = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;

        let attribute_count = if policy.mitigations.disallow_child_process_creation {
            4
        } else {
            3
        };
        let mut attr_list = ProcThreadAttributeListGuard::new(attribute_count)?;
        attr_list.update_attribute(
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            ptr::from_ref(&security_capabilities).cast(),
            size_of::<SECURITY_CAPABILITIES>(),
        )?;
        attr_list.update_attribute(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherit_handles.as_ptr().cast(),
            size_of::<[HANDLE; 2]>(),
        )?;
        attr_list.update_attribute(
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            ptr::from_ref(&mitigation_flags).cast(),
            size_of::<u64>(),
        )?;
        if policy.mitigations.disallow_child_process_creation {
            attr_list.update_attribute(
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                ptr::from_ref(&child_process_policy).cast(),
                size_of::<u32>(),
            )?;
        }

        let mut startup_ex = zeroed_startup_info_ex();
        startup_ex.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>())
            .map_err(|_| SandboxError::SpawnFailed("STARTUPINFOEXW size overflow".to_owned()))?;
        startup_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        if matches!(ipc_binding, AppContainerIpcBinding::Stdio) {
            startup_ex.StartupInfo.hStdInput = child_read_raw;
            startup_ex.StartupInfo.hStdOutput = child_write_raw;
        }
        startup_ex.lpAttributeList = attr_list.as_mut_ptr();

        // Use `DETACHED_PROCESS` (no console attached or allocated) rather than `CREATE_NO_WINDOW`
        // (which still allocates a hidden `ConDrv`/`conhost.exe` console that fails during
        // `kernelbase!ConsoleInitialize` with `STATUS_DLL_INIT_FAILED` inside a zero-capability
        // `AppContainer` restricted by `ActiveProcessLimit = 1` and `CHILD_PROCESS_RESTRICTED`).
        let creation_flags = EXTENDED_STARTUPINFO_PRESENT
            | CREATE_SUSPENDED
            | DETACHED_PROCESS
            | CREATE_UNICODE_ENVIRONMENT;
        let working_dir_ptr = working_dir_wide.as_ref().map_or(ptr::null(), Vec::as_ptr);

        let proc_info = os_create_process_w(&CreateProcessInputs {
            application_name: application_wide.as_ptr(),
            command_line: command_line_wide.as_mut_ptr(),
            creation_flags,
            environment: env_block.as_ptr().cast(),
            current_directory: working_dir_ptr,
            startup_ex: &startup_ex,
            label: &spec.label,
        })?;

        // Explicitly delete the attribute list BEFORE its stack backing values drop.
        drop(attr_list);
        Ok(proc_info)
    }

    fn spawn_appcontainer_inner(
        spec: SandboxSpawnSpec,
        policy: &SandboxPolicy,
        pipe_config: MemoryPipeConfig,
        ipc_binding: &AppContainerIpcBinding,
    ) -> Result<SpawnedAppContainer, SandboxError> {
        let profile = AppContainerProfileGuard::create(&spec.label)?;
        let appcontainer_sid = profile.sid_ptr()?;

        let (parent_write_overlapped, child_read_inheritable) =
            crate::ipc::create_windows_child_stdin_pipe(pipe_config.max_frame_bytes)?;
        let (parent_stdout_read, child_write_inheritable) =
            create_stdout_pipe_with_inheritable_writer()?;

        let child_read_raw: HANDLE = child_read_inheritable.as_raw_handle().cast();
        let child_write_raw: HANDLE = child_write_inheritable.as_raw_handle().cast();

        let proc_info = spawn_suspended_appcontainer_child(
            &spec,
            policy,
            appcontainer_sid,
            child_read_raw,
            child_write_raw,
            ipc_binding,
        )?;

        // Close parent copies of child pipe endpoints immediately so EOF propagates cleanly.
        drop(child_read_inheritable);
        drop(child_write_inheritable);

        let process_handle = wrap_owned_handle(proc_info.hProcess);
        let thread_handle = wrap_owned_handle(proc_info.hThread);
        let pid = proc_info.dwProcessId;

        let job_handle =
            match create_and_assign_hardened_job(process_handle.as_raw_handle().cast(), policy) {
                Ok(job) => job,
                Err(err) => {
                    terminate_and_wait_handle(&process_handle);
                    drop(thread_handle);
                    drop(process_handle);
                    return Err(err);
                }
            };

        if let Err(err) = os_resume_thread(thread_handle.as_raw_handle().cast()) {
            let _ = os_terminate_job_object(job_handle.as_raw_handle().cast(), 1);
            terminate_and_wait_handle(&process_handle);
            drop(thread_handle);
            drop(process_handle);
            drop(job_handle);
            return Err(err);
        }
        drop(thread_handle);

        let channel = match MemoryPipeChannel::from_windows_overlapped_child_pipes(
            parent_stdout_read,
            parent_write_overlapped,
            pipe_config,
        ) {
            Ok(ch) => ch,
            Err(err) => {
                let _ = os_terminate_job_object(job_handle.as_raw_handle().cast(), 1);
                terminate_and_wait_handle(&process_handle);
                drop(process_handle);
                drop(job_handle);
                return Err(err);
            }
        };

        Ok(SpawnedAppContainer {
            label: spec.label,
            pid,
            process_handle,
            job_handle,
            profile,
            channel,
        })
    }

    fn reap_appcontainer_child_locked(
        state: &mut AppContainerChildState,
        force_kill: bool,
    ) -> Result<SandboxExitStatus, SandboxError> {
        if let Some(existing) = state.exit_status {
            return Ok(existing);
        }

        let Some(process_handle) = state.process_handle.take() else {
            drop(state.job_handle.take());
            if let Some(mut profile) = state.profile.take() {
                profile.cleanup();
            }
            let status = SandboxExitStatus {
                code: None,
                terminated_by_signal: None,
                forced_termination: force_kill,
                reaped: true,
            };
            state.exit_status = Some(status);
            return Ok(status);
        };

        let raw_proc: HANDLE = process_handle.as_raw_handle().cast();
        let mut forced = false;

        if os_wait_for_single_object(raw_proc, 0) != WAIT_OBJECT_0 && force_kill {
            if let Some(job_handle) = state.job_handle.as_ref()
                && os_terminate_job_object(job_handle.as_raw_handle().cast(), 1)
            {
                forced = true;
            }
            if os_terminate_process(raw_proc, 1) {
                forced = true;
            }
        }

        let wait_rc = os_wait_for_single_object(raw_proc, INFINITE);
        if wait_rc != WAIT_OBJECT_0 {
            let err = io::Error::last_os_error();
            drop(process_handle);
            drop(state.job_handle.take());
            if let Some(mut profile) = state.profile.take() {
                profile.cleanup();
            }
            return Err(SandboxError::ProcessTerminationFailed(format!(
                "WaitForSingleObject failed for AppContainer pid {}: {err}",
                state.pid
            )));
        }

        let code = os_get_exit_code_process(raw_proc).unwrap_or(None);

        // Close process & job handles strictly BEFORE deleting the AppContainer profile.
        drop(process_handle);
        drop(state.job_handle.take());
        if let Some(mut profile) = state.profile.take() {
            profile.cleanup();
        }

        let status = SandboxExitStatus {
            code,
            terminated_by_signal: None,
            forced_termination: forced,
            reaped: true,
        };
        state.exit_status = Some(status);
        Ok(status)
    }

    fn terminate_and_wait_handle(process_handle: &OwnedHandle) {
        let raw_proc: HANDLE = process_handle.as_raw_handle().cast();
        let _ = os_terminate_process(raw_proc, 1);
        let _ = os_wait_for_single_object(raw_proc, 5_000);
    }

    fn create_stdout_pipe_with_inheritable_writer()
    -> Result<(OwnedHandle, OwnedHandle), SandboxError> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 0,
        };
        let (read_raw, write_raw) = os_create_pipe(&sa)?;
        let read_handle = wrap_owned_handle(read_raw);
        let write_handle = wrap_owned_handle(write_raw);

        os_set_handle_inheritable(write_handle.as_raw_handle().cast())?;
        Ok((read_handle, write_handle))
    }

    fn create_and_assign_hardened_job(
        process_handle: HANDLE,
        policy: &SandboxPolicy,
    ) -> Result<OwnedHandle, SandboxError> {
        let job_raw = os_create_job_object()?;
        let job_handle = wrap_owned_handle(job_raw);
        let job_ptr: HANDLE = job_handle.as_raw_handle().cast();

        let mut ext_limits = zeroed_extended_limit_info();
        ext_limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        let mem_limit = usize::try_from(policy.memory_limit_bytes).unwrap_or(usize::MAX);
        ext_limits.ProcessMemoryLimit = mem_limit;
        ext_limits.JobMemoryLimit = mem_limit;
        ext_limits.BasicLimitInformation.ActiveProcessLimit =
            if policy.mitigations.disallow_child_process_creation {
                1
            } else {
                policy.max_pids
            };

        os_set_job_info(
            job_ptr,
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&ext_limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
            "JobObjectExtendedLimitInformation",
        )?;

        let ui_restrictions = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        };
        os_set_job_info(
            job_ptr,
            JobObjectBasicUIRestrictions,
            ptr::from_ref(&ui_restrictions).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>(),
            "JobObjectBasicUIRestrictions",
        )?;

        if let Some(quota) = policy.cpu_quota_percent {
            let cpu_info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
                    | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
                    CpuRate: u32::from(quota).saturating_mul(100),
                },
            };
            os_set_job_info(
                job_ptr,
                JobObjectCpuRateControlInformation,
                ptr::from_ref(&cpu_info).cast(),
                size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>(),
                "JobObjectCpuRateControlInformation",
            )?;
        }

        os_assign_process_to_job(job_ptr, process_handle)?;
        Ok(job_handle)
    }

    pub(super) fn grant_all_app_packages_read_execute_impl(
        path: &Path,
    ) -> Result<(), SandboxError> {
        let path_wide = encode_os_str_wide_nul(path.as_os_str());
        // 68 bytes (`SECURITY_MAX_SID_SIZE`), 4-byte aligned for Win32 `SID` and `TRUSTEE_W.ptstrName`.
        let mut sid_buf = [0u32; 17];
        let mut sid_size = u32::try_from(size_of::<[u32; 17]>()).unwrap_or(68);
        os_create_well_known_any_package_sid(&mut sid_buf, &mut sid_size)?;

        let (old_dacl, _sd_guard) = os_get_named_dacl(&path_wide)?;

        let inheritance = if path.is_dir() {
            SUB_CONTAINERS_AND_OBJECTS_INHERIT
        } else {
            NO_INHERITANCE
        };

        let explicit_access = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: sid_buf.as_mut_ptr().cast::<u16>(),
            },
        };

        let (new_dacl, _new_dacl_guard) = os_set_entries_in_acl(&explicit_access, old_dacl)?;
        os_set_named_dacl(&path_wide, new_dacl)
    }

    pub(super) fn query_current_process_appcontainer_status_impl()
    -> Result<AppContainerTokenInfo, SandboxError> {
        let token = os_open_current_process_token()?;
        let token_raw: HANDLE = token.as_raw_handle().cast();

        let is_ac_raw = os_query_token_u32(token_raw, TokenIsAppContainer)?;
        let is_appcontainer = is_ac_raw != 0;

        let (cap_buf, cap_bytes) = os_query_token_u32_buffer(token_raw, TokenCapabilities)?;
        let capability_count = if cap_buf.is_empty() && cap_bytes == 0 {
            0
        } else {
            parse_token_groups_count(&cap_buf, cap_bytes)?
        };

        let appcontainer_sid = if is_appcontainer {
            let sid_buf = os_query_token_variable(token_raw, TokenAppContainerSid)?;
            let ac_info = read_token_appcontainer_info(&sid_buf)?;
            if ac_info.TokenAppContainer.is_null() {
                None
            } else {
                Some(os_convert_sid_to_string(ac_info.TokenAppContainer)?)
            }
        } else {
            None
        };

        Ok(AppContainerTokenInfo {
            is_appcontainer,
            capability_count,
            appcontainer_sid,
        })
    }

    fn encode_wide_nul(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(core::iter::once(0)).collect()
    }

    fn encode_os_str_wide_nul(value: &std::ffi::OsStr) -> Vec<u16> {
        value.encode_wide().chain(core::iter::once(0)).collect()
    }

    #[allow(unsafe_code)]
    fn wrap_owned_handle(handle: HANDLE) -> OwnedHandle {
        // SAFETY: `handle` is a newly created, non-null, exclusively owned Win32 kernel handle.
        unsafe { OwnedHandle::from_raw_handle(handle.cast()) }
    }

    #[allow(unsafe_code)]
    fn zeroed_startup_info_ex() -> STARTUPINFOEXW {
        let uninit = MaybeUninit::<STARTUPINFOEXW>::zeroed();
        // SAFETY: `STARTUPINFOEXW` is a C POD struct for which all-zero initialization is valid.
        unsafe { uninit.assume_init() }
    }

    #[allow(unsafe_code)]
    fn zeroed_extended_limit_info() -> JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        let uninit = MaybeUninit::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>::zeroed();
        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a C POD struct for which zeroing is valid.
        unsafe { uninit.assume_init() }
    }

    #[allow(unsafe_code)]
    fn os_system_windows_directory() -> String {
        let mut buf = vec![0u16; 260];
        let cap = u32::try_from(buf.len()).unwrap_or(260);
        // SAFETY: `buf` is a writable UTF-16 buffer of `cap` code units for `GetSystemWindowsDirectoryW`.
        let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), cap) };
        if len == 0 {
            return r"C:\Windows".to_owned();
        }
        let Ok(len_usize) = usize::try_from(len) else {
            return r"C:\Windows".to_owned();
        };
        if len_usize < buf.len() {
            let resolved = String::from_utf16_lossy(&buf[..len_usize]);
            if !resolved.trim().is_empty() {
                return resolved;
            }
            return r"C:\Windows".to_owned();
        }
        let mut large = vec![0u16; len_usize.saturating_add(1)];
        let large_cap = u32::try_from(large.len()).unwrap_or(u32::MAX);
        // SAFETY: `large` is a writable UTF-16 buffer of `large_cap` code units.
        let len2 = unsafe { GetSystemWindowsDirectoryW(large.as_mut_ptr(), large_cap) };
        let Ok(len2_usize) = usize::try_from(len2) else {
            return r"C:\Windows".to_owned();
        };
        if len2_usize > 0 && len2_usize < large.len() {
            let resolved = String::from_utf16_lossy(&large[..len2_usize]);
            if !resolved.trim().is_empty() {
                return resolved;
            }
        }
        r"C:\Windows".to_owned()
    }

    #[allow(unsafe_code)]
    fn os_create_appcontainer_profile(
        name_wide: &[u16],
        display_wide: &[u16],
        desc_wide: &[u16],
        profile_name: &str,
    ) -> Result<Option<OwnedAppContainerSid>, SandboxError> {
        let mut raw_sid: PSID = ptr::null_mut();
        // SAFETY: All wide strings are NUL-terminated; `pcapabilities` is null with count 0
        // (zero capabilities granted); `raw_sid` receives a `FreeSid`-owned `PSID` on success.
        let hr = unsafe {
            CreateAppContainerProfile(
                name_wide.as_ptr(),
                display_wide.as_ptr(),
                desc_wide.as_ptr(),
                ptr::null(),
                0,
                &raw mut raw_sid,
            )
        };
        if hr >= 0 && !raw_sid.is_null() {
            return Ok(Some(OwnedAppContainerSid { raw: raw_sid }));
        }
        if hr == HRESULT_ALREADY_EXISTS {
            return Ok(None);
        }
        Err(SandboxError::SpawnFailed(format!(
            "CreateAppContainerProfile failed for `{profile_name}`: HRESULT 0x{:08x}",
            u32::from_ne_bytes(hr.to_ne_bytes())
        )))
    }

    #[allow(unsafe_code)]
    fn os_delete_appcontainer_profile(name_wide: &[u16]) {
        // SAFETY: `name_wide` is a valid NUL-terminated UTF-16 profile name.
        let _ = unsafe { DeleteAppContainerProfile(name_wide.as_ptr()) };
    }

    #[allow(unsafe_code)]
    fn os_create_pipe(sa: &SECURITY_ATTRIBUTES) -> Result<(HANDLE, HANDLE), SandboxError> {
        let mut read_pipe: HANDLE = ptr::null_mut();
        let mut write_pipe: HANDLE = ptr::null_mut();
        // SAFETY: `read_pipe`, `write_pipe`, and `sa` are valid stack pointers for `CreatePipe`.
        let ok = unsafe { CreatePipe(&raw mut read_pipe, &raw mut write_pipe, sa, 0) };
        if ok == 0 || read_pipe.is_null() || write_pipe.is_null() {
            return Err(SandboxError::SpawnFailed(format!(
                "CreatePipe failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok((read_pipe, write_pipe))
    }

    #[allow(unsafe_code)]
    fn os_set_handle_inheritable(handle: HANDLE) -> Result<(), SandboxError> {
        // SAFETY: `handle` is an open Win32 pipe handle owned by the caller.
        let ok = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        if ok == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "SetHandleInformation(HANDLE_FLAG_INHERIT) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_query_attribute_list_size(
        attribute_count: u32,
        required_bytes: &mut usize,
    ) -> Result<(), SandboxError> {
        // SAFETY: Querying size with a null attribute list is the documented first pass of
        // `InitializeProcThreadAttributeList`.
        let _ = unsafe {
            InitializeProcThreadAttributeList(ptr::null_mut(), attribute_count, 0, required_bytes)
        };
        if *required_bytes == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "InitializeProcThreadAttributeList size query failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_init_attribute_list(
        list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
        attribute_count: u32,
        required_bytes: &mut usize,
    ) -> Result<(), SandboxError> {
        // SAFETY: `list_ptr` points to a pointer-aligned buffer of at least `*required_bytes`.
        let ok = unsafe {
            InitializeProcThreadAttributeList(list_ptr, attribute_count, 0, required_bytes)
        };
        if ok == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "InitializeProcThreadAttributeList failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_update_attribute(
        list_ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
        attribute: u32,
        value_ptr: *const c_void,
        value_size: usize,
    ) -> Result<(), SandboxError> {
        let attr_usize = usize::try_from(attribute).map_err(|_| {
            SandboxError::SpawnFailed("PROC_THREAD_ATTRIBUTE constant overflow".to_owned())
        })?;
        // SAFETY: `list_ptr` is initialized and `value_ptr` points to a valid `value_size`-byte
        // attribute payload whose stack lifetime outlives `CreateProcessW` and `DeleteProcThreadAttributeList`.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                list_ptr,
                0,
                attr_usize,
                value_ptr,
                value_size,
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "UpdateProcThreadAttribute(0x{attribute:x}) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_create_process_w(
        inputs: &CreateProcessInputs<'_>,
    ) -> Result<PROCESS_INFORMATION, SandboxError> {
        let mut proc_info = PROCESS_INFORMATION {
            hProcess: ptr::null_mut(),
            hThread: ptr::null_mut(),
            dwProcessId: 0,
            dwThreadId: 0,
        };
        // Preserve full `STARTUPINFOEXW` provenance for `EXTENDED_STARTUPINFO_PRESENT`
        // (compile-time verified `offset_of!(STARTUPINFOEXW, StartupInfo) == 0`).
        let startup_info_ptr = ptr::from_ref(inputs.startup_ex).cast::<STARTUPINFOW>();
        // SAFETY: `application_name`, `command_line`, `environment`, `current_directory`,
        // `startup_ex` (with `cb == size_of::<STARTUPINFOEXW>()` and `EXTENDED_STARTUPINFO_PRESENT`),
        // and `proc_info` are valid for the duration of `CreateProcessW`.
        let ok = unsafe {
            CreateProcessW(
                inputs.application_name,
                inputs.command_line,
                ptr::null(),
                ptr::null(),
                1,
                inputs.creation_flags,
                inputs.environment,
                inputs.current_directory,
                startup_info_ptr,
                &raw mut proc_info,
            )
        };
        if ok == 0 || proc_info.hProcess.is_null() || proc_info.hThread.is_null() {
            return Err(SandboxError::SpawnFailed(format!(
                "CreateProcessW(AppContainer) failed for `{}`: {}",
                inputs.label,
                io::Error::last_os_error()
            )));
        }
        Ok(proc_info)
    }

    #[allow(unsafe_code)]
    fn os_create_job_object() -> Result<HANDLE, SandboxError> {
        // SAFETY: Creating a private unnamed Job Object with null security attributes is safe.
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            return Err(SandboxError::SpawnFailed(format!(
                "CreateJobObjectW failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(handle)
    }

    #[allow(unsafe_code)]
    fn os_set_job_info(
        job: HANDLE,
        info_class: i32,
        info_ptr: *const c_void,
        info_size: usize,
        class_name: &str,
    ) -> Result<(), SandboxError> {
        let len_u32 = u32::try_from(info_size)
            .map_err(|_| SandboxError::SpawnFailed(format!("{class_name} struct size overflow")))?;
        // SAFETY: `job` is a valid Job Object handle and `info_ptr` points to a valid
        // `len_u32`-byte struct matching `info_class`.
        let ok = unsafe { SetInformationJobObject(job, info_class, info_ptr, len_u32) };
        if ok == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "SetInformationJobObject({class_name}) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_assign_process_to_job(job: HANDLE, process: HANDLE) -> Result<(), SandboxError> {
        // SAFETY: Both `job` and `process` are valid open Win32 kernel handles.
        let ok = unsafe { AssignProcessToJobObject(job, process) };
        if ok == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "AssignProcessToJobObject failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_resume_thread(thread: HANDLE) -> Result<(), SandboxError> {
        // SAFETY: `thread` is the valid primary thread handle of the newly spawned suspended child.
        let prev = unsafe { ResumeThread(thread) };
        if prev == u32::MAX {
            return Err(SandboxError::SpawnFailed(format!(
                "ResumeThread failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_terminate_job_object(job: HANDLE, exit_code: u32) -> bool {
        // SAFETY: `job` is an open Win32 Job Object handle owned by the caller.
        unsafe { TerminateJobObject(job, exit_code) != 0 }
    }

    #[allow(unsafe_code)]
    fn os_terminate_process(process: HANDLE, exit_code: u32) -> bool {
        // SAFETY: `process` is an open Win32 process handle owned by the caller.
        unsafe { TerminateProcess(process, exit_code) != 0 }
    }

    #[allow(unsafe_code)]
    fn os_wait_for_single_object(handle: HANDLE, timeout_ms: u32) -> u32 {
        // SAFETY: `handle` is an open waitable Win32 process handle owned by the caller.
        unsafe { WaitForSingleObject(handle, timeout_ms) }
    }

    #[allow(unsafe_code)]
    fn os_get_exit_code_process(process: HANDLE) -> Result<Option<i32>, SandboxError> {
        let mut exit_code: u32 = 0;
        // SAFETY: `process` is a valid process handle and `exit_code` is a valid stack pointer.
        let ok = unsafe { GetExitCodeProcess(process, &raw mut exit_code) };
        if ok == 0 {
            return Err(SandboxError::ProcessTerminationFailed(format!(
                "GetExitCodeProcess failed: {}",
                io::Error::last_os_error()
            )));
        }
        if exit_code == STILL_ACTIVE_EXIT_CODE {
            return Ok(None);
        }
        Ok(Some(i32::from_ne_bytes(exit_code.to_ne_bytes())))
    }

    #[allow(unsafe_code)]
    fn os_create_well_known_any_package_sid(
        buf: &mut [u32],
        size: &mut u32,
    ) -> Result<(), SandboxError> {
        // SAFETY: `buf` is a 4-byte aligned writable buffer of length `*size` bytes for `CreateWellKnownSid`.
        let ok = unsafe {
            CreateWellKnownSid(
                WinBuiltinAnyPackageSid,
                ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                size,
            )
        };
        if ok == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "CreateWellKnownSid(WinBuiltinAnyPackageSid) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_get_named_dacl(path_wide: &[u16]) -> Result<(*mut ACL, LocalFreeGuard), SandboxError> {
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `path_wide` is NUL-terminated; `sd` is freed by the returned `LocalFreeGuard`.
        let rc = unsafe {
            GetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut dacl,
                ptr::null_mut(),
                &raw mut sd,
            )
        };
        let guard = LocalFreeGuard { ptr: sd };
        if rc != ERROR_SUCCESS {
            return Err(SandboxError::SpawnFailed(format!(
                "GetNamedSecurityInfoW failed with Win32 error {rc}"
            )));
        }
        Ok((dacl, guard))
    }

    #[allow(unsafe_code)]
    fn os_set_entries_in_acl(
        entry: &EXPLICIT_ACCESS_W,
        old_dacl: *const ACL,
    ) -> Result<(*mut ACL, LocalFreeGuard), SandboxError> {
        let mut new_dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `entry` points to 1 initialized `EXPLICIT_ACCESS_W` and `old_dacl` is valid or null;
        // `new_dacl` is freed by the returned `LocalFreeGuard`.
        let rc = unsafe { SetEntriesInAclW(1, entry, old_dacl, &raw mut new_dacl) };
        let guard = LocalFreeGuard {
            ptr: new_dacl.cast(),
        };
        if rc != ERROR_SUCCESS || new_dacl.is_null() {
            return Err(SandboxError::SpawnFailed(format!(
                "SetEntriesInAclW failed with Win32 error {rc}"
            )));
        }
        Ok((new_dacl, guard))
    }

    #[allow(unsafe_code)]
    fn os_set_named_dacl(path_wide: &[u16], new_dacl: *const ACL) -> Result<(), SandboxError> {
        // SAFETY: `path_wide` is NUL-terminated and `new_dacl` is a valid ACL returned by `SetEntriesInAclW`.
        let rc = unsafe {
            SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                new_dacl,
                ptr::null(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(SandboxError::SpawnFailed(format!(
                "SetNamedSecurityInfoW failed with Win32 error {rc}"
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_open_current_process_token() -> Result<OwnedHandle, SandboxError> {
        // SAFETY: `GetCurrentProcess` returns the pseudo-handle for the calling process.
        let current = unsafe { GetCurrentProcess() };
        let mut token_raw: HANDLE = ptr::null_mut();
        // SAFETY: `current` is the valid process pseudo-handle and `token_raw` is a valid out-pointer.
        let ok = unsafe { OpenProcessToken(current, TOKEN_QUERY, &raw mut token_raw) };
        if ok == 0 || token_raw.is_null() {
            return Err(SandboxError::SpawnFailed(format!(
                "OpenProcessToken(TOKEN_QUERY) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(wrap_owned_handle(token_raw))
    }

    #[allow(unsafe_code)]
    fn os_query_token_u32(token: HANDLE, info_class: i32) -> Result<u32, SandboxError> {
        let mut value: u32 = 0;
        let mut ret_len: u32 = 0;
        let len = u32::try_from(size_of::<u32>()).unwrap_or(4);
        // SAFETY: `token` is open with `TOKEN_QUERY`; `value` has size 4 matching `TokenIsAppContainer`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                info_class,
                (&raw mut value).cast(),
                len,
                &raw mut ret_len,
            )
        };
        if ok == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "GetTokenInformation({info_class}) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(value)
    }

    #[allow(unsafe_code)]
    fn os_query_token_variable(token: HANDLE, info_class: i32) -> Result<Vec<usize>, SandboxError> {
        let mut needed: u32 = 0;
        // SAFETY: Querying required buffer size with a null buffer and length 0 is documented by Win32.
        let _ =
            unsafe { GetTokenInformation(token, info_class, ptr::null_mut(), 0, &raw mut needed) };
        let last_err = io::Error::last_os_error();
        if needed == 0 {
            if last_err.raw_os_error()
                == Some(i32::from_ne_bytes(ERROR_INSUFFICIENT_BUFFER.to_ne_bytes()))
            {
                return Ok(Vec::new());
            }
            return Err(SandboxError::SpawnFailed(format!(
                "GetTokenInformation({info_class}) size query failed: {last_err}"
            )));
        }

        let needed_usize = usize::try_from(needed).unwrap_or(0);
        let words = needed_usize.div_ceil(size_of::<usize>()).max(1);
        let mut buffer = vec![0usize; words];
        let mut actual: u32 = 0;
        // SAFETY: `buffer` is pointer-aligned with capacity >= `needed` bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                info_class,
                buffer.as_mut_ptr().cast(),
                needed,
                &raw mut actual,
            )
        };
        if ok == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "GetTokenInformation({info_class}) failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(buffer)
    }

    #[allow(unsafe_code)]
    fn os_query_token_u32_buffer(
        token: HANDLE,
        info_class: i32,
    ) -> Result<(Vec<usize>, usize), SandboxError> {
        let mut needed: u32 = 0;
        // SAFETY: Querying required buffer size with a null buffer and length 0 is documented by Win32.
        let _ =
            unsafe { GetTokenInformation(token, info_class, ptr::null_mut(), 0, &raw mut needed) };
        let last_err = io::Error::last_os_error();
        if needed == 0 {
            if last_err.raw_os_error()
                == Some(i32::from_ne_bytes(ERROR_INSUFFICIENT_BUFFER.to_ne_bytes()))
            {
                return Ok((Vec::new(), 0));
            }
            return Err(SandboxError::SpawnFailed(format!(
                "GetTokenInformation({info_class}) size query failed: {last_err}"
            )));
        }

        let needed_usize = usize::try_from(needed).unwrap_or(0);
        let words = needed_usize.div_ceil(size_of::<usize>()).max(1);
        let mut buffer = vec![0usize; words];
        let mut actual: u32 = 0;
        // SAFETY: `buffer` is pointer-aligned (`align_of::<usize>() >= align_of::<TOKEN_GROUPS>()`)
        // with capacity >= `needed` bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                info_class,
                buffer.as_mut_ptr().cast(),
                needed,
                &raw mut actual,
            )
        };
        if ok == 0 {
            return Err(SandboxError::SpawnFailed(format!(
                "GetTokenInformation({info_class}) failed: {}",
                io::Error::last_os_error()
            )));
        }
        let actual_usize = usize::try_from(actual).unwrap_or(0);
        Ok((buffer, actual_usize))
    }

    #[allow(unsafe_code)]
    fn read_token_appcontainer_info(
        buf: &[usize],
    ) -> Result<TOKEN_APPCONTAINER_INFORMATION, SandboxError> {
        let byte_len = buf.len().saturating_mul(size_of::<usize>());
        if byte_len < size_of::<TOKEN_APPCONTAINER_INFORMATION>() {
            return Err(SandboxError::SpawnFailed(
                "TokenAppContainerSid buffer smaller than TOKEN_APPCONTAINER_INFORMATION"
                    .to_owned(),
            ));
        }
        let ptr_info: *const TOKEN_APPCONTAINER_INFORMATION = buf.as_ptr().cast();
        // SAFETY: `buf` is pointer-aligned and contains at least `size_of::<TOKEN_APPCONTAINER_INFORMATION>()`
        // bytes initialized by `GetTokenInformation(TokenAppContainerSid)`.
        Ok(unsafe { ptr::read(ptr_info) })
    }

    #[allow(unsafe_code)]
    fn os_convert_sid_to_string(sid: PSID) -> Result<String, SandboxError> {
        let mut wide_ptr: *mut u16 = ptr::null_mut();
        // SAFETY: `sid` is a valid SID pointer; `wide_ptr` is freed via `LocalFreeGuard`.
        let ok = unsafe { ConvertSidToStringSidW(sid, &raw mut wide_ptr) };
        let _guard = LocalFreeGuard {
            ptr: wide_ptr.cast(),
        };
        if ok == 0 || wide_ptr.is_null() {
            return Err(SandboxError::SpawnFailed(format!(
                "ConvertSidToStringSidW failed: {}",
                io::Error::last_os_error()
            )));
        }
        let mut units = Vec::new();
        let mut idx = 0usize;
        loop {
            let elem_ptr = wide_ptr.wrapping_add(idx);
            // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string valid
            // until `_guard` calls `LocalFree`.
            let unit = unsafe { *elem_ptr };
            if unit == 0 {
                break;
            }
            units.push(unit);
            idx += 1;
        }
        Ok(String::from_utf16_lossy(&units))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_token_groups_count_handles_zero_capability_short_buffers() {
        fn word_with_leading_u32(val: u32) -> usize {
            let mut bytes = [0u8; core::mem::size_of::<usize>()];
            bytes[..4].copy_from_slice(&val.to_ne_bytes());
            usize::from_ne_bytes(bytes)
        }

        // Zero-capability AppContainer tokens return 4 bytes (x86) or 8 bytes (x64)
        // (`FIELD_OFFSET(TOKEN_GROUPS, Groups)`), both smaller than `size_of::<TOKEN_GROUPS>()`.
        assert_eq!(
            parse_token_groups_count(&[word_with_leading_u32(0)], 4).expect("4B zero caps"),
            0
        );
        assert_eq!(
            parse_token_groups_count(&[word_with_leading_u32(0), 0usize], 8).expect("8B zero caps"),
            0
        );
        assert_eq!(
            parse_token_groups_count(&[word_with_leading_u32(3), 0usize], 8)
                .expect("non-zero caps"),
            3
        );
        assert!(parse_token_groups_count(&[], 0).is_err());
        assert!(parse_token_groups_count(&[word_with_leading_u32(0)], 3).is_err());
    }

    #[test]
    fn seed_appcontainer_baseline_env_seeds_non_secret_defaults_and_preserves_overrides() {
        let mut entries = vec![
            ("systemroot".to_owned(), r"E:\CustomWindows".to_owned()),
            ("VEIL_IPC_READ".to_owned(), "42".to_owned()),
        ];
        seed_appcontainer_baseline_env(&mut entries, r"D:\Windows\");

        // Must NOT duplicate caller-supplied `systemroot`.
        let sys_roots: Vec<_> = entries
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("SystemRoot"))
            .collect();
        assert_eq!(sys_roots.len(), 1);
        assert_eq!(sys_roots[0].1, r"E:\CustomWindows");

        // Must seed the remaining 6 non-secret OS baseline keys derived from `D:\Windows`.
        for (expected_key, expected_val) in [
            ("WINDIR", r"D:\Windows"),
            ("SystemDrive", "D:"),
            ("USERPROFILE", r"D:\Users\Default"),
            ("LOCALAPPDATA", r"D:\Users\Default\AppData\Local"),
            ("TEMP", r"D:\Windows\Temp"),
            ("TMP", r"D:\Windows\Temp"),
        ] {
            let found = entries
                .iter()
                .find(|(k, _)| k == expected_key)
                .map(|(_, v)| v.as_str());
            assert_eq!(found, Some(expected_val), "missing or wrong {expected_key}");
        }

        // Combined entries must produce a valid sorted UTF-16 environment block.
        let block = build_unicode_environment_block(&entries).expect("valid seeded env block");
        assert!(block.ends_with(&[0, 0]));
    }
}
