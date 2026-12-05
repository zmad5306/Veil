//! Cross-platform sandbox isolation policy and child spawn specifications.
//!
//! Enforces fail-closed validation (network disabled, clipboard disabled,
//! bounded memory/PID/IPC caps, and explicit environment allowlisting).

use core::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::SandboxError;

/// Default memory limit for an isolated document worker (512 MiB).
pub const DEFAULT_MEMORY_LIMIT_BYTES: u64 = 512 * 1024 * 1024;

/// Default maximum PID/thread count for an isolated document worker.
pub const DEFAULT_MAX_PIDS: u32 = 32;

/// Default maximum count of explicitly inherited IPC file descriptors / handles.
pub const DEFAULT_ALLOWED_INHERITED_FDS: usize = 4;

/// Hard upper bound on explicitly inherited IPC file descriptors / OS handles.
pub const ABSOLUTE_MAX_INHERITED_FDS: usize = 64;

/// Default maximum IPC frame payload size (4 MiB).
pub const DEFAULT_IPC_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Hard upper bound on configurable IPC frame payload size (64 MiB).
pub const ABSOLUTE_MAX_IPC_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Default bounded IPC queue depth (in-flight frames before backpressure).
pub const DEFAULT_IPC_QUEUE_DEPTH: usize = 16;

/// Hard upper bound on configurable IPC queue depth.
pub const ABSOLUTE_MAX_IPC_QUEUE_DEPTH: usize = 1024;

/// Default IPC I/O and backpressure timeout in milliseconds.
pub const DEFAULT_IPC_TIMEOUT_MS: u64 = 5_000;

/// Process-level exploit mitigation controls enforced by platform executors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ProcessMitigationPolicy {
    /// Prevent sandboxed workers from spawning child processes.
    pub disallow_child_process_creation: bool,
    /// Block Win32k GUI syscalls where headless execution permits it (Windows).
    pub disallow_win32k_system_calls: bool,
    /// Terminate on invalid OS handle usage (Windows `PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS`).
    pub enforce_strict_handle_checks: bool,
    /// Restrict binary loading to signed platform images where supported.
    pub block_non_microsoft_binaries: bool,
    /// Prohibit JIT / dynamic code generation inside the worker when supported.
    pub disable_dynamic_code: bool,
    /// Set `PR_SET_NO_NEW_PRIVS` (Linux) or equivalent privilege-escalation barrier.
    pub no_new_privileges: bool,
    /// Disable OS core dumps (`PR_SET_DUMPABLE=0` / `RLIMIT_CORE=0`).
    pub disable_core_dumps: bool,
}

impl Default for ProcessMitigationPolicy {
    fn default() -> Self {
        Self {
            disallow_child_process_creation: true,
            disallow_win32k_system_calls: false,
            enforce_strict_handle_checks: true,
            block_non_microsoft_binaries: false,
            disable_dynamic_code: true,
            no_new_privileges: true,
            disable_core_dumps: true,
        }
    }
}

/// Enterprise fallback strategy when an optional virtualization backend
/// (such as Windows Sandbox) is unavailable on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxFallbackPolicy {
    /// Fail closed and refuse to spawn the worker if the primary backend is unavailable.
    #[default]
    FailClosed,
    /// Degrade to the hardened OS `AppContainer` sandbox when ephemeral VM isolation is unavailable.
    DegradeToAppContainer,
}

/// Platform-agnostic isolation policy governing sandboxed document workers.
///
/// Always construct with [`SandboxPolicy::hardened_default`] (or [`Default::default`])
/// and validate with [`SandboxPolicy::validate_hardened`] prior to spawning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    /// Hard memory ceiling in bytes (`> 0`).
    pub memory_limit_bytes: u64,
    /// Optional CPU quota percentage (`Some(1..=100)` or `None` for unconstrained).
    pub cpu_quota_percent: Option<u8>,
    /// Maximum number of processes/threads allowed in the worker's cgroup/job (`> 0`).
    pub max_pids: u32,
    /// Disable swap backing (`memory.swap.max = 0` on Linux cgroups v2 / pagefile restrictions).
    pub disable_swap: bool,
    /// Whether network access is permitted (MUST be `false` under hardened validation).
    pub allow_network: bool,
    /// Whether host clipboard access is permitted (MUST be `false` under hardened validation).
    pub allow_clipboard: bool,
    /// Explicit read-only filesystem bind mounts permitted for the worker runtime.
    pub readonly_mounts: Vec<PathBuf>,
    /// Maximum number of explicitly inherited IPC file descriptors / OS handles.
    pub allowed_inherited_fds: usize,
    /// Process-level exploit mitigation controls.
    pub mitigations: ProcessMitigationPolicy,
    /// Fallback policy when optional virtualization isolation is unavailable.
    pub fallback: SandboxFallbackPolicy,
    /// Maximum permitted IPC frame payload size in bytes (`1..=ABSOLUTE_MAX_IPC_FRAME_BYTES`).
    pub ipc_max_frame_bytes: usize,
    /// Bounded IPC queue depth before backpressure engages (`1..=ABSOLUTE_MAX_IPC_QUEUE_DEPTH`).
    pub ipc_queue_depth: usize,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self::hardened_default()
    }
}

impl SandboxPolicy {
    /// Returns the baseline hardened isolation policy required by Veil (HLR §5).
    #[must_use]
    pub fn hardened_default() -> Self {
        Self {
            memory_limit_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            cpu_quota_percent: Some(80),
            max_pids: DEFAULT_MAX_PIDS,
            disable_swap: true,
            allow_network: false,
            allow_clipboard: false,
            readonly_mounts: Vec::new(),
            allowed_inherited_fds: DEFAULT_ALLOWED_INHERITED_FDS,
            mitigations: ProcessMitigationPolicy::default(),
            fallback: SandboxFallbackPolicy::FailClosed,
            ipc_max_frame_bytes: DEFAULT_IPC_MAX_FRAME_BYTES,
            ipc_queue_depth: DEFAULT_IPC_QUEUE_DEPTH,
        }
    }

    /// Validates that this policy satisfies Veil's fail-closed security invariants.
    ///
    /// Rejects:
    /// - `allow_network == true`
    /// - `allow_clipboard == true`
    /// - zero `memory_limit_bytes`, `max_pids`, `allowed_inherited_fds`, `ipc_max_frame_bytes`, or `ipc_queue_depth`
    /// - `allowed_inherited_fds > ABSOLUTE_MAX_INHERITED_FDS`
    /// - invalid `cpu_quota_percent` (`Some(0)` or `Some(v)` where `v > 100`)
    /// - `ipc_max_frame_bytes > ABSOLUTE_MAX_IPC_FRAME_BYTES` or `ipc_queue_depth > ABSOLUTE_MAX_IPC_QUEUE_DEPTH`
    /// - empty, whitespace-only, NUL-containing, relative, or parent-traversing (`..`) `readonly_mounts` entries
    pub fn validate_hardened(&self) -> Result<(), SandboxError> {
        if self.allow_network {
            return Err(SandboxError::InvalidPolicy(
                "hardened sandbox policy must disable network access (allow_network = false)"
                    .to_owned(),
            ));
        }
        if self.allow_clipboard {
            return Err(SandboxError::InvalidPolicy(
                "hardened sandbox policy must disable clipboard access (allow_clipboard = false)"
                    .to_owned(),
            ));
        }
        if self.memory_limit_bytes == 0 {
            return Err(SandboxError::InvalidPolicy(
                "memory_limit_bytes must be greater than zero".to_owned(),
            ));
        }
        if self.max_pids == 0 {
            return Err(SandboxError::InvalidPolicy(
                "max_pids must be greater than zero".to_owned(),
            ));
        }
        if self.allowed_inherited_fds == 0
            || self.allowed_inherited_fds > ABSOLUTE_MAX_INHERITED_FDS
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "allowed_inherited_fds must be in 1..={ABSOLUTE_MAX_INHERITED_FDS}, got {}",
                self.allowed_inherited_fds
            )));
        }
        if let Some(quota) = self.cpu_quota_percent
            && (quota == 0 || quota > 100)
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "cpu_quota_percent must be in 1..=100, got {quota}"
            )));
        }
        if self.ipc_max_frame_bytes == 0 || self.ipc_max_frame_bytes > ABSOLUTE_MAX_IPC_FRAME_BYTES
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "ipc_max_frame_bytes must be in 1..={ABSOLUTE_MAX_IPC_FRAME_BYTES}, got {}",
                self.ipc_max_frame_bytes
            )));
        }
        if self.ipc_queue_depth == 0 || self.ipc_queue_depth > ABSOLUTE_MAX_IPC_QUEUE_DEPTH {
            return Err(SandboxError::InvalidPolicy(format!(
                "ipc_queue_depth must be in 1..={ABSOLUTE_MAX_IPC_QUEUE_DEPTH}, got {}",
                self.ipc_queue_depth
            )));
        }
        for mount in &self.readonly_mounts {
            let as_str = mount.to_string_lossy();
            if as_str.trim().is_empty() || as_str.contains('\0') {
                return Err(SandboxError::InvalidPolicy(
                    "readonly_mounts entries must be non-empty, non-whitespace, and free of NUL bytes"
                        .to_owned(),
                ));
            }
            if !mount.is_absolute() {
                return Err(SandboxError::InvalidPolicy(
                    "readonly_mounts entries must be absolute paths".to_owned(),
                ));
            }
            if mount
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
            {
                return Err(SandboxError::InvalidPolicy(
                    "readonly_mounts entries must not contain parent directory traversal (`..`)"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Specification of the worker executable and allowlisted environment to launch
/// inside a sandbox.
///
/// Executors MUST clear the parent environment by default (`env_clear`) and pass
/// only entries explicitly listed in `env_allowlist`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSpawnSpec {
    /// Executable path to launch inside the sandbox.
    pub program: PathBuf,
    /// Positional command-line arguments (never pass secrets via argv!).
    pub args: Vec<String>,
    /// Explicit environment variable allowlist (`(key, value)` pairs).
    /// Parent ambient environment variables are NOT inherited.
    pub env_allowlist: Vec<(String, String)>,
    /// Optional working directory inside the sandbox.
    pub working_dir: Option<PathBuf>,
    /// Human-readable non-secret label for audit and diagnostic tracing.
    pub label: String,
}

impl SandboxSpawnSpec {
    /// Creates a minimal clear-environment spawn specification.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>, label: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env_allowlist: Vec::new(),
            working_dir: None,
            label: label.into(),
        }
    }

    /// Appends positional command-line arguments.
    #[must_use]
    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Adds a single explicitly allowlisted environment variable.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env_allowlist.push((key.into(), value.into()));
        self
    }

    /// Sets the worker's working directory.
    #[must_use]
    pub fn with_working_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(dir.into());
        self
    }

    /// Validates structural safety invariants before spawning.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.program.as_os_str().is_empty() {
            return Err(SandboxError::InvalidSpawnSpec(
                "program path must not be empty".to_owned(),
            ));
        }
        if self.program.to_string_lossy().contains('\0') {
            return Err(SandboxError::InvalidSpawnSpec(
                "program path must not contain NUL bytes".to_owned(),
            ));
        }
        if self.label.trim().is_empty() {
            return Err(SandboxError::InvalidSpawnSpec(
                "spawn label must not be empty".to_owned(),
            ));
        }
        for arg in &self.args {
            if arg.contains('\0') {
                return Err(SandboxError::InvalidSpawnSpec(
                    "arguments must not contain NUL bytes".to_owned(),
                ));
            }
        }
        for (key, value) in &self.env_allowlist {
            if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
                return Err(SandboxError::InvalidSpawnSpec(
                    "env_allowlist entries must have valid non-empty keys without '=' or NUL bytes"
                        .to_owned(),
                ));
            }
        }
        if let Some(dir) = &self.working_dir
            && (dir.as_os_str().is_empty() || dir.to_string_lossy().contains('\0'))
        {
            return Err(SandboxError::InvalidSpawnSpec(
                "working_dir must be non-empty and free of NUL bytes".to_owned(),
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for SandboxSpawnSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_keys: Vec<&str> = self.env_allowlist.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("SandboxSpawnSpec")
            .field("program", &self.program)
            .field("args_count", &self.args.len())
            .field("env_allowlist_keys", &env_keys)
            .field("working_dir", &self.working_dir)
            .field("label", &self.label)
            .finish()
    }
}
