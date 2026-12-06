//! Linux namespace isolation (`CLONE_NEWUSER`, `CLONE_NEWNS` + `pivot_root`,
//! `CLONE_NEWPID`, `CLONE_NEWNET`), `PR_SET_PDEATHSIG` + `RLIMIT_CORE=0` +
//! `PR_SET_DUMPABLE=0` + `PR_SET_NO_NEW_PRIVS` hardening, cgroups v2 attachment,
//! and `seccomp-bpf` integration (HLR §5, §7; Phase 3 Story `#59`).
//!
//! # Async-Signal-Safety Invariant
//! Rust test binaries and desktop apps are multithreaded. Every `CString`, `uid_map` /
//! `gid_map` buffer, pre-fork `cgroup.procs` path, `statvfs` preserved mount flag,
//! `readonly_mounts` target path, and compiled `Vec<BpfInstruction>` is pre-allocated in
//! the parent process **before** `Command::spawn()`. Inside `pre_exec` (and inside the
//! lightweight forked capability probe), only async-signal-safe raw syscalls are invoked —
//! zero heap allocations, zero mutexes, and zero `std::fs` calls.
//!
//! # `CLONE_NEWPID` Double-Fork Supervisor Architecture
//! `unshare(CLONE_NEWPID)` places only *subsequent* child processes in the new PID
//! namespace. Inside `pre_exec`:
//! 1. `Child A` (outer supervisor) configures `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_CORE=0`,
//!    attaches itself to the pre-created cgroups v2 scope by writing `"0"` to `cgroup.procs`
//!    **before** `unshare(CLONE_NEWUSER)` and **before** `fork()` so `Child B` atomically
//!    inherits all cgroups v2 limits from birth, then calls
//!    `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET)`, writes
//!    `setgroups`/`uid_map`/`gid_map`, sets `PR_SET_DUMPABLE=0`, creates an `O_CLOEXEC`
//!    sync pipe, and calls `fork()`.
//! 2. `Child A` closes `sync_r` AND closes every file descriptor other than `sync_w`
//!    (including `stdin`, `stdout`, `stderr`, and Rust's hidden `CLOEXEC` exec-error
//!    pipe) so `Command::spawn()` never deadlocks, then waits on `Child B` and forwards
//!    its exit status (wrapping signal termination as standard POSIX `128 + sig` exit code).
//! 3. `Child B` (PID 1 in the new PID namespace) sets `PR_SET_PDEATHSIG(SIGKILL)`,
//!    checks `poll(sync_r, POLLIN, 0)` for `POLLHUP` (closing the fork-to-prctl race
//!    window without relying on `getppid()`, which is `0` in a new PID namespace),
//!    marks all inherited FDs `>= 3` as `FD_CLOEXEC` (`SYS_close_range` + `fcntl` fallback),
//!    builds a minimal read-only `pivot_root` filesystem, mounts a fresh `/proc`,
//!    drops **all** user-namespace Linux capabilities (`CapBnd`, `CapAmb`, `CapEff`,
//!    `CapPrm`, `CapInh`), re-applies `RLIMIT_CORE=0` / `PR_SET_DUMPABLE=0` /
//!    `PR_SET_NO_NEW_PRIVS=1`, installs the pre-compiled `PreExecLauncher` `seccomp-bpf`
//!    filter fail-closed, and returns `Ok(())` so Rust executes `execve("/veil-worker", ...)`
//!    with stdio pipes attached directly to `Child B`. Veil worker binaries should
//!    subsequently stack [`crate::linux::SeccompProfile::StrictWorker`] immediately after
//!    startup to permanently block post-launch `execve`.

use core::fmt;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use veil_crypto::{PurgeRegistry, SharedSecretHandle};

use crate::error::SandboxError;
use crate::executor::{
    DEFAULT_WORKER_SHM_BYTES, SandboxCapabilities, SandboxExecutor, SandboxExitStatus,
    SandboxPlatform, SandboxProcess,
};
use crate::ipc::MemoryPipeChannel;
use crate::linux::cgroups::{CgroupEnforcementMode, CgroupV2Limits, probe_cgroup_v2_capabilities};
use crate::linux::seccomp::{
    SeccompConfig, SeccompDefaultAction, SeccompProfile, is_seccomp_supported,
};
use crate::policy::{SandboxPolicy, SandboxSpawnSpec};

/// Default ephemeral `/tmp` `tmpfs` size cap inside the isolated mount namespace (16 MiB).
pub const DEFAULT_ISOLATED_TMPFS_BYTES: u64 = 16 * 1024 * 1024;

/// Runtime Linux user/mount/PID/network namespace capability probe report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct LinuxNamespaceCapabilities {
    /// `true` if unprivileged user+mount+PID+net namespaces and uid/gid mapping succeeded.
    pub supported: bool,
    /// `true` if `CLONE_NEWUSER` + `uid_map`/`gid_map` mapping succeeded unprivileged.
    pub unprivileged_userns: bool,
    /// `true` if `CLONE_NEWNS` succeeded.
    pub mount_ns: bool,
    /// `true` if `CLONE_NEWPID` succeeded.
    pub pid_ns: bool,
    /// `true` if `CLONE_NEWNET` succeeded.
    pub net_ns: bool,
    /// `true` if `pivot_root` isolation prerequisites are satisfied.
    pub pivot_root_ready: bool,
    /// `true` if `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` is enabled (`1`).
    pub apparmor_userns_restricted: bool,
    /// Human-readable non-secret diagnostic summary.
    pub detail: String,
}

/// Configuration for [`LinuxNamespaceSandboxExecutor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct LinuxNamespaceConfig {
    /// Enable unprivileged user namespace (`CLONE_NEWUSER`). Must be `true`.
    pub enable_user_ns: bool,
    /// Enable isolated mount namespace + `pivot_root` (`CLONE_NEWNS`). Must be `true`.
    pub enable_mount_ns: bool,
    /// Enable isolated PID namespace (`CLONE_NEWPID`, child sees PID 1). Must be `true`.
    pub enable_pid_ns: bool,
    /// Enable empty network namespace (`CLONE_NEWNET`). Must be `true`.
    pub enable_net_ns: bool,
    /// Optional size-capped ephemeral `tmpfs` mounted `noexec,nosuid,nodev` at `/tmp`.
    pub mount_tmpfs: Option<u64>,
    /// Optional `seccomp-bpf` filter installed inside `pre_exec` prior to `execve`.
    pub seccomp: Option<SeccompConfig>,
    /// Policy governing cgroups v2 delegation (`BestEffort` default vs fail-closed `Required`).
    pub cgroup_mode: CgroupEnforcementMode,
    /// Optional explicit delegated cgroups v2 parent directory override.
    pub cgroup_parent: Option<PathBuf>,
}

impl Default for LinuxNamespaceConfig {
    fn default() -> Self {
        Self::hardened_default()
    }
}

impl LinuxNamespaceConfig {
    /// Returns Veil's hardened Linux namespace configuration: all four namespaces
    /// enabled, 16 MiB `noexec,nosuid,nodev` `/tmp` `tmpfs`, `PreExecLauncher`
    /// `seccomp-bpf` enabled, and `BestEffort` cgroups v2 attachment.
    #[must_use]
    pub fn hardened_default() -> Self {
        Self {
            enable_user_ns: true,
            enable_mount_ns: true,
            enable_pid_ns: true,
            enable_net_ns: true,
            mount_tmpfs: Some(DEFAULT_ISOLATED_TMPFS_BYTES),
            seccomp: Some(SeccompConfig::pre_exec_launcher()),
            cgroup_mode: CgroupEnforcementMode::BestEffort,
            cgroup_parent: None,
        }
    }

    /// Configures or disables `seccomp-bpf` installation inside `pre_exec`.
    #[must_use]
    pub const fn with_seccomp(mut self, seccomp: Option<SeccompConfig>) -> Self {
        self.seccomp = seccomp;
        self
    }

    /// Configures or disables the ephemeral `noexec,nosuid,nodev` `/tmp` `tmpfs` cap in bytes.
    #[must_use]
    pub const fn with_mount_tmpfs(mut self, size_bytes: Option<u64>) -> Self {
        self.mount_tmpfs = size_bytes;
        self
    }

    /// Configures cgroups v2 enforcement mode (`Required` vs `BestEffort`).
    #[must_use]
    pub const fn with_cgroup_mode(mut self, mode: CgroupEnforcementMode) -> Self {
        self.cgroup_mode = mode;
        self
    }

    /// Overrides the cgroups v2 parent directory used for child worker cgroups.
    #[must_use]
    pub fn with_cgroup_parent(mut self, parent: Option<PathBuf>) -> Self {
        self.cgroup_parent = parent;
        self
    }

    /// Validates that all mandatory namespace boundaries and `tmpfs` bounds are enabled.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if !self.enable_user_ns {
            return Err(SandboxError::InvalidPolicy(
                "LinuxNamespaceConfig requires enable_user_ns = true".to_owned(),
            ));
        }
        if !self.enable_mount_ns {
            return Err(SandboxError::InvalidPolicy(
                "LinuxNamespaceConfig requires enable_mount_ns = true".to_owned(),
            ));
        }
        if !self.enable_pid_ns {
            return Err(SandboxError::InvalidPolicy(
                "LinuxNamespaceConfig requires enable_pid_ns = true".to_owned(),
            ));
        }
        if !self.enable_net_ns {
            return Err(SandboxError::InvalidPolicy(
                "LinuxNamespaceConfig requires enable_net_ns = true".to_owned(),
            ));
        }
        if let Some(0) = self.mount_tmpfs {
            return Err(SandboxError::InvalidPolicy(
                "LinuxNamespaceConfig mount_tmpfs size must be greater than zero when enabled"
                    .to_owned(),
            ));
        }
        if let Some(seccomp_cfg) = self.seccomp {
            if seccomp_cfg.profile == SeccompProfile::StrictWorker {
                return Err(SandboxError::InvalidPolicy(
                    "LinuxNamespaceConfig::seccomp cannot use SeccompProfile::StrictWorker inside pre_exec because it blocks execve(\"/veil-worker\"); use SeccompProfile::PreExecLauncher and stack StrictWorker inside the worker after startup".to_owned(),
                ));
            }
            if matches!(seccomp_cfg.default_action, SeccompDefaultAction::Errno(0)) {
                return Err(SandboxError::InvalidPolicy(
                    "LinuxNamespaceConfig::seccomp forbids SeccompDefaultAction::Errno(0) because Linux SECCOMP_RET_ERRNO | 0 returns fake success (0)".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Probes host Linux namespace capabilities via sysctl inspection and a real
/// lightweight forked `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET)`
/// + `uid_map`/`gid_map` check.
#[must_use]
pub fn probe_linux_namespace_capabilities() -> LinuxNamespaceCapabilities {
    #[cfg(target_os = "linux")]
    {
        linux_impl::probe_namespaces()
    }
    #[cfg(not(target_os = "linux"))]
    {
        LinuxNamespaceCapabilities {
            supported: false,
            unprivileged_userns: false,
            mount_ns: false,
            pid_ns: false,
            net_ns: false,
            pivot_root_ready: false,
            apparmor_userns_restricted: false,
            detail: "Linux namespaces are only supported on Linux".to_owned(),
        }
    }
}

/// Linux [`SandboxExecutor`] isolating child workers inside unprivileged user, mount
/// (`pivot_root` read-only rootfs + optional `tmpfs`), PID, and empty network namespaces,
/// paired with pre-fork cgroups v2 limits, full user-namespace capability dropping,
/// inherited-FD `FD_CLOEXEC` sanitization, and `seccomp-bpf` syscall filtering.
///
/// # Linux `PR_SET_PDEATHSIG` Thread-Lifetime Warning
/// On Linux, [`LinuxNamespaceSandboxExecutor::spawn`] configures `PR_SET_PDEATHSIG(SIGKILL)`
/// in the child's `pre_exec` hook. The Linux kernel delivers `PDEATHSIG` when the **spawning
/// OS thread** terminates — not only when the entire parent process exits. Callers (such as
/// `veil-desktop` or async runtimes) MUST NOT call `spawn()` from ephemeral worker threads
/// (for example `tokio::task::spawn_blocking`) that exit while the isolated worker should
/// remain running.
///
/// # Two-Stage `seccomp-bpf` Stacking & Signal Wrapping
/// Because classic `seccomp-bpf` is stateless, `pre_exec` installs
/// [`SeccompProfile::PreExecLauncher`] so the kernel permits `execve("/veil-worker")`.
/// Veil worker binaries should immediately stack [`SeccompProfile::StrictWorker`] after
/// startup to permanently block post-launch `execve`. If the PID 1 worker (`Child B`) is
/// terminated by a signal (such as `SIGSYS`), the outer supervisor (`Child A`) forwards
/// standard POSIX shell status `128 + sig` (`SandboxExitStatus::code == Some(128 + sig)`).
#[derive(Debug, Clone)]
pub struct LinuxNamespaceSandboxExecutor {
    config: LinuxNamespaceConfig,
    shared_memory_bytes: usize,
    io_timeout_override: Option<Duration>,
}

impl Default for LinuxNamespaceSandboxExecutor {
    fn default() -> Self {
        Self::new(LinuxNamespaceConfig::hardened_default())
    }
}

impl LinuxNamespaceSandboxExecutor {
    /// Creates a new [`LinuxNamespaceSandboxExecutor`] with the supplied configuration.
    #[must_use]
    pub const fn new(config: LinuxNamespaceConfig) -> Self {
        Self {
            config,
            shared_memory_bytes: DEFAULT_WORKER_SHM_BYTES,
            io_timeout_override: None,
        }
    }

    /// Returns the active [`LinuxNamespaceConfig`].
    #[must_use]
    pub const fn config(&self) -> &LinuxNamespaceConfig {
        &self.config
    }

    /// Returns the configured per-worker anonymous shared-memory size in bytes.
    #[must_use]
    pub const fn shared_memory_bytes(&self) -> usize {
        self.shared_memory_bytes
    }

    /// Returns the configured IPC I/O timeout override, if any.
    #[must_use]
    pub const fn io_timeout_override(&self) -> Option<Duration> {
        self.io_timeout_override
    }

    /// Configures the byte size of the anonymous [`crate::ipc::SharedMemoryRegion`] per worker.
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
}

impl SandboxExecutor for LinuxNamespaceSandboxExecutor {
    fn name(&self) -> &'static str {
        "linux-namespaces"
    }

    fn platform(&self) -> SandboxPlatform {
        SandboxPlatform::Linux
    }

    fn capabilities(&self) -> SandboxCapabilities {
        let ns = probe_linux_namespace_capabilities();
        let cg = probe_cgroup_v2_capabilities(self.config.cgroup_parent.as_deref());
        SandboxCapabilities {
            network_isolation: ns.supported && ns.net_ns && self.config.enable_net_ns,
            filesystem_isolation: ns.supported
                && ns.mount_ns
                && ns.pivot_root_ready
                && self.config.enable_mount_ns,
            pid_isolation: ns.supported && ns.pid_ns && self.config.enable_pid_ns,
            memory_limit: cg.can_enforce_limits() && cg.has_controller("memory"),
            cpu_quota: cg.can_enforce_limits() && cg.has_controller("cpu"),
            syscall_filtering: self.config.seccomp.is_some() && is_seccomp_supported(),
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
                "LinuxNamespaceSandboxExecutor requires at least 2 inherited stdio pipe FDs, got {}",
                policy.allowed_inherited_fds
            )));
        }
        spec.validate()?;
        self.config.validate()?;
        let limits = CgroupV2Limits::from_policy(policy)?;

        #[cfg(target_os = "linux")]
        {
            linux_impl::spawn_namespaced_worker(self, spec, policy, &limits, purge_registry)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&limits, purge_registry);
            Err(SandboxError::UnsupportedPlatform(
                "LinuxNamespaceSandboxExecutor is only supported on Linux".to_owned(),
            ))
        }
    }
}

/// Running isolated Linux namespace worker process managed by [`LinuxNamespaceSandboxExecutor`].
///
/// Dropping this handle deterministically closes IPC pipes, terminates and reaps the
/// outer supervisor + PID 1 namespace worker (via `PR_SET_PDEATHSIG(SIGKILL)`),
/// removes any attached cgroups v2 scope, scrubs the attached [`crate::ipc::SharedMemoryRegion`],
/// and unregisters its [`PurgeRegistry`] cleanup hook.
pub struct LinuxNamespaceProcess {
    #[cfg(target_os = "linux")]
    inner: linux_impl::LinuxProcessInner,
    #[cfg(not(target_os = "linux"))]
    never: core::convert::Infallible,
}

impl fmt::Debug for LinuxNamespaceProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(target_os = "linux")]
        {
            self.inner.fmt_debug(f)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = f;
            match self.never {}
        }
    }
}

impl SandboxProcess for LinuxNamespaceProcess {
    fn pid(&self) -> Option<u32> {
        #[cfg(target_os = "linux")]
        {
            Some(self.inner.pid)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    fn channel(&mut self) -> &mut MemoryPipeChannel {
        #[cfg(target_os = "linux")]
        {
            &mut self.inner.channel
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    fn shared_memory(&self) -> Option<&SharedSecretHandle<crate::ipc::SharedMemoryRegion>> {
        #[cfg(target_os = "linux")]
        {
            Some(&self.inner.shared_memory)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    fn is_alive(&mut self) -> Result<bool, SandboxError> {
        #[cfg(target_os = "linux")]
        {
            self.inner.is_alive()
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }

    fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
        #[cfg(target_os = "linux")]
        {
            self.inner.terminate_and_reap()
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self.never {}
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxNamespaceProcess {
    fn drop(&mut self) {
        let _ = self.inner.terminate_and_reap();
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
    use core::fmt;
    use core::mem::MaybeUninit;
    use core::ptr;
    use std::collections::HashSet;
    use std::ffi::{CString, OsStr};
    use std::fs;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::{Component, Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use veil_crypto::{PurgeRegistry, SharedSecretHandle};

    use super::{LinuxNamespaceCapabilities, LinuxNamespaceProcess, LinuxNamespaceSandboxExecutor};
    use crate::error::SandboxError;
    use crate::executor::{SandboxExitStatus, SandboxProcess};
    use crate::ipc::{MemoryPipeChannel, MemoryPipeConfig, SharedMemoryRegion};
    use crate::linux::cgroups::{
        CgroupEnforcementMode, CgroupV2Guard, CgroupV2Limits, probe_cgroup_v2_capabilities,
    };
    use crate::linux::seccomp::{
        BpfInstruction, SeccompArch, compile_seccomp_filter, install_bpf_instructions_raw,
    };
    use crate::policy::{SandboxPolicy, SandboxSpawnSpec};

    const PROBE_ERR_UNSHARE: i32 = 10;
    const PROBE_ERR_SETGROUPS: i32 = 11;
    const PROBE_ERR_UID_MAP: i32 = 12;
    const PROBE_ERR_GID_MAP: i32 = 13;

    const STAGING_TMPFS_OPTS: &str = "size=4194304,mode=0755";
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const CLOSE_RANGE_CLOEXEC_FLAG: c_uint = 1 << 2;
    const AT_RECURSIVE_RAW: c_int = 0x8000;
    const MOUNT_ATTR_RDONLY: u64 = 0x0000_0001;
    const MOUNT_ATTR_NOSUID: u64 = 0x0000_0002;
    const MOUNT_ATTR_NODEV: u64 = 0x0000_0004;
    const MOUNT_ATTR_NOEXEC: u64 = 0x0000_0008;
    const TEARDOWN_GRACE_TIMEOUT: Duration = Duration::from_secs(2);

    static CHILD_A_SUPERVISED_PID: AtomicI32 = AtomicI32::new(0);
    static CHILD_A_TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);

    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    #[repr(C)]
    struct MountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    }

    #[allow(unsafe_code)]
    extern "C" fn child_a_sigterm_handler(_sig: c_int) {
        // SAFETY: `libc::__errno_location` returns a valid thread-local pointer to `errno`
        // and is async-signal-safe on Linux.
        let errno_ptr = unsafe { libc::__errno_location() };
        // SAFETY: `errno_ptr` returned by `libc::__errno_location()` is valid and aligned for read.
        let saved_errno = unsafe { *errno_ptr };

        CHILD_A_TERMINATE_REQUESTED.store(true, Ordering::SeqCst);
        let child_b = CHILD_A_SUPERVISED_PID.load(Ordering::SeqCst);
        if child_b > 0 {
            // SAFETY: `libc::kill` is async-signal-safe (POSIX.1-2008) and `child_b > 0`
            // targets the supervised PID-namespace init process (`Child B`), which atomically
            // terminates every process in the PID namespace.
            let _ = unsafe { libc::kill(child_b, libc::SIGKILL) };
        }

        // SAFETY: `errno_ptr` returned by `libc::__errno_location()` is valid and aligned for
        // write; restoring `saved_errno` prevents signal delivery from clobbering `errno` in
        // interrupted syscalls such as `waitpid`.
        unsafe {
            *errno_ptr = saved_errno;
        }
    }

    pub(super) struct LinuxProcessInner {
        pub(super) label: String,
        pub(super) pid: u32,
        pub(super) channel: MemoryPipeChannel,
        pub(super) shared_memory: SharedSecretHandle<SharedMemoryRegion>,
        child_state: Arc<Mutex<LinuxChildState>>,
        purge_registry: PurgeRegistry,
        purge_hook_id: Option<u64>,
    }

    #[derive(Debug)]
    struct LinuxChildState {
        child: Option<Child>,
        cgroup_guard: Option<CgroupV2Guard>,
        pid: u32,
        exit_status: Option<SandboxExitStatus>,
    }

    impl LinuxProcessInner {
        pub(super) fn fmt_debug(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let has_cgroup = match self.child_state.lock() {
                Ok(g) => g.cgroup_guard.is_some(),
                Err(poisoned) => poisoned.into_inner().cgroup_guard.is_some(),
            };
            f.debug_struct("LinuxNamespaceProcess")
                .field("label", &self.label)
                .field("pid", &self.pid)
                .field("channel_closed", &self.channel.is_closed())
                .field("cgroup_attached", &has_cgroup)
                .finish_non_exhaustive()
        }

        pub(super) fn is_alive(&mut self) -> Result<bool, SandboxError> {
            let mut guard = match self.child_state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if guard.exit_status.is_some() {
                return Ok(false);
            }
            let Some(child) = guard.child.as_mut() else {
                return Ok(false);
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    guard.exit_status = Some(exit_status_from_os(status, false));
                    guard.child = None;
                    drop(guard.cgroup_guard.take());
                    drop(guard);
                    self.channel.close();
                    self.shared_memory.with_lock(SharedMemoryRegion::scrub);
                    if let Some(hook_id) = self.purge_hook_id.take() {
                        self.purge_registry.unregister_hook(hook_id);
                    }
                    Ok(false)
                }
                Ok(None) => Ok(true),
                Err(err) => Err(SandboxError::ProcessTerminationFailed(format!(
                    "try_wait failed for pid {}: {err}",
                    self.pid
                ))),
            }
        }

        pub(super) fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
            self.channel.close();

            let status = {
                let mut guard = match self.child_state.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                reap_linux_child_locked(&mut guard, true)
            };

            self.shared_memory.with_lock(SharedMemoryRegion::scrub);

            if let Some(hook_id) = self.purge_hook_id.take() {
                self.purge_registry.unregister_hook(hook_id);
            }

            status
        }
    }

    fn exit_status_from_os(status: ExitStatus, forced_termination: bool) -> SandboxExitStatus {
        SandboxExitStatus {
            code: status.code(),
            terminated_by_signal: status.signal(),
            forced_termination,
            reaped: true,
        }
    }

    fn reap_linux_child_locked(
        state: &mut LinuxChildState,
        force_kill: bool,
    ) -> Result<SandboxExitStatus, SandboxError> {
        if let Some(existing) = state.exit_status {
            return Ok(existing);
        }
        let Some(mut child) = state.child.take() else {
            drop(state.cgroup_guard.take());
            let status = SandboxExitStatus {
                code: None,
                terminated_by_signal: None,
                forced_termination: force_kill,
                reaped: true,
            };
            state.exit_status = Some(status);
            return Ok(status);
        };

        if let Ok(Some(exited)) = child.try_wait() {
            drop(state.cgroup_guard.take());
            let status = exit_status_from_os(exited, false);
            state.exit_status = Some(status);
            return Ok(status);
        }

        let mut forced = false;
        if force_kill {
            // 1. When a cgroup v2 scope is attached, atomically kill every process inside it
            //    (`cgroup.kill = 1` with `cgroup.procs` SIGKILL fallback) and wait until
            //    `populated 0` so `Child B` and any descendants are guaranteed dead BEFORE
            //    `child.wait()`, `rmdir`, and `SharedMemoryRegion::scrub`.
            if let Some(ref guard) = state.cgroup_guard {
                let _ = guard.kill_all_and_wait(TEARDOWN_GRACE_TIMEOUT);
                forced = true;
            }

            if let Ok(Some(exited)) = child.try_wait() {
                drop(state.cgroup_guard.take());
                let status = exit_status_from_os(exited, forced);
                state.exit_status = Some(status);
                return Ok(status);
            }

            // 2. For cgroup-less (`BestEffort`) runs or if `Child A` is still alive: send
            //    `SIGTERM` to `Child A` so its async-signal-safe handler `SIGKILL`s and reaps
            //    `Child B` (PID 1 of the PID namespace) before `Child A` exits. Poll
            //    `child.try_wait()` up to `TEARDOWN_GRACE_TIMEOUT` before escalating to `SIGKILL`.
            if let Ok(raw_pid) = libc::pid_t::try_from(state.pid)
                && raw_pid > 0
                && os_kill_raw(raw_pid, libc::SIGTERM).is_ok()
            {
                forced = true;
                let deadline = Instant::now() + TEARDOWN_GRACE_TIMEOUT;
                loop {
                    if let Ok(Some(exited)) = child.try_wait() {
                        drop(state.cgroup_guard.take());
                        let status = exit_status_from_os(exited, forced);
                        state.exit_status = Some(status);
                        return Ok(status);
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    thread::sleep((deadline - now).min(Duration::from_millis(5)));
                }
            }

            // 3. Final escalation to `SIGKILL` if `Child A` did not exit within grace timeout.
            match child.kill() {
                Ok(()) => {
                    forced = true;
                }
                Err(err) => {
                    if let Ok(Some(exited)) = child.try_wait() {
                        drop(state.cgroup_guard.take());
                        let status = exit_status_from_os(exited, forced);
                        state.exit_status = Some(status);
                        return Ok(status);
                    }
                    if err.kind() == io::ErrorKind::InvalidInput
                        || err.kind() == io::ErrorKind::PermissionDenied
                    {
                        // Process already exited between `try_wait` and `kill`.
                    } else {
                        let _ = child.wait();
                        drop(state.cgroup_guard.take());
                        return Err(SandboxError::ProcessTerminationFailed(format!(
                            "kill failed for pid {}: {err}",
                            state.pid
                        )));
                    }
                }
            }
        }

        let waited = child.wait().map_err(|err| {
            drop(state.cgroup_guard.take());
            SandboxError::ProcessTerminationFailed(format!(
                "wait failed for pid {}: {err}",
                state.pid
            ))
        })?;
        drop(state.cgroup_guard.take());
        let status = exit_status_from_os(waited, forced);
        state.exit_status = Some(status);
        Ok(status)
    }

    // -----------------------------------------------------------------------
    // Runtime Capability Probe (Sysctls + Lightweight Forked Unshare Probe)
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    pub(super) fn probe_namespaces() -> LinuxNamespaceCapabilities {
        let userns_sysctl_disabled =
            fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
                .is_ok_and(|v| v.trim() == "0");
        let apparmor_userns_restricted =
            fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
                .is_ok_and(|v| v.trim() == "1");

        // Pre-allocate all CStrings and map buffers BEFORE `fork()` for async-signal-safety.
        let user_id = os_geteuid();
        let group_id = os_getegid();
        let uid_map = format!("0 {user_id} 1\n");
        let gid_map = format!("0 {group_id} 1\n");
        let setgroups_path = CString::new("/proc/self/setgroups").ok();
        let uid_map_path = CString::new("/proc/self/uid_map").ok();
        let gid_map_path = CString::new("/proc/self/gid_map").ok();

        let (Some(setgroups_path), Some(uid_map_path), Some(gid_map_path)) =
            (setgroups_path, uid_map_path, gid_map_path)
        else {
            return LinuxNamespaceCapabilities {
                supported: false,
                unprivileged_userns: false,
                mount_ns: false,
                pid_ns: false,
                net_ns: false,
                pivot_root_ready: false,
                apparmor_userns_restricted,
                detail: "failed to construct /proc/self namespace map paths".to_owned(),
            };
        };

        let pid = os_fork();
        if pid < 0 {
            let err = io::Error::last_os_error();
            return LinuxNamespaceCapabilities {
                supported: false,
                unprivileged_userns: false,
                mount_ns: false,
                pid_ns: false,
                net_ns: false,
                pivot_root_ready: false,
                apparmor_userns_restricted,
                detail: format!("namespace probe fork failed: {err}"),
            };
        }

        if pid == 0 {
            // Child probe: strictly async-signal-safe raw syscalls only.
            let flags =
                libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWNET;
            if os_unshare(flags).is_err() {
                os_exit_raw(PROBE_ERR_UNSHARE);
            }
            if write_proc_file_raw(&setgroups_path, b"deny").is_err() {
                os_exit_raw(PROBE_ERR_SETGROUPS);
            }
            if write_proc_file_raw(&uid_map_path, uid_map.as_bytes()).is_err() {
                os_exit_raw(PROBE_ERR_UID_MAP);
            }
            if write_proc_file_raw(&gid_map_path, gid_map.as_bytes()).is_err() {
                os_exit_raw(PROBE_ERR_GID_MAP);
            }
            os_exit_raw(0);
        }

        match os_waitpid_retry(pid) {
            Ok(status) if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 => {
                let pivot_root_ready = Path::new("/tmp").is_dir() && Path::new("/usr").is_dir();
                LinuxNamespaceCapabilities {
                    supported: pivot_root_ready,
                    unprivileged_userns: true,
                    mount_ns: true,
                    pid_ns: true,
                    net_ns: true,
                    pivot_root_ready,
                    apparmor_userns_restricted,
                    detail: if pivot_root_ready {
                        "unprivileged CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWNET and uid/gid mapping verified".to_owned()
                    } else {
                        "namespaces verified, but /tmp or /usr missing for pivot_root staging"
                            .to_owned()
                    },
                }
            }
            Ok(status) => {
                let code = if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    -1
                };
                let stage = match code {
                    PROBE_ERR_UNSHARE => "unshare(USER|NS|PID|NET)",
                    PROBE_ERR_SETGROUPS => "write /proc/self/setgroups",
                    PROBE_ERR_UID_MAP => "write /proc/self/uid_map",
                    PROBE_ERR_GID_MAP => "write /proc/self/gid_map",
                    _ => "unknown probe failure",
                };
                LinuxNamespaceCapabilities {
                    supported: false,
                    unprivileged_userns: false,
                    mount_ns: false,
                    pid_ns: false,
                    net_ns: false,
                    pivot_root_ready: false,
                    apparmor_userns_restricted,
                    detail: format!(
                        "namespace probe failed at `{stage}` (exit={code}, userns_sysctl_disabled={userns_sysctl_disabled}, apparmor_userns_restricted={apparmor_userns_restricted})"
                    ),
                }
            }
            Err(err) => LinuxNamespaceCapabilities {
                supported: false,
                unprivileged_userns: false,
                mount_ns: false,
                pid_ns: false,
                net_ns: false,
                pivot_root_ready: false,
                apparmor_userns_restricted,
                detail: format!("namespace probe waitpid failed: {err}"),
            },
        }
    }

    // -----------------------------------------------------------------------
    // Pre-Allocated Async-Signal-Safe `pre_exec` Plan
    // -----------------------------------------------------------------------

    enum RootEntryPlan {
        Symlink {
            target: CString,
            linkpath: CString,
        },
        BindDir {
            source: CString,
            target: CString,
            remount_flags: c_ulong,
        },
    }

    struct BindFilePlan {
        source: CString,
        target: CString,
        readonly: bool,
        remount_flags: c_ulong,
    }

    struct PolicyRoMountPlan {
        ancestor_dirs: Vec<CString>,
        source: CString,
        target: CString,
        is_dir: bool,
        remount_flags: c_ulong,
    }

    pub(super) struct PreExecPlan {
        outer_parent_pid: libc::pid_t,
        disable_core_dumps: bool,
        no_new_privileges: bool,
        pub(super) cgroup_procs_path: Option<CString>,
        setgroups_path: CString,
        uid_map_path: CString,
        gid_map_path: CString,
        mountinfo_path: CString,
        uid_map_bytes: Vec<u8>,
        gid_map_bytes: Vec<u8>,
        slash: CString,
        dot: CString,
        tmpfs_fs: CString,
        proc_fs: CString,
        staging_tmp: CString,
        staging_tmpfs_opts: CString,
        newroot: CString,
        newroot_usr: CString,
        newroot_etc: CString,
        newroot_dev: CString,
        newroot_proc: CString,
        newroot_tmp: CString,
        host_usr: CString,
        usr_remount_flags: c_ulong,
        root_entries: Vec<RootEntryPlan>,
        ld_so_cache: Option<BindFilePlan>,
        dev_null: BindFilePlan,
        dev_urandom: BindFilePlan,
        worker_binary: BindFilePlan,
        policy_mounts: Vec<PolicyRoMountPlan>,
        ephemeral_tmpfs_opts: Option<CString>,
        working_dir: Option<CString>,
        seccomp_instructions: Option<Vec<BpfInstruction>>,
    }

    fn path_to_cstring(path: &Path) -> Result<CString, SandboxError> {
        CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            SandboxError::InvalidPolicy(format!(
                "path `{}` contains interior NUL byte",
                path.display()
            ))
        })
    }

    fn str_to_cstring(s: &str) -> Result<CString, SandboxError> {
        CString::new(s).map_err(|_| {
            SandboxError::InvalidPolicy(
                "internal path string contains interior NUL byte".to_owned(),
            )
        })
    }

    pub(super) fn normalize_lexical_absolute(path: &Path) -> Result<PathBuf, SandboxError> {
        if !path.is_absolute() {
            return Err(SandboxError::InvalidPolicy(format!(
                "readonly_mounts path `{}` must be absolute",
                path.display()
            )));
        }
        let mut out = PathBuf::from("/");
        for comp in path.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    out.pop();
                }
                Component::Normal(part) => out.push(part),
                Component::Prefix(_) => {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "readonly_mounts path `{}` contains unsupported path prefix",
                        path.display()
                    )));
                }
            }
        }
        Ok(out)
    }

    pub(super) fn is_reserved_sandbox_mount_path(path: &Path, mount_tmpfs_enabled: bool) -> bool {
        const RESERVED_PREFIXES: &[&str] = &[
            "/proc",
            "/sys",
            "/dev",
            "/veil-worker",
            "/home",
            "/root",
            "/usr",
            "/bin",
            "/lib",
            "/lib64",
            "/sbin",
            "/etc/ld.so.cache",
        ];

        if path == Path::new("/") {
            return true;
        }
        if mount_tmpfs_enabled && path == Path::new("/tmp") {
            return true;
        }
        RESERVED_PREFIXES
            .iter()
            .any(|prefix| path == Path::new(prefix) || path.starts_with(prefix))
    }

    fn pick_staging_mountpoint(
        canonical_program: &Path,
        policy_mounts: &[PathBuf],
    ) -> Result<PathBuf, SandboxError> {
        let candidates = ["/mnt", "/media", "/srv", "/var/tmp", "/tmp"];
        for candidate in candidates {
            let cand_path = Path::new(candidate);
            if !cand_path.is_dir() {
                continue;
            }
            let canonical_cand =
                fs::canonicalize(cand_path).unwrap_or_else(|_| cand_path.to_path_buf());
            let conflicts = canonical_program.starts_with(cand_path)
                || canonical_program.starts_with(&canonical_cand)
                || policy_mounts.iter().any(|p| {
                    let canonical_p = fs::canonicalize(p).ok();
                    p.starts_with(cand_path)
                        || p.starts_with(&canonical_cand)
                        || canonical_p.as_deref().is_some_and(|c| {
                            c.starts_with(cand_path) || c.starts_with(&canonical_cand)
                        })
                });
            if !conflicts {
                return Ok(canonical_cand);
            }
        }
        Err(SandboxError::SpawnFailed(
            "no non-conflicting host staging directory available for pivot_root".to_owned(),
        ))
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn build_pre_exec_plan(
        executor: &LinuxNamespaceSandboxExecutor,
        spec: &SandboxSpawnSpec,
        policy: &SandboxPolicy,
        cgroup_procs_path: Option<&Path>,
    ) -> Result<PreExecPlan, SandboxError> {
        if !Path::new("/usr").is_dir() {
            return Err(SandboxError::SpawnFailed(
                "host /usr directory is required for pivot_root runtime mounts".to_owned(),
            ));
        }

        let canonical_program = fs::canonicalize(&spec.program).map_err(|err| {
            SandboxError::SpawnFailed(format!(
                "failed to canonicalize worker program `{}`: {err}",
                spec.program.display()
            ))
        })?;
        let prog_meta = fs::metadata(&canonical_program).map_err(|err| {
            SandboxError::SpawnFailed(format!(
                "failed to stat worker program `{}`: {err}",
                canonical_program.display()
            ))
        })?;
        if !prog_meta.is_file() {
            return Err(SandboxError::InvalidSpawnSpec(format!(
                "worker program `{}` is not a regular executable file",
                canonical_program.display()
            )));
        }

        let staging_dir = pick_staging_mountpoint(&canonical_program, &policy.readonly_mounts)?;
        let newroot_dir = staging_dir.join("newroot");

        let user_id = os_geteuid();
        let group_id = os_getegid();
        let uid_map_bytes = format!("0 {user_id} 1\n").into_bytes();
        let gid_map_bytes = format!("0 {group_id} 1\n").into_bytes();

        let host_usr = str_to_cstring("/usr")?;
        let usr_preserved = os_statvfs_mount_flags(&host_usr)?;
        let usr_remount_flags = libc::MS_BIND
            | libc::MS_REMOUNT
            | libc::MS_RDONLY
            | libc::MS_NOSUID
            | libc::MS_NODEV
            | usr_preserved;

        // Inspect standard usrmerge symlinks or directories (`/bin`, `/lib`, `/lib64`, `/sbin`).
        let mut root_entries = Vec::with_capacity(4);
        for name in ["bin", "lib", "lib64", "sbin"] {
            let host_path = PathBuf::from("/").join(name);
            let target_path = newroot_dir.join(name);
            let Ok(meta) = fs::symlink_metadata(&host_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let link_target = fs::read_link(&host_path).map_err(|err| {
                    SandboxError::SpawnFailed(format!(
                        "failed to read host symlink `{}`: {err}",
                        host_path.display()
                    ))
                })?;
                root_entries.push(RootEntryPlan::Symlink {
                    target: path_to_cstring(&link_target)?,
                    linkpath: path_to_cstring(&target_path)?,
                });
            } else if meta.is_dir() {
                let src_c = path_to_cstring(&host_path)?;
                let preserved = os_statvfs_mount_flags(&src_c)?;
                root_entries.push(RootEntryPlan::BindDir {
                    source: src_c,
                    target: path_to_cstring(&target_path)?,
                    remount_flags: libc::MS_BIND
                        | libc::MS_REMOUNT
                        | libc::MS_RDONLY
                        | libc::MS_NOSUID
                        | libc::MS_NODEV
                        | preserved,
                });
            }
        }

        let ld_so_cache = if Path::new("/etc/ld.so.cache").is_file() {
            let src = str_to_cstring("/etc/ld.so.cache")?;
            let preserved = os_statvfs_mount_flags(&src)?;
            Some(BindFilePlan {
                source: src,
                target: path_to_cstring(&newroot_dir.join("etc/ld.so.cache"))?,
                readonly: true,
                remount_flags: libc::MS_BIND
                    | libc::MS_REMOUNT
                    | libc::MS_RDONLY
                    | libc::MS_NOSUID
                    | libc::MS_NODEV
                    | libc::MS_NOEXEC
                    | preserved,
            })
        } else {
            None
        };

        let dev_null = BindFilePlan {
            source: str_to_cstring("/dev/null")?,
            target: path_to_cstring(&newroot_dir.join("dev/null"))?,
            readonly: false,
            remount_flags: 0,
        };

        let dev_urandom_src = str_to_cstring("/dev/urandom")?;
        let urandom_preserved = os_statvfs_mount_flags(&dev_urandom_src)?;
        // Never force `MS_NODEV` on `/dev/urandom` because it is a character device node.
        let dev_urandom = BindFilePlan {
            source: dev_urandom_src,
            target: path_to_cstring(&newroot_dir.join("dev/urandom"))?,
            readonly: true,
            remount_flags: libc::MS_BIND
                | libc::MS_REMOUNT
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NOEXEC
                | urandom_preserved,
        };

        let prog_src = path_to_cstring(&canonical_program)?;
        let prog_preserved = os_statvfs_mount_flags(&prog_src)?;
        let worker_binary = BindFilePlan {
            source: prog_src,
            target: path_to_cstring(&newroot_dir.join("veil-worker"))?,
            readonly: true,
            remount_flags: libc::MS_BIND
                | libc::MS_REMOUNT
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | prog_preserved,
        };

        // Plan explicit `policy.readonly_mounts` safely inside `<newroot>/...`.
        let mount_tmpfs_enabled = executor.config.mount_tmpfs.is_some();
        let mut policy_mounts = Vec::with_capacity(policy.readonly_mounts.len());
        let mut seen_targets: HashSet<PathBuf> =
            HashSet::with_capacity(policy.readonly_mounts.len());
        for mount_path in &policy.readonly_mounts {
            let normalized_mount = normalize_lexical_absolute(mount_path)?;
            if is_reserved_sandbox_mount_path(&normalized_mount, mount_tmpfs_enabled) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "readonly_mounts target `{}` conflicts with reserved or sensitive sandbox path",
                    mount_path.display()
                )));
            }
            let canonical_mount = fs::canonicalize(mount_path).map_err(|err| {
                SandboxError::InvalidPolicy(format!(
                    "readonly_mounts path `{}` does not exist: {err}",
                    mount_path.display()
                ))
            })?;
            if is_reserved_sandbox_mount_path(&canonical_mount, mount_tmpfs_enabled) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "readonly_mounts target `{}` resolves to forbidden host path `{}`",
                    mount_path.display(),
                    canonical_mount.display()
                )));
            }
            if !seen_targets.insert(normalized_mount.clone()) {
                return Err(SandboxError::InvalidPolicy(format!(
                    "readonly_mounts contains duplicate target `{}`",
                    normalized_mount.display()
                )));
            }
            let meta = fs::metadata(&canonical_mount).map_err(|err| {
                SandboxError::InvalidPolicy(format!(
                    "failed to stat readonly_mounts path `{}`: {err}",
                    canonical_mount.display()
                ))
            })?;
            if !meta.is_file() && !meta.is_dir() {
                return Err(SandboxError::InvalidPolicy(format!(
                    "readonly_mounts path `{}` must be a regular file or directory (special files are forbidden)",
                    mount_path.display()
                )));
            }
            let is_dir = meta.is_dir();

            let mut rel_parts: Vec<&OsStr> = Vec::new();
            for comp in normalized_mount.components() {
                if let Component::Normal(part) = comp {
                    rel_parts.push(part);
                }
            }
            if rel_parts.is_empty() {
                return Err(SandboxError::InvalidPolicy(
                    "readonly_mounts path must resolve to a non-root target".to_owned(),
                ));
            }

            let mut ancestor_dirs = Vec::new();
            let mut cur = newroot_dir.clone();
            let parent_len = rel_parts.len().saturating_sub(1);
            for part in &rel_parts[..parent_len] {
                cur.push(part);
                ancestor_dirs.push(path_to_cstring(&cur)?);
            }
            cur.push(rel_parts[rel_parts.len() - 1]);

            let src_c = path_to_cstring(&canonical_mount)?;
            let preserved = os_statvfs_mount_flags(&src_c)?;
            policy_mounts.push(PolicyRoMountPlan {
                ancestor_dirs,
                source: src_c,
                target: path_to_cstring(&cur)?,
                is_dir,
                remount_flags: libc::MS_BIND
                    | libc::MS_REMOUNT
                    | libc::MS_RDONLY
                    | libc::MS_NOSUID
                    | libc::MS_NODEV
                    | preserved,
            });
        }

        let ephemeral_tmpfs_opts = match executor.config.mount_tmpfs {
            Some(bytes) => Some(str_to_cstring(&format!("size={bytes},mode=0700"))?),
            None => None,
        };

        let working_dir = match &spec.working_dir {
            Some(dir) => Some(path_to_cstring(dir)?),
            None => None,
        };

        let seccomp_instructions = match executor.config.seccomp {
            Some(seccomp_cfg) => {
                let arch = SeccompArch::host().ok_or_else(|| {
                    SandboxError::UnsupportedPlatform(
                        "host CPU architecture is not supported by Veil seccomp-bpf".to_owned(),
                    )
                })?;
                let compiled =
                    compile_seccomp_filter(arch, seccomp_cfg.profile, seccomp_cfg.default_action)?;
                Some(compiled.instructions().to_vec())
            }
            None => None,
        };

        let cgroup_procs_cstr = match cgroup_procs_path {
            Some(p) => Some(path_to_cstring(p)?),
            None => None,
        };

        Ok(PreExecPlan {
            outer_parent_pid: os_getpid(),
            disable_core_dumps: policy.mitigations.disable_core_dumps,
            no_new_privileges: policy.mitigations.no_new_privileges
                || executor.config.seccomp.is_some(),
            cgroup_procs_path: cgroup_procs_cstr,
            setgroups_path: str_to_cstring("/proc/self/setgroups")?,
            uid_map_path: str_to_cstring("/proc/self/uid_map")?,
            gid_map_path: str_to_cstring("/proc/self/gid_map")?,
            mountinfo_path: str_to_cstring("/proc/self/mountinfo")?,
            uid_map_bytes,
            gid_map_bytes,
            slash: str_to_cstring("/")?,
            dot: str_to_cstring(".")?,
            tmpfs_fs: str_to_cstring("tmpfs")?,
            proc_fs: str_to_cstring("proc")?,
            staging_tmp: path_to_cstring(&staging_dir)?,
            staging_tmpfs_opts: str_to_cstring(STAGING_TMPFS_OPTS)?,
            newroot: path_to_cstring(&newroot_dir)?,
            newroot_usr: path_to_cstring(&newroot_dir.join("usr"))?,
            newroot_etc: path_to_cstring(&newroot_dir.join("etc"))?,
            newroot_dev: path_to_cstring(&newroot_dir.join("dev"))?,
            newroot_proc: path_to_cstring(&newroot_dir.join("proc"))?,
            newroot_tmp: path_to_cstring(&newroot_dir.join("tmp"))?,
            host_usr,
            usr_remount_flags,
            root_entries,
            ld_so_cache,
            dev_null,
            dev_urandom,
            worker_binary,
            policy_mounts,
            ephemeral_tmpfs_opts,
            working_dir,
            seccomp_instructions,
        })
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn spawn_namespaced_worker(
        executor: &LinuxNamespaceSandboxExecutor,
        spec: SandboxSpawnSpec,
        policy: &SandboxPolicy,
        limits: &CgroupV2Limits,
        purge_registry: &PurgeRegistry,
    ) -> Result<Box<dyn SandboxProcess>, SandboxError> {
        let mut pipe_config = MemoryPipeConfig::from_policy(policy)?;
        if let Some(timeout) = executor.io_timeout_override {
            pipe_config.io_timeout = timeout;
            pipe_config.validate()?;
        }

        // Resolve cgroups v2 parent before spawning so `Required` fails fast and cleanly.
        let cgroup_parent_dir = resolve_cgroup_parent(executor)?;
        let mut plan = build_pre_exec_plan(executor, &spec, policy, None)?;

        // Pre-create the cgroups v2 scope BEFORE `cmd.spawn()` so `Child A` writes `"0"` to
        // `cgroup.procs` prior to `unshare(CLONE_NEWUSER)` and `fork()` of `Child B`,
        // guaranteeing `Child B` atomically inherits all cgroups v2 limits from birth.
        // Account for the idle `Child A` supervisor in `pids.max` (`pids_max.saturating_add(1)`).
        let effective_limits = limits.for_double_fork_supervisor();
        let mut cgroup_guard = match (&cgroup_parent_dir, executor.config.cgroup_mode) {
            (Some(parent_dir), _) => {
                let scope_name = CgroupV2Guard::unique_scope_name(&spec.label);
                match CgroupV2Guard::create_and_attach(
                    parent_dir,
                    &scope_name,
                    &effective_limits,
                    None,
                ) {
                    Ok(guard) => Some(guard),
                    Err(err) if executor.config.cgroup_mode == CgroupEnforcementMode::Required => {
                        return Err(err);
                    }
                    Err(_) => None,
                }
            }
            (None, CgroupEnforcementMode::Required) => {
                return Err(SandboxError::SpawnFailed(
                    "cgroups v2 enforcement is Required, but no delegated writable cgroup v2 parent is available".to_owned(),
                ));
            }
            (None, CgroupEnforcementMode::BestEffort) => None,
        };
        if let Some(guard) = &cgroup_guard {
            plan.cgroup_procs_path = Some(path_to_cstring(&guard.path().join("cgroup.procs"))?);
        }

        let shm = SharedMemoryRegion::allocate(executor.shared_memory_bytes)?;
        let shared_memory = shm.register_with_purge_registry(purge_registry);

        let mut cmd = Command::new("/veil-worker");
        cmd.arg0(&spec.program)
            .args(&spec.args)
            .env_clear()
            .envs(
                spec.env_allowlist
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        register_pre_exec(&mut cmd, plan);

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                drop(cgroup_guard);
                shared_memory.with_lock(SharedMemoryRegion::scrub);
                return Err(SandboxError::SpawnFailed(format!(
                    "failed to spawn Linux namespaced worker `{}`: {err}",
                    spec.label
                )));
            }
        };

        let pid = child.id();
        if let Some(guard) = cgroup_guard.as_mut() {
            guard.record_attached_pid(pid);
        }

        let Some(stdin) = child.stdin.take() else {
            let mut tmp_state = LinuxChildState {
                child: Some(child),
                cgroup_guard,
                pid,
                exit_status: None,
            };
            let _ = reap_linux_child_locked(&mut tmp_state, true);
            shared_memory.with_lock(SharedMemoryRegion::scrub);
            return Err(SandboxError::SpawnFailed(
                "namespaced child stdin pipe unavailable".to_owned(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            drop(stdin);
            let mut tmp_state = LinuxChildState {
                child: Some(child),
                cgroup_guard,
                pid,
                exit_status: None,
            };
            let _ = reap_linux_child_locked(&mut tmp_state, true);
            shared_memory.with_lock(SharedMemoryRegion::scrub);
            return Err(SandboxError::SpawnFailed(
                "namespaced child stdout pipe unavailable".to_owned(),
            ));
        };

        let channel = match MemoryPipeChannel::from_child_stdio(stdin, stdout, pipe_config) {
            Ok(ch) => ch,
            Err(err) => {
                let mut tmp_state = LinuxChildState {
                    child: Some(child),
                    cgroup_guard,
                    pid,
                    exit_status: None,
                };
                let _ = reap_linux_child_locked(&mut tmp_state, true);
                shared_memory.with_lock(SharedMemoryRegion::scrub);
                return Err(err);
            }
        };

        let child_state = Arc::new(Mutex::new(LinuxChildState {
            child: Some(child),
            cgroup_guard,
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
                let _ = reap_linux_child_locked(&mut guard, true);
            }
            // Re-scrub shared memory strictly AFTER reaping completes so a live worker
            // cannot re-dirty pages between `Purgeable::purge()` and termination.
            hook_shm.with_lock(SharedMemoryRegion::scrub);
        });

        Ok(Box::new(LinuxNamespaceProcess {
            inner: LinuxProcessInner {
                label: spec.label,
                pid,
                channel,
                shared_memory,
                child_state,
                purge_registry: purge_registry.clone(),
                purge_hook_id: Some(hook_id),
            },
        }))
    }

    fn resolve_cgroup_parent(
        executor: &LinuxNamespaceSandboxExecutor,
    ) -> Result<Option<PathBuf>, SandboxError> {
        let caps = probe_cgroup_v2_capabilities(executor.config.cgroup_parent.as_deref());
        if caps.can_enforce_limits() {
            return Ok(caps.parent_dir);
        }
        if executor.config.cgroup_mode == CgroupEnforcementMode::Required {
            return Err(SandboxError::SpawnFailed(format!(
                "cgroups v2 enforcement is Required, but delegated subtree is unavailable: {}",
                caps.detail
            )));
        }
        Ok(None)
    }

    #[allow(unsafe_code)]
    fn register_pre_exec(cmd: &mut Command, plan: PreExecPlan) {
        // SAFETY: `execute_pre_exec_plan` executes strictly async-signal-safe raw syscalls
        // operating exclusively on stack locals and pre-allocated `CString` / byte slices
        // captured inside `plan`, with zero heap allocations and zero mutexes.
        unsafe {
            cmd.pre_exec(move || execute_pre_exec_plan(&plan));
        }
    }

    fn execute_pre_exec_plan(plan: &PreExecPlan) -> io::Result<()> {
        // 1. Child A (outer supervisor): bind lifetime to outer parent thread and disable core dumps.
        os_prctl_pdeathsig_sigkill()?;
        if os_getppid() != plan.outer_parent_pid {
            os_exit_raw(1);
        }
        if plan.disable_core_dumps {
            os_setrlimit_core_zero()?;
        }

        // 2. Pre-fork cgroups v2 attachment in Child A (while still in the host user and mount
        //    namespaces). Writing `"0"` moves Child A into the pre-created cgroup scope before
        //    `fork()`, so Child B atomically inherits all cgroups v2 limits from birth.
        if let Some(cgroup_procs_path) = &plan.cgroup_procs_path {
            write_proc_file_raw(cgroup_procs_path, b"0")?;
        }

        // 3. Unshare user, mount, PID, and empty network namespaces.
        os_unshare(
            libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWNET,
        )?;

        // 4. Map uid/gid inside new user namespace BEFORE setting PR_SET_DUMPABLE=0
        //    (otherwise `/proc/self/uid_map` becomes root-owned and returns EACCES).
        write_proc_file_raw(&plan.setgroups_path, b"deny")?;
        write_proc_file_raw(&plan.uid_map_path, &plan.uid_map_bytes)?;
        write_proc_file_raw(&plan.gid_map_path, &plan.gid_map_bytes)?;

        if plan.disable_core_dumps {
            os_prctl_dumpable_zero()?;
        }

        // 5. Create private O_CLOEXEC sync pipe, arm Child A's async-signal-safe SIGTERM
        //    handler with SIGTERM blocked across `fork()`, and fork Child B into the new PID
        //    namespace (PID 1).
        let (sync_r, sync_w) = os_pipe2_cloexec()?;
        CHILD_A_SUPERVISED_PID.store(0, Ordering::SeqCst);
        CHILD_A_TERMINATE_REQUESTED.store(false, Ordering::SeqCst);
        os_sigprocmask_sigterm(libc::SIG_BLOCK)?;
        if let Err(err) = os_install_sigterm_handler(child_a_sigterm_handler) {
            let _ = os_sigprocmask_sigterm(libc::SIG_UNBLOCK);
            let _ = os_close(sync_r);
            let _ = os_close(sync_w);
            return Err(err);
        }

        let child_b = os_fork();
        if child_b < 0 {
            let err = io::Error::last_os_error();
            let _ = os_reset_sigterm_default();
            let _ = os_sigprocmask_sigterm(libc::SIG_UNBLOCK);
            let _ = os_close(sync_r);
            let _ = os_close(sync_w);
            return Err(err);
        }

        if child_b > 0 {
            // Child A (outer supervisor): publish Child B PID, unblock SIGTERM, close sync_r
            // and ALL other FDs except `sync_w`, then wait on Child B until it is fully dead.
            CHILD_A_SUPERVISED_PID.store(child_b, Ordering::SeqCst);
            let _ = os_sigprocmask_sigterm(libc::SIG_UNBLOCK);
            if CHILD_A_TERMINATE_REQUESTED.load(Ordering::SeqCst) {
                let _ = os_kill_raw(child_b, libc::SIGKILL);
            }

            let _ = os_close(sync_r);
            for fd in 0..sync_w {
                let _ = os_close(fd);
            }
            if let Some(next_fd) = sync_w.checked_add(1) {
                os_close_range_from(next_fd);
            }

            let exit_code = match os_waitpid_retry(child_b) {
                Ok(status) if libc::WIFEXITED(status) => libc::WEXITSTATUS(status),
                Ok(status) if libc::WIFSIGNALED(status) => 128 + libc::WTERMSIG(status),
                _ => 1,
            };
            let _ = os_close(sync_w);
            os_exit_raw(exit_code);
        }

        // Child B (PID 1 inside the new PID namespace): restore default SIGTERM disposition
        // and unblock SIGTERM so the worker inherits a clean signal mask across `execve`.
        let _ = os_reset_sigterm_default();
        let _ = os_sigprocmask_sigterm(libc::SIG_UNBLOCK);
        let _ = os_close(sync_w);
        os_prctl_pdeathsig_sigkill()?;

        // Check `sync_r` for POLLHUP (if Child A died before PR_SET_PDEATHSIG took effect).
        // Never inspect `getppid()` here because `getppid() == 0` for PID 1 in a new PID ns!
        if poll_fd_hup(sync_r)? {
            let _ = os_close(sync_r);
            os_exit_raw(1);
        }
        let _ = os_close(sync_r);

        // 6. Mark ALL inherited parent file descriptors `>= 3` as `FD_CLOEXEC` so zero
        //    non-`O_CLOEXEC` host file/directory FDs survive `execve("/veil-worker")`, while
        //    preserving `0..=2` (stdio pipes) and Rust's `O_CLOEXEC` exec-error pipe.
        os_cloexec_range_from(3);

        // 7. Build isolated read-only rootfs via `pivot_root`.
        setup_mount_namespace_pivot_root(plan)?;

        // 8. Drop ALL user-namespace capabilities (bounding, ambient, effective, permitted,
        //    inheritable) immediately after `pivot_root` so UID 0 in the user namespace
        //    retains zero capabilities across `execve("/veil-worker")`.
        drop_all_capabilities_raw()?;

        // 9. Final process hardening in Child B prior to `execve("/veil-worker")`.
        if plan.disable_core_dumps {
            os_setrlimit_core_zero()?;
            os_prctl_dumpable_zero()?;
        }
        if plan.no_new_privileges {
            os_prctl_no_new_privs()?;
        }
        if let Some(instructions) = &plan.seccomp_instructions {
            install_bpf_instructions_raw(instructions).map_err(io::Error::from_raw_os_error)?;
        }

        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn setup_mount_namespace_pivot_root(plan: &PreExecPlan) -> io::Result<()> {
        // Make all existing mounts private so changes never propagate back to the host.
        os_mount_raw(
            None,
            &plan.slash,
            None,
            libc::MS_REC | libc::MS_PRIVATE,
            None,
        )?;

        // Mount a private staging `tmpfs` over the dynamically selected non-conflicting host
        // staging directory (chosen from `["/mnt", "/media", "/srv", "/var/tmp", "/tmp"]`),
        // create `<staging>/newroot`, and mount a dedicated `tmpfs` there so
        // `pivot_root(".", ".")` operates on its own mountpoint.
        // Note: Linux `mount(2)` applies `MS_BIND | MS_REMOUNT | MS_RDONLY` to the target
        // mountpoint only (not recursively to nested submounts beneath a recursive bind).
        os_mount_raw(
            Some(&plan.tmpfs_fs),
            &plan.staging_tmp,
            Some(&plan.tmpfs_fs),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some(&plan.staging_tmpfs_opts),
        )?;
        os_mkdir_ignore_eexist(&plan.newroot, 0o755)?;
        os_mount_raw(
            Some(&plan.tmpfs_fs),
            &plan.newroot,
            Some(&plan.tmpfs_fs),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some(&plan.staging_tmpfs_opts),
        )?;

        // Base mountpoint directories inside newroot.
        os_mkdir_ignore_eexist(&plan.newroot_usr, 0o755)?;
        os_mkdir_ignore_eexist(&plan.newroot_etc, 0o755)?;
        os_mkdir_ignore_eexist(&plan.newroot_dev, 0o755)?;
        os_mkdir_ignore_eexist(&plan.newroot_proc, 0o755)?;

        // Read-only recursive bind mount of `/usr` (recursively locking nested submounts RO).
        os_mount_raw(
            Some(&plan.host_usr),
            &plan.newroot_usr,
            None,
            libc::MS_BIND | libc::MS_REC,
            None,
        )?;
        remount_readonly_recursive_raw(
            &plan.newroot_usr,
            plan.usr_remount_flags,
            &plan.mountinfo_path,
        )?;

        // Mirror usrmerge symlinks or RO bind-mounted directories (`/bin`, `/lib`, `/lib64`, `/sbin`).
        for entry in &plan.root_entries {
            match entry {
                RootEntryPlan::Symlink { target, linkpath } => {
                    os_symlink_raw(target, linkpath)?;
                }
                RootEntryPlan::BindDir {
                    source,
                    target,
                    remount_flags,
                } => {
                    os_mkdir_ignore_eexist(target, 0o755)?;
                    os_mount_raw(
                        Some(source),
                        target,
                        None,
                        libc::MS_BIND | libc::MS_REC,
                        None,
                    )?;
                    remount_readonly_recursive_raw(target, *remount_flags, &plan.mountinfo_path)?;
                }
            }
        }

        // Single-file bind mounts: `/etc/ld.so.cache`, `/dev/null`, `/dev/urandom`, `/veil-worker`.
        if let Some(ld_cache) = &plan.ld_so_cache {
            bind_single_file(ld_cache, 0o444)?;
        }
        bind_single_file(&plan.dev_null, 0o666)?;
        bind_single_file(&plan.dev_urandom, 0o444)?;
        bind_single_file(&plan.worker_binary, 0o555)?;

        // Optional size-capped `noexec,nosuid,nodev` ephemeral `/tmp` tmpfs.
        // Mounted BEFORE `policy_mounts` so explicit `readonly_mounts` under `/tmp/...`
        // are mounted on top of the ephemeral `/tmp` rather than shadowed by it.
        if let Some(tmpfs_opts) = &plan.ephemeral_tmpfs_opts {
            os_mkdir_ignore_eexist(&plan.newroot_tmp, 0o700)?;
            os_mount_raw(
                Some(&plan.tmpfs_fs),
                &plan.newroot_tmp,
                Some(&plan.tmpfs_fs),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                Some(tmpfs_opts),
            )?;
        }

        // Explicit `policy.readonly_mounts` read-only bind mounts.
        for ro in &plan.policy_mounts {
            for ancestor in &ro.ancestor_dirs {
                os_mkdir_ignore_eexist(ancestor, 0o755)?;
            }
            if ro.is_dir {
                os_mkdir_ignore_eexist(&ro.target, 0o755)?;
                os_mount_raw(
                    Some(&ro.source),
                    &ro.target,
                    None,
                    libc::MS_BIND | libc::MS_REC,
                    None,
                )?;
                remount_readonly_recursive_raw(&ro.target, ro.remount_flags, &plan.mountinfo_path)?;
            } else {
                touch_empty_file_raw(&ro.target, 0o444)?;
                os_mount_raw(Some(&ro.source), &ro.target, None, libc::MS_BIND, None)?;
                os_mount_raw(None, &ro.target, None, ro.remount_flags, None)?;
            }
        }

        // Mount fresh `/proc` reflecting ONLY the new PID + network namespace.
        os_mount_raw(
            Some(&plan.proc_fs),
            &plan.newroot_proc,
            Some(&plan.proc_fs),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            None,
        )?;

        // Pivot root to newroot and lazily detach old host root filesystem.
        os_chdir_raw(&plan.newroot)?;
        os_pivot_root_dot_dot(&plan.dot)?;
        os_umount2_detach(&plan.dot)?;
        os_chdir_raw(&plan.slash)?;

        // Remount `/` read-only so VFS writes to `/` fail with EROFS.
        os_mount_raw(
            None,
            &plan.slash,
            None,
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            None,
        )?;

        if let Some(work_dir) = &plan.working_dir {
            os_chdir_raw(work_dir)?;
        }

        Ok(())
    }

    fn bind_single_file(plan: &BindFilePlan, mode: libc::mode_t) -> io::Result<()> {
        touch_empty_file_raw(&plan.target, mode)?;
        os_mount_raw(Some(&plan.source), &plan.target, None, libc::MS_BIND, None)?;
        if plan.readonly {
            os_mount_raw(None, &plan.target, None, plan.remount_flags, None)?;
        }
        Ok(())
    }

    fn touch_empty_file_raw(path: &CString, mode: libc::mode_t) -> io::Result<()> {
        let fd = os_open_create_raw(path, mode)?;
        let _ = os_close(fd);
        Ok(())
    }

    pub(super) fn write_proc_file_raw(path: &CString, data: &[u8]) -> io::Result<()> {
        let fd = os_open_wronly_raw(path)?;
        let res = os_write_all_raw(fd, data);
        let _ = os_close(fd);
        res
    }

    fn drop_all_capabilities_raw() -> io::Result<()> {
        // 1. Drop every capability from the bounding set (`CapBnd`) while we still hold
        //    `CAP_SETPCAP` inside the user namespace.
        for cap in 0..=63u32 {
            match os_prctl_capbset_drop(c_ulong::from(cap)) {
                Ok(()) => {}
                Err(err) if err.raw_os_error() == Some(libc::EINVAL) => break,
                Err(err) => return Err(err),
            }
        }

        // 2. Clear all ambient capabilities (`CapAmb`), ignoring EINVAL if unsupported.
        match os_prctl_cap_ambient_clear_all() {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {}
            Err(err) => return Err(err),
        }

        // 3. Clear effective, permitted, and inheritable sets (`CapEff`, `CapPrm`, `CapInh`).
        os_capset_clear_all()
    }

    fn os_mkdir_ignore_eexist(path: &CString, mode: libc::mode_t) -> io::Result<()> {
        match os_mkdir_raw(path, mode) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            Err(err) => Err(err),
        }
    }

    // -----------------------------------------------------------------------
    // Single-Op Audited Raw Linux Syscall Helpers
    // -----------------------------------------------------------------------

    #[allow(unsafe_code)]
    fn os_getpid() -> libc::pid_t {
        // SAFETY: `getpid()` is always safe and async-signal-safe.
        unsafe { libc::getpid() }
    }

    #[allow(unsafe_code)]
    fn os_getppid() -> libc::pid_t {
        // SAFETY: `getppid()` is always safe and async-signal-safe.
        unsafe { libc::getppid() }
    }

    #[allow(unsafe_code)]
    fn os_geteuid() -> libc::uid_t {
        // SAFETY: `geteuid()` is always safe and thread-safe.
        unsafe { libc::geteuid() }
    }

    #[allow(unsafe_code)]
    fn os_getegid() -> libc::gid_t {
        // SAFETY: `getegid()` is always safe and thread-safe.
        unsafe { libc::getegid() }
    }

    #[allow(unsafe_code)]
    fn os_statvfs_mount_flags(path: &CString) -> Result<c_ulong, SandboxError> {
        let mut buf = MaybeUninit::<libc::statvfs>::zeroed();
        let path_ptr = path.as_ptr();
        let buf_ptr = buf.as_mut_ptr();
        // SAFETY: `path_ptr` is a valid NUL-terminated C string and `buf_ptr` points to
        // writable stack storage for `libc::statvfs`.
        let rc = unsafe { libc::statvfs(path_ptr, buf_ptr) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::SpawnFailed(format!(
                "statvfs failed for mount source: {err}"
            )));
        }
        // SAFETY: `libc::statvfs` returned `0`, so `buf` is fully initialized.
        let vfs = unsafe { buf.assume_init() };
        let f = vfs.f_flag;
        let mut preserved: c_ulong = 0;
        if (f & libc::ST_NOSUID) != 0 {
            preserved |= libc::MS_NOSUID;
        }
        if (f & libc::ST_NODEV) != 0 {
            preserved |= libc::MS_NODEV;
        }
        if (f & libc::ST_NOEXEC) != 0 {
            preserved |= libc::MS_NOEXEC;
        }
        if (f & libc::ST_NOATIME) != 0 {
            preserved |= libc::MS_NOATIME;
        }
        if (f & libc::ST_NODIRATIME) != 0 {
            preserved |= libc::MS_NODIRATIME;
        }
        if (f & libc::ST_RELATIME) != 0 {
            preserved |= libc::MS_RELATIME;
        }
        Ok(preserved)
    }

    #[allow(unsafe_code)]
    fn os_fork() -> libc::pid_t {
        // SAFETY: Callers execute only async-signal-safe syscalls in the forked child
        // before `_exit()` or returning to `Command::pre_exec`'s `execve`.
        unsafe { libc::fork() }
    }

    #[allow(unsafe_code)]
    fn os_exit_raw(code: c_int) -> ! {
        // SAFETY: `_exit` is async-signal-safe and immediately terminates the child without
        // running parent stdio buffers or `atexit` handlers.
        unsafe { libc::_exit(code) }
    }

    #[allow(unsafe_code)]
    fn os_waitpid_retry(pid: libc::pid_t) -> io::Result<c_int> {
        let mut status: c_int = 0;
        loop {
            let status_ptr = &raw mut status;
            // SAFETY: `status_ptr` points to a valid stack `c_int` and `waitpid` is async-signal-safe.
            let rc = unsafe { libc::waitpid(pid, status_ptr, 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(status);
        }
    }

    #[allow(unsafe_code)]
    fn os_unshare(flags: c_int) -> io::Result<()> {
        // SAFETY: `unshare` is async-signal-safe and takes only integer namespace flags.
        if unsafe { libc::unshare(flags) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_pipe2_cloexec() -> io::Result<(c_int, c_int)> {
        let mut fds = [-1 as c_int; 2];
        let ptr = fds.as_mut_ptr();
        // SAFETY: `ptr` points to a writable 2-element `c_int` array and `pipe2` is async-signal-safe.
        if unsafe { libc::pipe2(ptr, libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((fds[0], fds[1]))
    }

    #[allow(unsafe_code)]
    fn os_close(fd: c_int) -> io::Result<()> {
        // SAFETY: `close` is async-signal-safe; invalid descriptors simply return `EBADF`.
        if unsafe { libc::close(fd) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_close_range_from(first_fd: c_int) {
        if first_fd < 0 {
            return;
        }
        let first_u = c_ulong::try_from(first_fd).unwrap_or(0);
        let last_u = c_ulong::from(u32::MAX);
        // SAFETY: `SYS_close_range(first, u32::MAX, 0)` is an async-signal-safe Linux syscall
        // closing all open file descriptors `>= first_u` in the Child A supervisor process,
        // passing explicit `c_ulong` variadic arguments matching the kernel ABI.
        let rc = unsafe { libc::syscall(libc::SYS_close_range, first_u, last_u, 0 as c_ulong) };
        if rc == 0 {
            return;
        }
        // Fallback when `close_range` returns ENOSYS/EPERM on older kernels.
        let max_fd = os_nofile_soft_limit().min(65_536);
        for fd in first_fd..max_fd {
            let _ = os_close(fd);
        }
    }

    #[allow(unsafe_code)]
    fn os_cloexec_range_from(first_fd: c_int) {
        if first_fd < 0 {
            return;
        }
        let first_u = c_ulong::try_from(first_fd).unwrap_or(0);
        let last_u = c_ulong::from(u32::MAX);
        let flags_u = c_ulong::from(CLOSE_RANGE_CLOEXEC_FLAG);
        // SAFETY: `SYS_close_range(first, u32::MAX, CLOSE_RANGE_CLOEXEC)` is an
        // async-signal-safe Linux syscall marking all open descriptors `>= first_u`
        // close-on-exec without closing Rust's `O_CLOEXEC` exec-error pipe prior to `execve`,
        // passing explicit `c_ulong` variadic arguments matching the kernel ABI.
        let rc = unsafe { libc::syscall(libc::SYS_close_range, first_u, last_u, flags_u) };
        if rc == 0 {
            return;
        }
        // Fallback when `close_range(..., CLOSE_RANGE_CLOEXEC)` returns ENOSYS/EINVAL.
        let max_fd = os_nofile_soft_limit().min(65_536);
        for fd in first_fd..max_fd {
            let _ = os_set_fd_cloexec(fd);
        }
    }

    #[allow(unsafe_code)]
    fn os_set_fd_cloexec(fd: c_int) -> io::Result<()> {
        // SAFETY: `fcntl(fd, F_SETFD, FD_CLOEXEC)` is async-signal-safe; invalid descriptors
        // return `EBADF` without side effects.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_nofile_soft_limit() -> c_int {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let lim_ptr = &raw mut lim;
        // SAFETY: `lim_ptr` points to valid stack storage and `getrlimit` is async-signal-safe.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, lim_ptr) } == 0 {
            c_int::try_from(lim.rlim_cur).unwrap_or(65_536)
        } else {
            65_536
        }
    }

    #[allow(unsafe_code)]
    fn poll_fd_hup(fd: c_int) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let pfd_ptr = &raw mut pfd;
        // SAFETY: `pfd_ptr` points to a valid single `libc::pollfd` and `poll` is async-signal-safe.
        let rc = unsafe { libc::poll(pfd_ptr, 1, 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0)
    }

    #[allow(unsafe_code)]
    fn os_open_wronly_raw(path: &CString) -> io::Result<c_int> {
        let ptr = path.as_ptr();
        // SAFETY: `ptr` is a valid NUL-terminated C string and `open` is async-signal-safe.
        let fd = unsafe { libc::open(ptr, libc::O_WRONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    #[allow(unsafe_code)]
    fn os_open_create_raw(path: &CString, mode: libc::mode_t) -> io::Result<c_int> {
        let ptr = path.as_ptr();
        let mode_arg: c_uint = mode;
        // SAFETY: `ptr` is a valid NUL-terminated C string and `open(..., O_CREAT, mode)` is async-signal-safe.
        let fd = unsafe {
            libc::open(
                ptr,
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                mode_arg,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    #[allow(unsafe_code)]
    fn os_write_all_raw(fd: c_int, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let ptr = buf.as_ptr().cast::<c_void>();
            let len = buf.len();
            // SAFETY: `ptr` points to `len` readable bytes of `buf` and `write` is async-signal-safe.
            let written = unsafe { libc::write(fd, ptr, len) };
            if written < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            let Ok(count) = usize::try_from(written) else {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            };
            if count == 0 {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            buf = &buf[count..];
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_mkdir_raw(path: &CString, mode: libc::mode_t) -> io::Result<()> {
        let ptr = path.as_ptr();
        // SAFETY: `ptr` is a valid NUL-terminated C string and `mkdir` is async-signal-safe.
        if unsafe { libc::mkdir(ptr, mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_symlink_raw(target: &CString, linkpath: &CString) -> io::Result<()> {
        let target_ptr = target.as_ptr();
        let link_ptr = linkpath.as_ptr();
        // SAFETY: Both pointers are valid NUL-terminated C strings and `symlink` is async-signal-safe.
        if unsafe { libc::symlink(target_ptr, link_ptr) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_mount_raw(
        source: Option<&CString>,
        target: &CString,
        fstype: Option<&CString>,
        flags: c_ulong,
        data: Option<&CString>,
    ) -> io::Result<()> {
        let src_ptr: *const c_char = source.map_or(ptr::null(), |s| s.as_ptr());
        let tgt_ptr: *const c_char = target.as_ptr();
        let fs_ptr: *const c_char = fstype.map_or(ptr::null(), |s| s.as_ptr());
        let data_ptr: *const c_void = data.map_or(ptr::null(), |s| s.as_ptr().cast::<c_void>());
        // SAFETY: All non-null pointers reference valid NUL-terminated `CString`s owned by
        // `PreExecPlan` for the entire synchronous `mount(2)` call.
        if unsafe { libc::mount(src_ptr, tgt_ptr, fs_ptr, flags, data_ptr) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_umount2_detach(target: &CString) -> io::Result<()> {
        let tgt_ptr = target.as_ptr();
        // SAFETY: `tgt_ptr` is a valid NUL-terminated C string and `umount2` is async-signal-safe.
        if unsafe { libc::umount2(tgt_ptr, libc::MNT_DETACH) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_chdir_raw(path: &CString) -> io::Result<()> {
        let ptr = path.as_ptr();
        // SAFETY: `ptr` is a valid NUL-terminated C string and `chdir` is async-signal-safe.
        if unsafe { libc::chdir(ptr) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_pivot_root_dot_dot(dot: &CString) -> io::Result<()> {
        let dot_ptr = dot.as_ptr();
        // SAFETY: `dot_ptr` is a valid NUL-terminated `"."` C string; Linux `pivot_root(".", ".")`
        // atomically swaps the current mountpoint onto `/` inside the private mount namespace.
        if unsafe { libc::syscall(libc::SYS_pivot_root, dot_ptr, dot_ptr) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_prctl_pdeathsig_sigkill() -> io::Result<()> {
        let sig = c_ulong::try_from(libc::SIGKILL).unwrap_or(9);
        // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0)` is async-signal-safe and passes
        // all 5 arguments with explicit `c_ulong` variadic widths.
        if unsafe {
            libc::prctl(
                libc::PR_SET_PDEATHSIG,
                sig,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_prctl_dumpable_zero() -> io::Result<()> {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` is async-signal-safe and passes
        // all 5 arguments with explicit `c_ulong` variadic widths.
        if unsafe {
            libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_prctl_no_new_privs() -> io::Result<()> {
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is async-signal-safe and passes
        // all 5 arguments with explicit `c_ulong` variadic widths.
        if unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_prctl_capbset_drop(cap: c_ulong) -> io::Result<()> {
        // SAFETY: `prctl(PR_CAPBSET_DROP, cap, 0, 0, 0)` is async-signal-safe and passes
        // all 5 arguments with explicit `c_ulong` variadic widths.
        if unsafe {
            libc::prctl(
                libc::PR_CAPBSET_DROP,
                cap,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_prctl_cap_ambient_clear_all() -> io::Result<()> {
        let clear_all = c_ulong::try_from(libc::PR_CAP_AMBIENT_CLEAR_ALL).unwrap_or(4);
        // SAFETY: `prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)` is
        // async-signal-safe and passes all 5 arguments with explicit `c_ulong` variadic widths.
        if unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                clear_all,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_capset_clear_all() -> io::Result<()> {
        let hdr = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        let hdr_ptr = ptr::from_ref(&hdr);
        let data_ptr = data.as_ptr();
        // SAFETY: `hdr_ptr` points to a valid `CapUserHeader` with `_LINUX_CAPABILITY_VERSION_3`
        // and `data_ptr` points to a valid 2-element `[CapUserData; 2]` array as required by
        // Linux `capset(2)` v3; `SYS_capset` is async-signal-safe.
        if unsafe { libc::syscall(libc::SYS_capset, hdr_ptr, data_ptr) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn remount_readonly_recursive_raw(
        target: &CString,
        remount_flags: c_ulong,
        mountinfo_path: &CString,
    ) -> io::Result<()> {
        // Primary (Linux >= 5.12): atomically lock `target` and every nested submount read-only
        // via `mount_setattr(AT_FDCWD, target, AT_RECURSIVE | AT_SYMLINK_NOFOLLOW, ...)`.
        let mut attr_set = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;
        if (remount_flags & libc::MS_NOEXEC) != 0 {
            attr_set |= MOUNT_ATTR_NOEXEC;
        }
        match os_mount_setattr_recursive_raw(target, attr_set) {
            Ok(()) => return Ok(()),
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOSYS | libc::EPERM | libc::EINVAL | libc::EOPNOTSUPP)
                ) => {}
            Err(err) => return Err(err),
        }

        // Fallback (older kernels or restricted `mount_setattr`): strictly async-signal-safe,
        // zero-heap-allocation scan of `/proc/self/mountinfo` remounting `target` and every
        // nested submount beneath `target` read-only. Fails closed on any parse, overflow, or
        // remount error.
        os_mount_raw(None, target, None, remount_flags, None)?;

        let fd = os_open_rdonly_raw(mountinfo_path)?;
        let target_bytes = target.as_bytes();
        let extra_noexec = remount_flags & libc::MS_NOEXEC;
        let scan_res = super::mountinfo::stream_mountinfo_lines(
            |buf| os_read_raw(fd, buf),
            |line| {
                let mut path_buf = [0u8; super::mountinfo::MOUNTINFO_PATH_BUF_LEN];
                let path_len =
                    super::mountinfo::parse_mountinfo_mount_point_into(line, &mut path_buf)
                        .map_err(|err| match err {
                            super::mountinfo::MountinfoParseError::PathTooLong => {
                                io::Error::from_raw_os_error(libc::ENAMETOOLONG)
                            }
                            super::mountinfo::MountinfoParseError::MalformedLine
                            | super::mountinfo::MountinfoParseError::MalformedEscape => {
                                io::Error::from_raw_os_error(libc::EIO)
                            }
                        })?;
                if super::mountinfo::is_mount_under_target(&path_buf[..path_len], target_bytes) {
                    let path_ptr = path_buf.as_ptr().cast::<c_char>();
                    let preserved = os_statfs_mount_flags_ptr(path_ptr)?;
                    let sub_flags = libc::MS_BIND
                        | libc::MS_REMOUNT
                        | libc::MS_RDONLY
                        | libc::MS_NOSUID
                        | libc::MS_NODEV
                        | preserved
                        | extra_noexec;
                    os_mount_ptr_raw(path_ptr, sub_flags)?;
                }
                Ok(())
            },
        )
        .map_err(|err| match err {
            super::mountinfo::MountinfoStreamError::LineTooLong => {
                io::Error::from_raw_os_error(libc::ENAMETOOLONG)
            }
            super::mountinfo::MountinfoStreamError::EmptyStream => {
                io::Error::from_raw_os_error(libc::EIO)
            }
            super::mountinfo::MountinfoStreamError::Io(io_err) => io_err,
        });
        let _ = os_close(fd);
        scan_res
    }

    #[allow(unsafe_code)]
    fn os_kill_raw(pid: libc::pid_t, sig: c_int) -> io::Result<()> {
        // SAFETY: `libc::kill` is async-signal-safe and takes integer PID and signal arguments.
        if unsafe { libc::kill(pid, sig) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_sigprocmask_sigterm(how: c_int) -> io::Result<()> {
        let mut set = MaybeUninit::<libc::sigset_t>::zeroed();
        let set_ptr = set.as_mut_ptr();
        // SAFETY: `set_ptr` points to writable stack storage for `sigemptyset` (async-signal-safe).
        if unsafe { libc::sigemptyset(set_ptr) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `set_ptr` was initialized by `sigemptyset` and `sigaddset` is async-signal-safe.
        if unsafe { libc::sigaddset(set_ptr, libc::SIGTERM) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let const_ptr = set_ptr.cast_const();
        // SAFETY: `const_ptr` points to an initialized `sigset_t` and `sigprocmask` is async-signal-safe.
        if unsafe { libc::sigprocmask(how, const_ptr, ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_install_sigterm_handler(handler: extern "C" fn(c_int)) -> io::Result<()> {
        let sa_uninit = MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: All-zero bit pattern is valid initial representation for `libc::sigaction`
        // prior to populating `sa_sigaction`, `sa_flags`, and `sa_mask`.
        let mut sa = unsafe { sa_uninit.assume_init() };
        sa.sa_sigaction = handler as libc::sighandler_t;
        sa.sa_flags = 0;
        let mask_ptr = &raw mut sa.sa_mask;
        // SAFETY: `mask_ptr` points to valid `sigset_t` storage inside `sa` and `sigemptyset` is async-signal-safe.
        if unsafe { libc::sigemptyset(mask_ptr) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let sa_ptr = &raw const sa;
        // SAFETY: `sa_ptr` points to a fully initialized `libc::sigaction` referencing an
        // async-signal-safe `extern "C"` handler without `SA_RESTART`.
        if unsafe { libc::sigaction(libc::SIGTERM, sa_ptr, ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_reset_sigterm_default() -> io::Result<()> {
        let sa_uninit = MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: All-zero bit pattern is valid initial representation for `libc::sigaction`.
        let mut sa = unsafe { sa_uninit.assume_init() };
        sa.sa_sigaction = libc::SIG_DFL;
        sa.sa_flags = 0;
        let mask_ptr = &raw mut sa.sa_mask;
        // SAFETY: `mask_ptr` points to valid `sigset_t` storage inside `sa`.
        if unsafe { libc::sigemptyset(mask_ptr) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let sa_ptr = &raw const sa;
        // SAFETY: `sa_ptr` points to a fully initialized `libc::sigaction` with `SIG_DFL`.
        if unsafe { libc::sigaction(libc::SIGTERM, sa_ptr, ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_open_rdonly_raw(path: &CString) -> io::Result<c_int> {
        let ptr = path.as_ptr();
        // SAFETY: `ptr` is a valid NUL-terminated C string and `open` is async-signal-safe.
        let fd = unsafe { libc::open(ptr, libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    #[allow(unsafe_code)]
    fn os_read_raw(fd: c_int, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let ptr = buf.as_mut_ptr().cast::<c_void>();
            let len = buf.len();
            // SAFETY: `ptr` points to `len` writable bytes of `buf` and `read` is async-signal-safe.
            let rc = unsafe { libc::read(fd, ptr, len) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            return usize::try_from(rc).map_err(|_| io::Error::from_raw_os_error(libc::EIO));
        }
    }

    #[allow(unsafe_code)]
    fn os_mount_setattr_recursive_raw(target: &CString, attr_set: u64) -> io::Result<()> {
        let attr = MountAttr {
            attr_set,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        let tgt_ptr = target.as_ptr();
        let attr_ptr = ptr::from_ref(&attr);
        let attr_size = core::mem::size_of::<MountAttr>();
        let dfd = libc::c_long::from(libc::AT_FDCWD);
        let flags = libc::c_long::from(AT_RECURSIVE_RAW | libc::AT_SYMLINK_NOFOLLOW);
        // SAFETY: `tgt_ptr` is a valid NUL-terminated C string, `attr_ptr` points to a valid
        // `#[repr(C)] MountAttr` of `attr_size` bytes, integer arguments are explicitly widened
        // to `libc::c_long` for variadic `libc::syscall` ABI safety, and `SYS_mount_setattr` is
        // async-signal-safe.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                dfd,
                tgt_ptr,
                flags,
                attr_ptr,
                attr_size,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_statfs_mount_flags_ptr(path_ptr: *const c_char) -> io::Result<c_ulong> {
        let mut buf = MaybeUninit::<libc::statfs64>::zeroed();
        let buf_ptr = buf.as_mut_ptr();
        // SAFETY: Caller passes a valid NUL-terminated stack C string `path_ptr` and `buf_ptr`
        // points to writable stack storage for the raw Linux `statfs64(2)` syscall, which is
        // async-signal-safe inside `pre_exec`.
        let rc = unsafe { libc::statfs64(path_ptr, buf_ptr) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `libc::statfs64` returned `0`, so `buf` is fully initialized.
        let fs_info = unsafe { buf.assume_init() };
        #[allow(clippy::cast_sign_loss)]
        let f = fs_info.f_flags as c_ulong;
        let mut preserved: c_ulong = 0;
        if (f & libc::ST_NOSUID) != 0 {
            preserved |= libc::MS_NOSUID;
        }
        if (f & libc::ST_NODEV) != 0 {
            preserved |= libc::MS_NODEV;
        }
        if (f & libc::ST_NOEXEC) != 0 {
            preserved |= libc::MS_NOEXEC;
        }
        if (f & libc::ST_NOATIME) != 0 {
            preserved |= libc::MS_NOATIME;
        }
        if (f & libc::ST_NODIRATIME) != 0 {
            preserved |= libc::MS_NODIRATIME;
        }
        if (f & libc::ST_RELATIME) != 0 {
            preserved |= libc::MS_RELATIME;
        }
        Ok(preserved)
    }

    #[allow(unsafe_code)]
    fn os_mount_ptr_raw(target_ptr: *const c_char, flags: c_ulong) -> io::Result<()> {
        // SAFETY: Caller passes a valid NUL-terminated stack C string `target_ptr`; all other
        // pointers are null for a read-only bind remount.
        if unsafe { libc::mount(ptr::null(), target_ptr, ptr::null(), flags, ptr::null()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_setrlimit_core_zero() -> io::Result<()> {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let ptr = &raw const zero;
        // SAFETY: `ptr` points to a valid stack `libc::rlimit` and `setrlimit` is async-signal-safe.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, ptr) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Pure-Rust, zero-heap-allocation `/proc/self/mountinfo` streaming parser and submount
/// matcher shared by the Linux `pre_exec` fallback and cross-platform unit tests.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod mountinfo {
    use std::io;

    pub(super) const MOUNTINFO_READ_BUF_LEN: usize = 4096;
    pub(super) const MOUNTINFO_LINE_BUF_LEN: usize = 4096;
    pub(super) const MOUNTINFO_PATH_BUF_LEN: usize = 4096;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum MountinfoParseError {
        MalformedLine,
        MalformedEscape,
        PathTooLong,
    }

    #[derive(Debug)]
    pub(super) enum MountinfoStreamError {
        LineTooLong,
        EmptyStream,
        Io(io::Error),
    }

    /// Streams newline-delimited lines from a raw reader into a fixed stack line buffer with
    /// zero heap allocations.
    ///
    /// Once the `/proc/self/mountinfo` optional-field separator (` - `, at field index >= 6) has
    /// been captured into the line buffer, remaining post-separator bytes (e.g., multi-kilobyte
    /// container `overlayfs` `lowerdir=...` option lists) are drained until `\n` without
    /// overflowing. Fails closed with [`MountinfoStreamError::LineTooLong`] if fields *before*
    /// ` - ` overflow `MOUNTINFO_LINE_BUF_LEN`, or with [`MountinfoStreamError::EmptyStream`]
    /// if the stream yields zero lines.
    pub(super) fn stream_mountinfo_lines<R, F>(
        mut read_chunk: R,
        mut on_line: F,
    ) -> Result<(), MountinfoStreamError>
    where
        R: FnMut(&mut [u8]) -> io::Result<usize>,
        F: FnMut(&[u8]) -> io::Result<()>,
    {
        let mut read_buf = [0u8; MOUNTINFO_READ_BUF_LEN];
        let mut line_buf = [0u8; MOUNTINFO_LINE_BUF_LEN];
        let mut line_len: usize = 0;
        let mut saw_any_line = false;
        let mut drain_rest_of_line = false;
        let mut completed_fields: usize = 0;
        let mut cur_field_len: usize = 0;
        let mut cur_field_is_dash = false;

        loop {
            let n = read_chunk(&mut read_buf).map_err(MountinfoStreamError::Io)?;
            if n == 0 {
                break;
            }
            for &byte in &read_buf[..n] {
                if byte == b'\n' {
                    if line_len > 0 {
                        saw_any_line = true;
                        on_line(&line_buf[..line_len]).map_err(MountinfoStreamError::Io)?;
                        line_len = 0;
                    }
                    drain_rest_of_line = false;
                    completed_fields = 0;
                    cur_field_len = 0;
                    cur_field_is_dash = false;
                } else if drain_rest_of_line {
                    // Drain post-` - ` bytes (filesystem type / source / super options such as
                    // long overlayfs `lowerdir=...` lists) up to `\n`.
                } else {
                    if line_len >= line_buf.len() {
                        return Err(MountinfoStreamError::LineTooLong);
                    }
                    line_buf[line_len] = byte;
                    line_len += 1;
                    if byte == b' ' {
                        if cur_field_len > 0 {
                            if completed_fields >= 6 && cur_field_is_dash {
                                drain_rest_of_line = true;
                            }
                            completed_fields += 1;
                            cur_field_len = 0;
                            cur_field_is_dash = false;
                        }
                    } else {
                        cur_field_is_dash = cur_field_len == 0 && byte == b'-';
                        cur_field_len += 1;
                    }
                }
            }
        }

        if line_len > 0 {
            saw_any_line = true;
            on_line(&line_buf[..line_len]).map_err(MountinfoStreamError::Io)?;
        }
        if !saw_any_line {
            return Err(MountinfoStreamError::EmptyStream);
        }
        Ok(())
    }

    /// Parses field 5 (mount point) from a single `/proc/self/mountinfo` line, unescaping
    /// kernel octal escapes (`\040`, `\011`, `\012`, `\134`, etc.) directly into
    /// `out_path_with_nul` and writing a trailing NUL terminator.
    ///
    /// Returns the unescaped byte length (excluding the trailing NUL). Fails closed on
    /// malformed lines, truncated/invalid octal escapes, embedded NULs, or buffer overflow.
    pub(super) fn parse_mountinfo_mount_point_into(
        line: &[u8],
        out_path_with_nul: &mut [u8],
    ) -> Result<usize, MountinfoParseError> {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.is_empty() || out_path_with_nul.len() < 2 {
            return Err(MountinfoParseError::MalformedLine);
        }

        // Extract fields 0..=4 (`mount_id parent_id major:minor root mount_point`) and confirm
        // there is a ` - ` optional-field separator following field 4.
        let mut field_idx: usize = 0;
        let mut pos: usize = 0;
        let mut mount_point_raw: Option<&[u8]> = None;
        let mut saw_separator = false;

        while pos < trimmed.len() {
            let start = pos;
            while pos < trimmed.len() && trimmed[pos] != b' ' {
                pos += 1;
            }
            let field = &trimmed[start..pos];
            if field.is_empty() {
                return Err(MountinfoParseError::MalformedLine);
            }
            if field_idx == 4 {
                mount_point_raw = Some(field);
            } else if field_idx >= 6 && field == b"-" {
                saw_separator = true;
                break;
            }
            field_idx += 1;
            if pos < trimmed.len() {
                // Advance past the single space delimiter.
                pos += 1;
                if pos == trimmed.len() {
                    return Err(MountinfoParseError::MalformedLine);
                }
            }
        }

        let Some(raw) = mount_point_raw else {
            return Err(MountinfoParseError::MalformedLine);
        };
        if !saw_separator || !raw.starts_with(b"/") {
            return Err(MountinfoParseError::MalformedLine);
        }

        let max_path_bytes = out_path_with_nul.len() - 1;
        let mut written: usize = 0;
        let mut i: usize = 0;
        while i < raw.len() {
            let decoded = if raw[i] == b'\\' {
                if i + 3 >= raw.len() {
                    return Err(MountinfoParseError::MalformedEscape);
                }
                let d0 = parse_octal_digit(raw[i + 1])?;
                let d1 = parse_octal_digit(raw[i + 2])?;
                let d2 = parse_octal_digit(raw[i + 3])?;
                let value = u16::from(d0) * 64 + u16::from(d1) * 8 + u16::from(d2);
                if value == 0 || value > 255 {
                    return Err(MountinfoParseError::MalformedEscape);
                }
                i += 4;
                u8::try_from(value).map_err(|_| MountinfoParseError::MalformedEscape)?
            } else {
                let b = raw[i];
                if b == 0 {
                    return Err(MountinfoParseError::MalformedEscape);
                }
                i += 1;
                b
            };

            if written >= max_path_bytes {
                return Err(MountinfoParseError::PathTooLong);
            }
            out_path_with_nul[written] = decoded;
            written += 1;
        }

        out_path_with_nul[written] = 0;
        Ok(written)
    }

    const fn parse_octal_digit(b: u8) -> Result<u8, MountinfoParseError> {
        if b >= b'0' && b <= b'7' {
            Ok(b - b'0')
        } else {
            Err(MountinfoParseError::MalformedEscape)
        }
    }

    /// Returns `true` iff `mount_point` equals `target` or is a strict descendant path under
    /// `<target>/` (never matching sibling prefixes like `/newroot/usr2` for `/newroot/usr`).
    #[must_use]
    pub(super) fn is_mount_under_target(mount_point: &[u8], target: &[u8]) -> bool {
        if target.is_empty() || mount_point.is_empty() {
            return false;
        }
        let norm_target = if target.len() > 1 {
            target.strip_suffix(b"/").unwrap_or(target)
        } else {
            target
        };
        if norm_target == b"/" {
            return mount_point.starts_with(b"/");
        }
        mount_point == norm_target
            || (mount_point.len() > norm_target.len()
                && mount_point.starts_with(norm_target)
                && mount_point[norm_target.len()] == b'/')
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn namespace_config_validation_enforces_all_four_namespaces_and_nonzero_tmpfs() {
        let valid = LinuxNamespaceConfig::hardened_default();
        assert!(valid.validate().is_ok());
        assert!(valid.seccomp.is_some());
        assert_eq!(valid.cgroup_mode, CgroupEnforcementMode::BestEffort);

        let mut no_user = valid.clone();
        no_user.enable_user_ns = false;
        assert!(matches!(
            no_user.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let mut no_mount = valid.clone();
        no_mount.enable_mount_ns = false;
        assert!(matches!(
            no_mount.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let mut no_pid = valid.clone();
        no_pid.enable_pid_ns = false;
        assert!(matches!(
            no_pid.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let mut no_net = valid.clone();
        no_net.enable_net_ns = false;
        assert!(matches!(
            no_net.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let zero_tmpfs = valid.clone().with_mount_tmpfs(Some(0));
        assert!(matches!(
            zero_tmpfs.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let strict_pre_exec = valid
            .clone()
            .with_seccomp(Some(SeccompConfig::strict_worker()));
        assert!(matches!(
            strict_pre_exec.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let errno_zero = valid.with_seccomp(Some(
            SeccompConfig::pre_exec_launcher().with_default_action(SeccompDefaultAction::Errno(0)),
        ));
        assert!(matches!(
            errno_zero.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }

    #[test]
    fn executor_metadata_and_policy_rejection_work_cross_platform() {
        let exec = LinuxNamespaceSandboxExecutor::default();
        assert_eq!(exec.name(), "linux-namespaces");
        assert_eq!(exec.platform(), SandboxPlatform::Linux);

        let registry = PurgeRegistry::new();
        let mut bad_policy = SandboxPolicy::hardened_default();
        bad_policy.allow_network = true;

        let spec = SandboxSpawnSpec::new("/bin/sh", "invalid-net-policy");
        let err = exec
            .spawn(spec, &bad_policy, &registry)
            .expect_err("network-enabled policy must be rejected");
        assert!(matches!(err, SandboxError::InvalidPolicy(_)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pre_fork_cgroup_plan_attaches_zero_and_cleans_up_guard_on_error() {
        use crate::linux::cgroups::CgroupV2Guard;
        use std::fs;

        let temp_parent = tempfile::tempdir().expect("tempdir");
        let mut policy = SandboxPolicy::hardened_default();
        policy.max_pids = 1;
        let base_limits = CgroupV2Limits::from_policy(&policy).expect("valid limits");
        let effective_limits = base_limits.for_double_fork_supervisor();
        assert_eq!(effective_limits.pids_max, 2);

        let scope_dir;
        {
            let guard = CgroupV2Guard::create_and_attach(
                temp_parent.path(),
                "veil-prefork-unit-scope",
                &effective_limits,
                None,
            )
            .expect("create simulated cgroup guard");
            scope_dir = guard.path().to_path_buf();
            let procs_path = scope_dir.join("cgroup.procs");
            // Create empty `cgroup.procs` placeholder (on real cgroup2fs the kernel provides it).
            fs::write(&procs_path, "").expect("seed cgroup.procs");

            let exec = LinuxNamespaceSandboxExecutor::default();
            let spec = SandboxSpawnSpec::new("/bin/sh", "prefork-plan-test");
            let plan = linux_impl::build_pre_exec_plan(&exec, &spec, &policy, Some(&procs_path))
                .expect("build pre_exec plan");
            let cgroup_cstr = plan
                .cgroup_procs_path
                .as_ref()
                .expect("cgroup_procs_path must be populated");
            linux_impl::write_proc_file_raw(cgroup_cstr, b"0")
                .expect("pre-fork write of `0` to cgroup.procs");

            assert_eq!(
                fs::read_to_string(&procs_path).expect("read cgroup.procs"),
                "0"
            );
            assert_eq!(
                fs::read_to_string(scope_dir.join("pids.max")).expect("read pids.max"),
                "2"
            );
        }
        assert!(
            !scope_dir.exists(),
            "dropping pre-created CgroupV2Guard on spawn error must remove scope directory"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reserved_mount_path_classifier_rejects_sensitive_paths_and_allows_tmp_subpaths() {
        use std::path::Path;

        for forbidden in [
            "/",
            "/proc",
            "/proc/self",
            "/sys",
            "/sys/fs/cgroup",
            "/dev",
            "/dev/null",
            "/veil-worker",
            "/veil-worker/sub",
            "/home",
            "/home/user",
            "/root",
            "/root/.ssh",
            "/usr",
            "/usr/bin/env",
            "/bin",
            "/bin/sh",
            "/lib",
            "/lib64",
            "/sbin",
            "/etc/ld.so.cache",
        ] {
            assert!(
                linux_impl::is_reserved_sandbox_mount_path(Path::new(forbidden), true),
                "`{forbidden}` must be rejected"
            );
        }

        assert!(linux_impl::is_reserved_sandbox_mount_path(
            Path::new("/tmp"),
            true
        ));
        assert!(!linux_impl::is_reserved_sandbox_mount_path(
            Path::new("/tmp"),
            false
        ));
        assert!(!linux_impl::is_reserved_sandbox_mount_path(
            Path::new("/tmp/veil-fixture/doc.txt"),
            true
        ));
        assert_eq!(
            linux_impl::normalize_lexical_absolute(Path::new("/tmp/../proc/.")).expect("norm"),
            Path::new("/proc")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mountinfo_parser_unescapes_octal_matches_submounts_and_fails_closed() {
        use super::mountinfo::{
            MOUNTINFO_LINE_BUF_LEN, MOUNTINFO_PATH_BUF_LEN, MountinfoParseError,
            is_mount_under_target, parse_mountinfo_mount_point_into, stream_mountinfo_lines,
        };

        let sample = concat!(
            "36 29 0:30 / /mnt/newroot/usr rw,relatime shared:1 - ext4 /dev/sda1 rw\n",
            "37 36 0:31 / /mnt/newroot/usr/local rw,nosuid - tmpfs tmpfs rw\n",
            "38 36 0:32 / /mnt/newroot/usr/share\\040doc/sub\\134dir\\011tab rw - tmpfs tmpfs rw\n",
            "39 29 0:33 / /mnt/newroot/usr2 rw - tmpfs tmpfs rw\n",
        );

        let mut matched = Vec::new();
        let mut cursor = 0usize;
        stream_mountinfo_lines(
            |buf| {
                // Deliberately feed small 17-byte chunks to stress line-buffer reassembly.
                let remaining = &sample.as_bytes()[cursor..];
                if remaining.is_empty() {
                    return Ok(0);
                }
                let take = remaining.len().min(17).min(buf.len());
                buf[..take].copy_from_slice(&remaining[..take]);
                cursor += take;
                Ok(take)
            },
            |line| {
                let mut path_buf = [0u8; MOUNTINFO_PATH_BUF_LEN];
                let len = parse_mountinfo_mount_point_into(line, &mut path_buf)
                    .expect("valid mountinfo line");
                assert_eq!(path_buf[len], 0, "must be NUL-terminated");
                let mp = &path_buf[..len];
                if is_mount_under_target(mp, b"/mnt/newroot/usr") {
                    matched.push(String::from_utf8(mp.to_vec()).expect("utf8"));
                }
                Ok(())
            },
        )
        .expect("stream valid mountinfo");

        assert_eq!(
            matched,
            vec![
                "/mnt/newroot/usr",
                "/mnt/newroot/usr/local",
                "/mnt/newroot/usr/share doc/sub\\dir\ttab",
            ]
        );
        assert!(!is_mount_under_target(
            b"/mnt/newroot/usr2",
            b"/mnt/newroot/usr"
        ));
        assert!(!is_mount_under_target(
            b"/mnt/newroot/us",
            b"/mnt/newroot/usr"
        ));
        assert!(is_mount_under_target(
            b"/mnt/newroot/usr/a",
            b"/mnt/newroot/usr/"
        ));

        // Malformed lines, invalid/NUL/truncated octal escapes, and buffer overflows MUST fail closed.
        let mut small = [0u8; 8];
        assert_eq!(
            parse_mountinfo_mount_point_into(
                b"36 29 0:30 / /mnt/newroot/usr rw - tmpfs tmpfs rw",
                &mut small
            ),
            Err(MountinfoParseError::PathTooLong)
        );
        let mut normal = [0u8; MOUNTINFO_PATH_BUF_LEN];
        for bad_line in [
            b"".as_slice(),
            b"36 29 0:30 / /mnt/newroot/usr".as_slice(),
            b"36 29 0:30 / relative/path rw - tmpfs tmpfs rw".as_slice(),
            b"36 29 0:30 / /mnt/newroot/usr rw tmpfs tmpfs rw".as_slice(),
        ] {
            assert_eq!(
                parse_mountinfo_mount_point_into(bad_line, &mut normal),
                Err(MountinfoParseError::MalformedLine),
                "malformed mountinfo line must fail closed"
            );
        }
        for bad_escape in [
            b"36 29 0:30 / /mnt/bad\\04 rw - tmpfs tmpfs rw".as_slice(),
            b"36 29 0:30 / /mnt/bad\\089 rw - tmpfs tmpfs rw".as_slice(),
            b"36 29 0:30 / /mnt/bad\\000 rw - tmpfs tmpfs rw".as_slice(),
            b"36 29 0:30 / /mnt/bad\\777 rw - tmpfs tmpfs rw".as_slice(),
            b"36 29 0:30 / /mnt/bad\0nul rw - tmpfs tmpfs rw".as_slice(),
        ] {
            assert_eq!(
                parse_mountinfo_mount_point_into(bad_escape, &mut normal),
                Err(MountinfoParseError::MalformedEscape),
                "malformed octal escape must fail closed"
            );
        }

        // Host overlayfs line whose post-` - ` `lowerdir=...` exceeds 8 KiB MUST parse cleanly
        // without overflowing `MOUNTINFO_LINE_BUF_LEN`, and subsequent lines MUST still parse.
        let huge_lowerdir = "/var/lib/containerd/layer/diff:".repeat(320); // > 9.9 KiB
        assert!(huge_lowerdir.len() > 8192);
        let overlay_sample = format!(
            "25 1 0:23 / / rw,relatime shared:1 - overlay overlay rw,lowerdir={huge_lowerdir},upperdir=/u\n\
             36 25 0:30 / /mnt/newroot/usr/sub rw,nosuid - tmpfs tmpfs rw\n"
        );
        let mut overlay_parsed = Vec::new();
        let mut overlay_cursor = 0usize;
        stream_mountinfo_lines(
            |buf| {
                let remaining = &overlay_sample.as_bytes()[overlay_cursor..];
                if remaining.is_empty() {
                    return Ok(0);
                }
                let take = remaining.len().min(97).min(buf.len());
                buf[..take].copy_from_slice(&remaining[..take]);
                overlay_cursor += take;
                Ok(take)
            },
            |line| {
                let mut path_buf = [0u8; MOUNTINFO_PATH_BUF_LEN];
                let len = parse_mountinfo_mount_point_into(line, &mut path_buf)
                    .expect("overlayfs mountinfo line with >8 KiB lowerdir must parse cleanly");
                overlay_parsed
                    .push(String::from_utf8(path_buf[..len].to_vec()).expect("utf8 path"));
                Ok(())
            },
        )
        .expect("stream overlayfs mountinfo with >8 KiB post-separator options");
        assert_eq!(overlay_parsed, vec!["/", "/mnt/newroot/usr/sub"]);

        // Pre-separator mount path overflowing MOUNTINFO_LINE_BUF_LEN MUST still fail closed.
        let overlong_path = format!(
            "36 29 0:30 / /{} rw - tmpfs tmpfs rw\n",
            "a".repeat(MOUNTINFO_LINE_BUF_LEN + 10)
        );
        let mut overlong_path_cursor = 0usize;
        let overlong_path_err = stream_mountinfo_lines(
            |buf| {
                let remaining = &overlong_path.as_bytes()[overlong_path_cursor..];
                if remaining.is_empty() {
                    return Ok(0);
                }
                let take = remaining.len().min(buf.len());
                buf[..take].copy_from_slice(&remaining[..take]);
                overlong_path_cursor += take;
                Ok(take)
            },
            |_| Ok(()),
        );
        assert!(
            matches!(
                overlong_path_err,
                Err(super::mountinfo::MountinfoStreamError::LineTooLong)
            ),
            "overlong pre-separator mount path must fail closed with LineTooLong, got {overlong_path_err:?}"
        );

        // Line exceeding MOUNTINFO_LINE_BUF_LEN with no separator fails closed.
        let overlong = vec![b'a'; MOUNTINFO_LINE_BUF_LEN + 10];
        let mut overlong_cursor = 0usize;
        let overflow_err = stream_mountinfo_lines(
            |buf| {
                let remaining = &overlong[overlong_cursor..];
                if remaining.is_empty() {
                    return Ok(0);
                }
                let take = remaining.len().min(buf.len());
                buf[..take].copy_from_slice(&remaining[..take]);
                overlong_cursor += take;
                Ok(take)
            },
            |_| Ok(()),
        );
        assert!(
            matches!(
                overflow_err,
                Err(super::mountinfo::MountinfoStreamError::LineTooLong)
            ),
            "overlong mountinfo line must fail closed with LineTooLong, got {overflow_err:?}"
        );

        // Empty stream fails closed.
        let empty_err = stream_mountinfo_lines(|_| Ok(0), |_| Ok(()));
        assert!(
            matches!(
                empty_err,
                Err(super::mountinfo::MountinfoStreamError::EmptyStream)
            ),
            "empty mountinfo stream must fail closed with EmptyStream, got {empty_err:?}"
        );
    }
}
