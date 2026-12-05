//! Linux namespace isolation (`CLONE_NEWUSER`, `CLONE_NEWNS` + `pivot_root`,
//! `CLONE_NEWPID`, `CLONE_NEWNET`), `PR_SET_PDEATHSIG` + `RLIMIT_CORE=0` +
//! `PR_SET_DUMPABLE=0` + `PR_SET_NO_NEW_PRIVS` hardening, cgroups v2 attachment,
//! and `seccomp-bpf` integration (HLR §5, §7; Phase 3 Story `#59`).
//!
//! # Async-Signal-Safety Invariant
//! Rust test binaries and desktop apps are multithreaded. Every `CString`, `uid_map` /
//! `gid_map` buffer, `statvfs` preserved mount flag, `readonly_mounts` target path, and
//! compiled `Vec<libc::sock_filter>` is pre-allocated in the parent process **before**
//! `Command::spawn()`. Inside `pre_exec` (and inside the lightweight forked capability
//! probe), only async-signal-safe raw syscalls are invoked — zero heap allocations,
//! zero mutexes, and zero `std::fs` calls.
//!
//! # `CLONE_NEWPID` Double-Fork Supervisor Architecture
//! `unshare(CLONE_NEWPID)` places only *subsequent* child processes in the new PID
//! namespace. Inside `pre_exec`:
//! 1. `Child A` (outer supervisor) configures `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_CORE=0`,
//!    `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET)`, writes
//!    `setgroups`/`uid_map`/`gid_map`, sets `PR_SET_DUMPABLE=0`, creates an `O_CLOEXEC`
//!    sync pipe, and calls `fork()`.
//! 2. `Child A` closes `sync_r` AND closes every file descriptor other than `sync_w`
//!    (including `stdin`, `stdout`, `stderr`, and Rust's hidden `CLOEXEC` exec-error
//!    pipe) so `Command::spawn()` never deadlocks, then waits on `Child B` and forwards
//!    its exit status.
//! 3. `Child B` (PID 1 in the new PID namespace) sets `PR_SET_PDEATHSIG(SIGKILL)`,
//!    checks `poll(sync_r, POLLIN, 0)` for `POLLHUP` (closing the fork-to-prctl race
//!    window without relying on `getppid()`, which is `0` in a new PID namespace),
//!    builds a minimal read-only `pivot_root` filesystem, mounts a fresh `/proc`,
//!    re-applies `RLIMIT_CORE=0` / `PR_SET_DUMPABLE=0` / `PR_SET_NO_NEW_PRIVS=1`,
//!    installs the pre-compiled `seccomp-bpf` filter fail-closed, and returns `Ok(())`
//!    so Rust executes `execve("/veil-worker", ...)` with stdio pipes attached directly
//!    to `Child B`.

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
use crate::linux::seccomp::{SeccompConfig, is_seccomp_supported};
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
/// paired with cgroups v2 limits and `seccomp-bpf` syscall filtering.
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
    _never: core::convert::Infallible,
}

impl fmt::Debug for LinuxNamespaceProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(target_os = "linux")]
        {
            self.inner.fmt_debug(f)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self._never {}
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
            match self._never {}
        }
    }

    fn channel(&mut self) -> &mut MemoryPipeChannel {
        #[cfg(target_os = "linux")]
        {
            &mut self.inner.channel
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self._never {}
        }
    }

    fn shared_memory(&self) -> Option<&SharedSecretHandle<crate::ipc::SharedMemoryRegion>> {
        #[cfg(target_os = "linux")]
        {
            Some(&self.inner.shared_memory)
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self._never {}
        }
    }

    fn is_alive(&mut self) -> Result<bool, SandboxError> {
        #[cfg(target_os = "linux")]
        {
            self.inner.is_alive()
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self._never {}
        }
    }

    fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
        #[cfg(target_os = "linux")]
        {
            self.inner.terminate_and_reap()
        }
        #[cfg(not(target_os = "linux"))]
        {
            match self._never {}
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
    use std::ffi::{CString, OsStr};
    use std::fs;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::{Component, Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::{Arc, Mutex};

    use veil_crypto::{PurgeRegistry, SharedSecretHandle};

    use super::{LinuxNamespaceCapabilities, LinuxNamespaceProcess, LinuxNamespaceSandboxExecutor};
    use crate::error::SandboxError;
    use crate::executor::{SandboxExitStatus, SandboxProcess};
    use crate::ipc::{MemoryPipeChannel, MemoryPipeConfig, SharedMemoryRegion};
    use crate::linux::cgroups::{
        CgroupEnforcementMode, CgroupV2Guard, CgroupV2Limits, probe_cgroup_v2_capabilities,
    };
    use crate::linux::seccomp::{
        SeccompArch, compile_seccomp_filter, install_sock_filters_raw, to_libc_sock_filters,
    };
    use crate::policy::{SandboxPolicy, SandboxSpawnSpec};

    const PROBE_ERR_UNSHARE: i32 = 10;
    const PROBE_ERR_SETGROUPS: i32 = 11;
    const PROBE_ERR_UID_MAP: i32 = 12;
    const PROBE_ERR_GID_MAP: i32 = 13;

    const STAGING_TMPFS_OPTS: &str = "size=4194304,mode=0755";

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
            match child.kill() {
                Ok(()) => {
                    forced = true;
                }
                Err(err) => {
                    if let Ok(Some(exited)) = child.try_wait() {
                        drop(state.cgroup_guard.take());
                        let status = exit_status_from_os(exited, false);
                        state.exit_status = Some(status);
                        return Ok(status);
                    }
                    if err.kind() == io::ErrorKind::InvalidInput
                        || err.kind() == io::ErrorKind::PermissionDenied
                    {
                        forced = false;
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

    struct PreExecPlan {
        outer_parent_pid: libc::pid_t,
        disable_core_dumps: bool,
        no_new_privileges: bool,
        setgroups_path: CString,
        uid_map_path: CString,
        gid_map_path: CString,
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
        seccomp_filters: Option<Vec<libc::sock_filter>>,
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
            let conflicts = canonical_program.starts_with(cand_path)
                || policy_mounts.iter().any(|p| {
                    p.starts_with(cand_path)
                        || fs::canonicalize(p).is_ok_and(|c| c.starts_with(cand_path))
                });
            if !conflicts {
                return Ok(cand_path.to_path_buf());
            }
        }
        Err(SandboxError::SpawnFailed(
            "no non-conflicting host staging directory available for pivot_root".to_owned(),
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn build_pre_exec_plan(
        executor: &LinuxNamespaceSandboxExecutor,
        spec: &SandboxSpawnSpec,
        policy: &SandboxPolicy,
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
        let mut policy_mounts = Vec::with_capacity(policy.readonly_mounts.len());
        for mount_path in &policy.readonly_mounts {
            let canonical_mount = fs::canonicalize(mount_path).map_err(|err| {
                SandboxError::InvalidPolicy(format!(
                    "readonly_mounts path `{}` does not exist: {err}",
                    mount_path.display()
                ))
            })?;
            // Reject reserved sandbox root/proc/worker targets.
            if mount_path == Path::new("/")
                || mount_path == Path::new("/proc")
                || mount_path == Path::new("/veil-worker")
                || mount_path.starts_with("/proc/")
            {
                return Err(SandboxError::InvalidPolicy(format!(
                    "readonly_mounts target `{}` conflicts with reserved sandbox mountpoint",
                    mount_path.display()
                )));
            }
            let meta = fs::metadata(&canonical_mount).map_err(|err| {
                SandboxError::InvalidPolicy(format!(
                    "failed to stat readonly_mounts path `{}`: {err}",
                    canonical_mount.display()
                ))
            })?;
            let is_dir = meta.is_dir();

            let mut rel_parts: Vec<&OsStr> = Vec::new();
            for comp in mount_path.components() {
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

        let seccomp_filters = match executor.config.seccomp {
            Some(seccomp_cfg) => {
                let arch = SeccompArch::host().ok_or_else(|| {
                    SandboxError::UnsupportedPlatform(
                        "host CPU architecture is not supported by Veil seccomp-bpf".to_owned(),
                    )
                })?;
                let compiled =
                    compile_seccomp_filter(arch, seccomp_cfg.profile, seccomp_cfg.default_action)?;
                Some(to_libc_sock_filters(&compiled)?)
            }
            None => None,
        };

        Ok(PreExecPlan {
            outer_parent_pid: os_getpid(),
            disable_core_dumps: policy.mitigations.disable_core_dumps,
            no_new_privileges: policy.mitigations.no_new_privileges
                || executor.config.seccomp.is_some(),
            setgroups_path: str_to_cstring("/proc/self/setgroups")?,
            uid_map_path: str_to_cstring("/proc/self/uid_map")?,
            gid_map_path: str_to_cstring("/proc/self/gid_map")?,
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
            seccomp_filters,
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
        let plan = build_pre_exec_plan(executor, &spec, policy)?;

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

        let mut child = cmd.spawn().map_err(|err| {
            shared_memory.with_lock(SharedMemoryRegion::scrub);
            SandboxError::SpawnFailed(format!(
                "failed to spawn Linux namespaced worker `{}`: {err}",
                spec.label
            ))
        })?;

        let pid = child.id();

        // Attach cgroups v2 limits if delegated (or fail closed when `Required`).
        let cgroup_guard = match (&cgroup_parent_dir, executor.config.cgroup_mode) {
            (Some(parent_dir), _) => {
                let scope_name = CgroupV2Guard::unique_scope_name(&spec.label);
                match CgroupV2Guard::create_and_attach(parent_dir, &scope_name, limits, Some(pid)) {
                    Ok(guard) => Some(guard),
                    Err(err) if executor.config.cgroup_mode == CgroupEnforcementMode::Required => {
                        let _ = child.kill();
                        let _ = child.wait();
                        shared_memory.with_lock(SharedMemoryRegion::scrub);
                        return Err(err);
                    }
                    Err(_) => None,
                }
            }
            (None, CgroupEnforcementMode::Required) => {
                let _ = child.kill();
                let _ = child.wait();
                shared_memory.with_lock(SharedMemoryRegion::scrub);
                return Err(SandboxError::SpawnFailed(
                    "cgroups v2 enforcement is Required, but no delegated writable cgroup v2 parent is available".to_owned(),
                ));
            }
            (None, CgroupEnforcementMode::BestEffort) => None,
        };

        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            drop(cgroup_guard);
            shared_memory.with_lock(SharedMemoryRegion::scrub);
            return Err(SandboxError::SpawnFailed(
                "namespaced child stdin pipe unavailable".to_owned(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            drop(cgroup_guard);
            shared_memory.with_lock(SharedMemoryRegion::scrub);
            return Err(SandboxError::SpawnFailed(
                "namespaced child stdout pipe unavailable".to_owned(),
            ));
        };

        let channel = match MemoryPipeChannel::from_child_stdio(stdin, stdout, pipe_config) {
            Ok(ch) => ch,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(cgroup_guard);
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
        if caps.delegated_writable {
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

        // 2. Unshare user, mount, PID, and empty network namespaces.
        os_unshare(
            libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWNET,
        )?;

        // 3. Map uid/gid inside new user namespace BEFORE setting PR_SET_DUMPABLE=0
        //    (otherwise `/proc/self/uid_map` becomes root-owned and returns EACCES).
        write_proc_file_raw(&plan.setgroups_path, b"deny")?;
        write_proc_file_raw(&plan.uid_map_path, &plan.uid_map_bytes)?;
        write_proc_file_raw(&plan.gid_map_path, &plan.gid_map_bytes)?;

        if plan.disable_core_dumps {
            os_prctl_dumpable_zero()?;
        }

        // 4. Create private O_CLOEXEC sync pipe and fork Child B into the new PID namespace (PID 1).
        let (sync_r, sync_w) = os_pipe2_cloexec()?;
        let child_b = os_fork();
        if child_b < 0 {
            let err = io::Error::last_os_error();
            let _ = os_close(sync_r);
            let _ = os_close(sync_w);
            return Err(err);
        }

        if child_b > 0 {
            // Child A (outer supervisor): close sync_r and ALL other FDs (including stdio and
            // Rust's hidden CLOEXEC exec-error pipe) except `sync_w`, then wait on Child B.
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

        // Child B (PID 1 inside the new PID namespace):
        let _ = os_close(sync_w);
        os_prctl_pdeathsig_sigkill()?;

        // Check `sync_r` for POLLHUP (if Child A died before PR_SET_PDEATHSIG took effect).
        // Never inspect `getppid()` here because `getppid() == 0` for PID 1 in a new PID ns!
        if poll_fd_hup(sync_r)? {
            let _ = os_close(sync_r);
            os_exit_raw(1);
        }
        let _ = os_close(sync_r);

        // 5. Build isolated read-only rootfs via `pivot_root`.
        setup_mount_namespace_pivot_root(plan)?;

        // 6. Final process hardening in Child B prior to `execve("/veil-worker")`.
        if plan.disable_core_dumps {
            os_setrlimit_core_zero()?;
            os_prctl_dumpable_zero()?;
        }
        if plan.no_new_privileges {
            os_prctl_no_new_privs()?;
        }
        if let Some(filters) = &plan.seccomp_filters {
            install_sock_filters_raw(filters).map_err(io::Error::from_raw_os_error)?;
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

        // Mount private staging tmpfs over `/tmp` (hides host `/tmp`), create `/tmp/newroot`,
        // and mount a dedicated tmpfs at `/tmp/newroot` so `pivot_root(".", ".")` has its own mountpoint.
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

        // Read-only recursive bind mount of `/usr`.
        os_mount_raw(
            Some(&plan.host_usr),
            &plan.newroot_usr,
            None,
            libc::MS_BIND | libc::MS_REC,
            None,
        )?;
        os_mount_raw(None, &plan.newroot_usr, None, plan.usr_remount_flags, None)?;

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
                    os_mount_raw(None, target, None, *remount_flags, None)?;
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
            } else {
                touch_empty_file_raw(&ro.target, 0o444)?;
                os_mount_raw(Some(&ro.source), &ro.target, None, libc::MS_BIND, None)?;
            }
            os_mount_raw(None, &ro.target, None, ro.remount_flags, None)?;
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

    fn write_proc_file_raw(path: &CString, data: &[u8]) -> io::Result<()> {
        let fd = os_open_wronly_raw(path)?;
        let res = os_write_all_raw(fd, data);
        let _ = os_close(fd);
        res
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
        let first_u = c_uint::try_from(first_fd).unwrap_or(0);
        // SAFETY: `SYS_close_range(first, u32::MAX, 0)` is an async-signal-safe Linux syscall
        // closing all open file descriptors `>= first_u` in the Child A supervisor process.
        let rc = unsafe { libc::syscall(libc::SYS_close_range, first_u, u32::MAX, 0 as c_uint) };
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
        // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL)` is async-signal-safe with integer arguments.
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_prctl_dumpable_zero() -> io::Result<()> {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0)` is async-signal-safe with integer arguments.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_prctl_no_new_privs() -> io::Result<()> {
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1)` is async-signal-safe with integer arguments.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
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

        let zero_tmpfs = valid.with_mount_tmpfs(Some(0));
        assert!(matches!(
            zero_tmpfs.validate(),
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
}
