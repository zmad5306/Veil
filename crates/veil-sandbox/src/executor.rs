//! Cross-platform [`SandboxExecutor`] and [`SandboxProcess`] traits, plus
//! [`OsPipeSandboxExecutor`] (real OS child process + anonymous pipe IPC + RAII reaping)
//! and [`MockSandboxExecutor`] (deterministic cross-platform test double).
//!
//! # Deterministic Reaping & Scrubbing Invariant (HLR §5; Phase 3 Story #50)
//! Every spawned worker registers with the caller's [`veil_crypto::PurgeRegistry`] and
//! implements RAII [`Drop`] cleanup:
//! - Explicit [`SandboxProcess::terminate_and_reap`], [`PurgeRegistry::trigger`], or
//!   dropping the process handle deterministically closes IPC channels, terminates and
//!   waits on (`reaps`) the child process (zero zombie processes), and zeroes the
//!   associated [`SharedMemoryRegion`].
//! - On Unix (Linux and macOS), [`OsPipeSandboxExecutor`] sets `RLIMIT_CORE = 0` in
//!   `pre_exec` when `disable_core_dumps` is enabled (persisting across `execve(2)`).
//! - On Linux, [`OsPipeSandboxExecutor`] additionally sets `PR_SET_PDEATHSIG(SIGKILL)`
//!   (with parent-PID race detection) so an unrecoverable parent crash immediately
//!   terminates isolated child workers at the kernel level. Note: Linux delivers
//!   `PR_SET_PDEATHSIG` when the *spawning OS thread* exits, so callers must invoke
//!   `spawn()` from a thread that outlives the worker rather than a short-lived thread-pool thread.

use core::fmt;
use std::io;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use veil_crypto::{PurgeRegistry, SharedSecretHandle};

use crate::error::SandboxError;
use crate::ipc::{
    IpcFrame, MemoryPipeChannel, MemoryPipeConfig, MemoryPipePair, SharedMemoryRegion,
};
use crate::policy::{SandboxPolicy, SandboxSpawnSpec};

/// Default anonymous shared-memory region size allocated per spawned sandbox worker (64 KiB).
pub const DEFAULT_WORKER_SHM_BYTES: usize = 64 * 1024;

/// Target execution platform reported by a [`SandboxExecutor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxPlatform {
    /// Linux host platform.
    Linux,
    /// macOS host platform.
    Macos,
    /// Windows host platform.
    Windows,
    /// Deterministic in-process mock executor for tests.
    Mock,
}

impl SandboxPlatform {
    /// Returns the [`SandboxPlatform`] corresponding to the current compile target.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Self::Mock
        }
    }
}

/// Isolation capabilities enforced by a concrete [`SandboxExecutor`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct SandboxCapabilities {
    /// Network namespace / `AppContainer` network denial / Seatbelt network denial.
    pub network_isolation: bool,
    /// Restricted filesystem root / container / read-only mounts.
    pub filesystem_isolation: bool,
    /// PID namespace / job-object process boundary.
    pub pid_isolation: bool,
    /// Hard memory ceiling enforcement (cgroups v2 / Job Object).
    pub memory_limit: bool,
    /// CPU quota enforcement.
    pub cpu_quota: bool,
    /// Syscall filtering (`seccomp-bpf` / Win32 process mitigation policies).
    pub syscall_filtering: bool,
    /// Hardware-backed enclave key isolation (Windows VBS / Apple Secure Enclave).
    pub hardware_key_isolation: bool,
    /// Anonymous zero-disk OS pipe / socketpair IPC channel.
    pub anonymous_memory_pipe: bool,
}

/// Deterministic exit/reap status of a terminated [`SandboxProcess`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxExitStatus {
    /// Normal process exit code if the worker exited cleanly.
    pub code: Option<i32>,
    /// POSIX signal number if the worker was terminated by a signal.
    pub terminated_by_signal: Option<i32>,
    /// `true` if the parent explicitly killed the worker during termination or drop.
    pub forced_termination: bool,
    /// `true` once `wait()` / equivalent reaping completed with zero zombie process left behind.
    pub reaped: bool,
}

impl SandboxExitStatus {
    fn from_os_status(status: ExitStatus, forced_termination: bool) -> Self {
        #[cfg(unix)]
        let terminated_by_signal = {
            use std::os::unix::process::ExitStatusExt;
            status.signal()
        };
        #[cfg(not(unix))]
        let terminated_by_signal = None;

        Self {
            code: status.code(),
            terminated_by_signal,
            forced_termination,
            reaped: true,
        }
    }
}

/// Cross-platform launcher trait implemented by OS-specific sandbox backends
/// (Windows `AppContainer`/WSB, macOS App Sandbox, Linux namespaces/`seccomp-bpf`)
/// as well as [`OsPipeSandboxExecutor`] and [`MockSandboxExecutor`].
pub trait SandboxExecutor: Send + Sync + fmt::Debug {
    /// Stable human-readable identifier for this executor backend.
    fn name(&self) -> &'static str;

    /// Target OS platform implemented by this executor.
    fn platform(&self) -> SandboxPlatform;

    /// Isolation capabilities provided by this executor on the current host.
    fn capabilities(&self) -> SandboxCapabilities;

    /// Validates `policy` and `spec`, spawns an isolated child process, establishes
    /// a zero-disk framed [`MemoryPipeChannel`], allocates and registers a
    /// [`SharedMemoryRegion`] with `purge_registry`, and returns an RAII-reaped handle.
    fn spawn(
        &self,
        spec: SandboxSpawnSpec,
        policy: &SandboxPolicy,
        purge_registry: &PurgeRegistry,
    ) -> Result<Box<dyn SandboxProcess>, SandboxError>;
}

/// Handle to a running sandboxed worker process with RAII reaping and memory scrubbing.
pub trait SandboxProcess: Send + fmt::Debug {
    /// Returns the OS process ID (or synthetic mock PID) if available.
    fn pid(&self) -> Option<u32>;

    /// Mutable reference to the framed, backpressured zero-disk IPC channel.
    fn channel(&mut self) -> &mut MemoryPipeChannel;

    /// Optional shared-memory segment attached to this worker and registered with [`PurgeRegistry`].
    fn shared_memory(&self) -> Option<&SharedSecretHandle<SharedMemoryRegion>>;

    /// Non-blocking check returning `true` if the worker is still running.
    fn is_alive(&mut self) -> Result<bool, SandboxError>;

    /// Deterministically closes IPC, terminates (if running) and reaps the worker,
    /// and zeroes its shared-memory segment. Idempotent across repeated calls and [`Drop`].
    fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError>;
}

// ---------------------------------------------------------------------------
// Real Cross-Platform OS Anonymous Pipe Executor (`OsPipeSandboxExecutor`)
// ---------------------------------------------------------------------------

/// Cross-platform sandbox process launcher exercising real OS anonymous/private pipes
/// (`stdin`/`stdout`), strict environment clearing (`env_clear` + `env_allowlist`),
/// Unix `RLIMIT_CORE=0` (persisting across `execve(2)`), Linux `PR_SET_PDEATHSIG(SIGKILL)` /
/// `PR_SET_NO_NEW_PRIVS` / `PR_SET_DUMPABLE=0`, Windows Job Object `KILL_ON_JOB_CLOSE` +
/// overlapped `stdin` pipes, anonymous [`SharedMemoryRegion`] allocation, and deterministic
/// RAII reaping.
///
/// # Linux `PR_SET_PDEATHSIG` Thread-Lifetime Warning
/// On Linux, [`OsPipeSandboxExecutor::spawn`] configures `PR_SET_PDEATHSIG(SIGKILL)` in
/// the child's `pre_exec` hook. The Linux kernel delivers `PDEATHSIG` when the **spawning
/// OS thread** terminates — not only when the entire parent process exits. Callers (such as
/// `veil-desktop` or async runtimes) MUST NOT call `spawn()` from ephemeral worker threads
/// (for example `tokio::task::spawn_blocking`) that exit while the isolated worker should
/// remain running.
///
/// Serves both as the Wave 1 cross-platform OS pipe execution engine and as the
/// reusable process/pipe foundation for Wave 2 OS-specific sandbox backends.
#[derive(Debug, Clone)]
pub struct OsPipeSandboxExecutor {
    shared_memory_bytes: usize,
    io_timeout_override: Option<Duration>,
}

impl Default for OsPipeSandboxExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl OsPipeSandboxExecutor {
    /// Creates a new [`OsPipeSandboxExecutor`] with default 64 KiB shared-memory allocation.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            shared_memory_bytes: DEFAULT_WORKER_SHM_BYTES,
            io_timeout_override: None,
        }
    }

    /// Configures the byte size of the anonymous [`SharedMemoryRegion`] created per worker.
    #[must_use]
    pub const fn with_shared_memory_bytes(mut self, bytes: usize) -> Self {
        self.shared_memory_bytes = bytes;
        self
    }

    /// Overrides the IPC channel I/O timeout (useful for deterministic backpressure tests).
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout_override = Some(timeout);
        self
    }
}

impl SandboxExecutor for OsPipeSandboxExecutor {
    fn name(&self) -> &'static str {
        "os-anonymous-pipe"
    }

    fn platform(&self) -> SandboxPlatform {
        SandboxPlatform::current()
    }

    fn capabilities(&self) -> SandboxCapabilities {
        SandboxCapabilities {
            network_isolation: false,
            filesystem_isolation: false,
            pid_isolation: false,
            memory_limit: false,
            cpu_quota: false,
            syscall_filtering: false,
            hardware_key_isolation: false,
            anonymous_memory_pipe: true,
        }
    }

    /// Spawns a real OS child process with hardened environment clearing, framed IPC pipes,
    /// `RLIMIT_CORE=0` on Unix (`disable_core_dumps`), and RAII + [`PurgeRegistry`] reaping.
    ///
    /// # Linux Parent-Thread Exit Semantics
    /// On Linux, `PR_SET_PDEATHSIG(SIGKILL)` fires when the OS thread that invoked `spawn()`
    /// exits, even if other parent threads remain alive. Spawn long-lived workers from a
    /// dedicated persistent thread rather than an ephemeral blocking-pool thread.
    fn spawn(
        &self,
        spec: SandboxSpawnSpec,
        policy: &SandboxPolicy,
        purge_registry: &PurgeRegistry,
    ) -> Result<Box<dyn SandboxProcess>, SandboxError> {
        policy.validate_hardened()?;
        if policy.allowed_inherited_fds < 2 {
            return Err(SandboxError::InvalidPolicy(format!(
                "OsPipeSandboxExecutor requires at least 2 inherited stdio pipe FDs, got {}",
                policy.allowed_inherited_fds
            )));
        }
        spec.validate()?;

        let mut pipe_config = MemoryPipeConfig::from_policy(policy)?;
        if let Some(timeout) = self.io_timeout_override {
            pipe_config.io_timeout = timeout;
            pipe_config.validate()?;
        }

        let shm = SharedMemoryRegion::allocate(self.shared_memory_bytes)?;
        let shared_memory = shm.register_with_purge_registry(purge_registry);

        let spawned = spawn_os_child_and_channel(&spec, policy, pipe_config).inspect_err(|_| {
            shared_memory.with_lock(SharedMemoryRegion::scrub);
        })?;

        let pid = spawned.child.id();
        let child_state = Arc::new(Mutex::new(OsChildState {
            child: Some(spawned.child),
            #[cfg(windows)]
            job_object: spawned.job_object,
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
                let _ = reap_os_child_locked(&mut guard, true);
            }
            // Re-scrub shared memory strictly AFTER `reap_os_child_locked` finishes so a
            // running child cannot dirty shared pages between `Purgeable::purge()` and `kill()`.
            hook_shm.with_lock(SharedMemoryRegion::scrub);
        });

        Ok(Box::new(OsPipeProcess {
            label: spec.label,
            pid,
            channel: spawned.channel,
            shared_memory,
            child_state,
            purge_registry: purge_registry.clone(),
            purge_hook_id: Some(hook_id),
        }))
    }
}

struct SpawnedOsChild {
    child: Child,
    channel: MemoryPipeChannel,
    #[cfg(windows)]
    job_object: Option<windows_job::WindowsKillOnCloseJob>,
}

#[cfg(windows)]
fn spawn_os_child_and_channel(
    spec: &SandboxSpawnSpec,
    policy: &SandboxPolicy,
    pipe_config: MemoryPipeConfig,
) -> Result<SpawnedOsChild, SandboxError> {
    use std::os::windows::io::OwnedHandle;

    let (parent_write_overlapped, child_stdin_inheritable) =
        crate::ipc::create_windows_child_stdin_pipe(pipe_config.max_frame_bytes)?;

    let mut cmd = build_hardened_child_command(spec, policy);
    cmd.stdin(Stdio::from(child_stdin_inheritable));

    let mut child = cmd.spawn().map_err(|err| {
        SandboxError::SpawnFailed(format!("failed to spawn `{}`: {err}", spec.label))
    })?;
    // Drop `cmd` immediately so the parent's duplicate of `child_stdin_inheritable` closes right away.
    drop(cmd);

    let job_object = match windows_job::attach_child_to_kill_on_close_job(&child) {
        Ok(job) => Some(job),
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };

    let Some(stdout) = child.stdout.take() else {
        if let Some(job) = job_object.as_ref() {
            job.terminate();
        }
        let _ = child.kill();
        let _ = child.wait();
        drop(job_object);
        return Err(SandboxError::SpawnFailed(
            "child stdout pipe unavailable".to_owned(),
        ));
    };

    let stdout_handle: OwnedHandle = stdout.into();
    let channel = match MemoryPipeChannel::from_windows_overlapped_child_pipes(
        stdout_handle,
        parent_write_overlapped,
        pipe_config,
    ) {
        Ok(ch) => ch,
        Err(err) => {
            if let Some(job) = job_object.as_ref() {
                job.terminate();
            }
            let _ = child.kill();
            let _ = child.wait();
            drop(job_object);
            return Err(err);
        }
    };

    Ok(SpawnedOsChild {
        child,
        channel,
        job_object,
    })
}

#[cfg(not(windows))]
fn spawn_os_child_and_channel(
    spec: &SandboxSpawnSpec,
    policy: &SandboxPolicy,
    pipe_config: MemoryPipeConfig,
) -> Result<SpawnedOsChild, SandboxError> {
    let mut cmd = build_hardened_child_command(spec, policy);
    cmd.stdin(Stdio::piped());

    let mut child = cmd.spawn().map_err(|err| {
        SandboxError::SpawnFailed(format!("failed to spawn `{}`: {err}", spec.label))
    })?;
    #[cfg(unix)]
    let pid = child.id();

    let Some(stdin) = child.stdin.take() else {
        #[cfg(unix)]
        unix_kill_process_group(pid);
        let _ = child.kill();
        let _ = child.wait();
        return Err(SandboxError::SpawnFailed(
            "child stdin pipe unavailable".to_owned(),
        ));
    };
    let Some(stdout) = child.stdout.take() else {
        #[cfg(unix)]
        unix_kill_process_group(pid);
        let _ = child.kill();
        let _ = child.wait();
        return Err(SandboxError::SpawnFailed(
            "child stdout pipe unavailable".to_owned(),
        ));
    };

    let channel = match MemoryPipeChannel::from_child_stdio(stdin, stdout, pipe_config) {
        Ok(ch) => ch,
        Err(err) => {
            #[cfg(unix)]
            unix_kill_process_group(pid);
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };

    Ok(SpawnedOsChild { child, channel })
}

fn build_hardened_child_command(spec: &SandboxSpawnSpec, policy: &SandboxPolicy) -> Command {
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .env_clear()
        .envs(
            spec.env_allowlist
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str())),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    seed_windows_os_baseline_env(&mut cmd, &spec.env_allowlist);
    if let Some(dir) = &spec.working_dir {
        cmd.current_dir(dir);
    }
    configure_os_child_hardening(&mut cmd, policy);
    cmd
}

/// Computes the minimal non-secret Windows OS baseline variables (`SystemRoot`,
/// `WINDIR`, `SystemDrive`) missing from `allowlist` (matched case-insensitively).
#[cfg(any(windows, test))]
fn windows_os_baseline_env_entries(
    raw_win_dir: Option<&str>,
    allowlist: &[(String, String)],
) -> Vec<(&'static str, String)> {
    let trimmed = raw_win_dir
        .map(|v| v.trim().trim_end_matches(['\\', '/']))
        .filter(|v| !v.is_empty());
    let win_dir = trimmed.unwrap_or(r"C:\Windows");
    let drive_bytes = win_dir.as_bytes();
    let system_drive =
        if drive_bytes.len() >= 2 && drive_bytes[0].is_ascii_alphabetic() && drive_bytes[1] == b':'
        {
            &win_dir[..2]
        } else {
            "C:"
        };

    let mut out = Vec::with_capacity(3);
    for (key, value) in [
        ("SystemRoot", win_dir),
        ("WINDIR", win_dir),
        ("SystemDrive", system_drive),
    ] {
        let already_present = allowlist
            .iter()
            .any(|(existing, _)| existing.eq_ignore_ascii_case(key));
        if !already_present {
            out.push((key, value.to_owned()));
        }
    }
    out
}

/// Seeds only the minimal non-secret Windows OS baseline variables (`SystemRoot`,
/// `WINDIR`, `SystemDrive`) required by Win32 DLL loaders, DirectWrite, and
/// `LibreOfficeKit` after `env_clear()`, preserving any caller-supplied overrides.
#[cfg(windows)]
fn seed_windows_os_baseline_env(cmd: &mut Command, allowlist: &[(String, String)]) {
    let raw_win_dir = std::env::var("SystemRoot").ok();
    for (key, value) in windows_os_baseline_env_entries(raw_win_dir.as_deref(), allowlist) {
        cmd.env(key, value);
    }
}

#[derive(Debug)]
struct OsChildState {
    child: Option<Child>,
    #[cfg(windows)]
    job_object: Option<windows_job::WindowsKillOnCloseJob>,
    pid: u32,
    exit_status: Option<SandboxExitStatus>,
}

/// Running child process managed by [`OsPipeSandboxExecutor`].
///
/// Dropping this handle deterministically closes IPC pipes, kills and reaps the child
/// process (zero zombies), scrubs the attached [`SharedMemoryRegion`], and unregisters
/// its [`PurgeRegistry`] cleanup hook.
pub struct OsPipeProcess {
    label: String,
    pid: u32,
    channel: MemoryPipeChannel,
    shared_memory: SharedSecretHandle<SharedMemoryRegion>,
    child_state: Arc<Mutex<OsChildState>>,
    purge_registry: PurgeRegistry,
    purge_hook_id: Option<u64>,
}

impl fmt::Debug for OsPipeProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsPipeProcess")
            .field("label", &self.label)
            .field("pid", &self.pid)
            .field("channel_closed", &self.channel.is_closed())
            .finish_non_exhaustive()
    }
}

impl SandboxProcess for OsPipeProcess {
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
        #[cfg(unix)]
        let pid = guard.pid;
        if guard.child.is_none() {
            return Ok(false);
        }

        #[cfg(unix)]
        {
            // Peek child exit state with `WNOHANG | WNOWAIT` so the zombie leader
            // PID remains pinned in the kernel process table while we signal its
            // process group, eliminating any post-reap `killpg` PID-reuse window.
            let exited_unreaped = unix_child_exited_without_reaping(pid).map_err(|err| {
                SandboxError::ProcessTerminationFailed(format!(
                    "waitid(WNOWAIT) failed for pid {}: {err}",
                    self.pid
                ))
            })?;
            if !exited_unreaped {
                return Ok(true);
            }
            unix_kill_process_group(pid);
        }

        let Some(child) = guard.child.as_mut() else {
            return Ok(false);
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                guard.exit_status = Some(SandboxExitStatus::from_os_status(status, false));
                guard.child = None;
                #[cfg(windows)]
                if let Some(job) = guard.job_object.as_ref() {
                    job.terminate();
                }
                #[cfg(windows)]
                drop(guard.job_object.take());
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

    fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
        self.channel.close();

        let status = {
            let mut guard = match self.child_state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            reap_os_child_locked(&mut guard, true)
        };

        self.shared_memory.with_lock(SharedMemoryRegion::scrub);

        if let Some(hook_id) = self.purge_hook_id.take() {
            self.purge_registry.unregister_hook(hook_id);
        }

        status
    }
}

impl Drop for OsPipeProcess {
    fn drop(&mut self) {
        let _ = self.terminate_and_reap();
    }
}

fn reap_os_child_locked(
    state: &mut OsChildState,
    force_kill: bool,
) -> Result<SandboxExitStatus, SandboxError> {
    if let Some(existing) = state.exit_status {
        return Ok(existing);
    }
    let Some(mut child) = state.child.take() else {
        #[cfg(windows)]
        drop(state.job_object.take());
        let status = SandboxExitStatus {
            code: None,
            terminated_by_signal: None,
            forced_termination: force_kill,
            reaped: true,
        };
        state.exit_status = Some(status);
        return Ok(status);
    };

    // Check if the child has already exited without introducing a post-reap
    // `killpg` PID-reuse race on Unix: peek with `WNOWAIT`, kill any lingering
    // process-group descendants while the zombie leader PID is still pinned,
    // and only THEN reap the leader with `wait()`.
    #[cfg(unix)]
    if unix_child_exited_without_reaping(state.pid).unwrap_or(false) {
        unix_kill_process_group(state.pid);
        let exited = child.wait().map_err(|err| {
            SandboxError::ProcessTerminationFailed(format!(
                "wait failed for exited pid {}: {err}",
                state.pid
            ))
        })?;
        let status = SandboxExitStatus::from_os_status(exited, false);
        state.exit_status = Some(status);
        return Ok(status);
    }

    #[cfg(not(unix))]
    if let Ok(Some(exited)) = child.try_wait() {
        #[cfg(windows)]
        if let Some(job) = state.job_object.as_ref() {
            job.terminate();
        }
        #[cfg(windows)]
        drop(state.job_object.take());
        let status = SandboxExitStatus::from_os_status(exited, false);
        state.exit_status = Some(status);
        return Ok(status);
    }

    let mut forced = false;
    if force_kill {
        // Signal the entire process group / Windows job BEFORE reaping the
        // child leader PID so the PID cannot be recycled between reap and killpg.
        #[cfg(unix)]
        let tree_signaled = unix_kill_process_group(state.pid);
        #[cfg(windows)]
        let tree_signaled = state
            .job_object
            .as_ref()
            .is_some_and(windows_job::WindowsKillOnCloseJob::terminate);
        #[cfg(not(any(unix, windows)))]
        let tree_signaled = false;
        match child.kill() {
            Ok(()) => {
                forced = true;
            }
            Err(err) => {
                if let Ok(Some(exited)) = child.try_wait() {
                    #[cfg(windows)]
                    drop(state.job_object.take());
                    let status = SandboxExitStatus::from_os_status(exited, tree_signaled);
                    state.exit_status = Some(status);
                    return Ok(status);
                }
                if err.kind() == io::ErrorKind::InvalidInput
                    || err.kind() == io::ErrorKind::PermissionDenied
                {
                    // Child may have exited concurrently between peek and `kill()`
                    // (or was just terminated by `killpg` / `TerminateJobObject` above).
                    // Proceed to `child.wait()` so the exit status is reaped and cached.
                    forced = tree_signaled;
                } else {
                    let _ = child.wait();
                    #[cfg(windows)]
                    drop(state.job_object.take());
                    return Err(SandboxError::ProcessTerminationFailed(format!(
                        "kill failed for pid {}: {err}",
                        state.pid
                    )));
                }
            }
        }
    }
    #[cfg(unix)]
    if !force_kill && unix_wait_child_without_reaping(state.pid).is_ok() {
        unix_kill_process_group(state.pid);
    }

    let waited = child.wait().map_err(|err| {
        #[cfg(windows)]
        drop(state.job_object.take());
        SandboxError::ProcessTerminationFailed(format!("wait failed for pid {}: {err}", state.pid))
    })?;
    #[cfg(windows)]
    drop(state.job_object.take());
    let status = SandboxExitStatus::from_os_status(waited, forced);
    state.exit_status = Some(status);
    Ok(status)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn configure_os_child_hardening(cmd: &mut Command, policy: &SandboxPolicy) {
    use std::os::unix::process::CommandExt;

    #[cfg(target_os = "linux")]
    let parent_pid = os_current_pid();
    #[cfg(target_os = "linux")]
    let no_new_privs = policy.mitigations.no_new_privileges;
    let disable_core_dumps = policy.mitigations.disable_core_dumps;

    // SAFETY: The closure runs in the forked child before `exec` and invokes strictly
    // async-signal-safe syscalls (`setpgid`, `setrlimit`, and on Linux `prctl`, `getppid`,
    // `_exit`) with zero heap allocations or Rust mutexes.
    unsafe {
        cmd.pre_exec(move || {
            unix_enter_new_process_group()?;
            #[cfg(target_os = "linux")]
            linux_child_pre_exec(parent_pid, no_new_privs, disable_core_dumps)?;
            if disable_core_dumps {
                unix_disable_core_dumps_rlimit()?;
            }
            Ok(())
        });
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unix_enter_new_process_group() -> io::Result<()> {
    // SAFETY: `setpgid(0, 0)` is async-signal-safe (POSIX.1-2008) and places the freshly
    // forked child into its own process group (`PGID == child PID`) prior to `exec` so
    // `killpg` can deterministically terminate the entire child+grandchild process tree.
    if unsafe { libc::setpgid(0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unix_child_exited_without_reaping(pid: u32) -> io::Result<bool> {
    if pid <= 1 {
        return Ok(false);
    }
    let id: libc::id_t = pid;
    loop {
        let mut info = core::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        let info_ptr = info.as_mut_ptr();
        // SAFETY: `info_ptr` points to zero-initialized `libc::siginfo_t` storage
        // and `WEXITED | WNOHANG | WNOWAIT` inspects child exit status without
        // reaping the zombie leader PID.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                id,
                info_ptr,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            // SAFETY: `info` was zero-initialized before `waitid` returned success.
            let info = unsafe { info.assume_init() };
            return Ok(info.si_signo != 0);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unix_wait_child_without_reaping(pid: u32) -> io::Result<()> {
    if pid <= 1 {
        return Ok(());
    }
    let id: libc::id_t = pid;
    loop {
        let mut info = core::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        let info_ptr = info.as_mut_ptr();
        // SAFETY: `info_ptr` points to zero-initialized `libc::siginfo_t` storage
        // and `WEXITED | WNOWAIT` waits until child exits while leaving the
        // zombie leader PID pinned for pre-reap `killpg` cleanup.
        let rc = unsafe { libc::waitid(libc::P_PID, id, info_ptr, libc::WEXITED | libc::WNOWAIT) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unix_kill_process_group(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // Guard strictly against `0` (caller's process group), `1` (init), or negative values.
    if raw_pid <= 1 {
        return false;
    }
    // SAFETY: `raw_pid > 1` is the dedicated PGID established via `setpgid(0, 0)` in
    // `pre_exec`, and callers invoke this strictly BEFORE reaping `raw_pid` so the
    // PID/PGID cannot have been recycled; `libc::killpg(raw_pid, SIGKILL)` terminates
    // the child and all descendant processes in that process group.
    unsafe { libc::killpg(raw_pid, libc::SIGKILL) == 0 }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn unix_disable_core_dumps_rlimit() -> io::Result<()> {
    let zero_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let limit_ptr = &raw const zero_limit;
    // SAFETY: `setrlimit(RLIMIT_CORE, &zero_limit)` is async-signal-safe, reads a valid
    // stack-allocated `libc::rlimit`, and persists across `execve(2)` on Linux and macOS.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, limit_ptr) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn os_current_pid() -> libc::pid_t {
    // SAFETY: `getpid()` is always safe and thread-safe.
    unsafe { libc::getpid() }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn linux_child_pre_exec(
    parent_pid: libc::pid_t,
    no_new_privs: bool,
    disable_core_dumps: bool,
) -> io::Result<()> {
    let sigkill = libc::c_ulong::try_from(libc::SIGKILL).unwrap_or(9);
    // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0)` is async-signal-safe and passes all
    // four variadic trailing arguments explicitly as `libc::c_ulong` matching the Linux C ABI.
    if unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            sigkill,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `getppid()` is async-signal-safe and detects if parent already exited before `prctl`.
    let current_ppid = unsafe { libc::getppid() };
    if current_ppid != parent_pid {
        // SAFETY: `_exit(1)` is async-signal-safe and immediately terminates the orphaned child.
        unsafe { libc::_exit(1) };
    }
    if no_new_privs {
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is async-signal-safe and passes all
        // four variadic trailing arguments explicitly as `libc::c_ulong`.
        if unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    if disable_core_dumps {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` is async-signal-safe, passes all four
        // variadic trailing arguments explicitly as `libc::c_ulong`, and protects the
        // fork-to-exec window alongside `setrlimit(RLIMIT_CORE, {0, 0})`.
        if unsafe {
            libc::prctl(
                libc::PR_SET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn configure_os_child_hardening(_cmd: &mut Command, _policy: &SandboxPolicy) {}

#[cfg(windows)]
mod windows_job {
    use core::ffi::c_void;
    use core::mem::{MaybeUninit, size_of};
    use core::ptr;
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::process::Child;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };

    use crate::error::SandboxError;

    /// Owned Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so
    /// child and grandchild processes terminate deterministically on explicit teardown
    /// or if the parent crashes or drops the job.
    #[derive(Debug)]
    pub(super) struct WindowsKillOnCloseJob {
        handle: Option<OwnedHandle>,
    }

    impl WindowsKillOnCloseJob {
        pub(super) fn terminate(&self) -> bool {
            if let Some(handle) = self.handle.as_ref() {
                let job_ptr: HANDLE = handle.as_raw_handle().cast();
                return os_terminate_job_object(job_ptr);
            }
            false
        }
    }

    impl Drop for WindowsKillOnCloseJob {
        fn drop(&mut self) {
            let _ = self.terminate();
            drop(self.handle.take());
        }
    }

    pub(super) fn attach_child_to_kill_on_close_job(
        child: &Child,
    ) -> Result<WindowsKillOnCloseJob, SandboxError> {
        let raw_job = os_create_job_object()?;
        let job_handle = wrap_owned_job_handle(raw_job);
        let mut info = zeroed_extended_limit_info();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let job_ptr: HANDLE = job_handle.as_raw_handle().cast();
        os_set_job_extended_limits(job_ptr, &info)?;

        let child_ptr: HANDLE = child.as_raw_handle().cast();
        os_assign_process_to_job(job_ptr, child_ptr)?;

        Ok(WindowsKillOnCloseJob {
            handle: Some(job_handle),
        })
    }

    #[allow(unsafe_code)]
    fn os_create_job_object() -> Result<HANDLE, SandboxError> {
        // SAFETY: Passing null security attributes and null name creates a private unnamed Job Object.
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            let err = io::Error::last_os_error();
            return Err(SandboxError::SpawnFailed(format!(
                "CreateJobObjectW failed: {err}"
            )));
        }
        Ok(handle)
    }

    #[allow(unsafe_code)]
    fn wrap_owned_job_handle(handle: HANDLE) -> OwnedHandle {
        // SAFETY: `handle` is a freshly created, non-null, exclusively owned Win32 Job Object handle.
        unsafe { OwnedHandle::from_raw_handle(handle.cast()) }
    }

    #[allow(unsafe_code)]
    fn zeroed_extended_limit_info() -> JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        let info = MaybeUninit::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>::zeroed();
        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a C POD struct of integer fields
        // for which an all-zero representation is valid.
        unsafe { info.assume_init() }
    }

    #[allow(unsafe_code)]
    fn os_set_job_extended_limits(
        job: HANDLE,
        info: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    ) -> Result<(), SandboxError> {
        let info_ptr = ptr::from_ref(info).cast::<c_void>();
        let info_len = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
            .map_err(|_| SandboxError::SpawnFailed("job info size overflows u32".to_owned()))?;
        // SAFETY: `job` is a live owned Job Object handle and `info_ptr` points to a valid
        // `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` struct of size `info_len`.
        let ok = unsafe {
            SetInformationJobObject(job, JobObjectExtendedLimitInformation, info_ptr, info_len)
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::SpawnFailed(format!(
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {err}"
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_assign_process_to_job(job: HANDLE, process: HANDLE) -> Result<(), SandboxError> {
        // SAFETY: `job` is a live owned Job Object handle and `process` is a live child handle
        // owned by `std::process::Child`.
        let ok = unsafe { AssignProcessToJobObject(job, process) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            return Err(SandboxError::SpawnFailed(format!(
                "AssignProcessToJobObject failed: {err}"
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn os_terminate_job_object(job: HANDLE) -> bool {
        // SAFETY: `job` is a live owned Win32 Job Object handle; terminating it with exit
        // code `1` deterministically kills the child and all descendant processes in the job.
        unsafe { TerminateJobObject(job, 1) != 0 }
    }
}

// ---------------------------------------------------------------------------
// Deterministic Cross-Platform Test Double (`MockSandboxExecutor`)
// ---------------------------------------------------------------------------

type MockFrameHandler = Arc<dyn Fn(IpcFrame) -> Option<IpcFrame> + Send + Sync>;

static NEXT_MOCK_PID: AtomicU32 = AtomicU32::new(50_000);

/// Deterministic cross-platform [`SandboxExecutor`] test double backed by a real
/// OS anonymous [`MemoryPipePair`] and real [`SharedMemoryRegion`].
pub struct MockSandboxExecutor {
    handler: MockFrameHandler,
    shared_memory_bytes: usize,
    io_timeout_override: Option<Duration>,
    spawn_count: Arc<AtomicUsize>,
    reap_count: Arc<AtomicUsize>,
}

impl fmt::Debug for MockSandboxExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockSandboxExecutor")
            .field("shared_memory_bytes", &self.shared_memory_bytes)
            .field("io_timeout_override", &self.io_timeout_override)
            .field("spawn_count", &self.spawn_count.load(Ordering::Relaxed))
            .field("reap_count", &self.reap_count.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for MockSandboxExecutor {
    fn default() -> Self {
        Self::new_echo()
    }
}

impl MockSandboxExecutor {
    /// Creates a mock executor whose worker thread echoes every incoming [`IpcFrame`].
    #[must_use]
    pub fn new_echo() -> Self {
        Self::with_handler(Some)
    }

    /// Creates a mock executor with a custom frame handler (`None` terminates the worker).
    #[must_use]
    pub fn with_handler<F>(handler: F) -> Self
    where
        F: Fn(IpcFrame) -> Option<IpcFrame> + Send + Sync + 'static,
    {
        Self {
            handler: Arc::new(handler),
            shared_memory_bytes: DEFAULT_WORKER_SHM_BYTES,
            io_timeout_override: None,
            spawn_count: Arc::new(AtomicUsize::new(0)),
            reap_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Configures the byte size of the [`SharedMemoryRegion`] allocated per mock worker.
    #[must_use]
    pub const fn with_shared_memory_bytes(mut self, bytes: usize) -> Self {
        self.shared_memory_bytes = bytes;
        self
    }

    /// Overrides the IPC I/O timeout for mock workers.
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout_override = Some(timeout);
        self
    }

    /// Returns the total number of workers spawned by this mock executor.
    #[must_use]
    pub fn spawn_count(&self) -> usize {
        self.spawn_count.load(Ordering::SeqCst)
    }

    /// Returns the total number of workers deterministically reaped.
    #[must_use]
    pub fn reap_count(&self) -> usize {
        self.reap_count.load(Ordering::SeqCst)
    }
}

impl SandboxExecutor for MockSandboxExecutor {
    fn name(&self) -> &'static str {
        "mock-sandbox-executor"
    }

    fn platform(&self) -> SandboxPlatform {
        SandboxPlatform::Mock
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
        spec.validate()?;

        let mut pipe_config = MemoryPipeConfig::from_policy(policy)?;
        if let Some(timeout) = self.io_timeout_override {
            pipe_config.io_timeout = timeout;
            pipe_config.validate()?;
        }

        let pair = MemoryPipePair::new_os_pair(pipe_config)?;
        let shm = SharedMemoryRegion::allocate(self.shared_memory_bytes)?;
        let shared_memory = shm.register_with_purge_registry(purge_registry);

        let pid = NEXT_MOCK_PID.fetch_add(1, Ordering::Relaxed);
        let alive = Arc::new(AtomicBool::new(true));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let reaped = Arc::new(AtomicBool::new(false));

        let worker_alive = Arc::clone(&alive);
        let worker_stop = Arc::clone(&stop_flag);
        let worker_shm = shared_memory.clone();
        let handler = Arc::clone(&self.handler);
        let child_gate_close = pair.child.backpressure_close_handle();
        let mut child_channel = pair.child;
        let poll_slice = pipe_config.io_timeout.min(Duration::from_millis(25));

        let thread_handle = thread::Builder::new()
            .name(format!("veil-mock-worker-{pid}"))
            .spawn(move || {
                while !worker_stop.load(Ordering::SeqCst) {
                    match child_channel.recv_frame_poll(poll_slice) {
                        Ok(frame) => {
                            if let Some(reply) = (handler)(frame) {
                                if child_channel.send_frame(&reply).is_err() {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                        Err(SandboxError::IpcBackpressureTimeout { .. }) => {
                            // Poll `worker_stop` promptly while idle.
                        }
                        Err(_) => break,
                    }
                }
                child_channel.close();
                worker_shm.with_lock(SharedMemoryRegion::scrub);
                worker_alive.store(false, Ordering::SeqCst);
            })
            .map_err(|err| {
                shared_memory.with_lock(SharedMemoryRegion::scrub);
                SandboxError::SpawnFailed(format!("failed to spawn mock worker thread: {err}"))
            })?;

        self.spawn_count.fetch_add(1, Ordering::SeqCst);

        let hook_stop = Arc::clone(&stop_flag);
        let hook_id = purge_registry.register_hook(move |_reason| {
            hook_stop.store(true, Ordering::SeqCst);
            child_gate_close.close();
        });

        Ok(Box::new(MockSandboxProcess {
            label: spec.label,
            pid,
            channel: pair.parent,
            shared_memory,
            alive,
            stop_flag,
            reaped,
            reap_count: Arc::clone(&self.reap_count),
            exit_status: None,
            worker_thread: Some(thread_handle),
            purge_registry: purge_registry.clone(),
            purge_hook_id: Some(hook_id),
        }))
    }
}

/// Deterministic mock worker handle returned by [`MockSandboxExecutor`].
pub struct MockSandboxProcess {
    label: String,
    pid: u32,
    channel: MemoryPipeChannel,
    shared_memory: SharedSecretHandle<SharedMemoryRegion>,
    alive: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    reaped: Arc<AtomicBool>,
    reap_count: Arc<AtomicUsize>,
    exit_status: Option<SandboxExitStatus>,
    worker_thread: Option<JoinHandle<()>>,
    purge_registry: PurgeRegistry,
    purge_hook_id: Option<u64>,
}

impl fmt::Debug for MockSandboxProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockSandboxProcess")
            .field("label", &self.label)
            .field("pid", &self.pid)
            .field("alive", &self.alive.load(Ordering::SeqCst))
            .field("reaped", &self.reaped.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl SandboxProcess for MockSandboxProcess {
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
        Ok(self.alive.load(Ordering::SeqCst))
    }

    fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
        if let Some(existing) = self.exit_status {
            return Ok(existing);
        }
        let was_alive = self.alive.load(Ordering::SeqCst);
        self.stop_flag.store(true, Ordering::SeqCst);
        self.channel.close();

        if let Some(handle) = self.worker_thread.take() {
            let _ = handle.join();
        }
        self.alive.store(false, Ordering::SeqCst);
        self.shared_memory.with_lock(SharedMemoryRegion::scrub);

        if let Some(hook_id) = self.purge_hook_id.take() {
            self.purge_registry.unregister_hook(hook_id);
        }

        if !self.reaped.swap(true, Ordering::SeqCst) {
            self.reap_count.fetch_add(1, Ordering::SeqCst);
        }

        let status = SandboxExitStatus {
            code: Some(0),
            terminated_by_signal: None,
            forced_termination: was_alive,
            reaped: true,
        };
        self.exit_status = Some(status);
        Ok(status)
    }
}

impl Drop for MockSandboxProcess {
    fn drop(&mut self) {
        let _ = self.terminate_and_reap();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::policy::SandboxPolicy;

    #[allow(unsafe_code)]
    fn pid_is_alive(pid: libc::pid_t) -> bool {
        // SAFETY: `kill(pid, 0)` is a standard POSIX existence probe with no side effects.
        let rc = unsafe { libc::kill(pid, 0) };
        if rc == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    fn wait_until_pid_dead(pid: libc::pid_t, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !pid_is_alive(pid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        !pid_is_alive(pid)
    }

    #[test]
    fn is_alive_signals_process_group_before_reaping_exited_leader()
    -> Result<(), Box<dyn std::error::Error>> {
        let pid_file = std::env::temp_dir().join(format!(
            "veil-executor-grandchild-is-alive-{}-{}.pid",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let script = format!("sleep 30 & echo $! > '{}' ; exit 0", pid_file.display());

        let executor = OsPipeSandboxExecutor::new();
        let policy = SandboxPolicy::default();
        let purge = PurgeRegistry::new();
        let spec =
            SandboxSpawnSpec::new("/bin/sh", "grandchild-is-alive-test").with_args(["-c", &script]);
        let mut proc = executor.spawn(spec, &policy, &purge)?;

        // Wait until the child has written the grandchild PID and exited.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut grandchild_pid: Option<libc::pid_t> = None;
        while Instant::now() < deadline {
            if let Ok(raw) = std::fs::read_to_string(&pid_file)
                && let Ok(parsed) = raw.trim().parse::<libc::pid_t>()
                && parsed > 1
            {
                grandchild_pid = Some(parsed);
            }
            if grandchild_pid.is_some() && !proc.is_alive()? {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let _ = std::fs::remove_file(&pid_file);
        let gc_pid = grandchild_pid.ok_or("grandchild PID was never recorded")?;
        assert!(
            !proc.is_alive()?,
            "child leader should have exited and been reaped by is_alive()"
        );
        assert!(
            wait_until_pid_dead(gc_pid, Duration::from_secs(3)),
            "orphaned grandchild pid {gc_pid} must be terminated before leader reap"
        );

        let exit = proc.terminate_and_reap()?;
        assert!(exit.reaped);
        assert_eq!(exit.code, Some(0));
        assert!(!exit.forced_termination);
        Ok(())
    }

    #[test]
    fn terminate_and_reap_signals_process_group_before_reaping_exited_leader()
    -> Result<(), Box<dyn std::error::Error>> {
        let pid_file = std::env::temp_dir().join(format!(
            "veil-executor-grandchild-reap-{}-{}.pid",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let script = format!("sleep 30 & echo $! > '{}' ; exit 0", pid_file.display());

        let executor = OsPipeSandboxExecutor::new();
        let policy = SandboxPolicy::default();
        let purge = PurgeRegistry::new();
        let spec =
            SandboxSpawnSpec::new("/bin/sh", "grandchild-reap-test").with_args(["-c", &script]);
        let mut proc = executor.spawn(spec, &policy, &purge)?;
        let leader_pid = proc.pid().ok_or("missing leader pid")?;

        // Wait until the child leader is an unreaped zombie (confirmed via WNOWAIT)
        // and the grandchild PID file is populated, WITHOUT calling is_alive().
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut grandchild_pid: Option<libc::pid_t> = None;
        while Instant::now() < deadline {
            if let Ok(raw) = std::fs::read_to_string(&pid_file)
                && let Ok(parsed) = raw.trim().parse::<libc::pid_t>()
                && parsed > 1
            {
                grandchild_pid = Some(parsed);
            }
            if grandchild_pid.is_some()
                && unix_child_exited_without_reaping(leader_pid).unwrap_or(false)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let _ = std::fs::remove_file(&pid_file);
        let gc_pid = grandchild_pid.ok_or("grandchild PID was never recorded")?;
        let exit = proc.terminate_and_reap()?;
        assert!(exit.reaped);
        assert_eq!(exit.code, Some(0));
        assert!(!exit.forced_termination);
        assert!(
            wait_until_pid_dead(gc_pid, Duration::from_secs(3)),
            "orphaned grandchild pid {gc_pid} must be terminated before leader reap"
        );
        Ok(())
    }
}

#[cfg(test)]
mod windows_env_tests {
    use super::windows_os_baseline_env_entries;

    #[test]
    fn windows_baseline_env_seeds_defaults_and_preserves_case_insensitive_overrides() {
        let allowlist = vec![
            ("systemroot".to_owned(), r"E:\CustomWin".to_owned()),
            (
                "VEIL_LOK_PROGRAM_PATH".to_owned(),
                r"C:\LO\program".to_owned(),
            ),
        ];
        let seeded = windows_os_baseline_env_entries(Some(r"D:\Windows\"), &allowlist);
        assert_eq!(
            seeded,
            vec![
                ("WINDIR", r"D:\Windows".to_owned()),
                ("SystemDrive", "D:".to_owned()),
            ]
        );

        let fallback = windows_os_baseline_env_entries(None, &[]);
        assert_eq!(
            fallback,
            vec![
                ("SystemRoot", r"C:\Windows".to_owned()),
                ("WINDIR", r"C:\Windows".to_owned()),
                ("SystemDrive", "C:".to_owned()),
            ]
        );
    }
}
