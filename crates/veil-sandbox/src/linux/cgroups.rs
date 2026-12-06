//! Linux cgroups v2 resource-limit configuration, capability probing, and RAII
//! delegated subtree management (HLR §5; Phase 3 Story `#59`).
//!
//! Pure-Rust configuration, validation, file rendering, and simulated-directory
//! guard tests compile and run identically on Linux, macOS, and Windows.
//! Live `/sys/fs/cgroup` probing runs on Linux and returns an explicit
//! unavailable capability report on non-Linux hosts.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::SandboxError;
use crate::policy::SandboxPolicy;

/// Default Linux cgroups v2 unified hierarchy mount point.
pub const DEFAULT_CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";

/// Linux `CGROUP2_SUPER_MAGIC` filesystem magic number returned by `statfs(2)`.
#[cfg(target_os = "linux")]
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;

/// Default `cpu.max` period in microseconds (100 ms).
pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;

/// Minimum valid `cpu.max` period in microseconds (1 ms, kernel floor).
pub const MIN_CPU_PERIOD_US: u64 = 1_000;

/// Maximum valid `cpu.max` period in microseconds (1 s, kernel ceiling).
pub const MAX_CPU_PERIOD_US: u64 = 1_000_000;

/// Maximum length of a cgroup child scope directory name.
pub const MAX_CGROUP_SCOPE_NAME_LEN: usize = 128;

const KNOWN_CONTROL_FILES: [&str; 7] = [
    "memory.max",
    "memory.swap.max",
    "cpu.max",
    "pids.max",
    "cgroup.procs",
    "cgroup.kill",
    "cgroup.events",
];

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Controls how [`crate::linux::LinuxNamespaceSandboxExecutor`] handles
/// cgroups v2 delegation availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CgroupEnforcementMode {
    /// Fail closed (`SandboxError::SpawnFailed`) if a delegated writable
    /// cgroups v2 subtree cannot be created and attached for the worker.
    Required,
    /// Attach cgroups v2 limits whenever a delegated writable subtree is
    /// available; otherwise proceed with namespace and `seccomp-bpf` isolation
    /// and reflect cgroup status accurately in capability reports.
    #[default]
    BestEffort,
}

/// Validated cgroups v2 resource ceilings derived from a [`SandboxPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupV2Limits {
    /// Hard memory ceiling written to `memory.max` (`> 0`).
    pub memory_max_bytes: u64,
    /// Optional swap ceiling written to `memory.swap.max` (`Some(0)` when swap is disabled).
    pub memory_swap_max_bytes: Option<u64>,
    /// Optional CPU quota per `cpu_period_us` written to `cpu.max` (`None` => `"max"`).
    pub cpu_quota_us: Option<u64>,
    /// CPU accounting period in microseconds written to `cpu.max`.
    pub cpu_period_us: u64,
    /// Maximum processes/threads written to `pids.max` (`> 0`).
    pub pids_max: u32,
}

impl CgroupV2Limits {
    /// Derives and validates cgroups v2 limits from a hardened [`SandboxPolicy`].
    pub fn from_policy(policy: &SandboxPolicy) -> Result<Self, SandboxError> {
        policy.validate_hardened()?;

        let cpu_quota_us = policy
            .cpu_quota_percent
            .map(|percent| u64::from(percent) * (DEFAULT_CPU_PERIOD_US / 100));

        let limits = Self {
            memory_max_bytes: policy.memory_limit_bytes,
            memory_swap_max_bytes: policy.disable_swap.then_some(0),
            cpu_quota_us,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            pids_max: policy.max_pids,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Validates all cgroups v2 limits against kernel constraints.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.memory_max_bytes == 0 {
            return Err(SandboxError::InvalidPolicy(
                "cgroups v2 memory_max_bytes must be greater than zero".to_owned(),
            ));
        }
        if self.pids_max == 0 {
            return Err(SandboxError::InvalidPolicy(
                "cgroups v2 pids_max must be greater than zero".to_owned(),
            ));
        }
        if self.cpu_period_us < MIN_CPU_PERIOD_US || self.cpu_period_us > MAX_CPU_PERIOD_US {
            return Err(SandboxError::InvalidPolicy(format!(
                "cgroups v2 cpu_period_us must be in {MIN_CPU_PERIOD_US}..={MAX_CPU_PERIOD_US}, got {}",
                self.cpu_period_us
            )));
        }
        if let Some(quota) = self.cpu_quota_us
            && quota == 0
        {
            return Err(SandboxError::InvalidPolicy(
                "cgroups v2 cpu_quota_us must be greater than zero when specified".to_owned(),
            ));
        }
        Ok(())
    }

    /// Renders the exact content written to `memory.max`.
    #[must_use]
    pub fn render_memory_max(&self) -> String {
        self.memory_max_bytes.to_string()
    }

    /// Renders the exact content written to `memory.swap.max` when swap capping is enabled.
    #[must_use]
    pub fn render_memory_swap_max(&self) -> Option<String> {
        self.memory_swap_max_bytes.map(|bytes| bytes.to_string())
    }

    /// Renders the exact content written to `cpu.max` (`"<quota_us> <period_us>"` or `"max <period_us>"`).
    #[must_use]
    pub fn render_cpu_max(&self) -> String {
        match self.cpu_quota_us {
            Some(quota_us) => format!("{quota_us} {}", self.cpu_period_us),
            None => format!("max {}", self.cpu_period_us),
        }
    }

    /// Renders the exact content written to `pids.max`.
    #[must_use]
    pub fn render_pids_max(&self) -> String {
        self.pids_max.to_string()
    }

    /// Returns a copy of these limits adjusted for `LinuxNamespaceSandboxExecutor`'s
    /// double-fork supervisor architecture (`Child A` supervisor + `Child B` PID 1 worker),
    /// adding 1 PID slot via saturating arithmetic so `policy.max_pids == 1` never breaks
    /// `Child A`'s `fork()` of `Child B`.
    #[must_use]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn for_double_fork_supervisor(&self) -> Self {
        let mut adjusted = self.clone();
        adjusted.pids_max = self.pids_max.saturating_add(1);
        adjusted
    }
}

/// Runtime cgroups v2 capability probe result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupV2Capabilities {
    /// `true` if a unified cgroups v2 (`cgroup2fs`) hierarchy is mounted.
    pub unified_v2_mounted: bool,
    /// Child-enforceable controllers advertised by `cgroup.subtree_control` in the target subtree.
    pub available_controllers: Vec<String>,
    /// Current process's unified cgroup relative path parsed from `/proc/self/cgroup`.
    pub current_cgroup_relpath: Option<String>,
    /// `true` if `parent_dir` is backed by `cgroup2fs` and the current user can create and remove child cgroups under it.
    pub delegated_writable: bool,
    /// Resolved parent cgroup directory evaluated by the probe.
    pub parent_dir: Option<PathBuf>,
    /// Human-readable non-secret diagnostic summary.
    pub detail: String,
}

impl CgroupV2Capabilities {
    /// Returns `true` if the given controller name (e.g., `"memory"`, `"cpu"`, `"pids"`)
    /// is listed in `available_controllers`.
    #[must_use]
    pub fn has_controller(&self, controller: &str) -> bool {
        self.available_controllers
            .iter()
            .any(|item| item == controller)
    }

    /// Returns `true` when unified cgroups v2 is mounted and the target subtree is delegated
    /// and writable by the current user.
    #[must_use]
    pub const fn can_enforce_limits(&self) -> bool {
        self.unified_v2_mounted && self.delegated_writable
    }
}

/// Validates a cgroup child scope directory name, strictly rejecting path separators,
/// traversal (`..`), dots, whitespace, and non-ASCII characters.
pub fn validate_cgroup_scope_name(scope_name: &str) -> Result<(), SandboxError> {
    if scope_name.is_empty() || scope_name.len() > MAX_CGROUP_SCOPE_NAME_LEN {
        return Err(SandboxError::InvalidPolicy(format!(
            "cgroup scope name length must be in 1..={MAX_CGROUP_SCOPE_NAME_LEN}, got {}",
            scope_name.len()
        )));
    }
    if !scope_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(SandboxError::InvalidPolicy(
            "cgroup scope name must contain only ASCII alphanumeric, `_`, or `-` characters"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Probes host cgroups v2 unified mount status, available controllers, and subtree delegation.
#[must_use]
pub fn probe_cgroup_v2_capabilities(parent_override: Option<&Path>) -> CgroupV2Capabilities {
    #[cfg(target_os = "linux")]
    {
        probe_cgroup_v2_linux(parent_override)
    }
    #[cfg(not(target_os = "linux"))]
    {
        CgroupV2Capabilities {
            unified_v2_mounted: false,
            available_controllers: Vec::new(),
            current_cgroup_relpath: None,
            delegated_writable: false,
            parent_dir: parent_override.map(Path::to_path_buf),
            detail: "cgroups v2 is only available on Linux".to_owned(),
        }
    }
}

#[cfg(target_os = "linux")]
fn probe_cgroup_v2_linux(parent_override: Option<&Path>) -> CgroupV2Capabilities {
    let root = Path::new(DEFAULT_CGROUP_V2_ROOT);
    let root_is_cgroup2 = is_cgroup2fs_dir(root);
    let unified_v2_mounted = root_is_cgroup2 || parent_override.is_some_and(is_cgroup2fs_dir);

    let current_cgroup_relpath = fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|content| parse_proc_self_cgroup_v2(&content));

    let parent_dir = if let Some(override_dir) = parent_override {
        Some(override_dir.to_path_buf())
    } else if root_is_cgroup2 {
        Some(match current_cgroup_relpath.as_deref() {
            Some("") | None => root.to_path_buf(),
            Some(rel) => root.join(rel),
        })
    } else {
        None
    };

    if !unified_v2_mounted && parent_override.is_none() {
        return CgroupV2Capabilities {
            unified_v2_mounted: false,
            available_controllers: Vec::new(),
            current_cgroup_relpath,
            delegated_writable: false,
            parent_dir,
            detail: format!("unified cgroups v2 hierarchy not found at {DEFAULT_CGROUP_V2_ROOT}"),
        };
    }

    let parent_is_cgroup2 = parent_dir.as_deref().is_some_and(is_cgroup2fs_dir);

    // Read `cgroup.subtree_control` (controllers actually enabled for child scopes).
    // Never fall back to `/sys/fs/cgroup/cgroup.controllers`, especially when `parent_override`
    // is explicitly specified.
    let available_controllers = if parent_is_cgroup2 {
        parent_dir
            .as_deref()
            .and_then(|dir| read_controllers_file(&dir.join("cgroup.subtree_control")))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let (delegated_writable, write_detail) = match parent_dir.as_deref() {
        Some(dir) if !parent_is_cgroup2 => (
            false,
            format!(
                "parent directory `{}` is not backed by cgroup2fs (CGROUP2_SUPER_MAGIC + cgroup.controllers required)",
                dir.display()
            ),
        ),
        Some(dir) => probe_cgroup_dir_writable(dir),
        None => (false, "no cgroup v2 parent directory resolved".to_owned()),
    };

    let detail = if delegated_writable {
        format!(
            "cgroups v2 delegated subtree writable (subtree_control: {})",
            if available_controllers.is_empty() {
                "none".to_owned()
            } else {
                available_controllers.join(",")
            }
        )
    } else {
        format!("cgroups v2 subtree not delegated/writable: {write_detail}")
    };

    CgroupV2Capabilities {
        unified_v2_mounted,
        available_controllers,
        current_cgroup_relpath,
        delegated_writable,
        parent_dir,
        detail,
    }
}

/// Parses the `0::<path>` unified cgroups v2 entry from `/proc/self/cgroup`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_proc_self_cgroup_v2(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim().trim_start_matches('/');
            return Some(trimmed.to_owned());
        }
    }
    None
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn is_cgroup2fs_dir(dir: &Path) -> bool {
    use core::mem::MaybeUninit;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    if !dir.is_dir() || !dir.join("cgroup.controllers").is_file() {
        return false;
    }
    let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat_buf = MaybeUninit::<libc::statfs>::zeroed();
    let path_ptr = c_path.as_ptr();
    let buf_ptr = stat_buf.as_mut_ptr();
    // SAFETY: `path_ptr` is a valid NUL-terminated C string and `buf_ptr` points to
    // writable stack storage for `libc::statfs`.
    if unsafe { libc::statfs(path_ptr, buf_ptr) } != 0 {
        return false;
    }
    // SAFETY: `libc::statfs` returned `0`, so `stat_buf` is fully initialized.
    let fs_info = unsafe { stat_buf.assume_init() };
    u64::try_from(fs_info.f_type).ok() == Some(CGROUP2_SUPER_MAGIC)
}

#[cfg(target_os = "linux")]
fn read_controllers_file(path: &Path) -> Option<Vec<String>> {
    let raw = fs::read_to_string(path).ok()?;
    Some(
        raw.split_whitespace()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
    )
}

#[cfg(target_os = "linux")]
fn probe_cgroup_dir_writable(dir: &Path) -> (bool, String) {
    if !dir.is_dir() {
        return (
            false,
            format!("parent directory `{}` does not exist", dir.display()),
        );
    }
    let seq = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let probe_name = format!("veil-cg-probe-{}-{seq}", std::process::id());
    let probe_path = dir.join(probe_name);
    match fs::create_dir(&probe_path) {
        Ok(()) => {
            let _ = fs::remove_dir(&probe_path);
            (true, "writable".to_owned())
        }
        Err(err) => (false, format!("{err}")),
    }
}

/// RAII handle owning an isolated child cgroups v2 directory.
///
/// Dropping the guard removes the child cgroup directory once attached worker
/// processes have exited.
#[derive(Debug)]
pub struct CgroupV2Guard {
    cgroup_dir: PathBuf,
    limits: CgroupV2Limits,
    attached_pid: Option<u32>,
}

impl CgroupV2Guard {
    /// Creates an isolated child cgroup directory `base_dir/<scope_name>`, writes
    /// `memory.max`, optional `memory.swap.max`, `cpu.max`, and `pids.max`, and
    /// optionally attaches `pid` via `cgroup.procs`.
    ///
    /// Cleans up the child cgroup directory automatically if any write fails.
    pub fn create_and_attach(
        base_dir: &Path,
        scope_name: &str,
        limits: &CgroupV2Limits,
        pid: Option<u32>,
    ) -> Result<Self, SandboxError> {
        limits.validate()?;
        validate_cgroup_scope_name(scope_name)?;

        if !base_dir.is_dir() {
            return Err(SandboxError::SpawnFailed(format!(
                "cgroups v2 parent directory `{}` does not exist or is not a directory",
                base_dir.display()
            )));
        }

        let cgroup_dir = base_dir.join(scope_name);
        fs::create_dir(&cgroup_dir).map_err(|err| {
            SandboxError::SpawnFailed(format!(
                "failed to create cgroup v2 scope `{scope_name}` under `{}`: {err}",
                base_dir.display()
            ))
        })?;

        let write_result = apply_limits_and_pid(&cgroup_dir, limits, pid);
        if let Err(err) = write_result {
            cleanup_cgroup_dir(&cgroup_dir);
            return Err(err);
        }

        Ok(Self {
            cgroup_dir,
            limits: limits.clone(),
            attached_pid: pid,
        })
    }

    /// Returns the filesystem path of the managed child cgroup directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.cgroup_dir
    }

    /// Returns the applied [`CgroupV2Limits`].
    #[must_use]
    pub const fn limits(&self) -> &CgroupV2Limits {
        &self.limits
    }

    /// Returns the most recently attached PID, if any.
    #[must_use]
    pub const fn attached_pid(&self) -> Option<u32> {
        self.attached_pid
    }

    /// Attaches `pid` to this cgroup by writing to `cgroup.procs`.
    pub fn attach_pid(&mut self, pid: u32) -> Result<(), SandboxError> {
        if pid == 0 {
            return Err(SandboxError::InvalidPolicy(
                "cannot attach pid 0 to cgroup v2".to_owned(),
            ));
        }
        write_cgroup_file(&self.cgroup_dir, "cgroup.procs", &pid.to_string())?;
        self.attached_pid = Some(pid);
        Ok(())
    }

    /// Records the PID of a process that attached itself pre-fork by writing `"0"` to
    /// `cgroup.procs` inside `pre_exec`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) const fn record_attached_pid(&mut self, pid: u32) {
        self.attached_pid = Some(pid);
    }

    /// Generates a unique, validated scope name safe for cgroup directory creation.
    #[must_use]
    pub fn unique_scope_name(prefix: &str) -> String {
        let sanitized: String = prefix
            .bytes()
            .filter(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .take(48)
            .map(char::from)
            .collect();
        let stem = if sanitized.is_empty() {
            "worker"
        } else {
            sanitized.as_str()
        };
        let seq = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        format!("veil-{stem}-{}-{seq}", std::process::id())
    }

    /// Terminates all processes in this cgroup and waits until it is drained (up to `timeout`).
    ///
    /// On Linux >= 5.14 cgroups v2, writes `"1"` to `cgroup.kill` to atomically kill every
    /// process and descendant inside the scope. If `cgroup.kill` is unavailable, falls back to
    /// reading `cgroup.procs` and sending `SIGKILL` to every PID (skipping `0` and the current
    /// process PID). Then waits until `cgroup.events` reports `populated 0` (or `cgroup.procs`
    /// is empty) up to `timeout`, re-signaling stragglers in fallback mode.
    ///
    /// Returns `true` when the cgroup is confirmed empty/unpopulated, or `false` if `timeout`
    /// elapsed while processes remained reported.
    #[must_use]
    pub fn kill_all_and_wait(&self, timeout: Duration) -> bool {
        #[cfg(target_os = "linux")]
        let real_cgroup2 = is_cgroup2fs_dir(&self.cgroup_dir);
        #[cfg(not(target_os = "linux"))]
        let real_cgroup2 = false;

        let mut used_cgroup_kill = try_write_existing_cgroup_kill(&self.cgroup_dir);
        if !used_cgroup_kill && real_cgroup2 {
            signal_all_cgroup_procs(&self.cgroup_dir);
        }

        if is_cgroup_drained(&self.cgroup_dir) {
            return true;
        }

        let deadline = Instant::now() + timeout;
        let mut iterations: u32 = 0;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return is_cgroup_drained(&self.cgroup_dir);
            }
            let sleep_for = (deadline - now).min(Duration::from_millis(5));
            thread::sleep(sleep_for);
            iterations = iterations.saturating_add(1);

            if is_cgroup_drained(&self.cgroup_dir) {
                return true;
            }

            if real_cgroup2 {
                if used_cgroup_kill {
                    // Re-trigger `cgroup.kill` periodically in case a process was in flight.
                    if iterations % 4 == 0 {
                        used_cgroup_kill = try_write_existing_cgroup_kill(&self.cgroup_dir);
                    }
                } else {
                    signal_all_cgroup_procs(&self.cgroup_dir);
                }
            }
        }
    }
}

impl Drop for CgroupV2Guard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if is_cgroup2fs_dir(&self.cgroup_dir) {
            let _ = self.kill_all_and_wait(Duration::from_secs(2));
        }
        cleanup_cgroup_dir(&self.cgroup_dir);
    }
}

/// Parses the `populated <0|1>` field from a cgroups v2 `cgroup.events` file.
#[must_use]
pub(crate) fn parse_cgroup_events_populated(content: &str) -> Option<bool> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("populated") {
            return match parts.next() {
                Some("0") => Some(false),
                Some("1") => Some(true),
                _ => None,
            };
        }
    }
    None
}

/// Parses positive PIDs from a cgroups v2 `cgroup.procs` file.
#[must_use]
pub(crate) fn parse_cgroup_procs_pids(content: &str) -> Vec<u32> {
    content
        .split_whitespace()
        .filter_map(|tok| tok.parse::<u32>().ok())
        .filter(|&pid| pid > 0)
        .collect()
}

fn try_write_existing_cgroup_kill(cgroup_dir: &Path) -> bool {
    let kill_path = cgroup_dir.join("cgroup.kill");
    let Ok(mut file) = OpenOptions::new().write(true).open(&kill_path) else {
        return false;
    };
    file.write_all(b"1").is_ok()
}

fn is_cgroup_drained(cgroup_dir: &Path) -> bool {
    if let Ok(events) = fs::read_to_string(cgroup_dir.join("cgroup.events"))
        && let Some(populated) = parse_cgroup_events_populated(&events)
    {
        return !populated;
    }
    if let Ok(procs) = fs::read_to_string(cgroup_dir.join("cgroup.procs")) {
        return parse_cgroup_procs_pids(&procs).is_empty();
    }
    true
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn signal_all_cgroup_procs(cgroup_dir: &Path) {
    let Ok(procs) = fs::read_to_string(cgroup_dir.join("cgroup.procs")) else {
        return;
    };
    let self_pid = std::process::id();
    for pid in parse_cgroup_procs_pids(&procs) {
        if pid == 0 || pid == self_pid {
            continue;
        }
        if let Ok(raw_pid) = libc::pid_t::try_from(pid)
            && raw_pid > 0
        {
            // SAFETY: `libc::kill(raw_pid, SIGKILL)` with `raw_pid > 0` targets a specific
            // worker process inside the sandbox cgroup (never `0`, `-1`, or the current process)
            // and cannot violate memory safety.
            let _ = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn signal_all_cgroup_procs(_cgroup_dir: &Path) {}

fn apply_limits_and_pid(
    cgroup_dir: &Path,
    limits: &CgroupV2Limits,
    pid: Option<u32>,
) -> Result<(), SandboxError> {
    write_cgroup_file(cgroup_dir, "memory.max", &limits.render_memory_max())?;
    if let Some(swap_max) = limits.render_memory_swap_max() {
        write_cgroup_file(cgroup_dir, "memory.swap.max", &swap_max)?;
    }
    write_cgroup_file(cgroup_dir, "cpu.max", &limits.render_cpu_max())?;
    write_cgroup_file(cgroup_dir, "pids.max", &limits.render_pids_max())?;
    if let Some(pid) = pid {
        if pid == 0 {
            return Err(SandboxError::InvalidPolicy(
                "cannot attach pid 0 to cgroup v2".to_owned(),
            ));
        }
        write_cgroup_file(cgroup_dir, "cgroup.procs", &pid.to_string())?;
    }
    Ok(())
}

fn write_cgroup_file(cgroup_dir: &Path, filename: &str, value: &str) -> Result<(), SandboxError> {
    let target = cgroup_dir.join(filename);
    fs::write(&target, value.as_bytes()).map_err(|err| {
        SandboxError::SpawnFailed(format!(
            "failed to write cgroup v2 control `{filename}` in `{}`: {err}",
            cgroup_dir.display()
        ))
    })
}

fn cleanup_cgroup_dir(cgroup_dir: &Path) {
    for attempt in 0..10 {
        match fs::remove_dir(cgroup_dir) {
            Ok(()) => return,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return,
            Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => {
                // Simulated regular-filesystem directory (e.g., unit/integration tests):
                // unlink only the control files created by `CgroupV2Guard` and retry `rmdir`.
                for file in KNOWN_CONTROL_FILES {
                    let _ = fs::remove_file(cgroup_dir.join(file));
                }
                let _ = fs::remove_dir(cgroup_dir);
                return;
            }
            Err(_) => {
                // On real cgroup2fs, `rmdir` can briefly return `EBUSY` while the kernel
                // finishes detaching a just-reaped task; wait briefly and retry.
                if attempt < 9 {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn limits_from_hardened_policy_render_expected_control_files() {
        let policy = SandboxPolicy::hardened_default();
        let limits = CgroupV2Limits::from_policy(&policy).expect("hardened policy is valid");

        assert_eq!(limits.memory_max_bytes, policy.memory_limit_bytes);
        assert_eq!(limits.memory_swap_max_bytes, Some(0));
        assert_eq!(limits.cpu_quota_us, Some(80_000));
        assert_eq!(limits.cpu_period_us, 100_000);
        assert_eq!(limits.pids_max, policy.max_pids);

        assert_eq!(
            limits.render_memory_max(),
            policy.memory_limit_bytes.to_string()
        );
        assert_eq!(limits.render_memory_swap_max().as_deref(), Some("0"));
        assert_eq!(limits.render_cpu_max(), "80000 100000");
        assert_eq!(limits.render_pids_max(), policy.max_pids.to_string());
    }

    #[test]
    fn limits_without_cpu_quota_and_with_swap_enabled_render_max() {
        let mut policy = SandboxPolicy::hardened_default();
        policy.cpu_quota_percent = None;
        policy.disable_swap = false;

        let limits = CgroupV2Limits::from_policy(&policy).expect("valid policy");
        assert_eq!(limits.render_cpu_max(), "max 100000");
        assert_eq!(limits.render_memory_swap_max(), None);
    }

    #[test]
    fn limits_validation_rejects_invalid_values() {
        let valid = CgroupV2Limits::from_policy(&SandboxPolicy::hardened_default()).expect("valid");

        let mut zero_mem = valid.clone();
        zero_mem.memory_max_bytes = 0;
        assert!(matches!(
            zero_mem.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let mut zero_pids = valid.clone();
        zero_pids.pids_max = 0;
        assert!(matches!(
            zero_pids.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let mut bad_period = valid.clone();
        bad_period.cpu_period_us = 100;
        assert!(matches!(
            bad_period.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));

        let mut zero_quota = valid;
        zero_quota.cpu_quota_us = Some(0);
        assert!(matches!(
            zero_quota.validate(),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }

    #[test]
    fn scope_name_validation_rejects_traversal_and_special_chars() {
        assert!(validate_cgroup_scope_name("veil_worker-42").is_ok());
        assert!(validate_cgroup_scope_name("").is_err());
        assert!(validate_cgroup_scope_name("../escape").is_err());
        assert!(validate_cgroup_scope_name("a/b").is_err());
        assert!(validate_cgroup_scope_name("a\\b").is_err());
        assert!(validate_cgroup_scope_name("worker.scope").is_err());
        assert!(validate_cgroup_scope_name("worker 1").is_err());
        assert!(validate_cgroup_scope_name(&"a".repeat(MAX_CGROUP_SCOPE_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn parse_proc_self_cgroup_extracts_unified_v2_path() {
        let sample = "12:memory:/legacy\n0::/user.slice/user-1000.slice/veil.scope\n";
        assert_eq!(
            parse_proc_self_cgroup_v2(sample).as_deref(),
            Some("user.slice/user-1000.slice/veil.scope")
        );
        assert_eq!(parse_proc_self_cgroup_v2("0::/\n").as_deref(), Some(""));
        assert_eq!(parse_proc_self_cgroup_v2("1:name=systemd:/\n"), None);
    }

    #[test]
    fn cgroup_guard_writes_controls_and_cleans_up_on_drop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let limits =
            CgroupV2Limits::from_policy(&SandboxPolicy::hardened_default()).expect("valid");
        let scope_path;
        {
            let guard = CgroupV2Guard::create_and_attach(
                dir.path(),
                "veil-unit-worker_1",
                &limits,
                Some(12345),
            )
            .expect("create guard");
            scope_path = guard.path().to_path_buf();
            assert!(scope_path.is_dir());
            assert_eq!(
                fs::read_to_string(scope_path.join("memory.max")).expect("memory.max"),
                limits.render_memory_max()
            );
            assert_eq!(
                fs::read_to_string(scope_path.join("memory.swap.max")).expect("memory.swap.max"),
                "0"
            );
            assert_eq!(
                fs::read_to_string(scope_path.join("cpu.max")).expect("cpu.max"),
                "80000 100000"
            );
            assert_eq!(
                fs::read_to_string(scope_path.join("pids.max")).expect("pids.max"),
                limits.render_pids_max()
            );
            assert_eq!(
                fs::read_to_string(scope_path.join("cgroup.procs")).expect("cgroup.procs"),
                "12345"
            );
            assert_eq!(guard.attached_pid(), Some(12345));
        }
        assert!(
            !scope_path.exists(),
            "CgroupV2Guard Drop must remove child cgroup directory"
        );
    }

    #[test]
    fn cgroup_guard_rejects_missing_parent_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does-not-exist");
        let limits =
            CgroupV2Limits::from_policy(&SandboxPolicy::hardened_default()).expect("valid");
        let err = CgroupV2Guard::create_and_attach(&missing, "veil-fail", &limits, None)
            .expect_err("missing parent must fail");
        assert!(matches!(err, SandboxError::SpawnFailed(_)));
    }

    #[test]
    fn double_fork_supervisor_accounting_adjusts_pids_max_without_overflow() {
        let mut policy = SandboxPolicy::hardened_default();
        policy.max_pids = 1;
        let limits = CgroupV2Limits::from_policy(&policy).expect("valid");
        let adjusted = limits.for_double_fork_supervisor();
        assert_eq!(adjusted.pids_max, 2);
        assert_eq!(adjusted.memory_max_bytes, limits.memory_max_bytes);
        assert_eq!(adjusted.memory_swap_max_bytes, limits.memory_swap_max_bytes);
        assert_eq!(adjusted.cpu_quota_us, limits.cpu_quota_us);
        assert_eq!(adjusted.cpu_period_us, limits.cpu_period_us);

        let mut max_limits = limits;
        max_limits.pids_max = u32::MAX;
        assert_eq!(max_limits.for_double_fork_supervisor().pids_max, u32::MAX);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_cgroup_v2_rejects_regular_non_cgroup2fs_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Even if fake controller files exist inside a regular tmpfs/ext4 dir,
        // `statfs` `CGROUP2_SUPER_MAGIC` verification must reject it.
        fs::write(dir.path().join("cgroup.controllers"), "memory cpu pids\n").expect("write");
        fs::write(
            dir.path().join("cgroup.subtree_control"),
            "memory cpu pids\n",
        )
        .expect("write");

        let caps = probe_cgroup_v2_capabilities(Some(dir.path()));
        assert!(!caps.delegated_writable);
        assert!(!caps.can_enforce_limits());
        assert_eq!(caps.available_controllers, Vec::<String>::new());
        assert!(caps.detail.contains("cgroup2fs"));
    }

    #[test]
    fn parse_cgroup_events_and_procs_helpers_handle_populated_states() {
        assert_eq!(
            parse_cgroup_events_populated("populated 0\nfrozen 0\n"),
            Some(false)
        );
        assert_eq!(
            parse_cgroup_events_populated("populated 1\nfrozen 0\n"),
            Some(true)
        );
        assert_eq!(parse_cgroup_events_populated("frozen 0\n"), None);
        assert_eq!(parse_cgroup_events_populated("populated maybe\n"), None);

        assert_eq!(
            parse_cgroup_procs_pids("101\n202\n0\n-5\nabc\n"),
            vec![101, 202]
        );
        assert_eq!(parse_cgroup_procs_pids(""), Vec::<u32>::new());
        assert_eq!(parse_cgroup_procs_pids("   \n\t\n"), Vec::<u32>::new());
    }

    #[test]
    fn cgroup_guard_kill_all_and_wait_writes_cgroup_kill_and_respects_events() {
        let dir = tempfile::tempdir().expect("tempdir");
        let limits =
            CgroupV2Limits::from_policy(&SandboxPolicy::hardened_default()).expect("valid");
        let scope_path;
        {
            let guard = CgroupV2Guard::create_and_attach(
                dir.path(),
                "veil-kill-unit-scope",
                &limits,
                Some(42424),
            )
            .expect("create guard");
            scope_path = guard.path().to_path_buf();

            // Pre-create simulated `cgroup.kill` and `cgroup.events` (`populated 0`).
            fs::write(scope_path.join("cgroup.kill"), "").expect("write cgroup.kill");
            fs::write(scope_path.join("cgroup.events"), "populated 0\nfrozen 0\n")
                .expect("write cgroup.events");

            assert!(
                guard.kill_all_and_wait(Duration::from_millis(50)),
                "populated 0 must return drained=true"
            );
            assert_eq!(
                fs::read_to_string(scope_path.join("cgroup.kill")).expect("read cgroup.kill"),
                "1",
                "kill_all_and_wait must write \"1\" to cgroup.kill"
            );

            // When `populated 1` persists past timeout, kill_all_and_wait returns false without hanging.
            fs::write(scope_path.join("cgroup.events"), "populated 1\nfrozen 0\n")
                .expect("write populated 1");
            assert!(
                !guard.kill_all_and_wait(Duration::from_millis(15)),
                "persistent populated 1 must time out cleanly with false"
            );
        }
        assert!(
            !scope_path.exists(),
            "Drop must clean up cgroup.kill, cgroup.events, and directory"
        );
    }
}
