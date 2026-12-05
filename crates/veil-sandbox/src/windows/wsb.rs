//! Ephemeral Windows Sandbox (`.wsb`) detector, hardened XML manifest builder/validator,
//! lifecycle controller, and fallback-aware [`WindowsSandboxExecutor`] (Phase 3 Story `#53`).
//!
//! # Security Invariants
//! - Every generated or validated `.wsb` manifest MUST disable networking, clipboard
//!   redirection, vGPU, printer redirection, audio input, and video input, enable
//!   `ProtectedClient`, enforce bounded `MemoryInMB`, and mark every mapped folder
//!   strictly `<ReadOnly>true</ReadOnly>`.
//! - Ephemeral `.wsb` manifest files contain zero decrypted document plaintext or keys,
//!   are created exclusively (`create_new(true)`) with CSPRNG suffixes, and are deleted
//!   deterministically on [`SandboxProcess::terminate_and_reap`], [`PurgeRegistry::trigger`],
//!   and [`Drop`].
//! - When Windows Sandbox is unavailable on the host, [`WindowsSandboxExecutor`] strictly
//!   obeys [`SandboxFallbackPolicy`]: `FailClosed` returns an error without spawning, while
//!   `DegradeToAppContainer` delegates cleanly to the configured fallback executor
//!   (defaulting to [`crate::windows::appcontainer::AppContainerSandboxExecutor`]).

use core::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use veil_crypto::{MemoryLockPolicy, PurgeRegistry, SharedSecretHandle, generate_symmetric_key};

use crate::error::SandboxError;
use crate::executor::{
    DEFAULT_WORKER_SHM_BYTES, SandboxCapabilities, SandboxExecutor, SandboxExitStatus,
    SandboxPlatform, SandboxProcess,
};
use crate::ipc::{
    IPC_FLAG_CONTROL, IpcFrame, MemoryPipeChannel, MemoryPipeConfig, MemoryPipePair,
    SharedMemoryRegion,
};
use crate::policy::{SandboxFallbackPolicy, SandboxPolicy, SandboxSpawnSpec};
use crate::windows::appcontainer::AppContainerSandboxExecutor;

/// Default minimum memory floor (in MiB) applied when deriving a `.wsb` configuration
/// from a [`SandboxPolicy`], matching Windows Sandbox's practical VM startup floor.
pub const DEFAULT_MIN_WSB_MEMORY_MB: u32 = 1024;

/// Lowest explicitly configurable `<MemoryInMB>` value accepted by [`WsbConfig`].
pub const MIN_VALID_WSB_MEMORY_MB: u32 = 128;

/// Highest explicitly configurable `<MemoryInMB>` value accepted by [`WsbConfig`].
pub const MAX_VALID_WSB_MEMORY_MB: u32 = 65_536;

/// Runtime detection status of the Windows Sandbox optional feature (`WindowsSandbox.exe`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WsbAvailability {
    /// Windows Sandbox is installed and available at `executable_path`.
    Available {
        /// Verified absolute path to `WindowsSandbox.exe`.
        executable_path: PathBuf,
    },
    /// Windows Sandbox is not available on this host.
    Unavailable {
        /// Human-readable non-secret explanation of why WSB cannot be used.
        reason: String,
    },
}

impl WsbAvailability {
    /// Returns `true` when Windows Sandbox is available on this host.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }
}

/// Runtime probe detecting whether Windows Sandbox is available on the host.
pub trait WsbHostProbe: Send + Sync + fmt::Debug {
    /// Probes the current host for Windows Sandbox availability.
    fn probe(&self) -> WsbAvailability;
}

/// Operating-system probe for `WindowsSandbox.exe`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsWsbHostProbe;

impl OsWsbHostProbe {
    /// Creates a new OS-level Windows Sandbox host probe.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl WsbHostProbe for OsWsbHostProbe {
    fn probe(&self) -> WsbAvailability {
        #[cfg(target_os = "windows")]
        {
            if let Some(override_path) = std::env::var_os("WINDOWS_SANDBOX_EXE") {
                let candidate = PathBuf::from(override_path);
                if candidate.is_absolute() && candidate.is_file() {
                    return WsbAvailability::Available {
                        executable_path: candidate,
                    };
                }
            }

            let system_root = std::env::var_os("SystemRoot")
                .filter(|v| !v.is_empty())
                .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
            let exe_path = system_root.join("System32").join("WindowsSandbox.exe");
            if exe_path.is_file() {
                WsbAvailability::Available {
                    executable_path: exe_path,
                }
            } else {
                WsbAvailability::Unavailable {
                    reason: format!(
                        "Windows Sandbox executable not found at `{}` (enable optional feature `Containers-DisposableClientVM`)",
                        exe_path.display()
                    ),
                }
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            WsbAvailability::Unavailable {
                reason: "Windows Sandbox (.wsb) requires a Windows 10/11 Pro/Enterprise host"
                    .to_owned(),
            }
        }
    }
}

/// Deterministic mock [`WsbHostProbe`] for cross-platform unit and integration tests.
#[derive(Debug, Clone)]
pub struct MockWsbHostProbe {
    availability: WsbAvailability,
}

impl MockWsbHostProbe {
    /// Creates a mock probe reporting Windows Sandbox as available at `executable_path`.
    #[must_use]
    pub fn available(executable_path: impl Into<PathBuf>) -> Self {
        Self {
            availability: WsbAvailability::Available {
                executable_path: executable_path.into(),
            },
        }
    }

    /// Creates a mock probe reporting Windows Sandbox as unavailable with `reason`.
    #[must_use]
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            availability: WsbAvailability::Unavailable {
                reason: reason.into(),
            },
        }
    }
}

impl WsbHostProbe for MockWsbHostProbe {
    fn probe(&self) -> WsbAvailability {
        self.availability.clone()
    }
}

/// Read-only host folder mapped into an ephemeral Windows Sandbox runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsbMappedFolder {
    /// Absolute non-UNC host folder path (must not contain `..` or control characters).
    pub host_folder: PathBuf,
    /// Optional absolute destination path inside the Windows Sandbox guest.
    pub sandbox_folder: Option<String>,
    /// Whether the folder is read-only (MUST be `true` for hardened `.wsb` manifests).
    pub read_only: bool,
}

impl WsbMappedFolder {
    /// Constructs a hardened read-only [`WsbMappedFolder`].
    #[must_use]
    pub fn read_only(host_folder: impl Into<PathBuf>, sandbox_folder: Option<String>) -> Self {
        Self {
            host_folder: host_folder.into(),
            sandbox_folder,
            read_only: true,
        }
    }

    /// Validates that this mapped folder satisfies hardened Windows Sandbox mount invariants.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if !self.read_only {
            return Err(SandboxError::InvalidPolicy(
                "Windows Sandbox mapped folders must be strictly read-only (read_only = true)"
                    .to_owned(),
            ));
        }

        let host_str = self.host_folder.to_str().ok_or_else(|| {
            SandboxError::InvalidPolicy(
                "WSB host_folder must be valid UTF-8 for XML serialization".to_owned(),
            )
        })?;
        validate_safe_host_folder_path(host_str, &self.host_folder)?;

        if let Some(sandbox_dir) = &self.sandbox_folder {
            validate_safe_sandbox_folder_path(sandbox_dir)?;
        }

        Ok(())
    }
}

/// Hardened Windows Sandbox `.wsb` manifest configuration.
///
/// Security toggles (`VGpu`, `Networking`, `AudioInput`, `VideoInput`, `ProtectedClient`,
/// `PrinterRedirection`, `ClipboardRedirection`) are locked to fail-closed values and
/// cannot be weakened through this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsbConfig {
    /// Guest VM RAM cap in MiB (`MIN_VALID_WSB_MEMORY_MB..=MAX_VALID_WSB_MEMORY_MB`).
    pub memory_in_mb: u32,
    /// Strictly read-only host runtime folders mapped into the sandbox.
    pub mapped_folders: Vec<WsbMappedFolder>,
    /// Optional non-secret logon command executed inside the sandbox at startup.
    pub logon_command: Option<String>,
}

impl WsbConfig {
    /// Builds a hardened [`WsbConfig`] from a validated [`SandboxPolicy`], read-only
    /// mapped folders, and optional startup `logon_command`.
    ///
    /// Derives `memory_in_mb` from `policy.memory_limit_bytes` (rounded up to MiB) with a
    /// documented floor of [`DEFAULT_MIN_WSB_MEMORY_MB`] (1024 MiB) and ceiling of
    /// [`MAX_VALID_WSB_MEMORY_MB`] (65536 MiB), and includes any `policy.readonly_mounts`
    /// not already present in `mapped_folders`.
    pub fn from_policy(
        policy: &SandboxPolicy,
        mut mapped_folders: Vec<WsbMappedFolder>,
        logon_command: Option<String>,
    ) -> Result<Self, SandboxError> {
        policy.validate_hardened()?;

        let requested_mb = policy.memory_limit_bytes.div_ceil(1024 * 1024);
        let clamped_mb = requested_mb.clamp(
            u64::from(DEFAULT_MIN_WSB_MEMORY_MB),
            u64::from(MAX_VALID_WSB_MEMORY_MB),
        );
        let memory_in_mb = u32::try_from(clamped_mb).unwrap_or(DEFAULT_MIN_WSB_MEMORY_MB);

        for mount in &policy.readonly_mounts {
            if !mapped_folders.iter().any(|f| f.host_folder == *mount) {
                mapped_folders.push(WsbMappedFolder::read_only(mount.clone(), None));
            }
        }

        let config = Self {
            memory_in_mb,
            mapped_folders,
            logon_command,
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets an explicit `<MemoryInMB>` value within [`MIN_VALID_WSB_MEMORY_MB`]..=[`MAX_VALID_WSB_MEMORY_MB`].
    pub fn with_memory_mb(mut self, memory_in_mb: u32) -> Result<Self, SandboxError> {
        if !(MIN_VALID_WSB_MEMORY_MB..=MAX_VALID_WSB_MEMORY_MB).contains(&memory_in_mb) {
            return Err(SandboxError::InvalidPolicy(format!(
                "WSB MemoryInMB must be in {MIN_VALID_WSB_MEMORY_MB}..={MAX_VALID_WSB_MEMORY_MB}, got {memory_in_mb}"
            )));
        }
        self.memory_in_mb = memory_in_mb;
        Ok(self)
    }

    /// Validates all memory, folder, and command invariants on this configuration.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if !(MIN_VALID_WSB_MEMORY_MB..=MAX_VALID_WSB_MEMORY_MB).contains(&self.memory_in_mb) {
            return Err(SandboxError::InvalidPolicy(format!(
                "WSB MemoryInMB must be in {MIN_VALID_WSB_MEMORY_MB}..={MAX_VALID_WSB_MEMORY_MB}, got {}",
                self.memory_in_mb
            )));
        }
        for folder in &self.mapped_folders {
            folder.validate()?;
        }
        if let Some(cmd) = &self.logon_command {
            if cmd.trim().is_empty() {
                return Err(SandboxError::InvalidSpawnSpec(
                    "WSB logon_command must not be blank when specified".to_owned(),
                ));
            }
            if cmd.chars().any(char::is_control) {
                return Err(SandboxError::InvalidSpawnSpec(
                    "WSB logon_command must not contain control characters".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Renders this hardened configuration to a `.wsb` XML manifest with strict XML escaping
    /// on every text node.
    pub fn to_xml(&self) -> Result<String, SandboxError> {
        self.validate()?;

        let mut xml = String::with_capacity(512);
        xml.push_str("<Configuration>\n");
        xml.push_str("  <VGpu>Disable</VGpu>\n");
        xml.push_str("  <Networking>Disable</Networking>\n");
        xml.push_str("  <AudioInput>Disable</AudioInput>\n");
        xml.push_str("  <VideoInput>Disable</VideoInput>\n");
        xml.push_str("  <ProtectedClient>Enable</ProtectedClient>\n");
        xml.push_str("  <PrinterRedirection>Disable</PrinterRedirection>\n");
        xml.push_str("  <ClipboardRedirection>Disable</ClipboardRedirection>\n");
        let _ = fmt::Write::write_fmt(
            &mut xml,
            format_args!("  <MemoryInMB>{}</MemoryInMB>\n", self.memory_in_mb),
        );

        if !self.mapped_folders.is_empty() {
            xml.push_str("  <MappedFolders>\n");
            for folder in &self.mapped_folders {
                let host_str = folder.host_folder.to_str().ok_or_else(|| {
                    SandboxError::InvalidPolicy("WSB host_folder must be valid UTF-8".to_owned())
                })?;
                let escaped_host = escape_xml_text(host_str)?;
                xml.push_str("    <MappedFolder>\n");
                let _ = fmt::Write::write_fmt(
                    &mut xml,
                    format_args!("      <HostFolder>{escaped_host}</HostFolder>\n"),
                );
                if let Some(sandbox_dir) = &folder.sandbox_folder {
                    let escaped_sandbox = escape_xml_text(sandbox_dir)?;
                    let _ = fmt::Write::write_fmt(
                        &mut xml,
                        format_args!("      <SandboxFolder>{escaped_sandbox}</SandboxFolder>\n"),
                    );
                }
                xml.push_str("      <ReadOnly>true</ReadOnly>\n");
                xml.push_str("    </MappedFolder>\n");
            }
            xml.push_str("  </MappedFolders>\n");
        }

        if let Some(cmd) = &self.logon_command {
            let escaped_cmd = escape_xml_text(cmd)?;
            xml.push_str("  <LogonCommand>\n");
            let _ = fmt::Write::write_fmt(
                &mut xml,
                format_args!("    <Command>{escaped_cmd}</Command>\n"),
            );
            xml.push_str("  </LogonCommand>\n");
        }

        xml.push_str("</Configuration>\n");
        Ok(xml)
    }
}

/// Validates an arbitrary `.wsb` XML manifest against Veil's fail-closed hardening contract.
///
/// Rejects manifests that omit or weaken `VGpu`, `Networking`, `AudioInput`, `VideoInput`,
/// `ProtectedClient`, `PrinterRedirection`, or `ClipboardRedirection`, specify out-of-range
/// `MemoryInMB`, duplicate security tags, or mount any `<MappedFolder>` without explicit
/// `<ReadOnly>true</ReadOnly>`.
pub fn validate_hardened_wsb_xml(xml: &str) -> Result<(), SandboxError> {
    let trimmed = xml.trim();
    if trimmed.is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "WSB manifest XML must not be empty".to_owned(),
        ));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(SandboxError::InvalidPolicy(
            "WSB manifest XML contains disallowed control characters".to_owned(),
        ));
    }
    if !trimmed.starts_with("<Configuration>") || !trimmed.ends_with("</Configuration>") {
        return Err(SandboxError::InvalidPolicy(
            "WSB manifest XML must be rooted at <Configuration>...</Configuration>".to_owned(),
        ));
    }

    let required_toggles = [
        ("VGpu", "Disable"),
        ("Networking", "Disable"),
        ("AudioInput", "Disable"),
        ("VideoInput", "Disable"),
        ("ProtectedClient", "Enable"),
        ("PrinterRedirection", "Disable"),
        ("ClipboardRedirection", "Disable"),
    ];

    for (tag, expected_value) in required_toggles {
        let values = extract_xml_tag_values(trimmed, tag)?;
        if values.len() != 1 {
            return Err(SandboxError::InvalidPolicy(format!(
                "WSB manifest must contain exactly one <{tag}> element, found {}",
                values.len()
            )));
        }
        if values[0].trim() != expected_value {
            return Err(SandboxError::InvalidPolicy(format!(
                "WSB manifest <{tag}> must be `{expected_value}`, found `{}`",
                values[0].trim()
            )));
        }
    }

    let memory_values = extract_xml_tag_values(trimmed, "MemoryInMB")?;
    if memory_values.len() != 1 {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB manifest must contain exactly one <MemoryInMB> element, found {}",
            memory_values.len()
        )));
    }
    let parsed_mem: u32 = memory_values[0].trim().parse().map_err(|_| {
        SandboxError::InvalidPolicy(format!(
            "WSB manifest <MemoryInMB> must be a valid integer, found `{}`",
            memory_values[0].trim()
        ))
    })?;
    if !(MIN_VALID_WSB_MEMORY_MB..=MAX_VALID_WSB_MEMORY_MB).contains(&parsed_mem) {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB manifest <MemoryInMB> out of bounds ({MIN_VALID_WSB_MEMORY_MB}..={MAX_VALID_WSB_MEMORY_MB}): {parsed_mem}"
        )));
    }

    let mapped_blocks = extract_xml_tag_values(trimmed, "MappedFolder")?;
    for block in mapped_blocks {
        let ro_values = extract_xml_tag_values(block, "ReadOnly")?;
        if ro_values.len() != 1 || ro_values[0].trim() != "true" {
            return Err(SandboxError::InvalidPolicy(
                "every WSB <MappedFolder> must explicitly declare <ReadOnly>true</ReadOnly>"
                    .to_owned(),
            ));
        }
        let host_values = extract_xml_tag_values(block, "HostFolder")?;
        if host_values.len() != 1 || host_values[0].trim().is_empty() {
            return Err(SandboxError::InvalidPolicy(
                "every WSB <MappedFolder> must declare a non-empty <HostFolder>".to_owned(),
            ));
        }
    }

    Ok(())
}

fn extract_xml_tag_values<'a>(xml: &'a str, tag: &str) -> Result<Vec<&'a str>, SandboxError> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut results = Vec::new();
    let mut rest = xml;

    while let Some(start_idx) = rest.find(&open) {
        let after_open = &rest[start_idx + open.len()..];
        let Some(end_idx) = after_open.find(&close) else {
            return Err(SandboxError::InvalidPolicy(format!(
                "unclosed <{tag}> element in WSB manifest"
            )));
        };
        results.push(&after_open[..end_idx]);
        rest = &after_open[end_idx + close.len()..];
    }

    Ok(results)
}

fn escape_xml_text(input: &str) -> Result<String, SandboxError> {
    if input.chars().any(char::is_control) {
        return Err(SandboxError::InvalidPolicy(
            "WSB XML text values must not contain control characters".to_owned(),
        ));
    }

    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            other => escaped.push(other),
        }
    }
    Ok(escaped)
}

fn is_windows_drive_absolute(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn has_parent_dir_segment(raw: &str, path: &Path) -> bool {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return true;
    }
    raw.split(['\\', '/']).any(|segment| segment == "..")
}

fn validate_safe_host_folder_path(raw: &str, path: &Path) -> Result<(), SandboxError> {
    if raw.trim().is_empty() || raw.chars().any(char::is_control) {
        return Err(SandboxError::InvalidPolicy(
            "WSB host_folder must be non-empty and free of control characters".to_owned(),
        ));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(SandboxError::InvalidPolicy(
            "WSB host_folder must not be a UNC network path".to_owned(),
        ));
    }
    if !path.is_absolute() && !is_windows_drive_absolute(raw) {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB host_folder must be an absolute local path, got `{raw}`"
        )));
    }
    if has_parent_dir_segment(raw, path) {
        return Err(SandboxError::InvalidPolicy(
            "WSB host_folder must not contain parent directory traversal (`..`)".to_owned(),
        ));
    }
    Ok(())
}

fn validate_safe_sandbox_folder_path(raw: &str) -> Result<(), SandboxError> {
    if raw.trim().is_empty() || raw.chars().any(char::is_control) {
        return Err(SandboxError::InvalidPolicy(
            "WSB sandbox_folder must be non-empty and free of control characters".to_owned(),
        ));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(SandboxError::InvalidPolicy(
            "WSB sandbox_folder must not be a UNC network path".to_owned(),
        ));
    }
    if !is_windows_drive_absolute(raw) {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB sandbox_folder must be an absolute Windows guest path (e.g. `C:\\Users\\WDAGUtilityAccount\\Desktop\\...`), got `{raw}`"
        )));
    }
    if has_parent_dir_segment(raw, Path::new(raw)) {
        return Err(SandboxError::InvalidPolicy(
            "WSB sandbox_folder must not contain parent directory traversal (`..`)".to_owned(),
        ));
    }
    Ok(())
}

/// Parameters passed to a [`WsbLauncher`] when launching an ephemeral Windows Sandbox instance.
#[derive(Debug, Clone)]
pub struct WsbLaunchRequest {
    /// Verified path to `WindowsSandbox.exe`.
    pub executable_path: PathBuf,
    /// Path to the newly created ephemeral `.wsb` manifest file on disk.
    pub manifest_path: PathBuf,
    /// Hardened `.wsb` XML manifest content already written to `manifest_path`.
    pub manifest_xml: String,
    /// Non-secret worker label for tracing.
    pub label: String,
    /// Validated IPC framing and backpressure configuration.
    pub pipe_config: MemoryPipeConfig,
}

/// Lifecycle handle to a launched Windows Sandbox instance controlled by [`WsbSandboxProcess`].
pub trait WsbInstanceController: Send + fmt::Debug {
    /// Returns the OS process ID (or synthetic mock PID) if available.
    fn pid(&self) -> Option<u32>;

    /// Non-blocking liveness probe returning `true` while the instance is running.
    fn is_alive(&mut self) -> Result<bool, SandboxError>;

    /// Deterministically terminates and reaps the sandbox instance.
    fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError>;
}

/// Returned by [`WsbLauncher::launch`]: couples the instance lifecycle controller with
/// the framed [`MemoryPipeChannel`] control/teardown pipe.
#[derive(Debug)]
pub struct WsbLaunchedInstance {
    /// Instance lifecycle and teardown controller.
    pub controller: Box<dyn WsbInstanceController>,
    /// Framed, backpressured zero-disk control/document IPC channel.
    pub channel: MemoryPipeChannel,
}

/// Strategy trait for launching and tearing down ephemeral Windows Sandbox instances.
pub trait WsbLauncher: Send + Sync + fmt::Debug {
    /// Launches an ephemeral Windows Sandbox instance from `request`.
    fn launch(&self, request: WsbLaunchRequest) -> Result<WsbLaunchedInstance, SandboxError>;
}

/// Operating-system launcher invoking `WindowsSandbox.exe <ephemeral.wsb>` on Windows.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsWsbLauncher;

impl OsWsbLauncher {
    /// Creates a new OS-level Windows Sandbox launcher.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(target_os = "windows")]
mod os_wsb_launcher_impl {
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};

    use crate::error::SandboxError;
    use crate::executor::SandboxExitStatus;
    use crate::ipc::MemoryPipePair;

    use super::{WsbInstanceController, WsbLaunchRequest, WsbLaunchedInstance};

    const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;

    #[derive(Debug)]
    struct OsWsbController {
        child: Option<Child>,
        pid: u32,
        exit_status: Option<SandboxExitStatus>,
    }

    impl WsbInstanceController for OsWsbController {
        fn pid(&self) -> Option<u32> {
            Some(self.pid)
        }

        fn is_alive(&mut self) -> Result<bool, SandboxError> {
            if self.exit_status.is_some() {
                return Ok(false);
            }
            let Some(child) = self.child.as_mut() else {
                return Ok(false);
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.exit_status = Some(SandboxExitStatus {
                        code: status.code(),
                        terminated_by_signal: None,
                        forced_termination: false,
                        reaped: true,
                    });
                    self.child = None;
                    Ok(false)
                }
                Ok(None) => Ok(true),
                Err(err) => Err(SandboxError::ProcessTerminationFailed(format!(
                    "WindowsSandbox.exe try_wait failed for pid {}: {err}",
                    self.pid
                ))),
            }
        }

        fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
            if let Some(existing) = self.exit_status {
                return Ok(existing);
            }
            let Some(mut child) = self.child.take() else {
                let status = SandboxExitStatus {
                    code: None,
                    terminated_by_signal: None,
                    forced_termination: true,
                    reaped: true,
                };
                self.exit_status = Some(status);
                return Ok(status);
            };

            let mut forced = false;
            if child.try_wait().ok().flatten().is_none() && child.kill().is_ok() {
                forced = true;
            }
            let waited = child.wait().map_err(|err| {
                SandboxError::ProcessTerminationFailed(format!(
                    "WindowsSandbox.exe wait failed for pid {}: {err}",
                    self.pid
                ))
            })?;
            let status = SandboxExitStatus {
                code: waited.code(),
                terminated_by_signal: None,
                forced_termination: forced,
                reaped: true,
            };
            self.exit_status = Some(status);
            Ok(status)
        }
    }

    pub(super) fn launch_os_wsb(
        request: WsbLaunchRequest,
    ) -> Result<WsbLaunchedInstance, SandboxError> {
        let pair = MemoryPipePair::new_os_pair(request.pipe_config)?;
        let parent_channel = pair.parent;

        let mut cmd = Command::new(&request.executable_path);
        cmd.arg(&request.manifest_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW_FLAG);

        let child = cmd.spawn().map_err(|err| {
            SandboxError::SpawnFailed(format!(
                "failed to launch Windows Sandbox `{}` for `{}`: {err}",
                request.executable_path.display(),
                request.label
            ))
        })?;
        let pid = child.id();

        Ok(WsbLaunchedInstance {
            controller: Box::new(OsWsbController {
                child: Some(child),
                pid,
                exit_status: None,
            }),
            channel: parent_channel,
        })
    }
}

impl WsbLauncher for OsWsbLauncher {
    fn launch(&self, request: WsbLaunchRequest) -> Result<WsbLaunchedInstance, SandboxError> {
        #[cfg(target_os = "windows")]
        {
            os_wsb_launcher_impl::launch_os_wsb(request)
        }

        #[cfg(not(target_os = "windows"))]
        {
            let _ = request;
            Err(SandboxError::UnsupportedPlatform(
                "Windows Sandbox (.wsb) execution requires target_os = \"windows\"".to_owned(),
            ))
        }
    }
}

/// Recorded launch audit entry captured by [`MockWsbLauncher`] during tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedWsbLaunch {
    /// Executable path passed in the launch request.
    pub executable_path: PathBuf,
    /// Ephemeral `.wsb` manifest path created on disk prior to launch.
    pub manifest_path: PathBuf,
    /// Verified `.wsb` manifest XML content.
    pub manifest_xml: String,
    /// Whether `manifest_path` existed on disk at launch time.
    pub manifest_existed_at_launch: bool,
}

static MOCK_WSB_PID: AtomicU32 = AtomicU32::new(70_000);

/// Deterministic cross-platform [`WsbLauncher`] backed by a real OS [`MemoryPipePair`]
/// control/echo loop for testing `.wsb` launch, framed IPC, and ephemeral manifest cleanup.
#[derive(Debug, Default)]
pub struct MockWsbLauncher {
    launches: Mutex<Vec<RecordedWsbLaunch>>,
    active_instances: Arc<AtomicUsize>,
}

impl MockWsbLauncher {
    /// Creates a new [`MockWsbLauncher`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of all recorded launch requests.
    #[must_use]
    pub fn recorded_launches(&self) -> Vec<RecordedWsbLaunch> {
        match self.launches.lock() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Returns the number of currently active (not yet reaped) mock WSB instances.
    #[must_use]
    pub fn active_instances(&self) -> usize {
        self.active_instances.load(Ordering::SeqCst)
    }
}

#[derive(Debug)]
struct MockWsbController {
    pid: u32,
    running: Arc<AtomicBool>,
    active_instances: Arc<AtomicUsize>,
    worker_thread: Option<JoinHandle<()>>,
    exit_status: Option<SandboxExitStatus>,
}

impl WsbInstanceController for MockWsbController {
    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn is_alive(&mut self) -> Result<bool, SandboxError> {
        Ok(self.exit_status.is_none() && self.running.load(Ordering::SeqCst))
    }

    fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
        if let Some(existing) = self.exit_status {
            return Ok(existing);
        }
        let was_running = self.running.swap(false, Ordering::SeqCst);
        if let Some(handle) = self.worker_thread.take() {
            let _ = handle.join();
        }
        self.active_instances.fetch_sub(1, Ordering::SeqCst);
        let status = SandboxExitStatus {
            code: Some(0),
            terminated_by_signal: None,
            forced_termination: was_running,
            reaped: true,
        };
        self.exit_status = Some(status);
        Ok(status)
    }
}

impl WsbLauncher for MockWsbLauncher {
    fn launch(&self, request: WsbLaunchRequest) -> Result<WsbLaunchedInstance, SandboxError> {
        validate_hardened_wsb_xml(&request.manifest_xml)?;
        let manifest_existed = request.manifest_path.is_file();

        {
            let mut guard = match self.launches.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.push(RecordedWsbLaunch {
                executable_path: request.executable_path,
                manifest_path: request.manifest_path,
                manifest_xml: request.manifest_xml,
                manifest_existed_at_launch: manifest_existed,
            });
        }

        let pair = MemoryPipePair::new_os_pair(request.pipe_config)?;
        let MemoryPipePair {
            parent: parent_channel,
            child: mut peer_channel,
        } = pair;

        let running = Arc::new(AtomicBool::new(true));
        let thread_running = Arc::clone(&running);
        let active_instances = Arc::clone(&self.active_instances);
        active_instances.fetch_add(1, Ordering::SeqCst);

        let worker_thread = thread::Builder::new()
            .name("veil-mock-wsb-ctl".to_owned())
            .spawn(move || {
                while thread_running.load(Ordering::SeqCst) {
                    match peer_channel.recv_frame() {
                        Ok(frame) => {
                            if (frame.flags() & IPC_FLAG_CONTROL) != 0
                                && frame.payload() == b"TEARDOWN"
                            {
                                let _ = peer_channel
                                    .send_frame(&IpcFrame::control(b"ACK_TEARDOWN".to_vec()));
                                break;
                            }
                            let reply = IpcFrame::new(frame.flags(), frame.payload().to_vec());
                            if peer_channel.send_frame(&reply).is_err() {
                                break;
                            }
                        }
                        Err(SandboxError::IpcBackpressureTimeout { .. }) => {}
                        Err(_) => break,
                    }
                }
                peer_channel.close();
                thread_running.store(false, Ordering::SeqCst);
            })
            .map_err(|err| {
                active_instances.fetch_sub(1, Ordering::SeqCst);
                SandboxError::SpawnFailed(format!("failed to spawn mock WSB worker: {err}"))
            })?;

        let pid = MOCK_WSB_PID.fetch_add(1, Ordering::Relaxed);
        Ok(WsbLaunchedInstance {
            controller: Box::new(MockWsbController {
                pid,
                running,
                active_instances,
                worker_thread: Some(worker_thread),
                exit_status: None,
            }),
            channel: parent_channel,
        })
    }
}

/// Ephemeral Windows Sandbox executor implementing [`SandboxExecutor`] with configurable
/// host probe, launcher, read-only runtime mounts, and enterprise fallback routing.
pub struct WindowsSandboxExecutor {
    probe: Arc<dyn WsbHostProbe>,
    launcher: Arc<dyn WsbLauncher>,
    fallback_executor: Arc<dyn SandboxExecutor>,
    mapped_folders: Vec<WsbMappedFolder>,
    logon_command: Option<String>,
    manifest_dir_override: Option<PathBuf>,
    shared_memory_bytes: usize,
    io_timeout_override: Option<Duration>,
    fallback_invocations: AtomicUsize,
    wsb_launches: AtomicUsize,
}

impl fmt::Debug for WindowsSandboxExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsSandboxExecutor")
            .field("probe", &self.probe)
            .field("launcher", &self.launcher)
            .field("fallback_executor", &self.fallback_executor.name())
            .field("mapped_folders_count", &self.mapped_folders.len())
            .field("has_logon_command", &self.logon_command.is_some())
            .field("manifest_dir_override", &self.manifest_dir_override)
            .field("shared_memory_bytes", &self.shared_memory_bytes)
            .field("io_timeout_override", &self.io_timeout_override)
            .field(
                "fallback_invocations",
                &self.fallback_invocations.load(Ordering::Relaxed),
            )
            .field("wsb_launches", &self.wsb_launches.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for WindowsSandboxExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsSandboxExecutor {
    /// Creates a production [`WindowsSandboxExecutor`] using [`OsWsbHostProbe`],
    /// [`OsWsbLauncher`], and [`AppContainerSandboxExecutor`] as the enterprise fallback.
    #[must_use]
    pub fn new() -> Self {
        Self {
            probe: Arc::new(OsWsbHostProbe::new()),
            launcher: Arc::new(OsWsbLauncher::new()),
            fallback_executor: Arc::new(AppContainerSandboxExecutor::new()),
            mapped_folders: Vec::new(),
            logon_command: None,
            manifest_dir_override: None,
            shared_memory_bytes: DEFAULT_WORKER_SHM_BYTES,
            io_timeout_override: None,
            fallback_invocations: AtomicUsize::new(0),
            wsb_launches: AtomicUsize::new(0),
        }
    }

    /// Injects a custom [`WsbHostProbe`].
    #[must_use]
    pub fn with_probe(mut self, probe: Arc<dyn WsbHostProbe>) -> Self {
        self.probe = probe;
        self
    }

    /// Injects a custom [`WsbLauncher`].
    #[must_use]
    pub fn with_launcher(mut self, launcher: Arc<dyn WsbLauncher>) -> Self {
        self.launcher = launcher;
        self
    }

    /// Injects a custom fallback [`SandboxExecutor`] used when `policy.fallback` is
    /// [`SandboxFallbackPolicy::DegradeToAppContainer`] and WSB is unavailable.
    #[must_use]
    pub fn with_fallback_executor(mut self, fallback: Arc<dyn SandboxExecutor>) -> Self {
        self.fallback_executor = fallback;
        self
    }

    /// Adds strictly read-only runtime folders mapped into the ephemeral `.wsb` manifest.
    #[must_use]
    pub fn with_mapped_folders(mut self, folders: Vec<WsbMappedFolder>) -> Self {
        self.mapped_folders = folders;
        self
    }

    /// Configures an optional non-secret `<LogonCommand>` executed inside the sandbox.
    #[must_use]
    pub fn with_logon_command(mut self, command: impl Into<String>) -> Self {
        self.logon_command = Some(command.into());
        self
    }

    /// Overrides the directory where ephemeral `.wsb` manifest files are written.
    #[must_use]
    pub fn with_manifest_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.manifest_dir_override = Some(dir.into());
        self
    }

    /// Configures the byte size of the attached [`SharedMemoryRegion`].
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

    /// Probes current Windows Sandbox host availability.
    #[must_use]
    pub fn probe_availability(&self) -> WsbAvailability {
        self.probe.probe()
    }

    /// Number of times this executor degraded to `fallback_executor` under
    /// [`SandboxFallbackPolicy::DegradeToAppContainer`].
    #[must_use]
    pub fn fallback_invocations(&self) -> usize {
        self.fallback_invocations.load(Ordering::SeqCst)
    }

    /// Number of ephemeral Windows Sandbox launches performed by this executor.
    #[must_use]
    pub fn wsb_launches(&self) -> usize {
        self.wsb_launches.load(Ordering::SeqCst)
    }
}

impl SandboxExecutor for WindowsSandboxExecutor {
    fn name(&self) -> &'static str {
        "windows-sandbox-wsb"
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
            cpu_quota: false,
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

        let availability = self.probe.probe();
        let executable_path = match availability {
            WsbAvailability::Available { executable_path } => executable_path,
            WsbAvailability::Unavailable { reason } => match policy.fallback {
                SandboxFallbackPolicy::FailClosed => {
                    return Err(SandboxError::SpawnFailed(format!(
                        "Windows Sandbox unavailable and enterprise fallback policy is fail_closed: {reason}"
                    )));
                }
                SandboxFallbackPolicy::DegradeToAppContainer => {
                    self.fallback_invocations.fetch_add(1, Ordering::SeqCst);
                    return self.fallback_executor.spawn(spec, policy, purge_registry);
                }
            },
        };

        let mut pipe_config = MemoryPipeConfig::from_policy(policy)?;
        if let Some(timeout) = self.io_timeout_override {
            pipe_config.io_timeout = timeout;
            pipe_config.validate()?;
        }

        let wsb_config = WsbConfig::from_policy(
            policy,
            self.mapped_folders.clone(),
            self.logon_command.clone(),
        )?;
        let manifest_xml = wsb_config.to_xml()?;
        validate_hardened_wsb_xml(&manifest_xml)?;

        let shm = SharedMemoryRegion::allocate(self.shared_memory_bytes)?;
        let shared_memory = shm.register_with_purge_registry(purge_registry);

        let manifest_dir = self
            .manifest_dir_override
            .clone()
            .unwrap_or_else(std::env::temp_dir);
        let manifest_path = match write_ephemeral_wsb_manifest(&manifest_dir, &manifest_xml) {
            Ok(path) => path,
            Err(err) => {
                shared_memory.with_lock(SharedMemoryRegion::scrub);
                return Err(err);
            }
        };

        let launched = match self.launcher.launch(WsbLaunchRequest {
            executable_path,
            manifest_path: manifest_path.clone(),
            manifest_xml,
            label: spec.label.clone(),
            pipe_config,
        }) {
            Ok(instance) => instance,
            Err(err) => {
                let _ = fs::remove_file(&manifest_path);
                shared_memory.with_lock(SharedMemoryRegion::scrub);
                return Err(err);
            }
        };

        self.wsb_launches.fetch_add(1, Ordering::SeqCst);

        let pid = launched.controller.pid();
        let state = Arc::new(Mutex::new(WsbProcessState {
            controller: Some(launched.controller),
            manifest_path: Some(manifest_path),
            exit_status: None,
        }));

        let weak_state = Arc::downgrade(&state);
        let hook_shm = shared_memory.clone();
        let hook_id = purge_registry.register_hook(move |_reason| {
            if let Some(state_arc) = weak_state.upgrade() {
                let mut guard = match state_arc.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let _ = teardown_wsb_state_locked(&mut guard);
            }
            hook_shm.with_lock(SharedMemoryRegion::scrub);
        });

        Ok(Box::new(WsbSandboxProcess {
            label: spec.label,
            pid,
            channel: launched.channel,
            shared_memory,
            state,
            purge_registry: purge_registry.clone(),
            purge_hook_id: Some(hook_id),
        }))
    }
}

fn write_ephemeral_wsb_manifest(
    manifest_dir: &Path,
    manifest_xml: &str,
) -> Result<PathBuf, SandboxError> {
    let random = generate_symmetric_key(MemoryLockPolicy::NoLock)?;
    let bytes = random.try_as_slice()?;
    let mut suffix = String::with_capacity(24);
    for b in bytes.iter().take(12) {
        let _ = fmt::Write::write_fmt(&mut suffix, format_args!("{b:02x}"));
    }

    let file_name = format!("veil-ephemeral-{}-{suffix}.wsb", std::process::id());
    let path = manifest_dir.join(file_name);

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|err| {
            SandboxError::SpawnFailed(format!(
                "failed to create ephemeral WSB manifest `{}`: {err}",
                path.display()
            ))
        })?;

    if let Err(err) = file
        .write_all(manifest_xml.as_bytes())
        .and_then(|()| file.flush())
    {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(SandboxError::SpawnFailed(format!(
            "failed to write ephemeral WSB manifest `{}`: {err}",
            path.display()
        )));
    }

    Ok(path)
}

#[derive(Debug)]
struct WsbProcessState {
    controller: Option<Box<dyn WsbInstanceController>>,
    manifest_path: Option<PathBuf>,
    exit_status: Option<SandboxExitStatus>,
}

/// Active ephemeral Windows Sandbox handle implementing [`SandboxProcess`] with
/// deterministic teardown, `.wsb` manifest deletion, and [`SharedMemoryRegion`] scrubbing.
pub struct WsbSandboxProcess {
    label: String,
    pid: Option<u32>,
    channel: MemoryPipeChannel,
    shared_memory: SharedSecretHandle<SharedMemoryRegion>,
    state: Arc<Mutex<WsbProcessState>>,
    purge_registry: PurgeRegistry,
    purge_hook_id: Option<u64>,
}

impl fmt::Debug for WsbSandboxProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsbSandboxProcess")
            .field("label", &self.label)
            .field("pid", &self.pid)
            .field("channel_closed", &self.channel.is_closed())
            .finish_non_exhaustive()
    }
}

impl SandboxProcess for WsbSandboxProcess {
    fn pid(&self) -> Option<u32> {
        self.pid
    }

    fn channel(&mut self) -> &mut MemoryPipeChannel {
        &mut self.channel
    }

    fn shared_memory(&self) -> Option<&SharedSecretHandle<SharedMemoryRegion>> {
        Some(&self.shared_memory)
    }

    fn is_alive(&mut self) -> Result<bool, SandboxError> {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.exit_status.is_some() {
            return Ok(false);
        }
        let Some(controller) = guard.controller.as_mut() else {
            return Ok(false);
        };
        controller.is_alive()
    }

    fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
        self.channel.close();

        let status = {
            let mut guard = match self.state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            teardown_wsb_state_locked(&mut guard)
        };

        self.shared_memory.with_lock(SharedMemoryRegion::scrub);
        if let Some(hook_id) = self.purge_hook_id.take() {
            self.purge_registry.unregister_hook(hook_id);
        }
        status
    }
}

impl Drop for WsbSandboxProcess {
    fn drop(&mut self) {
        let _ = self.terminate_and_reap();
    }
}

fn teardown_wsb_state_locked(
    state: &mut WsbProcessState,
) -> Result<SandboxExitStatus, SandboxError> {
    if let Some(existing) = state.exit_status {
        if let Some(path) = state.manifest_path.take() {
            let _ = fs::remove_file(path);
        }
        return Ok(existing);
    }

    let result = if let Some(mut controller) = state.controller.take() {
        controller.terminate_and_reap()
    } else {
        Ok(SandboxExitStatus {
            code: None,
            terminated_by_signal: None,
            forced_termination: true,
            reaped: true,
        })
    };

    if let Some(path) = state.manifest_path.take() {
        let _ = fs::remove_file(path);
    }

    if let Ok(status) = result {
        state.exit_status = Some(status);
    }
    result
}
