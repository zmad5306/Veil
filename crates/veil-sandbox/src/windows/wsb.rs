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
    BackpressureCloseHandle, IPC_FLAG_CONTROL, IpcFrame, MemoryPipeChannel, MemoryPipeConfig,
    MemoryPipePair, SharedMemoryRegion,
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

#[cfg(target_os = "windows")]
mod win32_wsb_probe {
    use std::path::PathBuf;

    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    #[allow(unsafe_code)]
    pub(super) fn os_system32_dir() -> Option<PathBuf> {
        let mut buf = vec![0u16; 260];
        let cap = u32::try_from(buf.len()).unwrap_or(260);
        // SAFETY: `buf` is a writable UTF-16 buffer of `cap` code units for `GetSystemDirectoryW`.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), cap) };
        if len == 0 {
            return None;
        }
        let len_usize = usize::try_from(len).ok()?;
        if len_usize < buf.len() {
            let resolved = String::from_utf16_lossy(&buf[..len_usize]);
            return (!resolved.trim().is_empty()).then(|| PathBuf::from(resolved));
        }
        let mut large = vec![0u16; len_usize.saturating_add(1)];
        let large_cap = u32::try_from(large.len()).unwrap_or(u32::MAX);
        // SAFETY: `large` is a writable UTF-16 buffer of `large_cap` code units.
        let retry_len = unsafe { GetSystemDirectoryW(large.as_mut_ptr(), large_cap) };
        let retry_count = usize::try_from(retry_len).ok()?;
        if retry_count == 0 || retry_count >= large.len() {
            return None;
        }
        let resolved = String::from_utf16_lossy(&large[..retry_count]);
        (!resolved.trim().is_empty()).then(|| PathBuf::from(resolved))
    }
}

impl WsbHostProbe for OsWsbHostProbe {
    fn probe(&self) -> WsbAvailability {
        #[cfg(target_os = "windows")]
        {
            let Some(system32_dir) = win32_wsb_probe::os_system32_dir() else {
                return WsbAvailability::Unavailable {
                    reason: "failed to resolve Windows System32 directory via GetSystemDirectoryW"
                        .to_owned(),
                };
            };
            let exe_path = system32_dir.join("WindowsSandbox.exe");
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
            validate_logon_command(cmd, true)?;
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

/// Validates an arbitrary `.wsb` XML manifest against Veil's fail-closed hardening contract
/// using a strict zero-dependency XML tokenizer and schema validator.
///
/// Rejects XML comments, CDATA sections, `<!DOCTYPE>`/`<!ENTITY>` declarations, processing
/// instructions, tag attributes, unexpected whitespace inside tag brackets, case-variant or
/// unknown elements, numeric/unknown character entities, multiple root elements, out-of-range
/// or non-digit `MemoryInMB`, weakened or duplicate security toggles, unsafe `<HostFolder>` /
/// `<SandboxFolder>` paths, and any `<MappedFolder>` without explicit `<ReadOnly>true</ReadOnly>`.
pub fn validate_hardened_wsb_xml(xml: &str) -> Result<(), SandboxError> {
    if xml.trim().is_empty() {
        return Err(SandboxError::InvalidPolicy(
            "WSB manifest XML must not be empty".to_owned(),
        ));
    }
    if xml
        .chars()
        .any(|ch| (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')) || is_bidi_format_char(ch))
    {
        return Err(SandboxError::InvalidPolicy(
            "WSB manifest XML contains disallowed control or bidi characters".to_owned(),
        ));
    }

    let tokens = tokenize_strict_wsb_xml(xml)?;
    let mut cursor = 0usize;

    skip_whitespace_text(&tokens, &mut cursor, "before <Configuration>")?;
    match tokens.get(cursor) {
        Some(XmlToken::StartTag("Configuration")) => {
            cursor += 1;
        }
        _ => {
            return Err(SandboxError::InvalidPolicy(
                "WSB manifest XML must start with a single <Configuration> root element".to_owned(),
            ));
        }
    }

    let mut root_state = WsbRootValidationState::default();
    loop {
        skip_whitespace_text(&tokens, &mut cursor, "inside <Configuration>")?;
        match tokens.get(cursor) {
            Some(XmlToken::EndTag("Configuration")) => {
                cursor += 1;
                break;
            }
            Some(XmlToken::StartTag(tag)) => {
                cursor += 1;
                root_state.parse_child_tag(tag, &tokens, &mut cursor)?;
            }
            Some(XmlToken::EndTag(other)) => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "mismatched closing tag </{other}> inside <Configuration>"
                )));
            }
            Some(XmlToken::Text(_)) | None => {
                return Err(SandboxError::InvalidPolicy(
                    "unclosed <Configuration> root element in WSB manifest".to_owned(),
                ));
            }
        }
    }

    skip_whitespace_text(&tokens, &mut cursor, "after </Configuration>")?;
    if cursor != tokens.len() {
        return Err(SandboxError::InvalidPolicy(
            "WSB manifest XML must not contain content or extra elements after </Configuration>"
                .to_owned(),
        ));
    }

    root_state.verify_all_required_present()
}

#[derive(Default)]
struct WsbRootValidationState {
    seen_mask: u16,
}

const BIT_VGPU: u16 = 1 << 0;
const BIT_NETWORKING: u16 = 1 << 1;
const BIT_AUDIO_INPUT: u16 = 1 << 2;
const BIT_VIDEO_INPUT: u16 = 1 << 3;
const BIT_PROTECTED_CLIENT: u16 = 1 << 4;
const BIT_PRINTER_REDIRECTION: u16 = 1 << 5;
const BIT_CLIPBOARD_REDIRECTION: u16 = 1 << 6;
const BIT_MEMORY_IN_MB: u16 = 1 << 7;
const BIT_MAPPED_FOLDERS: u16 = 1 << 8;
const BIT_LOGON_COMMAND: u16 = 1 << 9;

impl WsbRootValidationState {
    fn mark_once(&mut self, bit: u16, tag: &str) -> Result<(), SandboxError> {
        if (self.seen_mask & bit) != 0 {
            return Err(SandboxError::InvalidPolicy(format!(
                "WSB manifest must not contain duplicate <{tag}> elements"
            )));
        }
        self.seen_mask |= bit;
        Ok(())
    }

    fn parse_child_tag(
        &mut self,
        tag: &str,
        tokens: &[XmlToken<'_>],
        cursor: &mut usize,
    ) -> Result<(), SandboxError> {
        match tag {
            "VGpu" => {
                self.mark_once(BIT_VGPU, "VGpu")?;
                validate_toggle_value(tokens, cursor, "VGpu", "Disable")
            }
            "Networking" => {
                self.mark_once(BIT_NETWORKING, "Networking")?;
                validate_toggle_value(tokens, cursor, "Networking", "Disable")
            }
            "AudioInput" => {
                self.mark_once(BIT_AUDIO_INPUT, "AudioInput")?;
                validate_toggle_value(tokens, cursor, "AudioInput", "Disable")
            }
            "VideoInput" => {
                self.mark_once(BIT_VIDEO_INPUT, "VideoInput")?;
                validate_toggle_value(tokens, cursor, "VideoInput", "Disable")
            }
            "ProtectedClient" => {
                self.mark_once(BIT_PROTECTED_CLIENT, "ProtectedClient")?;
                validate_toggle_value(tokens, cursor, "ProtectedClient", "Enable")
            }
            "PrinterRedirection" => {
                self.mark_once(BIT_PRINTER_REDIRECTION, "PrinterRedirection")?;
                validate_toggle_value(tokens, cursor, "PrinterRedirection", "Disable")
            }
            "ClipboardRedirection" => {
                self.mark_once(BIT_CLIPBOARD_REDIRECTION, "ClipboardRedirection")?;
                validate_toggle_value(tokens, cursor, "ClipboardRedirection", "Disable")
            }
            "MemoryInMB" => {
                self.mark_once(BIT_MEMORY_IN_MB, "MemoryInMB")?;
                parse_memory_in_mb_value(tokens, cursor)
            }
            "MappedFolders" => {
                self.mark_once(BIT_MAPPED_FOLDERS, "MappedFolders")?;
                parse_mapped_folders_block(tokens, cursor)
            }
            "LogonCommand" => {
                self.mark_once(BIT_LOGON_COMMAND, "LogonCommand")?;
                parse_logon_command_block(tokens, cursor)
            }
            other => Err(SandboxError::InvalidPolicy(format!(
                "unexpected or non-canonical WSB XML element <{other}>"
            ))),
        }
    }

    fn verify_all_required_present(&self) -> Result<(), SandboxError> {
        for (tag, bit) in [
            ("VGpu", BIT_VGPU),
            ("Networking", BIT_NETWORKING),
            ("AudioInput", BIT_AUDIO_INPUT),
            ("VideoInput", BIT_VIDEO_INPUT),
            ("ProtectedClient", BIT_PROTECTED_CLIENT),
            ("PrinterRedirection", BIT_PRINTER_REDIRECTION),
            ("ClipboardRedirection", BIT_CLIPBOARD_REDIRECTION),
            ("MemoryInMB", BIT_MEMORY_IN_MB),
        ] {
            if (self.seen_mask & bit) == 0 {
                return Err(SandboxError::InvalidPolicy(format!(
                    "WSB manifest is missing required hardened element <{tag}>"
                )));
            }
        }
        Ok(())
    }
}

fn parse_memory_in_mb_value(
    tokens: &[XmlToken<'_>],
    cursor: &mut usize,
) -> Result<(), SandboxError> {
    let raw_mem = read_leaf_text(tokens, cursor, "MemoryInMB")?;
    if raw_mem.is_empty() || !raw_mem.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB manifest <MemoryInMB> must contain strictly ASCII digits, found `{raw_mem}`"
        )));
    }
    let parsed_mem: u32 = raw_mem.parse().map_err(|_| {
        SandboxError::InvalidPolicy(format!(
            "WSB manifest <MemoryInMB> integer overflow: `{raw_mem}`"
        ))
    })?;
    if !(MIN_VALID_WSB_MEMORY_MB..=MAX_VALID_WSB_MEMORY_MB).contains(&parsed_mem) {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB manifest <MemoryInMB> out of bounds ({MIN_VALID_WSB_MEMORY_MB}..={MAX_VALID_WSB_MEMORY_MB}): {parsed_mem}"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XmlToken<'a> {
    StartTag(&'a str),
    EndTag(&'a str),
    Text(&'a str),
}

fn tokenize_strict_wsb_xml(xml: &str) -> Result<Vec<XmlToken<'_>>, SandboxError> {
    let mut tokens = Vec::new();
    let mut rest = xml;

    while !rest.is_empty() {
        if let Some(lt_idx) = rest.find('<') {
            if lt_idx > 0 {
                let text = &rest[..lt_idx];
                if text.contains('>') {
                    return Err(SandboxError::InvalidPolicy(
                        "WSB manifest XML contains unescaped '>' in text content".to_owned(),
                    ));
                }
                tokens.push(XmlToken::Text(text));
            }
            let after_lt = &rest[lt_idx + 1..];
            if after_lt.starts_with('!') {
                return Err(SandboxError::InvalidPolicy(
                    "WSB manifest XML forbids comments, CDATA, DOCTYPE, and ENTITY declarations"
                        .to_owned(),
                ));
            }
            if after_lt.starts_with('?') {
                return Err(SandboxError::InvalidPolicy(
                    "WSB manifest XML forbids processing instructions".to_owned(),
                ));
            }
            let Some(gt_idx) = after_lt.find('>') else {
                return Err(SandboxError::InvalidPolicy(
                    "WSB manifest XML contains unclosed '<' tag".to_owned(),
                ));
            };
            let raw_tag = &after_lt[..gt_idx];
            if raw_tag.is_empty() || raw_tag.contains('<') {
                return Err(SandboxError::InvalidPolicy(
                    "WSB manifest XML contains malformed tag brackets".to_owned(),
                ));
            }
            if let Some(end_name) = raw_tag.strip_prefix('/') {
                if end_name.is_empty() || !end_name.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "WSB manifest XML contains invalid closing tag </{end_name}>"
                    )));
                }
                tokens.push(XmlToken::EndTag(end_name));
            } else {
                // Rejects attributes, whitespace inside brackets, and self-closing `<Tag/>`.
                if !raw_tag.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    return Err(SandboxError::InvalidPolicy(format!(
                        "WSB manifest XML forbids tag attributes, tag whitespace, and self-closing tags: <{raw_tag}>"
                    )));
                }
                tokens.push(XmlToken::StartTag(raw_tag));
            }
            rest = &after_lt[gt_idx + 1..];
        } else {
            if rest.contains('>') {
                return Err(SandboxError::InvalidPolicy(
                    "WSB manifest XML contains unescaped '>' in text content".to_owned(),
                ));
            }
            tokens.push(XmlToken::Text(rest));
            break;
        }
    }

    Ok(tokens)
}

fn skip_whitespace_text(
    tokens: &[XmlToken<'_>],
    cursor: &mut usize,
    context: &str,
) -> Result<(), SandboxError> {
    while let Some(XmlToken::Text(text)) = tokens.get(*cursor) {
        if !text.trim().is_empty() {
            return Err(SandboxError::InvalidPolicy(format!(
                "WSB manifest XML contains unexpected text {context}"
            )));
        }
        *cursor += 1;
    }
    Ok(())
}

fn read_leaf_text<'a>(
    tokens: &[XmlToken<'a>],
    cursor: &mut usize,
    tag: &str,
) -> Result<&'a str, SandboxError> {
    let text = match tokens.get(*cursor) {
        Some(XmlToken::Text(content)) => {
            *cursor += 1;
            *content
        }
        Some(XmlToken::EndTag(end)) if *end == tag => "",
        Some(XmlToken::StartTag(nested)) => {
            return Err(SandboxError::InvalidPolicy(format!(
                "WSB manifest <{tag}> must not contain nested element <{nested}>"
            )));
        }
        _ => {
            return Err(SandboxError::InvalidPolicy(format!(
                "unclosed or malformed <{tag}> element in WSB manifest"
            )));
        }
    };

    match tokens.get(*cursor) {
        Some(XmlToken::EndTag(end)) if *end == tag => {
            *cursor += 1;
            Ok(text)
        }
        _ => Err(SandboxError::InvalidPolicy(format!(
            "missing matching </{tag}> closing tag in WSB manifest"
        ))),
    }
}

fn validate_toggle_value(
    tokens: &[XmlToken<'_>],
    cursor: &mut usize,
    tag: &str,
    expected_value: &str,
) -> Result<(), SandboxError> {
    let raw = read_leaf_text(tokens, cursor, tag)?;
    if raw.contains('&') {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB manifest <{tag}> must not contain XML entities"
        )));
    }
    if raw != expected_value {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB manifest <{tag}> must be `{expected_value}`, found `{raw}`"
        )));
    }
    Ok(())
}

fn parse_mapped_folders_block(
    tokens: &[XmlToken<'_>],
    cursor: &mut usize,
) -> Result<(), SandboxError> {
    loop {
        skip_whitespace_text(tokens, cursor, "inside <MappedFolders>")?;
        match tokens.get(*cursor) {
            Some(XmlToken::EndTag("MappedFolders")) => {
                *cursor += 1;
                return Ok(());
            }
            Some(XmlToken::StartTag("MappedFolder")) => {
                *cursor += 1;
                parse_single_mapped_folder(tokens, cursor)?;
            }
            Some(XmlToken::StartTag(other)) => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unexpected element <{other}> inside <MappedFolders>"
                )));
            }
            _ => {
                return Err(SandboxError::InvalidPolicy(
                    "unclosed or malformed <MappedFolders> element in WSB manifest".to_owned(),
                ));
            }
        }
    }
}

fn parse_single_mapped_folder(
    tokens: &[XmlToken<'_>],
    cursor: &mut usize,
) -> Result<(), SandboxError> {
    let mut host_seen = false;
    let mut sandbox_seen = false;
    let mut read_only_seen = false;

    loop {
        skip_whitespace_text(tokens, cursor, "inside <MappedFolder>")?;
        match tokens.get(*cursor) {
            Some(XmlToken::EndTag("MappedFolder")) => {
                *cursor += 1;
                break;
            }
            Some(XmlToken::StartTag("HostFolder")) => {
                if host_seen {
                    return Err(SandboxError::InvalidPolicy(
                        "WSB <MappedFolder> must contain exactly one <HostFolder>".to_owned(),
                    ));
                }
                *cursor += 1;
                let raw = read_leaf_text(tokens, cursor, "HostFolder")?;
                let unescaped = unescape_xml_text_strict(raw)?;
                validate_safe_host_folder_path(&unescaped, Path::new(&unescaped))?;
                host_seen = true;
            }
            Some(XmlToken::StartTag("SandboxFolder")) => {
                if sandbox_seen {
                    return Err(SandboxError::InvalidPolicy(
                        "WSB <MappedFolder> must contain at most one <SandboxFolder>".to_owned(),
                    ));
                }
                *cursor += 1;
                let raw = read_leaf_text(tokens, cursor, "SandboxFolder")?;
                let unescaped = unescape_xml_text_strict(raw)?;
                validate_safe_sandbox_folder_path(&unescaped)?;
                sandbox_seen = true;
            }
            Some(XmlToken::StartTag("ReadOnly")) => {
                if read_only_seen {
                    return Err(SandboxError::InvalidPolicy(
                        "WSB <MappedFolder> must contain exactly one <ReadOnly>".to_owned(),
                    ));
                }
                *cursor += 1;
                let raw = read_leaf_text(tokens, cursor, "ReadOnly")?;
                if raw.contains('&') || raw != "true" {
                    return Err(SandboxError::InvalidPolicy(
                        "every WSB <MappedFolder> must explicitly declare <ReadOnly>true</ReadOnly>"
                            .to_owned(),
                    ));
                }
                read_only_seen = true;
            }
            Some(XmlToken::StartTag(other)) => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unexpected element <{other}> inside <MappedFolder>"
                )));
            }
            _ => {
                return Err(SandboxError::InvalidPolicy(
                    "unclosed or malformed <MappedFolder> element in WSB manifest".to_owned(),
                ));
            }
        }
    }

    if !host_seen {
        return Err(SandboxError::InvalidPolicy(
            "every WSB <MappedFolder> must declare a non-empty <HostFolder>".to_owned(),
        ));
    }
    if !read_only_seen {
        return Err(SandboxError::InvalidPolicy(
            "every WSB <MappedFolder> must explicitly declare <ReadOnly>true</ReadOnly>".to_owned(),
        ));
    }
    Ok(())
}

fn parse_logon_command_block(
    tokens: &[XmlToken<'_>],
    cursor: &mut usize,
) -> Result<(), SandboxError> {
    let mut command_seen = false;
    loop {
        skip_whitespace_text(tokens, cursor, "inside <LogonCommand>")?;
        match tokens.get(*cursor) {
            Some(XmlToken::EndTag("LogonCommand")) => {
                *cursor += 1;
                break;
            }
            Some(XmlToken::StartTag("Command")) => {
                if command_seen {
                    return Err(SandboxError::InvalidPolicy(
                        "WSB <LogonCommand> must contain exactly one <Command> element".to_owned(),
                    ));
                }
                *cursor += 1;
                let raw = read_leaf_text(tokens, cursor, "Command")?;
                let unescaped = unescape_xml_text_strict(raw)?;
                validate_logon_command(&unescaped, false)?;
                command_seen = true;
            }
            Some(XmlToken::StartTag(other)) => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "unexpected element <{other}> inside <LogonCommand>"
                )));
            }
            _ => {
                return Err(SandboxError::InvalidPolicy(
                    "unclosed or malformed <LogonCommand> element in WSB manifest".to_owned(),
                ));
            }
        }
    }

    if !command_seen {
        return Err(SandboxError::InvalidPolicy(
            "WSB <LogonCommand> must contain a <Command> child element".to_owned(),
        ));
    }
    Ok(())
}

fn unescape_xml_text_strict(raw: &str) -> Result<String, SandboxError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx..];
        let Some(semi_idx) = after_amp.find(';') else {
            return Err(SandboxError::InvalidPolicy(
                "WSB XML text contains unescaped '&' without entity terminator".to_owned(),
            ));
        };
        let entity = &after_amp[..=semi_idx];
        let decoded = match entity {
            "&amp;" => '&',
            "&lt;" => '<',
            "&gt;" => '>',
            "&quot;" => '"',
            "&apos;" => '\'',
            _ => {
                return Err(SandboxError::InvalidPolicy(format!(
                    "WSB XML text forbids numeric or non-standard entity `{entity}`"
                )));
            }
        };
        out.push(decoded);
        rest = &after_amp[semi_idx + 1..];
    }
    out.push_str(rest);
    if out
        .chars()
        .any(|ch| ch.is_control() || is_bidi_format_char(ch))
    {
        return Err(SandboxError::InvalidPolicy(
            "WSB XML text contains disallowed control or bidi characters".to_owned(),
        ));
    }
    Ok(out)
}

fn escape_xml_text(input: &str) -> Result<String, SandboxError> {
    if input
        .chars()
        .any(|ch| ch.is_control() || is_bidi_format_char(ch))
    {
        return Err(SandboxError::InvalidPolicy(
            "WSB XML text values must not contain control or bidi characters".to_owned(),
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

fn is_bidi_format_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn validate_logon_command(cmd: &str, as_spawn_spec_err: bool) -> Result<(), SandboxError> {
    let make_err = |msg: &str| {
        if as_spawn_spec_err {
            SandboxError::InvalidSpawnSpec(msg.to_owned())
        } else {
            SandboxError::InvalidPolicy(msg.to_owned())
        }
    };
    if cmd.trim().is_empty() {
        return Err(make_err(
            "WSB logon_command must not be blank when specified",
        ));
    }
    if cmd
        .chars()
        .any(|ch| ch.is_control() || is_bidi_format_char(ch))
    {
        return Err(make_err(
            "WSB logon_command must not contain control or bidi characters",
        ));
    }
    Ok(())
}

fn is_windows_drive_absolute(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn is_windows_drive_relative(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && !matches!(bytes.get(2), Some(b'\\' | b'/'))
}

fn has_unc_or_device_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && matches!(bytes[0], b'\\' | b'/') && matches!(bytes[1], b'\\' | b'/')
}

fn has_extra_colon(raw: &str) -> bool {
    if is_windows_drive_absolute(raw) {
        raw[2..].contains(':')
    } else {
        raw.contains(':')
    }
}

fn has_unsafe_path_segment(raw: &str, path: &Path) -> bool {
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return true;
    }
    raw.split(['\\', '/']).any(|segment| {
        !segment.is_empty()
            && (segment == ".." || segment.trim() == ".." || segment.ends_with([' ', '.']))
    })
}

fn validate_safe_host_folder_path(raw: &str, path: &Path) -> Result<(), SandboxError> {
    if raw.trim().is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_control() || is_bidi_format_char(ch))
    {
        return Err(SandboxError::InvalidPolicy(
            "WSB host_folder must be non-empty and free of control or bidi characters".to_owned(),
        ));
    }
    if has_unc_or_device_prefix(raw) {
        return Err(SandboxError::InvalidPolicy(
            "WSB host_folder must not be a UNC or device namespace path".to_owned(),
        ));
    }
    if is_windows_drive_relative(raw) {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB host_folder must not be a drive-relative path, got `{raw}`"
        )));
    }
    if has_extra_colon(raw) {
        return Err(SandboxError::InvalidPolicy(
            "WSB host_folder must not contain NTFS alternate data stream colons".to_owned(),
        ));
    }
    if !path.is_absolute() && !is_windows_drive_absolute(raw) {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB host_folder must be an absolute local path, got `{raw}`"
        )));
    }
    if has_unsafe_path_segment(raw, path) {
        return Err(SandboxError::InvalidPolicy(
            "WSB host_folder must not contain parent traversal or trailing dot/space segments"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_safe_sandbox_folder_path(raw: &str) -> Result<(), SandboxError> {
    if raw.trim().is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_control() || is_bidi_format_char(ch))
    {
        return Err(SandboxError::InvalidPolicy(
            "WSB sandbox_folder must be non-empty and free of control or bidi characters"
                .to_owned(),
        ));
    }
    if has_unc_or_device_prefix(raw) {
        return Err(SandboxError::InvalidPolicy(
            "WSB sandbox_folder must not be a UNC or device namespace path".to_owned(),
        ));
    }
    if is_windows_drive_relative(raw) {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB sandbox_folder must not be a drive-relative path, got `{raw}`"
        )));
    }
    if !is_windows_drive_absolute(raw) {
        return Err(SandboxError::InvalidPolicy(format!(
            "WSB sandbox_folder must be an absolute Windows guest path (e.g. `C:\\Users\\WDAGUtilityAccount\\Desktop\\...`), got `{raw}`"
        )));
    }
    if has_extra_colon(raw) {
        return Err(SandboxError::InvalidPolicy(
            "WSB sandbox_folder must not contain NTFS alternate data stream colons".to_owned(),
        ));
    }
    if has_unsafe_path_segment(raw, Path::new(raw)) {
        return Err(SandboxError::InvalidPolicy(
            "WSB sandbox_folder must not contain parent traversal or trailing dot/space segments"
                .to_owned(),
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
    use crate::ipc::{MemoryPipeChannel, MemoryPipePair};

    use super::{WsbInstanceController, WsbLaunchRequest, WsbLaunchedInstance};

    const CREATE_NO_WINDOW_FLAG: u32 = 0x0800_0000;

    #[derive(Debug)]
    struct OsWsbController {
        child: Option<Child>,
        peer_channel: Option<MemoryPipeChannel>,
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
                    if let Some(mut peer) = self.peer_channel.take() {
                        peer.close();
                    }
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
            if let Some(mut peer) = self.peer_channel.take() {
                peer.close();
            }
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
        request: &WsbLaunchRequest,
    ) -> Result<WsbLaunchedInstance, SandboxError> {
        let MemoryPipePair {
            parent: parent_channel,
            child: peer_channel,
        } = MemoryPipePair::new_os_pair(request.pipe_config)?;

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
                peer_channel: Some(peer_channel),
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
            os_wsb_launcher_impl::launch_os_wsb(&request)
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

const MOCK_WSB_POLL_SLICE: Duration = Duration::from_millis(20);

#[derive(Debug)]
struct MockWsbController {
    pid: u32,
    running: Arc<AtomicBool>,
    peer_close_handle: BackpressureCloseHandle,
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
        self.peer_close_handle.close();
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
        let peer_close_handle = peer_channel.backpressure_close_handle();
        let poll_slice = request.pipe_config.io_timeout.min(MOCK_WSB_POLL_SLICE);

        let running = Arc::new(AtomicBool::new(true));
        let thread_running = Arc::clone(&running);
        let active_instances = Arc::clone(&self.active_instances);
        active_instances.fetch_add(1, Ordering::SeqCst);

        let worker_thread = thread::Builder::new()
            .name("veil-mock-wsb-ctl".to_owned())
            .spawn(move || {
                while thread_running.load(Ordering::SeqCst) {
                    match peer_channel.recv_frame_poll(poll_slice) {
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
                peer_close_handle,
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
                    let process = self.fallback_executor.spawn(spec, policy, purge_registry)?;
                    self.fallback_invocations.fetch_add(1, Ordering::SeqCst);
                    return Ok(process);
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

        let parent_close_handle = launched.channel.backpressure_close_handle();
        let weak_state = Arc::downgrade(&state);
        let hook_shm = shared_memory.clone();
        let hook_id = purge_registry.register_hook(move |_reason| {
            parent_close_handle.close();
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
        let alive = controller.is_alive()?;
        if alive {
            return Ok(true);
        }
        let _ = teardown_wsb_state_locked(&mut guard);
        drop(guard);

        self.channel.close();
        self.shared_memory.with_lock(SharedMemoryRegion::scrub);
        if let Some(hook_id) = self.purge_hook_id.take() {
            self.purge_registry.unregister_hook(hook_id);
        }
        Ok(false)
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
