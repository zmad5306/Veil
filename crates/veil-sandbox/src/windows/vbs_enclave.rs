//! Windows Virtualization-Based Security (VBS) Enclave capability probe, Win32 FFI bindings,
//! key-unwrapping provider, and ABAC hardware posture reporting (Phase 3 Story `#54`).
//!
//! # Architecture & Safety Invariants
//! - Runtime capability detection calls real `IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS)` on
//!   Windows hosts and returns `supported: false` on non-Windows hosts.
//! - `vertdll.dll` (`CallEnclave`, `TerminateEnclave`) and `kernelbase.dll` /
//!   `api-ms-win-core-enclave-l1-1-1.dll` (`LoadEnclaveImageW`, `DeleteEnclave`) are resolved
//!   dynamically via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` / `GetProcAddress` so
//!   binaries NEVER suffer DLL search-order hijacking or fail to load with
//!   `STATUS_DLL_NOT_FOUND` (`0xC0000135`) on stripped Windows hosts.
//! - [`VbsEnclaveKeyProvider::system_default`] ALWAYS uses the real OS [`Win32VbsEnclaveBackend`].
//!   [`SimulatedVbsEnclaveBackend`] is strictly a software test double that ALWAYS reports
//!   `HardwareAttestationReport.verified == false`, `is_hardware_backed() == false`, and
//!   `HardwareIsolationPosture::SoftwareOnly`.
//! - Hardware posture updates targeting `veil-server` (`PUT /v1/admin/devices/{device_id}/hardware-posture`)
//!   obey the server's no-self-escalation invariant and schema validation (`attestation_reference <= 64`
//!   bytes, zero control characters).

use core::fmt;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use veil_crypto::{
    MemoryLockPolicy, PurgeRegistry, SecretBuffer, WrappedKeyEnvelope, X25519PublicKey,
    X25519SecretKey, derive_subkey, generate_symmetric_key, unwrap_key_with_policy,
};
use zeroize::Zeroize;

use crate::error::SandboxError;
use crate::posture::{
    HardwareAttestationReport, HardwareIsolationPosture, HardwareKeyHandle, HardwareKeyProvider,
};

/// Win32 `ENCLAVE_TYPE_VBS` constant (`winnt.h` / `Win32::System::SystemServices`).
pub const ENCLAVE_TYPE_VBS_ID: u32 = 16;

/// Win32 `ENCLAVE_VBS_FLAG_DEBUG` bit (`winnt.h` / `Win32::System::SystemServices`).
pub const ENCLAVE_VBS_FLAG_DEBUG_BIT: u32 = 1;

/// Minimum page granularity (4 KiB) required for VBS enclave virtual sizes.
pub const VBS_ENCLAVE_PAGE_SIZE: usize = 4096;

/// Default virtual size reserved for a Veil VBS enclave (16 MiB).
pub const DEFAULT_VBS_ENCLAVE_SIZE_BYTES: usize = 16 * 1024 * 1024;

/// Default initial committed size for a Veil VBS enclave (4 MiB).
pub const DEFAULT_VBS_INITIAL_COMMIT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum byte length of `attestation_reference` accepted by `veil-server`'s
/// `PUT /v1/admin/devices/{device_id}/hardware-posture` endpoint.
pub const MAX_ATTESTATION_REFERENCE_LEN: usize = 64;

/// Exact `winnt.h` `ENCLAVE_CREATE_INFO_VBS` ABI struct passed to `CreateEnclave`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnclaveCreateInfoVbs {
    /// Enclave creation flags (`0` for production; `ENCLAVE_VBS_FLAG_DEBUG` only for debug).
    pub flags: u32,
    /// 32-byte owner identifier bound into the VBS enclave identity.
    pub owner_id: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<EnclaveCreateInfoVbs>() == 36);

/// Exact `winnt.h` `ENCLAVE_INIT_INFO_VBS` ABI struct passed to `InitializeEnclave`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnclaveInitInfoVbs {
    /// Must equal `core::mem::size_of::<EnclaveInitInfoVbs>() as u32` (`8`).
    pub length: u32,
    /// Number of concurrent threads permitted inside the VBS enclave (`>= 1`).
    pub thread_count: u32,
}

const _: () = assert!(core::mem::size_of::<EnclaveInitInfoVbs>() == 8);

/// Result of probing runtime VBS enclave availability on the current host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VbsCapabilityProbe {
    /// `true` when `IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS)` returned non-zero.
    pub supported: bool,
    /// Enclave type queried (`ENCLAVE_TYPE_VBS_ID = 16`).
    pub enclave_type: u32,
    /// Human-readable non-secret diagnostic summary.
    pub details: String,
}

/// Probes the current host for Windows VBS enclave support via `IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS)`.
///
/// On non-Windows hosts, returns `supported: false` without invoking any platform FFI.
#[must_use]
pub fn probe_vbs_enclave_support() -> VbsCapabilityProbe {
    #[cfg(target_os = "windows")]
    {
        win32_vbs::probe_vbs_support_win32()
    }

    #[cfg(not(target_os = "windows"))]
    {
        VbsCapabilityProbe {
            supported: false,
            enclave_type: ENCLAVE_TYPE_VBS_ID,
            details: "Windows VBS enclaves require target_os = \"windows\"".to_owned(),
        }
    }
}

/// Configuration for creating and initializing a Windows VBS enclave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VbsEnclaveConfig {
    /// Total virtual address space reserved for the enclave (must be > 0 and page-aligned).
    pub enclave_size_bytes: usize,
    /// Initial committed memory in bytes (`1..=enclave_size_bytes`, page-aligned).
    pub initial_commit_bytes: usize,
    /// 32-byte enclave owner identifier bound into `EnclaveCreateInfoVbs`.
    pub owner_id: [u8; 32],
    /// Whether `ENCLAVE_VBS_FLAG_DEBUG` is requested (MUST be `false` in production!).
    pub allow_debug: bool,
    /// Maximum concurrent enclave threads (`>= 1`).
    pub thread_count: u32,
    /// Optional path to the signed VBS enclave DLL (`IMAGE_ENCLAVE_CONFIG`).
    pub enclave_image_path: Option<PathBuf>,
}

impl Default for VbsEnclaveConfig {
    fn default() -> Self {
        Self {
            enclave_size_bytes: DEFAULT_VBS_ENCLAVE_SIZE_BYTES,
            initial_commit_bytes: DEFAULT_VBS_INITIAL_COMMIT_BYTES,
            owner_id: [0u8; 32],
            allow_debug: false,
            thread_count: 1,
            enclave_image_path: None,
        }
    }
}

impl VbsEnclaveConfig {
    /// Validates structural size, alignment, thread-count, and image-path invariants.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.enclave_size_bytes == 0 || self.enclave_size_bytes % VBS_ENCLAVE_PAGE_SIZE != 0 {
            return Err(SandboxError::InvalidPolicy(format!(
                "VBS enclave_size_bytes must be a positive multiple of {VBS_ENCLAVE_PAGE_SIZE}, got {}",
                self.enclave_size_bytes
            )));
        }
        if self.initial_commit_bytes == 0 || self.initial_commit_bytes % VBS_ENCLAVE_PAGE_SIZE != 0
        {
            return Err(SandboxError::InvalidPolicy(format!(
                "VBS initial_commit_bytes must be a positive multiple of {VBS_ENCLAVE_PAGE_SIZE}, got {}",
                self.initial_commit_bytes
            )));
        }
        if self.initial_commit_bytes > self.enclave_size_bytes {
            return Err(SandboxError::InvalidPolicy(format!(
                "VBS initial_commit_bytes ({}) exceeds enclave_size_bytes ({})",
                self.initial_commit_bytes, self.enclave_size_bytes
            )));
        }
        if self.thread_count == 0 {
            return Err(SandboxError::InvalidPolicy(
                "VBS enclave thread_count must be at least 1".to_owned(),
            ));
        }
        if let Some(path) = &self.enclave_image_path {
            validate_safe_enclave_image_path(path)?;
        }
        Ok(())
    }

    /// Validates all structural invariants AND strictly rejects debug enclaves (`allow_debug == true`).
    pub fn validate_production(&self) -> Result<(), SandboxError> {
        self.validate()?;
        if self.allow_debug {
            return Err(SandboxError::InvalidPolicy(
                "production VBS enclave configuration must disable ENCLAVE_VBS_FLAG_DEBUG (allow_debug = false)"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Converts this configuration into the exact `ENCLAVE_CREATE_INFO_VBS` ABI struct.
    #[must_use]
    pub const fn to_create_info(&self) -> EnclaveCreateInfoVbs {
        EnclaveCreateInfoVbs {
            flags: if self.allow_debug {
                ENCLAVE_VBS_FLAG_DEBUG_BIT
            } else {
                0
            },
            owner_id: self.owner_id,
        }
    }

    /// Converts this configuration into the exact `ENCLAVE_INIT_INFO_VBS` ABI struct.
    #[must_use]
    pub const fn to_init_info(&self) -> EnclaveInitInfoVbs {
        EnclaveInitInfoVbs {
            length: 8,
            thread_count: self.thread_count,
        }
    }
}

/// Request payload schema matching `veil-server`'s
/// `PUT /v1/admin/devices/{device_id}/hardware-posture` endpoint (`UpdateDeviceHardwarePostureRequest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHardwarePostureUpdatePayload {
    /// Canonical ABAC hardware isolation posture enum (`snake_case`).
    pub hardware_isolation_posture: HardwareIsolationPosture,
    /// Optional administrator-supplied attestation reference (`<= 64` printable non-control bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_reference: Option<String>,
}

impl ServerHardwarePostureUpdatePayload {
    /// Validates and constructs a [`ServerHardwarePostureUpdatePayload`].
    pub fn new(
        posture: HardwareIsolationPosture,
        attestation_reference: Option<String>,
    ) -> Result<Self, SandboxError> {
        let validated_ref = validate_attestation_reference(attestation_reference)?;
        Ok(Self {
            hardware_isolation_posture: posture,
            attestation_reference: validated_ref,
        })
    }
}

fn validate_attestation_reference(raw: Option<String>) -> Result<Option<String>, SandboxError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim().to_owned();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_ATTESTATION_REFERENCE_LEN || trimmed.chars().any(char::is_control) {
        return Err(SandboxError::InvalidPolicy(format!(
            "attestation_reference must be at most {MAX_ATTESTATION_REFERENCE_LEN} printable bytes with zero control characters"
        )));
    }
    Ok(Some(trimmed))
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

fn is_windows_drive_absolute(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn validate_safe_enclave_image_path(path: &Path) -> Result<(), SandboxError> {
    let raw = path.to_str().ok_or_else(|| {
        SandboxError::InvalidPolicy("VBS enclave_image_path must be valid UTF-8".to_owned())
    })?;
    if raw.trim().is_empty()
        || raw
            .chars()
            .any(|ch| ch.is_control() || is_bidi_format_char(ch))
    {
        return Err(SandboxError::InvalidPolicy(
            "VBS enclave_image_path must be non-empty and free of control or bidi characters"
                .to_owned(),
        ));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && matches!(bytes[0], b'\\' | b'/') && matches!(bytes[1], b'\\' | b'/') {
        return Err(SandboxError::InvalidPolicy(
            "VBS enclave_image_path must not be a UNC or device namespace path".to_owned(),
        ));
    }
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && !matches!(bytes.get(2), Some(b'\\' | b'/'))
    {
        return Err(SandboxError::InvalidPolicy(format!(
            "VBS enclave_image_path must not be a drive-relative path, got `{raw}`"
        )));
    }
    let has_extra_colon = if is_windows_drive_absolute(raw) {
        raw[2..].contains(':')
    } else {
        raw.contains(':')
    };
    if has_extra_colon {
        return Err(SandboxError::InvalidPolicy(
            "VBS enclave_image_path must not contain NTFS alternate data stream colons".to_owned(),
        ));
    }
    if !path.is_absolute() && !is_windows_drive_absolute(raw) {
        return Err(SandboxError::InvalidPolicy(format!(
            "VBS enclave_image_path must be an absolute local path, got `{raw}`"
        )));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
        || raw.split(['\\', '/']).any(|segment| {
            !segment.is_empty()
                && (segment == ".." || segment.trim() == ".." || segment.ends_with([' ', '.']))
        })
    {
        return Err(SandboxError::InvalidPolicy(
            "VBS enclave_image_path must not contain parent traversal or trailing dot/space segments"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Pure helper mapping a [`VbsCapabilityProbe`], enclave initialization status, and
/// non-debug production flag into a canonical [`HardwareAttestationReport`].
///
/// Strictly reports `posture = HardwareIsolationPosture::WindowsVbsEnclave` and
/// `verified = true` ONLY when `probe.supported && enclave_initialized && production_non_debug`.
/// Otherwise fails closed to `HardwareIsolationPosture::SoftwareOnly` with `verified = false`
/// and a clear diagnostic `details` message.
#[must_use]
pub fn posture_report_from_probe(
    probe: &VbsCapabilityProbe,
    enclave_initialized: bool,
    production_non_debug: bool,
) -> HardwareAttestationReport {
    let verified = probe.supported && enclave_initialized && production_non_debug;
    let posture = if verified {
        HardwareIsolationPosture::WindowsVbsEnclave
    } else {
        HardwareIsolationPosture::SoftwareOnly
    };
    let details = if verified || !probe.supported {
        probe.details.clone()
    } else if !production_non_debug {
        format!(
            "{} (downgraded to SoftwareOnly: debug enclave mode is not eligible for production hardware posture)",
            probe.details
        )
    } else {
        format!(
            "{} (downgraded to SoftwareOnly: hardware VBS enclave is not initialized/verified)",
            probe.details
        )
    };
    HardwareAttestationReport {
        posture,
        verified,
        platform: "windows".to_owned(),
        key_algorithm: "x25519-vbs-enclave".to_owned(),
        details,
    }
}

/// Low-level VBS enclave execution backend trait abstracted for Win32 VBS FFI and
/// deterministic software simulation tests.
pub trait VbsEnclaveBackend: Send + Sync + fmt::Debug {
    /// Returns `true` when VBS enclave support is available on this backend.
    fn is_vbs_supported(&self) -> bool;

    /// Returns `true` ONLY when keys are genuinely isolated inside a hardware-verified
    /// Win32 VBS enclave with a loaded signed enclave image.
    ///
    /// Software test doubles MUST ALWAYS return `false`.
    fn is_hardware_verified(&self) -> bool;

    /// Stable backend identifier for diagnostics.
    fn backend_name(&self) -> &'static str;

    /// Non-secret human-readable status summary.
    fn status_details(&self) -> String;

    /// Generates an X25519 device key inside the enclave and returns its public key.
    fn generate_x25519_key(&self, key_id: &str) -> Result<X25519PublicKey, SandboxError>;

    /// Unwraps a [`WrappedKeyEnvelope`] inside the enclave using `key_id` and returns the
    /// recovered symmetric key in a swap-pinned [`SecretBuffer`].
    fn unwrap_key_envelope(
        &self,
        key_id: &str,
        envelope: &WrappedKeyEnvelope,
        aad: &[u8],
    ) -> Result<SecretBuffer, SandboxError>;

    /// Derives a shared secret with `peer_public_key` using `key_id` inside the enclave.
    fn derive_shared_secret(
        &self,
        key_id: &str,
        peer_public_key: &[u8],
    ) -> Result<SecretBuffer, SandboxError>;

    /// Signs `challenge` using `key_id` inside the enclave.
    fn sign_challenge(&self, key_id: &str, challenge: &[u8]) -> Result<Vec<u8>, SandboxError>;

    /// Zeroizes and destroys all private keys currently held in the enclave.
    fn purge_all_keys(&self);
}

/// Production Win32 VBS enclave backend backed by `IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS)`,
/// `CreateEnclave`, `LoadEnclaveData`, `InitializeEnclave`, and dynamically loaded
/// `LoadEnclaveImageW`, `CallEnclave`, `TerminateEnclave`, and `DeleteEnclave`.
///
/// Strictly fails closed with [`SandboxError::HardwareKeyUnavailable`] when VBS is
/// unsupported on the host or when no signed VBS enclave DLL has been loaded.
pub struct Win32VbsEnclaveBackend {
    config: VbsEnclaveConfig,
    #[cfg(target_os = "windows")]
    handle: Mutex<Option<Win32VbsEnclaveHandle>>,
}

impl fmt::Debug for Win32VbsEnclaveBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Win32VbsEnclaveBackend")
            .field("config", &self.config)
            .field("enclave_loaded", &self.is_enclave_loaded())
            .finish_non_exhaustive()
    }
}

impl Default for Win32VbsEnclaveBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Win32VbsEnclaveBackend {
    /// Creates a new [`Win32VbsEnclaveBackend`] with default production configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(VbsEnclaveConfig::default())
    }

    /// Creates a [`Win32VbsEnclaveBackend`] with explicit [`VbsEnclaveConfig`].
    #[must_use]
    pub fn with_config(config: VbsEnclaveConfig) -> Self {
        Self {
            config,
            #[cfg(target_os = "windows")]
            handle: Mutex::new(None),
        }
    }

    /// Returns `true` if a signed VBS enclave DLL has been created, loaded, and initialized.
    #[must_use]
    pub fn is_enclave_loaded(&self) -> bool {
        #[cfg(target_os = "windows")]
        {
            match self.handle.lock() {
                Ok(g) => g.is_some(),
                Err(poisoned) => poisoned.into_inner().is_some(),
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            false
        }
    }

    /// Attempts to create, load, and initialize the signed VBS enclave DLL configured in
    /// `self.config.enclave_image_path`.
    ///
    /// Fails closed if `config.validate_production()` fails, VBS is unsupported, or the
    /// signed enclave DLL is missing or rejected by Windows VSM.
    pub fn initialize_enclave(&self) -> Result<(), SandboxError> {
        self.config.validate_production()?;
        #[cfg(target_os = "windows")]
        {
            let enclave = Win32VbsEnclaveHandle::create_and_initialize(&self.config)?;
            let mut guard = match self.handle.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            *guard = Some(enclave);
            Ok(())
        }

        #[cfg(not(target_os = "windows"))]
        {
            Err(SandboxError::HardwareKeyUnavailable(
                "Win32 VBS enclave initialization requires target_os = \"windows\"".to_owned(),
            ))
        }
    }

    /// Returns `true` strictly when signed VBS enclave cryptographic entry-point dispatch
    /// (`CallEnclave` bindings for key generation, unwrapping, ECDH, and signing) is wired
    /// and operational.
    ///
    /// Currently returns `false` while enclave crypto operations remain unimplemented stubs,
    /// guaranteeing [`VbsEnclaveBackend::is_hardware_verified`] never falsely reports verified
    /// hardware key isolation.
    #[must_use]
    pub const fn is_crypto_dispatch_operational(&self) -> bool {
        false
    }

    fn require_enclave_ready(&self) -> Result<(), SandboxError> {
        let probe = probe_vbs_enclave_support();
        if !probe.supported {
            return Err(SandboxError::HardwareKeyUnavailable(probe.details));
        }
        if !self.is_enclave_loaded() {
            return Err(SandboxError::HardwareKeyUnavailable(
                "VBS is supported on this host, but no signed Veil VBS enclave DLL image is loaded"
                    .to_owned(),
            ));
        }
        Err(SandboxError::HardwareKeyUnavailable(
            "signed Veil VBS enclave entry-point dispatch requires a provisioned VBS enclave DLL"
                .to_owned(),
        ))
    }
}

impl VbsEnclaveBackend for Win32VbsEnclaveBackend {
    fn is_vbs_supported(&self) -> bool {
        probe_vbs_enclave_support().supported
    }

    fn is_hardware_verified(&self) -> bool {
        self.is_vbs_supported()
            && self.is_enclave_loaded()
            && !self.config.allow_debug
            && self.is_crypto_dispatch_operational()
    }

    fn backend_name(&self) -> &'static str {
        "win32-vbs-enclave"
    }

    fn status_details(&self) -> String {
        let probe = probe_vbs_enclave_support();
        if !probe.supported {
            return probe.details;
        }
        if self.config.allow_debug {
            return "Windows VBS supported by host, but allow_debug = true is prohibited for production hardware posture"
                .to_owned();
        }
        if self.is_enclave_loaded() {
            if self.is_crypto_dispatch_operational() {
                "Windows VBS enclave active and initialized via Win32 enclave APIs".to_owned()
            } else {
                "Windows VBS enclave DLL loaded, but enclave cryptographic entry-point dispatch is not yet operational; posture downgraded to software_only"
                    .to_owned()
            }
        } else {
            "Windows VBS supported by host (IsEnclaveTypeSupported = true), awaiting signed enclave DLL and crypto entry-point dispatch; posture downgraded to software_only"
                .to_owned()
        }
    }

    fn generate_x25519_key(&self, _key_id: &str) -> Result<X25519PublicKey, SandboxError> {
        self.require_enclave_ready()?;
        Err(SandboxError::HardwareKeyUnavailable(
            "VBS enclave unavailable".to_owned(),
        ))
    }

    fn unwrap_key_envelope(
        &self,
        _key_id: &str,
        _envelope: &WrappedKeyEnvelope,
        _aad: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        self.require_enclave_ready()?;
        Err(SandboxError::HardwareKeyUnavailable(
            "VBS enclave unavailable".to_owned(),
        ))
    }

    fn derive_shared_secret(
        &self,
        _key_id: &str,
        _peer_public_key: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        self.require_enclave_ready()?;
        Err(SandboxError::HardwareKeyUnavailable(
            "VBS enclave unavailable".to_owned(),
        ))
    }

    fn sign_challenge(&self, _key_id: &str, _challenge: &[u8]) -> Result<Vec<u8>, SandboxError> {
        self.require_enclave_ready()?;
        Err(SandboxError::HardwareKeyUnavailable(
            "VBS enclave unavailable".to_owned(),
        ))
    }

    fn purge_all_keys(&self) {
        #[cfg(target_os = "windows")]
        {
            let mut guard = match self.handle.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            drop(guard.take());
        }
    }
}

struct SimulatedEnclaveKeyEntry {
    x25519: X25519SecretKey,
    ecdh_context_seed: SecretBuffer,
    signing_seed: SecretBuffer,
}

impl SimulatedEnclaveKeyEntry {
    fn purge(&mut self) {
        self.x25519.purge();
        self.ecdh_context_seed.purge();
        self.signing_seed.purge();
    }
}

impl Drop for SimulatedEnclaveKeyEntry {
    fn drop(&mut self) {
        self.purge();
    }
}

/// Non-production software simulation of a VBS enclave backend for deterministic
/// cross-platform testing of key-envelope unwrapping, AAD binding, posture routing,
/// and [`PurgeRegistry`] key zeroization.
///
/// # Security Notice
/// This test double stores keys in swap-pinned process memory (`MemoryLockPolicy::BestEffort`)
/// rather than a VSM VTL1 enclave. It **ALWAYS** reports `is_hardware_verified() == false`
/// and `HardwareAttestationReport.verified == false` so it can never spoof hardware isolation.
pub struct SimulatedVbsEnclaveBackend {
    simulated_supported: bool,
    keys: Mutex<HashMap<String, SimulatedEnclaveKeyEntry>>,
}

impl fmt::Debug for SimulatedVbsEnclaveBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_count = match self.keys.lock() {
            Ok(g) => g.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        };
        f.debug_struct("SimulatedVbsEnclaveBackend")
            .field("simulated_supported", &self.simulated_supported)
            .field("hardware_verified", &false)
            .field("key_count", &key_count)
            .finish_non_exhaustive()
    }
}

impl Default for SimulatedVbsEnclaveBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SimulatedVbsEnclaveBackend {
    /// Creates a software test double simulating a VBS-capable host.
    ///
    /// Always reports `verified == false` in attestation reports because keys reside in
    /// software process memory rather than hardware VTL1.
    #[must_use]
    pub fn new() -> Self {
        Self {
            simulated_supported: true,
            keys: Mutex::new(HashMap::new()),
        }
    }

    /// Creates a software test double simulating a host without VBS support.
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            simulated_supported: false,
            keys: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the number of keys currently held in the simulated enclave keystore.
    #[must_use]
    pub fn key_count(&self) -> usize {
        match self.keys.lock() {
            Ok(g) => g.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    fn ensure_supported(&self) -> Result<(), SandboxError> {
        if !self.simulated_supported {
            return Err(SandboxError::HardwareKeyUnavailable(
                "simulated VBS enclave is unavailable on this host".to_owned(),
            ));
        }
        Ok(())
    }
}

impl Drop for SimulatedVbsEnclaveBackend {
    fn drop(&mut self) {
        self.purge_all_keys();
    }
}

impl VbsEnclaveBackend for SimulatedVbsEnclaveBackend {
    fn is_vbs_supported(&self) -> bool {
        self.simulated_supported
    }

    fn is_hardware_verified(&self) -> bool {
        false
    }

    fn backend_name(&self) -> &'static str {
        "simulated-vbs-enclave"
    }

    fn status_details(&self) -> String {
        if self.simulated_supported {
            "simulated VBS enclave (software test double — not hardware isolated)".to_owned()
        } else {
            "simulated VBS enclave unavailable (software test double — SoftwareOnly fallback)"
                .to_owned()
        }
    }

    fn generate_x25519_key(&self, key_id: &str) -> Result<X25519PublicKey, SandboxError> {
        self.ensure_supported()?;
        if key_id.trim().is_empty() {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "key_id must not be empty".to_owned(),
            ));
        }

        let x25519 = X25519SecretKey::generate(MemoryLockPolicy::BestEffort)?;
        let public_key = x25519.public_key()?;
        let ecdh_context_seed = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
        let signing_seed = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;

        let mut guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(
            key_id.to_owned(),
            SimulatedEnclaveKeyEntry {
                x25519,
                ecdh_context_seed,
                signing_seed,
            },
        );

        Ok(public_key)
    }

    fn unwrap_key_envelope(
        &self,
        key_id: &str,
        envelope: &WrappedKeyEnvelope,
        aad: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        self.ensure_supported()?;
        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = guard.get(key_id).ok_or_else(|| {
            SandboxError::HardwareKeyOperationFailed(format!(
                "unknown VBS enclave key_id `{key_id}`"
            ))
        })?;

        let unwrapped =
            unwrap_key_with_policy(envelope, &entry.x25519, aad, MemoryLockPolicy::BestEffort)?;
        Ok(unwrapped)
    }

    fn derive_shared_secret(
        &self,
        key_id: &str,
        peer_public_key: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        self.ensure_supported()?;
        let peer_pk = X25519PublicKey::try_from_slice(peer_public_key)?;
        if peer_pk.as_bytes().iter().all(|&b| b == 0) {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "peer_public_key must not be the all-zero low-order point".to_owned(),
            ));
        }

        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = guard.get(key_id).ok_or_else(|| {
            SandboxError::HardwareKeyOperationFailed(format!(
                "unknown VBS enclave key_id `{key_id}`"
            ))
        })?;

        let derived = derive_subkey(
            &entry.ecdh_context_seed,
            Some(peer_pk.as_bytes()),
            b"veil-vbs-enclave-shared-secret-v1",
            32,
            MemoryLockPolicy::BestEffort,
        )?;
        Ok(derived)
    }

    fn sign_challenge(&self, key_id: &str, challenge: &[u8]) -> Result<Vec<u8>, SandboxError> {
        self.ensure_supported()?;
        if challenge.is_empty() {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "challenge must not be empty".to_owned(),
            ));
        }

        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = guard.get(key_id).ok_or_else(|| {
            SandboxError::HardwareKeyOperationFailed(format!(
                "unknown VBS enclave key_id `{key_id}`"
            ))
        })?;

        let mut sig_buf = derive_subkey(
            &entry.signing_seed,
            Some(challenge),
            b"veil-vbs-enclave-challenge-sig-v1",
            32,
            MemoryLockPolicy::NoLock,
        )?;
        let out = sig_buf.try_as_slice()?.to_vec();
        sig_buf.zeroize();
        Ok(out)
    }

    fn purge_all_keys(&self) {
        let mut guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        for (_, mut entry) in guard.drain() {
            entry.purge();
        }
    }
}

/// Windows VBS Enclave [`HardwareKeyProvider`] supporting X25519 envelope unwrapping,
/// [`PurgeRegistry`] key wiping, and `veil-server` ABAC posture payload generation.
#[derive(Debug, Clone)]
pub struct VbsEnclaveKeyProvider {
    backend: Arc<dyn VbsEnclaveBackend>,
}

impl Default for VbsEnclaveKeyProvider {
    fn default() -> Self {
        Self::system_default()
    }
}

impl VbsEnclaveKeyProvider {
    /// Constructs the production provider backed by [`Win32VbsEnclaveBackend`].
    #[must_use]
    pub fn system_default() -> Self {
        Self {
            backend: Arc::new(Win32VbsEnclaveBackend::new()),
        }
    }

    /// Constructs a [`VbsEnclaveKeyProvider`] with an explicit [`VbsEnclaveBackend`].
    #[must_use]
    pub fn with_backend(backend: Arc<dyn VbsEnclaveBackend>) -> Self {
        Self { backend }
    }

    /// Returns the name of the active [`VbsEnclaveBackend`].
    #[must_use]
    pub fn backend_name(&self) -> &'static str {
        self.backend.backend_name()
    }

    /// Unwraps `envelope` using private key `key_id` inside the VBS enclave backend,
    /// returning the recovered symmetric key in a swap-pinned [`SecretBuffer`].
    pub fn unwrap_key_envelope(
        &self,
        key_id: &str,
        envelope: &WrappedKeyEnvelope,
        aad: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        self.backend.unwrap_key_envelope(key_id, envelope, aad)
    }

    /// Immediately purges all private keys held in the underlying VBS enclave backend.
    pub fn purge_all_keys(&self) {
        self.backend.purge_all_keys();
    }

    /// Registers a [`PurgeRegistry`] cleanup hook that purges all VBS enclave keys whenever
    /// a session lock, logout, or termination purge triggers.
    #[must_use]
    pub fn register_with_purge_registry(&self, registry: &PurgeRegistry) -> u64 {
        let backend = Arc::clone(&self.backend);
        registry.register_hook(move |_reason| {
            backend.purge_all_keys();
        })
    }

    /// Builds a validated [`ServerHardwarePostureUpdatePayload`] matching `veil-server`'s
    /// `PUT /v1/admin/devices/{device_id}/hardware-posture` contract.
    ///
    /// Strictly emits `HardwareIsolationPosture::WindowsVbsEnclave` ONLY when
    /// [`HardwareKeyProvider::is_hardware_backed`] is `true`; otherwise fails closed to
    /// `HardwareIsolationPosture::SoftwareOnly`.
    pub fn server_posture_update_payload(
        &self,
        attestation_reference: Option<String>,
    ) -> Result<ServerHardwarePostureUpdatePayload, SandboxError> {
        ServerHardwarePostureUpdatePayload::new(self.detect_capability(), attestation_reference)
    }
}

impl HardwareKeyProvider for VbsEnclaveKeyProvider {
    fn detect_capability(&self) -> HardwareIsolationPosture {
        if self.is_hardware_backed() {
            HardwareIsolationPosture::WindowsVbsEnclave
        } else {
            HardwareIsolationPosture::SoftwareOnly
        }
    }

    fn posture_report(&self) -> HardwareAttestationReport {
        let probe = VbsCapabilityProbe {
            supported: self.backend.is_vbs_supported(),
            enclave_type: ENCLAVE_TYPE_VBS_ID,
            details: self.backend.status_details(),
        };
        posture_report_from_probe(&probe, self.backend.is_hardware_verified(), true)
    }

    fn generate_device_key(&self, key_id: &str) -> Result<HardwareKeyHandle, SandboxError> {
        let pubkey = self.backend.generate_x25519_key(key_id)?;
        Ok(HardwareKeyHandle {
            key_id: key_id.to_owned(),
            algorithm: "x25519-vbs-enclave".to_owned(),
            public_key_bytes: pubkey.as_bytes().to_vec(),
            hardware_backed: self.is_hardware_backed(),
        })
    }

    fn derive_shared_secret(
        &self,
        key_id: &str,
        peer_public_key: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        self.backend.derive_shared_secret(key_id, peer_public_key)
    }

    fn sign_challenge(&self, key_id: &str, challenge: &[u8]) -> Result<Vec<u8>, SandboxError> {
        self.backend.sign_challenge(key_id, challenge)
    }

    fn is_hardware_backed(&self) -> bool {
        self.backend.is_vbs_supported() && self.backend.is_hardware_verified()
    }
}

/// Active RAII Win32 VBS enclave handle (exported on Windows targets).
#[cfg(target_os = "windows")]
pub use win32_vbs::Win32VbsEnclaveHandle;

#[cfg(target_os = "windows")]
mod win32_vbs {
    use core::ffi::c_void;
    use core::fmt;
    use core::mem::size_of;
    use core::ptr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows_sys::Win32::Foundation::{BOOL, HANDLE};
    use windows_sys::Win32::System::Environment::{
        CreateEnclave, InitializeEnclave, IsEnclaveTypeSupported, LoadEnclaveData,
    };
    use windows_sys::Win32::System::SystemServices::ENCLAVE_TYPE_VBS;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use crate::error::SandboxError;

    use super::{
        ENCLAVE_TYPE_VBS_ID, EnclaveCreateInfoVbs, EnclaveInitInfoVbs, VbsCapabilityProbe,
        VbsEnclaveConfig,
    };

    type LoadEnclaveImageWFn = unsafe extern "system" fn(*mut c_void, *const u16) -> BOOL;
    type DeleteEnclaveFn = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type TerminateEnclaveFn = unsafe extern "system" fn(*mut c_void, BOOL) -> BOOL;
    type CallEnclaveFn =
        unsafe extern "system" fn(*const c_void, *const c_void, BOOL, *mut *mut c_void) -> BOOL;

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    // SAFETY: `LoadLibraryExW`, `GetProcAddress`, and `FreeLibrary` are core Win32 `kernel32.dll`
    // exports with the stable C ABI signatures declared below.
    #[allow(unsafe_code)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> BOOL;
    }

    pub(super) fn probe_vbs_support_win32() -> VbsCapabilityProbe {
        let supported = os_is_vbs_enclave_supported();
        let details = if supported {
            "IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS) returned true on this Windows host".to_owned()
        } else {
            format!(
                "IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS) returned false (OS error: {})",
                io::Error::last_os_error()
            )
        };
        VbsCapabilityProbe {
            supported,
            enclave_type: ENCLAVE_TYPE_VBS_ID,
            details,
        }
    }

    struct DynamicLibraryGuard {
        module: *mut c_void,
    }

    impl Drop for DynamicLibraryGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.module.is_null() {
                let module = self.module;
                self.module = ptr::null_mut();
                // SAFETY: `module` was returned by `LoadLibraryExW` and has not yet been freed.
                let _ = unsafe { FreeLibrary(module) };
            }
        }
    }

    struct VbsDynamicApi {
        _enclave_lib: DynamicLibraryGuard,
        _vertdll_lib: DynamicLibraryGuard,
        load_enclave_image_w: LoadEnclaveImageWFn,
        delete_enclave: DeleteEnclaveFn,
        terminate_enclave: TerminateEnclaveFn,
        call_enclave: CallEnclaveFn,
    }

    impl VbsDynamicApi {
        fn resolve() -> Result<Self, SandboxError> {
            let enclave_lib = load_library_system32("kernelbase.dll")
                .or_else(|_| load_library_system32("api-ms-win-core-enclave-l1-1-1.dll"))?;
            let vertdll_lib = load_library_system32("vertdll.dll")?;

            let load_sym = get_proc_address_checked(enclave_lib.module, b"LoadEnclaveImageW\0")?;
            let delete_sym = get_proc_address_checked(enclave_lib.module, b"DeleteEnclave\0")?;
            let term_sym = get_proc_address_checked(vertdll_lib.module, b"TerminateEnclave\0")?;
            let call_sym = get_proc_address_checked(vertdll_lib.module, b"CallEnclave\0")?;

            Ok(Self {
                _enclave_lib: enclave_lib,
                _vertdll_lib: vertdll_lib,
                load_enclave_image_w: transmute_load_enclave_image(load_sym),
                delete_enclave: transmute_delete_enclave(delete_sym),
                terminate_enclave: transmute_terminate_enclave(term_sym),
                call_enclave: transmute_call_enclave(call_sym),
            })
        }
    }

    /// RAII handle owning a created and initialized Windows VBS enclave.
    ///
    /// Calls `TerminateEnclave(base, 1)` (only when initialized) followed by `DeleteEnclave(base)`
    /// on [`Drop`].
    pub struct Win32VbsEnclaveHandle {
        base_address: *mut c_void,
        api: VbsDynamicApi,
        initialized: bool,
    }

    // SAFETY: The VBS enclave base address and loaded DLL handles belong to the current process
    // address space and may be terminated/deleted from any thread while synchronized via Mutex.
    #[allow(unsafe_code)]
    unsafe impl Send for Win32VbsEnclaveHandle {}

    impl fmt::Debug for Win32VbsEnclaveHandle {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Win32VbsEnclaveHandle")
                .field("allocated", &(!self.base_address.is_null()))
                .field("initialized", &self.initialized)
                .finish_non_exhaustive()
        }
    }

    impl Win32VbsEnclaveHandle {
        /// Creates, loads the configured signed VBS enclave DLL image into, and initializes a
        /// production Win32 VBS enclave.
        pub fn create_and_initialize(config: &VbsEnclaveConfig) -> Result<Self, SandboxError> {
            config.validate_production()?;
            if !os_is_vbs_enclave_supported() {
                return Err(SandboxError::HardwareKeyUnavailable(
                    "IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS) returned false".to_owned(),
                ));
            }
            let image_path = config.enclave_image_path.as_deref().ok_or_else(|| {
                SandboxError::HardwareKeyUnavailable(
                    "VbsEnclaveConfig.enclave_image_path must specify a signed VBS enclave DLL"
                        .to_owned(),
                )
            })?;

            let api = VbsDynamicApi::resolve()?;
            let create_info = config.to_create_info();
            let current_process = os_get_current_process();

            let base_address = os_create_vbs_enclave(
                current_process,
                config.enclave_size_bytes,
                config.initial_commit_bytes,
                &create_info,
            )?;

            let mut handle = Self {
                base_address,
                api,
                initialized: false,
            };
            handle.load_image(image_path)?;
            let init_info = config.to_init_info();
            os_initialize_vbs_enclave(current_process, handle.base_address, &init_info)?;
            handle.initialized = true;
            Ok(handle)
        }

        /// Loads raw page data into the enclave via `LoadEnclaveData`.
        ///
        /// # Safety
        /// - `target_address` MUST be a valid, properly aligned address within this enclave's
        ///   reserved virtual address range (`[base_address, base_address + enclave_size_bytes)`)
        ///   with at least `data.len()` writable bytes remaining.
        /// - `page_protection` MUST be a valid Win32 enclave page protection constant accepted by
        ///   `LoadEnclaveData`.
        #[allow(unsafe_code)]
        pub unsafe fn load_data(
            &self,
            target_address: *const c_void,
            data: &[u8],
            page_protection: u32,
        ) -> Result<usize, SandboxError> {
            let current_process = os_get_current_process();
            // SAFETY: Caller upholds the `# Safety` contract for `target_address` and `page_protection`.
            unsafe { os_load_enclave_data(current_process, target_address, data, page_protection) }
        }

        /// Invokes an enclave routine via dynamically resolved `CallEnclave`.
        ///
        /// # Safety
        /// - This enclave handle MUST be initialized and live for the duration of the call.
        /// - `routine` MUST be a valid exported entry-point address inside this initialized VBS
        ///   enclave image.
        /// - `parameter` MUST satisfy the ABI, alignment, and lifetime requirements expected by
        ///   `routine`.
        #[allow(unsafe_code)]
        pub unsafe fn call_routine(
            &self,
            routine: *const c_void,
            parameter: *const c_void,
            wait_for_thread: bool,
        ) -> Result<*mut c_void, SandboxError> {
            if routine.is_null() {
                return Err(SandboxError::HardwareKeyOperationFailed(
                    "VBS enclave routine pointer must not be null".to_owned(),
                ));
            }
            // SAFETY: Caller upholds the `# Safety` contract for `routine` and `parameter`.
            unsafe { os_call_enclave(self.api.call_enclave, routine, parameter, wait_for_thread) }
        }

        fn load_image(&self, path: &Path) -> Result<(), SandboxError> {
            let wide: Vec<u16> = path
                .as_os_str()
                .encode_wide()
                .chain(core::iter::once(0))
                .collect();
            os_load_enclave_image(self.api.load_enclave_image_w, self.base_address, &wide)
        }
    }

    impl Drop for Win32VbsEnclaveHandle {
        fn drop(&mut self) {
            if !self.base_address.is_null() {
                let base = self.base_address;
                let was_initialized = self.initialized;
                self.base_address = ptr::null_mut();
                self.initialized = false;
                if was_initialized {
                    os_terminate_enclave(self.api.terminate_enclave, base);
                }
                os_delete_enclave(self.api.delete_enclave, base);
            }
        }
    }

    #[allow(unsafe_code)]
    fn os_is_vbs_enclave_supported() -> bool {
        // SAFETY: `IsEnclaveTypeSupported` is a read-only kernel32 capability query.
        unsafe { IsEnclaveTypeSupported(ENCLAVE_TYPE_VBS) != 0 }
    }

    #[allow(unsafe_code)]
    fn os_get_current_process() -> HANDLE {
        // SAFETY: `GetCurrentProcess` returns the calling process pseudo-handle.
        unsafe { GetCurrentProcess() }
    }

    #[allow(unsafe_code)]
    fn load_library_system32(dll_name: &str) -> Result<DynamicLibraryGuard, SandboxError> {
        let wide: Vec<u16> = dll_name.encode_utf16().chain(core::iter::once(0)).collect();
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 DLL name, `h_file` is null, and
        // `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts lookup strictly to `%SystemRoot%\System32`
        // to prevent DLL search-order hijacking.
        let module =
            unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(SandboxError::HardwareKeyUnavailable(format!(
                "failed to dynamically load `{dll_name}` from System32: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(DynamicLibraryGuard { module })
    }

    #[allow(unsafe_code)]
    fn get_proc_address_checked(
        module: *mut c_void,
        symbol_nul: &[u8],
    ) -> Result<*const c_void, SandboxError> {
        // SAFETY: `module` is an active loaded DLL handle and `symbol_nul` is NUL-terminated ASCII.
        let addr = unsafe { GetProcAddress(module, symbol_nul.as_ptr()) };
        if addr.is_null() {
            let name = String::from_utf8_lossy(symbol_nul);
            return Err(SandboxError::HardwareKeyUnavailable(format!(
                "Win32 enclave export `{}` unavailable: {}",
                name.trim_end_matches('\0'),
                io::Error::last_os_error()
            )));
        }
        Ok(addr)
    }

    #[allow(unsafe_code)]
    fn transmute_load_enclave_image(sym: *const c_void) -> LoadEnclaveImageWFn {
        // SAFETY: `sym` was resolved by `GetProcAddress` for `"LoadEnclaveImageW"` matching this exact ABI.
        unsafe { core::mem::transmute::<*const c_void, LoadEnclaveImageWFn>(sym) }
    }

    #[allow(unsafe_code)]
    fn transmute_delete_enclave(sym: *const c_void) -> DeleteEnclaveFn {
        // SAFETY: `sym` was resolved by `GetProcAddress` for `"DeleteEnclave"` matching this exact ABI.
        unsafe { core::mem::transmute::<*const c_void, DeleteEnclaveFn>(sym) }
    }

    #[allow(unsafe_code)]
    fn transmute_terminate_enclave(sym: *const c_void) -> TerminateEnclaveFn {
        // SAFETY: `sym` was resolved by `GetProcAddress` for `"TerminateEnclave"` matching this exact ABI.
        unsafe { core::mem::transmute::<*const c_void, TerminateEnclaveFn>(sym) }
    }

    #[allow(unsafe_code)]
    fn transmute_call_enclave(sym: *const c_void) -> CallEnclaveFn {
        // SAFETY: `sym` was resolved by `GetProcAddress` for `"CallEnclave"` matching this exact ABI.
        unsafe { core::mem::transmute::<*const c_void, CallEnclaveFn>(sym) }
    }

    #[allow(unsafe_code)]
    fn os_create_vbs_enclave(
        process: HANDLE,
        size: usize,
        initial_commit: usize,
        create_info: &EnclaveCreateInfoVbs,
    ) -> Result<*mut c_void, SandboxError> {
        let info_len = u32::try_from(size_of::<EnclaveCreateInfoVbs>()).unwrap_or(36);
        let mut enclave_error: u32 = 0;
        // SAFETY: `create_info` matches `ENCLAVE_CREATE_INFO_VBS` (36 bytes) and `enclave_error`
        // is a valid stack pointer for `CreateEnclave`.
        let base = unsafe {
            CreateEnclave(
                process,
                ptr::null(),
                size,
                initial_commit,
                ENCLAVE_TYPE_VBS,
                ptr::from_ref(create_info).cast(),
                info_len,
                &raw mut enclave_error,
            )
        };
        if base.is_null() {
            return Err(SandboxError::HardwareKeyUnavailable(format!(
                "CreateEnclave(ENCLAVE_TYPE_VBS) failed (os={}, enclave_error={enclave_error})",
                io::Error::last_os_error()
            )));
        }
        Ok(base)
    }

    #[allow(unsafe_code)]
    fn os_load_enclave_image(
        func: LoadEnclaveImageWFn,
        base: *mut c_void,
        image_path_wide: &[u16],
    ) -> Result<(), SandboxError> {
        // SAFETY: `base` is an uninitialized VBS enclave address and `image_path_wide` is NUL-terminated.
        let ok = unsafe { func(base, image_path_wide.as_ptr()) };
        if ok == 0 {
            return Err(SandboxError::HardwareKeyUnavailable(format!(
                "LoadEnclaveImageW failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    unsafe fn os_load_enclave_data(
        process: HANDLE,
        target_address: *const c_void,
        data: &[u8],
        page_protection: u32,
    ) -> Result<usize, SandboxError> {
        let mut written: usize = 0;
        let mut enclave_error: u32 = 0;
        // SAFETY: Caller guarantees `target_address` is valid inside this enclave; `data` is a
        // valid readable slice of length `data.len()` and out-pointers live on stack.
        let ok = unsafe {
            LoadEnclaveData(
                process,
                target_address,
                data.as_ptr().cast(),
                data.len(),
                page_protection,
                ptr::null(),
                0,
                &raw mut written,
                &raw mut enclave_error,
            )
        };
        if ok == 0 {
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "LoadEnclaveData failed (os={}, enclave_error={enclave_error})",
                io::Error::last_os_error()
            )));
        }
        Ok(written)
    }

    #[allow(unsafe_code)]
    fn os_initialize_vbs_enclave(
        process: HANDLE,
        base: *mut c_void,
        init_info: &EnclaveInitInfoVbs,
    ) -> Result<(), SandboxError> {
        let info_len = u32::try_from(size_of::<EnclaveInitInfoVbs>()).unwrap_or(8);
        let mut enclave_error: u32 = 0;
        // SAFETY: `base` is a loaded VBS enclave and `init_info` is the 8-byte `ENCLAVE_INIT_INFO_VBS`.
        let ok = unsafe {
            InitializeEnclave(
                process,
                base,
                ptr::from_ref(init_info).cast(),
                info_len,
                &raw mut enclave_error,
            )
        };
        if ok == 0 {
            return Err(SandboxError::HardwareKeyUnavailable(format!(
                "InitializeEnclave(ENCLAVE_TYPE_VBS) failed (os={}, enclave_error={enclave_error})",
                io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    unsafe fn os_call_enclave(
        func: CallEnclaveFn,
        routine: *const c_void,
        parameter: *const c_void,
        wait_for_thread: bool,
    ) -> Result<*mut c_void, SandboxError> {
        let mut return_value: *mut c_void = ptr::null_mut();
        // SAFETY: Caller guarantees `routine` is a valid entry point inside an initialized VBS
        // enclave and `parameter` satisfies its ABI contract.
        let ok = unsafe {
            func(
                routine,
                parameter,
                i32::from(wait_for_thread),
                &raw mut return_value,
            )
        };
        if ok == 0 {
            return Err(SandboxError::HardwareKeyOperationFailed(format!(
                "CallEnclave failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(return_value)
    }

    #[allow(unsafe_code)]
    fn os_terminate_enclave(func: TerminateEnclaveFn, base: *mut c_void) {
        // SAFETY: `base` is an owned VBS enclave base address being torn down on Drop.
        let _ = unsafe { func(base, 1) };
    }

    #[allow(unsafe_code)]
    fn os_delete_enclave(func: DeleteEnclaveFn, base: *mut c_void) {
        // SAFETY: `base` was terminated and is being deleted on Drop.
        let _ = unsafe { func(base) };
    }
}
