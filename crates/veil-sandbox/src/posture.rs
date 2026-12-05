//! Hardware isolation posture taxonomy and [`HardwareKeyProvider`] abstraction.
//!
//! Shared contract between Phase 3 Wave 1 (`#50`), Wave 2 Windows VBS Enclave (`#54`),
//! Wave 2 Apple Secure Enclave (`#57`), and `veil-server` ABAC hardware posture rules.

use core::fmt;
use core::str::FromStr;
use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use veil_crypto::{MemoryLockPolicy, SecretBuffer, derive_subkey, generate_symmetric_key};

use crate::error::SandboxError;

/// Canonical hardware/kernel isolation posture reported for ABAC policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareIsolationPosture {
    /// Standard software-only key handling (baseline fallback when no hardware enclave is active).
    #[default]
    SoftwareOnly,
    /// Windows Virtualization-Based Security (VBS) enclave-backed key isolation.
    WindowsVbsEnclave,
    /// Apple Secure Enclave non-exportable hardware key binding.
    AppleSecureEnclave,
    /// Linux kernel-hardened isolation (unprivileged namespaces, cgroups v2, seccomp-bpf, MAC).
    LinuxKernelHardened,
}

impl HardwareIsolationPosture {
    /// Returns the canonical wire / database `snake_case` representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SoftwareOnly => "software_only",
            Self::WindowsVbsEnclave => "windows_vbs_enclave",
            Self::AppleSecureEnclave => "apple_secure_enclave",
            Self::LinuxKernelHardened => "linux_kernel_hardened",
        }
    }

    /// Returns `true` when cryptographic keys are isolated inside a dedicated
    /// hardware enclave (Windows VBS or Apple Secure Enclave).
    #[must_use]
    pub const fn is_hardware_backed(self) -> bool {
        matches!(self, Self::WindowsVbsEnclave | Self::AppleSecureEnclave)
    }
}

impl fmt::Display for HardwareIsolationPosture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HardwareIsolationPosture {
    type Err = SandboxError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "software_only" => Ok(Self::SoftwareOnly),
            "windows_vbs_enclave" => Ok(Self::WindowsVbsEnclave),
            "apple_secure_enclave" => Ok(Self::AppleSecureEnclave),
            "linux_kernel_hardened" => Ok(Self::LinuxKernelHardened),
            other => Err(SandboxError::InvalidPolicy(format!(
                "unknown hardware isolation posture: `{other}`"
            ))),
        }
    }
}

/// Non-secret attestation summary describing the host's detected isolation posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareAttestationReport {
    /// Detected or attested isolation posture.
    pub posture: HardwareIsolationPosture,
    /// Whether the posture has been cryptographically or OS-verified.
    pub verified: bool,
    /// Host operating system / runtime identifier (e.g. `"windows"`, `"macos"`, `"linux"`).
    pub platform: String,
    /// Asymmetric or enclave key algorithm (e.g. `"x25519"`, `"p256-secure-enclave"`).
    pub key_algorithm: String,
    /// Human-readable non-secret diagnostic summary.
    pub details: String,
}

/// Public handle to a device key managed by a [`HardwareKeyProvider`].
///
/// Strictly contains public key bytes and non-secret metadata — never raw private key bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareKeyHandle {
    /// Logical key identifier within the provider.
    pub key_id: String,
    /// Cryptographic algorithm identifier.
    pub algorithm: String,
    /// Public key bytes suitable for enrollment or peer key exchange.
    pub public_key_bytes: Vec<u8>,
    /// Whether the private key is backed by non-exportable hardware isolation.
    pub hardware_backed: bool,
}

/// Cross-platform trait for hardware-backed or enclave-isolated device key operations.
///
/// Implemented by Wave 2 Windows VBS (`#54`), macOS Secure Enclave (`#57`), and
/// [`MockHardwareKeyProvider`] for deterministic cross-platform testing.
pub trait HardwareKeyProvider: Send + Sync + fmt::Debug {
    /// Probes runtime hardware/kernel capability and returns the detected posture.
    fn detect_capability(&self) -> HardwareIsolationPosture;

    /// Produces a non-secret [`HardwareAttestationReport`] describing the active posture.
    fn posture_report(&self) -> HardwareAttestationReport;

    /// Generates (or loads) a non-exportable device key identified by `key_id`
    /// and returns its public handle.
    fn generate_device_key(&self, key_id: &str) -> Result<HardwareKeyHandle, SandboxError>;

    /// Derives a shared secret inside the provider using `key_id` and `peer_public_key`,
    /// returning the result in a swap-pinned, zeroizing [`SecretBuffer`].
    fn derive_shared_secret(
        &self,
        key_id: &str,
        peer_public_key: &[u8],
    ) -> Result<SecretBuffer, SandboxError>;

    /// Signs `challenge` using the non-exportable private key `key_id`.
    fn sign_challenge(&self, key_id: &str, challenge: &[u8]) -> Result<Vec<u8>, SandboxError>;

    /// Returns `true` if private keys managed by this provider are hardware-backed.
    fn is_hardware_backed(&self) -> bool;
}

/// Deterministic in-memory test double implementing [`HardwareKeyProvider`].
///
/// Stores generated key seeds strictly in swap-pinned/zeroizing [`SecretBuffer`]s
/// inside an internal map so private keys are never exported and are zeroized on drop.
pub struct MockHardwareKeyProvider {
    posture: HardwareIsolationPosture,
    verified: bool,
    available: bool,
    platform: String,
    algorithm: String,
    keys: Mutex<HashMap<String, SecretBuffer>>,
}

impl fmt::Debug for MockHardwareKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_count = match self.keys.lock() {
            Ok(g) => g.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        };
        f.debug_struct("MockHardwareKeyProvider")
            .field("posture", &self.posture)
            .field("verified", &self.verified)
            .field("available", &self.available)
            .field("platform", &self.platform)
            .field("algorithm", &self.algorithm)
            .field("key_count", &key_count)
            .finish()
    }
}

impl MockHardwareKeyProvider {
    /// Creates an available mock provider advertising `posture`.
    #[must_use]
    pub fn new(posture: HardwareIsolationPosture) -> Self {
        let (platform, algorithm) = match posture {
            HardwareIsolationPosture::SoftwareOnly => ("mock-software", "x25519"),
            HardwareIsolationPosture::WindowsVbsEnclave => ("windows", "x25519-vbs-enclave"),
            HardwareIsolationPosture::AppleSecureEnclave => ("macos", "p256-secure-enclave"),
            HardwareIsolationPosture::LinuxKernelHardened => ("linux", "x25519-kernel-hardened"),
        };
        Self {
            posture,
            verified: posture != HardwareIsolationPosture::SoftwareOnly,
            available: true,
            platform: platform.to_owned(),
            algorithm: algorithm.to_owned(),
            keys: Mutex::new(HashMap::new()),
        }
    }

    /// Creates a mock provider simulating unavailable hardware isolation.
    #[must_use]
    pub fn unavailable(posture: HardwareIsolationPosture) -> Self {
        let mut provider = Self::new(posture);
        provider.available = false;
        provider.verified = false;
        provider
    }

    /// Configures whether the mock attestation report is marked `verified`.
    #[must_use]
    pub const fn with_verified(mut self, verified: bool) -> Self {
        self.verified = verified;
        self
    }

    /// Returns the number of keys currently held in the mock keystore.
    #[must_use]
    pub fn key_count(&self) -> usize {
        match self.keys.lock() {
            Ok(g) => g.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    fn ensure_available(&self) -> Result<(), SandboxError> {
        if !self.available {
            return Err(SandboxError::HardwareKeyUnavailable(format!(
                "mock hardware provider for {} is unavailable",
                self.posture.as_str()
            )));
        }
        Ok(())
    }
}

impl HardwareKeyProvider for MockHardwareKeyProvider {
    fn detect_capability(&self) -> HardwareIsolationPosture {
        if self.available {
            self.posture
        } else {
            HardwareIsolationPosture::SoftwareOnly
        }
    }

    fn posture_report(&self) -> HardwareAttestationReport {
        let posture = self.detect_capability();
        HardwareAttestationReport {
            posture,
            verified: self.available && self.verified,
            platform: self.platform.clone(),
            key_algorithm: self.algorithm.clone(),
            details: if self.available {
                format!("mock provider active with posture {}", posture.as_str())
            } else {
                format!(
                    "requested {} unavailable; degraded to software_only",
                    self.posture.as_str()
                )
            },
        }
    }

    fn generate_device_key(&self, key_id: &str) -> Result<HardwareKeyHandle, SandboxError> {
        self.ensure_available()?;
        if key_id.trim().is_empty() {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "key_id must not be empty".to_owned(),
            ));
        }

        let seed = generate_symmetric_key(MemoryLockPolicy::NoLock)?;
        let pub_derived = derive_subkey(
            &seed,
            Some(key_id.as_bytes()),
            b"veil-mock-hardware-pubkey-v1",
            32,
            MemoryLockPolicy::NoLock,
        )?;
        let public_key_bytes = pub_derived.as_slice().to_vec();

        let mut guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(key_id.to_owned(), seed);

        Ok(HardwareKeyHandle {
            key_id: key_id.to_owned(),
            algorithm: self.algorithm.clone(),
            public_key_bytes,
            hardware_backed: self.is_hardware_backed(),
        })
    }

    fn derive_shared_secret(
        &self,
        key_id: &str,
        peer_public_key: &[u8],
    ) -> Result<SecretBuffer, SandboxError> {
        self.ensure_available()?;
        if peer_public_key.len() < 32 {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "peer_public_key must be at least 32 bytes".to_owned(),
            ));
        }

        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let key_seed = guard.get(key_id).ok_or_else(|| {
            SandboxError::HardwareKeyOperationFailed(format!("unknown key_id `{key_id}`"))
        })?;

        let derived = derive_subkey(
            key_seed,
            Some(peer_public_key),
            b"veil-mock-hardware-shared-secret-v1",
            32,
            MemoryLockPolicy::BestEffort,
        )?;
        Ok(derived)
    }

    fn sign_challenge(&self, key_id: &str, challenge: &[u8]) -> Result<Vec<u8>, SandboxError> {
        self.ensure_available()?;
        if challenge.is_empty() {
            return Err(SandboxError::HardwareKeyOperationFailed(
                "challenge must not be empty".to_owned(),
            ));
        }

        let guard = match self.keys.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let key_seed = guard.get(key_id).ok_or_else(|| {
            SandboxError::HardwareKeyOperationFailed(format!("unknown key_id `{key_id}`"))
        })?;

        let sig = derive_subkey(
            key_seed,
            Some(challenge),
            b"veil-mock-hardware-challenge-sig-v1",
            32,
            MemoryLockPolicy::NoLock,
        )?;
        Ok(sig.as_slice().to_vec())
    }

    fn is_hardware_backed(&self) -> bool {
        self.available && self.posture.is_hardware_backed()
    }
}
