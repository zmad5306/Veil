//! Hardware isolation posture taxonomy and [`HardwareKeyProvider`] abstraction.
//!
//! Shared contract between Phase 3 Wave 1 (`#50`), Wave 2 Windows VBS Enclave (`#54`),
//! Wave 2 Apple Secure Enclave (`#57`), and `veil-server` ABAC hardware posture rules.

use core::fmt;
use core::str::FromStr;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use veil_crypto::{MemoryLockPolicy, SecretBuffer, derive_subkey, generate_symmetric_key};

use crate::error::SandboxError;
use crate::executor::{
    OsPipeSandboxExecutor, SandboxCapabilities, SandboxExecutor, SandboxPlatform,
};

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

// ---------------------------------------------------------------------------
// Cross-Platform Sandbox Confinement Posture & Platform Executor Factory
// ---------------------------------------------------------------------------

/// Active OS sandbox confinement tier selected for worker execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxConfinementTier {
    /// Linux unprivileged user/mount/PID/network namespaces with `pivot_root` and `seccomp-bpf`.
    LinuxNamespaces,
    /// macOS App Sandbox container inheritance or strict Seatbelt (`sandbox-exec`) profile.
    MacosAppSandbox,
    /// Windows zero-capability `AppContainer` with Job Object and 64-bit process mitigations.
    WindowsAppContainer,
    /// Cross-platform OS anonymous pipe + process-group/Job-Object teardown only (no OS sandbox).
    OsPipeOnly,
    /// Deterministic in-process mock executor used in unit/integration tests.
    Mock,
}

impl SandboxConfinementTier {
    /// Returns the canonical `snake_case` wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxNamespaces => "linux_namespaces",
            Self::MacosAppSandbox => "macos_app_sandbox",
            Self::WindowsAppContainer => "windows_appcontainer",
            Self::OsPipeOnly => "os_pipe_only",
            Self::Mock => "mock",
        }
    }

    /// Returns `true` when worker processes execute inside a native OS sandbox boundary.
    #[must_use]
    pub const fn is_os_sandboxed(self) -> bool {
        matches!(
            self,
            Self::LinuxNamespaces | Self::MacosAppSandbox | Self::WindowsAppContainer
        )
    }
}

impl fmt::Display for SandboxConfinementTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Policy governing whether hosts without OS-level sandbox confinement may degrade to
/// [`SandboxConfinementTier::OsPipeOnly`] or must fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEnforcementMode {
    /// Uses the native OS sandbox when available and degrades honestly to [`OsPipeSandboxExecutor`]
    /// (reporting downgraded capabilities) when kernel/host sandbox primitives are unavailable.
    #[default]
    PlatformAdaptive,
    /// Fails closed whenever a native OS sandbox boundary cannot be enforced on the host.
    StrictFailClosed,
}

impl SandboxEnforcementMode {
    /// Returns the canonical `snake_case` wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PlatformAdaptive => "platform_adaptive",
            Self::StrictFailClosed => "strict_fail_closed",
        }
    }
}

impl fmt::Display for SandboxEnforcementMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Non-secret summary of the host's detected OS sandbox availability, active executor,
/// honest isolation capabilities, and hardware/kernel attestation posture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxHostPosture {
    /// Detected runtime operating system platform.
    pub platform: SandboxPlatform,
    /// `true` when native OS-level sandbox confinement is genuinely available on this host.
    pub os_sandbox_available: bool,
    /// Confinement tier that will be active for newly spawned workers.
    pub active_tier: SandboxConfinementTier,
    /// Stable human-readable name of the active [`SandboxExecutor`].
    pub active_executor_name: String,
    /// Honest isolation capabilities enforced by the active executor on this host.
    pub capabilities: SandboxCapabilities,
    /// Hardware or kernel isolation attestation report for ABAC and UI telemetry.
    pub hardware_attestation: HardwareAttestationReport,
    /// Non-secret human-readable diagnostic summary.
    pub details: String,
}

/// Probes the current host OS and returns an honest [`SandboxHostPosture`] describing
/// native sandbox availability, active confinement tier, capabilities, and hardware/kernel posture.
#[must_use]
pub fn probe_platform_sandbox_posture() -> SandboxHostPosture {
    #[cfg(target_os = "linux")]
    {
        probe_linux_sandbox_posture()
    }
    #[cfg(target_os = "macos")]
    {
        probe_macos_sandbox_posture()
    }
    #[cfg(target_os = "windows")]
    {
        probe_windows_sandbox_posture()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let fallback = OsPipeSandboxExecutor::new();
        SandboxHostPosture {
            platform: SandboxPlatform::current(),
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: fallback.name().to_owned(),
            capabilities: fallback.capabilities(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                platform: std::env::consts::OS.to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "no native OS sandbox backend available for this target".to_owned(),
            },
            details: "unsupported OS target; degraded to os-anonymous-pipe only".to_owned(),
        }
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_sandbox_posture() -> SandboxHostPosture {
    use crate::linux::{
        LinuxNamespaceConfig, assess_linux_isolation_posture, detect_linux_mac_status,
        is_seccomp_supported, probe_cgroup_v2_capabilities, probe_linux_namespace_capabilities,
    };

    let cfg = LinuxNamespaceConfig::hardened_default();
    let ns = probe_linux_namespace_capabilities();
    let cg = probe_cgroup_v2_capabilities(cfg.cgroup_parent.as_deref());
    let mac = detect_linux_mac_status();
    let seccomp = is_seccomp_supported();
    let hardware_attestation = assess_linux_isolation_posture(&ns, &cg, &mac, seccomp);

    let os_sandbox_available =
        ns.supported && ns.net_ns && ns.mount_ns && ns.pid_ns && ns.pivot_root_ready && seccomp;

    if os_sandbox_available {
        let capabilities = SandboxCapabilities {
            network_isolation: ns.supported && ns.net_ns && cfg.enable_net_ns,
            filesystem_isolation: ns.supported
                && ns.mount_ns
                && ns.pivot_root_ready
                && cfg.enable_mount_ns,
            pid_isolation: ns.supported && ns.pid_ns && cfg.enable_pid_ns,
            memory_limit: cg.can_enforce_limits() && cg.has_controller("memory"),
            cpu_quota: cg.can_enforce_limits() && cg.has_controller("cpu"),
            syscall_filtering: cfg.seccomp.is_some() && seccomp,
            hardware_key_isolation: false,
            anonymous_memory_pipe: true,
        };
        let details = format!(
            "Linux unprivileged namespaces + pivot_root + seccomp-bpf active (cgroups_v2_writable={}, mac={:?})",
            cg.can_enforce_limits(),
            mac.framework
        );
        SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: true,
            active_tier: SandboxConfinementTier::LinuxNamespaces,
            active_executor_name: "linux-namespaces".to_owned(),
            capabilities,
            hardware_attestation,
            details,
        }
    } else {
        let fallback = OsPipeSandboxExecutor::new();
        let details = format!(
            "Linux namespace/seccomp sandbox unavailable (unprivileged_userns={}, mount_ns={}, pid_ns={}, net_ns={}, pivot_root={}, seccomp={}); degraded to os-anonymous-pipe",
            ns.unprivileged_userns, ns.mount_ns, ns.pid_ns, ns.net_ns, ns.pivot_root_ready, seccomp
        );
        SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: fallback.name().to_owned(),
            capabilities: fallback.capabilities(),
            hardware_attestation,
            details,
        }
    }
}

#[cfg(target_os = "macos")]
fn probe_macos_sandbox_posture() -> SandboxHostPosture {
    use std::path::Path;

    use crate::macos::{AppleSecureEnclaveProvider, MacOsAppSandboxExecutor, MacOsSandboxMode};

    let exec = MacOsAppSandboxExecutor::new();
    let env = exec.effective_environment();
    let effective_mode = exec.resolve_effective_mode();
    let caps = exec.capabilities();
    let seatbelt_bin_present = Path::new("/usr/bin/sandbox-exec").is_file();
    let os_sandbox_available = caps.network_isolation
        && caps.filesystem_isolation
        && (effective_mode != MacOsSandboxMode::SeatbeltProfile || seatbelt_bin_present);
    let hardware_attestation = AppleSecureEnclaveProvider::new().posture_report();

    if os_sandbox_available {
        let details = format!(
            "macOS sandbox active (mode={effective_mode:?}, inside_app_sandbox={}, parent_denies_network={})",
            env.inside_app_sandbox, env.parent_denies_outbound_network
        );
        SandboxHostPosture {
            platform: SandboxPlatform::Macos,
            os_sandbox_available: true,
            active_tier: SandboxConfinementTier::MacosAppSandbox,
            active_executor_name: exec.name().to_owned(),
            capabilities: caps,
            hardware_attestation,
            details,
        }
    } else {
        let fallback = OsPipeSandboxExecutor::new();
        let details = format!(
            "macOS OS sandbox unavailable (mode={effective_mode:?}, inside_app_sandbox={}, parent_denies_network={}, sandbox_exec_present={seatbelt_bin_present}); degraded to os-anonymous-pipe",
            env.inside_app_sandbox, env.parent_denies_outbound_network
        );
        SandboxHostPosture {
            platform: SandboxPlatform::Macos,
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: fallback.name().to_owned(),
            capabilities: fallback.capabilities(),
            hardware_attestation,
            details,
        }
    }
}

#[cfg(target_os = "windows")]
fn probe_windows_sandbox_posture() -> SandboxHostPosture {
    use crate::windows::{
        AppContainerSandboxExecutor, OsWsbHostProbe, VbsEnclaveKeyProvider, WsbAvailability,
        WsbHostProbe,
    };

    let exec = AppContainerSandboxExecutor::new();
    let caps = exec.capabilities();
    let wsb = OsWsbHostProbe::new().probe();
    let hardware_attestation = VbsEnclaveKeyProvider::system_default().posture_report();
    let wsb_summary = match wsb {
        WsbAvailability::Available { .. } => "available",
        WsbAvailability::Unavailable { .. } => "unavailable",
    };
    let details = format!(
        "Windows zero-capability AppContainer + Job Object active (wsb={wsb_summary}, vbs_verified={})",
        hardware_attestation.verified
    );
    SandboxHostPosture {
        platform: SandboxPlatform::Windows,
        os_sandbox_available: true,
        active_tier: SandboxConfinementTier::WindowsAppContainer,
        active_executor_name: exec.name().to_owned(),
        capabilities: caps,
        hardware_attestation,
        details,
    }
}

/// Probes host sandbox posture and constructs the corresponding platform [`SandboxExecutor`].
///
/// - When native OS sandbox confinement is available, returns the platform-native executor
///   (`LinuxNamespaceSandboxExecutor`, `MacOsAppSandboxExecutor`, or `AppContainerSandboxExecutor`).
/// - When native OS sandbox confinement is unavailable:
///   - In [`SandboxEnforcementMode::PlatformAdaptive`], returns [`OsPipeSandboxExecutor`] along
///     with an honest [`SandboxHostPosture`] reporting [`SandboxConfinementTier::OsPipeOnly`]
///     and downgraded capabilities.
///   - In [`SandboxEnforcementMode::StrictFailClosed`], fails closed with
///     [`SandboxError::SpawnFailed`].
pub fn create_platform_sandbox_executor(
    mode: SandboxEnforcementMode,
) -> Result<(Arc<dyn SandboxExecutor>, SandboxHostPosture), SandboxError> {
    let posture = probe_platform_sandbox_posture();
    if posture.os_sandbox_available {
        #[cfg(target_os = "linux")]
        {
            let exec: Arc<dyn SandboxExecutor> =
                Arc::new(crate::linux::LinuxNamespaceSandboxExecutor::default());
            return Ok((exec, posture));
        }
        #[cfg(target_os = "macos")]
        {
            let exec: Arc<dyn SandboxExecutor> =
                Arc::new(crate::macos::MacOsAppSandboxExecutor::new());
            return Ok((exec, posture));
        }
        #[cfg(target_os = "windows")]
        {
            let exec: Arc<dyn SandboxExecutor> =
                Arc::new(crate::windows::AppContainerSandboxExecutor::new());
            return Ok((exec, posture));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            return Err(SandboxError::UnsupportedPlatform(
                "no native OS sandbox executor on this platform".to_owned(),
            ));
        }
    }

    match mode {
        SandboxEnforcementMode::StrictFailClosed => Err(SandboxError::SpawnFailed(format!(
            "strict OS sandbox mode required but native sandbox is unavailable on {:?}: {}",
            posture.platform, posture.details
        ))),
        SandboxEnforcementMode::PlatformAdaptive => {
            let fallback: Arc<dyn SandboxExecutor> = Arc::new(OsPipeSandboxExecutor::new());
            Ok((fallback, posture))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confinement_tier_is_os_sandboxed_truth_table() {
        assert!(SandboxConfinementTier::LinuxNamespaces.is_os_sandboxed());
        assert!(SandboxConfinementTier::MacosAppSandbox.is_os_sandboxed());
        assert!(SandboxConfinementTier::WindowsAppContainer.is_os_sandboxed());
        assert!(!SandboxConfinementTier::OsPipeOnly.is_os_sandboxed());
        assert!(!SandboxConfinementTier::Mock.is_os_sandboxed());
    }

    #[test]
    fn probe_and_factory_report_consistent_honest_posture() {
        let posture = probe_platform_sandbox_posture();
        assert_eq!(posture.platform, SandboxPlatform::current());
        assert!(posture.capabilities.anonymous_memory_pipe);
        if posture.os_sandbox_available {
            assert!(posture.active_tier.is_os_sandboxed());
            let (exec, factory_posture) =
                create_platform_sandbox_executor(SandboxEnforcementMode::StrictFailClosed)
                    .expect("strict mode must succeed when native OS sandbox is available");
            assert_eq!(exec.name(), factory_posture.active_executor_name);
            assert_eq!(factory_posture.active_tier, posture.active_tier);
        } else {
            assert_eq!(posture.active_tier, SandboxConfinementTier::OsPipeOnly);
            assert!(!posture.capabilities.network_isolation);
            assert!(!posture.capabilities.filesystem_isolation);
            let strict_err =
                create_platform_sandbox_executor(SandboxEnforcementMode::StrictFailClosed)
                    .expect_err(
                        "strict mode must fail closed when native OS sandbox is unavailable",
                    );
            assert!(matches!(strict_err, SandboxError::SpawnFailed(_)));
            let (exec, adaptive_posture) =
                create_platform_sandbox_executor(SandboxEnforcementMode::PlatformAdaptive)
                    .expect("adaptive mode must degrade cleanly to os-anonymous-pipe");
            assert_eq!(exec.name(), "os-anonymous-pipe");
            assert_eq!(
                adaptive_posture.active_tier,
                SandboxConfinementTier::OsPipeOnly
            );
        }
    }
}
