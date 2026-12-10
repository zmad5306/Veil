//! Host OS sandbox posture probing, fail-closed strict enforcement, and Tauri IPC
//! reporting for `veil-desktop` (Story #91 AC1).
//!
//! Combines `veil_sandbox::posture` (native OS sandbox availability, active confinement
//! tier, honest capabilities, and hardware/kernel attestation) with desktop display-capture
//! protection and CSP enforcement status into a single secret-free [`DesktopSecurityPostureDto`].

use std::ffi::OsString;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use veil_sandbox::{
    HardwareAttestationReport, SandboxCapabilities, SandboxConfinementTier, SandboxEnforcementMode,
    SandboxExecutor, SandboxHostPosture, SandboxPlatform, create_platform_sandbox_executor,
    probe_platform_sandbox_posture,
};

use crate::display_protection::DisplayProtectionSnapshotDto;
use crate::error::DesktopError;
use crate::state::DesktopAppState;

/// Boolean environment variable forcing strict OS sandbox enforcement (`1`/`true`/`yes`/`on`).
pub const ENV_SANDBOX_STRICT: &str = "VEIL_SANDBOX_STRICT";

/// Mode environment variable selecting sandbox enforcement (`strict` / `platform_adaptive`).
pub const ENV_SANDBOX_MODE: &str = "VEIL_SANDBOX_MODE";

/// Configuration controlling whether `veil-desktop` requires native OS sandbox confinement
/// (`StrictFailClosed`) or adapts honestly to the host (`PlatformAdaptive`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SandboxSecurityConfig {
    /// Enforcement policy for worker process isolation.
    pub enforcement: SandboxEnforcementMode,
}

impl SandboxSecurityConfig {
    /// Loads [`SandboxSecurityConfig`] from `VEIL_SANDBOX_STRICT` and `VEIL_SANDBOX_MODE`.
    pub fn from_env() -> Result<Self, DesktopError> {
        Self::from_env_os_lookup(|key| std::env::var_os(key))
    }

    /// Loads [`SandboxSecurityConfig`] from a caller-provided OS environment lookup closure.
    pub fn from_env_os_lookup<F>(lookup: F) -> Result<Self, DesktopError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let strict_raw = match lookup(ENV_SANDBOX_STRICT) {
            Some(val) => Some(val.into_string().map_err(|_| {
                DesktopError::Config(format!(
                    "{ENV_SANDBOX_STRICT} contains non-UTF-8 characters"
                ))
            })?),
            None => None,
        };
        let mode_raw = match lookup(ENV_SANDBOX_MODE) {
            Some(val) => Some(val.into_string().map_err(|_| {
                DesktopError::Config(format!("{ENV_SANDBOX_MODE} contains non-UTF-8 characters"))
            })?),
            None => None,
        };
        Self::from_env_values(strict_raw.as_deref(), mode_raw.as_deref())
    }

    /// Parses optional raw `VEIL_SANDBOX_STRICT` and `VEIL_SANDBOX_MODE` values fail-closed.
    pub fn from_env_values(
        strict_raw: Option<&str>,
        mode_raw: Option<&str>,
    ) -> Result<Self, DesktopError> {
        if strict_raw.is_some_and(|raw| raw.bytes().any(|b| b < 0x20 || b == 0x7F)) {
            return Err(DesktopError::Config(format!(
                "invalid {ENV_SANDBOX_STRICT}: ASCII control characters are not permitted"
            )));
        }
        if mode_raw.is_some_and(|raw| raw.bytes().any(|b| b < 0x20 || b == 0x7F)) {
            return Err(DesktopError::Config(format!(
                "invalid {ENV_SANDBOX_MODE}: ASCII control characters are not permitted"
            )));
        }

        let from_strict = match strict_raw.map(str::trim).filter(|v| !v.is_empty()) {
            None => None,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Some(SandboxEnforcementMode::StrictFailClosed),
                "0" | "false" | "no" | "off" => Some(SandboxEnforcementMode::PlatformAdaptive),
                other => {
                    return Err(DesktopError::Config(format!(
                        "invalid {ENV_SANDBOX_STRICT} value `{other}`; expected boolean (true/false/1/0)"
                    )));
                }
            },
        };

        let from_mode = match mode_raw.map(str::trim).filter(|v| !v.is_empty()) {
            None => None,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "strict" | "strict_fail_closed" | "fail_closed" => {
                    Some(SandboxEnforcementMode::StrictFailClosed)
                }
                "adaptive" | "platform_adaptive" => Some(SandboxEnforcementMode::PlatformAdaptive),
                other => {
                    return Err(DesktopError::Config(format!(
                        "invalid {ENV_SANDBOX_MODE} value `{other}`; expected `strict` or `platform_adaptive`"
                    )));
                }
            },
        };

        let enforcement = match (from_strict, from_mode) {
            (Some(a), Some(b)) if a != b => {
                return Err(DesktopError::Config(format!(
                    "conflicting {ENV_SANDBOX_STRICT} ({a}) and {ENV_SANDBOX_MODE} ({b}) values"
                )));
            }
            (Some(a), _) => a,
            (None, Some(b)) => b,
            (None, None) => SandboxEnforcementMode::PlatformAdaptive,
        };

        Ok(Self { enforcement })
    }

    /// Returns `true` ONLY when adaptive fallback to `OsPipeSandboxExecutor` is
    /// permitted for `phase`.
    ///
    /// Security invariant: once untrusted document bytes have been transmitted
    /// (`WorkerFailurePhase::PostSubmissionDocumentProcessing`), retrying under
    /// weaker isolation is unconditionally forbidden in ALL enforcement modes.
    #[must_use]
    pub const fn allows_adaptive_fallback(self, phase: WorkerFailurePhase) -> bool {
        matches!(
            (self.enforcement, phase),
            (
                SandboxEnforcementMode::PlatformAdaptive,
                WorkerFailurePhase::PreSubmissionStartup
            )
        )
    }
}

/// Lifecycle phase in which a sandboxed document worker failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerFailurePhase {
    /// Failure occurred strictly before any untrusted document bytes were
    /// transmitted to the worker (e.g., native OS sandbox spawn or pre-document
    /// readiness probe failure).
    PreSubmissionStartup,
    /// Failure occurred at or after transmitting untrusted document bytes to
    /// the worker (e.g., OOXML validation rejection, engine error, crash, OOM,
    /// or timeout). MUST NEVER be retried with weaker isolation.
    PostSubmissionDocumentProcessing,
}

/// Secret-free security posture snapshot returned by the `get_security_posture` Tauri IPC command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopSecurityPostureDto {
    /// Detected operating system platform.
    pub platform: SandboxPlatform,
    /// Configured sandbox enforcement mode (`platform_adaptive` or `strict_fail_closed`).
    pub enforcement_mode: SandboxEnforcementMode,
    /// `true` when native OS-level sandbox confinement is available on this host.
    pub os_sandbox_available: bool,
    /// Active confinement tier selected for worker processes.
    pub active_confinement_tier: SandboxConfinementTier,
    /// Stable identifier of the active `veil-sandbox` executor.
    pub active_executor_name: String,
    /// Honest isolation capabilities enforced by the active executor.
    pub sandbox_capabilities: SandboxCapabilities,
    /// Hardware or kernel isolation attestation report.
    pub hardware_attestation: HardwareAttestationReport,
    /// `true` when the active sandbox posture satisfies `enforcement_mode`.
    pub sandbox_compliant: bool,
    /// Present when `sandbox_compliant == false` explaining why sensitive operations fail closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_denial_reason: Option<String>,
    /// Current OS display-capture protection snapshot, if attached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_protection: Option<DisplayProtectionSnapshotDto>,
    /// Whether hardened `WebView` CSP and navigation lockdown are enforced.
    pub csp_enforced: bool,
    /// Human-readable non-secret diagnostic summary.
    pub details: String,
}

/// Manages host sandbox posture probing, strict fail-closed gating, and the shared
/// `veil-sandbox` [`SandboxExecutor`] for `veil-desktop`.
#[derive(Debug)]
pub struct SandboxPostureManager {
    config: SandboxSecurityConfig,
    posture: SandboxHostPosture,
    executor: Option<Arc<dyn SandboxExecutor>>,
    denial_reason: Option<String>,
}

impl SandboxPostureManager {
    /// Initializes a [`SandboxPostureManager`] from `VEIL_SANDBOX_*` environment variables.
    pub fn from_env() -> Result<Self, DesktopError> {
        let config = SandboxSecurityConfig::from_env()?;
        Ok(Self::new(config))
    }

    /// Probes host sandbox posture and constructs the platform [`SandboxExecutor`] under `config`.
    ///
    /// When `config.enforcement == SandboxEnforcementMode::StrictFailClosed` and native OS
    /// sandboxing is unavailable, initialization records the denial reason and withholds the
    /// executor so the UI can inspect posture while all sensitive document/worker operations
    /// fail closed via [`Self::ensure_sandbox_allowed`].
    #[must_use]
    pub fn new(config: SandboxSecurityConfig) -> Self {
        match create_platform_sandbox_executor(config.enforcement) {
            Ok((executor, posture)) => Self {
                config,
                posture,
                executor: Some(executor),
                denial_reason: None,
            },
            Err(err) => {
                let posture = probe_platform_sandbox_posture();
                Self {
                    config,
                    posture,
                    executor: None,
                    denial_reason: Some(err.to_string()),
                }
            }
        }
    }

    /// Constructs a [`SandboxPostureManager`] with an injected posture and executor for
    /// deterministic cross-platform testing.
    #[must_use]
    pub fn with_posture_and_executor(
        config: SandboxSecurityConfig,
        posture: SandboxHostPosture,
        executor: Option<Arc<dyn SandboxExecutor>>,
    ) -> Self {
        let denial_reason = Self::compute_denial_reason(config, &posture, executor.as_ref());
        Self {
            config,
            posture,
            executor,
            denial_reason,
        }
    }

    fn compute_denial_reason(
        config: SandboxSecurityConfig,
        posture: &SandboxHostPosture,
        executor: Option<&Arc<dyn SandboxExecutor>>,
    ) -> Option<String> {
        if config.enforcement == SandboxEnforcementMode::StrictFailClosed {
            if !posture.os_sandbox_available || !posture.active_tier.is_os_sandboxed() {
                return Some(format!(
                    "strict OS sandbox mode required but unavailable on {:?}: {}",
                    posture.platform, posture.details
                ));
            }
            if executor.is_none() {
                return Some("strict OS sandbox executor failed to initialize".to_owned());
            }
        } else if executor.is_none() {
            return Some("sandbox executor is unavailable".to_owned());
        }
        None
    }

    /// Returns the active [`SandboxSecurityConfig`].
    #[must_use]
    pub const fn config(&self) -> SandboxSecurityConfig {
        self.config
    }

    /// Returns `true` ONLY when adaptive weaker-isolation fallback is permitted
    /// for `phase` (`PlatformAdaptive` + `PreSubmissionStartup` exclusively).
    #[must_use]
    pub const fn allows_adaptive_fallback(&self, phase: WorkerFailurePhase) -> bool {
        self.config.allows_adaptive_fallback(phase)
    }

    /// Returns the probed [`SandboxHostPosture`].
    #[must_use]
    pub const fn posture(&self) -> &SandboxHostPosture {
        &self.posture
    }

    /// Returns `true` when the active host posture satisfies configured enforcement policy.
    #[must_use]
    pub fn is_compliant(&self) -> bool {
        self.ensure_sandbox_allowed().is_ok()
    }

    /// Returns the fail-closed denial reason when non-compliant, if any.
    #[must_use]
    pub fn denial_reason(&self) -> Option<&str> {
        self.denial_reason.as_deref()
    }

    /// Enforces configured sandbox policy fail-closed before decrypting documents or spawning
    /// untrusted worker processes.
    pub fn ensure_sandbox_allowed(&self) -> Result<(), DesktopError> {
        if let Some(reason) = &self.denial_reason {
            return Err(DesktopError::SecurityPolicyViolation(reason.clone()));
        }
        if self.config.enforcement == SandboxEnforcementMode::StrictFailClosed
            && (!self.posture.os_sandbox_available || !self.posture.active_tier.is_os_sandboxed())
        {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "strict OS sandbox mode required but active tier is `{}`",
                self.posture.active_tier
            )));
        }
        if self.executor.is_none() {
            return Err(DesktopError::SecurityPolicyViolation(
                "sandbox executor unavailable; failing closed".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns the policy-governed [`SandboxExecutor`] after verifying sandbox compliance.
    pub fn executor(&self) -> Result<Arc<dyn SandboxExecutor>, DesktopError> {
        self.ensure_sandbox_allowed()?;
        self.executor.as_ref().map(Arc::clone).ok_or_else(|| {
            DesktopError::SecurityPolicyViolation(
                "sandbox executor unavailable; failing closed".to_owned(),
            )
        })
    }

    /// Produces a secret-free [`DesktopSecurityPostureDto`] snapshot for Tauri IPC consumers.
    #[must_use]
    pub fn snapshot(
        &self,
        display_protection: Option<DisplayProtectionSnapshotDto>,
        csp_enforced: bool,
    ) -> DesktopSecurityPostureDto {
        let compliance = self.ensure_sandbox_allowed();
        let (sandbox_compliant, sandbox_denial_reason) = match compliance {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err.to_string())),
        };
        DesktopSecurityPostureDto {
            platform: self.posture.platform,
            enforcement_mode: self.config.enforcement,
            os_sandbox_available: self.posture.os_sandbox_available,
            active_confinement_tier: self.posture.active_tier,
            active_executor_name: self.posture.active_executor_name.clone(),
            sandbox_capabilities: self.posture.capabilities.clone(),
            hardware_attestation: self.posture.hardware_attestation.clone(),
            sandbox_compliant,
            sandbox_denial_reason,
            display_protection,
            csp_enforced,
            details: self.posture.details.clone(),
        }
    }
}

/// Tauri IPC command exposing the desktop host's OS sandbox posture, hardware attestation,
/// display-capture protection status, and CSP enforcement state (secret-free).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn get_security_posture(
    state: tauri::State<'_, Arc<DesktopAppState>>,
) -> Result<DesktopSecurityPostureDto, DesktopError> {
    Ok(state.security_posture())
}

#[cfg(test)]
mod tests {
    use veil_sandbox::{HardwareIsolationPosture, MockSandboxExecutor, OsPipeSandboxExecutor};

    use super::*;

    fn sample_unavailable_posture() -> SandboxHostPosture {
        let fallback = OsPipeSandboxExecutor::new();
        SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: fallback.name().to_owned(),
            capabilities: fallback.capabilities(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                platform: "linux".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "unprivileged user namespaces disabled".to_owned(),
            },
            details: "native Linux sandbox disabled by host sysctl".to_owned(),
        }
    }

    fn sample_sandboxed_posture() -> SandboxHostPosture {
        SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: true,
            active_tier: SandboxConfinementTier::LinuxNamespaces,
            active_executor_name: "linux-namespaces".to_owned(),
            capabilities: SandboxCapabilities {
                network_isolation: true,
                filesystem_isolation: true,
                pid_isolation: true,
                memory_limit: true,
                cpu_quota: true,
                syscall_filtering: true,
                hardware_key_isolation: false,
                anonymous_memory_pipe: true,
            },
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::LinuxKernelHardened,
                verified: true,
                platform: "linux".to_owned(),
                key_algorithm: "x25519-kernel-hardened".to_owned(),
                details: "namespaces + seccomp + cgroups v2 active".to_owned(),
            },
            details: "Linux unprivileged namespaces + seccomp active".to_owned(),
        }
    }

    #[test]
    fn sandbox_security_config_parses_env_and_rejects_conflicts() {
        assert_eq!(
            SandboxSecurityConfig::from_env_values(None, None)
                .expect("default adaptive")
                .enforcement,
            SandboxEnforcementMode::PlatformAdaptive
        );
        assert_eq!(
            SandboxSecurityConfig::from_env_values(Some("true"), None)
                .expect("strict bool")
                .enforcement,
            SandboxEnforcementMode::StrictFailClosed
        );
        assert_eq!(
            SandboxSecurityConfig::from_env_values(Some("1"), Some("strict_fail_closed"))
                .expect("matching strict")
                .enforcement,
            SandboxEnforcementMode::StrictFailClosed
        );
        assert_eq!(
            SandboxSecurityConfig::from_env_values(None, Some("platform_adaptive"))
                .expect("explicit adaptive")
                .enforcement,
            SandboxEnforcementMode::PlatformAdaptive
        );
        assert!(matches!(
            SandboxSecurityConfig::from_env_values(Some("true"), Some("adaptive")),
            Err(DesktopError::Config(_))
        ));
        assert!(matches!(
            SandboxSecurityConfig::from_env_values(Some("maybe"), None),
            Err(DesktopError::Config(_))
        ));
        assert!(matches!(
            SandboxSecurityConfig::from_env_values(None, Some("permissive")),
            Err(DesktopError::Config(_))
        ));
        for bad_strict in ["true\n", "1\r\n", "false\t", "true\x7f", "true\0"] {
            assert!(
                matches!(
                    SandboxSecurityConfig::from_env_values(Some(bad_strict), None),
                    Err(DesktopError::Config(_))
                ),
                "expected strict value {bad_strict:?} with control char to be rejected"
            );
        }
        for bad_mode in [
            "strict\r\n",
            "strict\n",
            "platform_adaptive\t",
            "strict\x7f",
            "strict\0",
        ] {
            assert!(
                matches!(
                    SandboxSecurityConfig::from_env_values(None, Some(bad_mode)),
                    Err(DesktopError::Config(_))
                ),
                "expected mode value {bad_mode:?} with control char to be rejected"
            );
        }
    }

    #[test]
    fn strict_mode_fails_closed_when_os_sandbox_unavailable() {
        let manager = SandboxPostureManager::with_posture_and_executor(
            SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::StrictFailClosed,
            },
            sample_unavailable_posture(),
            None,
        );
        assert!(!manager.is_compliant());
        assert!(matches!(
            manager.ensure_sandbox_allowed(),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            manager.executor(),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        let dto = manager.snapshot(None, true);
        assert!(!dto.sandbox_compliant);
        assert!(!dto.os_sandbox_available);
        assert_eq!(
            dto.active_confinement_tier,
            SandboxConfinementTier::OsPipeOnly
        );
        assert!(dto.sandbox_denial_reason.is_some());
        assert!(dto.csp_enforced);
    }

    #[test]
    fn adaptive_mode_degrades_honestly_and_strict_mode_allows_native_sandbox() {
        let fallback_exec: Arc<dyn SandboxExecutor> = Arc::new(OsPipeSandboxExecutor::new());
        let adaptive = SandboxPostureManager::with_posture_and_executor(
            SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::PlatformAdaptive,
            },
            sample_unavailable_posture(),
            Some(fallback_exec),
        );
        assert!(adaptive.is_compliant());
        assert_eq!(
            adaptive.executor().expect("adaptive executor").name(),
            "os-anonymous-pipe"
        );
        let adaptive_dto = adaptive.snapshot(None, true);
        assert!(adaptive_dto.sandbox_compliant);
        assert!(!adaptive_dto.os_sandbox_available);
        assert!(!adaptive_dto.sandbox_capabilities.network_isolation);

        let mock_exec: Arc<dyn SandboxExecutor> = Arc::new(MockSandboxExecutor::new_echo());
        let strict_ok = SandboxPostureManager::with_posture_and_executor(
            SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::StrictFailClosed,
            },
            sample_sandboxed_posture(),
            Some(mock_exec),
        );
        assert!(strict_ok.is_compliant());
        assert!(strict_ok.executor().is_ok());
        let strict_dto = strict_ok.snapshot(None, true);
        assert!(strict_dto.sandbox_compliant);
        assert!(strict_dto.os_sandbox_available);
        assert_eq!(
            strict_dto.active_confinement_tier,
            SandboxConfinementTier::LinuxNamespaces
        );
    }

    #[test]
    fn allows_adaptive_fallback_permits_only_pre_submission_in_adaptive_mode() {
        let adaptive_cfg = SandboxSecurityConfig {
            enforcement: SandboxEnforcementMode::PlatformAdaptive,
        };
        let strict_cfg = SandboxSecurityConfig {
            enforcement: SandboxEnforcementMode::StrictFailClosed,
        };

        assert!(adaptive_cfg.allows_adaptive_fallback(WorkerFailurePhase::PreSubmissionStartup));
        assert!(
            !adaptive_cfg
                .allows_adaptive_fallback(WorkerFailurePhase::PostSubmissionDocumentProcessing)
        );
        assert!(!strict_cfg.allows_adaptive_fallback(WorkerFailurePhase::PreSubmissionStartup));
        assert!(
            !strict_cfg
                .allows_adaptive_fallback(WorkerFailurePhase::PostSubmissionDocumentProcessing)
        );

        let fallback_exec: Arc<dyn SandboxExecutor> = Arc::new(OsPipeSandboxExecutor::new());
        let adaptive_mgr = SandboxPostureManager::with_posture_and_executor(
            adaptive_cfg,
            sample_unavailable_posture(),
            Some(Arc::clone(&fallback_exec)),
        );
        let strict_mgr = SandboxPostureManager::with_posture_and_executor(
            strict_cfg,
            sample_sandboxed_posture(),
            Some(fallback_exec),
        );

        assert!(adaptive_mgr.allows_adaptive_fallback(WorkerFailurePhase::PreSubmissionStartup));
        assert!(
            !adaptive_mgr
                .allows_adaptive_fallback(WorkerFailurePhase::PostSubmissionDocumentProcessing)
        );
        assert!(!strict_mgr.allows_adaptive_fallback(WorkerFailurePhase::PreSubmissionStartup));
        assert!(
            !strict_mgr
                .allows_adaptive_fallback(WorkerFailurePhase::PostSubmissionDocumentProcessing)
        );
    }
}
