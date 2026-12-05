//! OS-level display-capture and screen-sharing protection manager and Tauri v2
//! window lifecycle / IPC wiring (HLR §6, §7; Stories `#46`, `#47`).
//!
//! # Security Architecture
//! - Keeps `veil-desktop` strictly `#![forbid(unsafe_code)]`; all audited OS FFI
//!   (`SetWindowDisplayAffinity` / `GetWindowDisplayAffinity` on Windows and
//!   `NSWindow::setSharingType` / `NSWindow::sharingType` on macOS) lives inside
//!   `veil-sandbox::display_capture`.
//! - Applies defense-in-depth ordering on every window creation and lifecycle
//!   transition:
//!   1. Calls Tauri's `set_content_protected(true)` first.
//!   2. Immediately applies and readback-verifies Veil's configured
//!      [`DisplayCaptureMode`] (`MonitorOnly` / `WDA_MONITOR` by default per `#46`,
//!      mapping to `NSWindowSharingNone` on macOS per `#47`) via
//!      [`DisplayCaptureProtector::apply`] so Veil's policy overrides `tao`'s
//!      hardcoded default and enforces strict readback verification.
//! - Enforces fail-closed access control: whenever display-capture protection fails
//!   or degrades (on Windows, macOS, or under `StrictFailClosed`), sensitive document
//!   open/view/edit paths return [`DesktopError::SecurityPolicyViolation`] and any
//!   open in-memory document sessions are immediately purged.
//! - Emits only non-secret status metadata over [`EVENT_DISPLAY_PROTECTION_STATUS`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use chrono::{DateTime, Utc};
use raw_window_handle::{HasWindowHandle as _, RawWindowHandle};
use serde::{Deserialize, Serialize};
use tauri::{Emitter as _, State};
use veil_sandbox::display_capture::{
    DisplayCaptureMode, DisplayCaptureProtector, DisplayCaptureStatus,
    NativeDisplayCaptureProtector,
};

use crate::error::DesktopError;
use crate::ipc::{EVENT_SESSION_PURGED, SessionPurgeEventDto};
use crate::state::DesktopAppState;

/// Tauri event emitted whenever window display-capture protection status updates
/// or fails verification (strictly non-secret payload).
pub const EVENT_DISPLAY_PROTECTION_STATUS: &str = "veil://display-protection-status";

/// Environment variable selecting the desired OS display-capture protection mode
/// (`monitor_only` or `exclude_from_capture`; `allow_capture` is rejected fail-closed).
pub const ENV_DISPLAY_CAPTURE_MODE: &str = "VEIL_DISPLAY_CAPTURE_MODE";

/// Environment variable selecting display-capture enforcement policy
/// (`platform_adaptive` or `strict`).
pub const ENV_DISPLAY_CAPTURE_ENFORCEMENT: &str = "VEIL_DISPLAY_CAPTURE_ENFORCEMENT";

/// Upper bound waiting for a main-thread display-protection verification dispatch.
pub const DISPLAY_PROTECTION_MAIN_THREAD_TIMEOUT: Duration = Duration::from_secs(5);

/// Fail-closed enforcement policy for OS display-capture protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayProtectionEnforcement {
    /// Always fails closed on Windows and macOS (rejecting `UnsupportedOnPlatform`,
    /// `Unprotected`, `verified_readback == false`, OS errors, or zero registered
    /// windows); tolerates `UnsupportedOnPlatform` only on hosts without a universal
    /// OS capture-masking API (e.g., Linux), while still failing closed on explicit
    /// `Unprotected`, `verified_readback == false`, or OS errors.
    #[default]
    PlatformAdaptive,
    /// Requires every registered window (and at least one registered window) to report
    /// `DisplayCaptureStatus::Protected { verified_readback: true, .. }` on ALL
    /// platforms, including Linux.
    StrictFailClosed,
}

/// Configuration for [`DisplayProtectionManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayProtectionConfig {
    /// Configured OS display-capture protection mode (`MonitorOnly` by default per `#46`).
    pub mode: DisplayCaptureMode,
    /// Enforcement policy governing fail-closed document access checks.
    pub enforcement: DisplayProtectionEnforcement,
    /// Canonical host OS identifier (`std::env::consts::OS` in production; injectable in tests).
    pub host_platform: String,
}

impl Default for DisplayProtectionConfig {
    fn default() -> Self {
        Self {
            mode: DisplayCaptureMode::MonitorOnly,
            enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
            host_platform: std::env::consts::OS.to_owned(),
        }
    }
}

impl DisplayProtectionConfig {
    /// Validates that the configuration never disables display-capture protection.
    pub fn validate(&self) -> Result<(), DesktopError> {
        if self.mode == DisplayCaptureMode::AllowCapture {
            return Err(DesktopError::SecurityPolicyViolation(
                "display capture mode `allow_capture` is prohibited for protected Veil windows"
                    .to_owned(),
            ));
        }
        if self.host_platform.trim().is_empty() {
            return Err(DesktopError::Config(
                "display protection `host_platform` must not be empty".to_owned(),
            ));
        }
        Ok(())
    }

    /// Parses a [`DisplayCaptureMode`] value from configuration or environment input,
    /// strictly rejecting any attempt to disable protection (`allow_capture`, `none`, etc.).
    pub fn parse_mode(raw: &str) -> Result<DisplayCaptureMode, DesktopError> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "monitor_only" | "wda_monitor" => Ok(DisplayCaptureMode::MonitorOnly),
            "exclude_from_capture" | "wda_excludefromcapture" => {
                Ok(DisplayCaptureMode::ExcludeFromCapture)
            }
            "allow_capture" | "wda_none" | "none" | "off" | "disabled" => {
                Err(DesktopError::SecurityPolicyViolation(format!(
                    "{ENV_DISPLAY_CAPTURE_MODE}=`{raw}` cannot disable display capture protection (fail-closed)"
                )))
            }
            _ => Err(DesktopError::Config(format!(
                "invalid {ENV_DISPLAY_CAPTURE_MODE} value `{raw}`; expected `monitor_only` or `exclude_from_capture`"
            ))),
        }
    }

    /// Parses a [`DisplayProtectionEnforcement`] policy from configuration or environment input.
    pub fn parse_enforcement(raw: &str) -> Result<DisplayProtectionEnforcement, DesktopError> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "platform_adaptive" | "adaptive" => Ok(DisplayProtectionEnforcement::PlatformAdaptive),
            "strict" | "strict_fail_closed" | "fail_closed" => {
                Ok(DisplayProtectionEnforcement::StrictFailClosed)
            }
            _ => Err(DesktopError::Config(format!(
                "invalid {ENV_DISPLAY_CAPTURE_ENFORCEMENT} value `{raw}`; expected `platform_adaptive` or `strict`"
            ))),
        }
    }

    /// Builds a validated [`DisplayProtectionConfig`] from optional environment string values.
    pub fn from_env_values(
        mode_env: Option<&str>,
        enforcement_env: Option<&str>,
    ) -> Result<Self, DesktopError> {
        let mut config = Self::default();
        if let Some(raw_mode) = mode_env.filter(|v| !v.trim().is_empty()) {
            config.mode = Self::parse_mode(raw_mode)?;
        }
        if let Some(raw_enforcement) = enforcement_env.filter(|v| !v.trim().is_empty()) {
            config.enforcement = Self::parse_enforcement(raw_enforcement)?;
        }
        config.validate()?;
        Ok(config)
    }

    /// Loads and validates [`DisplayProtectionConfig`] from `VEIL_DISPLAY_CAPTURE_*`
    /// environment variables.
    pub fn from_env() -> Result<Self, DesktopError> {
        let mode_env = std::env::var(ENV_DISPLAY_CAPTURE_MODE).ok();
        let enforcement_env = std::env::var(ENV_DISPLAY_CAPTURE_ENFORCEMENT).ok();
        Self::from_env_values(mode_env.as_deref(), enforcement_env.as_deref())
    }

    /// Returns `true` when the active host platform or enforcement policy requires
    /// verified native OS display-capture protection (`Protected { verified_readback: true, .. }`).
    #[must_use]
    pub fn requires_native_protection(&self) -> bool {
        self.enforcement == DisplayProtectionEnforcement::StrictFailClosed
            || matches!(self.host_platform.as_str(), "windows" | "macos")
    }
}

/// Non-secret per-window OS display-capture protection telemetry record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowDisplayProtectionDto {
    /// Tauri window label (e.g., `"main"`).
    pub window_label: String,
    /// Latest OS display-capture status returned by the protector, if any.
    pub status: Option<DisplayCaptureStatus>,
    /// Whether this window currently satisfies the fail-closed display-protection policy.
    pub compliant: bool,
    /// Lifecycle trigger that ran the latest check (e.g., `"window_created"`, `"window_focused"`).
    pub last_trigger: String,
    /// Total number of apply/re-apply or query checks recorded for this window.
    pub apply_count: u64,
    /// Total number of checks that satisfied the active display-protection policy.
    pub verified_apply_count: u64,
    /// Sanitized non-secret failure description when `compliant` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// UTC timestamp of the most recent check.
    pub updated_at: DateTime<Utc>,
}

/// Non-secret snapshot of desktop OS display-capture protection posture across all windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayProtectionSnapshotDto {
    /// Configured OS display-capture protection mode.
    pub configured_mode: DisplayCaptureMode,
    /// Active fail-closed enforcement policy.
    pub enforcement: DisplayProtectionEnforcement,
    /// Canonical host OS identifier.
    pub host_platform: String,
    /// Whether sensitive document open/view/edit access is currently permitted.
    pub sensitive_documents_allowed: bool,
    /// Sanitized fail-closed denial reason when `sensitive_documents_allowed` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_reason: Option<String>,
    /// Deterministic label-sorted list of tracked desktop windows.
    pub windows: Vec<WindowDisplayProtectionDto>,
}

/// Manages OS display-capture protection across all Veil desktop windows and
/// enforces fail-closed sensitive-document gating.
#[derive(Debug)]
pub struct DisplayProtectionManager {
    config: DisplayProtectionConfig,
    protector: Arc<dyn DisplayCaptureProtector>,
    windows: Mutex<BTreeMap<String, WindowDisplayProtectionDto>>,
}

impl DisplayProtectionManager {
    /// Constructs a [`DisplayProtectionManager`] backed by [`NativeDisplayCaptureProtector`].
    pub fn new(config: DisplayProtectionConfig) -> Result<Self, DesktopError> {
        Self::with_protector(config, Arc::new(NativeDisplayCaptureProtector))
    }

    /// Constructs a [`DisplayProtectionManager`] from `VEIL_DISPLAY_CAPTURE_*`
    /// environment variables backed by [`NativeDisplayCaptureProtector`].
    pub fn from_env() -> Result<Self, DesktopError> {
        Self::new(DisplayProtectionConfig::from_env()?)
    }

    /// Constructs a [`DisplayProtectionManager`] with an injectable
    /// [`DisplayCaptureProtector`] (e.g., `MockDisplayCaptureProtector` in tests).
    pub fn with_protector(
        config: DisplayProtectionConfig,
        protector: Arc<dyn DisplayCaptureProtector>,
    ) -> Result<Self, DesktopError> {
        config.validate()?;
        Ok(Self {
            config,
            protector,
            windows: Mutex::new(BTreeMap::new()),
        })
    }

    /// Returns the active [`DisplayProtectionConfig`].
    #[must_use]
    pub fn config(&self) -> &DisplayProtectionConfig {
        &self.config
    }

    /// Applies Veil's configured OS display-capture protection mode to `raw_handle`,
    /// verifies readback and policy compliance, updates tracked window state, and
    /// fails closed with [`DesktopError::SecurityPolicyViolation`] on any error or
    /// readback mismatch.
    pub fn protect_raw_handle(
        &self,
        window_label: &str,
        raw_handle: RawWindowHandle,
        trigger: &str,
        tauri_content_protected_ok: Result<(), String>,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        self.config.validate()?;
        let now = Utc::now();

        match self.protector.apply(raw_handle, self.config.mode) {
            Ok(status) => {
                let mut failure_reason = self.evaluate_status_compliance(&status).err();
                if failure_reason.is_none()
                    && let Err(tauri_err) = tauri_content_protected_ok
                    && (self.config.requires_native_protection()
                        || !matches!(status, DisplayCaptureStatus::UnsupportedOnPlatform { .. }))
                {
                    failure_reason =
                        Some(format!("Tauri content protection flag failed: {tauri_err}"));
                }

                let compliant = failure_reason.is_none();
                let record = self.update_window_record(
                    window_label,
                    Some(status),
                    compliant,
                    trigger,
                    failure_reason.clone(),
                    now,
                );

                if let Some(reason) = failure_reason {
                    tracing::error!(
                        window_label,
                        trigger,
                        error = %reason,
                        "OS display capture protection check failed closed"
                    );
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "display capture protection failed for window `{window_label}` during `{trigger}`: {reason}"
                    )));
                }

                Ok(record)
            }
            Err(err) => {
                let reason = err.to_string();
                let _ = self.update_window_record(
                    window_label,
                    None,
                    false,
                    trigger,
                    Some(reason.clone()),
                    now,
                );
                tracing::error!(
                    window_label,
                    trigger,
                    error = %reason,
                    "OS display capture protector returned an error; failing closed"
                );
                Err(DesktopError::SecurityPolicyViolation(format!(
                    "display capture protection failed for window `{window_label}` during `{trigger}`: {reason}"
                )))
            }
        }
    }

    /// Queries the live OS display-capture protection state of `raw_handle` via
    /// [`DisplayCaptureProtector::query`], updates tracked window state, and fails
    /// closed on any error or non-compliant readback.
    pub fn verify_raw_handle_query(
        &self,
        window_label: &str,
        raw_handle: RawWindowHandle,
        trigger: &str,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        self.config.validate()?;
        let now = Utc::now();

        match self.protector.query(raw_handle) {
            Ok(status) => {
                let failure_reason = self.evaluate_status_compliance(&status).err();
                let compliant = failure_reason.is_none();
                let record = self.update_window_record(
                    window_label,
                    Some(status),
                    compliant,
                    trigger,
                    failure_reason.clone(),
                    now,
                );
                if let Some(reason) = failure_reason {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "display capture protection query failed for window `{window_label}` during `{trigger}`: {reason}"
                    )));
                }
                Ok(record)
            }
            Err(err) => {
                let reason = err.to_string();
                let _ = self.update_window_record(
                    window_label,
                    None,
                    false,
                    trigger,
                    Some(reason.clone()),
                    now,
                );
                Err(DesktopError::SecurityPolicyViolation(format!(
                    "display capture protection query failed for window `{window_label}` during `{trigger}`: {reason}"
                )))
            }
        }
    }

    /// Records a fail-closed verification error for `window_label` when obtaining a
    /// raw window handle or dispatching onto the OS UI main thread fails.
    pub fn record_verification_failure(
        &self,
        window_label: &str,
        trigger: &str,
        reason: impl Into<String>,
    ) -> WindowDisplayProtectionDto {
        self.update_window_record(
            window_label,
            None,
            false,
            trigger,
            Some(reason.into()),
            Utc::now(),
        )
    }

    /// Applies defense-in-depth display-capture protection to a [`tauri::WebviewWindow`]:
    /// calls `set_content_protected(true)` first, then applies and readback-verifies
    /// Veil's configured OS mode via `veil-sandbox::display_capture`, and emits
    /// [`EVENT_DISPLAY_PROTECTION_STATUS`].
    pub fn protect_webview_window<R: tauri::Runtime>(
        &self,
        window: &tauri::WebviewWindow<R>,
        trigger: &str,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        let label = window.label();
        let tauri_res = window
            .set_content_protected(true)
            .map_err(|err| err.to_string());

        let result = match window.window_handle() {
            Ok(handle) => self.protect_raw_handle(label, handle.as_raw(), trigger, tauri_res),
            Err(err) => {
                let reason = format!("failed to obtain raw window handle: {err}");
                let _ = self.record_verification_failure(label, trigger, reason.clone());
                Err(DesktopError::SecurityPolicyViolation(format!(
                    "display capture protection failed for window `{label}` during `{trigger}`: {reason}"
                )))
            }
        };

        let _ = window.emit(EVENT_DISPLAY_PROTECTION_STATUS, self.snapshot());
        result
    }

    /// Applies defense-in-depth display-capture protection to a [`tauri::Window`]
    /// (typically from `on_window_event`), emitting [`EVENT_DISPLAY_PROTECTION_STATUS`].
    pub fn protect_window<R: tauri::Runtime>(
        &self,
        window: &tauri::Window<R>,
        trigger: &str,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        let label = window.label();
        let tauri_res = window
            .set_content_protected(true)
            .map_err(|err| err.to_string());

        let result = match window.window_handle() {
            Ok(handle) => self.protect_raw_handle(label, handle.as_raw(), trigger, tauri_res),
            Err(err) => {
                let reason = format!("failed to obtain raw window handle: {err}");
                let _ = self.record_verification_failure(label, trigger, reason.clone());
                Err(DesktopError::SecurityPolicyViolation(format!(
                    "display capture protection failed for window `{label}` during `{trigger}`: {reason}"
                )))
            }
        };

        let _ = window.emit(EVENT_DISPLAY_PROTECTION_STATUS, self.snapshot());
        result
    }

    /// Removes a destroyed window from the active protection tracking map.
    pub fn unregister_window(&self, window_label: &str) {
        lock_unpoisoned(&self.windows).remove(window_label);
    }

    /// Fail-closed gate invoked before any sensitive document may be opened, viewed,
    /// or edited.
    pub fn ensure_sensitive_document_access_allowed(&self) -> Result<(), DesktopError> {
        self.config.validate()?;
        let guard = lock_unpoisoned(&self.windows);
        self.evaluate_windows_locked(&guard)
    }

    /// Returns an atomic, non-secret snapshot of display-capture protection across all
    /// tracked desktop windows.
    #[must_use]
    pub fn snapshot(&self) -> DisplayProtectionSnapshotDto {
        let guard = lock_unpoisoned(&self.windows);
        let gate_result = self
            .config
            .validate()
            .and_then(|()| self.evaluate_windows_locked(&guard));
        let (sensitive_documents_allowed, denial_reason) = match gate_result {
            Ok(()) => (true, None),
            Err(err) => (false, Some(err.to_string())),
        };

        DisplayProtectionSnapshotDto {
            configured_mode: self.config.mode,
            enforcement: self.config.enforcement,
            host_platform: self.config.host_platform.clone(),
            sensitive_documents_allowed,
            denial_reason,
            windows: guard.values().cloned().collect(),
        }
    }

    fn evaluate_status_compliance(&self, status: &DisplayCaptureStatus) -> Result<(), String> {
        if self.config.mode == DisplayCaptureMode::AllowCapture {
            return Err("configured display capture mode is allow_capture".to_owned());
        }
        match status {
            DisplayCaptureStatus::Protected {
                mode,
                verified_readback,
            } => {
                if *mode == DisplayCaptureMode::AllowCapture {
                    Err("OS reported unprotected mode allow_capture".to_owned())
                } else if !*verified_readback {
                    Err("OS display capture protection readback was not verified".to_owned())
                } else {
                    Ok(())
                }
            }
            DisplayCaptureStatus::Unprotected => {
                Err("window display capture protection is disabled (unprotected)".to_owned())
            }
            DisplayCaptureStatus::UnsupportedOnPlatform { platform } => {
                if self.config.requires_native_protection() {
                    Err(format!(
                        "OS display capture protection is unsupported on `{platform}`, which violates fail-closed policy on `{}`",
                        self.config.host_platform
                    ))
                } else {
                    Ok(())
                }
            }
        }
    }

    fn evaluate_windows_locked(
        &self,
        windows: &BTreeMap<String, WindowDisplayProtectionDto>,
    ) -> Result<(), DesktopError> {
        if windows.is_empty() {
            if self.config.requires_native_protection() {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "no display-capture-protected desktop window is registered on `{}`; sensitive document access denied (fail-closed)",
                    self.config.host_platform
                )));
            }
            return Ok(());
        }

        for (label, record) in windows {
            if !record.compliant || record.last_error.is_some() {
                let detail = record
                    .last_error
                    .as_deref()
                    .unwrap_or("display capture protection is not verified");
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "display capture protection is not verified for window `{label}`: {detail}"
                )));
            }
            let Some(ref status) = record.status else {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "display capture protection status is missing for window `{label}`"
                )));
            };
            if let Err(reason) = self.evaluate_status_compliance(status) {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "display capture protection is non-compliant for window `{label}`: {reason}"
                )));
            }
        }

        Ok(())
    }

    fn update_window_record(
        &self,
        window_label: &str,
        status: Option<DisplayCaptureStatus>,
        compliant: bool,
        trigger: &str,
        last_error: Option<String>,
        updated_at: DateTime<Utc>,
    ) -> WindowDisplayProtectionDto {
        let mut guard = lock_unpoisoned(&self.windows);
        let (prev_apply_count, prev_verified_count) =
            guard.get(window_label).map_or((0, 0), |existing| {
                (existing.apply_count, existing.verified_apply_count)
            });

        let record = WindowDisplayProtectionDto {
            window_label: window_label.to_owned(),
            status,
            compliant,
            last_trigger: trigger.to_owned(),
            apply_count: prev_apply_count.saturating_add(1),
            verified_apply_count: if compliant {
                prev_verified_count.saturating_add(1)
            } else {
                prev_verified_count
            },
            last_error,
            updated_at,
        };
        guard.insert(window_label.to_owned(), record.clone());
        record
    }
}

/// Typed Tauri IPC command returning the current non-secret OS display-capture
/// protection status across all tracked desktop windows.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn get_display_protection_status(
    display_protection: State<'_, Arc<DisplayProtectionManager>>,
) -> Result<DisplayProtectionSnapshotDto, DesktopError> {
    Ok(display_protection.snapshot())
}

/// Typed Tauri IPC command that re-applies and readback-verifies OS display-capture
/// protection on the invoking window on the OS UI main thread (satisfying macOS
/// `AppKit` `MainThreadMarker`).
///
/// If verification fails or times out, immediately purges all open in-memory
/// document sessions and emits [`EVENT_SESSION_PURGED`].
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn verify_display_protection(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<DesktopAppState>>,
    display_protection: State<'_, Arc<DisplayProtectionManager>>,
) -> Result<DisplayProtectionSnapshotDto, DesktopError> {
    let label = window.label().to_owned();
    let window_for_main = window.clone();
    let manager = Arc::clone(&display_protection);
    let (tx, rx) = tokio::sync::oneshot::channel();

    let dispatch_result = window.run_on_main_thread(move || {
        let res = manager.protect_webview_window(&window_for_main, "ipc_verify");
        let _ = tx.send(res);
    });

    let verification_result = match dispatch_result {
        Err(err) => {
            let reason = format!("failed to dispatch verification onto UI main thread: {err}");
            let _ = display_protection.record_verification_failure(&label, "ipc_verify", &reason);
            let _ = window.emit(
                EVENT_DISPLAY_PROTECTION_STATUS,
                display_protection.snapshot(),
            );
            Err(DesktopError::SecurityPolicyViolation(reason))
        }
        Ok(()) => match tokio::time::timeout(DISPLAY_PROTECTION_MAIN_THREAD_TIMEOUT, rx).await {
            Ok(Ok(Ok(_record))) => Ok(()),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_closed)) => {
                let reason =
                    "main-thread display protection verification channel closed before completion"
                        .to_owned();
                let _ =
                    display_protection.record_verification_failure(&label, "ipc_verify", &reason);
                let _ = window.emit(
                    EVENT_DISPLAY_PROTECTION_STATUS,
                    display_protection.snapshot(),
                );
                Err(DesktopError::SecurityPolicyViolation(reason))
            }
            Err(_elapsed) => {
                let reason = format!(
                    "display capture protection verification timed out after {} ms",
                    DISPLAY_PROTECTION_MAIN_THREAD_TIMEOUT.as_millis()
                );
                let _ =
                    display_protection.record_verification_failure(&label, "ipc_verify", &reason);
                let _ = window.emit(
                    EVENT_DISPLAY_PROTECTION_STATUS,
                    display_protection.snapshot(),
                );
                Err(DesktopError::SecurityPolicyViolation(reason))
            }
        },
    };

    if let Err(err) = verification_result {
        let summary = state.purge_documents_for_display_protection_loss();
        if summary.purged_document_sessions > 0 {
            let _ = window.emit(
                EVENT_SESSION_PURGED,
                SessionPurgeEventDto {
                    reason: "display_protection_failed".to_owned(),
                    purged_document_sessions: summary.purged_document_sessions,
                    purged_secret_targets: summary.purged_secret_targets,
                },
            );
        }
        return Err(err);
    }

    Ok(display_protection.snapshot())
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
