//! OS-level display-capture and screen-sharing protection manager and Tauri v2
//! window lifecycle / IPC wiring (HLR §6, §7; Stories `#46`, `#47`).
//!
//! # Security Architecture
//! - Keeps `veil-desktop` strictly `#![forbid(unsafe_code)]`; all audited OS FFI
//!   (`SetWindowDisplayAffinity` / `GetWindowDisplayAffinity` on Windows and
//!   `NSWindow::setSharingType` / `NSWindow::sharingType` on macOS) lives inside
//!   `veil-sandbox::display_capture`.
//! - Passes lifetime-bound [`raw_window_handle::WindowHandle<'_>`] obtained safely
//!   from `tauri::Window::window_handle()` / `tauri::WebviewWindow::window_handle()`
//!   directly into [`DisplayCaptureProtector`], preventing dangling-handle UB on macOS.
//! - Avoids Windows `WDA_MONITOR <-> WDA_EXCLUDEFROMCAPTURE` DWM thrashing and
//!   off-main-thread async overwrite hazards by skipping redundant
//!   `window.set_content_protected(true)` calls on Windows when configured for
//!   `MonitorOnly`, delegating directly to `veil-sandbox::display_capture::windows`
//!   (while keeping `.content_protected(true)` on initial `WebviewWindowBuilder` for
//!   frame-0 protection and calling `set_content_protected(true)` on macOS/other hosts).
//! - Uses query-first verification on high-frequency `Moved`/`Resized` geometry events
//!   (falling back to full `apply` immediately if readback drifts or fails) and emits
//!   [`EVENT_DISPLAY_PROTECTION_STATUS`] only on status transitions or explicit
//!   `window_created`/`ipc_verify` triggers.
//! - Enforces fail-closed access control on OS errors, unverified readbacks, Windows
//!   affinity mode drift, poisoned mutexes, and zero registered windows on native hosts.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use raw_window_handle::{HasWindowHandle as _, WindowHandle};
use serde::{Deserialize, Serialize};
use tauri::{Emitter as _, Manager as _, State};
use veil_sandbox::display_capture::{
    DisplayCaptureMode, DisplayCaptureProtector, DisplayCaptureStatus,
    NativeDisplayCaptureProtector,
};

use crate::error::DesktopError;
use crate::ipc::{EVENT_SESSION_PURGED, SessionPurgeEventDto};
use crate::state::{DesktopAppState, PurgeSummary};

/// Tauri event emitted whenever window display-capture protection status transitions
/// or on explicit `window_created` / `ipc_verify` checks (strictly non-secret payload).
pub const EVENT_DISPLAY_PROTECTION_STATUS: &str = "veil://display-protection-status";

/// Environment variable selecting the desired OS display-capture protection mode
/// (`monitor_only` or `exclude_from_capture`; `allow_capture` is rejected fail-closed).
pub const ENV_DISPLAY_CAPTURE_MODE: &str = "VEIL_DISPLAY_CAPTURE_MODE";

/// Environment variable selecting display-capture enforcement policy
/// (`platform_adaptive` or `strict`).
pub const ENV_DISPLAY_CAPTURE_ENFORCEMENT: &str = "VEIL_DISPLAY_CAPTURE_ENFORCEMENT";

/// Upper bound waiting for a main-thread display-protection verification dispatch.
pub const DISPLAY_PROTECTION_MAIN_THREAD_TIMEOUT: Duration = Duration::from_secs(5);

const LOCK_POISONED_ERROR: &str = "display capture protection state lock poisoned; failing closed";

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
    /// Returns the trimmed, ASCII-lowercased canonical host platform identifier.
    #[must_use]
    pub fn normalized_host_platform(&self) -> String {
        self.host_platform.trim().to_ascii_lowercase()
    }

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
        config.host_platform = config.normalized_host_platform();
        config.validate()?;
        Ok(config)
    }

    /// Builds a validated [`DisplayProtectionConfig`] from raw `std::env::var` results,
    /// failing closed with [`DesktopError::Config`] on [`std::env::VarError::NotUnicode`].
    pub fn from_env_results(
        mode_env: Result<String, std::env::VarError>,
        enforcement_env: Result<String, std::env::VarError>,
    ) -> Result<Self, DesktopError> {
        let mode_opt = match mode_env {
            Ok(val) => Some(val),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(DesktopError::Config(format!(
                    "environment variable {ENV_DISPLAY_CAPTURE_MODE} contains non-UTF-8 data"
                )));
            }
        };
        let enforcement_opt = match enforcement_env {
            Ok(val) => Some(val),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(DesktopError::Config(format!(
                    "environment variable {ENV_DISPLAY_CAPTURE_ENFORCEMENT} contains non-UTF-8 data"
                )));
            }
        };
        Self::from_env_values(mode_opt.as_deref(), enforcement_opt.as_deref())
    }

    /// Loads and validates [`DisplayProtectionConfig`] from `VEIL_DISPLAY_CAPTURE_*`
    /// environment variables, failing closed on invalid or non-UTF-8 values.
    pub fn from_env() -> Result<Self, DesktopError> {
        Self::from_env_results(
            std::env::var(ENV_DISPLAY_CAPTURE_MODE),
            std::env::var(ENV_DISPLAY_CAPTURE_ENFORCEMENT),
        )
    }

    /// Returns `true` when the active host platform or enforcement policy requires
    /// verified native OS display-capture protection (`Protected { verified_readback: true, .. }`).
    #[must_use]
    pub fn requires_native_protection(&self) -> bool {
        self.enforcement == DisplayProtectionEnforcement::StrictFailClosed
            || matches!(
                self.normalized_host_platform().as_str(),
                "windows" | "macos"
            )
    }

    /// Returns whether Tauri's `window.set_content_protected(true)` should be called on
    /// `target_os` for `mode`.
    ///
    /// On Windows, `tao`'s `set_content_protected(true)` hardcodes
    /// `WDA_EXCLUDEFROMCAPTURE` (`0x11`) and discards Win32 errors. Calling it during
    /// lifecycle re-checks when Veil is configured for `MonitorOnly` (`WDA_MONITOR = 0x1`)
    /// thrashes DWM affinity and introduces an off-main-thread async overwrite hazard.
    /// Veil's native `veil-sandbox::display_capture::windows` backend applies and
    /// readback-verifies the exact configured affinity directly.
    #[must_use]
    pub fn should_invoke_tauri_content_protection_for_os(
        target_os: &str,
        mode: DisplayCaptureMode,
    ) -> bool {
        !(target_os.trim().eq_ignore_ascii_case("windows")
            && mode != DisplayCaptureMode::ExcludeFromCapture)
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

#[derive(Debug, Clone)]
struct TrackedWindow {
    dto: WindowDisplayProtectionDto,
    tauri_content_protected_error: Option<String>,
}

#[derive(Debug, Default)]
struct WindowsState {
    windows: BTreeMap<String, TrackedWindow>,
    destroyed_windows: BTreeSet<String>,
}

enum TauriErrorUpdate {
    /// Sets or clears the unresolved Tauri `set_content_protected` error (used on apply paths).
    Set(Option<String>),
    /// Preserves any unresolved Tauri `set_content_protected` error (used on query/failure paths).
    Preserve,
}

enum RecordUpdateOutcome {
    Updated {
        record: WindowDisplayProtectionDto,
        transitioned: bool,
    },
    IgnoredDestroyed,
}

/// Manages OS display-capture protection across all Veil desktop windows and
/// enforces fail-closed sensitive-document gating.
#[derive(Debug)]
pub struct DisplayProtectionManager {
    config: DisplayProtectionConfig,
    protector: Arc<dyn DisplayCaptureProtector>,
    windows: Mutex<WindowsState>,
    failure_epoch: AtomicU64,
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
        mut config: DisplayProtectionConfig,
        protector: Arc<dyn DisplayCaptureProtector>,
    ) -> Result<Self, DesktopError> {
        config.validate()?;
        config.host_platform = config.normalized_host_platform();
        Ok(Self {
            config,
            protector,
            windows: Mutex::new(WindowsState::default()),
            failure_epoch: AtomicU64::new(0),
        })
    }

    /// Returns the active [`DisplayProtectionConfig`].
    #[must_use]
    pub fn config(&self) -> &DisplayProtectionConfig {
        &self.config
    }

    /// Returns a lock-free monotonically increasing epoch incremented on every
    /// non-compliant update, verification failure, window unregistration, or
    /// poisoned-lock detection.
    #[must_use]
    pub fn failure_epoch(&self) -> u64 {
        self.failure_epoch.load(Ordering::Acquire)
    }

    /// Applies Veil's configured OS display-capture protection mode to a live
    /// [`WindowHandle<'_>`], verifies readback and policy compliance, updates tracked
    /// window state, and fails closed with [`DesktopError::SecurityPolicyViolation`]
    /// on any error or readback mismatch.
    pub fn protect_window_handle(
        &self,
        window_label: &str,
        window_handle: WindowHandle<'_>,
        trigger: &str,
        tauri_content_protected_ok: Result<(), String>,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        self.protect_with_outcome(
            window_label,
            trigger,
            tauri_content_protected_ok,
            |protector, mode| protector.apply(window_handle, mode),
        )
        .map(|(record, _transitioned)| record)
        .map_err(|(err, _transitioned)| err)
    }

    /// Queries the live OS display-capture protection state of `window_handle` via
    /// [`DisplayCaptureProtector::query`], preserves any unresolved Tauri defense-in-depth
    /// error, updates tracked window state, and fails closed on any error or drift.
    pub fn verify_window_handle_query(
        &self,
        window_label: &str,
        window_handle: WindowHandle<'_>,
        trigger: &str,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        self.query_with_outcome(window_label, trigger, |protector| {
            protector.query(window_handle)
        })
        .map(|(record, _transitioned)| record)
        .map_err(|(err, _transitioned)| err)
    }

    /// Applies Veil's configured OS display-capture protection mode against a synthetic
    /// handle-kind label for `#![forbid(unsafe_code)]` tests.
    ///
    /// Production [`NativeDisplayCaptureProtector`] rejects synthetic targets fail-closed.
    pub fn protect_synthetic(
        &self,
        window_label: &str,
        handle_kind: &'static str,
        trigger: &str,
        tauri_content_protected_ok: Result<(), String>,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        self.protect_with_outcome(
            window_label,
            trigger,
            tauri_content_protected_ok,
            |protector, mode| protector.apply_synthetic(handle_kind, mode),
        )
        .map(|(record, _transitioned)| record)
        .map_err(|(err, _transitioned)| err)
    }

    /// Queries a synthetic handle-kind label via [`DisplayCaptureProtector::query_synthetic`]
    /// for `#![forbid(unsafe_code)]` tests, preserving any unresolved Tauri failure.
    pub fn verify_synthetic_query(
        &self,
        window_label: &str,
        handle_kind: &'static str,
        trigger: &str,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        self.query_with_outcome(window_label, trigger, |protector| {
            protector.query_synthetic(handle_kind)
        })
        .map(|(record, _transitioned)| record)
        .map_err(|(err, _transitioned)| err)
    }

    /// Query-first geometry-event verification helper for `#![forbid(unsafe_code)]` tests:
    /// runs lightweight `query_synthetic` when `window_label` is already compliant and only
    /// falls back to `apply_synthetic` if readback fails, drifts, or the window is not yet
    /// compliant. Returns `(record, status_transitioned)`.
    pub fn reverify_synthetic_on_geometry_event(
        &self,
        window_label: &str,
        handle_kind: &'static str,
        trigger: &str,
        tauri_content_protected_ok: Result<(), String>,
    ) -> Result<(WindowDisplayProtectionDto, bool), DesktopError> {
        self.reverify_geometry_with(
            window_label,
            trigger,
            |protector| protector.query_synthetic(handle_kind),
            |protector, mode| protector.apply_synthetic(handle_kind, mode),
            || tauri_content_protected_ok,
        )
        .map_err(|(err, _transitioned)| err)
    }

    /// Records a fail-closed verification error for `window_label` when obtaining a
    /// window handle or dispatching onto the OS UI main thread fails.
    ///
    /// If `window_label` was already destroyed via [`Self::unregister_window`] and
    /// `trigger != "window_created"`, the stale failure is ignored (`Ok(None)`) so a
    /// destroyed window can never wedge healthy remaining windows.
    pub fn record_verification_failure(
        &self,
        window_label: &str,
        trigger: &str,
        reason: impl Into<String>,
    ) -> Result<Option<WindowDisplayProtectionDto>, DesktopError> {
        match self.update_window_record_inner(
            window_label,
            None,
            Some(reason.into()),
            TauriErrorUpdate::Preserve,
            trigger,
            Utc::now(),
        )? {
            RecordUpdateOutcome::Updated { record, .. } => Ok(Some(record)),
            RecordUpdateOutcome::IgnoredDestroyed => Ok(None),
        }
    }

    /// Applies display-capture protection to a [`tauri::WebviewWindow`] using its
    /// lifetime-bound [`WindowHandle<'_>`] and emits [`EVENT_DISPLAY_PROTECTION_STATUS`]
    /// on status transitions or explicit `window_created` / `ipc_verify` triggers.
    pub fn protect_webview_window<R: tauri::Runtime>(
        &self,
        window: &tauri::WebviewWindow<R>,
        trigger: &str,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        let label = window.label();
        let tauri_res = if self.should_call_tauri_content_protection() {
            window
                .set_content_protected(true)
                .map_err(|err| err.to_string())
        } else {
            Ok(())
        };

        let (result, transitioned) = match window.window_handle() {
            Ok(handle) => {
                match self.protect_with_outcome(label, trigger, tauri_res, |protector, mode| {
                    protector.apply(handle, mode)
                }) {
                    Ok((record, changed)) => (Ok(record), changed),
                    Err((err, changed)) => (Err(err), changed),
                }
            }
            Err(err) => {
                let reason = format!("failed to obtain window handle: {err}");
                let changed = self
                    .record_verification_failure(label, trigger, reason.clone())
                    .map_or(true, |opt| opt.is_some());
                (
                    Err(DesktopError::SecurityPolicyViolation(format!(
                        "display capture protection failed for window `{label}` during `{trigger}`: {reason}"
                    ))),
                    changed,
                )
            }
        };

        if transitioned || Self::is_explicit_emit_trigger(trigger) {
            let _ = window
                .app_handle()
                .emit(EVENT_DISPLAY_PROTECTION_STATUS, self.snapshot());
        }
        result
    }

    /// Applies display-capture protection to a [`tauri::Window`] (typically from
    /// `on_window_event`) using its lifetime-bound [`WindowHandle<'_>`], emitting
    /// [`EVENT_DISPLAY_PROTECTION_STATUS`] only on transitions or explicit triggers.
    pub fn protect_window<R: tauri::Runtime>(
        &self,
        window: &tauri::Window<R>,
        trigger: &str,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        let label = window.label();
        let tauri_res = if self.should_call_tauri_content_protection() {
            window
                .set_content_protected(true)
                .map_err(|err| err.to_string())
        } else {
            Ok(())
        };

        let (result, transitioned) = match window.window_handle() {
            Ok(handle) => {
                match self.protect_with_outcome(label, trigger, tauri_res, |protector, mode| {
                    protector.apply(handle, mode)
                }) {
                    Ok((record, changed)) => (Ok(record), changed),
                    Err((err, changed)) => (Err(err), changed),
                }
            }
            Err(err) => {
                let reason = format!("failed to obtain window handle: {err}");
                let changed = self
                    .record_verification_failure(label, trigger, reason.clone())
                    .map_or(true, |opt| opt.is_some());
                (
                    Err(DesktopError::SecurityPolicyViolation(format!(
                        "display capture protection failed for window `{label}` during `{trigger}`: {reason}"
                    ))),
                    changed,
                )
            }
        };

        if transitioned || Self::is_explicit_emit_trigger(trigger) {
            let _ = window
                .app_handle()
                .emit(EVENT_DISPLAY_PROTECTION_STATUS, self.snapshot());
        }
        result
    }

    /// Lightweight query-first verification for high-frequency `WindowEvent::Moved` /
    /// `WindowEvent::Resized` events.
    ///
    /// When the window is already tracked as compliant (with no unresolved Tauri error)
    /// and live `query` readback confirms policy compliance, updates metadata without
    /// re-invoking `apply` and without emitting an IPC event. If `query` fails, drifts,
    /// or the window is not yet compliant, immediately invokes full [`Self::protect_window`].
    pub fn reverify_window_on_geometry_event<R: tauri::Runtime>(
        &self,
        window: &tauri::Window<R>,
        trigger: &str,
    ) -> Result<WindowDisplayProtectionDto, DesktopError> {
        let label = window.label();
        let handle = match window.window_handle() {
            Ok(handle) => handle,
            Err(err) => {
                let reason = format!("failed to obtain window handle: {err}");
                let changed = self
                    .record_verification_failure(label, trigger, reason.clone())
                    .map_or(true, |opt| opt.is_some());
                if changed {
                    let _ = window
                        .app_handle()
                        .emit(EVENT_DISPLAY_PROTECTION_STATUS, self.snapshot());
                }
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "display capture protection failed for window `{label}` during `{trigger}`: {reason}"
                )));
            }
        };

        let outcome = self.reverify_geometry_with(
            label,
            trigger,
            |protector| protector.query(handle),
            |protector, mode| protector.apply(handle, mode),
            || {
                if self.should_call_tauri_content_protection() {
                    window
                        .set_content_protected(true)
                        .map_err(|err| err.to_string())
                } else {
                    Ok(())
                }
            },
        );

        match outcome {
            Ok((record, transitioned)) => {
                if transitioned {
                    let _ = window
                        .app_handle()
                        .emit(EVENT_DISPLAY_PROTECTION_STATUS, self.snapshot());
                }
                Ok(record)
            }
            Err((err, transitioned)) => {
                if transitioned {
                    let _ = window
                        .app_handle()
                        .emit(EVENT_DISPLAY_PROTECTION_STATUS, self.snapshot());
                }
                Err(err)
            }
        }
    }

    /// Removes a destroyed window from the active protection tracking map, records
    /// its label in the destroyed set so late lifecycle/IPC failures cannot resurrect
    /// it as a ghost entry, and increments [`Self::failure_epoch`].
    pub fn unregister_window(&self, window_label: &str) {
        match self.windows.lock() {
            Ok(mut guard) => {
                guard.windows.remove(window_label);
                guard.destroyed_windows.insert(window_label.to_owned());
                self.bump_failure_epoch();
            }
            Err(_poisoned) => {
                self.bump_failure_epoch();
            }
        }
    }

    /// Fail-closed gate invoked before any sensitive document or workspace metadata
    /// may be opened, viewed, listed, edited, watermarked, or saved.
    pub fn ensure_sensitive_document_access_allowed(&self) -> Result<(), DesktopError> {
        self.config.validate()?;
        let guard = self.lock_windows()?;
        self.evaluate_windows_locked(&guard.windows)
    }

    /// Returns an atomic, non-secret snapshot of display-capture protection across all
    /// tracked desktop windows. Fails closed without panicking if the internal mutex is
    /// poisoned.
    #[must_use]
    pub fn snapshot(&self) -> DisplayProtectionSnapshotDto {
        let Ok(guard) = self.windows.lock() else {
            self.bump_failure_epoch();
            return DisplayProtectionSnapshotDto {
                configured_mode: self.config.mode,
                enforcement: self.config.enforcement,
                host_platform: self.config.host_platform.clone(),
                sensitive_documents_allowed: false,
                denial_reason: Some(LOCK_POISONED_ERROR.to_owned()),
                windows: Vec::new(),
            };
        };

        let gate_result = self
            .config
            .validate()
            .and_then(|()| self.evaluate_windows_locked(&guard.windows));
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
            windows: guard.windows.values().map(|w| w.dto.clone()).collect(),
        }
    }

    fn bump_failure_epoch(&self) {
        self.failure_epoch.fetch_add(1, Ordering::AcqRel);
    }

    fn should_call_tauri_content_protection(&self) -> bool {
        DisplayProtectionConfig::should_invoke_tauri_content_protection_for_os(
            std::env::consts::OS,
            self.config.mode,
        )
    }

    fn is_explicit_emit_trigger(trigger: &str) -> bool {
        matches!(trigger, "window_created" | "ipc_verify")
    }

    fn lock_windows(&self) -> Result<MutexGuard<'_, WindowsState>, DesktopError> {
        self.windows.lock().map_err(|_poisoned| {
            self.bump_failure_epoch();
            DesktopError::SecurityPolicyViolation(LOCK_POISONED_ERROR.to_owned())
        })
    }

    fn is_window_destroyed(&self, window_label: &str) -> Result<bool, DesktopError> {
        let guard = self.lock_windows()?;
        Ok(guard.destroyed_windows.contains(window_label))
    }

    fn is_window_currently_compliant(
        &self,
        window_label: &str,
    ) -> Result<(bool, bool), DesktopError> {
        let guard = self.lock_windows()?;
        let destroyed = guard.destroyed_windows.contains(window_label);
        let compliant = guard.windows.get(window_label).is_some_and(|w| {
            w.dto.compliant
                && w.dto.last_error.is_none()
                && w.tauri_content_protected_error.is_none()
        });
        Ok((destroyed, compliant))
    }

    fn protect_with_outcome<F>(
        &self,
        window_label: &str,
        trigger: &str,
        tauri_content_protected_ok: Result<(), String>,
        apply_fn: F,
    ) -> Result<(WindowDisplayProtectionDto, bool), (DesktopError, bool)>
    where
        F: FnOnce(
            &dyn DisplayCaptureProtector,
            DisplayCaptureMode,
        ) -> Result<DisplayCaptureStatus, veil_sandbox::SandboxError>,
    {
        if let Err(err) = self.config.validate() {
            return Err((err, false));
        }
        if trigger != "window_created" {
            match self.is_window_destroyed(window_label) {
                Ok(true) => {
                    return Err((
                        DesktopError::SecurityPolicyViolation(format!(
                            "window `{window_label}` was already destroyed; ignoring stale `{trigger}` check"
                        )),
                        false,
                    ));
                }
                Ok(false) => {}
                Err(err) => return Err((err, false)),
            }
        }

        let now = Utc::now();
        match apply_fn(&*self.protector, self.config.mode) {
            Ok(status) => self.finish_apply_ok(
                window_label,
                trigger,
                status,
                tauri_content_protected_ok,
                now,
            ),
            Err(err) => {
                self.finish_apply_err(window_label, trigger, &err, tauri_content_protected_ok, now)
            }
        }
    }

    fn finish_apply_ok(
        &self,
        window_label: &str,
        trigger: &str,
        status: DisplayCaptureStatus,
        tauri_content_protected_ok: Result<(), String>,
        now: DateTime<Utc>,
    ) -> Result<(WindowDisplayProtectionDto, bool), (DesktopError, bool)> {
        let base_failure = self.evaluate_status_compliance(&status).err();
        let tauri_error = match tauri_content_protected_ok {
            Err(tauri_err)
                if self.config.requires_native_protection()
                    || !matches!(status, DisplayCaptureStatus::UnsupportedOnPlatform { .. }) =>
            {
                Some(format!("Tauri content protection flag failed: {tauri_err}"))
            }
            Ok(()) | Err(_) => None,
        };

        let outcome = match self.update_window_record_inner(
            window_label,
            Some(status),
            base_failure,
            TauriErrorUpdate::Set(tauri_error),
            trigger,
            now,
        ) {
            Ok(o) => o,
            Err(err) => return Err((err, false)),
        };

        match outcome {
            RecordUpdateOutcome::IgnoredDestroyed => Err((
                DesktopError::SecurityPolicyViolation(format!(
                    "window `{window_label}` was already destroyed; ignoring stale `{trigger}` check"
                )),
                false,
            )),
            RecordUpdateOutcome::Updated {
                record,
                transitioned,
            } => {
                if let Some(reason) = record.last_error.clone() {
                    tracing::error!(
                        window_label,
                        trigger,
                        error = %reason,
                        "OS display capture protection check failed closed"
                    );
                    return Err((
                        DesktopError::SecurityPolicyViolation(format!(
                            "display capture protection failed for window `{window_label}` during `{trigger}`: {reason}"
                        )),
                        transitioned,
                    ));
                }
                Ok((record, transitioned))
            }
        }
    }

    fn finish_apply_err(
        &self,
        window_label: &str,
        trigger: &str,
        err: &veil_sandbox::SandboxError,
        tauri_content_protected_ok: Result<(), String>,
        now: DateTime<Utc>,
    ) -> Result<(WindowDisplayProtectionDto, bool), (DesktopError, bool)> {
        let reason = err.to_string();
        let tauri_update = match tauri_content_protected_ok {
            Ok(()) => TauriErrorUpdate::Preserve,
            Err(tauri_err) => TauriErrorUpdate::Set(Some(format!(
                "Tauri content protection flag failed: {tauri_err}"
            ))),
        };
        let transitioned = match self.update_window_record_inner(
            window_label,
            None,
            Some(reason.clone()),
            tauri_update,
            trigger,
            now,
        ) {
            Ok(RecordUpdateOutcome::Updated { transitioned, .. }) => transitioned,
            Ok(RecordUpdateOutcome::IgnoredDestroyed) => false,
            Err(lock_err) => return Err((lock_err, false)),
        };
        tracing::error!(
            window_label,
            trigger,
            error = %reason,
            "OS display capture protector returned an error; failing closed"
        );
        Err((
            DesktopError::SecurityPolicyViolation(format!(
                "display capture protection failed for window `{window_label}` during `{trigger}`: {reason}"
            )),
            transitioned,
        ))
    }

    fn query_with_outcome<F>(
        &self,
        window_label: &str,
        trigger: &str,
        query_fn: F,
    ) -> Result<(WindowDisplayProtectionDto, bool), (DesktopError, bool)>
    where
        F: FnOnce(
            &dyn DisplayCaptureProtector,
        ) -> Result<DisplayCaptureStatus, veil_sandbox::SandboxError>,
    {
        if let Err(err) = self.config.validate() {
            return Err((err, false));
        }
        if trigger != "window_created" {
            match self.is_window_destroyed(window_label) {
                Ok(true) => {
                    return Err((
                        DesktopError::SecurityPolicyViolation(format!(
                            "window `{window_label}` was already destroyed; ignoring stale `{trigger}` query"
                        )),
                        false,
                    ));
                }
                Ok(false) => {}
                Err(err) => return Err((err, false)),
            }
        }

        let now = Utc::now();
        match query_fn(&*self.protector) {
            Ok(status) => {
                let base_failure = self.evaluate_status_compliance(&status).err();
                let outcome = match self.update_window_record_inner(
                    window_label,
                    Some(status),
                    base_failure,
                    TauriErrorUpdate::Preserve,
                    trigger,
                    now,
                ) {
                    Ok(o) => o,
                    Err(err) => return Err((err, false)),
                };

                match outcome {
                    RecordUpdateOutcome::IgnoredDestroyed => Err((
                        DesktopError::SecurityPolicyViolation(format!(
                            "window `{window_label}` was already destroyed; ignoring stale `{trigger}` query"
                        )),
                        false,
                    )),
                    RecordUpdateOutcome::Updated {
                        record,
                        transitioned,
                    } => {
                        if let Some(reason) = record.last_error.clone() {
                            return Err((
                                DesktopError::SecurityPolicyViolation(format!(
                                    "display capture protection query failed for window `{window_label}` during `{trigger}`: {reason}"
                                )),
                                transitioned,
                            ));
                        }
                        Ok((record, transitioned))
                    }
                }
            }
            Err(err) => {
                let reason = err.to_string();
                let transitioned = match self.update_window_record_inner(
                    window_label,
                    None,
                    Some(reason.clone()),
                    TauriErrorUpdate::Preserve,
                    trigger,
                    now,
                ) {
                    Ok(RecordUpdateOutcome::Updated { transitioned, .. }) => transitioned,
                    Ok(RecordUpdateOutcome::IgnoredDestroyed) => false,
                    Err(lock_err) => return Err((lock_err, false)),
                };
                Err((
                    DesktopError::SecurityPolicyViolation(format!(
                        "display capture protection query failed for window `{window_label}` during `{trigger}`: {reason}"
                    )),
                    transitioned,
                ))
            }
        }
    }

    fn reverify_geometry_with<FQ, FA, FT>(
        &self,
        window_label: &str,
        trigger: &str,
        query_fn: FQ,
        apply_fn: FA,
        tauri_fn: FT,
    ) -> Result<(WindowDisplayProtectionDto, bool), (DesktopError, bool)>
    where
        FQ: FnOnce(
            &dyn DisplayCaptureProtector,
        ) -> Result<DisplayCaptureStatus, veil_sandbox::SandboxError>,
        FA: FnOnce(
            &dyn DisplayCaptureProtector,
            DisplayCaptureMode,
        ) -> Result<DisplayCaptureStatus, veil_sandbox::SandboxError>,
        FT: FnOnce() -> Result<(), String>,
    {
        if let Err(err) = self.config.validate() {
            return Err((err, false));
        }
        let (destroyed, currently_compliant) =
            match self.is_window_currently_compliant(window_label) {
                Ok(flags) => flags,
                Err(err) => return Err((err, false)),
            };
        if destroyed {
            return Err((
                DesktopError::SecurityPolicyViolation(format!(
                    "window `{window_label}` was already destroyed; ignoring stale `{trigger}` event"
                )),
                false,
            ));
        }

        if currently_compliant
            && let Ok(status) = query_fn(&*self.protector)
            && self.evaluate_status_compliance(&status).is_ok()
        {
            let now = Utc::now();
            let outcome =
                match self.update_geometry_query_record(window_label, status, trigger, now) {
                    Ok(o) => o,
                    Err(err) => return Err((err, false)),
                };
            match outcome {
                RecordUpdateOutcome::IgnoredDestroyed => {
                    return Err((
                        DesktopError::SecurityPolicyViolation(format!(
                            "window `{window_label}` was already destroyed; ignoring stale `{trigger}` event"
                        )),
                        false,
                    ));
                }
                RecordUpdateOutcome::Updated {
                    record,
                    transitioned,
                } if record.compliant => {
                    return Ok((record, transitioned));
                }
                RecordUpdateOutcome::Updated { .. } => {
                    // Concurrent unresolved Tauri failure appeared; fall through to full apply.
                }
            }
        }

        // Window not yet compliant, or live query failed/drifted: perform full re-apply.
        let tauri_res = tauri_fn();
        self.protect_with_outcome(window_label, trigger, tauri_res, apply_fn)
    }

    fn update_geometry_query_record(
        &self,
        window_label: &str,
        observed_status: DisplayCaptureStatus,
        trigger: &str,
        updated_at: DateTime<Utc>,
    ) -> Result<RecordUpdateOutcome, DesktopError> {
        let mut guard = self.lock_windows()?;
        if guard.destroyed_windows.contains(window_label) {
            return Ok(RecordUpdateOutcome::IgnoredDestroyed);
        }
        let Some(existing) = guard.windows.get_mut(window_label) else {
            // Window disappeared concurrently; caller will fall back to full apply.
            return Ok(RecordUpdateOutcome::Updated {
                record: WindowDisplayProtectionDto {
                    window_label: window_label.to_owned(),
                    status: None,
                    compliant: false,
                    last_trigger: trigger.to_owned(),
                    apply_count: 0,
                    verified_apply_count: 0,
                    last_error: Some("window not yet registered".to_owned()),
                    updated_at,
                },
                transitioned: false,
            });
        };

        if existing.tauri_content_protected_error.is_some()
            || !existing.dto.compliant
            || existing.dto.last_error.is_some()
        {
            return Ok(RecordUpdateOutcome::Updated {
                record: existing.dto.clone(),
                transitioned: false,
            });
        }

        // Preserve existing compliant `Protected` status on macOS where `MonitorOnly`
        // and `ExcludeFromCapture` map to the same OS flag (`NSWindowSharingNone`) so
        // geometry queries do not emit spurious status transitions, while accurately
        // reflecting status updates on Windows and Linux.
        let preserve_macos_protected = self.config.host_platform == "macos"
            && matches!(
                existing.dto.status,
                Some(DisplayCaptureStatus::Protected { .. })
            )
            && matches!(observed_status, DisplayCaptureStatus::Protected { .. });
        if !preserve_macos_protected {
            existing.dto.status = Some(observed_status);
        }
        trigger.clone_into(&mut existing.dto.last_trigger);
        existing.dto.apply_count = existing.dto.apply_count.saturating_add(1);
        existing.dto.verified_apply_count = existing.dto.verified_apply_count.saturating_add(1);
        existing.dto.updated_at = updated_at;

        Ok(RecordUpdateOutcome::Updated {
            record: existing.dto.clone(),
            transitioned: false,
        })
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
                } else if self.config.normalized_host_platform() == "windows"
                    && *mode != self.config.mode
                {
                    Err(format!(
                        "Windows display capture affinity mode drifted: configured {:?}, observed {:?}",
                        self.config.mode, mode
                    ))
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
        windows: &BTreeMap<String, TrackedWindow>,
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

        for (label, tracked) in windows {
            let record = &tracked.dto;
            if let Some(ref tauri_err) = tracked.tauri_content_protected_error {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "display capture protection is not verified for window `{label}`: {tauri_err}"
                )));
            }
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

    fn update_window_record_inner(
        &self,
        window_label: &str,
        status: Option<DisplayCaptureStatus>,
        base_failure_reason: Option<String>,
        tauri_error_update: TauriErrorUpdate,
        trigger: &str,
        updated_at: DateTime<Utc>,
    ) -> Result<RecordUpdateOutcome, DesktopError> {
        let mut guard = self.lock_windows()?;
        if trigger == "window_created" {
            guard.destroyed_windows.remove(window_label);
        } else if guard.destroyed_windows.contains(window_label) {
            return Ok(RecordUpdateOutcome::IgnoredDestroyed);
        }

        let existing = guard.windows.get(window_label);
        let (prev_apply_count, prev_verified_count) = existing.map_or((0, 0), |entry| {
            (entry.dto.apply_count, entry.dto.verified_apply_count)
        });
        let effective_tauri_error = match tauri_error_update {
            TauriErrorUpdate::Set(err) => err,
            TauriErrorUpdate::Preserve => {
                existing.and_then(|entry| entry.tauri_content_protected_error.clone())
            }
        };
        let last_error = base_failure_reason.or_else(|| effective_tauri_error.clone());
        let compliant = last_error.is_none();

        if !compliant {
            self.bump_failure_epoch();
        }

        let transitioned = existing.is_none_or(|prev| {
            prev.dto.status != status
                || prev.dto.compliant != compliant
                || prev.dto.last_error != last_error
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
        guard.windows.insert(
            window_label.to_owned(),
            TrackedWindow {
                dto: record.clone(),
                tauri_content_protected_error: effective_tauri_error,
            },
        );
        Ok(RecordUpdateOutcome::Updated {
            record,
            transitioned,
        })
    }
}

/// Purges active decrypted documents on display-capture protection loss and
/// unconditionally emits both [`EVENT_DISPLAY_PROTECTION_STATUS`] and
/// [`EVENT_SESSION_PURGED`] (even when 0 documents are open) so `WebView` UI
/// immediately scrubs decrypted workspace trees, viewer canvases, and editor buffers.
pub fn handle_display_protection_loss<E>(
    state: &DesktopAppState,
    display_protection: &DisplayProtectionManager,
    mut emit_events: E,
) -> PurgeSummary
where
    E: FnMut(DisplayProtectionSnapshotDto, SessionPurgeEventDto),
{
    let summary = state.purge_documents_for_display_protection_loss();
    let snapshot = display_protection.snapshot();
    let purge_event = SessionPurgeEventDto {
        reason: "display_protection_failed".to_owned(),
        purged_document_sessions: summary.purged_document_sessions,
        purged_secret_targets: summary.purged_secret_targets,
    };
    emit_events(snapshot, purge_event);
    summary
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
/// If verification fails or times out on a live window (or leaves overall protection
/// non-compliant), immediately purges all open in-memory document & viewer sessions
/// and emits [`EVENT_SESSION_PURGED`].
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn verify_display_protection(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<DesktopAppState>>,
    display_protection: State<'_, Arc<DisplayProtectionManager>>,
) -> Result<DisplayProtectionSnapshotDto, DesktopError> {
    let label = window.label().to_owned();
    let label_for_main = label.clone();
    let window_for_main = window.clone();
    let manager = Arc::clone(&display_protection);
    let (tx, rx) = tokio::sync::oneshot::channel();

    let dispatch_result = window.run_on_main_thread(move || {
        if window_for_main
            .app_handle()
            .get_webview_window(&label_for_main)
            .is_none()
        {
            let _ = tx.send(Err(DesktopError::SecurityPolicyViolation(format!(
                "window `{label_for_main}` was closed before display protection verification completed"
            ))));
            return;
        }
        let res = manager.protect_webview_window(&window_for_main, "ipc_verify");
        let _ = tx.send(res);
    });

    let verification_result = match dispatch_result {
        Err(err) => {
            let reason = format!("failed to dispatch verification onto UI main thread: {err}");
            if window.app_handle().get_webview_window(&label).is_some()
                && display_protection
                    .record_verification_failure(&label, "ipc_verify", &reason)
                    .map_or(true, |opt| opt.is_some())
            {
                let _ = window.app_handle().emit(
                    EVENT_DISPLAY_PROTECTION_STATUS,
                    display_protection.snapshot(),
                );
            }
            Err(DesktopError::SecurityPolicyViolation(reason))
        }
        Ok(()) => match tokio::time::timeout(DISPLAY_PROTECTION_MAIN_THREAD_TIMEOUT, rx).await {
            Ok(Ok(Ok(_record))) => Ok(()),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_closed)) => {
                let reason =
                    "main-thread display protection verification channel closed before completion"
                        .to_owned();
                if window.app_handle().get_webview_window(&label).is_some()
                    && display_protection
                        .record_verification_failure(&label, "ipc_verify", &reason)
                        .map_or(true, |opt| opt.is_some())
                {
                    let _ = window.app_handle().emit(
                        EVENT_DISPLAY_PROTECTION_STATUS,
                        display_protection.snapshot(),
                    );
                }
                Err(DesktopError::SecurityPolicyViolation(reason))
            }
            Err(_elapsed) => {
                let reason = format!(
                    "display capture protection verification timed out after {} ms",
                    DISPLAY_PROTECTION_MAIN_THREAD_TIMEOUT.as_millis()
                );
                if window.app_handle().get_webview_window(&label).is_some()
                    && display_protection
                        .record_verification_failure(&label, "ipc_verify", &reason)
                        .map_or(true, |opt| opt.is_some())
                {
                    let _ = window.app_handle().emit(
                        EVENT_DISPLAY_PROTECTION_STATUS,
                        display_protection.snapshot(),
                    );
                }
                Err(DesktopError::SecurityPolicyViolation(reason))
            }
        },
    };

    if let Err(err) = verification_result {
        if display_protection
            .ensure_sensitive_document_access_allowed()
            .is_err()
        {
            crate::ipc::exit_main_window_fullscreen_best_effort(window.app_handle());
            let _summary = handle_display_protection_loss(
                &state,
                &display_protection,
                |snapshot, purge_evt| {
                    let _ = window
                        .app_handle()
                        .emit(EVENT_DISPLAY_PROTECTION_STATUS, snapshot);
                    let _ = window.app_handle().emit(EVENT_SESSION_PURGED, purge_evt);
                },
            );
        }
        return Err(err);
    }

    Ok(display_protection.snapshot())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use veil_sandbox::display_capture::MockDisplayCaptureProtector;

    #[test]
    fn poisoned_windows_mutex_fails_closed_without_panicking() {
        let mock = Arc::new(MockDisplayCaptureProtector::new_verified());
        let mgr = Arc::new(
            DisplayProtectionManager::with_protector(
                DisplayProtectionConfig {
                    mode: DisplayCaptureMode::MonitorOnly,
                    enforcement: DisplayProtectionEnforcement::PlatformAdaptive,
                    host_platform: "windows".to_owned(),
                },
                mock,
            )
            .expect("construct manager"),
        );

        mgr.protect_synthetic("main", "win32", "window_created", Ok(()))
            .expect("initial protection succeeds");
        mgr.ensure_sensitive_document_access_allowed()
            .expect("access allowed before poisoning");
        let epoch_before = mgr.failure_epoch();

        let poison_mgr = Arc::clone(&mgr);
        let join_res = std::thread::spawn(move || {
            let _guard = poison_mgr.windows.lock().expect("acquire lock to poison");
            panic!("intentional panic while holding DisplayProtectionManager::windows");
        })
        .join();
        assert!(join_res.is_err(), "poisoning thread must panic");

        // Security gate, snapshot, apply, query, and record_verification_failure MUST ALL fail
        // closed without panicking and MUST NOT recover stale compliant state!
        let gate_err = mgr
            .ensure_sensitive_document_access_allowed()
            .expect_err("poisoned mutex must fail closed");
        assert!(matches!(
            gate_err,
            DesktopError::SecurityPolicyViolation(ref msg) if msg.contains("poisoned")
        ));
        assert!(mgr.failure_epoch() > epoch_before);

        let snap = mgr.snapshot();
        assert!(!snap.sensitive_documents_allowed);
        assert!(
            snap.denial_reason
                .as_deref()
                .is_some_and(|r| r.contains("poisoned"))
        );
        assert_eq!(snap.windows.len(), 0);

        assert!(matches!(
            mgr.protect_synthetic("main", "win32", "window_focused", Ok(())),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            mgr.verify_synthetic_query("main", "win32", "periodic_audit"),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            mgr.record_verification_failure("main", "ipc_verify", "test"),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
    }

    #[test]
    fn windows_monitor_only_skips_redundant_tauri_set_content_protected() {
        assert!(
            !DisplayProtectionConfig::should_invoke_tauri_content_protection_for_os(
                "windows",
                DisplayCaptureMode::MonitorOnly,
            )
        );
        assert!(
            !DisplayProtectionConfig::should_invoke_tauri_content_protection_for_os(
                "WINDOWS",
                DisplayCaptureMode::MonitorOnly,
            )
        );
        assert!(
            DisplayProtectionConfig::should_invoke_tauri_content_protection_for_os(
                "windows",
                DisplayCaptureMode::ExcludeFromCapture,
            )
        );
        assert!(
            DisplayProtectionConfig::should_invoke_tauri_content_protection_for_os(
                "macos",
                DisplayCaptureMode::MonitorOnly,
            )
        );
        assert!(
            DisplayProtectionConfig::should_invoke_tauri_content_protection_for_os(
                "macos",
                DisplayCaptureMode::ExcludeFromCapture,
            )
        );
        assert!(
            DisplayProtectionConfig::should_invoke_tauri_content_protection_for_os(
                "linux",
                DisplayCaptureMode::MonitorOnly,
            )
        );
    }

    #[test]
    fn handle_display_protection_loss_emits_events_even_with_zero_open_documents() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = crate::state::DesktopRuntimeConfig {
            server_url: "http://127.0.0.1:8080".to_owned(),
            nextcloud_url: "http://127.0.0.1:8081".to_owned(),
            config_dir: dir.path().to_path_buf(),
            sync_root: None,
            storage_backend: crate::state::StorageBackendConfig::default(),
            sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
            keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::Required,
            pinned_capability_key_fingerprint: None,
            kdf_params: veil_crypto::KdfParams::new(1024, 1, 1).expect("kdf params"),
            require_blob_commitments: false,
        };
        let state = Arc::new(DesktopAppState::new(cfg).expect("desktop state"));
        assert_eq!(state.open_document_session_count(), 0);

        let mock = Arc::new(MockDisplayCaptureProtector::new_failing(
            "SetWindowDisplayAffinity failed: ERROR_ACCESS_DENIED",
        ));
        let mgr = Arc::new(
            DisplayProtectionManager::with_protector(
                DisplayProtectionConfig {
                    mode: DisplayCaptureMode::ExcludeFromCapture,
                    enforcement: DisplayProtectionEnforcement::StrictFailClosed,
                    host_platform: "windows".to_owned(),
                },
                mock,
            )
            .expect("construct manager"),
        );
        state.attach_display_protection(Arc::clone(&mgr));
        assert!(
            mgr.protect_synthetic("main", "win32", "window_focused", Ok(()))
                .is_err()
        );

        let mut emitted: Vec<(DisplayProtectionSnapshotDto, SessionPurgeEventDto)> = Vec::new();
        let summary = handle_display_protection_loss(&state, &mgr, |snap, purge| {
            emitted.push((snap, purge));
        });

        assert_eq!(summary.purged_document_sessions, 0);
        assert_eq!(summary.purged_secret_targets, 0);
        assert_eq!(
            emitted.len(),
            1,
            "both display-protection and purge events must emit even when 0 documents are open"
        );
        let (snap, purge_evt) = &emitted[0];
        assert!(!snap.sensitive_documents_allowed);
        assert!(snap.denial_reason.is_some());
        assert_eq!(purge_evt.reason, "display_protection_failed");
        assert_eq!(purge_evt.purged_document_sessions, 0);
        assert_eq!(purge_evt.purged_secret_targets, 0);
    }
}
