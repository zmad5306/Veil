//! OS-level display-capture and screen-sharing protection contracts.
//!
//! Wave 1 (`#50`) defines the platform-agnostic traits, status types, and safe
//! stub entrypoint. Wave 2 (`#46 + #47`) provides the audited Windows
//! `SetWindowDisplayAffinity` and macOS `NSWindow.setSharingType` implementations
//! inside this module while keeping `veil-desktop` strictly `#![forbid(unsafe_code)]`.

use core::fmt;

use raw_window_handle::RawWindowHandle;
use serde::{Deserialize, Serialize};

use crate::error::SandboxError;

/// Desired OS-level display capture protection mode for a Veil window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayCaptureMode {
    /// Standard window capture behavior (not protected).
    AllowCapture,
    /// Hide the window completely from screen captures / recordings (`WDA_EXCLUDEFROMCAPTURE` / `NSWindowSharingNone`).
    #[default]
    ExcludeFromCapture,
    /// Render the window black on capture devices while remaining visible on the local monitor (`WDA_MONITOR`).
    MonitorOnly,
}

/// Verified outcome of applying or querying OS display-capture protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DisplayCaptureStatus {
    /// OS display-capture masking is active.
    Protected {
        /// Applied display capture mode.
        mode: DisplayCaptureMode,
        /// Whether a readback query confirmed the OS flag took effect.
        verified_readback: bool,
    },
    /// Display-capture protection is disabled or not applied.
    Unprotected,
    /// The host platform does not expose a native window display-capture protection API.
    UnsupportedOnPlatform {
        /// Canonical OS identifier (`std::env::consts::OS`).
        platform: String,
    },
}

/// Trait abstracting OS display-capture protection for deterministic testing and DI.
pub trait DisplayCaptureProtector: Send + Sync + fmt::Debug {
    /// Applies `mode` to the window identified by `raw_handle` and verifies readback where supported.
    fn apply(
        &self,
        raw_handle: RawWindowHandle,
        mode: DisplayCaptureMode,
    ) -> Result<DisplayCaptureStatus, SandboxError>;

    /// Queries the current display-capture protection status of `raw_handle`.
    fn query(&self, raw_handle: RawWindowHandle) -> Result<DisplayCaptureStatus, SandboxError>;
}

/// Cross-platform stub entrypoint for Wave 1 (`#50`); Wave 2 (`#46 + #47`) wires
/// Windows `SetWindowDisplayAffinity` and macOS `NSWindow.setSharingType`.
pub fn apply_display_capture_protection(
    _raw_handle: RawWindowHandle,
    _mode: DisplayCaptureMode,
) -> Result<DisplayCaptureStatus, SandboxError> {
    Ok(DisplayCaptureStatus::UnsupportedOnPlatform {
        platform: std::env::consts::OS.to_owned(),
    })
}
