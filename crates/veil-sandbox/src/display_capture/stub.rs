//! Fallback display-capture protector for platforms without a universal native
//! OS window-capture affinity flag (e.g., Linux under Wayland/X11).
//!
//! Because Wayland compositors and X11 servers do not expose a standardized,
//! kernel-enforced equivalent to Win32 `SetWindowDisplayAffinity` or macOS
//! `NSWindow.setSharingType`, this protector explicitly reports
//! [`DisplayCaptureStatus::UnsupportedOnPlatform`] so policy enforcement layers
//! (`veil-desktop`'s `DisplayProtectionEnforcement`) can decide cleanly between
//! `PlatformAdaptive` and `StrictFailClosed`.

use raw_window_handle::WindowHandle;

use super::{DisplayCaptureMode, DisplayCaptureProtector, DisplayCaptureStatus};
use crate::error::SandboxError;

/// Platform fallback [`DisplayCaptureProtector`] returning
/// [`DisplayCaptureStatus::UnsupportedOnPlatform`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubDisplayCaptureProtector {
    platform: String,
}

impl StubDisplayCaptureProtector {
    /// Creates a stub protector reporting `std::env::consts::OS`.
    #[must_use]
    pub fn current_platform() -> Self {
        Self {
            platform: std::env::consts::OS.to_owned(),
        }
    }

    /// Creates a stub protector reporting an explicit canonical platform identifier
    /// (useful in cross-platform policy tests).
    #[must_use]
    pub fn for_platform(platform: impl Into<String>) -> Self {
        Self {
            platform: platform.into(),
        }
    }

    /// Returns the platform identifier reported by this stub.
    #[must_use]
    pub fn platform(&self) -> &str {
        &self.platform
    }

    fn unsupported_status(&self) -> DisplayCaptureStatus {
        DisplayCaptureStatus::UnsupportedOnPlatform {
            platform: self.platform.clone(),
        }
    }
}

impl Default for StubDisplayCaptureProtector {
    fn default() -> Self {
        Self::current_platform()
    }
}

impl DisplayCaptureProtector for StubDisplayCaptureProtector {
    fn apply(
        &self,
        _window_handle: WindowHandle<'_>,
        _mode: DisplayCaptureMode,
    ) -> Result<DisplayCaptureStatus, SandboxError> {
        Ok(self.unsupported_status())
    }

    fn query(
        &self,
        _window_handle: WindowHandle<'_>,
    ) -> Result<DisplayCaptureStatus, SandboxError> {
        Ok(self.unsupported_status())
    }

    fn apply_synthetic(
        &self,
        _handle_kind: &'static str,
        _mode: DisplayCaptureMode,
    ) -> Result<DisplayCaptureStatus, SandboxError> {
        Ok(self.unsupported_status())
    }

    fn query_synthetic(
        &self,
        _handle_kind: &'static str,
    ) -> Result<DisplayCaptureStatus, SandboxError> {
        Ok(self.unsupported_status())
    }
}
