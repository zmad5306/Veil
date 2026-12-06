//! OS-level display-capture and screen-sharing protection contracts and native
//! platform backends (HLR §6, §7; Stories `#46`, `#47`).
//!
//! - **Windows (`#46`)**: Win32 `SetWindowDisplayAffinity` (`WDA_MONITOR` /
//!   `WDA_EXCLUDEFROMCAPTURE` / `WDA_NONE`) with mandatory `GetWindowDisplayAffinity`
//!   readback verification.
//! - **macOS (`#47`)**: `AppKit` `NSWindow::setSharingType` (`NSWindowSharingNone` /
//!   `NSWindowSharingReadOnly`) on the verified `AppKit` main thread with mandatory
//!   `NSWindow::sharingType` readback verification.
//! - **Other platforms (e.g., Linux)**: [`stub::StubDisplayCaptureProtector`] explicitly
//!   returns [`DisplayCaptureStatus::UnsupportedOnPlatform`] so desktop policy layers
//!   can apply `PlatformAdaptive` vs `StrictFailClosed` rules.
//!
//! All `unsafe` OS FFI lives strictly inside private helpers in the platform
//! submodules, keeping `veil-desktop` strictly `#![forbid(unsafe_code)]`.

#[cfg(target_os = "macos")]
mod macos;
pub mod stub;
#[cfg(target_os = "windows")]
mod windows;

use core::fmt;
use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};

use raw_window_handle::{RawWindowHandle, WindowHandle};
use serde::{Deserialize, Serialize};

use crate::error::SandboxError;

pub use stub::StubDisplayCaptureProtector;

/// Win32 `WDA_NONE` constant (`0x0000_0000`) — display capture unrestricted.
pub const WIN32_WDA_NONE: u32 = 0;

/// Win32 `WDA_MONITOR` constant (`0x0000_0001`) — window renders black on capture devices.
pub const WIN32_WDA_MONITOR: u32 = 1;

/// Win32 `WDA_EXCLUDEFROMCAPTURE` constant (`0x0000_0011`) — window hidden from captures.
pub const WIN32_WDA_EXCLUDEFROMCAPTURE: u32 = 17;

/// Win32 `ERROR_INVALID_PARAMETER` code (`87`), returned by `SetWindowDisplayAffinity`
/// when `WDA_EXCLUDEFROMCAPTURE` is requested on Windows 10 builds prior to version 2004.
pub const WIN32_ERROR_INVALID_PARAMETER: u32 = 87;

/// macOS `NSWindowSharingNone` raw integer value (`0`) — window excluded from capture/sharing.
pub const MACOS_WINDOW_SHARING_NONE: usize = 0;

/// macOS `NSWindowSharingReadOnly` raw integer value (`1`) — window readable by capture tools.
pub const MACOS_WINDOW_SHARING_READ_ONLY: usize = 1;

/// Legacy macOS `NSWindowSharingReadWrite` raw integer value (`2`) — window unprotected.
pub const MACOS_WINDOW_SHARING_READ_WRITE: usize = 2;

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
///
/// Safe [`Self::apply`] and [`Self::query`] methods accept a lifetime-bound
/// [`raw_window_handle::WindowHandle<'_>`] obtained from a live window owner (such as
/// `tauri::Window::window_handle()` or `tauri::WebviewWindow::window_handle()`), ensuring
/// OS FFI backends (especially macOS `AppKit`) never dereference dangling pointers from
/// safe Rust.
pub trait DisplayCaptureProtector: Send + Sync + fmt::Debug {
    /// Applies `mode` to the live window identified by `window_handle` and verifies
    /// readback where supported.
    fn apply(
        &self,
        window_handle: WindowHandle<'_>,
        mode: DisplayCaptureMode,
    ) -> Result<DisplayCaptureStatus, SandboxError>;

    /// Queries the current display-capture protection status of the live window
    /// identified by `window_handle`.
    fn query(&self, window_handle: WindowHandle<'_>) -> Result<DisplayCaptureStatus, SandboxError>;

    /// Applies `mode` against a synthetic (non-OS) handle-kind label for deterministic
    /// `#![forbid(unsafe_code)]` tests.
    ///
    /// The default implementation fails closed so production native protectors
    /// ([`NativeDisplayCaptureProtector`]) strictly reject synthetic handles; only
    /// [`MockDisplayCaptureProtector`] and [`StubDisplayCaptureProtector`] override this.
    fn apply_synthetic(
        &self,
        _handle_kind: &'static str,
        _mode: DisplayCaptureMode,
    ) -> Result<DisplayCaptureStatus, SandboxError> {
        Err(SandboxError::DisplayCaptureProtectionFailed(
            "synthetic handle rejected by native protector".to_owned(),
        ))
    }

    /// Queries a synthetic (non-OS) handle-kind label for deterministic
    /// `#![forbid(unsafe_code)]` tests.
    ///
    /// The default implementation fails closed so production native protectors
    /// ([`NativeDisplayCaptureProtector`]) strictly reject synthetic handles.
    fn query_synthetic(
        &self,
        _handle_kind: &'static str,
    ) -> Result<DisplayCaptureStatus, SandboxError> {
        Err(SandboxError::DisplayCaptureProtectionFailed(
            "synthetic handle rejected by native protector".to_owned(),
        ))
    }
}

/// Maps a [`DisplayCaptureMode`] to the corresponding Win32 `WINDOW_DISPLAY_AFFINITY` bits.
#[must_use]
pub const fn mode_to_win32_affinity_bits(mode: DisplayCaptureMode) -> u32 {
    match mode {
        DisplayCaptureMode::AllowCapture => WIN32_WDA_NONE,
        DisplayCaptureMode::MonitorOnly => WIN32_WDA_MONITOR,
        DisplayCaptureMode::ExcludeFromCapture => WIN32_WDA_EXCLUDEFROMCAPTURE,
    }
}

/// Maps Win32 `GetWindowDisplayAffinity` output bits to a verified [`DisplayCaptureStatus`].
///
/// Unrecognized bit patterns fail closed with [`SandboxError::DisplayCaptureProtectionFailed`].
pub fn win32_affinity_bits_to_status(bits: u32) -> Result<DisplayCaptureStatus, SandboxError> {
    match bits {
        WIN32_WDA_NONE => Ok(DisplayCaptureStatus::Unprotected),
        WIN32_WDA_MONITOR => Ok(DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::MonitorOnly,
            verified_readback: true,
        }),
        WIN32_WDA_EXCLUDEFROMCAPTURE => Ok(DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::ExcludeFromCapture,
            verified_readback: true,
        }),
        other => Err(SandboxError::DisplayCaptureProtectionFailed(format!(
            "unrecognized Win32 window display affinity flag 0x{other:08x}"
        ))),
    }
}

/// Applies Win32 display-capture affinity with Windows 10 pre-2004 fallback from
/// `WDA_EXCLUDEFROMCAPTURE` to `WDA_MONITOR` when `SetWindowDisplayAffinity` fails with
/// [`WIN32_ERROR_INVALID_PARAMETER`], followed by mandatory readback verification.
///
/// Fails closed on any other Win32 error, on non-`ExcludeFromCapture` failures, on fallback
/// failure, or on readback mismatch.
pub fn apply_win32_affinity_with_fallback<S, G>(
    mode: DisplayCaptureMode,
    mut set_affinity: S,
    mut get_affinity: G,
) -> Result<DisplayCaptureStatus, SandboxError>
where
    S: FnMut(u32) -> Result<(), (Option<u32>, String)>,
    G: FnMut() -> Result<u32, SandboxError>,
{
    let primary_bits = mode_to_win32_affinity_bits(mode);
    let expected_bits = match set_affinity(primary_bits) {
        Ok(()) => primary_bits,
        Err((Some(WIN32_ERROR_INVALID_PARAMETER), _))
            if mode == DisplayCaptureMode::ExcludeFromCapture =>
        {
            set_affinity(WIN32_WDA_MONITOR).map_err(|(_code, detail)| {
                SandboxError::DisplayCaptureProtectionFailed(format!(
                    "SetWindowDisplayAffinity fallback to WDA_MONITOR (0x{WIN32_WDA_MONITOR:x}) failed after ERROR_INVALID_PARAMETER: {detail}"
                ))
            })?;
            WIN32_WDA_MONITOR
        }
        Err((_code, detail)) => {
            return Err(SandboxError::DisplayCaptureProtectionFailed(format!(
                "SetWindowDisplayAffinity(0x{primary_bits:x}) failed: {detail}"
            )));
        }
    };

    let observed = get_affinity()?;
    if observed != expected_bits {
        return Err(SandboxError::DisplayCaptureProtectionFailed(format!(
            "Win32 GetWindowDisplayAffinity readback mismatch: expected 0x{expected_bits:x}, observed 0x{observed:x}"
        )));
    }

    win32_affinity_bits_to_status(observed)
}

/// Maps a [`DisplayCaptureMode`] to the corresponding macOS `NSWindowSharingType` raw value.
///
/// Both [`DisplayCaptureMode::MonitorOnly`] and [`DisplayCaptureMode::ExcludeFromCapture`]
/// map to `NSWindowSharingNone` (`0`), as macOS exposes a single non-capturable window sharing mode.
#[must_use]
pub const fn mode_to_macos_sharing_type_raw(mode: DisplayCaptureMode) -> usize {
    match mode {
        DisplayCaptureMode::ExcludeFromCapture | DisplayCaptureMode::MonitorOnly => {
            MACOS_WINDOW_SHARING_NONE
        }
        DisplayCaptureMode::AllowCapture => MACOS_WINDOW_SHARING_READ_ONLY,
    }
}

/// Maps a macOS `NSWindow::sharingType` raw integer value to a verified [`DisplayCaptureStatus`].
///
/// When `applied_mode` is provided (during an `apply` readback check), `NSWindowSharingNone`
/// preserves the requested protected mode (`MonitorOnly` vs `ExcludeFromCapture`) and fails
/// closed if `AllowCapture` was requested while `NSWindowSharingNone` was observed.
/// Unrecognized raw values fail closed with [`SandboxError::DisplayCaptureProtectionFailed`].
pub fn macos_sharing_type_raw_to_status(
    raw: usize,
    applied_mode: Option<DisplayCaptureMode>,
) -> Result<DisplayCaptureStatus, SandboxError> {
    match raw {
        MACOS_WINDOW_SHARING_NONE => {
            let effective_mode = match applied_mode {
                Some(DisplayCaptureMode::MonitorOnly) => DisplayCaptureMode::MonitorOnly,
                Some(DisplayCaptureMode::ExcludeFromCapture) | None => {
                    DisplayCaptureMode::ExcludeFromCapture
                }
                Some(DisplayCaptureMode::AllowCapture) => {
                    return Err(SandboxError::DisplayCaptureProtectionFailed(
                        "macOS NSWindow.sharingType mismatch: observed NSWindowSharingNone for allow_capture"
                            .to_owned(),
                    ));
                }
            };
            Ok(DisplayCaptureStatus::Protected {
                mode: effective_mode,
                verified_readback: true,
            })
        }
        MACOS_WINDOW_SHARING_READ_ONLY | MACOS_WINDOW_SHARING_READ_WRITE => {
            if matches!(
                applied_mode,
                Some(DisplayCaptureMode::MonitorOnly | DisplayCaptureMode::ExcludeFromCapture)
            ) {
                return Err(SandboxError::DisplayCaptureProtectionFailed(format!(
                    "macOS NSWindow.sharingType mismatch: observed unprotected sharingType {raw} while capture protection was requested"
                )));
            }
            Ok(DisplayCaptureStatus::Unprotected)
        }
        other => Err(SandboxError::DisplayCaptureProtectionFailed(format!(
            "unrecognized macOS NSWindowSharingType raw value {other}"
        ))),
    }
}

/// Returns a stable, non-secret canonical identifier for a [`RawWindowHandle`] variant.
#[must_use]
pub const fn raw_window_handle_kind(raw_handle: RawWindowHandle) -> &'static str {
    match raw_handle {
        RawWindowHandle::Win32(_) => "win32",
        RawWindowHandle::WinRt(_) => "winrt",
        RawWindowHandle::AppKit(_) => "appkit",
        RawWindowHandle::UiKit(_) => "uikit",
        RawWindowHandle::Xlib(_) => "xlib",
        RawWindowHandle::Xcb(_) => "xcb",
        RawWindowHandle::Wayland(_) => "wayland",
        RawWindowHandle::Drm(_) => "drm",
        RawWindowHandle::Gbm(_) => "gbm",
        RawWindowHandle::AndroidNdk(_) => "android_ndk",
        RawWindowHandle::Web(_) => "web",
        RawWindowHandle::WebCanvas(_) => "web_canvas",
        RawWindowHandle::WebOffscreenCanvas(_) => "web_offscreen_canvas",
        RawWindowHandle::Haiku(_) => "haiku",
        RawWindowHandle::Orbital(_) => "orbital",
        RawWindowHandle::OhosNdk(_) => "ohos_ndk",
        _ => "other",
    }
}

/// Applies OS-level display-capture protection to the live `window_handle` and
/// verifies readback on supported native platforms (Windows `Win32` and macOS `AppKit`).
///
/// Accepting a lifetime-bound [`WindowHandle<'_>`] guarantees at the type level that
/// platform handles (including macOS `AppKit` `NSView` pointers) refer to live window
/// objects owned by the caller for the duration of the call.
///
/// On platforms without a universal OS capture-affinity API (e.g., Linux), returns
/// [`DisplayCaptureStatus::UnsupportedOnPlatform`].
#[cfg_attr(target_os = "macos", allow(unsafe_code))]
pub fn apply_display_capture_protection(
    window_handle: WindowHandle<'_>,
    mode: DisplayCaptureMode,
) -> Result<DisplayCaptureStatus, SandboxError> {
    #[cfg(target_os = "windows")]
    {
        windows::apply(window_handle.as_raw(), mode)
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `WindowHandle<'_>` guarantees by construction that any
        // `RawWindowHandle::AppKit` pointer refers to a live Objective-C object owned
        // by the window for the duration of this borrow.
        unsafe { macos::apply(window_handle.as_raw(), mode) }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        StubDisplayCaptureProtector::current_platform().apply(window_handle, mode)
    }
}

/// Queries the current OS-level display-capture protection state of the live `window_handle`.
///
/// Accepting a lifetime-bound [`WindowHandle<'_>`] guarantees at the type level that
/// platform handles refer to live window objects owned by the caller for the duration
/// of the call.
///
/// On platforms without a universal OS capture-affinity API (e.g., Linux), returns
/// [`DisplayCaptureStatus::UnsupportedOnPlatform`].
#[cfg_attr(target_os = "macos", allow(unsafe_code))]
pub fn query_display_capture_protection(
    window_handle: WindowHandle<'_>,
) -> Result<DisplayCaptureStatus, SandboxError> {
    #[cfg(target_os = "windows")]
    {
        windows::query(window_handle.as_raw())
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `WindowHandle<'_>` guarantees by construction that any
        // `RawWindowHandle::AppKit` pointer refers to a live Objective-C object owned
        // by the window for the duration of this borrow.
        unsafe { macos::query(window_handle.as_raw()) }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        StubDisplayCaptureProtector::current_platform().query(window_handle)
    }
}

/// Applies OS-level display-capture protection to an unchecked [`RawWindowHandle`].
///
/// Prefer the safe [`apply_display_capture_protection`] entrypoint with a borrowed
/// [`WindowHandle<'_>`] in application code.
///
/// # Safety
/// - If `raw_handle` is `RawWindowHandle::AppKit(handle)` on macOS and this function is
///   called on the `AppKit` main thread, `handle.ns_view` must either be a live,
///   properly aligned Objective-C object pointer valid for the duration of this call or
///   be misaligned so the alignment guard rejects it before `objc_retain`.
/// - Passing a dangling or freed pointer that happens to be pointer-aligned on the macOS
///   main thread is undefined behavior.
#[allow(unsafe_code)]
pub unsafe fn apply_display_capture_protection_raw(
    raw_handle: RawWindowHandle,
    mode: DisplayCaptureMode,
) -> Result<DisplayCaptureStatus, SandboxError> {
    #[cfg(target_os = "windows")]
    {
        windows::apply(raw_handle, mode)
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: Caller upholds the `# Safety` contract of `apply_display_capture_protection_raw`.
        unsafe { macos::apply(raw_handle, mode) }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        StubDisplayCaptureProtector::current_platform()
            .apply_synthetic(raw_window_handle_kind(raw_handle), mode)
    }
}

/// Queries the current OS-level display-capture protection state of an unchecked
/// [`RawWindowHandle`].
///
/// Prefer the safe [`query_display_capture_protection`] entrypoint with a borrowed
/// [`WindowHandle<'_>`] in application code.
///
/// # Safety
/// - If `raw_handle` is `RawWindowHandle::AppKit(handle)` on macOS and this function is
///   called on the `AppKit` main thread, `handle.ns_view` must either be a live,
///   properly aligned Objective-C object pointer valid for the duration of this call or
///   be misaligned so the alignment guard rejects it before `objc_retain`.
/// - Passing a dangling or freed pointer that happens to be pointer-aligned on the macOS
///   main thread is undefined behavior.
#[allow(unsafe_code)]
pub unsafe fn query_display_capture_protection_raw(
    raw_handle: RawWindowHandle,
) -> Result<DisplayCaptureStatus, SandboxError> {
    #[cfg(target_os = "windows")]
    {
        windows::query(raw_handle)
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: Caller upholds the `# Safety` contract of `query_display_capture_protection_raw`.
        unsafe { macos::query(raw_handle) }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        StubDisplayCaptureProtector::current_platform()
            .query_synthetic(raw_window_handle_kind(raw_handle))
    }
}

/// Production [`DisplayCaptureProtector`] delegating directly to the native OS
/// backend ([`apply_display_capture_protection`] and [`query_display_capture_protection`]).
///
/// Inherits the fail-closed default `apply_synthetic` / `query_synthetic` methods so
/// synthetic test handles are always rejected in production.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NativeDisplayCaptureProtector;

impl DisplayCaptureProtector for NativeDisplayCaptureProtector {
    fn apply(
        &self,
        window_handle: WindowHandle<'_>,
        mode: DisplayCaptureMode,
    ) -> Result<DisplayCaptureStatus, SandboxError> {
        apply_display_capture_protection(window_handle, mode)
    }

    fn query(&self, window_handle: WindowHandle<'_>) -> Result<DisplayCaptureStatus, SandboxError> {
        query_display_capture_protection(window_handle)
    }
}

/// Default response mode for [`MockDisplayCaptureProtector`] when no scripted
/// one-shot response is queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockDisplayCaptureBehavior {
    /// Succeeds with `Protected { mode, verified_readback: true }` for protected
    /// modes and `Unprotected` for `AllowCapture`.
    VerifiedApply,
    /// Simulates an OS call that does not confirm readback (`verified_readback: false`).
    UnverifiedReadback,
    /// Always returns the specified [`DisplayCaptureStatus`].
    AlwaysStatus(DisplayCaptureStatus),
    /// Always fails with [`SandboxError::DisplayCaptureProtectionFailed`].
    Fail(String),
}

/// Recorded metadata for a single [`MockDisplayCaptureProtector`] invocation
/// (strictly non-secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockDisplayCaptureCall {
    /// Operation invoked (`"apply"` or `"query"`).
    pub operation: &'static str,
    /// Canonical [`RawWindowHandle`] variant kind (e.g., `"win32"`, `"appkit"`).
    pub handle_kind: &'static str,
    /// Requested mode for `"apply"`, or `None` for `"query"`.
    pub requested_mode: Option<DisplayCaptureMode>,
}

struct MockDisplayCaptureState {
    default_behavior: MockDisplayCaptureBehavior,
    scripted_apply: VecDeque<Result<DisplayCaptureStatus, String>>,
    scripted_query: VecDeque<Result<DisplayCaptureStatus, String>>,
    last_status: Option<DisplayCaptureStatus>,
    calls: Vec<MockDisplayCaptureCall>,
}

/// Thread-safe deterministic [`DisplayCaptureProtector`] for cross-platform unit
/// and integration testing (failure injection, readback mismatch simulation, and
/// lifecycle call-history verification).
pub struct MockDisplayCaptureProtector {
    state: Mutex<MockDisplayCaptureState>,
}

impl fmt::Debug for MockDisplayCaptureProtector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock_unpoisoned(&self.state);
        f.debug_struct("MockDisplayCaptureProtector")
            .field("default_behavior", &guard.default_behavior)
            .field("queued_apply_results", &guard.scripted_apply.len())
            .field("queued_query_results", &guard.scripted_query.len())
            .field("recorded_calls", &guard.calls.len())
            .finish_non_exhaustive()
    }
}

impl Default for MockDisplayCaptureProtector {
    fn default() -> Self {
        Self::new_verified()
    }
}

impl MockDisplayCaptureProtector {
    /// Creates a mock protector whose default behavior confirms readback on every apply.
    #[must_use]
    pub fn new_verified() -> Self {
        Self::with_behavior(MockDisplayCaptureBehavior::VerifiedApply)
    }

    /// Creates a mock protector reporting [`DisplayCaptureStatus::UnsupportedOnPlatform`].
    #[must_use]
    pub fn new_unsupported(platform: impl Into<String>) -> Self {
        Self::with_behavior(MockDisplayCaptureBehavior::AlwaysStatus(
            DisplayCaptureStatus::UnsupportedOnPlatform {
                platform: platform.into(),
            },
        ))
    }

    /// Creates a mock protector that fails every `apply` and `query` with `reason`.
    #[must_use]
    pub fn new_failing(reason: impl Into<String>) -> Self {
        Self::with_behavior(MockDisplayCaptureBehavior::Fail(reason.into()))
    }

    /// Creates a mock protector simulating unverified readback (`verified_readback: false`).
    #[must_use]
    pub fn new_unverified_readback() -> Self {
        Self::with_behavior(MockDisplayCaptureBehavior::UnverifiedReadback)
    }

    /// Creates a mock protector with an explicit default [`MockDisplayCaptureBehavior`].
    #[must_use]
    pub fn with_behavior(default_behavior: MockDisplayCaptureBehavior) -> Self {
        Self {
            state: Mutex::new(MockDisplayCaptureState {
                default_behavior,
                scripted_apply: VecDeque::new(),
                scripted_query: VecDeque::new(),
                last_status: None,
                calls: Vec::new(),
            }),
        }
    }

    /// Updates the default behavior for subsequent calls (e.g., to simulate mid-session
    /// display-protection degradation during focus restoration or monitor changes).
    pub fn set_default_behavior(&self, behavior: MockDisplayCaptureBehavior) {
        let mut guard = lock_unpoisoned(&self.state);
        guard.default_behavior = behavior;
    }

    /// Enqueues a one-shot scripted result for the next `apply` invocation.
    pub fn queue_apply_result(&self, result: Result<DisplayCaptureStatus, String>) {
        let mut guard = lock_unpoisoned(&self.state);
        guard.scripted_apply.push_back(result);
    }

    /// Enqueues a one-shot scripted result for the next `query` invocation.
    pub fn queue_query_result(&self, result: Result<DisplayCaptureStatus, String>) {
        let mut guard = lock_unpoisoned(&self.state);
        guard.scripted_query.push_back(result);
    }

    /// Returns a snapshot of all recorded `apply` and `query` calls.
    #[must_use]
    pub fn calls(&self) -> Vec<MockDisplayCaptureCall> {
        lock_unpoisoned(&self.state).calls.clone()
    }

    /// Returns the total number of `apply` calls recorded.
    #[must_use]
    pub fn apply_count(&self) -> usize {
        lock_unpoisoned(&self.state)
            .calls
            .iter()
            .filter(|call| call.operation == "apply")
            .count()
    }

    /// Returns the total number of `query` calls recorded.
    #[must_use]
    pub fn query_count(&self) -> usize {
        lock_unpoisoned(&self.state)
            .calls
            .iter()
            .filter(|call| call.operation == "query")
            .count()
    }

    /// Clears recorded invocation history while keeping current scripted state intact.
    pub fn clear_calls(&self) {
        lock_unpoisoned(&self.state).calls.clear();
    }
}

impl DisplayCaptureProtector for MockDisplayCaptureProtector {
    fn apply(
        &self,
        window_handle: WindowHandle<'_>,
        mode: DisplayCaptureMode,
    ) -> Result<DisplayCaptureStatus, SandboxError> {
        self.apply_synthetic(raw_window_handle_kind(window_handle.as_raw()), mode)
    }

    fn query(&self, window_handle: WindowHandle<'_>) -> Result<DisplayCaptureStatus, SandboxError> {
        self.query_synthetic(raw_window_handle_kind(window_handle.as_raw()))
    }

    fn apply_synthetic(
        &self,
        handle_kind: &'static str,
        mode: DisplayCaptureMode,
    ) -> Result<DisplayCaptureStatus, SandboxError> {
        let mut guard = lock_unpoisoned(&self.state);
        guard.calls.push(MockDisplayCaptureCall {
            operation: "apply",
            handle_kind,
            requested_mode: Some(mode),
        });

        let outcome = if let Some(scripted) = guard.scripted_apply.pop_front() {
            scripted.map_err(SandboxError::DisplayCaptureProtectionFailed)
        } else {
            match &guard.default_behavior {
                MockDisplayCaptureBehavior::VerifiedApply => match mode {
                    DisplayCaptureMode::AllowCapture => Ok(DisplayCaptureStatus::Unprotected),
                    DisplayCaptureMode::MonitorOnly | DisplayCaptureMode::ExcludeFromCapture => {
                        Ok(DisplayCaptureStatus::Protected {
                            mode,
                            verified_readback: true,
                        })
                    }
                },
                MockDisplayCaptureBehavior::UnverifiedReadback => match mode {
                    DisplayCaptureMode::AllowCapture => Ok(DisplayCaptureStatus::Unprotected),
                    DisplayCaptureMode::MonitorOnly | DisplayCaptureMode::ExcludeFromCapture => {
                        Ok(DisplayCaptureStatus::Protected {
                            mode,
                            verified_readback: false,
                        })
                    }
                },
                MockDisplayCaptureBehavior::AlwaysStatus(status) => Ok(status.clone()),
                MockDisplayCaptureBehavior::Fail(reason) => {
                    Err(SandboxError::DisplayCaptureProtectionFailed(reason.clone()))
                }
            }
        };

        if let Ok(ref status) = outcome {
            guard.last_status = Some(status.clone());
        }
        outcome
    }

    fn query_synthetic(
        &self,
        handle_kind: &'static str,
    ) -> Result<DisplayCaptureStatus, SandboxError> {
        let mut guard = lock_unpoisoned(&self.state);
        guard.calls.push(MockDisplayCaptureCall {
            operation: "query",
            handle_kind,
            requested_mode: None,
        });

        if let Some(scripted) = guard.scripted_query.pop_front() {
            return scripted.map_err(SandboxError::DisplayCaptureProtectionFailed);
        }

        match &guard.default_behavior {
            MockDisplayCaptureBehavior::Fail(reason) => {
                Err(SandboxError::DisplayCaptureProtectionFailed(reason.clone()))
            }
            MockDisplayCaptureBehavior::AlwaysStatus(status) => Ok(status.clone()),
            MockDisplayCaptureBehavior::VerifiedApply
            | MockDisplayCaptureBehavior::UnverifiedReadback => Ok(guard
                .last_status
                .clone()
                .unwrap_or(DisplayCaptureStatus::Unprotected)),
        }
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
