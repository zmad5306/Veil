//! macOS `AppKit` window-sharing prevention via `NSWindow::setSharingType` and
//! `NSWindow::sharingType` readback verification (HLR §6, §7; Story #47).
//!
//! # Safety Discipline
//! Exactly one private helper (`retain_ns_view_on_main_thread`) uses
//! function-level `#[allow(unsafe_code)]` with a single unsafe operation
//! (`Retained::retain`) after verifying `MainThreadMarker::new()`. All subsequent
//! `NSView` and `NSWindow` calls are safe typed `objc2_app_kit` bindings.

use objc2::MainThreadMarker;
use objc2::rc::Retained;
use objc2_app_kit::{NSView, NSWindow, NSWindowSharingType};
use raw_window_handle::RawWindowHandle;

use super::{
    DisplayCaptureMode, DisplayCaptureStatus, MACOS_WINDOW_SHARING_NONE,
    MACOS_WINDOW_SHARING_READ_ONLY, macos_sharing_type_raw_to_status,
};
use crate::error::SandboxError;

const _: () = {
    assert!(NSWindowSharingType::None.0 == MACOS_WINDOW_SHARING_NONE);
    assert!(NSWindowSharingType::ReadOnly.0 == MACOS_WINDOW_SHARING_READ_ONLY);
};

const fn mode_to_macos_sharing_type(mode: DisplayCaptureMode) -> NSWindowSharingType {
    match mode {
        DisplayCaptureMode::ExcludeFromCapture | DisplayCaptureMode::MonitorOnly => {
            NSWindowSharingType::None
        }
        DisplayCaptureMode::AllowCapture => NSWindowSharingType::ReadOnly,
    }
}

#[allow(unsafe_code)]
fn retain_ns_view_on_main_thread(
    _mtm: MainThreadMarker,
    ns_view_ptr: *mut NSView,
) -> Option<Retained<NSView>> {
    // SAFETY: The caller established main-thread execution via `MainThreadMarker::new()`
    // before invoking this helper, satisfying AppKit's thread-affinity invariant.
    // `ns_view_ptr` was extracted from a live `raw_window_handle::AppKitWindowHandle`
    // supplied by the window owner (`tauri::Window` / `tauri::WebviewWindow`) and points
    // to an Objective-C `NSView` instance. `Retained::retain` calls `objc_retain`, returning
    // `None` if null and incrementing the reference count so the returned `Retained<NSView>`
    // safely owns a strong reference for the duration of the lookup.
    unsafe { Retained::retain(ns_view_ptr) }
}

fn resolve_ns_window(raw_handle: RawWindowHandle) -> Result<Retained<NSWindow>, SandboxError> {
    let RawWindowHandle::AppKit(handle) = raw_handle else {
        return Err(SandboxError::DisplayCaptureProtectionFailed(
            "expected AppKit raw window handle on macOS".to_owned(),
        ));
    };

    let mtm = MainThreadMarker::new().ok_or_else(|| {
        SandboxError::DisplayCaptureProtectionFailed(
            "macOS display capture protection must run on the AppKit main thread".to_owned(),
        )
    })?;

    let ns_view_ptr: *mut NSView = handle.ns_view.as_ptr().cast::<NSView>();
    let ns_view = retain_ns_view_on_main_thread(mtm, ns_view_ptr).ok_or_else(|| {
        SandboxError::DisplayCaptureProtectionFailed(
            "failed to retain AppKit NSView pointer from raw window handle".to_owned(),
        )
    })?;

    ns_view.window().ok_or_else(|| {
        SandboxError::DisplayCaptureProtectionFailed(
            "AppKit NSView is not currently attached to an NSWindow".to_owned(),
        )
    })
}

pub(super) fn apply(
    raw_handle: RawWindowHandle,
    mode: DisplayCaptureMode,
) -> Result<DisplayCaptureStatus, SandboxError> {
    let ns_window = resolve_ns_window(raw_handle)?;
    let expected = mode_to_macos_sharing_type(mode);

    ns_window.setSharingType(expected);

    let observed = ns_window.sharingType();
    if observed != expected {
        return Err(SandboxError::DisplayCaptureProtectionFailed(format!(
            "macOS NSWindow.sharingType readback mismatch: expected {}, observed {}",
            expected.0, observed.0
        )));
    }

    macos_sharing_type_raw_to_status(observed.0, Some(mode))
}

pub(super) fn query(raw_handle: RawWindowHandle) -> Result<DisplayCaptureStatus, SandboxError> {
    let ns_window = resolve_ns_window(raw_handle)?;
    let observed = ns_window.sharingType();
    macos_sharing_type_raw_to_status(observed.0, None)
}
