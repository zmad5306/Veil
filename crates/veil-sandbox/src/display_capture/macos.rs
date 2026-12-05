//! macOS `AppKit` window-sharing prevention via `NSWindow::setSharingType` and
//! `NSWindow::sharingType` readback verification (HLR §6, §7; Story #47).
//!
//! # Safety Discipline
//! All raw `AppKit` pointer handling is gated behind `unsafe fn` helpers with
//! function-level `#[allow(unsafe_code)]`, at most one unsafe operation per
//! `unsafe` block, and explicit `// SAFETY:` proofs. Before touching any pointer,
//! `MainThreadMarker::new()` verifies `AppKit` main-thread execution and pointer
//! alignment is validated. Retained pointers are dynamically checked for `NSView`
//! class membership via `Retained<AnyObject>::downcast::<NSView>()` (`isKindOfClass:`)
//! before invoking safe typed `objc2_app_kit` `NSView` / `NSWindow` methods.

use objc2::MainThreadMarker;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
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

/// Retains a raw Objective-C object pointer on the verified `AppKit` main thread.
///
/// # Safety
/// - `obj_ptr` must be null or a valid, properly aligned pointer to a live
///   Objective-C object instance for the duration of this call (guaranteed when
///   extracted from a lifetime-bound `raw_window_handle::WindowHandle<'_>` or
///   upheld by the caller of the `unsafe` raw entrypoints).
#[allow(unsafe_code)]
unsafe fn retain_ns_view_on_main_thread(
    _mtm: MainThreadMarker,
    obj_ptr: *mut AnyObject,
) -> Option<Retained<AnyObject>> {
    // SAFETY: The caller established AppKit main-thread execution via
    // `MainThreadMarker::new()` and upholds the live, aligned Objective-C object
    // pointer contract of this `unsafe fn`. `Retained::retain` invokes `objc_retain`,
    // returning `None` if null and taking a balanced +1 strong reference released
    // automatically when the returned `Retained<AnyObject>` is dropped.
    unsafe { Retained::retain(obj_ptr) }
}

/// Resolves the attached `NSWindow` for a raw `AppKit` window handle.
///
/// # Safety
/// - If `raw_handle` is `RawWindowHandle::AppKit(handle)` and this function is called
///   on the `AppKit` main thread, `handle.ns_view` must either point to a live, properly
///   aligned Objective-C object instance valid for the duration of this call or be
///   misaligned so the pointer alignment check rejects it before
///   `retain_ns_view_on_main_thread` (`objc_retain`). Off-main-thread calls are rejected
///   by `MainThreadMarker::new()` before inspecting or retaining `handle.ns_view`.
/// - Passing a dangling or freed pointer that happens to be pointer-aligned on the macOS
///   main thread is undefined behavior.
#[allow(unsafe_code)]
unsafe fn resolve_ns_window(
    raw_handle: RawWindowHandle,
) -> Result<Retained<NSWindow>, SandboxError> {
    let RawWindowHandle::AppKit(handle) = raw_handle else {
        return Err(SandboxError::DisplayCaptureProtectionFailed(
            "expected AppKit raw window handle on macOS".to_owned(),
        ));
    };

    // Verify AppKit main-thread execution FIRST before inspecting or retaining the pointer.
    let mtm = MainThreadMarker::new().ok_or_else(|| {
        SandboxError::DisplayCaptureProtectionFailed(
            "macOS display capture protection must run on the AppKit main thread".to_owned(),
        )
    })?;

    let raw_ptr = handle.ns_view.as_ptr();
    if !raw_ptr.cast::<*const core::ffi::c_void>().is_aligned() {
        return Err(SandboxError::DisplayCaptureProtectionFailed(
            "AppKit NSView handle pointer is not pointer-aligned".to_owned(),
        ));
    }

    let obj_ptr: *mut AnyObject = raw_ptr.cast::<AnyObject>();
    // SAFETY: `mtm` proves AppKit main-thread execution, `raw_ptr` was validated
    // pointer-aligned above, and the caller of `resolve_ns_window` upholds the
    // live Objective-C object pointer contract.
    let obj = unsafe { retain_ns_view_on_main_thread(mtm, obj_ptr) }.ok_or_else(|| {
        SandboxError::DisplayCaptureProtectionFailed(
            "failed to retain AppKit object pointer from raw window handle".to_owned(),
        )
    })?;

    // Dynamically verify Objective-C class membership (`isKindOfClass:[NSView class]`)
    // before invoking `NSView::window()`, preventing type confusion or uncaught exceptions.
    let ns_view = obj.downcast::<NSView>().map_err(|_not_ns_view| {
        SandboxError::DisplayCaptureProtectionFailed(
            "AppKit handle pointer is not an NSView instance".to_owned(),
        )
    })?;

    ns_view.window().ok_or_else(|| {
        SandboxError::DisplayCaptureProtectionFailed(
            "AppKit NSView is not currently attached to an NSWindow".to_owned(),
        )
    })
}

/// Applies `mode` to the macOS `NSWindow` identified by `raw_handle` and verifies readback.
///
/// # Safety
/// - If `raw_handle` is `RawWindowHandle::AppKit(handle)` and this function is called
///   on the `AppKit` main thread, `handle.ns_view` must either point to a live, properly
///   aligned Objective-C object instance valid for the duration of this call or be
///   misaligned so the pointer alignment check rejects it before
///   `retain_ns_view_on_main_thread` (`objc_retain`). Off-main-thread calls are rejected
///   by `MainThreadMarker::new()` before inspecting or retaining `handle.ns_view`.
/// - Passing a dangling or freed pointer that happens to be pointer-aligned on the macOS
///   main thread is undefined behavior.
#[allow(unsafe_code)]
pub(super) unsafe fn apply(
    raw_handle: RawWindowHandle,
    mode: DisplayCaptureMode,
) -> Result<DisplayCaptureStatus, SandboxError> {
    // SAFETY: Caller upholds the `resolve_ns_window` live AppKit object pointer contract.
    let ns_window = unsafe { resolve_ns_window(raw_handle) }?;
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

/// Queries the current macOS `NSWindow::sharingType` for `raw_handle`.
///
/// # Safety
/// - If `raw_handle` is `RawWindowHandle::AppKit(handle)` and this function is called
///   on the `AppKit` main thread, `handle.ns_view` must either point to a live, properly
///   aligned Objective-C object instance valid for the duration of this call or be
///   misaligned so the pointer alignment check rejects it before
///   `retain_ns_view_on_main_thread` (`objc_retain`). Off-main-thread calls are rejected
///   by `MainThreadMarker::new()` before inspecting or retaining `handle.ns_view`.
/// - Passing a dangling or freed pointer that happens to be pointer-aligned on the macOS
///   main thread is undefined behavior.
#[allow(unsafe_code)]
pub(super) unsafe fn query(
    raw_handle: RawWindowHandle,
) -> Result<DisplayCaptureStatus, SandboxError> {
    // SAFETY: Caller upholds the `resolve_ns_window` live AppKit object pointer contract.
    let ns_window = unsafe { resolve_ns_window(raw_handle) }?;
    let observed = ns_window.sharingType();
    macos_sharing_type_raw_to_status(observed.0, None)
}
