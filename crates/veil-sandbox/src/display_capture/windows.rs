//! Windows `Win32` display-capture protection via `SetWindowDisplayAffinity`
//! and `GetWindowDisplayAffinity` readback verification (HLR §6, §7; Story #46).
//!
//! # Safety Discipline
//! Each raw `Win32` call is isolated inside a dedicated private helper annotated
//! with function-level `#[allow(unsafe_code)]`, containing at most one unsafe
//! operation per `unsafe` block and an explicit `// SAFETY:` proof.

use raw_window_handle::RawWindowHandle;
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::WindowsAndMessaging::{
    GetWindowDisplayAffinity, SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR,
    WDA_NONE, WINDOW_DISPLAY_AFFINITY,
};

use super::{
    DisplayCaptureMode, DisplayCaptureStatus, WIN32_WDA_EXCLUDEFROMCAPTURE, WIN32_WDA_MONITOR,
    WIN32_WDA_NONE, win32_affinity_bits_to_status,
};
use crate::error::SandboxError;

const _: () = {
    assert!(WDA_NONE.0 == WIN32_WDA_NONE);
    assert!(WDA_MONITOR.0 == WIN32_WDA_MONITOR);
    assert!(WDA_EXCLUDEFROMCAPTURE.0 == WIN32_WDA_EXCLUDEFROMCAPTURE);
};

const fn mode_to_win32_affinity(mode: DisplayCaptureMode) -> WINDOW_DISPLAY_AFFINITY {
    match mode {
        DisplayCaptureMode::AllowCapture => WDA_NONE,
        DisplayCaptureMode::MonitorOnly => WDA_MONITOR,
        DisplayCaptureMode::ExcludeFromCapture => WDA_EXCLUDEFROMCAPTURE,
    }
}

fn extract_hwnd(raw_handle: RawWindowHandle) -> Result<HWND, SandboxError> {
    let RawWindowHandle::Win32(handle) = raw_handle else {
        return Err(SandboxError::DisplayCaptureProtectionFailed(
            "expected Win32 raw window handle on Windows".to_owned(),
        ));
    };

    let hwnd = HWND(handle.hwnd.get() as *mut core::ffi::c_void);
    if hwnd.is_invalid() {
        return Err(SandboxError::DisplayCaptureProtectionFailed(
            "Win32 HWND handle is invalid (null)".to_owned(),
        ));
    }
    Ok(hwnd)
}

#[allow(unsafe_code)]
fn set_affinity_raw(hwnd: HWND, affinity: WINDOW_DISPLAY_AFFINITY) -> Result<(), SandboxError> {
    // SAFETY: `hwnd` was validated non-null in `extract_hwnd` and `affinity` is a
    // valid `WINDOW_DISPLAY_AFFINITY` constant (`WDA_NONE`, `WDA_MONITOR`, or
    // `WDA_EXCLUDEFROMCAPTURE`). `SetWindowDisplayAffinity` is a standard `user32.dll`
    // Win32 call that safely validates window handle validity and process ownership,
    // returning `FALSE` (mapped to `windows::core::Error` via `GetLastError()`) for
    // invalid, foreign-process, or destroyed handles without undefined behavior.
    unsafe { SetWindowDisplayAffinity(hwnd, affinity) }.map_err(|err| {
        SandboxError::DisplayCaptureProtectionFailed(format!(
            "SetWindowDisplayAffinity(0x{:x}) failed: {err}",
            affinity.0
        ))
    })
}

#[allow(unsafe_code)]
fn get_affinity_raw(hwnd: HWND) -> Result<u32, SandboxError> {
    let mut observed: u32 = 0;
    let observed_ptr: *mut u32 = &raw mut observed;
    // SAFETY: `hwnd` was validated non-null in `extract_hwnd`. `observed_ptr` points
    // to a valid, properly aligned, writable stack-allocated `u32` that outlives the
    // synchronous `GetWindowDisplayAffinity` call. On success Win32 writes a single
    // `DWORD` (`u32`) to `observed_ptr`; on failure it returns `FALSE` without
    // reading or writing out-of-bounds memory.
    unsafe { GetWindowDisplayAffinity(hwnd, observed_ptr) }.map_err(|err| {
        SandboxError::DisplayCaptureProtectionFailed(format!(
            "GetWindowDisplayAffinity failed: {err}"
        ))
    })?;
    Ok(observed)
}

pub(super) fn apply(
    raw_handle: RawWindowHandle,
    mode: DisplayCaptureMode,
) -> Result<DisplayCaptureStatus, SandboxError> {
    let hwnd = extract_hwnd(raw_handle)?;
    let expected = mode_to_win32_affinity(mode);

    set_affinity_raw(hwnd, expected)?;
    let observed = get_affinity_raw(hwnd)?;
    if observed != expected.0 {
        return Err(SandboxError::DisplayCaptureProtectionFailed(format!(
            "Win32 GetWindowDisplayAffinity readback mismatch: expected 0x{:x}, observed 0x{observed:x}",
            expected.0
        )));
    }

    win32_affinity_bits_to_status(observed)
}

pub(super) fn query(raw_handle: RawWindowHandle) -> Result<DisplayCaptureStatus, SandboxError> {
    let hwnd = extract_hwnd(raw_handle)?;
    let observed = get_affinity_raw(hwnd)?;
    win32_affinity_bits_to_status(observed)
}
