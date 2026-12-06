//! Integration tests for OS display-capture and screen-sharing protection
//! (`veil-sandbox::display_capture`, HLR §6, §7; Stories `#46`, `#47`).
//!
//! Covers:
//! - Pure-safe Win32 `WINDOW_DISPLAY_AFFINITY` and macOS `NSWindowSharingType`
//!   mapping & readback validation on all targets.
//! - Deterministic [`MockDisplayCaptureProtector`] scripted responses, failure
//!   injection, readback mismatch simulation, and call-history inspection.
//! - [`StubDisplayCaptureProtector`] behavior for platforms without native APIs.
//! - Target-native negative tests (mismatched handle kinds, invalid Win32 `HWND`,
//!   macOS off-main-thread rejection before touching `NSView`).
//! - Documented `#[ignore]` interactive desktop verification tests for Windows
//!   (`SetWindowDisplayAffinity(WDA_MONITOR)` / `PrintScreen` / Snipping Tool) and
//!   macOS (`NSWindow.sharingType = NSWindowSharingNone` / `screencapture`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::num::NonZeroIsize;
use std::ptr::NonNull;

use raw_window_handle::{
    AppKitWindowHandle, RawWindowHandle, Win32WindowHandle, WindowHandle, XlibWindowHandle,
};
use veil_sandbox::SandboxError;
use veil_sandbox::display_capture::{
    DisplayCaptureMode, DisplayCaptureProtector, DisplayCaptureStatus, MACOS_WINDOW_SHARING_NONE,
    MACOS_WINDOW_SHARING_READ_ONLY, MACOS_WINDOW_SHARING_READ_WRITE, MockDisplayCaptureBehavior,
    MockDisplayCaptureCall, MockDisplayCaptureProtector, NativeDisplayCaptureProtector,
    StubDisplayCaptureProtector, WIN32_ERROR_INVALID_PARAMETER, WIN32_WDA_EXCLUDEFROMCAPTURE,
    WIN32_WDA_MONITOR, WIN32_WDA_NONE, apply_display_capture_protection,
    apply_display_capture_protection_raw, apply_win32_affinity_with_fallback,
    macos_sharing_type_raw_to_status, mode_to_macos_sharing_type_raw, mode_to_win32_affinity_bits,
    query_display_capture_protection, query_display_capture_protection_raw, raw_window_handle_kind,
    win32_affinity_bits_to_status,
};

fn synthetic_win32_handle() -> RawWindowHandle {
    let hwnd = NonZeroIsize::new(1).expect("non-zero synthetic HWND");
    RawWindowHandle::Win32(Win32WindowHandle::new(hwnd))
}

fn synthetic_appkit_handle() -> RawWindowHandle {
    let ns_view = NonNull::<core::ffi::c_void>::dangling();
    RawWindowHandle::AppKit(AppKitWindowHandle::new(ns_view))
}

fn synthetic_xlib_handle() -> RawWindowHandle {
    RawWindowHandle::Xlib(XlibWindowHandle::new(42))
}

/// Borrows a synthetic non-native [`RawWindowHandle`] as a [`WindowHandle`] ONLY for
/// mock/stub protectors or platform-safe negative tests (never for a native `AppKit`
/// live-pointer call on the macOS main thread).
#[allow(unsafe_code)]
fn borrow_synthetic_handle_for_non_dereferencing_test(
    raw: RawWindowHandle,
) -> WindowHandle<'static> {
    // SAFETY: Callers pass this borrowed handle only to `MockDisplayCaptureProtector`,
    // `StubDisplayCaptureProtector`, or native negative paths that validate handle variant
    // / Win32 kernel handle tables / macOS off-main-thread or alignment checks without
    // dereferencing invalid Objective-C pointers.
    unsafe { WindowHandle::borrow_raw(raw) }
}

#[allow(unsafe_code)]
fn apply_raw_for_test(
    raw: RawWindowHandle,
    mode: DisplayCaptureMode,
) -> Result<DisplayCaptureStatus, SandboxError> {
    // SAFETY: Test callers invoke this only with non-`AppKit` handles, off the macOS
    // main thread, with misaligned pointers rejected before `objc_retain`, or with a
    // live OS handle in ignored desktop tests.
    unsafe { apply_display_capture_protection_raw(raw, mode) }
}

#[allow(unsafe_code)]
fn query_raw_for_test(raw: RawWindowHandle) -> Result<DisplayCaptureStatus, SandboxError> {
    // SAFETY: Test callers invoke this only with non-`AppKit` handles, off the macOS
    // main thread, with misaligned pointers rejected before `objc_retain`, or with a
    // live OS handle in ignored desktop tests.
    unsafe { query_display_capture_protection_raw(raw) }
}

#[test]
fn win32_affinity_bits_round_trip_and_invalid_flag_rejection() {
    assert_eq!(WIN32_WDA_NONE, 0);
    assert_eq!(WIN32_WDA_MONITOR, 1);
    assert_eq!(WIN32_WDA_EXCLUDEFROMCAPTURE, 17);

    assert_eq!(
        mode_to_win32_affinity_bits(DisplayCaptureMode::AllowCapture),
        WIN32_WDA_NONE
    );
    assert_eq!(
        mode_to_win32_affinity_bits(DisplayCaptureMode::MonitorOnly),
        WIN32_WDA_MONITOR
    );
    assert_eq!(
        mode_to_win32_affinity_bits(DisplayCaptureMode::ExcludeFromCapture),
        WIN32_WDA_EXCLUDEFROMCAPTURE
    );

    assert_eq!(
        win32_affinity_bits_to_status(WIN32_WDA_NONE).expect("WDA_NONE maps to Unprotected"),
        DisplayCaptureStatus::Unprotected
    );
    assert_eq!(
        win32_affinity_bits_to_status(WIN32_WDA_MONITOR)
            .expect("WDA_MONITOR maps to verified MonitorOnly"),
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::MonitorOnly,
            verified_readback: true,
        }
    );
    assert_eq!(
        win32_affinity_bits_to_status(WIN32_WDA_EXCLUDEFROMCAPTURE)
            .expect("WDA_EXCLUDEFROMCAPTURE maps to verified ExcludeFromCapture"),
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::ExcludeFromCapture,
            verified_readback: true,
        }
    );

    for invalid_bits in [2_u32, 0x10, 0x12, 0xDEAD_BEEF, u32::MAX] {
        let err = win32_affinity_bits_to_status(invalid_bits)
            .expect_err("unrecognized Win32 affinity bits must fail closed");
        assert!(matches!(
            err,
            SandboxError::DisplayCaptureProtectionFailed(_)
        ));
    }
}

#[test]
fn win32_pre_2004_wda_monitor_fallback_and_fail_closed_matrix() {
    assert_eq!(WIN32_ERROR_INVALID_PARAMETER, 87);

    // 1. Pre-2004 Windows 10: WDA_EXCLUDEFROMCAPTURE fails with ERROR_INVALID_PARAMETER (87),
    //    retries with WDA_MONITOR, verifies readback == WDA_MONITOR, and reports MonitorOnly.
    let mut attempted = Vec::new();
    let fallback_status = apply_win32_affinity_with_fallback(
        DisplayCaptureMode::ExcludeFromCapture,
        |bits| {
            attempted.push(bits);
            if bits == WIN32_WDA_EXCLUDEFROMCAPTURE {
                Err((
                    Some(WIN32_ERROR_INVALID_PARAMETER),
                    "ERROR_INVALID_PARAMETER".to_owned(),
                ))
            } else {
                Ok(())
            }
        },
        || Ok(WIN32_WDA_MONITOR),
    )
    .expect("pre-2004 fallback to WDA_MONITOR must succeed");
    assert_eq!(
        attempted,
        vec![WIN32_WDA_EXCLUDEFROMCAPTURE, WIN32_WDA_MONITOR]
    );
    assert_eq!(
        fallback_status,
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::MonitorOnly,
            verified_readback: true,
        }
    );

    // 2. Modern Windows 10 2004+ / Windows 11: direct WDA_EXCLUDEFROMCAPTURE succeeds in one call.
    let mut modern_attempts = Vec::new();
    let modern_status = apply_win32_affinity_with_fallback(
        DisplayCaptureMode::ExcludeFromCapture,
        |bits| {
            modern_attempts.push(bits);
            Ok(())
        },
        || Ok(WIN32_WDA_EXCLUDEFROMCAPTURE),
    )
    .expect("modern Windows direct ExcludeFromCapture must succeed");
    assert_eq!(modern_attempts, vec![WIN32_WDA_EXCLUDEFROMCAPTURE]);
    assert_eq!(
        modern_status,
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::ExcludeFromCapture,
            verified_readback: true,
        }
    );

    // 3. Fallback readback mismatch (reports WDA_NONE instead of WDA_MONITOR) MUST fail closed.
    let readback_mismatch = apply_win32_affinity_with_fallback(
        DisplayCaptureMode::ExcludeFromCapture,
        |bits| {
            if bits == WIN32_WDA_EXCLUDEFROMCAPTURE {
                Err((
                    Some(WIN32_ERROR_INVALID_PARAMETER),
                    "ERROR_INVALID_PARAMETER".to_owned(),
                ))
            } else {
                Ok(())
            }
        },
        || Ok(WIN32_WDA_NONE),
    );
    assert!(matches!(
        readback_mismatch,
        Err(SandboxError::DisplayCaptureProtectionFailed(msg)) if msg.contains("readback mismatch")
    ));

    // 4. Fallback WDA_MONITOR call itself failing MUST fail closed.
    let fallback_fail = apply_win32_affinity_with_fallback(
        DisplayCaptureMode::ExcludeFromCapture,
        |bits| {
            if bits == WIN32_WDA_EXCLUDEFROMCAPTURE {
                Err((
                    Some(WIN32_ERROR_INVALID_PARAMETER),
                    "ERROR_INVALID_PARAMETER".to_owned(),
                ))
            } else {
                Err((Some(5), "ERROR_ACCESS_DENIED".to_owned()))
            }
        },
        || Ok(WIN32_WDA_MONITOR),
    );
    assert!(matches!(
        fallback_fail,
        Err(SandboxError::DisplayCaptureProtectionFailed(msg)) if msg.contains("WDA_MONITOR")
    ));

    // 5. Non-ERROR_INVALID_PARAMETER error on ExcludeFromCapture MUST NOT fall back (fail closed).
    let mut non_87_attempts = Vec::new();
    let non_87_err = apply_win32_affinity_with_fallback(
        DisplayCaptureMode::ExcludeFromCapture,
        |bits| {
            non_87_attempts.push(bits);
            Err((Some(5), "ERROR_ACCESS_DENIED".to_owned()))
        },
        || Ok(WIN32_WDA_MONITOR),
    );
    assert_eq!(non_87_attempts, vec![WIN32_WDA_EXCLUDEFROMCAPTURE]);
    assert!(matches!(
        non_87_err,
        Err(SandboxError::DisplayCaptureProtectionFailed(_))
    ));

    // 6. MonitorOnly or AllowCapture failing with ERROR_INVALID_PARAMETER MUST NOT retry.
    let mut mon_attempts = Vec::new();
    let mon_err = apply_win32_affinity_with_fallback(
        DisplayCaptureMode::MonitorOnly,
        |bits| {
            mon_attempts.push(bits);
            Err((
                Some(WIN32_ERROR_INVALID_PARAMETER),
                "ERROR_INVALID_PARAMETER".to_owned(),
            ))
        },
        || Ok(WIN32_WDA_MONITOR),
    );
    assert_eq!(mon_attempts, vec![WIN32_WDA_MONITOR]);
    assert!(matches!(
        mon_err,
        Err(SandboxError::DisplayCaptureProtectionFailed(_))
    ));

    let mut allow_attempts = Vec::new();
    let allow_err = apply_win32_affinity_with_fallback(
        DisplayCaptureMode::AllowCapture,
        |bits| {
            allow_attempts.push(bits);
            Err((
                Some(WIN32_ERROR_INVALID_PARAMETER),
                "ERROR_INVALID_PARAMETER".to_owned(),
            ))
        },
        || Ok(WIN32_WDA_NONE),
    );
    assert_eq!(allow_attempts, vec![WIN32_WDA_NONE]);
    assert!(matches!(
        allow_err,
        Err(SandboxError::DisplayCaptureProtectionFailed(_))
    ));
}

#[test]
fn macos_sharing_type_round_trip_and_symmetric_mismatch_rejection() {
    assert_eq!(MACOS_WINDOW_SHARING_NONE, 0);
    assert_eq!(MACOS_WINDOW_SHARING_READ_ONLY, 1);
    assert_eq!(MACOS_WINDOW_SHARING_READ_WRITE, 2);

    assert_eq!(
        mode_to_macos_sharing_type_raw(DisplayCaptureMode::MonitorOnly),
        MACOS_WINDOW_SHARING_NONE
    );
    assert_eq!(
        mode_to_macos_sharing_type_raw(DisplayCaptureMode::ExcludeFromCapture),
        MACOS_WINDOW_SHARING_NONE
    );
    assert_eq!(
        mode_to_macos_sharing_type_raw(DisplayCaptureMode::AllowCapture),
        MACOS_WINDOW_SHARING_READ_ONLY
    );

    // When `apply` requested MonitorOnly and observed NSWindowSharingNone, preserve MonitorOnly.
    assert_eq!(
        macos_sharing_type_raw_to_status(
            MACOS_WINDOW_SHARING_NONE,
            Some(DisplayCaptureMode::MonitorOnly),
        )
        .expect("NSWindowSharingNone with MonitorOnly"),
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::MonitorOnly,
            verified_readback: true,
        }
    );

    // When `apply` requested ExcludeFromCapture or `query` (None) observed NSWindowSharingNone.
    assert_eq!(
        macos_sharing_type_raw_to_status(
            MACOS_WINDOW_SHARING_NONE,
            Some(DisplayCaptureMode::ExcludeFromCapture),
        )
        .expect("NSWindowSharingNone with ExcludeFromCapture"),
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::ExcludeFromCapture,
            verified_readback: true,
        }
    );
    assert_eq!(
        macos_sharing_type_raw_to_status(MACOS_WINDOW_SHARING_NONE, None)
            .expect("query NSWindowSharingNone"),
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::ExcludeFromCapture,
            verified_readback: true,
        }
    );

    // Mismatch: requested AllowCapture but observed NSWindowSharingNone fails closed.
    let mismatch = macos_sharing_type_raw_to_status(
        MACOS_WINDOW_SHARING_NONE,
        Some(DisplayCaptureMode::AllowCapture),
    )
    .expect_err("AllowCapture observing NSWindowSharingNone must fail closed");
    assert!(matches!(
        mismatch,
        SandboxError::DisplayCaptureProtectionFailed(_)
    ));

    // Symmetric mismatch: requested protected mode (MonitorOnly / ExcludeFromCapture)
    // but observed ReadOnly or ReadWrite MUST fail closed with DisplayCaptureProtectionFailed.
    for raw in [
        MACOS_WINDOW_SHARING_READ_ONLY,
        MACOS_WINDOW_SHARING_READ_WRITE,
    ] {
        for mode in [
            DisplayCaptureMode::MonitorOnly,
            DisplayCaptureMode::ExcludeFromCapture,
        ] {
            let err = macos_sharing_type_raw_to_status(raw, Some(mode))
                .expect_err("protected apply observing unprotected sharingType must fail closed");
            assert!(matches!(
                err,
                SandboxError::DisplayCaptureProtectionFailed(_)
            ));
        }
    }

    // ReadOnly and legacy ReadWrite map to Unprotected on query (`None`) or `AllowCapture`.
    assert_eq!(
        macos_sharing_type_raw_to_status(MACOS_WINDOW_SHARING_READ_ONLY, None)
            .expect("ReadOnly maps to Unprotected"),
        DisplayCaptureStatus::Unprotected
    );
    assert_eq!(
        macos_sharing_type_raw_to_status(
            MACOS_WINDOW_SHARING_READ_ONLY,
            Some(DisplayCaptureMode::AllowCapture),
        )
        .expect("ReadOnly with AllowCapture maps to Unprotected"),
        DisplayCaptureStatus::Unprotected
    );
    assert_eq!(
        macos_sharing_type_raw_to_status(MACOS_WINDOW_SHARING_READ_WRITE, None)
            .expect("ReadWrite maps to Unprotected"),
        DisplayCaptureStatus::Unprotected
    );

    // Unknown raw values fail closed.
    for unknown in [3_usize, 42, usize::MAX] {
        let err = macos_sharing_type_raw_to_status(unknown, None)
            .expect_err("unknown NSWindowSharingType must fail closed");
        assert!(matches!(
            err,
            SandboxError::DisplayCaptureProtectionFailed(_)
        ));
    }
}

#[test]
fn mock_protector_apply_query_history_and_scripted_faults() {
    let mock = MockDisplayCaptureProtector::new_verified();
    let win_raw = synthetic_win32_handle();
    let mac_raw = synthetic_appkit_handle();
    let xlib_raw = synthetic_xlib_handle();

    assert_eq!(raw_window_handle_kind(win_raw), "win32");
    assert_eq!(raw_window_handle_kind(mac_raw), "appkit");
    assert_eq!(raw_window_handle_kind(xlib_raw), "xlib");

    let win_handle = borrow_synthetic_handle_for_non_dereferencing_test(win_raw);
    let mac_handle = borrow_synthetic_handle_for_non_dereferencing_test(mac_raw);
    let xlib_handle = borrow_synthetic_handle_for_non_dereferencing_test(xlib_raw);

    // Before any apply, query reports Unprotected.
    assert_eq!(
        mock.query(win_handle).expect("initial mock query"),
        DisplayCaptureStatus::Unprotected
    );

    // Verified apply remembers state for subsequent query.
    let applied = mock
        .apply(win_handle, DisplayCaptureMode::MonitorOnly)
        .expect("verified apply");
    assert_eq!(
        applied,
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::MonitorOnly,
            verified_readback: true,
        }
    );
    assert_eq!(mock.query(win_handle).expect("post-apply query"), applied);

    // One-shot scripted failure injection on apply & query (including synthetic dispatch).
    mock.queue_apply_result(Err("simulated SetWindowDisplayAffinity failure".to_owned()));
    let apply_err = mock
        .apply(mac_handle, DisplayCaptureMode::ExcludeFromCapture)
        .expect_err("scripted apply error");
    assert!(matches!(
        apply_err,
        SandboxError::DisplayCaptureProtectionFailed(msg) if msg.contains("SetWindowDisplayAffinity")
    ));

    mock.queue_query_result(Ok(DisplayCaptureStatus::Protected {
        mode: DisplayCaptureMode::MonitorOnly,
        verified_readback: false,
    }));
    assert_eq!(
        mock.query_synthetic("appkit")
            .expect("scripted unverified query"),
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::MonitorOnly,
            verified_readback: false,
        }
    );

    // Switching default behavior simulates mid-session readback degradation.
    mock.set_default_behavior(MockDisplayCaptureBehavior::UnverifiedReadback);
    assert_eq!(
        mock.apply(xlib_handle, DisplayCaptureMode::ExcludeFromCapture)
            .expect("unverified readback status"),
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::ExcludeFromCapture,
            verified_readback: false,
        }
    );

    assert_eq!(mock.apply_count(), 3);
    assert_eq!(mock.query_count(), 3);
    assert_eq!(
        mock.calls(),
        vec![
            MockDisplayCaptureCall {
                operation: "query",
                handle_kind: "win32",
                requested_mode: None,
            },
            MockDisplayCaptureCall {
                operation: "apply",
                handle_kind: "win32",
                requested_mode: Some(DisplayCaptureMode::MonitorOnly),
            },
            MockDisplayCaptureCall {
                operation: "query",
                handle_kind: "win32",
                requested_mode: None,
            },
            MockDisplayCaptureCall {
                operation: "apply",
                handle_kind: "appkit",
                requested_mode: Some(DisplayCaptureMode::ExcludeFromCapture),
            },
            MockDisplayCaptureCall {
                operation: "query",
                handle_kind: "appkit",
                requested_mode: None,
            },
            MockDisplayCaptureCall {
                operation: "apply",
                handle_kind: "xlib",
                requested_mode: Some(DisplayCaptureMode::ExcludeFromCapture),
            },
        ]
    );

    let dbg = format!("{mock:?}");
    assert!(dbg.contains("MockDisplayCaptureProtector"));
    assert!(dbg.contains("recorded_calls: 6"));

    mock.clear_calls();
    assert_eq!(mock.apply_count(), 0);
    assert_eq!(mock.query_count(), 0);

    // Failing & unsupported constructors.
    let failing = MockDisplayCaptureProtector::new_failing("injected fault");
    assert!(matches!(
        failing.apply_synthetic("win32", DisplayCaptureMode::MonitorOnly),
        Err(SandboxError::DisplayCaptureProtectionFailed(_))
    ));
    assert!(matches!(
        failing.query_synthetic("win32"),
        Err(SandboxError::DisplayCaptureProtectionFailed(_))
    ));

    let unsupported = MockDisplayCaptureProtector::new_unsupported("linux");
    assert_eq!(
        unsupported
            .apply_synthetic("xlib", DisplayCaptureMode::MonitorOnly)
            .expect("unsupported apply"),
        DisplayCaptureStatus::UnsupportedOnPlatform {
            platform: "linux".to_owned(),
        }
    );
}

#[test]
fn stub_protector_reports_unsupported_on_platform() {
    let stub = StubDisplayCaptureProtector::for_platform("linux");
    assert_eq!(stub.platform(), "linux");

    let handle = borrow_synthetic_handle_for_non_dereferencing_test(synthetic_xlib_handle());
    assert_eq!(
        stub.apply(handle, DisplayCaptureMode::MonitorOnly)
            .expect("stub apply"),
        DisplayCaptureStatus::UnsupportedOnPlatform {
            platform: "linux".to_owned(),
        }
    );
    assert_eq!(
        stub.query(handle).expect("stub query"),
        DisplayCaptureStatus::UnsupportedOnPlatform {
            platform: "linux".to_owned(),
        }
    );
    assert_eq!(
        stub.apply_synthetic("xlib", DisplayCaptureMode::MonitorOnly)
            .expect("stub synthetic apply"),
        DisplayCaptureStatus::UnsupportedOnPlatform {
            platform: "linux".to_owned(),
        }
    );
    assert_eq!(
        stub.query_synthetic("xlib").expect("stub synthetic query"),
        DisplayCaptureStatus::UnsupportedOnPlatform {
            platform: "linux".to_owned(),
        }
    );

    let default_stub = StubDisplayCaptureProtector::default();
    assert_eq!(default_stub.platform(), std::env::consts::OS);
}

#[test]
fn native_protector_rejects_synthetic_targets_fail_closed() {
    let native = NativeDisplayCaptureProtector;
    for kind in ["win32", "appkit", "xlib", "wayland"] {
        let apply_err = native
            .apply_synthetic(kind, DisplayCaptureMode::MonitorOnly)
            .expect_err("NativeDisplayCaptureProtector must reject synthetic apply fail-closed");
        assert!(matches!(
            apply_err,
            SandboxError::DisplayCaptureProtectionFailed(ref msg) if msg.contains("synthetic")
        ));

        let query_err = native
            .query_synthetic(kind)
            .expect_err("NativeDisplayCaptureProtector must reject synthetic query fail-closed");
        assert!(matches!(
            query_err,
            SandboxError::DisplayCaptureProtectionFailed(ref msg) if msg.contains("synthetic")
        ));
    }
}

#[test]
fn display_capture_status_and_mode_serde_round_trip() {
    assert_eq!(
        DisplayCaptureMode::default(),
        DisplayCaptureMode::ExcludeFromCapture
    );

    for (mode, expected_json) in [
        (DisplayCaptureMode::AllowCapture, "\"allow_capture\""),
        (DisplayCaptureMode::MonitorOnly, "\"monitor_only\""),
        (
            DisplayCaptureMode::ExcludeFromCapture,
            "\"exclude_from_capture\"",
        ),
    ] {
        let json = serde_json::to_string(&mode).expect("serialize mode");
        assert_eq!(json, expected_json);
        let parsed: DisplayCaptureMode = serde_json::from_str(&json).expect("deserialize mode");
        assert_eq!(parsed, mode);
    }

    for status in [
        DisplayCaptureStatus::Protected {
            mode: DisplayCaptureMode::MonitorOnly,
            verified_readback: true,
        },
        DisplayCaptureStatus::Unprotected,
        DisplayCaptureStatus::UnsupportedOnPlatform {
            platform: "linux".to_owned(),
        },
    ] {
        let json = serde_json::to_string(&status).expect("serialize status");
        let parsed: DisplayCaptureStatus = serde_json::from_str(&json).expect("deserialize status");
        assert_eq!(parsed, status);
    }
}

#[test]
fn native_protector_handles_synthetic_and_mismatched_handles_per_platform() {
    let native = NativeDisplayCaptureProtector;
    let win_raw = synthetic_win32_handle();
    let xlib_raw = synthetic_xlib_handle();

    #[cfg(target_os = "windows")]
    {
        let mac_raw = synthetic_appkit_handle();
        let win_handle = borrow_synthetic_handle_for_non_dereferencing_test(win_raw);
        let mac_handle = borrow_synthetic_handle_for_non_dereferencing_test(mac_raw);
        let xlib_handle = borrow_synthetic_handle_for_non_dereferencing_test(xlib_raw);

        // Mismatched handles must fail closed before calling Win32 APIs.
        let appkit_err = native
            .apply(mac_handle, DisplayCaptureMode::MonitorOnly)
            .expect_err("AppKit handle must be rejected on Windows");
        assert!(matches!(
            appkit_err,
            SandboxError::DisplayCaptureProtectionFailed(msg) if msg.contains("Win32")
        ));

        let xlib_err = query_display_capture_protection(xlib_handle)
            .expect_err("Xlib handle must be rejected on Windows");
        assert!(matches!(
            xlib_err,
            SandboxError::DisplayCaptureProtectionFailed(msg) if msg.contains("Win32")
        ));

        let xlib_raw_err =
            query_raw_for_test(xlib_raw).expect_err("raw Xlib handle must be rejected on Windows");
        assert!(matches!(
            xlib_raw_err,
            SandboxError::DisplayCaptureProtectionFailed(msg) if msg.contains("Win32")
        ));

        // Synthetic invalid HWND(1) fails closed with a Win32 error from user32.
        let invalid_apply =
            apply_display_capture_protection(win_handle, DisplayCaptureMode::MonitorOnly)
                .expect_err("synthetic HWND(1) must fail SetWindowDisplayAffinity");
        assert!(matches!(
            invalid_apply,
            SandboxError::DisplayCaptureProtectionFailed(_)
        ));

        let invalid_raw_apply = apply_raw_for_test(win_raw, DisplayCaptureMode::MonitorOnly)
            .expect_err("raw synthetic HWND(1) must fail SetWindowDisplayAffinity");
        assert!(matches!(
            invalid_raw_apply,
            SandboxError::DisplayCaptureProtectionFailed(_)
        ));

        let invalid_query = native
            .query(win_handle)
            .expect_err("synthetic HWND(1) must fail GetWindowDisplayAffinity");
        assert!(matches!(
            invalid_query,
            SandboxError::DisplayCaptureProtectionFailed(_)
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let win_handle = borrow_synthetic_handle_for_non_dereferencing_test(win_raw);
        let xlib_handle = borrow_synthetic_handle_for_non_dereferencing_test(xlib_raw);

        // Mismatched handles must fail closed before touching AppKit.
        let win_err = native
            .apply(win_handle, DisplayCaptureMode::MonitorOnly)
            .expect_err("Win32 handle must be rejected on macOS");
        assert!(matches!(
            win_err,
            SandboxError::DisplayCaptureProtectionFailed(msg) if msg.contains("AppKit")
        ));

        let win_free_err =
            apply_display_capture_protection(win_handle, DisplayCaptureMode::MonitorOnly)
                .expect_err("Win32 handle must be rejected on macOS free fn");
        assert!(matches!(
            win_free_err,
            SandboxError::DisplayCaptureProtectionFailed(msg) if msg.contains("AppKit")
        ));

        let xlib_err = query_display_capture_protection(xlib_handle)
            .expect_err("Xlib handle must be rejected on macOS");
        assert!(matches!(
            xlib_err,
            SandboxError::DisplayCaptureProtectionFailed(msg) if msg.contains("AppKit")
        ));

        // Invoking AppKit protection on a non-main thread must fail closed BEFORE
        // attempting to retain the raw `NSView` pointer. Construct the handle inside
        // the worker thread because `RawWindowHandle` is intentionally `!Send`.
        let thread_result = std::thread::spawn(|| {
            let mac_raw = synthetic_appkit_handle();
            let apply_res = apply_raw_for_test(mac_raw, DisplayCaptureMode::MonitorOnly);
            let query_res = query_raw_for_test(mac_raw);
            (apply_res, query_res)
        })
        .join()
        .expect("worker thread must not panic");

        assert!(matches!(
            thread_result.0,
            Err(SandboxError::DisplayCaptureProtectionFailed(ref msg)) if msg.contains("main thread")
        ));
        assert!(matches!(
            thread_result.1,
            Err(SandboxError::DisplayCaptureProtectionFailed(ref msg)) if msg.contains("main thread")
        ));
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let mac_raw = synthetic_appkit_handle();
        let expected = DisplayCaptureStatus::UnsupportedOnPlatform {
            platform: std::env::consts::OS.to_owned(),
        };
        for raw in [win_raw, mac_raw, xlib_raw] {
            let borrowed = borrow_synthetic_handle_for_non_dereferencing_test(raw);
            assert_eq!(
                native
                    .apply(borrowed, DisplayCaptureMode::MonitorOnly)
                    .expect("stub apply"),
                expected
            );
            assert_eq!(
                apply_display_capture_protection(borrowed, DisplayCaptureMode::ExcludeFromCapture)
                    .expect("free fn apply"),
                expected
            );
            assert_eq!(
                query_display_capture_protection(borrowed).expect("free fn query"),
                expected
            );
            assert_eq!(
                apply_raw_for_test(raw, DisplayCaptureMode::MonitorOnly).expect("raw apply"),
                expected
            );
            assert_eq!(query_raw_for_test(raw).expect("raw query"), expected);
        }
    }
}

/// Interactive Windows desktop verification test for Story `#46`.
///
/// Manual / automated verification procedure on an interactive Windows 10/11 session:
/// 1. Launch `veil-desktop` (or supply a live process-owned HWND via `VEIL_TEST_HWND=<decimal>`).
/// 2. Run:
///    `cargo test -p veil-sandbox --test display_capture_integration windows_live_set_window_display_affinity_and_capture_verification -- --ignored --nocapture`
/// 3. Capture the protected Veil window using `PrintScreen`, `Win+Shift+S` (Snipping Tool),
///    or a screen-sharing session (Teams/Zoom/OBS) and verify the protected region renders black
///    (`WDA_MONITOR`) or excluded (`WDA_EXCLUDEFROMCAPTURE`).
#[test]
#[ignore = "requires interactive Windows desktop session"]
fn windows_live_set_window_display_affinity_and_capture_verification() {
    #[cfg(target_os = "windows")]
    {
        let raw_hwnd = std::env::var("VEIL_TEST_HWND")
            .expect("set VEIL_TEST_HWND to a live in-process Win32 HWND value");
        let parsed: isize = raw_hwnd
            .trim()
            .parse()
            .expect("VEIL_TEST_HWND must be a signed integer");
        let nz = NonZeroIsize::new(parsed).expect("VEIL_TEST_HWND must be non-zero");
        let raw_handle = RawWindowHandle::Win32(Win32WindowHandle::new(nz));

        let monitor_status = apply_raw_for_test(raw_handle, DisplayCaptureMode::MonitorOnly)
            .expect("SetWindowDisplayAffinity(WDA_MONITOR) must succeed on live HWND");
        assert_eq!(
            monitor_status,
            DisplayCaptureStatus::Protected {
                mode: DisplayCaptureMode::MonitorOnly,
                verified_readback: true,
            }
        );
        assert_eq!(
            query_raw_for_test(raw_handle).expect("GetWindowDisplayAffinity readback"),
            monitor_status
        );

        let exclude_status = apply_raw_for_test(raw_handle, DisplayCaptureMode::ExcludeFromCapture)
            .expect("SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) must succeed");
        assert_eq!(
            exclude_status,
            DisplayCaptureStatus::Protected {
                mode: DisplayCaptureMode::ExcludeFromCapture,
                verified_readback: true,
            }
        );
    }
    #[cfg(not(target_os = "windows"))]
    {
        panic!("this ignored test must be executed on an interactive Windows desktop host");
    }
}

/// Interactive macOS desktop verification test for Story `#47`.
///
/// Manual / automated verification procedure on an interactive macOS desktop session:
/// 1. Launch `veil-desktop` with a protected window open.
/// 2. Verify `get_display_protection_status` reports `status: "protected"`, `verified_readback: true`.
/// 3. Run `screencapture -l <CGWindowID> /tmp/veil_capture_check.png` (and test Zoom/Meet/QuickTime
///    screen sharing across fullscreen transitions and multi-monitor moves) and confirm the
///    protected Veil window cannot be captured while `NSWindow.sharingType == NSWindowSharingNone`.
#[test]
#[ignore = "requires interactive macOS desktop session"]
fn macos_live_nswindow_sharing_type_and_screencapture_verification() {
    #[cfg(target_os = "macos")]
    {
        assert!(
            std::env::var("VEIL_MACOS_LIVE_CAPTURE_VERIFIED").is_ok(),
            "run interactive macOS screencapture check against a live Veil window and set VEIL_MACOS_LIVE_CAPTURE_VERIFIED=1"
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        panic!("this ignored test must be executed on an interactive macOS desktop host");
    }
}
