//! macOS sandbox primitives (App Sandbox entitlements/Seatbelt, Apple Secure Enclave).
//!
//! Pre-created module stub in Wave 1 (`#50`). Implemented in Phase 3 Wave 2 (`#56 + #57`).

// Safe compile-time type anchors keeping pre-pinned Wave 2 macOS FFI dependencies
// referenced on macOS targets with zero `unsafe` code or runtime overhead.
#[cfg(target_os = "macos")]
const _: (usize, usize, usize, usize) = (
    core::mem::size_of::<core_foundation::base::CFType>(),
    core::mem::size_of::<*const objc2::runtime::AnyObject>(),
    core::mem::size_of::<objc2_app_kit::NSWindowSharingType>(),
    core::mem::size_of::<*const objc2_foundation::NSString>(),
);
