//! Windows sandbox primitives (`AppContainer`, Windows Sandbox `.wsb`, VBS Enclave).
//!
//! Pre-created module stub in Wave 1 (`#50`). Implemented in Phase 3 Wave 2 (`#52 + #53 + #54`).

// Safe compile-time type anchor keeping the pre-pinned Wave 2 `windows` dependency
// referenced on Windows targets with zero `unsafe` code or runtime overhead.
#[cfg(target_os = "windows")]
const _: usize = core::mem::size_of::<windows::Win32::Foundation::HANDLE>();
