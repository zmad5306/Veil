//! Sandboxed out-of-process `LibreOfficeKit` (LOK) worker, audited FFI boundary,
//! fail-closed UNO command guard, and bounded binary IPC protocol for Veil
//! (`ADR-002`, Story `#96`).
//!
//! # Safety & `unsafe` Isolation Boundary
//! - This crate inherits workspace `unsafe_code = "deny"`,
//!   `undocumented_unsafe_blocks = "deny"`, `multiple_unsafe_ops_per_block = "deny"`,
//!   and `unwrap_used` / `expect_used` / `panic = "deny"`.
//! - Every non-FFI module below enforces `#[forbid(unsafe_code)]`.
//! - All `unsafe` dynamic loading (`dlopen`/`LoadLibraryExW`) and LOK C ABI
//!   vtable calls are strictly isolated in private module `ffi` (`src/ffi.rs`),
//!   explicitly audited in `scripts/audit-unsafe.sh`.
//! - Downstream `crates/veil-desktop` (`#97`) consumes this crate while
//!   remaining strictly `#![forbid(unsafe_code)]`.

#[forbid(unsafe_code)]
pub mod client;
#[forbid(unsafe_code)]
pub mod discovery;
#[forbid(unsafe_code)]
pub mod engine;
#[forbid(unsafe_code)]
pub mod error;
mod ffi;
#[forbid(unsafe_code)]
pub mod mock;
#[forbid(unsafe_code)]
pub mod ooxml_validate;
#[forbid(unsafe_code)]
pub mod profile;
#[forbid(unsafe_code)]
pub mod protocol;
#[forbid(unsafe_code)]
pub mod uno_guard;
#[forbid(unsafe_code)]
pub mod worker;

pub use client::{
    LokPipeTransport, LokWorkerClient, MAX_PENDING_CLIENT_EVENT_BYTES, MAX_PENDING_CLIENT_EVENTS,
    lok_default_sandbox_policy,
};
pub use discovery::{
    LokDiscoverySource, LokRuntimeDiscovery, VEIL_LOK_PROGRAM_PATH_ENV,
    discover_libreoffice_program_path, discover_libreoffice_program_path_with_env,
    platform_lok_library_names, validate_libreoffice_program_dir, verified_system_program_paths,
};
pub use engine::{
    LokEngine, MouseEventParams, RealLokEngine, RenderTileParams, bgra_to_rgba_in_place,
    compute_preview_dimensions, parse_lok_callback_parts,
};
pub use error::{LokError, LokResult};
pub use mock::MockLokEngine;
pub use ooxml_validate::{
    MAX_TOTAL_UNCOMPRESSED_BYTES, MAX_ZIP_ENTRIES, expected_ooxml_root_part, validate_ooxml_archive,
};
pub use profile::{
    DEFAULT_WORKSPACE_SCRATCH_MAX_FILES, DEFAULT_WORKSPACE_SCRATCH_QUOTA_BYTES,
    EphemeralLokWorkspace, EphemeralWipeBudget, EphemeralWipeReport, HARDENED_LOK_REGISTRY_XCU,
    VEIL_LOK_ALLOW_DISK_SCRATCH_ENV, VEIL_LOK_SCRATCH_DIR_ENV, VEIL_LOK_SCRATCH_QUOTA_BYTES_ENV,
    path_to_file_uri, scrub_and_unlink_file, wipe_and_remove_ephemeral_dir,
    wipe_and_remove_ephemeral_dir_with_budget,
};
pub use protocol::{
    DocumentMetadata, LOK_IPC_MAX_FRAME_BYTES, LokCallbackEvent, LokDocumentFormat,
    LokDocumentType, LokKeyEventType, LokMouseEventType, LokTextSelectionType, MAX_DOCUMENT_BYTES,
    MAX_JSON_META_BYTES, MAX_PARTS, MAX_PREVIEW_DIMENSION_PX, MAX_SELECTION_RECTS,
    MAX_TILE_DIMENSION_PX, MAX_TILE_RGBA_BYTES, PartInfo, RequestEnvelope, ResponseEnvelope,
    TileRgba, TwipRect, WorkerErrorCode, WorkerMessage, WorkerRequest, WorkerResponse,
    decode_request_frame, decode_worker_message_frame, encode_request_frame,
    encode_worker_message_frame, validate_tile_dimensions,
};
pub use uno_guard::{
    MAX_UNO_ARGUMENTS_JSON_BYTES, MAX_UNO_COMMAND_BYTES, UnoGuardError, is_dangerous_uno_command,
    validate_cell_address, validate_command_values_query, validate_uno_command,
};
pub use worker::WorkerLoop;

/// Claims a private duplicated IPC `stdout` writer for the `veil-lok-worker`
/// binary and redirects process `stdout` to `/dev/null` (`NUL` on Windows) so
/// stray `LibreOffice` C++ output cannot corrupt binary `"VSPC"` IPC frames.
pub fn claim_private_ipc_stdout_for_worker() -> LokResult<std::fs::File> {
    ffi::claim_private_ipc_stdout()
}

/// Completes worker process exit after a real `LibreOfficeKit` session has
/// deterministically flushed IPC and wiped its ephemeral workspace.
///
/// On macOS, `libmergedlo.dylib` registers C++ `atexit` handlers that SIGSEGV
/// during process teardown after `lok_preinit_2`; invoking `_exit` strictly
/// AFTER all Rust destructors complete ensures a clean exit code `0` with zero
/// macOS `CrashReporter` diagnostics. On Linux/Windows this returns normally via
/// `ExitCode`.
#[must_use = "return the worker ExitCode from main"]
pub fn finish_real_lok_worker_exit(status: u8) -> std::process::ExitCode {
    #[cfg(target_os = "macos")]
    {
        ffi::exit_cleanly_after_lok_shutdown(i32::from(status))
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::process::ExitCode::from(status)
    }
}
