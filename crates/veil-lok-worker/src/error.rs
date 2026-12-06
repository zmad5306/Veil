//! Typed error definitions for `veil-lok-worker`.
//!
//! Error messages are intentionally non-sensitive and must never embed
//! decrypted document plaintext, keystroke payloads, or cell formulas.

use thiserror::Error;

/// Convenience result alias for `veil-lok-worker` operations.
pub type LokResult<T> = Result<T, LokError>;

/// Structured error returned by `LibreOfficeKit` discovery, FFI, protocol,
/// UNO command guard, and sandboxed worker operations.
#[derive(Debug, Error)]
pub enum LokError {
    /// No valid `LibreOfficeKit` runtime library was discovered or configured.
    #[error("LibreOfficeKit runtime unavailable: {0}")]
    RuntimeUnavailable(String),

    /// A supplied filesystem path failed fail-closed validation.
    #[error("invalid path: {0}")]
    InvalidPath(String),

    /// Dynamic library loading or symbol resolution failed.
    #[error("failed to load LibreOfficeKit dynamic library: {0}")]
    LibraryLoad(String),

    /// `LibreOfficeKit` initialization (`libreofficekit_hook_2`) failed.
    #[error("failed to initialize LibreOfficeKit instance: {0}")]
    InitializationFailed(String),

    /// The loaded `LibreOfficeKit` vtable does not expose a required slot.
    #[error("LibreOfficeKit vtable missing required API slot: {0}")]
    UnsupportedApi(&'static str),

    /// A `LibreOfficeKit` C API call returned an error or failed.
    #[error("LibreOfficeKit operation failed: {0}")]
    EngineFailure(String),

    /// No document is currently open in the worker session.
    #[error("no document is currently open")]
    NoDocumentOpen,

    /// An invalid document format, part index, or parameter was supplied.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// A UNO command or its JSON arguments violated the fail-closed UNO guard.
    #[error("UNO command rejected: {0}")]
    UnoCommandRejected(String),

    /// An IPC wire frame violated bounds, framing, or schema invariants.
    #[error("IPC protocol error: {0}")]
    Protocol(String),

    /// Underlying `veil-sandbox` IPC or process error.
    #[error("sandbox transport error: {0}")]
    Sandbox(#[from] veil_sandbox::SandboxError),

    /// Underlying filesystem or pipe I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
