//! Error types for `veil-sandbox` policy validation, IPC transport, process isolation,
//! display-capture protection, and hardware key providers.
//!
//! # Security Invariant
//! Error variants and messages MUST NEVER embed decrypted document bytes, raw keys,
//! session tokens, passphrases, or secret IPC payloads.

use thiserror::Error;

/// Unified error type returned by `veil-sandbox` APIs.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// A [`crate::SandboxPolicy`] violated hardened isolation invariants.
    #[error("invalid sandbox policy: {0}")]
    InvalidPolicy(String),

    /// A [`crate::SandboxSpawnSpec`] failed structural or safety validation.
    #[error("invalid sandbox spawn specification: {0}")]
    InvalidSpawnSpec(String),

    /// Spawning the isolated child process failed.
    #[error("failed to spawn sandboxed process: {0}")]
    SpawnFailed(String),

    /// The sandboxed process already exited before the operation completed.
    #[error("sandboxed process has already exited")]
    ProcessAlreadyExited,

    /// Terminating or reaping the sandboxed process failed.
    #[error("failed to terminate or reap sandboxed process: {0}")]
    ProcessTerminationFailed(String),

    /// An IPC frame violated framing, magic, version, or protocol invariants.
    #[error("IPC protocol violation: {0}")]
    IpcProtocolViolation(String),

    /// An IPC frame exceeded the configured `max_frame_bytes` bound.
    #[error("IPC frame size {len} exceeds configured maximum {max} bytes")]
    IpcFrameTooLarge {
        /// Observed or requested frame payload length in bytes.
        len: usize,
        /// Configured upper bound in bytes.
        max: usize,
    },

    /// A bounded IPC send or receive timed out under backpressure.
    #[error("IPC operation timed out under backpressure after {timeout_ms} ms")]
    IpcBackpressureTimeout {
        /// Timeout duration in milliseconds.
        timeout_ms: u64,
    },

    /// The IPC channel or peer endpoint has been closed.
    #[error("IPC channel is closed")]
    IpcClosed,

    /// An underlying OS pipe or socket I/O failure occurred.
    #[error("IPC transport I/O error: {0}")]
    IpcIo(String),

    /// Allocating or mapping an anonymous shared-memory region failed.
    #[error("shared memory allocation failed: {0}")]
    SharedMemoryAllocationFailed(String),

    /// A read or write exceeded the bounds of a [`crate::SharedMemoryRegion`].
    #[error(
        "shared memory access out of bounds: offset {offset} + len {len} exceeds capacity {capacity}"
    )]
    SharedMemoryBoundsExceeded {
        /// Requested byte offset.
        offset: usize,
        /// Requested byte length.
        len: usize,
        /// Region capacity in bytes.
        capacity: usize,
    },

    /// Access was attempted on a [`crate::SharedMemoryRegion`] that has already been purged.
    #[error("shared memory region has been purged and zeroized")]
    SharedMemoryPurged,

    /// Requested hardware key isolation provider is unavailable on this host.
    #[error("hardware key provider unavailable: {0}")]
    HardwareKeyUnavailable(String),

    /// A hardware key operation failed.
    #[error("hardware key operation failed: {0}")]
    HardwareKeyOperationFailed(String),

    /// Applying or verifying OS display-capture protection failed.
    #[error("display capture protection failed: {0}")]
    DisplayCaptureProtectionFailed(String),

    /// Operation is unsupported on the current target platform.
    #[error("unsupported on current platform: {0}")]
    UnsupportedPlatform(String),

    /// Cryptographic or memory-pinning error from `veil-crypto`.
    #[error("cryptographic error: {0}")]
    Crypto(#[from] veil_crypto::CryptoError),
}
