//! Structured error types for cryptographic operations.

use core::fmt;
use std::io;

/// Errors returned by `veil-crypto` primitives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Provided key material did not match the required length.
    InvalidKeyLength { expected: usize, actual: usize },
    /// Provided nonce did not match the required length.
    InvalidNonceLength { expected: usize, actual: usize },
    /// Ciphertext authentication tag verification failed.
    AuthenticationFailed,
    /// Envelope version or algorithm identifier is not supported.
    UnsupportedFormat(String),
    /// OS memory-pinning (`mlock` / `VirtualLock`) failed under a strict policy.
    MemoryLockFailed(String),
    /// Page-aligned secure buffer layout or heap allocation failed.
    MemoryAllocationFailed(String),
    /// Attempted to access or operate on a secret buffer or key after explicit purge.
    SecretPurged,
    /// Key derivation parameters or salt failed validation or execution.
    KeyDerivationFailed(String),
    /// Provided public key is malformed or yielded a non-contributory shared secret.
    InvalidPublicKey(String),
    /// Cryptographic signature is malformed or failed strict verification.
    InvalidSignature(String),
    /// Key envelope metadata or scope invariants failed validation.
    EnvelopeValidationFailed(String),
    /// Configured plaintext chunk size fell outside allowed streaming bounds.
    InvalidChunkSize {
        requested: usize,
        min: usize,
        max: usize,
    },
    /// Stream header magic, flags, or framing invariants were violated.
    MalformedStream(String),
    /// Ciphertext stream ended before an authenticated final chunk was observed.
    TruncatedStream,
    /// Stream chunk counter overflowed or attempted to seal after finalization.
    SequenceOverflow,
    /// Monotonic sequence counter did not match the expected next sequence number.
    SequenceMismatch { expected: u64, actual: u64 },
    /// Workspace authority statement violated the `>= 1` active `Owner` invariant (`LAST_WORKSPACE_OWNER`).
    LastWorkspaceOwner,
    /// Signer lacked workspace RBAC permission for the attempted authority transition (`403 FORBIDDEN`).
    AuthorityPermissionDenied(String),
    /// Client-side metadata manifest or opaque blob identifier failed validation.
    InvalidMetadata(String),
    /// Underlying streaming `Read` or `Write` transport failed.
    Io {
        kind: io::ErrorKind,
        message: String,
    },
}

impl From<io::Error> for CryptoError {
    fn from(err: io::Error) -> Self {
        Self::Io {
            kind: err.kind(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyLength { expected, actual } => {
                write!(
                    f,
                    "invalid key length: expected {expected} bytes, got {actual}"
                )
            }
            Self::InvalidNonceLength { expected, actual } => {
                write!(
                    f,
                    "invalid nonce length: expected {expected} bytes, got {actual}"
                )
            }
            Self::AuthenticationFailed => f.write_str("AEAD authentication verification failed"),
            Self::UnsupportedFormat(detail) => write!(f, "unsupported crypto format: {detail}"),
            Self::MemoryLockFailed(detail) => write!(f, "failed to lock secret memory: {detail}"),
            Self::MemoryAllocationFailed(detail) => {
                write!(f, "failed to allocate secure memory buffer: {detail}")
            }
            Self::SecretPurged => f.write_str("secret material has already been purged"),
            Self::KeyDerivationFailed(detail) => write!(f, "key derivation failed: {detail}"),
            Self::InvalidPublicKey(detail) => write!(f, "invalid public key: {detail}"),
            Self::InvalidSignature(detail) => write!(f, "invalid signature: {detail}"),
            Self::EnvelopeValidationFailed(detail) => {
                write!(f, "key envelope validation failed: {detail}")
            }
            Self::InvalidChunkSize {
                requested,
                min,
                max,
            } => {
                write!(
                    f,
                    "invalid chunk size {requested} bytes (allowed range: {min}..={max})"
                )
            }
            Self::MalformedStream(detail) => write!(f, "malformed encrypted stream: {detail}"),
            Self::TruncatedStream => f.write_str(
                "truncated encrypted stream: missing complete authenticated final frame",
            ),
            Self::SequenceOverflow => {
                f.write_str("AEAD chunk sequence overflow or write attempted after final chunk")
            }
            Self::SequenceMismatch { expected, actual } => {
                write!(
                    f,
                    "sequence mismatch: expected sequence {expected}, got {actual}"
                )
            }
            Self::LastWorkspaceOwner => {
                f.write_str("workspace authority statement must retain at least one active Owner")
            }
            Self::AuthorityPermissionDenied(detail) => {
                write!(f, "workspace authority permission denied: {detail}")
            }
            Self::InvalidMetadata(detail) => write!(f, "invalid encrypted metadata: {detail}"),
            Self::Io { kind, message } => write!(f, "stream I/O error ({kind:?}): {message}"),
        }
    }
}

impl std::error::Error for CryptoError {}
