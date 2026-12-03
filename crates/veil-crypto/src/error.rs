//! Structured error types for cryptographic operations.

use core::fmt;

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
        }
    }
}

impl std::error::Error for CryptoError {}
