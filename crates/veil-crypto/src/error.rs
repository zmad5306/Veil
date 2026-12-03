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
    /// Page-aligned secure buffer layout or heap allocation failed.
    MemoryAllocationFailed(String),
    /// Attempted to access or operate on a secret buffer or key after explicit purge.
    SecretPurged,
    /// Key derivation parameters or salt failed validation or execution.
    KeyDerivationFailed(String),
    /// Provided public key is malformed or yielded a non-contributory shared secret.
    InvalidPublicKey(String),
    /// Key envelope metadata or scope invariants failed validation.
    EnvelopeValidationFailed(String),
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
            Self::EnvelopeValidationFailed(detail) => {
                write!(f, "key envelope validation failed: {detail}")
            }
        }
    }
}

impl std::error::Error for CryptoError {}
