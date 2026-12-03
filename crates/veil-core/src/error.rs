//! Unified error type for `veil-core`.

use core::fmt;

use veil_crypto::CryptoError;
use veil_storage::StorageError;

/// Top-level error enum returned by `veil-core` APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Cryptographic primitive or envelope failure.
    Crypto(CryptoError),
    /// Blind storage backend failure.
    Storage(StorageError),
    /// Domain identifier failed validation.
    InvalidIdentifier {
        /// Domain kind (e.g. `user_id`, `resource_id`).
        kind: &'static str,
        /// Rejected raw identifier string.
        value: String,
    },
    /// Invalid or incomplete runtime configuration.
    InvalidConfig(String),
}

impl From<CryptoError> for CoreError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<StorageError> for CoreError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(err) => write!(f, "crypto error: {err}"),
            Self::Storage(err) => write!(f, "storage error: {err}"),
            Self::InvalidIdentifier { kind, value } => {
                write!(f, "invalid opaque {kind}: `{value}`")
            }
            Self::InvalidConfig(detail) => write!(f, "invalid configuration: {detail}"),
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(err) => Some(err),
            Self::Storage(err) => Some(err),
            Self::InvalidIdentifier { .. } | Self::InvalidConfig(_) => None,
        }
    }
}
