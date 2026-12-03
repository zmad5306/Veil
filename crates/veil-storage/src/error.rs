//! Structured error types for blind storage operations.

use core::fmt;

/// Errors returned by storage backends and sync drivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// The supplied blob identifier violated opaque naming rules.
    InvalidBlobId(String),
    /// The requested opaque blob does not exist.
    NotFound(String),
    /// An optimistic concurrency or sync conflict occurred.
    Conflict {
        /// Opaque identifier of the conflicting blob.
        blob_id: String,
        /// Expected version token supplied by the caller.
        expected: Option<String>,
        /// Actual current version token held by the backend.
        actual: Option<String>,
    },
    /// Underlying backend or I/O failure.
    BackendUnavailable(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBlobId(id) => write!(f, "invalid opaque blob identifier: `{id}`"),
            Self::NotFound(id) => write!(f, "opaque blob not found: `{id}`"),
            Self::Conflict {
                blob_id,
                expected,
                actual,
            } => write!(
                f,
                "storage version conflict for `{blob_id}` (expected {expected:?}, actual {actual:?})"
            ),
            Self::BackendUnavailable(detail) => write!(f, "storage backend unavailable: {detail}"),
        }
    }
}

impl std::error::Error for StorageError {}
