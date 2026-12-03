//! Structured error types for blind storage operations.

use core::fmt;

/// Errors returned by storage backends, byte streams, and sync watchers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    /// The supplied workspace identifier violated opaque naming rules.
    InvalidWorkspaceId(String),
    /// The supplied blob identifier violated opaque naming rules.
    InvalidBlobId(String),
    /// The supplied scoped blob address (`<workspace-id>/<blob-id>`) was malformed.
    InvalidBlobAddress(String),
    /// The supplied optimistic concurrency version token was empty or malformed.
    InvalidVersionToken(String),
    /// The target workspace is not mounted on this client storage backend.
    WorkspaceNotMounted(String),
    /// The requested opaque blob does not exist within its workspace partition.
    NotFound {
        /// Opaque workspace identifier.
        workspace_id: String,
        /// Opaque blob identifier.
        blob_id: String,
    },
    /// An optimistic concurrency or sync conflict occurred.
    Conflict {
        /// Opaque workspace identifier.
        workspace_id: String,
        /// Opaque identifier of the conflicting blob.
        blob_id: String,
        /// Expected version token supplied by the caller (`None` when expecting absence).
        expected: Option<String>,
        /// Actual current version token held by the backend (`None` when absent).
        actual: Option<String>,
    },
    /// The storage backend is currently offline and cannot serve the operation.
    Offline(String),
    /// An error occurred while reading from or writing to a ciphertext byte stream.
    StreamError(String),
    /// A sync-state watch subscriber fell behind and missed one or more events.
    WatchLagged {
        /// Number of sync events dropped before the subscriber could poll them.
        skipped: u64,
    },
    /// Underlying backend or service failure.
    BackendUnavailable(String),
    /// Underlying I/O or driver transport failure.
    Io(String),
}

impl StorageError {
    /// Returns `true` if this error represents an optimistic concurrency or sync conflict.
    #[must_use]
    pub const fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict { .. })
    }

    /// Returns `true` if the requested opaque blob was not found.
    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound { .. })
    }

    /// Returns `true` if the operation targeted a workspace that is not currently mounted.
    #[must_use]
    pub const fn is_workspace_not_mounted(&self) -> bool {
        matches!(self, Self::WorkspaceNotMounted(_))
    }

    /// Returns `true` if the error is likely transient and safe to retry once connectivity recovers.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Offline(_) | Self::BackendUnavailable(_) | Self::Io(_) | Self::WatchLagged { .. }
        )
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWorkspaceId(id) => {
                write!(f, "invalid opaque workspace identifier: `{id}`")
            }
            Self::InvalidBlobId(id) => write!(f, "invalid opaque blob identifier: `{id}`"),
            Self::InvalidBlobAddress(addr) => {
                write!(f, "invalid scoped opaque blob address: `{addr}`")
            }
            Self::InvalidVersionToken(token) => {
                write!(f, "invalid optimistic concurrency version token: `{token}`")
            }
            Self::WorkspaceNotMounted(ws) => {
                write!(f, "workspace is not mounted on this client backend: `{ws}`")
            }
            Self::NotFound {
                workspace_id,
                blob_id,
            } => write!(f, "opaque blob not found: `{workspace_id}/{blob_id}`"),
            Self::Conflict {
                workspace_id,
                blob_id,
                expected,
                actual,
            } => write!(
                f,
                "storage version conflict for `{workspace_id}/{blob_id}` (expected {expected:?}, actual {actual:?})"
            ),
            Self::Offline(detail) => write!(f, "storage backend offline: {detail}"),
            Self::StreamError(detail) => write!(f, "opaque byte stream error: {detail}"),
            Self::WatchLagged { skipped } => {
                write!(f, "sync watcher lagged behind by {skipped} event(s)")
            }
            Self::BackendUnavailable(detail) => write!(f, "storage backend unavailable: {detail}"),
            Self::Io(detail) => write!(f, "storage I/O error: {detail}"),
        }
    }
}

impl std::error::Error for StorageError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_predicates_and_display_cover_all_variants() {
        let conflict = StorageError::Conflict {
            workspace_id: "ws_1".to_owned(),
            blob_id: "blob_1".to_owned(),
            expected: Some("v1".to_owned()),
            actual: Some("v2".to_owned()),
        };
        assert!(conflict.is_conflict());
        assert!(!conflict.is_not_found());
        assert!(!conflict.is_workspace_not_mounted());
        assert!(!conflict.is_retryable());
        assert!(conflict.to_string().contains("ws_1/blob_1"));

        let not_found = StorageError::NotFound {
            workspace_id: "ws_1".to_owned(),
            blob_id: "blob_missing".to_owned(),
        };
        assert!(not_found.is_not_found());
        assert!(!not_found.is_conflict());
        assert!(!not_found.is_retryable());
        assert!(not_found.to_string().contains("ws_1/blob_missing"));

        let unmounted = StorageError::WorkspaceNotMounted("ws_unmounted".to_owned());
        assert!(unmounted.is_workspace_not_mounted());
        assert!(!unmounted.is_retryable());
        assert!(unmounted.to_string().contains("ws_unmounted"));

        for retryable in [
            StorageError::Offline("disconnected".to_owned()),
            StorageError::BackendUnavailable("503".to_owned()),
            StorageError::Io("broken pipe".to_owned()),
            StorageError::WatchLagged { skipped: 4 },
        ] {
            assert!(retryable.is_retryable());
            assert_ne!(retryable.to_string(), "");
        }

        for terminal in [
            StorageError::InvalidWorkspaceId("../ws".to_owned()),
            StorageError::InvalidBlobId("../bad".to_owned()),
            StorageError::InvalidBlobAddress("no-slash".to_owned()),
            StorageError::InvalidVersionToken(String::new()),
            StorageError::StreamError("truncated".to_owned()),
        ] {
            assert!(!terminal.is_retryable());
            assert_ne!(terminal.to_string(), "");
        }
    }
}
