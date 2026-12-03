//! Core blind storage backend contract, opaque blob identifiers, and metadata.
//!
//! Async `StorageBackend` trait methods (`get_blob`, `put_blob_atomic`,
//! `delete_blob`, `list_blobs`, `watch_sync_state`) and the Nextcloud driver
//! are expanded in Phase 1 Stories #25 and #26.

use core::fmt;

use crate::StorageError;

/// Maximum permitted length for an opaque blob identifier.
pub const MAX_BLOB_ID_LEN: usize = 128;

/// Validated opaque identifier for an encrypted blob stored on an untrusted backend.
///
/// Only ASCII alphanumeric characters, `-`, and `_` are permitted so that blob IDs
/// cannot encode path traversal sequences, directory hierarchies, or plaintext filenames.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobId(String);

impl BlobId {
    /// Creates a new validated opaque [`BlobId`].
    pub fn new(raw: impl Into<String>) -> Result<Self, StorageError> {
        let value = raw.into();
        if value.is_empty() || value.len() > MAX_BLOB_ID_LEN {
            return Err(StorageError::InvalidBlobId(value));
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(StorageError::InvalidBlobId(value));
        }
        Ok(Self(value))
    }

    /// Returns the opaque identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Optimistic concurrency version token returned by storage backends.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VersionToken(pub String);

impl VersionToken {
    /// Returns the underlying version token string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VersionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Blind metadata stored alongside an opaque encrypted blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobMetadata {
    /// Opaque blob identifier.
    pub id: BlobId,
    /// Ciphertext byte length.
    pub size_bytes: u64,
    /// Backend-issued optimistic concurrency version token.
    pub version: VersionToken,
}

/// Synchronous placeholder trait for opaque encrypted blob storage.
///
/// Story #25 evolves this contract into the full async `StorageBackend` trait
/// with `watch_sync_state` streaming support.
pub trait StorageBackend {
    /// Reads an opaque encrypted blob and its metadata.
    fn get_blob(&self, id: &BlobId) -> Result<(Vec<u8>, BlobMetadata), StorageError>;

    /// Atomically creates or replaces an opaque encrypted blob.
    fn put_blob_atomic(
        &mut self,
        id: BlobId,
        ciphertext: Vec<u8>,
        expected_version: Option<&VersionToken>,
    ) -> Result<BlobMetadata, StorageError>;

    /// Deletes an opaque blob by identifier.
    fn delete_blob(&mut self, id: &BlobId) -> Result<(), StorageError>;

    /// Lists metadata for all stored opaque blobs.
    fn list_blobs(&self) -> Result<Vec<BlobMetadata>, StorageError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_id_accepts_opaque_tokens() {
        let id = BlobId::new("blob_9f86d081-884c-7d65").unwrap();
        assert_eq!(id.as_str(), "blob_9f86d081-884c-7d65");
    }

    #[test]
    fn blob_id_rejects_path_traversal_and_plaintext_extensions() {
        for invalid in [
            "",
            "../secret",
            "dir/file",
            "file\\name",
            "report.docx",
            "has space",
        ] {
            assert!(
                matches!(BlobId::new(invalid), Err(StorageError::InvalidBlobId(_))),
                "expected `{invalid}` to be rejected"
            );
        }
    }
}
