//! Core blind storage backend contract, opaque identifiers, concurrency tokens, and metadata.
//!
//! [`StorageBackend`] abstracts blob read, atomic write, delete, listing, and
//! continuous sync-state observation strictly over opaque [`BlobId`]s and raw
//! `application/octet-stream` [`BlobStream`]s (HLR §2, §4, §6; Issue #25).

use core::fmt;
use core::str::FromStr;
use std::sync::Arc;

use crate::{BLOB_CONTENT_TYPE, BlobStream, BoxFuture, StorageError, SyncEventStream};

/// Maximum permitted byte length for an opaque blob identifier.
pub const MAX_BLOB_ID_LEN: usize = 128;

/// Maximum permitted byte length for an optimistic concurrency version token.
pub const MAX_VERSION_TOKEN_LEN: usize = 256;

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

    /// Consumes the [`BlobId`] and returns the underlying validated string.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for BlobId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for BlobId {
    type Err = StorageError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for BlobId {
    type Error = StorageError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for BlobId {
    type Error = StorageError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Optimistic concurrency version token issued by a storage backend (e.g., `ETag`,
/// generation ID, or monotonic revision).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionToken(String);

impl VersionToken {
    /// Creates a validated [`VersionToken`].
    ///
    /// Rejects empty tokens, tokens exceeding [`MAX_VERSION_TOKEN_LEN`], and tokens
    /// containing ASCII control characters or whitespace.
    pub fn new(raw: impl Into<String>) -> Result<Self, StorageError> {
        let value = raw.into();
        if value.is_empty()
            || value.len() > MAX_VERSION_TOKEN_LEN
            || !value.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(StorageError::InvalidVersionToken(value));
        }
        Ok(Self(value))
    }

    /// Creates a deterministic revision-based version token (e.g. `v1`, `v2`).
    #[must_use]
    pub fn from_revision(revision: u64) -> Self {
        Self(format!("v{revision}"))
    }

    /// Returns the underlying version token string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the [`VersionToken`] and returns the underlying string.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for VersionToken {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for VersionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for VersionToken {
    type Err = StorageError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for VersionToken {
    type Error = StorageError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for VersionToken {
    type Error = StorageError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Optimistic concurrency precondition for [`StorageBackend::put_blob_atomic`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum WriteCondition {
    /// Unconditionally create or replace the opaque blob.
    #[default]
    Any,
    /// Succeed only if no blob currently exists under this [`BlobId`] (`If-None-Match: *`).
    IfNotExists,
    /// Succeed only if the currently stored version matches this token (`If-Match`).
    IfMatch(VersionToken),
}

impl WriteCondition {
    /// Creates an unconditional write precondition.
    #[must_use]
    pub const fn any() -> Self {
        Self::Any
    }

    /// Creates a create-only precondition that fails with [`StorageError::Conflict`]
    /// if the blob already exists.
    #[must_use]
    pub const fn if_not_exists() -> Self {
        Self::IfNotExists
    }

    /// Creates a compare-and-swap precondition matching an exact [`VersionToken`].
    #[must_use]
    pub const fn if_match(version: VersionToken) -> Self {
        Self::IfMatch(version)
    }
}

impl From<Option<VersionToken>> for WriteCondition {
    fn from(expected_version: Option<VersionToken>) -> Self {
        match expected_version {
            Some(version) => Self::IfMatch(version),
            None => Self::Any,
        }
    }
}

impl From<Option<&VersionToken>> for WriteCondition {
    fn from(expected_version: Option<&VersionToken>) -> Self {
        match expected_version {
            Some(version) => Self::IfMatch(version.clone()),
            None => Self::Any,
        }
    }
}

/// Blind metadata stored alongside an opaque encrypted blob.
///
/// Strictly excludes plaintext filenames, titles, user identities, and document
/// MIME types. Every blob is treated uniformly as `application/octet-stream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobMetadata {
    /// Opaque blob identifier.
    pub id: BlobId,
    /// Ciphertext byte length.
    pub size_bytes: u64,
    /// Backend-issued optimistic concurrency version token.
    pub version: VersionToken,
    /// Last backend modification timestamp in milliseconds since the Unix epoch.
    pub updated_at_ms: u64,
}

impl BlobMetadata {
    /// Returns the enforced blind content type (`application/octet-stream`).
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        BLOB_CONTENT_TYPE
    }
}

/// Opaque encrypted blob payload and blind metadata returned by [`StorageBackend::get_blob`].
#[derive(Debug)]
pub struct BlobObject {
    /// Blind metadata for the fetched opaque blob.
    pub metadata: BlobMetadata,
    /// Asynchronous stream of raw ciphertext bytes (`application/octet-stream`).
    pub stream: BlobStream,
}

impl BlobObject {
    /// Creates a new [`BlobObject`] from blind metadata and a ciphertext stream.
    #[must_use]
    pub const fn new(metadata: BlobMetadata, stream: BlobStream) -> Self {
        Self { metadata, stream }
    }

    /// Returns the enforced MIME content type (`application/octet-stream`).
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        BLOB_CONTENT_TYPE
    }

    /// Splits this object into its ciphertext [`BlobStream`] and [`BlobMetadata`].
    #[must_use]
    pub fn into_parts(self) -> (BlobStream, BlobMetadata) {
        (self.stream, self.metadata)
    }

    /// Consumes the stream into a contiguous ciphertext buffer alongside its metadata.
    pub async fn into_bytes(self) -> Result<(Vec<u8>, BlobMetadata), StorageError> {
        let bytes = self.stream.collect_all().await?;
        Ok((bytes, self.metadata))
    }

    /// Consumes the stream into a contiguous ciphertext buffer alongside its metadata,
    /// aborting immediately with [`StorageError::StreamError`] if the payload exceeds
    /// `max_bytes` bytes.
    pub async fn into_bytes_bounded(
        self,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, BlobMetadata), StorageError> {
        let bytes = self.stream.collect_bounded(max_bytes).await?;
        Ok((bytes, self.metadata))
    }
}

/// Asynchronous blind storage backend trait for opaque encrypted blobs.
///
/// Implementations (such as the Nextcloud sync folder driver, S3/`OneDrive`/Google Drive
/// adapters, and [`crate::InMemoryBlobStore`]) act strictly as untrusted binary
/// repositories with zero knowledge of filenames, metadata, or plaintext contents.
///
/// All methods take `&self` and return `Send` boxed futures so backends are
/// dyn-compatible (`Arc<dyn StorageBackend>`) and safe to share concurrently
/// across read, write, and sync-watcher tasks.
pub trait StorageBackend: Send + Sync {
    /// Retrieves an opaque encrypted blob as a streaming [`BlobObject`].
    fn get_blob<'a>(&'a self, id: &'a BlobId) -> BoxFuture<'a, Result<BlobObject, StorageError>>;

    /// Atomically creates or replaces an opaque encrypted blob from an
    /// `application/octet-stream` byte stream.
    ///
    /// Implementations MUST guarantee atomicity: if `stream` fails mid-transfer
    /// or `condition` fails optimistic concurrency verification, no partial or
    /// corrupted ciphertext may become visible at `id`.
    fn put_blob_atomic<'a>(
        &'a self,
        id: &'a BlobId,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>>;

    /// Deletes an opaque blob by identifier, optionally guarded by an expected [`VersionToken`].
    ///
    /// - When `expected_version` is `None`, deletes unconditionally (or returns
    ///   [`StorageError::NotFound`] if absent).
    /// - When `expected_version` is `Some(token)`, returns [`StorageError::Conflict`]
    ///   if the stored version differs from `token`, or [`StorageError::NotFound`] if absent.
    fn delete_blob<'a>(
        &'a self,
        id: &'a BlobId,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>>;

    /// Lists blind metadata for all stored opaque blobs in deterministic [`BlobId`] order.
    fn list_blobs(&self) -> BoxFuture<'_, Result<Vec<BlobMetadata>, StorageError>>;

    /// Opens an asynchronous stream of normalized [`crate::SyncEvent`] notifications
    /// observing backend and per-blob synchronization state transitions.
    fn watch_sync_state(&self) -> BoxFuture<'_, Result<SyncEventStream, StorageError>>;
}

impl<B: StorageBackend + ?Sized> StorageBackend for Arc<B> {
    fn get_blob<'a>(&'a self, id: &'a BlobId) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        (**self).get_blob(id)
    }

    fn put_blob_atomic<'a>(
        &'a self,
        id: &'a BlobId,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        (**self).put_blob_atomic(id, stream, condition)
    }

    fn delete_blob<'a>(
        &'a self,
        id: &'a BlobId,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        (**self).delete_blob(id, expected_version)
    }

    fn list_blobs(&self) -> BoxFuture<'_, Result<Vec<BlobMetadata>, StorageError>> {
        (**self).list_blobs()
    }

    fn watch_sync_state(&self) -> BoxFuture<'_, Result<SyncEventStream, StorageError>> {
        (**self).watch_sync_state()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_id_accepts_opaque_tokens_and_conversions() {
        let id = BlobId::new("blob_9f86d081-884c-7d65").unwrap();
        assert_eq!(id.as_str(), "blob_9f86d081-884c-7d65");
        assert_eq!(id.as_ref(), "blob_9f86d081-884c-7d65");
        assert_eq!(id.to_string(), "blob_9f86d081-884c-7d65");

        let parsed: BlobId = "opaque_A0-z9".parse().unwrap();
        let from_str = BlobId::try_from("opaque_A0-z9").unwrap();
        let from_string = BlobId::try_from("opaque_A0-z9".to_owned()).unwrap();
        assert_eq!(parsed, from_str);
        assert_eq!(parsed, from_string);
        assert_eq!(parsed.into_inner(), "opaque_A0-z9");

        let max_len = "a".repeat(MAX_BLOB_ID_LEN);
        assert!(BlobId::new(max_len).is_ok());
    }

    #[test]
    fn blob_id_rejects_path_traversal_extensions_and_oversized_inputs() {
        let oversized = "a".repeat(MAX_BLOB_ID_LEN + 1);
        for invalid in [
            "",
            "../secret",
            "dir/file",
            "file\\name",
            "report.docx",
            "has space",
            "null\0byte",
            "unicode_é",
            oversized.as_str(),
        ] {
            assert!(
                matches!(BlobId::new(invalid), Err(StorageError::InvalidBlobId(_))),
                "expected `{invalid}` to be rejected"
            );
        }
    }

    #[test]
    fn version_token_validates_non_empty_ascii_graphic() {
        let tok = VersionToken::new("etag-abc123").unwrap();
        assert_eq!(tok.as_str(), "etag-abc123");
        assert_eq!(tok.to_string(), "etag-abc123");
        assert_eq!("etag-abc123".parse::<VersionToken>().unwrap(), tok);
        assert_eq!(VersionToken::from_revision(42).as_str(), "v42");

        let oversized = "x".repeat(MAX_VERSION_TOKEN_LEN + 1);
        for invalid in [
            "",
            "has space",
            "line\nbreak",
            "tab\tchar",
            oversized.as_str(),
        ] {
            assert!(
                matches!(
                    VersionToken::new(invalid),
                    Err(StorageError::InvalidVersionToken(_))
                ),
                "expected `{invalid:?}` to be rejected"
            );
        }
    }

    #[test]
    fn write_condition_conversions_map_cleanly() {
        let v1 = VersionToken::from_revision(1);
        assert_eq!(WriteCondition::default(), WriteCondition::Any);
        assert_eq!(
            WriteCondition::from(None::<VersionToken>),
            WriteCondition::Any
        );
        assert_eq!(
            WriteCondition::from(Some(v1.clone())),
            WriteCondition::IfMatch(v1.clone())
        );
        assert_eq!(WriteCondition::from(Some(&v1)), WriteCondition::IfMatch(v1));
    }
}
