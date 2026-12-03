//! Core blind storage backend contract, opaque workspace & blob identifiers,
//! scoped blob addresses, concurrency tokens, and metadata.
//!
//! [`StorageBackend`] abstracts blob read, atomic write, delete, listing,
//! workspace mount/unmount, and continuous sync-state observation strictly over
//! opaque [`WorkspaceId`]s, [`BlobAddress`]es (`<workspace-id>/<blob-id>`), and
//! raw `application/octet-stream` [`BlobStream`]s (HLR §2, §4, §6; Issues #25, #62).

use core::fmt;
use core::str::FromStr;
use std::sync::Arc;

use uuid::Uuid;

use crate::{BLOB_CONTENT_TYPE, BlobStream, BoxFuture, StorageError, SyncEventStream};

/// Mandatory prefix used when generating random opaque [`WorkspaceId`]s.
pub const OPAQUE_WORKSPACE_PREFIX: &str = "ws_";

/// Maximum permitted byte length for an opaque workspace identifier.
pub const MAX_WORKSPACE_ID_LEN: usize = 128;

/// Maximum permitted byte length for an opaque blob identifier.
pub const MAX_BLOB_ID_LEN: usize = 128;

/// Maximum permitted byte length for an optimistic concurrency version token.
pub const MAX_VERSION_TOKEN_LEN: usize = 256;

fn is_valid_opaque_token(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Validated opaque identifier for a workspace storage partition.
///
/// Only ASCII alphanumeric characters, `-`, and `_` are permitted so workspace IDs
/// cannot encode path traversal sequences, nested hierarchies, or plaintext workspace
/// names/extensions. Maps 1-to-1 to:
/// - Nextcloud shared workspace folder: `/Veil/<workspace-id>/<blob-id>`
/// - S3 bucket prefix: `<workspace-id>/<blob-id>`
/// - `OneDrive` library / Google Shared Drive partition: `(<workspace-id>, <blob-id>)`
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceId(String);

impl WorkspaceId {
    /// Creates a new validated opaque [`WorkspaceId`].
    pub fn new(raw: impl Into<String>) -> Result<Self, StorageError> {
        let value = raw.into();
        if !is_valid_opaque_token(&value, MAX_WORKSPACE_ID_LEN) {
            return Err(StorageError::InvalidWorkspaceId(value));
        }
        Ok(Self(value))
    }

    /// Generates a fresh CSPRNG `UUIDv4`-backed opaque [`WorkspaceId`] (`ws_<uuid-v4>`)
    /// leaking zero plaintext workspace name.
    #[must_use]
    pub fn random() -> Self {
        Self(format!("{OPAQUE_WORKSPACE_PREFIX}{}", Uuid::new_v4()))
    }

    /// Returns the opaque workspace identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the [`WorkspaceId`] and returns the underlying validated string.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl AsRef<str> for WorkspaceId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for WorkspaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for WorkspaceId {
    type Err = StorageError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for WorkspaceId {
    type Error = StorageError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for WorkspaceId {
    type Error = StorageError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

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
        if !is_valid_opaque_token(&value, MAX_BLOB_ID_LEN) {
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

/// Workspace-partitioned opaque storage address mapping to `<workspace-id>/<blob-id>`.
///
/// Enforces at the type level that every blob operation is bound to an explicit
/// [`WorkspaceId`] partition, mapping 1-to-1 across blind storage providers:
/// - Nextcloud shared folder: `/Veil/<workspace-id>/<blob-id>`
/// - S3 object key: `<workspace-id>/<blob-id>` (or `<prefix>/<workspace-id>/<blob-id>`)
/// - `OneDrive` document library / Google Shared Drive: `(<workspace-id>, <blob-id>)`
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobAddress {
    /// Opaque workspace partition owning this blob.
    pub workspace_id: WorkspaceId,
    /// Opaque blob identifier within `workspace_id`.
    pub blob_id: BlobId,
}

impl BlobAddress {
    /// Creates a new workspace-partitioned [`BlobAddress`].
    #[must_use]
    pub const fn new(workspace_id: WorkspaceId, blob_id: BlobId) -> Self {
        Self {
            workspace_id,
            blob_id,
        }
    }

    /// Parses a canonical `<workspace-id>/<blob-id>` address string, rejecting
    /// leading/trailing slashes, nested segments, and invalid opaque identifiers.
    pub fn parse(raw: &str) -> Result<Self, StorageError> {
        let mut parts = raw.split('/');
        let Some(ws_raw) = parts.next() else {
            return Err(StorageError::InvalidBlobAddress(raw.to_owned()));
        };
        let Some(blob_raw) = parts.next() else {
            return Err(StorageError::InvalidBlobAddress(raw.to_owned()));
        };
        if parts.next().is_some() {
            return Err(StorageError::InvalidBlobAddress(raw.to_owned()));
        }
        let workspace_id = WorkspaceId::new(ws_raw)
            .map_err(|_| StorageError::InvalidBlobAddress(raw.to_owned()))?;
        let blob_id =
            BlobId::new(blob_raw).map_err(|_| StorageError::InvalidBlobAddress(raw.to_owned()))?;
        Ok(Self {
            workspace_id,
            blob_id,
        })
    }

    /// Returns the canonical provider-neutral relative path `<workspace-id>/<blob-id>`.
    #[must_use]
    pub fn relative_path(&self) -> String {
        format!("{}/{}", self.workspace_id, self.blob_id)
    }

    /// Maps this address 1-to-1 onto a Nextcloud shared folder path (e.g.
    /// `/Veil/<workspace-id>/<blob-id>`).
    #[must_use]
    pub fn nextcloud_path(&self, veil_root: &str) -> String {
        let trimmed = veil_root.trim_matches('/');
        if trimmed.is_empty() {
            format!("/{}/{}", self.workspace_id, self.blob_id)
        } else {
            format!("/{trimmed}/{}/{}", self.workspace_id, self.blob_id)
        }
    }

    /// Maps this address 1-to-1 onto an S3 object key (`<workspace-id>/<blob-id>` or
    /// `<prefix>/<workspace-id>/<blob-id>`).
    #[must_use]
    pub fn s3_key(&self, optional_prefix: Option<&str>) -> String {
        match optional_prefix
            .map(|p| p.trim_matches('/'))
            .filter(|p| !p.is_empty())
        {
            Some(prefix) => format!("{prefix}/{}/{}", self.workspace_id, self.blob_id),
            None => self.relative_path(),
        }
    }

    /// Returns the `(container_id, item_id)` tuple mapping 1-to-1 onto `OneDrive`
    /// document libraries and Google Shared Drives.
    #[must_use]
    pub const fn drive_item_parts(&self) -> (&WorkspaceId, &BlobId) {
        (&self.workspace_id, &self.blob_id)
    }
}

impl fmt::Display for BlobAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.workspace_id, self.blob_id)
    }
}

impl FromStr for BlobAddress {
    type Err = StorageError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for BlobAddress {
    type Error = StorageError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for BlobAddress {
    type Error = StorageError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Optimistic concurrency version token issued by a storage backend (e.g., `ETag`,
/// generation ID, filesystem metadata fingerprint, or monotonic revision).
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
    /// Succeed only if no blob currently exists at this [`BlobAddress`] (`If-None-Match: *`).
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

/// Local materialization posture of a blob on Virtual Files (VFS) capable backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlobHydrationState {
    /// Ciphertext bytes are materialized locally (or backend does not use VFS placeholders).
    #[default]
    Hydrated,
    /// Entry is a dehydrated VFS placeholder; metadata is available without downloading
    /// ciphertext bytes until an explicit [`StorageBackend::get_blob`] call.
    DehydratedPlaceholder,
}

impl BlobHydrationState {
    /// Returns `true` if this blob is currently a dehydrated VFS placeholder.
    #[must_use]
    pub const fn is_dehydrated(self) -> bool {
        matches!(self, Self::DehydratedPlaceholder)
    }
}

/// Blind metadata stored alongside an opaque encrypted blob.
///
/// Strictly excludes plaintext filenames, titles, user identities, and document
/// MIME types. Every blob is treated uniformly as `application/octet-stream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobMetadata {
    /// Opaque workspace partition owning this blob.
    pub workspace_id: WorkspaceId,
    /// Opaque blob identifier within `workspace_id`.
    pub id: BlobId,
    /// Ciphertext byte length.
    pub size_bytes: u64,
    /// Backend-issued optimistic concurrency version token.
    pub version: VersionToken,
    /// Last backend modification timestamp in milliseconds since the Unix epoch.
    pub updated_at_ms: u64,
    /// Local VFS hydration posture (`Hydrated` or `DehydratedPlaceholder`).
    pub hydration: BlobHydrationState,
}

impl BlobMetadata {
    /// Returns the enforced blind content type (`application/octet-stream`).
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        BLOB_CONTENT_TYPE
    }

    /// Returns the scoped [`BlobAddress`] (`<workspace-id>/<blob-id>`) for this blob.
    #[must_use]
    pub fn address(&self) -> BlobAddress {
        BlobAddress::new(self.workspace_id.clone(), self.id.clone())
    }

    /// Returns `true` if this blob is currently a dehydrated VFS placeholder.
    #[must_use]
    pub const fn is_dehydrated(&self) -> bool {
        self.hydration.is_dehydrated()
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

/// Asynchronous workspace-partitioned blind storage backend trait for opaque encrypted blobs.
///
/// Implementations (such as [`crate::NextcloudSyncBackend`], S3/`OneDrive`/Google Drive
/// adapters, and [`crate::InMemoryBlobStore`]) act strictly as untrusted binary
/// repositories with zero knowledge of filenames, metadata, or plaintext contents.
///
/// Every CRUD and sync-observation method is scoped to a mounted [`WorkspaceId`] so
/// clients only synchronize the workspaces they are authorized to access rather than
/// the entire organization's portfolio (HLR §2, §4, §6; Issues #25, #62).
///
/// All methods take `&self` and return `Send` boxed futures so backends are
/// dyn-compatible (`Arc<dyn StorageBackend>`) and safe to share concurrently
/// across read, write, and sync-watcher tasks.
pub trait StorageBackend: Send + Sync {
    /// Mounts `workspace_id` on this client backend so it can be read, written, listed,
    /// and observed for sync transitions. Mounting an already-mounted workspace is idempotent.
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>>;

    /// Unmounts `workspace_id` from this client backend, stopping sync observation for
    /// that workspace without deleting persisted remote/local blobs. Unmounting an
    /// already-unmounted workspace is idempotent.
    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>>;

    /// Returns all workspaces currently mounted on this client backend in deterministic
    /// ascending [`WorkspaceId`] order.
    fn mounted_workspaces(&self) -> BoxFuture<'_, Result<Vec<WorkspaceId>, StorageError>>;

    /// Returns `true` if `workspace_id` is currently mounted on this client backend.
    fn is_workspace_mounted<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<bool, StorageError>>;

    /// Retrieves an opaque encrypted blob as a streaming [`BlobObject`].
    ///
    /// Returns [`StorageError::WorkspaceNotMounted`] if `address.workspace_id` is not mounted.
    /// On VFS-capable drivers, this is the ONLY operation permitted to open and hydrate a
    /// dehydrated placeholder blob.
    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>>;

    /// Atomically creates or replaces an opaque encrypted blob from an
    /// `application/octet-stream` byte stream.
    ///
    /// Implementations MUST guarantee atomicity: if `stream` fails mid-transfer
    /// or `condition` fails optimistic concurrency verification, no partial or
    /// corrupted ciphertext may become visible at `address`.
    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>>;

    /// Deletes an opaque blob by address, optionally guarded by an expected [`VersionToken`].
    ///
    /// - When `expected_version` is `None`, deletes unconditionally (or returns
    ///   [`StorageError::NotFound`] if absent).
    /// - When `expected_version` is `Some(token)`, returns [`StorageError::Conflict`]
    ///   if the stored version differs from `token`, or [`StorageError::NotFound`] if absent.
    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>>;

    /// Lists blind metadata for all stored opaque blobs within `workspace_id` in
    /// deterministic ascending [`BlobId`] order without hydrating VFS placeholders.
    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>>;

    /// Opens an asynchronous stream of normalized [`crate::SyncEvent`] notifications
    /// scoped strictly to `workspace_id`.
    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>>;
}

impl<B: StorageBackend + ?Sized> StorageBackend for Arc<B> {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        (**self).mount_workspace(workspace_id)
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        (**self).unmount_workspace(workspace_id)
    }

    fn mounted_workspaces(&self) -> BoxFuture<'_, Result<Vec<WorkspaceId>, StorageError>> {
        (**self).mounted_workspaces()
    }

    fn is_workspace_mounted<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        (**self).is_workspace_mounted(workspace_id)
    }

    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        (**self).get_blob(address)
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        (**self).put_blob_atomic(address, stream, condition)
    }

    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        (**self).delete_blob(address, expected_version)
    }

    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        (**self).list_blobs(workspace_id)
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        (**self).watch_sync_state(workspace_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_id_and_blob_address_map_across_providers_and_reject_unsafe_inputs() {
        let ws_rand = WorkspaceId::random();
        assert!(ws_rand.as_str().starts_with(OPAQUE_WORKSPACE_PREFIX));
        assert_eq!(WorkspaceId::new(ws_rand.as_str()).unwrap(), ws_rand);
        assert_eq!(ws_rand.as_str().parse::<WorkspaceId>().unwrap(), ws_rand);

        let ws = WorkspaceId::new("ws_0194f1e0-884c-7d65").unwrap();
        let blob = BlobId::new("blob_9f86d081-884c-7d65").unwrap();
        let addr = BlobAddress::new(ws.clone(), blob.clone());

        assert_eq!(
            addr.relative_path(),
            "ws_0194f1e0-884c-7d65/blob_9f86d081-884c-7d65"
        );
        assert_eq!(addr.to_string(), addr.relative_path());
        assert_eq!(BlobAddress::parse(&addr.relative_path()).unwrap(), addr);
        assert_eq!(addr.relative_path().parse::<BlobAddress>().unwrap(), addr);

        // 1-to-1 provider mappings: Nextcloud, S3, OneDrive/Google Shared Drives.
        assert_eq!(
            addr.nextcloud_path("/Veil"),
            "/Veil/ws_0194f1e0-884c-7d65/blob_9f86d081-884c-7d65"
        );
        assert_eq!(
            addr.nextcloud_path("Veil/"),
            "/Veil/ws_0194f1e0-884c-7d65/blob_9f86d081-884c-7d65"
        );
        assert_eq!(
            addr.s3_key(None),
            "ws_0194f1e0-884c-7d65/blob_9f86d081-884c-7d65"
        );
        assert_eq!(
            addr.s3_key(Some("org-vault/")),
            "org-vault/ws_0194f1e0-884c-7d65/blob_9f86d081-884c-7d65"
        );
        assert_eq!(addr.drive_item_parts(), (&ws, &blob));

        let oversized_ws = "w".repeat(MAX_WORKSPACE_ID_LEN + 1);
        for bad_ws in [
            "",
            "../ws",
            "ws/nested",
            "ws\\nested",
            "finance.corp",
            "has space",
            oversized_ws.as_str(),
        ] {
            assert!(
                matches!(
                    WorkspaceId::new(bad_ws),
                    Err(StorageError::InvalidWorkspaceId(_))
                ),
                "expected `{bad_ws}` to be rejected"
            );
        }

        for bad_addr in [
            "",
            "only_one_segment",
            "/ws_1/blob_1",
            "ws_1/blob_1/",
            "ws_1/nested/blob_1",
            "../ws_1/blob_1",
            "ws_1/report.docx",
        ] {
            assert!(
                matches!(
                    BlobAddress::parse(bad_addr),
                    Err(StorageError::InvalidBlobAddress(_))
                ),
                "expected `{bad_addr}` to be rejected"
            );
        }
    }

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
