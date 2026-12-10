//! Workspace-partitioned Microsoft `OneDrive` blind storage backend driver over the
//! Microsoft Graph API (HLR §2, §4; Story #29).
//!
//! # Zero-Knowledge Blind Storage Boundary
//! This driver operates exclusively on opaque [`WorkspaceId`]s, scoped
//! [`BlobAddress`]es (`<workspace-id>/<blob-id>`), and raw ciphertext byte streams
//! (`application/octet-stream`). It has zero dependency on `veil-crypto`, enforces
//! `#![forbid(unsafe_code)]`, and NEVER transmits plaintext filenames, document titles,
//! descriptions, or searchable properties to Microsoft Graph.
//!
//! # Storage Layout
//! Each mounted [`WorkspaceId`] maps 1-to-1 to a folder partition under the configured
//! `OneDrive` root path (defaulting to `/Veil/<workspace-id>/<blob-id>`):
//! - Simple upload (`<= simple_upload_limit_bytes`, default 4 MiB):
//!   `PUT <drive-root>:/Veil/<workspace-id>/<blob-id>:/content`
//! - Large upload session (`> simple_upload_limit_bytes`):
//!   Spills ciphertext to an owner-only auto-cleaned temporary staging file so RAM usage
//!   stays bounded to `max(simple_upload_limit_bytes, upload_chunk_size)`, creates a Graph
//!   upload session via `POST <drive-root>:/Veil/<workspace-id>/<blob-id>:/createUploadSession`,
//!   and uploads `320 KiB`-aligned fragments via `PUT` with `Content-Range` to the
//!   pre-authenticated `uploadUrl`.
//! - Optimistic concurrency note: for multi-chunk Graph upload sessions with
//!   [`WriteCondition::IfMatch`], Microsoft Graph's path-addressed `createUploadSession`
//!   and pre-authenticated `uploadUrl` staging endpoints do not universally enforce
//!   `If-Match` across concurrent writers during fragment upload. This driver performs a
//!   fail-fast preflight `ETag` verification before opening the session and forwards
//!   `If-Match` on session creation and final fragment commit; callers requiring strictly
//!   atomic CAS for arbitrarily large blobs should write to a fresh rotated [`BlobId`]
//!   using [`WriteCondition::IfNotExists`] (`@microsoft.graph.conflictBehavior: "fail"`).
//! - Delta sync observation:
//!   `GET <drive-root>:/Veil/<workspace-id>:/delta` using opaque `@odata.deltaLink` cursors.
//!
//! # OAuth Token & Transport Hygiene
//! - OAuth 2.0 bearer tokens are acquired and refreshed solely through the async
//!   [`BearerTokenProvider`] (aliased as [`TokenProvider`]) trait, held transiently in
//!   zeroizing [`BearerToken`] buffers, marked `sensitive` on outbound `HeaderValue`s,
//!   redacted in all [`core::fmt::Debug`] output and `tracing` spans, and never persisted
//!   to disk by `veil-storage`.
//! - HTTPS is strictly enforced by default (`allow_insecure_http = false`); automatic
//!   HTTP redirects are disabled (`Policy::none()`) to prevent cross-origin token
//!   forwarding, HTTPS-to-HTTP downgrades, and `307`/`308` body replay.
//! - All `reqwest::Error` messages are scrubbed via URL sanitization so pre-authenticated
//!   `?tempauth=...` / `@odata.deltaLink` query tokens and credentials never appear in
//!   errors or logs.

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, HeaderMap,
    HeaderValue, IF_MATCH, IF_NONE_MATCH, LOCATION, RETRY_AFTER,
};
use reqwest::{Client, Method, Response, StatusCode, Url};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, RwLock as AsyncRwLock};
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::http_bounds::{
    MAX_STORAGE_CONTROL_BODY_BYTES, MAX_STORAGE_LIST_ITEMS, MAX_STORAGE_LIST_PAGE_BYTES,
    MAX_STORAGE_LIST_PAGES, MAX_STORAGE_LIST_TOTAL_BYTES, read_json_bounded,
};
use crate::mock::DEFAULT_EVENT_CAPACITY;
use crate::nextcloud::DEFAULT_READ_CHUNK_SIZE;
use crate::sync::{WorkspaceEventBroker, wake_all};
use crate::{
    AsyncByteStream, BLOB_CONTENT_TYPE, BlobAddress, BlobHydrationState, BlobId, BlobMetadata,
    BlobObject, BlobStream, BoxFuture, ConflictDetail, StorageBackend, StorageError, SyncEvent,
    SyncEventStream, SyncState, VersionToken, WorkspaceId, WriteCondition,
};

/// Default Microsoft Graph v1.0 base URL (override for sovereign clouds or mock servers).
pub const ONEDRIVE_GRAPH_BASE_URL: &str = "https://graph.microsoft.com/v1.0";

/// Default `OneDrive` root folder path housing Veil workspace partitions (`/Veil`).
pub const ONEDRIVE_VEIL_ROOT_PATH: &str = "/Veil";

/// Microsoft Graph simple `PUT .../content` upload ceiling (4 MiB).
pub const ONEDRIVE_SIMPLE_UPLOAD_LIMIT_BYTES: usize = 4 * 1024 * 1024;

/// Microsoft Graph upload session fragment alignment quantum (320 KiB).
pub const ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT: usize = 320 * 1024;

/// Microsoft Graph maximum single upload session fragment size (60 MiB).
pub const ONEDRIVE_MAX_UPLOAD_CHUNK_BYTES: usize = 60 * 1024 * 1024;

/// Default upload session chunk size (3.2 MiB = `10 * 320 KiB`, aligned per Graph spec).
pub const DEFAULT_ONEDRIVE_UPLOAD_CHUNK_SIZE: usize = 10 * ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT;

/// Default Graph `/delta` polling interval for background sync watchers (5 seconds).
pub const DEFAULT_ONEDRIVE_DELTA_INTERVAL: Duration = Duration::from_secs(5);

/// Default maximum automatic retries for `429 Too Many Requests` / `503 Service Unavailable`.
pub const DEFAULT_ONEDRIVE_MAX_RATE_LIMIT_RETRIES: u32 = 3;

/// Default initial exponential backoff delay when `Retry-After` is absent (250 ms).
pub const DEFAULT_ONEDRIVE_INITIAL_BACKOFF: Duration = Duration::from_millis(250);

/// Default upper bound on retry / `Retry-After` backoff delays (30 seconds).
pub const DEFAULT_ONEDRIVE_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Default HTTP connect/read/metadata timeout for Microsoft Graph operations (60 seconds).
pub const DEFAULT_ONEDRIVE_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Upper bound on Graph `@odata.nextLink` pages followed in a single `/children` or `/delta` pass.
pub const MAX_GRAPH_PAGINATION_PAGES: usize = MAX_STORAGE_LIST_PAGES;

/// Opaque conflict marker recognized in `OneDrive` delta observations.
pub const ONEDRIVE_CONFLICT_MARKER: &str = "_conflict-";

/// Minimal blind `$select` projection requested from Microsoft Graph `DriveItem` endpoints.
const GRAPH_BLIND_ITEM_SELECT: &str =
    "id,name,size,eTag,cTag,lastModifiedDateTime,file,deleted,@microsoft.graph.downloadUrl";

/// Minimal blind `$select` projection for `/children` and `/delta` listings (no download URLs).
const GRAPH_BLIND_LIST_SELECT: &str = "id,name,size,eTag,cTag,lastModifiedDateTime,file,deleted";

/// Neutral static `User-Agent` header leaking zero OS/host/document identity.
const BLIND_USER_AGENT: &str = "veil-storage/0.1";

// ============================================================================
// OAuth Bearer Token Lifecycle
// ============================================================================

/// Zeroizing, non-loggable wrapper around an OAuth 2.0 bearer access token.
///
/// Intentionally omits `Display` and `Serialize` implementations and redacts
/// its contents in [`fmt::Debug`] so access tokens cannot leak into logs,
/// error messages, or serialized artifacts.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BearerToken {
    secret: String,
}

impl BearerToken {
    /// Creates a validated [`BearerToken`], rejecting empty values or characters
    /// outside printable non-whitespace ASCII (`0x21..=0x7E`) to prevent HTTP
    /// header injection.
    pub fn new(raw: impl Into<String>) -> Result<Self, StorageError> {
        let mut secret = Zeroizing::new(raw.into());
        if secret.is_empty() || !secret.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(StorageError::BackendUnavailable(
                "OAuth bearer token is empty or contains invalid HTTP header characters".to_owned(),
            ));
        }
        Ok(Self {
            secret: std::mem::take(&mut *secret),
        })
    }

    /// Exposes the raw token string strictly for constructing an outbound
    /// `Authorization: Bearer <token>` header.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.secret
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerToken(\"[REDACTED]\")")
    }
}

/// Asynchronous OAuth 2.0 bearer token provider for [`OneDriveStorageBackend`].
///
/// Implementations manage OAuth token acquisition and refresh (for example via
/// OS keychain-backed MSAL or interactive PKCE in higher layers) while keeping
/// `veil-storage` free of any plaintext token persistence.
///
/// When Microsoft Graph responds with `401 Unauthorized`, [`OneDriveStorageBackend`]
/// automatically invokes [`BearerTokenProvider::refresh_token`] once and retries
/// the request exactly once with the refreshed token.
pub trait BearerTokenProvider: Send + Sync {
    /// Returns the currently active OAuth 2.0 bearer token for Microsoft Graph.
    fn access_token(&self) -> BoxFuture<'_, Result<BearerToken, StorageError>>;

    /// Forces an OAuth 2.0 token refresh after a `401 Unauthorized` response.
    fn refresh_token(&self) -> BoxFuture<'_, Result<BearerToken, StorageError>>;
}

/// Convenience alias for [`BearerTokenProvider`].
pub use BearerTokenProvider as TokenProvider;

impl<T: BearerTokenProvider + ?Sized> BearerTokenProvider for Arc<T> {
    fn access_token(&self) -> BoxFuture<'_, Result<BearerToken, StorageError>> {
        (**self).access_token()
    }

    fn refresh_token(&self) -> BoxFuture<'_, Result<BearerToken, StorageError>> {
        (**self).refresh_token()
    }
}

/// In-memory static [`BearerTokenProvider`] holding a single redacted [`BearerToken`].
///
/// Intended for short-lived delegated sessions and testing. Refresh returns the
/// current token without persisting anything to disk.
#[derive(Clone)]
pub struct StaticBearerTokenProvider {
    token: BearerToken,
}

impl StaticBearerTokenProvider {
    /// Creates a new [`StaticBearerTokenProvider`] from a validated [`BearerToken`].
    #[must_use]
    pub const fn new(token: BearerToken) -> Self {
        Self { token }
    }
}

impl fmt::Debug for StaticBearerTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticBearerTokenProvider")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl BearerTokenProvider for StaticBearerTokenProvider {
    fn access_token(&self) -> BoxFuture<'_, Result<BearerToken, StorageError>> {
        let token = self.token.clone();
        Box::pin(async move { Ok(token) })
    }

    fn refresh_token(&self) -> BoxFuture<'_, Result<BearerToken, StorageError>> {
        let token = self.token.clone();
        Box::pin(async move { Ok(token) })
    }
}

// ============================================================================
// Configuration & Local OneDrive Sync Folder Detection
// ============================================================================

/// Target Microsoft Graph drive root for Veil blind blob storage.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum OneDriveDriveTarget {
    /// Signed-in user's default `OneDrive` (`/me/drive`).
    #[default]
    Me,
    /// Specific `OneDrive` or `SharePoint` document library (`/drives/{drive_id}`).
    DriveId(String),
    /// Default document library of a `SharePoint` site (`/sites/{site_id}/drive`).
    SiteDrive {
        /// Opaque `SharePoint` site identifier.
        site_id: String,
    },
    /// Application-scoped special folder (`/me/drive/special/approot`).
    AppRoot,
}

impl OneDriveDriveTarget {
    fn validate(&self) -> Result<(), StorageError> {
        match self {
            Self::Me | Self::AppRoot => Ok(()),
            Self::DriveId(id) => validate_graph_id("drive_id", id),
            Self::SiteDrive { site_id } => validate_graph_id("site_id", site_id),
        }
    }

    fn item_root_prefix(&self, base_url: &str) -> String {
        let base = base_url.trim_end_matches('/');
        match self {
            Self::Me => format!("{base}/me/drive/root"),
            Self::DriveId(id) => format!("{base}/drives/{id}/root"),
            Self::SiteDrive { site_id } => format!("{base}/sites/{site_id}/drive/root"),
            Self::AppRoot => format!("{base}/me/drive/special/approot"),
        }
    }
}

fn validate_graph_id(field: &str, value: &str) -> Result<(), StorageError> {
    if value.is_empty()
        || value.contains("..")
        || value
            .bytes()
            .any(|b| !b.is_ascii_graphic() || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
    {
        return Err(StorageError::BackendUnavailable(format!(
            "invalid OneDrive Graph `{field}` configuration"
        )));
    }
    Ok(())
}

fn sanitize_root_path(raw: &str) -> Result<String, StorageError> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    for segment in trimmed.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(StorageError::BackendUnavailable(format!(
                "invalid OneDrive root_path segment in `{raw}`"
            )));
        }
    }
    Ok(trimmed.to_owned())
}

/// Configuration for [`OneDriveStorageBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct OneDriveConfig {
    /// Microsoft Graph base URL (default: `https://graph.microsoft.com/v1.0`).
    ///
    /// Override for sovereign clouds (e.g. `https://graph.microsoft.us/v1.0`) or
    /// local mock Graph HTTP servers during integration testing.
    pub graph_base_url: String,
    /// Explicit opt-in permitting cleartext `http://` Graph, upload, and download URLs
    /// (default: `false`; MUST remain `false` in production so HTTPS is strictly enforced).
    pub allow_insecure_http: bool,
    /// Target `OneDrive` / `SharePoint` drive root.
    pub drive_target: OneDriveDriveTarget,
    /// Root folder path housing opaque workspace partitions (default: `"/Veil"`).
    ///
    /// Blobs are addressed strictly as `<root_path>/<workspace-id>/<blob-id>`.
    pub root_path: String,
    /// Maximum blob byte length uploaded via simple single-request `PUT .../content`
    /// before switching to a chunked Graph upload session (default: 4 MiB).
    pub simple_upload_limit_bytes: usize,
    /// Fragment byte size for chunked Graph upload sessions (default: 3.2 MiB).
    ///
    /// Must be a positive multiple of [`ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT`] (320 KiB)
    /// and at most [`ONEDRIVE_MAX_UPLOAD_CHUNK_BYTES`] (60 MiB) per Microsoft Graph spec.
    pub upload_chunk_size: usize,
    /// Maximum byte slice yielded per `next_chunk()` poll from [`StorageBackend::get_blob`]
    /// (default: 64 KiB).
    pub read_chunk_size: usize,
    /// Per-workspace bounded sync-event broadcast ring-buffer capacity.
    pub event_capacity: usize,
    /// Polling cadence for background `/delta` watchers.
    pub delta_poll_interval: Duration,
    /// When `true` (default), calling [`StorageBackend::watch_sync_state`] starts
    /// an asynchronous background `/delta` polling task for that mounted workspace.
    pub auto_poll_delta: bool,
    /// HTTP connect/read timeout applied to Microsoft Graph operations (and total timeout
    /// for bounded metadata/JSON calls; streaming downloads use idle read timeout).
    pub request_timeout: Duration,
    /// Maximum automatic retry attempts on `429 Too Many Requests` / `503 Service Unavailable`.
    pub max_rate_limit_retries: u32,
    /// Initial exponential backoff duration when `Retry-After` is absent.
    pub initial_backoff: Duration,
    /// Maximum capped backoff duration for `Retry-After` and exponential backoff.
    pub max_backoff: Duration,
    /// Optional local `OneDrive` sync folder root (explicitly configured or detected).
    pub local_sync_root: Option<PathBuf>,
}

impl Default for OneDriveConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl OneDriveConfig {
    /// Creates a default [`OneDriveConfig`] targeting `https://graph.microsoft.com/v1.0`
    /// under `/Veil/<workspace-id>/<blob-id>` with strict HTTPS enforcement.
    #[must_use]
    pub fn new() -> Self {
        Self {
            graph_base_url: ONEDRIVE_GRAPH_BASE_URL.to_owned(),
            allow_insecure_http: false,
            drive_target: OneDriveDriveTarget::Me,
            root_path: ONEDRIVE_VEIL_ROOT_PATH.to_owned(),
            simple_upload_limit_bytes: ONEDRIVE_SIMPLE_UPLOAD_LIMIT_BYTES,
            upload_chunk_size: DEFAULT_ONEDRIVE_UPLOAD_CHUNK_SIZE,
            read_chunk_size: DEFAULT_READ_CHUNK_SIZE,
            event_capacity: DEFAULT_EVENT_CAPACITY,
            delta_poll_interval: DEFAULT_ONEDRIVE_DELTA_INTERVAL,
            auto_poll_delta: true,
            request_timeout: DEFAULT_ONEDRIVE_REQUEST_TIMEOUT,
            max_rate_limit_retries: DEFAULT_ONEDRIVE_MAX_RATE_LIMIT_RETRIES,
            initial_backoff: DEFAULT_ONEDRIVE_INITIAL_BACKOFF,
            max_backoff: DEFAULT_ONEDRIVE_MAX_BACKOFF,
            local_sync_root: None,
        }
    }

    /// Overrides the Microsoft Graph base URL (e.g. sovereign clouds or local mock server).
    #[must_use]
    pub fn with_graph_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.graph_base_url = base_url.into();
        self
    }

    /// Explicitly opts in to cleartext `http://` URLs (strictly for local mock testing).
    #[must_use]
    pub const fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Configures the target Graph drive root (`Me`, `DriveId`, `SiteDrive`, or `AppRoot`).
    #[must_use]
    pub fn with_drive_target(mut self, target: OneDriveDriveTarget) -> Self {
        self.drive_target = target;
        self
    }

    /// Overrides the root folder path inside the drive (default: `"/Veil"`).
    #[must_use]
    pub fn with_root_path(mut self, root_path: impl Into<String>) -> Self {
        self.root_path = root_path.into();
        self
    }

    /// Configures the simple-upload byte ceiling before switching to Graph upload sessions.
    #[must_use]
    pub const fn with_simple_upload_limit(mut self, limit_bytes: usize) -> Self {
        self.simple_upload_limit_bytes = limit_bytes;
        self
    }

    /// Configures the chunk size for Graph upload sessions.
    ///
    /// Validated by [`Self::validate`] to be a positive multiple of
    /// [`ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT`] (320 KiB) and at most
    /// [`ONEDRIVE_MAX_UPLOAD_CHUNK_BYTES`] (60 MiB).
    #[must_use]
    pub const fn with_upload_chunk_size(mut self, chunk_size: usize) -> Self {
        self.upload_chunk_size = chunk_size;
        self
    }

    /// Configures the maximum chunk size yielded by [`StorageBackend::get_blob`] (clamped to `>= 1`).
    #[must_use]
    pub fn with_read_chunk_size(mut self, chunk_size: usize) -> Self {
        self.read_chunk_size = chunk_size.max(1);
        self
    }

    /// Configures the per-workspace sync-event broadcast ring-buffer capacity.
    #[must_use]
    pub fn with_event_capacity(mut self, capacity: usize) -> Self {
        self.event_capacity = capacity.max(1);
        self
    }

    /// Configures the `/delta` polling interval (clamped to `>= 5 ms`).
    #[must_use]
    pub fn with_delta_poll_interval(mut self, interval: Duration) -> Self {
        self.delta_poll_interval = interval.max(Duration::from_millis(5));
        self
    }

    /// Controls whether `watch_sync_state` spawns a background `/delta` polling task.
    #[must_use]
    pub const fn with_auto_poll_delta(mut self, enabled: bool) -> Self {
        self.auto_poll_delta = enabled;
        self
    }

    /// Configures the per-request HTTP connect/read/metadata timeout.
    #[must_use]
    pub const fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Configures maximum retries for `429` / `503` responses.
    #[must_use]
    pub const fn with_max_rate_limit_retries(mut self, retries: u32) -> Self {
        self.max_rate_limit_retries = retries;
        self
    }

    /// Configures initial and maximum backoff bounds for `429` / `503` retries.
    #[must_use]
    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        let clamped_max = max.max(Duration::from_millis(1));
        self.initial_backoff = initial.min(clamped_max);
        self.max_backoff = clamped_max;
        self
    }

    /// Attaches an explicit local `OneDrive` sync folder root path.
    #[must_use]
    pub fn with_local_sync_root(mut self, path: impl Into<PathBuf>) -> Self {
        self.local_sync_root = Some(path.into());
        self
    }

    /// Populates `local_sync_root` from the first detected local `OneDrive` sync folder
    /// if no explicit `local_sync_root` was already configured.
    #[must_use]
    pub fn with_detected_local_sync_root(mut self) -> Self {
        if self.local_sync_root.is_none() {
            self.local_sync_root = detect_local_onedrive_sync_folders()
                .into_iter()
                .next()
                .map(|folder| folder.root);
        }
        self
    }

    /// Resolves the local sync directory for `workspace_id` if a local `OneDrive`
    /// sync folder is configured and `root_path` is valid (no traversal segments).
    #[must_use]
    pub fn resolve_local_workspace_dir(&self, workspace_id: &WorkspaceId) -> Option<PathBuf> {
        let base = self.local_sync_root.as_ref()?;
        let sanitized = sanitize_root_path(&self.root_path).ok()?;
        let mut path = base.clone();
        if !sanitized.is_empty() {
            for seg in sanitized.split('/') {
                path.push(seg);
            }
        }
        path.push(workspace_id.as_str());
        Some(path)
    }

    /// Returns the opaque `OneDrive` relative path for `workspace_id`
    /// (e.g. `/Veil/<workspace-id>`).
    #[must_use]
    pub fn workspace_relative_path(&self, workspace_id: &WorkspaceId) -> String {
        let trimmed = self.root_path.trim().trim_matches('/');
        if trimmed.is_empty() {
            format!("/{}", workspace_id.as_str())
        } else {
            format!("/{trimmed}/{}", workspace_id.as_str())
        }
    }

    /// Returns the opaque `OneDrive` relative path for `address`
    /// (e.g. `/Veil/<workspace-id>/<blob-id>`).
    #[must_use]
    pub fn blob_relative_path(&self, address: &BlobAddress) -> String {
        address.nextcloud_path(&self.root_path)
    }

    /// Validates configuration invariants (HTTPS/TLS policy, clean base URL, drive target,
    /// traversal-free `root_path`, and Graph `320 KiB` upload chunk alignment).
    pub fn validate(&self) -> Result<Url, StorageError> {
        let base = parse_http_url(&self.graph_base_url, self.allow_insecure_http)?;
        if base.host_str().is_none() {
            return Err(StorageError::BackendUnavailable(
                "OneDrive graph_base_url must include a host".to_owned(),
            ));
        }
        if base.query().is_some() || base.fragment().is_some() {
            return Err(StorageError::BackendUnavailable(
                "OneDrive graph_base_url must not contain query parameters or fragments".to_owned(),
            ));
        }
        if !base.username().is_empty() || base.password().is_some() {
            return Err(StorageError::BackendUnavailable(
                "OneDrive graph_base_url must not embed userinfo credentials".to_owned(),
            ));
        }
        self.drive_target.validate()?;
        let _ = sanitize_root_path(&self.root_path)?;
        if self.upload_chunk_size == 0
            || self.upload_chunk_size > ONEDRIVE_MAX_UPLOAD_CHUNK_BYTES
            || self.upload_chunk_size % ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT != 0
        {
            return Err(StorageError::BackendUnavailable(format!(
                "OneDrive upload_chunk_size ({}) must be a positive multiple of {ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT} bytes and at most {ONEDRIVE_MAX_UPLOAD_CHUNK_BYTES} bytes",
                self.upload_chunk_size
            )));
        }
        if self.read_chunk_size == 0 {
            return Err(StorageError::BackendUnavailable(
                "OneDrive read_chunk_size must be greater than zero".to_owned(),
            ));
        }
        Ok(base)
    }
}

/// Classification of a locally detected `OneDrive` sync folder on the host machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OneDriveLocalFolderKind {
    /// Microsoft 365 / `OneDrive` for Business (`OneDriveCommercial` or `OneDrive - <Org>`).
    Commercial,
    /// Personal `OneDrive` (`OneDriveConsumer`).
    Consumer,
    /// Generic primary `OneDrive` folder (`OneDrive` env var or `~/OneDrive`).
    Generic,
    /// macOS `FileProvider` cloud storage folder (`~/Library/CloudStorage/OneDrive-*`).
    CloudStorage,
}

/// Locally detected `OneDrive` client synchronization folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneDriveLocalFolder {
    /// Absolute filesystem root of the detected `OneDrive` sync folder.
    pub root: PathBuf,
    /// Classification of the detected `OneDrive` folder.
    pub kind: OneDriveLocalFolderKind,
}

impl OneDriveLocalFolder {
    /// Returns the validated Veil root folder inside this local `OneDrive` folder
    /// (defaulting to `<root>/Veil`), rejecting path-traversal or invalid segments.
    pub fn veil_root(&self, root_path: &str) -> Result<PathBuf, StorageError> {
        let sanitized = sanitize_root_path(root_path)?;
        let mut path = self.root.clone();
        if !sanitized.is_empty() {
            for seg in sanitized.split('/') {
                path.push(seg);
            }
        }
        Ok(path)
    }

    /// Returns the validated local workspace folder `<root>/<root_path>/<workspace-id>`.
    pub fn workspace_path(
        &self,
        root_path: &str,
        workspace_id: &WorkspaceId,
    ) -> Result<PathBuf, StorageError> {
        Ok(self.veil_root(root_path)?.join(workspace_id.as_str()))
    }
}

/// Detects locally configured `OneDrive` synchronization folders using standard
/// environment variables (`OneDriveCommercial`, `OneDriveConsumer`, `OneDrive`) and
/// platform-conventional home directories across Windows, macOS, and Linux.
#[must_use]
pub fn detect_local_onedrive_sync_folders() -> Vec<OneDriveLocalFolder> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    detect_local_onedrive_sync_folders_with_env(|key| std::env::var(key).ok(), home.as_deref())
}

/// Deterministic helper for detecting local `OneDrive` sync folders using an injected
/// environment lookup and home directory path (enabling side-effect-free cross-platform testing).
///
/// Only existing absolute directories are returned; relative paths from environment
/// variables are rejected to prevent path traversal outside the user's sync root.
#[must_use]
pub fn detect_local_onedrive_sync_folders_with_env<F>(
    env_lookup: F,
    home_dir: Option<&Path>,
) -> Vec<OneDriveLocalFolder>
where
    F: Fn(&str) -> Option<String>,
{
    let mut detected = Vec::new();
    let mut seen = BTreeSet::new();

    let mut push_if_dir = |candidate: PathBuf, kind: OneDriveLocalFolderKind| {
        if candidate.as_os_str().is_empty() || !candidate.is_absolute() {
            return;
        }
        if fs::symlink_metadata(&candidate).is_ok_and(|meta| meta.is_dir())
            && seen.insert(candidate.clone())
        {
            detected.push(OneDriveLocalFolder {
                root: candidate,
                kind,
            });
        }
    };

    for (var_name, kind) in [
        ("OneDriveCommercial", OneDriveLocalFolderKind::Commercial),
        ("OneDriveConsumer", OneDriveLocalFolderKind::Consumer),
        ("OneDrive", OneDriveLocalFolderKind::Generic),
    ] {
        if let Some(val) = env_lookup(var_name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                push_if_dir(PathBuf::from(trimmed), kind);
            }
        }
    }

    if let Some(home) = home_dir.filter(|h| h.is_absolute()) {
        // macOS FileProvider CloudStorage locations: ~/Library/CloudStorage/OneDrive-*
        let cloud_storage = home.join("Library").join("CloudStorage");
        if let Ok(entries) = fs::read_dir(&cloud_storage) {
            let mut cs_paths: Vec<PathBuf> = entries
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name();
                    let name_str = name.to_str()?;
                    if name_str.starts_with("OneDrive") {
                        Some(entry.path())
                    } else {
                        None
                    }
                })
                .collect();
            cs_paths.sort();
            for path in cs_paths {
                push_if_dir(path, OneDriveLocalFolderKind::CloudStorage);
            }
        }

        // Standard ~/OneDrive directory across Windows, macOS, and Linux clients.
        push_if_dir(home.join("OneDrive"), OneDriveLocalFolderKind::Generic);

        // Tenant-suffixed directories such as ~/OneDrive - Contoso.
        if let Ok(entries) = fs::read_dir(home) {
            let mut org_paths: Vec<PathBuf> = entries
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name();
                    let name_str = name.to_str()?;
                    if name_str.starts_with("OneDrive - ") {
                        Some(entry.path())
                    } else {
                        None
                    }
                })
                .collect();
            org_paths.sort();
            for path in org_paths {
                push_if_dir(path, OneDriveLocalFolderKind::Commercial);
            }
        }
    }

    detected
}

/// Parses a `OneDrive` conflict artifact filename into `(original_blob_id, optional_opaque_conflict_id)`.
///
/// Recognizes:
/// - Opaque conflict artifacts: `<blob-id>_conflict-<suffix>` -> `Some((orig, Some(conflict_blob_id)))`
/// - `OneDrive` rename-conflict copies containing non-opaque suffixes such as
///   `<blob-id> 1`, `<blob-id> (1)`, `<blob-id> - Copy`, or `<blob-id> (conflicted copy ...)`
///   -> `Some((orig, None))`
#[must_use]
pub fn parse_onedrive_conflict_filename(filename: &str) -> Option<(BlobId, Option<BlobId>)> {
    if let Some(idx) = filename.find(ONEDRIVE_CONFLICT_MARKER) {
        let orig_raw = &filename[..idx];
        let suffix = &filename[idx + ONEDRIVE_CONFLICT_MARKER.len()..];
        if !orig_raw.is_empty() && !suffix.is_empty() {
            let orig_id = BlobId::new(orig_raw).ok()?;
            let conflict_id = BlobId::new(filename).ok();
            return Some((orig_id, conflict_id));
        }
    }

    // Check OneDrive conflict rename patterns: `<blob-id> 1`, `<blob-id> (1)`, `<blob-id> - Copy`, etc.
    let split_idx = filename.find([' ', '('])?;
    let prefix = &filename[..split_idx];
    let rest = filename[split_idx..].trim();
    if prefix.is_empty() || rest.is_empty() {
        return None;
    }
    let orig_id = BlobId::new(prefix).ok()?;
    let lower = rest.to_ascii_lowercase();
    let is_numeric_copy = rest.bytes().all(|b| b.is_ascii_digit());
    let is_paren_numeric = rest
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .is_some_and(|inner| !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()));
    let is_copy_marker = lower.starts_with("- copy")
        || lower.starts_with("copy")
        || lower.contains("conflicted copy")
        || lower.contains("conflict");

    if is_numeric_copy || is_paren_numeric || is_copy_marker {
        Some((orig_id, None))
    } else {
        None
    }
}

// ============================================================================
// Microsoft Graph Wire Models (Strictly Blind Structural Fields Only)
// ============================================================================

#[derive(Debug, Serialize)]
struct CreateUploadSessionRequest {
    item: UploadSessionItemDescriptor,
}

#[derive(Debug, Serialize)]
struct UploadSessionItemDescriptor {
    #[serde(rename = "@microsoft.graph.conflictBehavior")]
    conflict_behavior: &'static str,
}

#[derive(Debug, Deserialize)]
struct CreateUploadSessionResponse {
    #[serde(rename = "uploadUrl")]
    upload_url: String,
}

#[derive(Debug, Deserialize)]
struct GraphFileFacet {}

#[derive(Debug, Deserialize)]
struct GraphDeletedFacet {
    #[allow(dead_code)]
    state: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphDriveItem {
    id: Option<String>,
    name: Option<String>,
    size: Option<u64>,
    #[serde(rename = "eTag")]
    etag: Option<String>,
    #[serde(rename = "cTag")]
    ctag: Option<String>,
    #[serde(rename = "lastModifiedDateTime")]
    last_modified_date_time: Option<String>,
    file: Option<GraphFileFacet>,
    deleted: Option<GraphDeletedFacet>,
    #[serde(rename = "@microsoft.graph.downloadUrl")]
    download_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphCollectionResponse {
    #[serde(default)]
    value: Vec<GraphDriveItem>,
    #[serde(rename = "@odata.nextLink")]
    next_link: Option<String>,
    #[serde(rename = "@odata.deltaLink")]
    delta_link: Option<String>,
}

// ============================================================================
// Bounded-RAM Upload Staging (In-Memory for Small Blobs, Temp-Spill for Large)
// ============================================================================

/// RAII cleanup guard removing a temporary encrypted spill file on drop.
struct SpillFileGuard {
    path: Option<PathBuf>,
}

impl SpillFileGuard {
    const fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
}

impl Drop for SpillFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Staged opaque ciphertext awaiting upload.
///
/// Field ordering in `SpilledFile` ensures `file` is closed BEFORE `_guard` unlinks
/// the temporary path (required on Windows).
enum StagedPayload {
    InMemory(Bytes),
    SpilledFile {
        file: File,
        _guard: SpillFileGuard,
        total_len: u64,
    },
}

fn create_spill_file(path: &Path) -> Result<File, StorageError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).map_err(|err| {
        StorageError::Io(format!(
            "failed to create temporary OneDrive upload staging file: {err}"
        ))
    })
}

async fn run_blocking_io<F, T>(f: F) -> Result<T, StorageError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(f).await.map_err(|err| {
            StorageError::BackendUnavailable(format!("blocking storage I/O task failed: {err}"))
        })
    } else {
        Ok(f())
    }
}

async fn stage_blob_stream(
    mut stream: BlobStream,
    simple_limit: usize,
) -> Result<StagedPayload, StorageError> {
    let mut ram_buf = Vec::new();
    let mut spilled: Option<(File, SpillFileGuard)> = None;
    let mut total_len = 0_u64;

    while let Some(chunk_res) = stream.next_chunk().await {
        let chunk = chunk_res?;
        if chunk.is_empty() {
            continue;
        }
        let chunk_len_u64 = u64::try_from(chunk.len()).unwrap_or(u64::MAX);

        if let Some((mut file, guard)) = spilled.take() {
            file = run_blocking_io(move || {
                file.write_all(&chunk).map_err(|err| {
                    StorageError::Io(format!(
                        "failed writing encrypted upload staging chunk: {err}"
                    ))
                })?;
                Ok::<File, StorageError>(file)
            })
            .await??;
            spilled = Some((file, guard));
        } else if ram_buf
            .len()
            .checked_add(chunk.len())
            .is_some_and(|next_len| next_len <= simple_limit)
        {
            ram_buf.extend_from_slice(&chunk);
        } else {
            let spill_path =
                std::env::temp_dir().join(format!(".veil-onedrive-stage-{}.tmp", Uuid::new_v4()));
            let guard = SpillFileGuard::new(spill_path.clone());
            let initial = std::mem::take(&mut ram_buf);
            let file = run_blocking_io(move || {
                let mut f = create_spill_file(&spill_path)?;
                if !initial.is_empty() {
                    f.write_all(&initial).map_err(|err| {
                        StorageError::Io(format!(
                            "failed flushing encrypted upload prefix to staging file: {err}"
                        ))
                    })?;
                }
                f.write_all(&chunk).map_err(|err| {
                    StorageError::Io(format!(
                        "failed writing encrypted upload chunk to staging file: {err}"
                    ))
                })?;
                Ok::<File, StorageError>(f)
            })
            .await??;
            spilled = Some((file, guard));
        }

        total_len = total_len.saturating_add(chunk_len_u64);
    }

    if let Some((mut file, guard)) = spilled {
        file = run_blocking_io(move || {
            file.seek(SeekFrom::Start(0)).map_err(|err| {
                StorageError::Io(format!(
                    "failed rewinding OneDrive upload staging file: {err}"
                ))
            })?;
            Ok::<File, StorageError>(file)
        })
        .await??;
        Ok(StagedPayload::SpilledFile {
            file,
            _guard: guard,
            total_len,
        })
    } else {
        Ok(StagedPayload::InMemory(Bytes::from(ram_buf)))
    }
}

fn read_exact_or_eof(file: &mut File, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0_u8; max_bytes];
    let mut filled = 0_usize;
    while filled < max_bytes {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

// ============================================================================
// Mounted Workspace & Background Delta Watcher State
// ============================================================================

#[derive(Debug)]
struct DeltaWorkspaceState {
    delta_link: Option<String>,
    known_blobs: BTreeMap<BlobId, BlobMetadata>,
    item_id_index: BTreeMap<String, BlobId>,
    /// Tracks Graph `item.id` -> `(original_blob_id, raw_conflict_name)` so even nameless
    /// `/delta` deletion tombstones clear `active_conflicts` cleanly.
    conflict_item_id_index: BTreeMap<String, (BlobId, String)>,
    active_conflicts: BTreeMap<BlobId, BTreeSet<String>>,
    workspace_state: SyncState,
}

impl DeltaWorkspaceState {
    const fn new() -> Self {
        Self {
            delta_link: None,
            known_blobs: BTreeMap::new(),
            item_id_index: BTreeMap::new(),
            conflict_item_id_index: BTreeMap::new(),
            active_conflicts: BTreeMap::new(),
            workspace_state: SyncState::Synced,
        }
    }
}

struct MountedOneDriveWorkspace {
    workspace_id: WorkspaceId,
    /// Serializes concurrent manual `poll_workspace_delta` and background poller calls
    /// so `@odata.deltaLink` cursors can never race backwards.
    delta_poll_lock: AsyncMutex<()>,
    delta_state: Mutex<DeltaWorkspaceState>,
    broker: WorkspaceEventBroker,
    poller_task: Mutex<Option<JoinHandle<()>>>,
}

impl MountedOneDriveWorkspace {
    fn abort_poller(&self) {
        if let Some(handle) = self
            .poller_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
    }
}

impl Drop for MountedOneDriveWorkspace {
    fn drop(&mut self) {
        self.abort_poller();
    }
}

struct OneDriveInner {
    config: OneDriveConfig,
    base_url: Url,
    sanitized_root: String,
    http: Client,
    /// Dedicated redirect-disabled HTTP client used exclusively for pre-authenticated
    /// transfer URLs (`uploadUrl`, `@microsoft.graph.downloadUrl`, `302 Location`),
    /// structurally isolating transfers from Microsoft Graph `Authorization` headers.
    transfer_http: Client,
    token_provider: Arc<dyn BearerTokenProvider>,
    /// `RwLock` serializing token refresh (`.write()`) against concurrent token reads (`.read()`),
    /// eliminating lock-gap races between reading generation and fetching the current token.
    refresh_gate: AsyncRwLock<u64>,
    workspaces: RwLock<BTreeMap<WorkspaceId, Arc<MountedOneDriveWorkspace>>>,
}

impl fmt::Debug for OneDriveInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mounted_count = self
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("OneDriveInner")
            .field(
                "graph_base_url",
                &redact_url_sensitive(&self.config.graph_base_url),
            )
            .field("drive_target", &self.config.drive_target)
            .field("root_path", &self.config.root_path)
            .field("allow_insecure_http", &self.config.allow_insecure_http)
            .field("mounted_workspaces", &mounted_count)
            .field("token_provider", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

struct BackendLifecycle {
    inner: Weak<OneDriveInner>,
}

impl Drop for BackendLifecycle {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            let mounted: Vec<Arc<MountedOneDriveWorkspace>> = inner
                .workspaces
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .cloned()
                .collect();
            for ws in mounted {
                ws.abort_poller();
                wake_all(ws.broker.close_locked());
            }
        }
    }
}

/// Workspace-partitioned Microsoft `OneDrive` blind storage backend driver implementing
/// [`StorageBackend`] over Microsoft Graph API.
///
/// Cloning [`OneDriveStorageBackend`] yields a lightweight shared handle pointing to
/// the same HTTP connection pool, OAuth token refresh gate, mounted workspace registry,
/// and per-workspace `/delta` sync watchers. When the last handle drops, all active
/// background delta pollers stop cleanly.
#[derive(Clone)]
pub struct OneDriveStorageBackend {
    inner: Arc<OneDriveInner>,
    _lifecycle: Arc<BackendLifecycle>,
}

impl fmt::Debug for OneDriveStorageBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneDriveStorageBackend")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl OneDriveStorageBackend {
    /// Constructs a new [`OneDriveStorageBackend`] backed by the provided [`OneDriveConfig`]
    /// and asynchronous [`BearerTokenProvider`].
    pub fn new(
        config: OneDriveConfig,
        token_provider: Arc<dyn BearerTokenProvider>,
    ) -> Result<Self, StorageError> {
        let base_url = config.validate()?;
        let sanitized_root = sanitize_root_path(&config.root_path)?;

        // Enforce TLS unless explicitly opted out, disable automatic redirects to prevent
        // cross-origin token forwarding / HTTPS->HTTP downgrades / 307 body replay, and
        // use connect + idle read timeouts rather than a whole-response deadline so large
        // streaming downloads are never aborted while bytes are flowing.
        let http = Client::builder()
            .https_only(!config.allow_insecure_http)
            .connect_timeout(config.request_timeout)
            .read_timeout(config.request_timeout)
            .user_agent(BLIND_USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| {
                StorageError::BackendUnavailable(format!(
                    "failed to initialize OneDrive HTTP client: {}",
                    sanitize_reqwest_error(&err)
                ))
            })?;

        let transfer_http = Client::builder()
            .https_only(!config.allow_insecure_http)
            .connect_timeout(config.request_timeout)
            .read_timeout(config.request_timeout)
            .user_agent(BLIND_USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| {
                StorageError::BackendUnavailable(format!(
                    "failed to initialize OneDrive transfer HTTP client: {}",
                    sanitize_reqwest_error(&err)
                ))
            })?;

        let inner = Arc::new(OneDriveInner {
            config,
            base_url,
            sanitized_root,
            http,
            transfer_http,
            token_provider,
            refresh_gate: AsyncRwLock::new(0),
            workspaces: RwLock::new(BTreeMap::new()),
        });

        let lifecycle = Arc::new(BackendLifecycle {
            inner: Arc::downgrade(&inner),
        });

        Ok(Self {
            inner,
            _lifecycle: lifecycle,
        })
    }

    /// Returns the immutable [`OneDriveConfig`] used by this backend.
    #[must_use]
    pub fn config(&self) -> &OneDriveConfig {
        &self.inner.config
    }

    /// Returns `true` if a `/delta` cursor has been established for `workspace_id`.
    pub fn has_delta_cursor(&self, workspace_id: &WorkspaceId) -> Result<bool, StorageError> {
        let mounted = self.get_mounted(workspace_id)?;
        let guard = mounted
            .delta_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(guard.delta_link.is_some())
    }

    /// Performs a blind metadata-only lookup (`GET .../root:/<path>`) for `address`
    /// without downloading ciphertext bytes.
    ///
    /// Returns `Ok(None)` if the opaque blob does not exist.
    pub async fn head_blob(
        &self,
        address: &BlobAddress,
    ) -> Result<Option<BlobMetadata>, StorageError> {
        let _mounted = self.get_mounted(&address.workspace_id)?;
        let item = self.fetch_item_metadata(address).await?;
        match item {
            Some(drive_item) => Ok(Some(drive_item_to_metadata(
                &address.workspace_id,
                &address.blob_id,
                &drive_item,
                None,
            )?)),
            None => Ok(None),
        }
    }

    /// Executes a single serialized Microsoft Graph `/delta` synchronization pass for
    /// `workspace_id`, advancing the stored opaque `@odata.deltaLink` cursor and returning
    /// any newly emitted normalized [`SyncEvent`]s.
    pub async fn poll_workspace_delta(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Vec<SyncEvent>, StorageError> {
        let mounted = self.get_mounted(workspace_id)?;
        self.inner.poll_mounted_delta(&mounted).await
    }

    fn get_mounted(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Arc<MountedOneDriveWorkspace>, StorageError> {
        self.inner.get_mounted(workspace_id)
    }

    async fn fetch_item_metadata(
        &self,
        address: &BlobAddress,
    ) -> Result<Option<GraphDriveItem>, StorageError> {
        let url = self.inner.blob_item_url(address, GRAPH_BLIND_ITEM_SELECT);
        let resp = self
            .inner
            .send_graph_request(Method::GET, &url, true, |req| {
                req.header(ACCEPT, "application/json")
            })
            .await?;

        match resp.status() {
            StatusCode::OK => {
                let (item, _): (GraphDriveItem, usize) = read_json_bounded(
                    resp,
                    MAX_STORAGE_CONTROL_BODY_BYTES,
                    "Microsoft Graph DriveItem metadata",
                )
                .await?;
                if item.deleted.is_some() {
                    return Ok(None);
                }
                Ok(Some(item))
            }
            StatusCode::NOT_FOUND => Ok(None),
            status => Err(map_unexpected_graph_status(
                "head_blob",
                status,
                Some(address),
            )),
        }
    }

    async fn best_effort_current_version(&self, address: &BlobAddress) -> Option<VersionToken> {
        match self.fetch_item_metadata(address).await {
            Ok(Some(item)) => {
                drive_item_to_metadata(&address.workspace_id, &address.blob_id, &item, None)
                    .ok()
                    .map(|meta| meta.version)
            }
            Ok(None) | Err(_) => None,
        }
    }

    async fn upload_simple(
        &self,
        mounted: &Arc<MountedOneDriveWorkspace>,
        address: &BlobAddress,
        payload: Bytes,
        condition: &WriteCondition,
    ) -> Result<BlobMetadata, StorageError> {
        let url = self.inner.blob_content_upload_url(address, condition);
        let if_match_val = match condition {
            WriteCondition::IfMatch(token) => Some(header_value_from_str(token.as_str())?),
            WriteCondition::Any | WriteCondition::IfNotExists => None,
        };
        let is_if_not_exists = matches!(condition, WriteCondition::IfNotExists);

        let resp = self
            .inner
            .send_graph_request(Method::PUT, &url, true, |mut req| {
                req = req
                    .header(CONTENT_TYPE, BLOB_CONTENT_TYPE)
                    .header(ACCEPT, "application/json")
                    .body(payload.clone());
                if let Some(ref etag) = if_match_val {
                    req = req.header(IF_MATCH, etag.clone());
                } else if is_if_not_exists {
                    req = req.header(IF_NONE_MATCH, "*");
                }
                req
            })
            .await?;

        let status = resp.status();
        if status == StatusCode::CONFLICT || status == StatusCode::PRECONDITION_FAILED {
            let actual = self.best_effort_current_version(address).await;
            return Err(publish_and_build_conflict(
                mounted, address, condition, actual,
            ));
        }
        if status == StatusCode::NOT_FOUND && matches!(condition, WriteCondition::IfMatch(_)) {
            return Err(publish_and_build_conflict(
                mounted, address, condition, None,
            ));
        }
        if !status.is_success() {
            return Err(map_unexpected_graph_status(
                "put_blob_atomic(simple)",
                status,
                Some(address),
            ));
        }

        let fallback_etag = extract_etag_header(resp.headers());
        let (item, _): (GraphDriveItem, usize) = read_json_bounded(
            resp,
            MAX_STORAGE_CONTROL_BODY_BYTES,
            "Microsoft Graph simple upload response",
        )
        .await?;
        let meta = drive_item_to_metadata(
            &address.workspace_id,
            &address.blob_id,
            &item,
            fallback_etag.as_deref(),
        )?;
        record_and_publish_write(mounted, &address.blob_id, &meta, item.id.as_deref());
        Ok(meta)
    }

    /// Preflights [`WriteCondition::IfMatch`] before opening a multi-chunk upload session
    /// so missing or mismatched `ETag`s fail fast without uploading any chunks even on Graph
    /// endpoints that ignore `If-Match` during `createUploadSession` / fragment commit.
    async fn preflight_session_if_match(
        &self,
        mounted: &Arc<MountedOneDriveWorkspace>,
        address: &BlobAddress,
        condition: &WriteCondition,
    ) -> Result<(), StorageError> {
        let WriteCondition::IfMatch(expected) = condition else {
            return Ok(());
        };
        let Some(item) = self.fetch_item_metadata(address).await? else {
            return Err(publish_and_build_conflict(
                mounted, address, condition, None,
            ));
        };
        let actual = extract_item_version(&item, None)?;
        if &actual != expected {
            return Err(publish_and_build_conflict(
                mounted,
                address,
                condition,
                Some(actual),
            ));
        }
        Ok(())
    }

    async fn create_upload_session(
        &self,
        mounted: &Arc<MountedOneDriveWorkspace>,
        address: &BlobAddress,
        condition: &WriteCondition,
        if_match_val: Option<&HeaderValue>,
    ) -> Result<Url, StorageError> {
        let session_url = self.inner.blob_upload_session_url(address);
        let conflict_behavior = match condition {
            WriteCondition::IfNotExists => "fail",
            WriteCondition::Any | WriteCondition::IfMatch(_) => "replace",
        };
        let session_body = Bytes::from(
            serde_json::to_vec(&CreateUploadSessionRequest {
                item: UploadSessionItemDescriptor { conflict_behavior },
            })
            .map_err(|err| {
                StorageError::BackendUnavailable(format!(
                    "failed to serialize upload session request: {err}"
                ))
            })?,
        );
        let is_if_not_exists = matches!(condition, WriteCondition::IfNotExists);

        let create_resp = self
            .inner
            .send_graph_request(Method::POST, &session_url, true, |mut req| {
                req = req
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json")
                    .body(session_body.clone());
                if let Some(etag) = if_match_val {
                    req = req.header(IF_MATCH, etag.clone());
                } else if is_if_not_exists {
                    req = req.header(IF_NONE_MATCH, "*");
                }
                req
            })
            .await?;

        let create_status = create_resp.status();
        if create_status == StatusCode::CONFLICT || create_status == StatusCode::PRECONDITION_FAILED
        {
            let actual = self.best_effort_current_version(address).await;
            return Err(publish_and_build_conflict(
                mounted, address, condition, actual,
            ));
        }
        if create_status == StatusCode::NOT_FOUND && matches!(condition, WriteCondition::IfMatch(_))
        {
            return Err(publish_and_build_conflict(
                mounted, address, condition, None,
            ));
        }
        if !create_status.is_success() {
            return Err(map_unexpected_graph_status(
                "createUploadSession",
                create_status,
                Some(address),
            ));
        }

        let (session, _): (CreateUploadSessionResponse, usize) = read_json_bounded(
            create_resp,
            MAX_STORAGE_CONTROL_BODY_BYTES,
            "Microsoft Graph createUploadSession response",
        )
        .await?;
        parse_preauth_url(&session.upload_url, self.inner.config.allow_insecure_http)
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_session_fragment(
        &self,
        mounted: &Arc<MountedOneDriveWorkspace>,
        address: &BlobAddress,
        upload_url: &Url,
        chunk: Bytes,
        content_range: &str,
        is_final_chunk: bool,
        condition: &WriteCondition,
        if_match_val: Option<&HeaderValue>,
    ) -> Result<Option<(GraphDriveItem, Option<String>)>, StorageError> {
        let resp = match self
            .inner
            .send_preauth_chunk_put(
                upload_url.as_str(),
                chunk,
                content_range,
                if is_final_chunk { if_match_val } else { None },
            )
            .await
        {
            Ok(r) => r,
            Err(err) => {
                self.inner
                    .cancel_upload_session_best_effort(upload_url.as_str())
                    .await;
                return Err(err);
            }
        };

        let status = resp.status();
        if status == StatusCode::CONFLICT || status == StatusCode::PRECONDITION_FAILED {
            self.inner
                .cancel_upload_session_best_effort(upload_url.as_str())
                .await;
            let actual = self.best_effort_current_version(address).await;
            return Err(publish_and_build_conflict(
                mounted, address, condition, actual,
            ));
        }

        if is_final_chunk {
            if status == StatusCode::OK || status == StatusCode::CREATED {
                let fallback_etag = extract_etag_header(resp.headers());
                let (item, _): (GraphDriveItem, usize) = read_json_bounded(
                    resp,
                    MAX_STORAGE_CONTROL_BODY_BYTES,
                    "Microsoft Graph upload session final chunk response",
                )
                .await?;
                return Ok(Some((item, fallback_etag)));
            }
            self.inner
                .cancel_upload_session_best_effort(upload_url.as_str())
                .await;
            return Err(map_unexpected_graph_status(
                "upload_session_final_chunk",
                status,
                Some(address),
            ));
        }

        if status != StatusCode::ACCEPTED
            && status != StatusCode::OK
            && status != StatusCode::CREATED
        {
            self.inner
                .cancel_upload_session_best_effort(upload_url.as_str())
                .await;
            return Err(map_unexpected_graph_status(
                "upload_session_chunk",
                status,
                Some(address),
            ));
        }
        Ok(None)
    }

    async fn upload_via_session_from_file(
        &self,
        mounted: &Arc<MountedOneDriveWorkspace>,
        address: &BlobAddress,
        mut file: File,
        total_len: u64,
        condition: &WriteCondition,
    ) -> Result<BlobMetadata, StorageError> {
        self.preflight_session_if_match(mounted, address, condition)
            .await?;

        let if_match_val = match condition {
            WriteCondition::IfMatch(token) => Some(header_value_from_str(token.as_str())?),
            WriteCondition::Any | WriteCondition::IfNotExists => None,
        };
        let upload_url = self
            .create_upload_session(mounted, address, condition, if_match_val.as_ref())
            .await?;

        let chunk_size = self.inner.config.upload_chunk_size;
        let mut offset = 0_u64;
        let mut committed_item: Option<(GraphDriveItem, Option<String>)> = None;

        while offset < total_len {
            let remaining = total_len.saturating_sub(offset);
            let to_read = usize::try_from(remaining)
                .unwrap_or(chunk_size)
                .min(chunk_size);

            let (returned_file, chunk_vec) = run_blocking_io(move || {
                let res = read_exact_or_eof(&mut file, to_read);
                (file, res)
            })
            .await?;
            file = returned_file;

            let chunk_bytes = Bytes::from(chunk_vec.map_err(|err| {
                StorageError::Io(format!(
                    "failed reading staged OneDrive upload fragment for `{address}`: {err}"
                ))
            })?);
            if chunk_bytes.is_empty() {
                self.inner
                    .cancel_upload_session_best_effort(upload_url.as_str())
                    .await;
                return Err(StorageError::StreamError(format!(
                    "staged OneDrive upload file truncated prematurely for `{address}`"
                )));
            }

            let chunk_len = u64::try_from(chunk_bytes.len()).unwrap_or(u64::MAX);
            let end_exclusive = offset.saturating_add(chunk_len);
            let end_inclusive = end_exclusive.saturating_sub(1);
            let content_range = format!("bytes {offset}-{end_inclusive}/{total_len}");
            let is_final_chunk = end_exclusive == total_len;

            tracing::debug!(
                workspace_id = %address.workspace_id,
                blob_id = %address.blob_id,
                range = %content_range,
                "Uploading opaque OneDrive upload-session fragment"
            );

            committed_item = self
                .upload_session_fragment(
                    mounted,
                    address,
                    &upload_url,
                    chunk_bytes,
                    &content_range,
                    is_final_chunk,
                    condition,
                    if_match_val.as_ref(),
                )
                .await?;
            offset = end_exclusive;
        }

        let Some((item, fallback_etag)) = committed_item else {
            self.inner
                .cancel_upload_session_best_effort(upload_url.as_str())
                .await;
            return Err(StorageError::BackendUnavailable(format!(
                "OneDrive upload session for `{address}` completed without returning DriveItem metadata"
            )));
        };

        let meta = drive_item_to_metadata(
            &address.workspace_id,
            &address.blob_id,
            &item,
            fallback_etag.as_deref(),
        )?;
        record_and_publish_write(mounted, &address.blob_id, &meta, item.id.as_deref());
        Ok(meta)
    }
}

impl OneDriveInner {
    fn get_mounted(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Arc<MountedOneDriveWorkspace>, StorageError> {
        self.workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(workspace_id)
            .cloned()
            .ok_or_else(|| StorageError::WorkspaceNotMounted(workspace_id.as_str().to_owned()))
    }

    fn workspace_graph_path(&self, workspace_id: &WorkspaceId) -> String {
        if self.sanitized_root.is_empty() {
            workspace_id.as_str().to_owned()
        } else {
            format!("{}/{}", self.sanitized_root, workspace_id.as_str())
        }
    }

    fn blob_graph_path(&self, address: &BlobAddress) -> String {
        if self.sanitized_root.is_empty() {
            format!("{}/{}", address.workspace_id, address.blob_id)
        } else {
            format!(
                "{}/{}/{}",
                self.sanitized_root, address.workspace_id, address.blob_id
            )
        }
    }

    fn item_root_prefix(&self) -> String {
        self.config
            .drive_target
            .item_root_prefix(&self.config.graph_base_url)
    }

    fn blob_item_url(&self, address: &BlobAddress, select: &str) -> String {
        let root = self.item_root_prefix();
        let path = self.blob_graph_path(address);
        format!("{root}:/{path}?$select={select}")
    }

    fn blob_item_delete_url(&self, address: &BlobAddress) -> String {
        let root = self.item_root_prefix();
        let path = self.blob_graph_path(address);
        format!("{root}:/{path}")
    }

    fn blob_content_url(&self, address: &BlobAddress) -> String {
        let root = self.item_root_prefix();
        let path = self.blob_graph_path(address);
        format!("{root}:/{path}:/content")
    }

    fn blob_content_upload_url(&self, address: &BlobAddress, condition: &WriteCondition) -> String {
        let base = self.blob_content_url(address);
        match condition {
            WriteCondition::IfNotExists => {
                format!("{base}?@microsoft.graph.conflictBehavior=fail")
            }
            WriteCondition::Any | WriteCondition::IfMatch(_) => base,
        }
    }

    fn blob_upload_session_url(&self, address: &BlobAddress) -> String {
        let root = self.item_root_prefix();
        let path = self.blob_graph_path(address);
        format!("{root}:/{path}:/createUploadSession")
    }

    fn workspace_children_url(&self, workspace_id: &WorkspaceId) -> String {
        let root = self.item_root_prefix();
        let path = self.workspace_graph_path(workspace_id);
        format!("{root}:/{path}:/children?$select={GRAPH_BLIND_LIST_SELECT}")
    }

    fn workspace_delta_url(&self, workspace_id: &WorkspaceId) -> String {
        let root = self.item_root_prefix();
        let path = self.workspace_graph_path(workspace_id);
        format!("{root}:/{path}:/delta?$select={GRAPH_BLIND_LIST_SELECT}")
    }

    fn ensure_same_graph_origin(&self, target_url: &str) -> Result<Url, StorageError> {
        let parsed = parse_http_url(target_url, self.config.allow_insecure_http)?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(StorageError::BackendUnavailable(
                "refusing Graph URL containing embedded userinfo credentials".to_owned(),
            ));
        }
        if !is_same_origin(&self.base_url, &parsed) {
            return Err(StorageError::BackendUnavailable(format!(
                "refusing to send OAuth bearer token to cross-origin Graph link `{}`",
                redact_url_sensitive(target_url)
            )));
        }
        Ok(parsed)
    }

    /// Acquires the current token and refresh generation atomically under the shared
    /// `RwLock` read guard so a concurrent refresh cannot advance the generation between
    /// reading the generation counter and reading the token.
    async fn current_token_with_gen(&self) -> Result<(BearerToken, u64), StorageError> {
        let gate = self.refresh_gate.read().await;
        let token = self.token_provider.access_token().await?;
        let generation = *gate;
        drop(gate);
        Ok((token, generation))
    }

    async fn refresh_token_serialized(
        &self,
        observed_generation: u64,
    ) -> Result<(BearerToken, u64), StorageError> {
        let mut gate = self.refresh_gate.write().await;
        if *gate == observed_generation {
            let refreshed = self.token_provider.refresh_token().await?;
            *gate = gate.saturating_add(1);
            Ok((refreshed, *gate))
        } else {
            let current = self.token_provider.access_token().await?;
            Ok((current, *gate))
        }
    }

    /// Sends an authenticated Microsoft Graph request with:
    /// - Strict same-origin + TLS verification before attaching sensitive `Authorization: Bearer`
    /// - Automatic single retry on `401 Unauthorized` after serialized token refresh
    /// - Automatic `429 Too Many Requests` / `503 Service Unavailable` retries honoring
    ///   `Retry-After` (clamped to `max_backoff`) with exponential backoff fallback
    /// - Optional bounded per-request total timeout (`apply_total_timeout = true` for
    ///   metadata/upload calls; `false` for streaming downloads that rely on idle `read_timeout`)
    async fn send_graph_request<F>(
        &self,
        method: Method,
        url: &str,
        apply_total_timeout: bool,
        configure: F,
    ) -> Result<Response, StorageError>
    where
        F: Fn(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    {
        let _verified = self.ensure_same_graph_origin(url)?;
        let (mut token, mut token_gen) = self.current_token_with_gen().await?;
        let mut refreshed_once = false;
        let mut throttle_attempts = 0_u32;

        loop {
            let auth_header = build_bearer_header(&token)?;
            let mut base_req = self
                .http
                .request(method.clone(), url)
                .header(AUTHORIZATION, auth_header);
            if apply_total_timeout {
                base_req = base_req.timeout(self.config.request_timeout);
            }
            let req = configure(base_req);

            let resp = req
                .send()
                .await
                .map_err(|err| classify_transport_error(&err))?;
            let status = resp.status();

            if status == StatusCode::UNAUTHORIZED {
                if !refreshed_once {
                    refreshed_once = true;
                    tracing::debug!(
                        url = %redact_url_sensitive(url),
                        "Microsoft Graph returned 401 Unauthorized; refreshing OAuth bearer token and retrying once"
                    );
                    let (new_token, new_gen) = self.refresh_token_serialized(token_gen).await?;
                    token = new_token;
                    token_gen = new_gen;
                    continue;
                }
                return Err(StorageError::BackendUnavailable(
                    "Microsoft Graph authentication failed after OAuth token refresh (HTTP 401 Unauthorized)"
                        .to_owned(),
                ));
            }

            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                let delay = compute_retry_delay(
                    resp.headers(),
                    throttle_attempts,
                    self.config.initial_backoff,
                    self.config.max_backoff,
                );
                if throttle_attempts < self.config.max_rate_limit_retries {
                    throttle_attempts = throttle_attempts.saturating_add(1);
                    tracing::warn!(
                        status = status.as_u16(),
                        attempt = throttle_attempts,
                        delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        url = %redact_url_sensitive(url),
                        "Microsoft Graph rate limit / transient unavailability; backing off before retry"
                    );
                    tokio::time::sleep(delay).await;
                    continue;
                }
                if status == StatusCode::SERVICE_UNAVAILABLE {
                    return Err(StorageError::Offline(format!(
                        "Microsoft Graph service unavailable (HTTP 503) after {throttle_attempts} retry attempt(s)"
                    )));
                }
                return Err(StorageError::BackendUnavailable(format!(
                    "Microsoft Graph rate limit exceeded (HTTP 429 Too Many Requests) after {throttle_attempts} retry attempt(s)"
                )));
            }

            return Ok(resp);
        }
    }

    /// Sends an unauthenticated (pre-authorized) fragment `PUT` to a Graph `uploadUrl`,
    /// omitting `Authorization` per Microsoft Graph specification and sharing `Bytes`
    /// zero-copy across `429`/`503` retries.
    async fn send_preauth_chunk_put(
        &self,
        upload_url: &str,
        chunk: Bytes,
        content_range: &str,
        if_match: Option<&HeaderValue>,
    ) -> Result<Response, StorageError> {
        let verified_url = parse_preauth_url(upload_url, self.config.allow_insecure_http)?;
        let content_range_val = header_value_from_str(content_range)?;
        let mut throttle_attempts = 0_u32;

        loop {
            let mut req = self
                .transfer_http
                .put(verified_url.as_str())
                .timeout(self.config.request_timeout)
                .header(CONTENT_TYPE, BLOB_CONTENT_TYPE)
                .header(CONTENT_LENGTH, chunk.len())
                .header(CONTENT_RANGE, content_range_val.clone())
                .header(ACCEPT, "application/json")
                .body(chunk.clone());
            if let Some(etag) = if_match {
                req = req.header(IF_MATCH, etag.clone());
            }

            let resp = req
                .send()
                .await
                .map_err(|err| classify_transport_error(&err))?;
            let status = resp.status();

            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                let delay = compute_retry_delay(
                    resp.headers(),
                    throttle_attempts,
                    self.config.initial_backoff,
                    self.config.max_backoff,
                );
                if throttle_attempts < self.config.max_rate_limit_retries {
                    throttle_attempts = throttle_attempts.saturating_add(1);
                    tracing::warn!(
                        status = status.as_u16(),
                        attempt = throttle_attempts,
                        delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        "OneDrive upload session fragment throttled; backing off before retry"
                    );
                    tokio::time::sleep(delay).await;
                    continue;
                }
                if status == StatusCode::SERVICE_UNAVAILABLE {
                    return Err(StorageError::Offline(
                        "OneDrive upload session temporarily unavailable (HTTP 503)".to_owned(),
                    ));
                }
                return Err(StorageError::BackendUnavailable(
                    "OneDrive upload session rate limited (HTTP 429 Too Many Requests)".to_owned(),
                ));
            }

            return Ok(resp);
        }
    }

    async fn cancel_upload_session_best_effort(&self, upload_url: &str) {
        let Ok(verified_url) = parse_preauth_url(upload_url, self.config.allow_insecure_http)
        else {
            return;
        };
        let _ = self
            .transfer_http
            .delete(verified_url.as_str())
            .timeout(self.config.request_timeout)
            .send()
            .await;
    }

    async fn send_preauth_download(&self, download_url: &str) -> Result<Response, StorageError> {
        let verified_url = parse_preauth_url(download_url, self.config.allow_insecure_http)?;
        let mut throttle_attempts = 0_u32;

        loop {
            // Streaming downloads rely on client `connect_timeout` + `read_timeout`
            // (no whole-response `.timeout()` that would cut off large active transfers).
            let resp = self
                .transfer_http
                .get(verified_url.as_str())
                .send()
                .await
                .map_err(|err| classify_transport_error(&err))?;
            let status = resp.status();

            if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE
            {
                let delay = compute_retry_delay(
                    resp.headers(),
                    throttle_attempts,
                    self.config.initial_backoff,
                    self.config.max_backoff,
                );
                if throttle_attempts < self.config.max_rate_limit_retries {
                    throttle_attempts = throttle_attempts.saturating_add(1);
                    tokio::time::sleep(delay).await;
                    continue;
                }
                if status == StatusCode::SERVICE_UNAVAILABLE {
                    return Err(StorageError::Offline(
                        "OneDrive download endpoint unavailable (HTTP 503)".to_owned(),
                    ));
                }
                return Err(StorageError::BackendUnavailable(
                    "OneDrive download endpoint rate limited (HTTP 429 Too Many Requests)"
                        .to_owned(),
                ));
            }

            return Ok(resp);
        }
    }

    async fn fetch_delta_pages(
        &self,
        mounted: &Arc<MountedOneDriveWorkspace>,
        start_url: String,
    ) -> Result<DeltaFetchOutcome, StorageError> {
        let mut current_url = start_url;
        let mut collected_items: Vec<GraphDriveItem> = Vec::new();
        let mut visited_links: BTreeSet<String> = BTreeSet::new();
        visited_links.insert(current_url.clone());
        let mut pages = 0_usize;
        let mut total_items = 0_usize;
        let mut cumulative_bytes = 0_usize;

        loop {
            if pages >= MAX_GRAPH_PAGINATION_PAGES {
                return Err(StorageError::BackendUnavailable(format!(
                    "Microsoft Graph /delta exceeded maximum page limit ({MAX_GRAPH_PAGINATION_PAGES}) for workspace `{}`",
                    mounted.workspace_id
                )));
            }
            pages += 1;

            let resp = self
                .send_graph_request(Method::GET, &current_url, true, |req| {
                    req.header(ACCEPT, "application/json")
                })
                .await?;

            match resp.status() {
                StatusCode::OK => {
                    let (page, page_bytes): (GraphCollectionResponse, usize) = read_json_bounded(
                        resp,
                        MAX_STORAGE_LIST_PAGE_BYTES,
                        "Microsoft Graph /delta page",
                    )
                    .await?;
                    cumulative_bytes = cumulative_bytes.saturating_add(page_bytes);
                    if cumulative_bytes > MAX_STORAGE_LIST_TOTAL_BYTES {
                        return Err(StorageError::BackendUnavailable(format!(
                            "Microsoft Graph /delta exceeded cumulative byte budget ({MAX_STORAGE_LIST_TOTAL_BYTES}) for workspace `{}`",
                            mounted.workspace_id
                        )));
                    }
                    total_items = total_items.saturating_add(page.value.len());
                    if total_items > MAX_STORAGE_LIST_ITEMS {
                        return Err(StorageError::BackendUnavailable(format!(
                            "Microsoft Graph /delta exceeded maximum item limit ({MAX_STORAGE_LIST_ITEMS}) for workspace `{}`",
                            mounted.workspace_id
                        )));
                    }
                    collected_items.extend(page.value);
                    if let Some(next) = page.next_link {
                        let _ = self.ensure_same_graph_origin(&next)?;
                        if !visited_links.insert(next.clone()) {
                            return Err(StorageError::BackendUnavailable(format!(
                                "Microsoft Graph /delta returned cyclic @odata.nextLink for workspace `{}`",
                                mounted.workspace_id
                            )));
                        }
                        current_url = next;
                    } else {
                        let new_delta_link = match page.delta_link {
                            Some(delta) => {
                                let _ = self.ensure_same_graph_origin(&delta)?;
                                Some(delta)
                            }
                            None => None,
                        };
                        return Ok(DeltaFetchOutcome::Items {
                            items: collected_items,
                            delta_link: new_delta_link,
                        });
                    }
                }
                StatusCode::NOT_FOUND => return Ok(DeltaFetchOutcome::WorkspaceMissing),
                StatusCode::GONE => return Ok(DeltaFetchOutcome::ResyncRequired),
                status => return Err(map_unexpected_graph_status("delta", status, None)),
            }
        }
    }

    async fn poll_mounted_delta(
        &self,
        mounted: &Arc<MountedOneDriveWorkspace>,
    ) -> Result<Vec<SyncEvent>, StorageError> {
        let _poll_guard = mounted.delta_poll_lock.lock().await;
        let mut reset_attempted = false;

        loop {
            let start_url = {
                let state = mounted
                    .delta_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                state
                    .delta_link
                    .clone()
                    .unwrap_or_else(|| self.workspace_delta_url(&mounted.workspace_id))
            };

            let outcome = match self.fetch_delta_pages(mounted, start_url).await {
                Ok(out) => out,
                Err(err) => {
                    let posture = match &err {
                        StorageError::Offline(_) => SyncState::Offline,
                        _ => SyncState::Error(err.to_string()),
                    };
                    let wakers = transition_workspace_posture(mounted, posture);
                    wake_all(wakers);
                    return Err(err);
                }
            };

            match outcome {
                DeltaFetchOutcome::WorkspaceMissing => {
                    let (emitted, wakers) = recover_workspace_synced_if_needed(mounted);
                    wake_all(wakers);
                    return Ok(emitted);
                }
                DeltaFetchOutcome::ResyncRequired if !reset_attempted => {
                    reset_attempted = true;
                    let mut state = mounted
                        .delta_state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    state.delta_link = None;
                }
                DeltaFetchOutcome::ResyncRequired => {
                    let err = map_unexpected_graph_status("delta", StatusCode::GONE, None);
                    let wakers =
                        transition_workspace_posture(mounted, SyncState::Error(err.to_string()));
                    wake_all(wakers);
                    return Err(err);
                }
                DeltaFetchOutcome::Items { items, delta_link } => {
                    let (emitted, wakers) =
                        apply_delta_batch(mounted, items, delta_link, reset_attempted);
                    wake_all(wakers);
                    return Ok(emitted);
                }
            }
        }
    }

    fn ensure_delta_poller_started(self: &Arc<Self>, mounted: &Arc<MountedOneDriveWorkspace>) {
        if !self.config.auto_poll_delta {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };

        let mut task_slot = mounted
            .poller_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if task_slot.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }

        let weak_inner = Arc::downgrade(self);
        let weak_mounted = Arc::downgrade(mounted);
        let base_interval = self.config.delta_poll_interval;
        let max_backoff = self.config.max_backoff;

        let join = handle.spawn(async move {
            let mut consecutive_failures = 0_u32;
            loop {
                let delay = if consecutive_failures == 0 {
                    base_interval
                } else {
                    exponential_backoff(base_interval, consecutive_failures, max_backoff)
                };
                tokio::time::sleep(delay).await;

                let (Some(inner), Some(ws)) = (weak_inner.upgrade(), weak_mounted.upgrade()) else {
                    return;
                };

                // Stop immediately if this workspace mount is no longer active.
                let still_mounted = inner
                    .workspaces
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&ws.workspace_id)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &ws));
                if !still_mounted {
                    return;
                }

                match inner.poll_mounted_delta(&ws).await {
                    Ok(_) => consecutive_failures = 0,
                    Err(err) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        tracing::debug!(
                            workspace_id = %ws.workspace_id,
                            consecutive_failures,
                            error = %err,
                            "OneDrive background /delta poll failed; applying backoff"
                        );
                    }
                }
            }
        });

        *task_slot = Some(join);
    }
}

enum DeltaFetchOutcome {
    Items {
        items: Vec<GraphDriveItem>,
        delta_link: Option<String>,
    },
    WorkspaceMissing,
    ResyncRequired,
}

// ============================================================================
// StorageBackend Implementation
// ============================================================================

impl StorageBackend for OneDriveStorageBackend {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let mut guard = self
                .inner
                .workspaces
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.contains_key(workspace_id) {
                return Ok(());
            }
            let mounted = Arc::new(MountedOneDriveWorkspace {
                workspace_id: workspace_id.clone(),
                delta_poll_lock: AsyncMutex::new(()),
                delta_state: Mutex::new(DeltaWorkspaceState::new()),
                broker: WorkspaceEventBroker::new(
                    workspace_id.clone(),
                    self.inner.config.event_capacity,
                ),
                poller_task: Mutex::new(None),
            });
            guard.insert(workspace_id.clone(), mounted);
            Ok(())
        })
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let removed = self
                .inner
                .workspaces
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(workspace_id);
            if let Some(mounted) = removed {
                mounted.abort_poller();
                wake_all(mounted.broker.close_locked());
            }
            Ok(())
        })
    }

    fn mounted_workspaces(&self) -> BoxFuture<'_, Result<Vec<WorkspaceId>, StorageError>> {
        Box::pin(async move {
            let guard = self
                .inner
                .workspaces
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            Ok(guard.keys().cloned().collect())
        })
    }

    fn is_workspace_mounted<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<bool, StorageError>> {
        Box::pin(async move {
            let guard = self
                .inner
                .workspaces
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            Ok(guard.contains_key(workspace_id))
        })
    }

    fn get_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>> {
        Box::pin(async move {
            let _mounted = self.get_mounted(&address.workspace_id)?;

            let Some(item) = self.fetch_item_metadata(address).await? else {
                return Err(StorageError::NotFound {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                });
            };

            let resp = if let Some(ref download_url) = item.download_url {
                self.inner.send_preauth_download(download_url).await?
            } else {
                let content_url = self.inner.blob_content_url(address);
                let initial = self
                    .inner
                    .send_graph_request(Method::GET, &content_url, false, |req| req)
                    .await?;
                if matches!(
                    initial.status(),
                    StatusCode::MOVED_PERMANENTLY
                        | StatusCode::FOUND
                        | StatusCode::SEE_OTHER
                        | StatusCode::TEMPORARY_REDIRECT
                ) {
                    let loc = initial
                        .headers()
                        .get(LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            StorageError::BackendUnavailable(format!(
                                "Microsoft Graph content redirect for `{address}` omitted Location header"
                            ))
                        })?;
                    let base = Url::parse(&content_url).map_err(|_| {
                        StorageError::BackendUnavailable("invalid content URL".to_owned())
                    })?;
                    let resolved = base.join(loc).map_err(|_| {
                        StorageError::BackendUnavailable(format!(
                            "Microsoft Graph content redirect for `{address}` had malformed Location"
                        ))
                    })?;
                    let validated = parse_preauth_url(
                        resolved.as_str(),
                        self.inner.config.allow_insecure_http,
                    )?;
                    self.inner.send_preauth_download(validated.as_str()).await?
                } else {
                    initial
                }
            };

            match resp.status() {
                StatusCode::OK => {
                    let fallback_etag = extract_etag_header(resp.headers());
                    let metadata = drive_item_to_metadata(
                        &address.workspace_id,
                        &address.blob_id,
                        &item,
                        fallback_etag.as_deref(),
                    )?;
                    let stream = BlobStream::from_stream(HttpResponseChunkStream::new(
                        resp,
                        self.inner.config.read_chunk_size,
                    ));
                    Ok(BlobObject::new(metadata, stream))
                }
                StatusCode::NOT_FOUND => Err(StorageError::NotFound {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                }),
                status => Err(map_unexpected_graph_status(
                    "get_blob",
                    status,
                    Some(address),
                )),
            }
        })
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        Box::pin(async move {
            let mounted = self.get_mounted(&address.workspace_id)?;
            let simple_limit = self.inner.config.simple_upload_limit_bytes;

            // Buffer small payloads up to `simple_upload_limit_bytes` in memory and spill
            // larger blobs to an auto-cleaned temporary file so RAM usage stays bounded
            // and mid-stream failures never initiate partial remote uploads.
            let staged = stage_blob_stream(stream, simple_limit).await?;

            // Re-check mount ownership in case the workspace was unmounted while streaming.
            let current = self.get_mounted(&address.workspace_id)?;
            if !Arc::ptr_eq(&current, &mounted) {
                return Err(StorageError::WorkspaceNotMounted(
                    address.workspace_id.as_str().to_owned(),
                ));
            }

            match staged {
                StagedPayload::InMemory(bytes) => {
                    self.upload_simple(&mounted, address, bytes, &condition)
                        .await
                }
                StagedPayload::SpilledFile {
                    file,
                    _guard,
                    total_len,
                } => {
                    self.upload_via_session_from_file(
                        &mounted, address, file, total_len, &condition,
                    )
                    .await
                }
            }
        })
    }

    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let mounted = self.get_mounted(&address.workspace_id)?;
            let url = self.inner.blob_item_delete_url(address);
            let if_match_val = match expected_version {
                Some(token) => Some(header_value_from_str(token.as_str())?),
                None => None,
            };

            let resp = self
                .inner
                .send_graph_request(Method::DELETE, &url, true, |mut req| {
                    if let Some(ref etag) = if_match_val {
                        req = req.header(IF_MATCH, etag.clone());
                    }
                    req
                })
                .await?;

            match resp.status() {
                StatusCode::NO_CONTENT | StatusCode::OK => {
                    record_and_publish_delete(&mounted, &address.blob_id, expected_version);
                    Ok(())
                }
                StatusCode::NOT_FOUND => Err(StorageError::NotFound {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                }),
                StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => {
                    let actual = self.best_effort_current_version(address).await;
                    let condition = match expected_version {
                        Some(tok) => WriteCondition::IfMatch(tok.clone()),
                        None => WriteCondition::Any,
                    };
                    Err(publish_and_build_conflict(
                        &mounted, address, &condition, actual,
                    ))
                }
                status => Err(map_unexpected_graph_status(
                    "delete_blob",
                    status,
                    Some(address),
                )),
            }
        })
    }

    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        Box::pin(async move {
            let _mounted = self.get_mounted(workspace_id)?;
            let mut next_url = self.inner.workspace_children_url(workspace_id);
            let mut blobs: BTreeMap<BlobId, BlobMetadata> = BTreeMap::new();
            let mut visited_links: BTreeSet<String> = BTreeSet::new();
            visited_links.insert(next_url.clone());
            let mut pages = 0_usize;
            let mut total_items = 0_usize;
            let mut cumulative_bytes = 0_usize;

            loop {
                if pages >= MAX_GRAPH_PAGINATION_PAGES {
                    return Err(StorageError::BackendUnavailable(format!(
                        "Microsoft Graph /children exceeded maximum page limit ({MAX_GRAPH_PAGINATION_PAGES}) for workspace `{workspace_id}`"
                    )));
                }
                pages += 1;

                let resp = self
                    .inner
                    .send_graph_request(Method::GET, &next_url, true, |req| {
                        req.header(ACCEPT, "application/json")
                    })
                    .await?;

                match resp.status() {
                    StatusCode::OK => {
                        let (page, page_bytes): (GraphCollectionResponse, usize) =
                            read_json_bounded(
                                resp,
                                MAX_STORAGE_LIST_PAGE_BYTES,
                                "Microsoft Graph /children page",
                            )
                            .await?;
                        cumulative_bytes = cumulative_bytes.saturating_add(page_bytes);
                        if cumulative_bytes > MAX_STORAGE_LIST_TOTAL_BYTES {
                            return Err(StorageError::BackendUnavailable(format!(
                                "Microsoft Graph /children exceeded cumulative byte budget ({MAX_STORAGE_LIST_TOTAL_BYTES}) for workspace `{workspace_id}`"
                            )));
                        }
                        total_items = total_items.saturating_add(page.value.len());
                        if total_items > MAX_STORAGE_LIST_ITEMS {
                            return Err(StorageError::BackendUnavailable(format!(
                                "Microsoft Graph /children exceeded maximum item limit ({MAX_STORAGE_LIST_ITEMS}) for workspace `{workspace_id}`"
                            )));
                        }

                        for item in page.value {
                            if item.deleted.is_some() || item.file.is_none() {
                                continue;
                            }
                            let Some(ref raw_name) = item.name else {
                                continue;
                            };
                            let Ok(blob_id) = BlobId::new(raw_name.as_str()) else {
                                continue;
                            };
                            let meta = drive_item_to_metadata(workspace_id, &blob_id, &item, None)?;
                            blobs.insert(blob_id, meta);
                        }

                        if let Some(link) = page.next_link {
                            let _ = self.inner.ensure_same_graph_origin(&link)?;
                            if !visited_links.insert(link.clone()) {
                                return Err(StorageError::BackendUnavailable(format!(
                                    "Microsoft Graph /children returned cyclic @odata.nextLink for workspace `{workspace_id}`"
                                )));
                            }
                            next_url = link;
                        } else {
                            break;
                        }
                    }
                    StatusCode::NOT_FOUND => {
                        return Ok(Vec::new());
                    }
                    status => {
                        return Err(map_unexpected_graph_status("list_blobs", status, None));
                    }
                }
            }

            Ok(blobs.into_values().collect())
        })
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        Box::pin(async move {
            let mounted = self.get_mounted(workspace_id)?;
            let stream = mounted.broker.subscribe();
            self.inner.ensure_delta_poller_started(&mounted);
            Ok(stream)
        })
    }
}

// ============================================================================
// Streaming HTTP Download Adapter (Honors `read_chunk_size` & Scrubs Errors)
// ============================================================================

type HttpChunkReadFuture = BoxFuture<'static, (Response, Result<Option<Bytes>, reqwest::Error>)>;

enum HttpReadState {
    Idle(Option<Response>),
    Reading(HttpChunkReadFuture),
    Done,
}

struct HttpResponseChunkStream {
    state: HttpReadState,
    pending: Bytes,
    read_chunk_size: usize,
}

impl HttpResponseChunkStream {
    const fn new(response: Response, read_chunk_size: usize) -> Self {
        Self {
            state: HttpReadState::Idle(Some(response)),
            pending: Bytes::new(),
            read_chunk_size,
        }
    }
}

impl AsyncByteStream for HttpResponseChunkStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>> {
        let max_chunk = self.read_chunk_size.max(1);

        if !self.pending.is_empty() {
            let take = self.pending.len().min(max_chunk);
            let out = self.pending.split_to(take).to_vec();
            return Poll::Ready(Some(Ok(out)));
        }

        loop {
            match &mut self.state {
                HttpReadState::Done => return Poll::Ready(None),
                HttpReadState::Idle(slot) => {
                    let Some(mut resp) = slot.take() else {
                        self.state = HttpReadState::Done;
                        return Poll::Ready(None);
                    };
                    let fut = Box::pin(async move {
                        let res = resp.chunk().await;
                        (resp, res)
                    });
                    self.state = HttpReadState::Reading(fut);
                }
                HttpReadState::Reading(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready((resp, Ok(Some(mut bytes)))) => {
                        self.state = HttpReadState::Idle(Some(resp));
                        if bytes.is_empty() {
                            continue;
                        }
                        if bytes.len() <= max_chunk {
                            return Poll::Ready(Some(Ok(bytes.to_vec())));
                        }
                        let first = bytes.split_to(max_chunk);
                        self.pending = bytes;
                        return Poll::Ready(Some(Ok(first.to_vec())));
                    }
                    Poll::Ready((_, Ok(None))) => {
                        self.state = HttpReadState::Done;
                        return Poll::Ready(None);
                    }
                    Poll::Ready((_, Err(err))) => {
                        self.state = HttpReadState::Done;
                        return Poll::Ready(Some(Err(StorageError::StreamError(format!(
                            "failed streaming ciphertext chunk from OneDrive: {}",
                            sanitize_reqwest_error(&err)
                        )))));
                    }
                },
            }
        }
    }
}

// ============================================================================
// Delta Reconciliation & SyncEvent Normalization Helpers
// ============================================================================

fn transition_workspace_posture(
    mounted: &MountedOneDriveWorkspace,
    new_state: SyncState,
) -> Vec<core::task::Waker> {
    let mut state = mounted
        .delta_state
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if state.workspace_state == new_state {
        return Vec::new();
    }
    state.workspace_state = new_state.clone();
    let (_, wakers) = mounted
        .broker
        .publish_locked(None, new_state, None, None, now_epoch_ms());
    wakers
}

fn recover_workspace_synced_if_needed(
    mounted: &MountedOneDriveWorkspace,
) -> (Vec<SyncEvent>, Vec<core::task::Waker>) {
    let mut state = mounted
        .delta_state
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if state.workspace_state == SyncState::Synced {
        return (Vec::new(), Vec::new());
    }
    state.workspace_state = SyncState::Synced;
    let (evt, wakers) =
        mounted
            .broker
            .publish_locked(None, SyncState::Synced, None, None, now_epoch_ms());
    (vec![evt], wakers)
}

fn apply_delta_batch(
    mounted: &MountedOneDriveWorkspace,
    items: Vec<GraphDriveItem>,
    new_delta_link: Option<String>,
    is_full_resync: bool,
) -> (Vec<SyncEvent>, Vec<core::task::Waker>) {
    let mut emitted = Vec::new();
    let mut wakers = Vec::new();
    let ts = now_epoch_ms();
    let mut seen_blobs: BTreeSet<BlobId> = BTreeSet::new();
    let mut seen_conflicts: BTreeMap<BlobId, BTreeSet<String>> = BTreeMap::new();

    let mut state = mounted
        .delta_state
        .lock()
        .unwrap_or_else(PoisonError::into_inner);

    if let Some(link) = new_delta_link {
        state.delta_link = Some(link);
    }

    if state.workspace_state != SyncState::Synced {
        state.workspace_state = SyncState::Synced;
        let (evt, w) = mounted
            .broker
            .publish_locked(None, SyncState::Synced, None, None, ts);
        emitted.push(evt);
        wakers.extend(w);
    }

    for item in items {
        if item.deleted.is_some() {
            handle_delta_deleted_item(mounted, &mut state, &item, ts, &mut emitted, &mut wakers);
            continue;
        }
        if item.file.is_none() {
            continue;
        }
        let Some(ref raw_name) = item.name else {
            continue;
        };

        // Check conflict artifact patterns first (e.g., `<blob-id>_conflict-<suffix>` or `<blob-id> (1)`).
        if let Some((orig_id, opaque_conflict_id)) = parse_onedrive_conflict_filename(raw_name) {
            handle_delta_conflict_upsert(
                mounted,
                &mut state,
                &item,
                raw_name,
                orig_id,
                opaque_conflict_id,
                ts,
                &mut seen_blobs,
                &mut seen_conflicts,
                &mut emitted,
                &mut wakers,
            );
            continue;
        }

        let Ok(blob_id) = BlobId::new(raw_name.as_str()) else {
            continue;
        };
        let Ok(meta) = drive_item_to_metadata(&mounted.workspace_id, &blob_id, &item, None) else {
            continue;
        };

        seen_blobs.insert(blob_id.clone());
        if let Some(ref item_id) = item.id {
            state.item_id_index.insert(item_id.clone(), blob_id.clone());
        }

        let changed = state
            .known_blobs
            .get(&blob_id)
            .is_none_or(|prev| prev.version != meta.version || prev.size_bytes != meta.size_bytes);
        if changed {
            let version = meta.version.clone();
            state.known_blobs.insert(blob_id.clone(), meta);
            let (evt, w) = mounted.broker.publish_locked(
                Some(blob_id),
                SyncState::Synced,
                Some(version),
                None,
                ts,
            );
            emitted.push(evt);
            wakers.extend(w);
        }
    }

    if is_full_resync {
        prune_vanished_after_full_resync(
            mounted,
            &mut state,
            &seen_blobs,
            &seen_conflicts,
            ts,
            &mut emitted,
            &mut wakers,
        );
    }

    (emitted, wakers)
}

#[allow(clippy::too_many_arguments)]
fn handle_delta_conflict_upsert(
    mounted: &MountedOneDriveWorkspace,
    state: &mut DeltaWorkspaceState,
    item: &GraphDriveItem,
    raw_name: &str,
    orig_id: BlobId,
    opaque_conflict_id: Option<BlobId>,
    ts: u64,
    seen_blobs: &mut BTreeSet<BlobId>,
    seen_conflicts: &mut BTreeMap<BlobId, BTreeSet<String>>,
    emitted: &mut Vec<SyncEvent>,
    wakers: &mut Vec<core::task::Waker>,
) {
    let conflict_version = extract_item_version(item, None).ok();
    let local_version = state.known_blobs.get(&orig_id).map(|m| m.version.clone());

    seen_conflicts
        .entry(orig_id.clone())
        .or_default()
        .insert(raw_name.to_owned());

    if let Some(ref item_id) = item.id {
        state
            .conflict_item_id_index
            .insert(item_id.clone(), (orig_id.clone(), raw_name.to_owned()));
    }

    let newly_tracked = state
        .active_conflicts
        .entry(orig_id.clone())
        .or_default()
        .insert(raw_name.to_owned());

    if let Some(ref conflict_blob_id) = opaque_conflict_id
        && let Ok(conflict_meta) =
            drive_item_to_metadata(&mounted.workspace_id, conflict_blob_id, item, None)
    {
        seen_blobs.insert(conflict_blob_id.clone());
        if let Some(ref item_id) = item.id {
            state
                .item_id_index
                .insert(item_id.clone(), conflict_blob_id.clone());
        }
        state
            .known_blobs
            .insert(conflict_blob_id.clone(), conflict_meta);
    }

    if newly_tracked {
        let mut detail = ConflictDetail::new(local_version, conflict_version.clone());
        if let Some(conflict_blob_id) = opaque_conflict_id {
            detail = detail.with_conflicting_blob_id(conflict_blob_id);
        }
        let (evt, w) = mounted.broker.publish_locked(
            Some(orig_id),
            SyncState::Conflict,
            conflict_version,
            Some(detail),
            ts,
        );
        emitted.push(evt);
        wakers.extend(w);
    }
}

/// Prunes stale entries from `known_blobs` and `active_conflicts` that were absent
/// from a full `/delta` resync snapshot (e.g. deleted during a `410 Gone` gap).
fn prune_vanished_after_full_resync(
    mounted: &MountedOneDriveWorkspace,
    state: &mut DeltaWorkspaceState,
    seen_blobs: &BTreeSet<BlobId>,
    seen_conflicts: &BTreeMap<BlobId, BTreeSet<String>>,
    ts: u64,
    emitted: &mut Vec<SyncEvent>,
    wakers: &mut Vec<core::task::Waker>,
) {
    // 1. Prune vanished conflicts first and track origins whose conflict set became empty.
    let mut resolved_conflict_origins: Vec<BlobId> = Vec::new();
    let existing_conflict_origins: Vec<BlobId> = state.active_conflicts.keys().cloned().collect();
    for orig_id in existing_conflict_origins {
        let live_names = seen_conflicts.get(&orig_id);
        let became_empty = if let Some(tracked) = state.active_conflicts.get_mut(&orig_id) {
            tracked.retain(|name| live_names.is_some_and(|live| live.contains(name)));
            tracked.is_empty()
        } else {
            false
        };
        if became_empty {
            state.active_conflicts.remove(&orig_id);
            resolved_conflict_origins.push(orig_id);
        }
    }
    state.conflict_item_id_index.retain(|_, (orig_id, name)| {
        state
            .active_conflicts
            .get(orig_id)
            .is_some_and(|names| names.contains(name))
    });

    // 2. Prune vanished blobs and emit deletion convergence events.
    let vanished_blobs: Vec<BlobId> = state
        .known_blobs
        .keys()
        .filter(|id| !seen_blobs.contains(*id))
        .cloned()
        .collect();
    for blob_id in vanished_blobs {
        let _ = state.known_blobs.remove(&blob_id);
        state.item_id_index.retain(|_, v| v != &blob_id);
        if parse_onedrive_conflict_filename(blob_id.as_str()).is_none() {
            let (evt, w) =
                mounted
                    .broker
                    .publish_locked(Some(blob_id), SyncState::Synced, None, None, ts);
            emitted.push(evt);
            wakers.extend(w);
        }
    }

    // 3. Emit Synced for original blobs whose conflicts all vanished while the blob remains.
    for orig_id in resolved_conflict_origins {
        if let Some(orig_meta) = state.known_blobs.get(&orig_id) {
            let (evt, w) = mounted.broker.publish_locked(
                Some(orig_id),
                SyncState::Synced,
                Some(orig_meta.version.clone()),
                None,
                ts,
            );
            emitted.push(evt);
            wakers.extend(w);
        }
    }
}

fn handle_delta_deleted_item(
    mounted: &MountedOneDriveWorkspace,
    state: &mut DeltaWorkspaceState,
    item: &GraphDriveItem,
    ts: u64,
    emitted: &mut Vec<SyncEvent>,
    wakers: &mut Vec<core::task::Waker>,
) {
    // Check conflict index by Graph `item.id` first so nameless deleted conflict tombstones
    // cleanly clear `active_conflicts` (including non-opaque rename copies like `blob (1)`).
    let indexed_conflict = item
        .id
        .as_deref()
        .and_then(|id| state.conflict_item_id_index.remove(id));

    let resolved_blob_id = item
        .name
        .as_deref()
        .and_then(|name| BlobId::new(name).ok())
        .or_else(|| {
            item.id
                .as_deref()
                .and_then(|id| state.item_id_index.remove(id))
        });

    if let Some(ref item_id) = item.id {
        let _ = state.item_id_index.remove(item_id);
    }

    let conflict_entry = indexed_conflict.or_else(|| {
        let raw_name = item.name.as_deref()?;
        let (orig_id, _) = parse_onedrive_conflict_filename(raw_name)?;
        Some((orig_id, raw_name.to_owned()))
    });

    if let Some((orig_id, raw_name)) = conflict_entry {
        state
            .conflict_item_id_index
            .retain(|_, (o, n)| !(o == &orig_id && n == &raw_name));
        if let Some(set) = state.active_conflicts.get_mut(&orig_id) {
            set.remove(&raw_name);
            if set.is_empty() {
                state.active_conflicts.remove(&orig_id);
                let orig_ver = state.known_blobs.get(&orig_id).map(|m| m.version.clone());
                let (evt, w) = mounted.broker.publish_locked(
                    Some(orig_id),
                    SyncState::Synced,
                    orig_ver,
                    None,
                    ts,
                );
                emitted.push(evt);
                wakers.extend(w);
            }
        }
        if let Some(conflict_blob) = resolved_blob_id {
            let _ = state.known_blobs.remove(&conflict_blob);
        }
        return;
    }

    if let Some(blob_id) = resolved_blob_id
        && state.known_blobs.remove(&blob_id).is_some()
    {
        let (evt, w) =
            mounted
                .broker
                .publish_locked(Some(blob_id), SyncState::Synced, None, None, ts);
        emitted.push(evt);
        wakers.extend(w);
    }
}

fn record_and_publish_write(
    mounted: &MountedOneDriveWorkspace,
    blob_id: &BlobId,
    meta: &BlobMetadata,
    graph_item_id: Option<&str>,
) {
    let previous = {
        let mut state = mounted
            .delta_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prev = state
            .known_blobs
            .insert(blob_id.clone(), meta.clone())
            .map(|m| m.version);
        if let Some(item_id) = graph_item_id {
            state
                .item_id_index
                .insert(item_id.to_owned(), blob_id.clone());
        }
        prev
    };

    let ts = now_epoch_ms();
    let (_, w1) = mounted.broker.publish_locked(
        Some(blob_id.clone()),
        SyncState::Syncing,
        previous,
        None,
        ts,
    );
    let (_, w2) = mounted.broker.publish_locked(
        Some(blob_id.clone()),
        SyncState::Synced,
        Some(meta.version.clone()),
        None,
        now_epoch_ms(),
    );
    wake_all(w1);
    wake_all(w2);
}

fn record_and_publish_delete(
    mounted: &MountedOneDriveWorkspace,
    blob_id: &BlobId,
    expected_version: Option<&VersionToken>,
) {
    let previous = {
        let mut state = mounted
            .delta_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let removed = state.known_blobs.remove(blob_id).map(|m| m.version);
        state.item_id_index.retain(|_, v| v != blob_id);
        removed.or_else(|| expected_version.cloned())
    };

    let ts = now_epoch_ms();
    let (_, w1) = mounted.broker.publish_locked(
        Some(blob_id.clone()),
        SyncState::Syncing,
        previous,
        None,
        ts,
    );
    let (_, w2) = mounted.broker.publish_locked(
        Some(blob_id.clone()),
        SyncState::Synced,
        None,
        None,
        now_epoch_ms(),
    );
    wake_all(w1);
    wake_all(w2);
}

fn publish_and_build_conflict(
    mounted: &MountedOneDriveWorkspace,
    address: &BlobAddress,
    condition: &WriteCondition,
    actual: Option<VersionToken>,
) -> StorageError {
    let expected_tok = match condition {
        WriteCondition::IfMatch(tok) => Some(tok.clone()),
        WriteCondition::Any | WriteCondition::IfNotExists => None,
    };
    let detail = ConflictDetail::new(expected_tok.clone(), actual.clone());
    let (_, wakers) = mounted.broker.publish_locked(
        Some(address.blob_id.clone()),
        SyncState::Conflict,
        actual.clone(),
        Some(detail),
        now_epoch_ms(),
    );
    wake_all(wakers);

    StorageError::Conflict {
        workspace_id: address.workspace_id.as_str().to_owned(),
        blob_id: address.blob_id.as_str().to_owned(),
        expected: expected_tok.map(VersionToken::into_inner),
        actual: actual.map(VersionToken::into_inner),
    }
}

// ============================================================================
// HTTP, URL, ETag, and Retry-After Utility Helpers
// ============================================================================

fn parse_http_url(raw: &str, allow_insecure_http: bool) -> Result<Url, StorageError> {
    let parsed = Url::parse(raw).map_err(|err| {
        StorageError::BackendUnavailable(format!(
            "invalid OneDrive HTTP URL `{}`: {err}",
            redact_url_sensitive(raw)
        ))
    })?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_insecure_http => Ok(parsed),
        "http" => Err(StorageError::BackendUnavailable(
            "refusing insecure http:// OneDrive URL; set allow_insecure_http=true only for local mock testing"
                .to_owned(),
        )),
        scheme => Err(StorageError::BackendUnavailable(format!(
            "unsupported OneDrive URL scheme `{scheme}`"
        ))),
    }
}

fn is_loopback_host(url: &Url) -> bool {
    let Some(raw_host) = url.host_str() else {
        return false;
    };
    if raw_host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let ip_candidate = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    ip_candidate
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_allowlisted_onedrive_transfer_host(url: &Url) -> bool {
    const ALLOWED_SUFFIXES: &[&str] = &[
        ".sharepoint.com",
        ".sharepoint.us",
        ".sharepoint-mil.us",
        ".sharepoint.cn",
        ".sharepoint.de",
        ".sharepointonline.com",
        ".1drv.com",
        ".storage.live.com",
        ".livefilestore.com",
        ".onedrive.live.com",
        ".svc.ms",
    ];

    let Some(raw_host) = url.host_str() else {
        return false;
    };
    if raw_host.is_empty()
        || raw_host.starts_with('[')
        || raw_host.starts_with('.')
        || raw_host.ends_with('.')
        || raw_host.contains("..")
        || raw_host.parse::<std::net::IpAddr>().is_ok()
        || !raw_host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }

    let host = raw_host.to_ascii_lowercase();
    if matches!(
        host.as_str(),
        "graph.microsoft.com"
            | "graph.microsoft.us"
            | "dod-graph.microsoft.us"
            | "microsoftgraph.chinacloudapi.cn"
            | "graph.microsoft.de"
            | "api.onedrive.com"
            | "onedrive.live.com"
            | "storage.live.com"
    ) {
        return true;
    }

    ALLOWED_SUFFIXES
        .iter()
        .any(|suffix| host.len() > suffix.len() && host.ends_with(suffix))
}

fn parse_preauth_url(raw: &str, allow_insecure_http: bool) -> Result<Url, StorageError> {
    let parsed = Url::parse(raw).map_err(|_| {
        StorageError::BackendUnavailable(format!(
            "invalid pre-authenticated OneDrive transfer URL `{}`",
            redact_url_sensitive(raw)
        ))
    })?;
    if parsed.host_str().is_none() {
        return Err(StorageError::BackendUnavailable(
            "pre-authenticated OneDrive URL omitted host".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(StorageError::BackendUnavailable(
            "refusing pre-authenticated OneDrive URL containing embedded userinfo".to_owned(),
        ));
    }

    match parsed.scheme() {
        "https" => {
            if allow_insecure_http && is_loopback_host(&parsed) {
                return Ok(parsed);
            }
            if parsed.port_or_known_default() != Some(443) {
                return Err(StorageError::BackendUnavailable(format!(
                    "refusing pre-authenticated OneDrive transfer URL with non-default port `{}`",
                    redact_url_sensitive(raw)
                )));
            }
            if !is_allowlisted_onedrive_transfer_host(&parsed) {
                return Err(StorageError::BackendUnavailable(format!(
                    "refusing pre-authenticated OneDrive transfer URL with non-allowlisted origin `{}`",
                    redact_url_sensitive(raw)
                )));
            }
            Ok(parsed)
        }
        "http" => {
            if !allow_insecure_http {
                return Err(StorageError::BackendUnavailable(
                    "refusing insecure http:// OneDrive URL; set allow_insecure_http=true only for local mock testing"
                        .to_owned(),
                ));
            }
            if !is_loopback_host(&parsed) {
                return Err(StorageError::BackendUnavailable(format!(
                    "refusing non-loopback insecure http:// pre-authenticated OneDrive transfer URL `{}`",
                    redact_url_sensitive(raw)
                )));
            }
            Ok(parsed)
        }
        scheme => Err(StorageError::BackendUnavailable(format!(
            "unsupported OneDrive URL scheme `{scheme}`"
        ))),
    }
}

fn is_same_origin(base: &Url, target: &Url) -> bool {
    base.scheme() == target.scheme()
        && base.host_str() == target.host_str()
        && base.port_or_known_default() == target.port_or_known_default()
}

/// Strips userinfo (`user:pass@`), query strings (`?...`), and fragments (`#...`) from a URL
/// before logging or formatting errors so pre-authenticated upload/download/delta tokens
/// and embedded credentials are never leaked.
fn redact_url_sensitive(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw) {
        parsed.set_query(None);
        parsed.set_fragment(None);
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        return parsed.into();
    }
    let without_query = raw.split('?').next().unwrap_or(raw);
    let without_frag = without_query.split('#').next().unwrap_or(without_query);
    without_frag.to_owned()
}

fn build_bearer_header(token: &BearerToken) -> Result<HeaderValue, StorageError> {
    let formatted = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
    let mut header = HeaderValue::from_str(&formatted).map_err(|_| {
        StorageError::BackendUnavailable(
            "failed to encode OAuth bearer Authorization header".to_owned(),
        )
    })?;
    header.set_sensitive(true);
    Ok(header)
}

fn header_value_from_str(val: &str) -> Result<HeaderValue, StorageError> {
    HeaderValue::from_str(val).map_err(|_| {
        StorageError::InvalidVersionToken(
            "optimistic concurrency version token contains invalid HTTP header bytes".to_owned(),
        )
    })
}

fn extract_etag_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn extract_item_version(
    item: &GraphDriveItem,
    fallback_etag: Option<&str>,
) -> Result<VersionToken, StorageError> {
    let raw = item
        .etag
        .as_deref()
        .or(fallback_etag)
        .or(item.ctag.as_deref())
        .or(item.id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            StorageError::InvalidVersionToken(
                "Microsoft Graph DriveItem omitted eTag/cTag version token".to_owned(),
            )
        })?;
    VersionToken::new(raw)
}

fn parse_graph_timestamp_ms(raw: Option<&str>) -> u64 {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .and_then(|dt| u64::try_from(dt.timestamp_millis()).ok())
        .unwrap_or_else(now_epoch_ms)
}

fn drive_item_to_metadata(
    workspace_id: &WorkspaceId,
    blob_id: &BlobId,
    item: &GraphDriveItem,
    fallback_etag: Option<&str>,
) -> Result<BlobMetadata, StorageError> {
    let version = extract_item_version(item, fallback_etag)?;
    let size_bytes = item.size.unwrap_or(0);
    let updated_at_ms = parse_graph_timestamp_ms(item.last_modified_date_time.as_deref());
    Ok(BlobMetadata {
        workspace_id: workspace_id.clone(),
        id: blob_id.clone(),
        size_bytes,
        version,
        updated_at_ms,
        hydration: BlobHydrationState::Hydrated,
    })
}

fn parse_retry_after_header(headers: &HeaderMap, max_backoff: Duration) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(seconds) = raw.parse::<u64>() {
        return Some(Duration::from_secs(seconds).min(max_backoff));
    }
    if let Ok(http_date) = DateTime::parse_from_rfc2822(raw) {
        let now = Utc::now();
        let target = http_date.with_timezone(&Utc);
        let secs = (target - now).num_seconds();
        let dur = u64::try_from(secs).map_or(Duration::ZERO, Duration::from_secs);
        return Some(dur.min(max_backoff));
    }
    None
}

fn exponential_backoff(initial: Duration, attempt: u32, max_backoff: Duration) -> Duration {
    let shift = attempt.min(16);
    let multiplier = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
    initial.saturating_mul(multiplier).min(max_backoff)
}

fn compute_retry_delay(
    headers: &HeaderMap,
    attempt: u32,
    initial_backoff: Duration,
    max_backoff: Duration,
) -> Duration {
    parse_retry_after_header(headers, max_backoff)
        .unwrap_or_else(|| exponential_backoff(initial_backoff, attempt, max_backoff))
}

fn classify_transport_error(err: &reqwest::Error) -> StorageError {
    if err.is_connect() || err.is_timeout() {
        StorageError::Offline(format!(
            "Microsoft Graph endpoint unreachable or timed out: {}",
            sanitize_reqwest_error(err)
        ))
    } else {
        StorageError::Io(format!(
            "Microsoft Graph transport error: {}",
            sanitize_reqwest_error(err)
        ))
    }
}

fn sanitize_reqwest_error(err: &reqwest::Error) -> String {
    let mut cleaned = err.to_string();
    if let Some(url) = err.url() {
        let raw_url = url.as_str();
        let redacted = redact_url_sensitive(raw_url);
        if raw_url != redacted {
            cleaned = cleaned.replace(raw_url, &redacted);
        }
    }
    cleaned
}

fn map_unexpected_graph_status(
    operation: &str,
    status: StatusCode,
    address: Option<&BlobAddress>,
) -> StorageError {
    let target = address.map_or_else(String::new, |addr| format!(" for `{addr}`"));
    match status {
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
            StorageError::Offline(format!(
                "Microsoft Graph `{operation}`{target} unavailable (HTTP {})",
                status.as_u16()
            ))
        }
        _ => StorageError::BackendUnavailable(format!(
            "Microsoft Graph `{operation}`{target} failed with HTTP {}",
            status.as_u16()
        )),
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn bearer_token_redacts_debug_marks_header_sensitive_and_rejects_injection() {
        let secret = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.super-secret-token";
        let token = BearerToken::new(secret).unwrap();
        assert_eq!(token.expose_secret(), secret);

        let debug_out = format!("{token:?}");
        assert_eq!(debug_out, "BearerToken(\"[REDACTED]\")");
        assert!(!debug_out.contains("super-secret-token"));

        let hdr = build_bearer_header(&token).unwrap();
        assert!(hdr.is_sensitive());
        let mut map = HeaderMap::new();
        map.insert(AUTHORIZATION, hdr);
        let map_debug = format!("{map:?}");
        assert!(!map_debug.contains("super-secret-token"));

        let provider = StaticBearerTokenProvider::new(token);
        let provider_debug = format!("{provider:?}");
        assert!(provider_debug.contains("[REDACTED]"));
        assert!(!provider_debug.contains("super-secret-token"));

        for bad in ["", "has space", "line\r\nInjected: yes", "tab\there"] {
            assert!(
                BearerToken::new(bad).is_err(),
                "expected invalid token `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn config_validates_tls_clean_urls_chunk_alignment_and_paths() {
        let ws = WorkspaceId::new("ws_0194f1e0-884c").unwrap();
        let blob = BlobId::new("blob_9f86d081-aabb").unwrap();
        let addr = BlobAddress::new(ws.clone(), blob);

        let cfg = OneDriveConfig::new();
        assert!(cfg.validate().is_ok());
        assert!(!cfg.allow_insecure_http);
        assert_eq!(cfg.workspace_relative_path(&ws), "/Veil/ws_0194f1e0-884c");
        assert_eq!(
            cfg.blob_relative_path(&addr),
            "/Veil/ws_0194f1e0-884c/blob_9f86d081-aabb"
        );

        let gov_cfg = OneDriveConfig::new()
            .with_graph_base_url("https://graph.microsoft.us/v1.0")
            .with_drive_target(OneDriveDriveTarget::DriveId("b!drive_123".to_owned()))
            .with_root_path("/OrgVault/Veil")
            .with_upload_chunk_size(ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT);
        assert!(gov_cfg.validate().is_ok());
        assert_eq!(
            gov_cfg.blob_relative_path(&addr),
            "/OrgVault/Veil/ws_0194f1e0-884c/blob_9f86d081-aabb"
        );

        // Cleartext http:// rejected by default; accepted only with explicit opt-in.
        assert!(
            OneDriveConfig::new()
                .with_graph_base_url("http://127.0.0.1:8080/v1.0")
                .validate()
                .is_err()
        );
        assert!(
            OneDriveConfig::new()
                .with_graph_base_url("http://127.0.0.1:8080/v1.0")
                .with_allow_insecure_http(true)
                .validate()
                .is_ok()
        );

        // Reject query, fragment, embedded credentials, bad schemes, and traversal paths.
        for bad_url in [
            "ftp://graph.microsoft.com/v1.0",
            "https://graph.microsoft.com/v1.0?foo=bar",
            "https://graph.microsoft.com/v1.0#frag",
            "https://user:pass@graph.microsoft.com/v1.0",
        ] {
            assert!(
                OneDriveConfig::new()
                    .with_graph_base_url(bad_url)
                    .validate()
                    .is_err(),
                "expected invalid graph_base_url `{bad_url}` to be rejected"
            );
        }

        // Reject unaligned or oversized Graph upload chunk sizes.
        for bad_chunk in [
            0,
            1024,
            ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT + 1,
            ONEDRIVE_MAX_UPLOAD_CHUNK_BYTES + ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT,
        ] {
            assert!(
                OneDriveConfig::new()
                    .with_upload_chunk_size(bad_chunk)
                    .validate()
                    .is_err(),
                "expected invalid upload_chunk_size `{bad_chunk}` to be rejected"
            );
        }

        assert!(
            OneDriveConfig::new()
                .with_root_path("/Veil/../escape")
                .validate()
                .is_err()
        );
        assert!(
            OneDriveConfig::new()
                .with_drive_target(OneDriveDriveTarget::DriveId("../bad".to_owned()))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn parse_retry_after_supports_seconds_and_clamps_to_max_backoff() {
        let mut headers = HeaderMap::new();
        headers.insert(RETRY_AFTER, HeaderValue::from_static("3"));
        assert_eq!(
            parse_retry_after_header(&headers, Duration::from_secs(30)),
            Some(Duration::from_secs(3))
        );

        headers.insert(RETRY_AFTER, HeaderValue::from_static("9999"));
        assert_eq!(
            parse_retry_after_header(&headers, Duration::from_secs(10)),
            Some(Duration::from_secs(10))
        );

        headers.insert(RETRY_AFTER, HeaderValue::from_static("invalid"));
        assert_eq!(
            parse_retry_after_header(&headers, Duration::from_secs(10)),
            None
        );
    }

    #[test]
    fn redact_url_sensitive_strips_userinfo_tokens_and_fragments() {
        assert_eq!(
            redact_url_sensitive(
                "https://alice:hunter2@storage.live.com/upload/abc?tempauth=SECRET_TOKEN&sig=123#frag"
            ),
            "https://storage.live.com/upload/abc"
        );
        assert_eq!(
            redact_url_sensitive("https://graph.microsoft.com/v1.0/me/drive"),
            "https://graph.microsoft.com/v1.0/me/drive"
        );
    }

    #[test]
    fn detect_local_onedrive_sync_folders_rejects_relative_env_and_traversal() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let commercial = tmp.path().join("OneDrive - Acme Corp");
        let consumer = home.join("OneDrive");
        let cloud_storage = home
            .join("Library")
            .join("CloudStorage")
            .join("OneDrive-Personal");
        let tenant_in_home = home.join("OneDrive - Subsidiary");

        fs::create_dir_all(&commercial).unwrap();
        fs::create_dir_all(&consumer).unwrap();
        fs::create_dir_all(&cloud_storage).unwrap();
        fs::create_dir_all(&tenant_in_home).unwrap();

        let commercial_str = commercial.to_string_lossy().into_owned();
        let found = detect_local_onedrive_sync_folders_with_env(
            |key| match key {
                "OneDriveCommercial" => Some(commercial_str.clone()),
                // Relative env paths must be rejected even if they exist (e.g. `.`).
                "OneDriveConsumer" => Some(".".to_owned()),
                "OneDrive" => Some("../relative_escape".to_owned()),
                _ => None,
            },
            Some(&home),
        );

        assert_eq!(found.len(), 4);
        assert_eq!(found[0].root, commercial);
        assert_eq!(found[0].kind, OneDriveLocalFolderKind::Commercial);
        assert_eq!(found[1].root, cloud_storage);
        assert_eq!(found[1].kind, OneDriveLocalFolderKind::CloudStorage);
        assert_eq!(found[2].root, consumer);
        assert_eq!(found[2].kind, OneDriveLocalFolderKind::Generic);
        assert_eq!(found[3].root, tenant_in_home);
        assert_eq!(found[3].kind, OneDriveLocalFolderKind::Commercial);

        let ws = WorkspaceId::new("ws_local_01").unwrap();
        assert_eq!(
            found[0].workspace_path("/Veil", &ws).unwrap(),
            commercial.join("Veil").join("ws_local_01")
        );

        // Traversal and backslash-escape root paths must be rejected cleanly.
        for bad_root in [
            "/../../etc",
            "..\\..\\escape",
            "/Veil/../other",
            "C:/Windows",
        ] {
            assert!(found[0].veil_root(bad_root).is_err());
            assert!(found[0].workspace_path(bad_root, &ws).is_err());
            let bad_cfg = OneDriveConfig::new()
                .with_local_sync_root(&commercial)
                .with_root_path(bad_root);
            assert!(bad_cfg.resolve_local_workspace_dir(&ws).is_none());
        }

        let cfg = OneDriveConfig::new().with_local_sync_root(&commercial);
        assert_eq!(
            cfg.resolve_local_workspace_dir(&ws),
            Some(commercial.join("Veil").join("ws_local_01"))
        );
    }

    #[test]
    fn parse_onedrive_conflict_filename_handles_opaque_and_rename_patterns() {
        let (orig, conflict) =
            parse_onedrive_conflict_filename("blob_abc123_conflict-20261204").unwrap();
        assert_eq!(orig.as_str(), "blob_abc123");
        assert_eq!(conflict.unwrap().as_str(), "blob_abc123_conflict-20261204");

        let (orig2, conflict2) = parse_onedrive_conflict_filename("blob_abc123 1").unwrap();
        assert_eq!(orig2.as_str(), "blob_abc123");
        assert!(conflict2.is_none());

        let (orig3, conflict3) = parse_onedrive_conflict_filename("blob_abc123 (2)").unwrap();
        assert_eq!(orig3.as_str(), "blob_abc123");
        assert!(conflict3.is_none());

        let (orig4, conflict4) = parse_onedrive_conflict_filename("blob_abc123 - Copy").unwrap();
        assert_eq!(orig4.as_str(), "blob_abc123");
        assert!(conflict4.is_none());

        assert!(parse_onedrive_conflict_filename("blob_abc123").is_none());
        assert!(parse_onedrive_conflict_filename("blob_uuid-1234-5678").is_none());
    }

    #[test]
    fn drive_target_prefixes_and_same_origin_guard_enforce_graph_boundaries() {
        let base = "https://graph.microsoft.com/v1.0";
        assert_eq!(
            OneDriveDriveTarget::Me.item_root_prefix(base),
            "https://graph.microsoft.com/v1.0/me/drive/root"
        );
        assert_eq!(
            OneDriveDriveTarget::DriveId("b!drv123".to_owned()).item_root_prefix(base),
            "https://graph.microsoft.com/v1.0/drives/b!drv123/root"
        );
        assert_eq!(
            OneDriveDriveTarget::SiteDrive {
                site_id: "contoso.sharepoint.com,site1".to_owned()
            }
            .item_root_prefix(base),
            "https://graph.microsoft.com/v1.0/sites/contoso.sharepoint.com,site1/drive/root"
        );
        assert_eq!(
            OneDriveDriveTarget::AppRoot.item_root_prefix(base),
            "https://graph.microsoft.com/v1.0/me/drive/special/approot"
        );

        let base_url = parse_http_url(base, false).unwrap();
        let same = parse_http_url(
            "https://graph.microsoft.com/v1.0/me/drive/root:/Veil:/delta?token=1",
            false,
        )
        .unwrap();
        let diff_host = parse_http_url("https://evil.example.com/v1.0/me/drive", false).unwrap();
        let diff_scheme = parse_http_url("http://graph.microsoft.com/v1.0/me/drive", true).unwrap();
        let diff_port =
            parse_http_url("https://graph.microsoft.com:8443/v1.0/me/drive", false).unwrap();

        assert!(is_same_origin(&base_url, &same));
        assert!(!is_same_origin(&base_url, &diff_host));
        assert!(!is_same_origin(&base_url, &diff_scheme));
        assert!(!is_same_origin(&base_url, &diff_port));
    }

    #[test]
    fn parse_preauth_url_enforces_microsoft_origin_allowlist_port_and_loopback_policy() {
        for allowed in [
            "https://graph.microsoft.com/v1.0/upload",
            "https://graph.microsoft.us/v1.0/upload",
            "https://contoso.sharepoint.com/_api/v2.0/upload?tempauth=tok",
            "https://contoso-my.sharepoint.us/dl",
            "https://public.bn.files.1drv.com/y4m123",
            "https://abc.storage.live.com/item",
            "https://foo.livefilestore.com/item",
            "https://media.svc.ms/item",
        ] {
            assert!(
                parse_preauth_url(allowed, false).is_ok(),
                "expected allowlisted URL `{allowed}` to pass"
            );
        }

        for rejected in [
            "https://evil.example.com/dl?tempauth=SECRET",
            "https://evilsharepoint.com/dl",
            "https://sharepoint.com.evil.com/dl",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/x",
            "https://graph.microsoft.com:8443/v1.0/upload",
            "https://user:pass@contoso.sharepoint.com/dl",
            "https://contoso.sharepoint.com./dl",
            "http://127.0.0.1:8080/dl",
            "ftp://graph.microsoft.com/dl",
        ] {
            let err = parse_preauth_url(rejected, false).unwrap_err();
            assert!(!err.to_string().contains("SECRET"));
        }

        // Loopback HTTP allowed ONLY when allow_insecure_http == true.
        for loopback in [
            "http://127.0.0.1:8080/dl",
            "http://localhost:8080/dl",
            "http://[::1]:8080/dl",
        ] {
            assert!(parse_preauth_url(loopback, true).is_ok());
        }

        // Even with allow_insecure_http == true, non-loopback HTTP & non-allowlisted HTTPS fail.
        for still_rejected in [
            "http://169.254.169.254/latest/meta-data",
            "http://evil.example.com/dl",
            "https://evil.example.com/dl",
            "https://contoso.sharepoint.com:8443/dl",
        ] {
            assert!(parse_preauth_url(still_rejected, true).is_err());
        }
    }
}
