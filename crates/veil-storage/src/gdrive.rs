//! Workspace-partitioned Google Drive API v3 blind storage backend driver
//! (HLR §2, §4; Issue #30).
//!
//! # Zero-Knowledge Storage Guarantees
//! - Operates strictly on opaque [`WorkspaceId`]s, [`BlobId`]s, and raw
//!   `application/octet-stream` ciphertext streams (`veil-storage` never depends
//!   on `veil-crypto` and enforces `#![forbid(unsafe_code)]`).
//! - Never populates `description`, `indexableText`, `contentHints`, `properties`,
//!   or plaintext filenames/titles in any Google Drive API payload.
//! - Never logs OAuth 2.0 bearer tokens, `Authorization` headers, or ciphertext bytes.
//!
//! # Storage Partitioning & Workspace Isolation
//! Supports three Google Drive root partitions via [`GoogleDriveRoot`]:
//! - [`GoogleDriveRoot::AppDataFolder`]: Hidden per-application `appDataFolder` space.
//! - [`GoogleDriveRoot::DriveFolder`]: Dedicated folder in My Drive (default `"Veil"`).
//! - [`GoogleDriveRoot::SharedDrive`]: Shared Drive partition (`supportsAllDrives=true`,
//!   `includeItemsFromAllDrives=true`, `corpora=drive`, `driveId=<id>`).
//!
//! Each mounted [`WorkspaceId`] maps 1-to-1 to its own Drive folder under the
//! configured root, and each opaque [`BlobId`] maps 1-to-1 to an
//! `application/octet-stream` file inside that workspace folder. Unmounted
//! workspaces are never read, listed, modified, or observed.
//!
//! # Resumable Uploads, Optimistic Concurrency & Change Observation
//! - Uploads use Google Drive's resumable upload protocol (`uploadType=resumable`)
//!   with `Content-Range` chunking and best-effort `DELETE <session_uri>` session
//!   cancellation on mid-stream failure, conflict, or transport error.
//! - Optimistic concurrency uses Drive `headRevisionId` / `ETag` (`If-Match`) and
//!   duplicate-detection + atomic cleanup for [`WriteCondition::IfNotExists`],
//!   mapping version mismatches (`412` / `409` / duplicate) to [`StorageError::Conflict`]
//!   and `404` to [`StorageError::NotFound`].
//! - Continuous sync observation ([`StorageBackend::watch_sync_state`]) polls
//!   `changes/startPageToken` + `changes.list` with HTTP `401` single refresh-and-retry,
//!   HTTP `429` / Drive rate-limit exponential backoff, and duplicate-file conflict detection.

use core::fmt;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::DateTime;
use reqwest::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, HeaderValue, IF_MATCH,
    IF_NONE_MATCH, LOCATION, RANGE, RETRY_AFTER,
};
use reqwest::{Client, Method, Response, StatusCode, Url};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::mock::{DEFAULT_EVENT_CAPACITY, verify_write_condition};
use crate::sync::{WorkspaceEventBroker, wake_all};
use crate::{
    AsyncByteStream, BLOB_CONTENT_TYPE, BlobAddress, BlobHydrationState, BlobId, BlobMetadata,
    BlobObject, BlobStream, BoxFuture, ConflictDetail, StorageBackend, StorageError,
    SyncEventStream, SyncState, VersionToken, WorkspaceId, WriteCondition,
};

use crate::http_bounds::{
    BoundedErrorBody, MAX_STORAGE_CONTROL_BODY_BYTES, MAX_STORAGE_ERROR_BODY_BYTES,
    MAX_STORAGE_LIST_ITEMS, MAX_STORAGE_LIST_PAGE_BYTES, MAX_STORAGE_LIST_PAGES,
    MAX_STORAGE_LIST_TOTAL_BYTES, read_error_body_bounded, read_json_bounded,
    sanitize_reqwest_error_url,
};

/// Default Google Drive API v3 REST base URL.
pub const GOOGLE_DRIVE_API_BASE_URL: &str = "https://www.googleapis.com/drive/v3";

/// Default Google Drive API v3 upload base URL.
pub const GOOGLE_DRIVE_UPLOAD_BASE_URL: &str = "https://www.googleapis.com/upload/drive/v3";

/// Google Drive folder MIME type.
pub const GOOGLE_DRIVE_FOLDER_MIME_TYPE: &str = "application/vnd.google-apps.folder";

/// Default top-level Drive folder name housing Veil workspace folders in My Drive mode.
pub const GOOGLE_DRIVE_VEIL_ROOT_FOLDER: &str = "Veil";

/// Required non-final resumable upload chunk granularity on production Google Drive (256 KiB).
pub const GOOGLE_DRIVE_RESUMABLE_CHUNK_GRANULARITY: usize = 256 * 1024;

/// Default resumable upload chunk size (256 KiB).
pub const DEFAULT_UPLOAD_CHUNK_SIZE: usize = GOOGLE_DRIVE_RESUMABLE_CHUNK_GRANULARITY;

/// Default page size for paginated `files.list` and `changes.list` queries.
pub const DEFAULT_LIST_PAGE_SIZE: u32 = 100;

/// Maximum paginated `files.list` pages fetched in a single lookup or workspace listing.
pub const MAX_GDRIVE_LIST_PAGES: usize = MAX_STORAGE_LIST_PAGES;

/// Maximum items inspected in a single targeted folder or blob lookup.
const MAX_GDRIVE_LOOKUP_ITEMS: usize = 4_096;

/// Maximum `changes.list` pages fetched during a single background watcher poll tick
/// before yielding with the saved resumable cursor.
pub const MAX_GDRIVE_CHANGE_PAGES_PER_POLL: usize = 16;

/// Maximum cumulative change entries processed during a single watcher poll tick before yielding.
const MAX_GDRIVE_CHANGE_ITEMS_PER_POLL: usize = 10_000;

/// Default interval between `changes.list` polls in [`StorageBackend::watch_sync_state`].
pub const DEFAULT_WATCH_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Default maximum retry attempts for HTTP `429` / Drive rate-limit responses.
pub const DEFAULT_MAX_RATE_LIMIT_RETRIES: u32 = 4;

/// Default initial exponential backoff duration on rate-limit responses.
pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(250);

/// Default maximum exponential backoff duration on rate-limit responses.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(16);

/// Default HTTP request timeout for Drive API operations.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

const FILE_FIELDS: &str =
    "id,name,size,mimeType,headRevisionId,version,createdTime,modifiedTime,trashed,parents";
const FILE_LIST_FIELDS: &str = "nextPageToken,files(id,name,size,mimeType,headRevisionId,version,createdTime,modifiedTime,trashed,parents)";
const CHANGES_LIST_FIELDS: &str = "nextPageToken,newStartPageToken,changes(changeType,removed,time,fileId,file(id,name,size,mimeType,headRevisionId,version,createdTime,modifiedTime,trashed,parents))";

const X_UPLOAD_CONTENT_TYPE: &str = "X-Upload-Content-Type";
const JSON_CONTENT_TYPE: &str = "application/json; charset=UTF-8";

/// Asynchronous OAuth 2.0 bearer token provider for [`GoogleDriveStorageBackend`].
///
/// Implementations supply short-lived Google OAuth access tokens and refresh them on
/// demand when Google Drive responds with HTTP `401 Unauthorized`.
///
/// # Security
/// Implementations MUST NOT log or expose raw bearer tokens in error messages or
/// `Debug` output. [`GoogleDriveStorageBackend`] never logs token values or
/// `Authorization` headers.
pub trait TokenProvider: Send + Sync {
    /// Returns a currently valid OAuth 2.0 bearer access token wrapped in [`Zeroizing<String>`].
    fn access_token(&self) -> BoxFuture<'_, Result<Zeroizing<String>, StorageError>>;

    /// Forces a token refresh after an HTTP `401 Unauthorized` response.
    ///
    /// Receives the rejected bearer token so implementations can coalesce
    /// concurrent refresh requests (single-flight refresh).
    fn refresh_token<'a>(
        &'a self,
        rejected_token: &'a str,
    ) -> BoxFuture<'a, Result<Zeroizing<String>, StorageError>>;
}

/// Simple [`TokenProvider`] backed by a static bearer token (primarily for tests or
/// short-lived CLI sessions with externally managed credentials).
///
/// Zeroizes its stored token on drop and redacts the token value in [`fmt::Debug`].
#[derive(Clone)]
pub struct StaticTokenProvider {
    token: Zeroizing<String>,
}

impl StaticTokenProvider {
    /// Creates a new [`StaticTokenProvider`] holding `token`.
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: Zeroizing::new(token.into()),
        }
    }
}

impl fmt::Debug for StaticTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTokenProvider")
            .field("token", &"<redacted>")
            .finish()
    }
}

impl TokenProvider for StaticTokenProvider {
    fn access_token(&self) -> BoxFuture<'_, Result<Zeroizing<String>, StorageError>> {
        let token = self.token.clone();
        Box::pin(async move { Ok(token) })
    }

    fn refresh_token<'a>(
        &'a self,
        _rejected_token: &'a str,
    ) -> BoxFuture<'a, Result<Zeroizing<String>, StorageError>> {
        Box::pin(async {
            Err(StorageError::BackendUnavailable(
                "static Google Drive bearer token cannot be refreshed".to_owned(),
            ))
        })
    }
}

/// Root storage partition inside Google Drive housing per-workspace folders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoogleDriveRoot {
    /// Hidden per-application Drive `appDataFolder` space (`spaces=appDataFolder`).
    AppDataFolder,
    /// Dedicated folder under My Drive root (default: `"Veil"`).
    DriveFolder {
        /// Top-level folder name under My Drive root.
        folder_name: String,
    },
    /// Google Shared Drive (Team Drive) partition with `supportsAllDrives=true`.
    SharedDrive {
        /// Google Shared Drive identifier.
        drive_id: String,
        /// Optional explicit subfolder ID within the Shared Drive.
        root_folder_id: Option<String>,
    },
}

impl Default for GoogleDriveRoot {
    fn default() -> Self {
        Self::DriveFolder {
            folder_name: GOOGLE_DRIVE_VEIL_ROOT_FOLDER.to_owned(),
        }
    }
}

/// Configuration for [`GoogleDriveStorageBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleDriveConfig {
    /// Base URL for Google Drive v3 REST endpoints.
    pub api_base_url: String,
    /// Base URL for Google Drive v3 upload endpoints.
    pub upload_base_url: String,
    /// Explicitly permits plaintext `http://` endpoints (default: `false`, HTTPS required).
    ///
    /// Intended strictly for local mock testing; production deployments MUST keep this `false`
    /// so OAuth 2.0 bearer tokens are never transmitted over cleartext HTTP.
    pub allow_insecure_http: bool,
    /// Root Drive partition (`appDataFolder`, dedicated `Veil` folder, or Shared Drive).
    pub root: GoogleDriveRoot,
    /// Optional explicit per-workspace Drive folder ID overrides.
    pub workspace_folder_ids: BTreeMap<WorkspaceId, String>,
    /// Create missing root and workspace folders automatically on `mount_workspace`.
    pub create_missing_folders: bool,
    /// Chunk size in bytes for resumable uploads (`uploadType=resumable`).
    ///
    /// Production Google Drive requires non-final chunks to be multiples of 256 KiB
    /// ([`GOOGLE_DRIVE_RESUMABLE_CHUNK_GRANULARITY`]). Smaller values are permitted
    /// for deterministic mock server testing.
    pub upload_chunk_size: usize,
    /// Page size for paginated `files.list` and `changes.list` calls (clamped `1..=1000`).
    pub list_page_size: u32,
    /// Poll interval for `changes.list` sync-state observation.
    pub watch_poll_interval: Duration,
    /// Per-workspace bounded sync-event ring buffer capacity.
    pub event_capacity: usize,
    /// Maximum retry attempts when Drive returns HTTP `429`, rate-limit `403`, or transient `5xx`.
    pub max_rate_limit_retries: u32,
    /// Initial exponential backoff duration for transient/rate-limit retries.
    pub initial_backoff: Duration,
    /// Maximum exponential backoff cap for transient/rate-limit retries.
    pub max_backoff: Duration,
    /// Per-request HTTP timeout.
    pub request_timeout: Duration,
}

impl Default for GoogleDriveConfig {
    fn default() -> Self {
        Self::new(GoogleDriveRoot::default())
    }
}

impl GoogleDriveConfig {
    /// Creates a new [`GoogleDriveConfig`] targeting the official Google Drive API v3 endpoints.
    #[must_use]
    pub fn new(root: GoogleDriveRoot) -> Self {
        Self {
            api_base_url: GOOGLE_DRIVE_API_BASE_URL.to_owned(),
            upload_base_url: GOOGLE_DRIVE_UPLOAD_BASE_URL.to_owned(),
            allow_insecure_http: false,
            root,
            workspace_folder_ids: BTreeMap::new(),
            create_missing_folders: true,
            upload_chunk_size: DEFAULT_UPLOAD_CHUNK_SIZE,
            list_page_size: DEFAULT_LIST_PAGE_SIZE,
            watch_poll_interval: DEFAULT_WATCH_POLL_INTERVAL,
            event_capacity: DEFAULT_EVENT_CAPACITY,
            max_rate_limit_retries: DEFAULT_MAX_RATE_LIMIT_RETRIES,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Creates configuration targeting the hidden `appDataFolder` space.
    #[must_use]
    pub fn app_data_folder() -> Self {
        Self::new(GoogleDriveRoot::AppDataFolder)
    }

    /// Creates configuration targeting a dedicated My Drive folder (e.g. `"Veil"`).
    #[must_use]
    pub fn drive_folder(folder_name: impl Into<String>) -> Self {
        Self::new(GoogleDriveRoot::DriveFolder {
            folder_name: folder_name.into(),
        })
    }

    /// Creates configuration targeting a Google Shared Drive ID (`supportsAllDrives=true`).
    #[must_use]
    pub fn shared_drive(drive_id: impl Into<String>) -> Self {
        Self::new(GoogleDriveRoot::SharedDrive {
            drive_id: drive_id.into(),
            root_folder_id: None,
        })
    }

    /// Creates configuration targeting a subfolder inside a Google Shared Drive.
    #[must_use]
    pub fn shared_drive_folder(
        drive_id: impl Into<String>,
        root_folder_id: impl Into<String>,
    ) -> Self {
        Self::new(GoogleDriveRoot::SharedDrive {
            drive_id: drive_id.into(),
            root_folder_id: Some(root_folder_id.into()),
        })
    }

    /// Overrides both the Drive API v3 REST and upload base URLs (e.g. for mock servers).
    #[must_use]
    pub fn with_endpoints(
        mut self,
        api_base_url: impl Into<String>,
        upload_base_url: impl Into<String>,
    ) -> Self {
        self.api_base_url = api_base_url.into();
        self.upload_base_url = upload_base_url.into();
        self
    }

    /// Overrides the Drive API v3 REST base URL.
    #[must_use]
    pub fn with_api_base_url(mut self, api_base_url: impl Into<String>) -> Self {
        self.api_base_url = api_base_url.into();
        self
    }

    /// Overrides the Drive API v3 upload base URL.
    #[must_use]
    pub fn with_upload_base_url(mut self, upload_base_url: impl Into<String>) -> Self {
        self.upload_base_url = upload_base_url.into();
        self
    }

    /// Explicitly allows or forbids plaintext `http://` base URLs (default: `false`).
    #[must_use]
    pub const fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Registers an explicit Drive folder ID override for `workspace_id`.
    #[must_use]
    pub fn with_workspace_folder_id(
        mut self,
        workspace_id: WorkspaceId,
        folder_id: impl Into<String>,
    ) -> Self {
        self.workspace_folder_ids
            .insert(workspace_id, folder_id.into());
        self
    }

    /// Controls whether `mount_workspace` automatically creates missing root/workspace folders.
    #[must_use]
    pub const fn with_create_missing_folders(mut self, create: bool) -> Self {
        self.create_missing_folders = create;
        self
    }

    /// Configures the resumable upload chunk size in bytes (clamped to `>= 1`).
    #[must_use]
    pub fn with_upload_chunk_size(mut self, chunk_size: usize) -> Self {
        self.upload_chunk_size = chunk_size.max(1);
        self
    }

    /// Configures the page size for `files.list` and `changes.list` (clamped `1..=1000`).
    #[must_use]
    pub fn with_list_page_size(mut self, page_size: u32) -> Self {
        self.list_page_size = page_size.clamp(1, 1000);
        self
    }

    /// Configures the `changes.list` poll interval (clamped to `>= 5 ms`).
    #[must_use]
    pub fn with_watch_poll_interval(mut self, interval: Duration) -> Self {
        self.watch_poll_interval = interval.max(Duration::from_millis(5));
        self
    }

    /// Configures the per-workspace sync-event broadcast buffer capacity (clamped to `>= 1`).
    #[must_use]
    pub fn with_event_capacity(mut self, capacity: usize) -> Self {
        self.event_capacity = capacity.max(1);
        self
    }

    /// Configures the maximum retry count on HTTP `429` / rate-limit responses.
    #[must_use]
    pub const fn with_max_rate_limit_retries(mut self, retries: u32) -> Self {
        self.max_rate_limit_retries = retries;
        self
    }

    /// Configures exponential backoff bounds for rate-limit retries.
    #[must_use]
    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        let initial_clamped = initial.max(Duration::from_millis(1));
        self.initial_backoff = initial_clamped;
        self.max_backoff = max.max(initial_clamped);
        self
    }

    /// Configures the HTTP request timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout.max(Duration::from_millis(100));
        self
    }
}

/// Minimal blind metadata payload for creating an opaque Drive folder.
///
/// Intentionally omits `description`, `indexableText`, `contentHints`, and properties.
#[derive(Serialize)]
struct CreateFolderRequest<'a> {
    name: &'a str,
    #[serde(rename = "mimeType")]
    mime_type: &'static str,
    parents: [&'a str; 1],
}

/// Minimal blind metadata payload for creating a new opaque ciphertext blob on Drive.
///
/// Intentionally omits `description`, `indexableText`, `contentHints`, and properties.
#[derive(Serialize)]
struct CreateBlobRequest<'a> {
    name: &'a str,
    #[serde(rename = "mimeType")]
    mime_type: &'static str,
    parents: [&'a str; 1],
}

/// Minimal blind metadata payload for updating an existing opaque ciphertext blob on Drive.
///
/// Intentionally omits `description`, `indexableText`, `contentHints`, and properties.
#[derive(Serialize)]
struct UpdateBlobRequest {
    #[serde(rename = "mimeType")]
    mime_type: &'static str,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveFile {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    head_revision_id: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    created_time: Option<String>,
    #[serde(default)]
    modified_time: Option<String>,
    #[serde(default)]
    trashed: Option<bool>,
    #[serde(default)]
    parents: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveFileList {
    #[serde(default)]
    next_page_token: Option<String>,
    #[serde(default)]
    files: Vec<DriveFile>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartPageTokenResponse {
    start_page_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveChange {
    #[serde(default)]
    removed: bool,
    #[serde(default)]
    file_id: Option<String>,
    #[serde(default)]
    file: Option<DriveFile>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveChangeList {
    #[serde(default)]
    next_page_token: Option<String>,
    #[serde(default)]
    new_start_page_token: Option<String>,
    #[serde(default)]
    changes: Vec<DriveChange>,
}

#[derive(Debug, Deserialize)]
struct DriveErrorEnvelope {
    #[serde(default)]
    error: Option<DriveErrorBody>,
}

#[derive(Debug, Deserialize)]
struct DriveErrorBody {
    #[serde(default)]
    errors: Vec<DriveErrorDetail>,
}

#[derive(Debug, Deserialize)]
struct DriveErrorDetail {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Default)]
struct WorkspaceCache {
    known_versions: BTreeMap<BlobId, VersionToken>,
    blob_to_file_id: BTreeMap<BlobId, String>,
    file_id_to_blob: BTreeMap<String, BlobId>,
    /// Observed HTTP `ETag` header (raw RFC 9110 quoted tag) keyed by `(file_id, version)`
    /// so `If-Match` can use the exact server entity-tag when available.
    blob_etags: BTreeMap<(String, VersionToken), String>,
    change_page_token: Option<String>,
    offline: bool,
}

#[derive(Debug)]
struct WatcherControl {
    shutdown: Arc<Notify>,
    stopped: AtomicBool,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl WatcherControl {
    fn new() -> Self {
        Self {
            shutdown: Arc::new(Notify::new()),
            stopped: AtomicBool::new(false),
            handle: Mutex::new(None),
        }
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.shutdown.notify_waiters();
        if let Some(handle) = self
            .handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
    }
}

#[derive(Debug)]
struct MountedWorkspace {
    workspace_id: WorkspaceId,
    folder_id: String,
    broker: WorkspaceEventBroker,
    cache: RwLock<WorkspaceCache>,
    watcher: WatcherControl,
}

impl MountedWorkspace {
    fn new(workspace_id: WorkspaceId, folder_id: String, event_capacity: usize) -> Self {
        Self {
            broker: WorkspaceEventBroker::new(workspace_id.clone(), event_capacity),
            workspace_id,
            folder_id,
            cache: RwLock::new(WorkspaceCache::default()),
            watcher: WatcherControl::new(),
        }
    }

    fn record_blob(
        &self,
        blob_id: &BlobId,
        file_id: &str,
        version: &VersionToken,
        etag: Option<&str>,
    ) {
        let mut cache = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(prev_file_id) = cache
            .blob_to_file_id
            .insert(blob_id.clone(), file_id.to_owned())
            && prev_file_id != file_id
        {
            cache.file_id_to_blob.remove(&prev_file_id);
            cache.blob_etags.retain(|(fid, _), _| fid != &prev_file_id);
        }
        cache
            .file_id_to_blob
            .insert(file_id.to_owned(), blob_id.clone());
        cache
            .known_versions
            .insert(blob_id.clone(), version.clone());
        if let Some(raw_etag) = etag {
            cache.blob_etags.retain(|(fid, _), _| fid != file_id);
            cache
                .blob_etags
                .insert((file_id.to_owned(), version.clone()), raw_etag.to_owned());
        }
    }

    fn evict_blob(&self, blob_id: &BlobId) {
        let mut cache = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        cache.known_versions.remove(blob_id);
        if let Some(file_id) = cache.blob_to_file_id.remove(blob_id) {
            cache.file_id_to_blob.remove(&file_id);
            cache.blob_etags.retain(|(fid, _), _| fid != &file_id);
        }
    }

    fn cached_file_id(&self, blob_id: &BlobId) -> Option<String> {
        self.cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .blob_to_file_id
            .get(blob_id)
            .cloned()
    }

    /// Formats an RFC 9110 §13.1.1 quoted `If-Match` entity-tag header value for
    /// `(file_id, expected)`, preferring the exact observed HTTP `ETag` for that
    /// `(file_id, version)` pair when cached.
    fn resolve_if_match_header(&self, file_id: Option<&str>, expected: &VersionToken) -> String {
        if let Some(fid) = file_id {
            let cache = self.cache.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(raw_etag) = cache.blob_etags.get(&(fid.to_owned(), expected.clone())) {
                return format_if_match_etag(raw_etag);
            }
        }
        format_if_match_etag(expected.as_str())
    }

    fn emit_event(
        &self,
        blob_id: Option<BlobId>,
        state: SyncState,
        version: Option<VersionToken>,
        conflict: Option<ConflictDetail>,
    ) {
        let (_, wakers) =
            self.broker
                .publish_locked(blob_id, state, version, conflict, now_millis());
        wake_all(wakers);
    }
}

struct GoogleDriveInner {
    config: GoogleDriveConfig,
    token_provider: Arc<dyn TokenProvider>,
    http: Client,
    folder_lock: AsyncMutex<()>,
    root_folder_id: RwLock<Option<String>>,
    workspaces: RwLock<BTreeMap<WorkspaceId, Arc<MountedWorkspace>>>,
}

impl Drop for GoogleDriveInner {
    fn drop(&mut self) {
        let mounted: Vec<Arc<MountedWorkspace>> = self
            .workspaces
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for ws in mounted {
            ws.watcher.stop();
            wake_all(ws.broker.close_locked());
        }
    }
}

/// Workspace-partitioned Google Drive API v3 blind storage backend implementing
/// [`StorageBackend`].
///
/// Cheaply cloneable (`Arc`-backed). Dropping all clones cleanly stops active
/// change-token polling tasks and closes workspace sync-event streams.
#[derive(Clone)]
pub struct GoogleDriveStorageBackend {
    inner: Arc<GoogleDriveInner>,
}

impl fmt::Debug for GoogleDriveStorageBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mounted: Vec<String> = self
            .inner
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .map(|id| id.as_str().to_owned())
            .collect();
        f.debug_struct("GoogleDriveStorageBackend")
            .field("config", &self.inner.config)
            .field("token_provider", &"<redacted>")
            .field("mounted_workspaces", &mounted)
            .finish_non_exhaustive()
    }
}

impl GoogleDriveStorageBackend {
    /// Creates a new [`GoogleDriveStorageBackend`] using the supplied configuration and
    /// async OAuth [`TokenProvider`].
    ///
    /// Enforces HTTPS by default (`https_only(!config.allow_insecure_http)`) and disables
    /// automatic HTTP redirects (`reqwest::redirect::Policy::none()`) to prevent OAuth
    /// bearer token exfiltration and misinterpretation of `308 Resume Incomplete` responses.
    pub fn new(
        config: GoogleDriveConfig,
        token_provider: Arc<dyn TokenProvider>,
    ) -> Result<Self, StorageError> {
        validate_base_urls(&config)?;
        let http = Client::builder()
            .timeout(config.request_timeout)
            .https_only(!config.allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| {
                StorageError::BackendUnavailable(format!(
                    "failed to initialize Google Drive HTTP client: {err}"
                ))
            })?;
        Self::with_http_client(config, token_provider, http)
    }

    /// Creates a new [`GoogleDriveStorageBackend`] with a caller-supplied [`reqwest::Client`].
    ///
    /// Validates `api_base_url` and `upload_base_url` against `config.allow_insecure_http`.
    /// Callers providing a custom `reqwest::Client` should configure `.https_only(true)`
    /// and `.redirect(reqwest::redirect::Policy::none())`.
    pub fn with_http_client(
        config: GoogleDriveConfig,
        token_provider: Arc<dyn TokenProvider>,
        http: Client,
    ) -> Result<Self, StorageError> {
        validate_base_urls(&config)?;
        Ok(Self {
            inner: Arc::new(GoogleDriveInner {
                config,
                token_provider,
                http,
                folder_lock: AsyncMutex::new(()),
                root_folder_id: RwLock::new(None),
                workspaces: RwLock::new(BTreeMap::new()),
            }),
        })
    }

    /// Returns the active [`GoogleDriveConfig`].
    #[must_use]
    pub fn config(&self) -> &GoogleDriveConfig {
        &self.inner.config
    }

    /// Returns the resolved Google Drive folder ID for a currently mounted workspace.
    pub fn workspace_folder_id(&self, workspace_id: &WorkspaceId) -> Result<String, StorageError> {
        let mounted = self.get_mounted(workspace_id)?;
        Ok(mounted.folder_id.clone())
    }

    /// Retrieves blind [`BlobMetadata`] for an opaque blob without downloading its
    /// ciphertext bytes.
    pub async fn head_blob(&self, address: &BlobAddress) -> Result<BlobMetadata, StorageError> {
        let mounted = self.get_mounted(&address.workspace_id)?;
        let (file, etag) = self
            .resolve_blob_file(&mounted, address)
            .await?
            .ok_or_else(|| not_found_error(address))?;
        let metadata = drive_file_to_metadata(&address.workspace_id, &file)?;
        mounted.record_blob(&metadata.id, &file.id, &metadata.version, etag.as_deref());
        Ok(metadata)
    }

    fn get_mounted(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Arc<MountedWorkspace>, StorageError> {
        self.inner
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(workspace_id)
            .cloned()
            .ok_or_else(|| StorageError::WorkspaceNotMounted(workspace_id.as_str().to_owned()))
    }

    async fn resolve_root_parent_id(&self) -> Result<String, StorageError> {
        if let Some(cached) = self
            .inner
            .root_folder_id
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            return Ok(cached);
        }

        let resolved = match &self.inner.config.root {
            GoogleDriveRoot::AppDataFolder => "appDataFolder".to_owned(),
            GoogleDriveRoot::SharedDrive {
                drive_id,
                root_folder_id,
            } => root_folder_id.clone().unwrap_or_else(|| drive_id.clone()),
            GoogleDriveRoot::DriveFolder { folder_name } => {
                self.find_or_create_folder("root", folder_name).await?
            }
        };

        let mut guard = self
            .inner
            .root_folder_id
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        *guard = Some(resolved.clone());
        Ok(resolved)
    }

    async fn find_matching_folders(
        &self,
        parent_id: &str,
        folder_name: &str,
    ) -> Result<Vec<DriveFile>, StorageError> {
        let query = format!(
            "name = '{}' and '{}' in parents and mimeType = '{}' and trashed = false",
            escape_drive_query_literal(folder_name),
            escape_drive_query_literal(parent_id),
            GOOGLE_DRIVE_FOLDER_MIME_TYPE
        );
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        let mut seen_tokens = BTreeSet::new();
        let mut pages = 0_usize;
        let mut inspected_items = 0_usize;
        let mut cumulative_bytes = 0_usize;

        loop {
            if pages >= MAX_GDRIVE_LIST_PAGES {
                return Err(StorageError::BackendUnavailable(format!(
                    "Google Drive folder lookup exceeded maximum page limit ({MAX_GDRIVE_LIST_PAGES})"
                )));
            }
            pages += 1;

            let (page, page_bytes) = self
                .inner
                .list_files_page(
                    &query,
                    page_token.as_deref(),
                    self.inner.config.list_page_size,
                    Some("createdTime,id"),
                )
                .await?;
            cumulative_bytes = cumulative_bytes.saturating_add(page_bytes);
            if cumulative_bytes > MAX_STORAGE_LIST_TOTAL_BYTES {
                return Err(StorageError::BackendUnavailable(format!(
                    "Google Drive folder lookup exceeded cumulative byte budget ({MAX_STORAGE_LIST_TOTAL_BYTES})"
                )));
            }
            inspected_items = inspected_items.saturating_add(page.files.len());
            if inspected_items > MAX_GDRIVE_LOOKUP_ITEMS {
                return Err(StorageError::BackendUnavailable(format!(
                    "Google Drive folder lookup exceeded maximum item limit ({MAX_GDRIVE_LOOKUP_ITEMS})"
                )));
            }
            for file in page.files {
                if !file.trashed.unwrap_or(false) && file.name == folder_name {
                    results.push(file);
                }
            }
            match page.next_page_token.filter(|t| !t.is_empty()) {
                Some(next) => {
                    if !seen_tokens.insert(next.clone()) {
                        return Err(StorageError::BackendUnavailable(
                            "Google Drive files.list returned a cyclic nextPageToken".to_owned(),
                        ));
                    }
                    page_token = Some(next);
                }
                None => break,
            }
        }
        Ok(results)
    }

    async fn find_or_create_folder(
        &self,
        parent_id: &str,
        folder_name: &str,
    ) -> Result<String, StorageError> {
        // Serialize intra-process folder resolution so concurrent mounts do not create
        // duplicate `Veil` or `<workspace-id>` folders.
        let _folder_guard = self.inner.folder_lock.lock().await;

        let existing = self.find_matching_folders(parent_id, folder_name).await?;
        if let Some(winner) = select_canonical_file(&existing) {
            return Ok(winner.id.clone());
        }

        if !self.inner.config.create_missing_folders {
            return Err(StorageError::BackendUnavailable(format!(
                "Google Drive folder `{folder_name}` does not exist and automatic folder creation is disabled"
            )));
        }

        let url = format!(
            "{}/files",
            self.inner.config.api_base_url.trim_end_matches('/')
        );
        let payload = CreateFolderRequest {
            name: folder_name,
            mime_type: GOOGLE_DRIVE_FOLDER_MIME_TYPE,
            parents: [parent_id],
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            StorageError::BackendUnavailable(format!(
                "failed serializing Drive folder creation request: {err}"
            ))
        })?;

        let response = self
            .inner
            .execute_with_auth_and_retry(|| {
                let query_params = vec![
                    ("supportsAllDrives".to_owned(), "true".to_owned()),
                    ("fields".to_owned(), FILE_FIELDS.to_owned()),
                ];
                self.inner
                    .http
                    .post(&url)
                    .query(&query_params)
                    .header(CONTENT_TYPE, JSON_CONTENT_TYPE)
                    .body(body.clone())
            })
            .await?;

        let status = response.status();
        if !status.is_success() {
            return Err(map_http_error(status, response, None, None).await);
        }

        let created: DriveFile = parse_json_response(response, "folder creation").await?;

        // Reconcile cross-device concurrent folder creation: if another client created a
        // duplicate folder concurrently, deterministically converge on the earliest canonical
        // folder and delete our newly created empty duplicate.
        let siblings = self.find_matching_folders(parent_id, folder_name).await?;
        if siblings.len() > 1
            && let Some(winner) = select_canonical_file(&siblings)
            && winner.id != created.id
        {
            self.best_effort_delete_file_by_id(&created.id).await;
            return Ok(winner.id.clone());
        }
        Ok(created.id)
    }

    async fn find_blob_files(
        &self,
        folder_id: &str,
        blob_id: &BlobId,
    ) -> Result<Vec<DriveFile>, StorageError> {
        let query = format!(
            "name = '{}' and '{}' in parents and mimeType != '{}' and trashed = false",
            escape_drive_query_literal(blob_id.as_str()),
            escape_drive_query_literal(folder_id),
            GOOGLE_DRIVE_FOLDER_MIME_TYPE
        );
        let mut results = Vec::new();
        let mut page_token: Option<String> = None;
        let mut seen_tokens = BTreeSet::new();
        let mut pages = 0_usize;
        let mut inspected_items = 0_usize;
        let mut cumulative_bytes = 0_usize;

        loop {
            if pages >= MAX_GDRIVE_LIST_PAGES {
                return Err(StorageError::BackendUnavailable(format!(
                    "Google Drive blob lookup exceeded maximum page limit ({MAX_GDRIVE_LIST_PAGES})"
                )));
            }
            pages += 1;

            let (page, page_bytes) = self
                .inner
                .list_files_page(
                    &query,
                    page_token.as_deref(),
                    self.inner.config.list_page_size,
                    None,
                )
                .await?;
            cumulative_bytes = cumulative_bytes.saturating_add(page_bytes);
            if cumulative_bytes > MAX_STORAGE_LIST_TOTAL_BYTES {
                return Err(StorageError::BackendUnavailable(format!(
                    "Google Drive blob lookup exceeded cumulative byte budget ({MAX_STORAGE_LIST_TOTAL_BYTES})"
                )));
            }
            inspected_items = inspected_items.saturating_add(page.files.len());
            if inspected_items > MAX_GDRIVE_LOOKUP_ITEMS {
                return Err(StorageError::BackendUnavailable(format!(
                    "Google Drive blob lookup exceeded maximum item limit ({MAX_GDRIVE_LOOKUP_ITEMS})"
                )));
            }
            for file in page.files {
                if !file.trashed.unwrap_or(false) && file.name == blob_id.as_str() {
                    results.push(file);
                }
            }
            match page.next_page_token.filter(|t| !t.is_empty()) {
                Some(next) => {
                    if !seen_tokens.insert(next.clone()) {
                        return Err(StorageError::BackendUnavailable(
                            "Google Drive files.list returned a cyclic nextPageToken".to_owned(),
                        ));
                    }
                    page_token = Some(next);
                }
                None => break,
            }
        }
        Ok(results)
    }

    async fn fetch_file_metadata_by_id(
        &self,
        file_id: &str,
    ) -> Result<Option<(DriveFile, Option<String>)>, StorageError> {
        let url = format!(
            "{}/files/{}",
            self.inner.config.api_base_url.trim_end_matches('/'),
            encode_path_segment(file_id)
        );
        let response = self
            .inner
            .execute_with_auth_and_retry(|| {
                let query_params = vec![
                    ("supportsAllDrives".to_owned(), "true".to_owned()),
                    ("fields".to_owned(), FILE_FIELDS.to_owned()),
                ];
                self.inner.http.get(&url).query(&query_params)
            })
            .await?;

        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(map_http_error(status, response, None, None).await);
        }
        let etag = extract_raw_etag_header(&response);
        let file: DriveFile = parse_json_response(response, "files.get metadata").await?;
        if file.trashed.unwrap_or(false) {
            return Ok(None);
        }
        Ok(Some((file, etag)))
    }

    async fn resolve_blob_file(
        &self,
        mounted: &MountedWorkspace,
        address: &BlobAddress,
    ) -> Result<Option<(DriveFile, Option<String>)>, StorageError> {
        if let Some(cached_id) = mounted.cached_file_id(&address.blob_id) {
            // Strictly enforce parent containment in `mounted.folder_id` (since `FILE_FIELDS`
            // always requests `parents`); orphaned or moved files must be evicted immediately.
            if let Some((file, etag)) = self.fetch_file_metadata_by_id(&cached_id).await?
                && file.name == address.blob_id.as_str()
                && file.parents.iter().any(|p| p == &mounted.folder_id)
            {
                return Ok(Some((file, etag)));
            }
            mounted.evict_blob(&address.blob_id);
        }

        let mut files = self
            .find_blob_files(&mounted.folder_id, &address.blob_id)
            .await?;
        if files.is_empty() {
            return Ok(None);
        }
        if files.len() > 1 {
            let actual =
                select_canonical_file(&files).and_then(|winner| extract_version_token(winner).ok());
            mounted.emit_event(
                Some(address.blob_id.clone()),
                SyncState::Conflict,
                actual.clone(),
                Some(ConflictDetail::new(None, actual.clone())),
            );
            return Err(StorageError::Conflict {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
                expected: None,
                actual: actual.map(VersionToken::into_inner),
            });
        }
        Ok(files.pop().map(|file| (file, None)))
    }

    async fn initiate_resumable_upload(
        &self,
        mounted: &MountedWorkspace,
        address: &BlobAddress,
        existing_file_id: Option<&str>,
        condition: &WriteCondition,
    ) -> Result<ResumableSessionInit, StorageError> {
        let upload_base = self.inner.config.upload_base_url.trim_end_matches('/');
        let (method, url, body) = if let Some(file_id) = existing_file_id {
            let url = format!("{upload_base}/files/{}", encode_path_segment(file_id));
            let payload = UpdateBlobRequest {
                mime_type: BLOB_CONTENT_TYPE,
            };
            let body = serde_json::to_vec(&payload).map_err(|err| {
                StorageError::BackendUnavailable(format!(
                    "failed serializing Drive update metadata: {err}"
                ))
            })?;
            (Method::PATCH, url, body)
        } else {
            let url = format!("{upload_base}/files");
            let payload = CreateBlobRequest {
                name: address.blob_id.as_str(),
                mime_type: BLOB_CONTENT_TYPE,
                parents: [mounted.folder_id.as_str()],
            };
            let body = serde_json::to_vec(&payload).map_err(|err| {
                StorageError::BackendUnavailable(format!(
                    "failed serializing Drive create metadata: {err}"
                ))
            })?;
            (Method::POST, url, body)
        };

        let expected_version = match condition {
            WriteCondition::IfMatch(token) => Some(token.clone()),
            WriteCondition::Any | WriteCondition::IfNotExists => None,
        };
        let if_match_header = expected_version
            .as_ref()
            .map(|token| mounted.resolve_if_match_header(existing_file_id, token));
        let is_if_not_exists = matches!(condition, WriteCondition::IfNotExists);

        let response = self
            .inner
            .execute_with_auth_and_retry(|| {
                let mut req = self
                    .inner
                    .http
                    .request(method.clone(), &url)
                    .query(&[
                        ("uploadType", "resumable"),
                        ("supportsAllDrives", "true"),
                        ("fields", FILE_FIELDS),
                    ])
                    .header(CONTENT_TYPE, JSON_CONTENT_TYPE)
                    .header(X_UPLOAD_CONTENT_TYPE, BLOB_CONTENT_TYPE)
                    .body(body.clone());
                if let Some(ref etag) = if_match_header {
                    req = req.header(IF_MATCH, etag.as_str());
                } else if is_if_not_exists {
                    req = req.header(IF_NONE_MATCH, "*");
                }
                req
            })
            .await?;

        let status = response.status();
        if status == StatusCode::PRECONDITION_FAILED || status == StatusCode::CONFLICT {
            let actual = self.best_effort_current_version(mounted, address).await;
            mounted.emit_event(
                Some(address.blob_id.clone()),
                SyncState::Conflict,
                actual.clone(),
                Some(ConflictDetail::new(
                    expected_version.clone(),
                    actual.clone(),
                )),
            );
            return Err(StorageError::Conflict {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
                expected: expected_version.map(VersionToken::into_inner),
                actual: actual.map(VersionToken::into_inner),
            });
        }
        if status == StatusCode::NOT_FOUND && existing_file_id.is_some() {
            return Ok(ResumableSessionInit::TargetMissing);
        }
        if !status.is_success() {
            return Err(map_http_error(status, response, Some(address), None).await);
        }

        let raw_location = response
            .headers()
            .get(LOCATION)
            .and_then(|val| val.to_str().ok())
            .ok_or_else(|| {
                StorageError::BackendUnavailable(
                    "Google Drive resumable initiation response omitted `Location` header"
                        .to_owned(),
                )
            })?;
        let session_uri = resolve_location_url(upload_base, raw_location)?;
        Ok(ResumableSessionInit::SessionUri(session_uri))
    }

    async fn upload_resumable_stream(
        &self,
        mounted: &MountedWorkspace,
        address: &BlobAddress,
        session_uri: &str,
        target_file_id: Option<&str>,
        mut stream: BlobStream,
        condition: &WriteCondition,
    ) -> Result<(DriveFile, Option<String>), StorageError> {
        let chunk_size = self.inner.config.upload_chunk_size.max(1);
        let expected_version = match condition {
            WriteCondition::IfMatch(token) => Some(token.clone()),
            WriteCondition::Any | WriteCondition::IfNotExists => None,
        };
        let if_match_header = expected_version
            .as_ref()
            .map(|token| mounted.resolve_if_match_header(target_file_id, token));

        let mut buffer = Vec::<u8>::with_capacity(chunk_size.min(1024 * 1024));
        let mut offset: u64 = 0;

        loop {
            match stream.next_chunk().await {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    buffer.extend_from_slice(&chunk);
                    // Only emit a non-final chunk when strictly MORE than `chunk_size`
                    // bytes are buffered so we guarantee at least 1 trailing byte remains
                    // for the finalized `bytes start-end/total` chunk.
                    while buffer.len() > chunk_size {
                        let tail = buffer.split_off(chunk_size);
                        let chunk_to_send = core::mem::replace(&mut buffer, tail);
                        let chunk_len = u64::try_from(chunk_to_send.len()).unwrap_or(u64::MAX);
                        let end = offset.saturating_add(chunk_len).saturating_sub(1);
                        let content_range = format!("bytes {offset}-{end}/*");

                        match self
                            .send_resumable_chunk(
                                mounted,
                                address,
                                session_uri,
                                &content_range,
                                chunk_to_send,
                                expected_version.as_ref(),
                                if_match_header.as_deref(),
                                false,
                            )
                            .await
                        {
                            Ok(ChunkOutcome::Incomplete(ack_end)) => {
                                let expected_next = offset.saturating_add(chunk_len);
                                if let Some(ack) = ack_end
                                    && ack.saturating_add(1) != expected_next
                                {
                                    self.cancel_resumable_session(session_uri).await;
                                    return Err(StorageError::StreamError(format!(
                                        "Google Drive resumable chunk offset mismatch for `{address}` (expected {}, server acknowledged {})",
                                        expected_next,
                                        ack.saturating_add(1)
                                    )));
                                }
                                offset = expected_next;
                            }
                            Ok(ChunkOutcome::Completed(_, _)) => {
                                self.cancel_resumable_session(session_uri).await;
                                return Err(StorageError::StreamError(format!(
                                    "Google Drive finalized resumable upload prematurely for `{address}`"
                                )));
                            }
                            Err(err) => {
                                self.cancel_resumable_session(session_uri).await;
                                return Err(err);
                            }
                        }
                    }
                }
                Some(Err(stream_err)) => {
                    self.cancel_resumable_session(session_uri).await;
                    return Err(stream_err);
                }
                None => {
                    // EOF reached; send final chunk (or 0-byte finalization).
                    let remaining_len = u64::try_from(buffer.len()).unwrap_or(u64::MAX);
                    let total_len = offset.saturating_add(remaining_len);
                    let content_range = if total_len == 0 {
                        "bytes */0".to_owned()
                    } else {
                        let end = total_len.saturating_sub(1);
                        format!("bytes {offset}-{end}/{total_len}")
                    };

                    match self
                        .send_resumable_chunk(
                            mounted,
                            address,
                            session_uri,
                            &content_range,
                            buffer,
                            expected_version.as_ref(),
                            if_match_header.as_deref(),
                            true,
                        )
                        .await
                    {
                        Ok(ChunkOutcome::Completed(file, etag)) => return Ok((*file, etag)),
                        Ok(ChunkOutcome::Incomplete(_)) => {
                            self.cancel_resumable_session(session_uri).await;
                            return Err(StorageError::StreamError(format!(
                                "Google Drive returned 308 Resume Incomplete on final chunk for `{address}`"
                            )));
                        }
                        Err(err) => {
                            self.cancel_resumable_session(session_uri).await;
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_resumable_chunk(
        &self,
        mounted: &MountedWorkspace,
        address: &BlobAddress,
        session_uri: &str,
        content_range: &str,
        payload: Vec<u8>,
        expected_version: Option<&VersionToken>,
        if_match_header: Option<&str>,
        is_final: bool,
    ) -> Result<ChunkOutcome, StorageError> {
        let response = self
            .inner
            .execute_with_auth_and_retry(|| {
                let mut req = self
                    .inner
                    .http
                    .put(session_uri)
                    .header(CONTENT_TYPE, BLOB_CONTENT_TYPE)
                    .header(CONTENT_RANGE, content_range)
                    .body(payload.clone());
                if let Some(etag) = if_match_header {
                    req = req.header(IF_MATCH, etag);
                }
                req
            })
            .await?;

        let status = response.status();
        if status == StatusCode::PERMANENT_REDIRECT {
            // HTTP 308 Resume Incomplete
            let ack_end = response
                .headers()
                .get(RANGE)
                .and_then(|val| val.to_str().ok())
                .and_then(parse_range_header_end);
            return Ok(ChunkOutcome::Incomplete(ack_end));
        }
        if status == StatusCode::PRECONDITION_FAILED || status == StatusCode::CONFLICT {
            let actual = self.best_effort_current_version(mounted, address).await;
            let expected = expected_version.cloned();
            mounted.emit_event(
                Some(address.blob_id.clone()),
                SyncState::Conflict,
                actual.clone(),
                Some(ConflictDetail::new(expected.clone(), actual.clone())),
            );
            return Err(StorageError::Conflict {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
                expected: expected.map(VersionToken::into_inner),
                actual: actual.map(VersionToken::into_inner),
            });
        }
        if status == StatusCode::NOT_FOUND {
            if let Some(expected) = expected_version {
                return Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: Some(expected.as_str().to_owned()),
                    actual: None,
                });
            }
            return Err(not_found_error(address));
        }
        if status.is_success() {
            let etag = extract_raw_etag_header(&response);
            let file: DriveFile =
                parse_json_response(response, "resumable upload completion").await?;
            return Ok(ChunkOutcome::Completed(Box::new(file), etag));
        }

        let _ = is_final;
        Err(map_http_error(status, response, Some(address), None).await)
    }

    async fn cancel_resumable_session(&self, session_uri: &str) {
        let cancel_result = self
            .inner
            .execute_with_auth_and_retry(|| self.inner.http.delete(session_uri))
            .await;
        if let Err(err) = cancel_result {
            debug!(
                error = %err,
                "best-effort cancellation of Google Drive resumable upload session failed"
            );
        }
    }

    async fn best_effort_delete_file_by_id(&self, file_id: &str) {
        let url = format!(
            "{}/files/{}",
            self.inner.config.api_base_url.trim_end_matches('/'),
            encode_path_segment(file_id)
        );
        let res = self
            .inner
            .execute_with_auth_and_retry(|| {
                self.inner
                    .http
                    .delete(&url)
                    .query(&[("supportsAllDrives", "true")])
            })
            .await;
        if let Err(err) = res {
            debug!(
                file_id = %file_id,
                error = %err,
                "best-effort cleanup of duplicate Drive file failed"
            );
        }
    }

    async fn best_effort_current_version(
        &self,
        mounted: &MountedWorkspace,
        address: &BlobAddress,
    ) -> Option<VersionToken> {
        let files = self
            .find_blob_files(&mounted.folder_id, &address.blob_id)
            .await
            .ok()?;
        let winner = select_canonical_file(&files)?;
        extract_version_token(winner).ok()
    }

    async fn ensure_workspace_watcher(
        &self,
        mounted: &Arc<MountedWorkspace>,
    ) -> Result<(), StorageError> {
        let already_running = mounted
            .watcher
            .handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        if already_running {
            return Ok(());
        }

        // Acquire the Drive change-stream startPageToken BEFORE seeding the folder snapshot
        // so changes occurring during initialization are never missed (overlapping changes
        // already reflected in the snapshot are deduplicated by `ChangeEffect::AlreadyKnown`).
        let start_token = self.inner.fetch_start_page_token().await?;
        {
            let mut cache = mounted
                .cache
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if cache.change_page_token.is_none() {
                cache.change_page_token = Some(start_token);
            }
        }

        // Seed the workspace cache with current folder entries so subsequent remote
        // removals/duplicates can be mapped back to opaque BlobIds accurately.
        let initial_blobs = self.list_workspace_files_internal(mounted).await?;
        for (file, meta) in initial_blobs {
            mounted.record_blob(&meta.id, &file.id, &meta.version, None);
        }

        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            StorageError::BackendUnavailable(
                "GoogleDriveStorageBackend::watch_sync_state requires an active Tokio runtime"
                    .to_owned(),
            )
        })?;

        let mut guard = mounted
            .watcher
            .handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.is_some() || mounted.watcher.stopped.load(Ordering::SeqCst) {
            return Ok(());
        }

        let weak_inner = Arc::downgrade(&self.inner);
        let weak_mounted = Arc::downgrade(mounted);
        let shutdown = Arc::clone(&mounted.watcher.shutdown);
        let poll_interval = self.inner.config.watch_poll_interval;

        let task = handle.spawn(async move {
            run_change_watcher_loop(weak_inner, weak_mounted, shutdown, poll_interval).await;
        });
        *guard = Some(task);
        Ok(())
    }

    async fn list_workspace_files_internal(
        &self,
        mounted: &MountedWorkspace,
    ) -> Result<Vec<(DriveFile, BlobMetadata)>, StorageError> {
        let query = format!(
            "'{}' in parents and mimeType != '{}' and trashed = false",
            escape_drive_query_literal(&mounted.folder_id),
            GOOGLE_DRIVE_FOLDER_MIME_TYPE
        );
        let mut grouped: BTreeMap<BlobId, Vec<DriveFile>> = BTreeMap::new();
        let mut page_token: Option<String> = None;
        let mut seen_tokens = BTreeSet::new();
        let mut pages = 0_usize;
        let mut inspected_items = 0_usize;
        let mut cumulative_bytes = 0_usize;

        loop {
            if pages >= MAX_GDRIVE_LIST_PAGES {
                return Err(StorageError::BackendUnavailable(format!(
                    "Google Drive files.list exceeded maximum page limit ({MAX_GDRIVE_LIST_PAGES}) for workspace `{}`",
                    mounted.workspace_id
                )));
            }
            pages += 1;

            let (page, page_bytes) = self
                .inner
                .list_files_page(
                    &query,
                    page_token.as_deref(),
                    self.inner.config.list_page_size,
                    None,
                )
                .await?;
            cumulative_bytes = cumulative_bytes.saturating_add(page_bytes);
            if cumulative_bytes > MAX_STORAGE_LIST_TOTAL_BYTES {
                return Err(StorageError::BackendUnavailable(format!(
                    "Google Drive files.list exceeded cumulative byte budget ({MAX_STORAGE_LIST_TOTAL_BYTES}) for workspace `{}`",
                    mounted.workspace_id
                )));
            }
            inspected_items = inspected_items.saturating_add(page.files.len());
            if inspected_items > MAX_STORAGE_LIST_ITEMS {
                return Err(StorageError::BackendUnavailable(format!(
                    "Google Drive files.list exceeded maximum item limit ({MAX_STORAGE_LIST_ITEMS}) for workspace `{}`",
                    mounted.workspace_id
                )));
            }
            for file in page.files {
                if file.trashed.unwrap_or(false)
                    || file.mime_type.as_deref() == Some(GOOGLE_DRIVE_FOLDER_MIME_TYPE)
                {
                    continue;
                }
                let Ok(blob_id) = BlobId::new(file.name.as_str()) else {
                    // Ignore non-opaque stray entries so plaintext names never enter blind listings.
                    continue;
                };
                grouped.entry(blob_id).or_default().push(file);
            }
            match page.next_page_token.filter(|t| !t.is_empty()) {
                Some(next) => {
                    if !seen_tokens.insert(next.clone()) {
                        return Err(StorageError::BackendUnavailable(
                            "Google Drive files.list returned a cyclic nextPageToken".to_owned(),
                        ));
                    }
                    page_token = Some(next);
                }
                None => break,
            }
        }

        let mut results = Vec::with_capacity(grouped.len());
        for (_, files) in grouped {
            let Some(canonical) = select_canonical_file(&files).cloned() else {
                continue;
            };
            let metadata = drive_file_to_metadata(&mounted.workspace_id, &canonical)?;
            results.push((canonical, metadata));
        }
        Ok(results)
    }

    async fn check_put_precondition(
        &self,
        mounted: &MountedWorkspace,
        address: &BlobAddress,
        condition: &WriteCondition,
    ) -> Result<(Option<DriveFile>, Option<VersionToken>), StorageError> {
        let existing_files = self
            .find_blob_files(&mounted.folder_id, &address.blob_id)
            .await?;
        if existing_files.len() > 1 {
            let actual = select_canonical_file(&existing_files)
                .and_then(|winner| extract_version_token(winner).ok());
            let expected = match condition {
                WriteCondition::IfMatch(tok) => Some(tok.clone()),
                WriteCondition::Any | WriteCondition::IfNotExists => None,
            };
            mounted.emit_event(
                Some(address.blob_id.clone()),
                SyncState::Conflict,
                actual.clone(),
                Some(ConflictDetail::new(expected.clone(), actual.clone())),
            );
            return Err(StorageError::Conflict {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
                expected: expected.map(VersionToken::into_inner),
                actual: actual.map(VersionToken::into_inner),
            });
        }

        let existing_file = existing_files.into_iter().next();
        let existing_version = match existing_file.as_ref() {
            Some(file) => Some(extract_version_token(file)?),
            None => None,
        };

        if let Err(err) = verify_write_condition(address, existing_version.as_ref(), condition) {
            if let StorageError::Conflict {
                ref expected,
                ref actual,
                ..
            } = err
            {
                let exp_tok = expected.as_deref().and_then(|s| VersionToken::new(s).ok());
                let act_tok = actual.as_deref().and_then(|s| VersionToken::new(s).ok());
                mounted.emit_event(
                    Some(address.blob_id.clone()),
                    SyncState::Conflict,
                    act_tok.clone(),
                    Some(ConflictDetail::new(exp_tok, act_tok)),
                );
            }
            return Err(err);
        }

        Ok((existing_file, existing_version))
    }

    async fn open_put_session(
        &self,
        mounted: &MountedWorkspace,
        address: &BlobAddress,
        existing_file: Option<&DriveFile>,
        condition: &WriteCondition,
    ) -> Result<(String, bool), StorageError> {
        let mut creating_new = existing_file.is_none();
        let session_uri = match self
            .initiate_resumable_upload(
                mounted,
                address,
                existing_file.map(|f| f.id.as_str()),
                condition,
            )
            .await?
        {
            ResumableSessionInit::SessionUri(uri) => uri,
            ResumableSessionInit::TargetMissing => match condition {
                WriteCondition::IfMatch(expected) => {
                    mounted.evict_blob(&address.blob_id);
                    mounted.emit_event(
                        Some(address.blob_id.clone()),
                        SyncState::Conflict,
                        None,
                        Some(ConflictDetail::new(Some(expected.clone()), None)),
                    );
                    return Err(StorageError::Conflict {
                        workspace_id: address.workspace_id.as_str().to_owned(),
                        blob_id: address.blob_id.as_str().to_owned(),
                        expected: Some(expected.as_str().to_owned()),
                        actual: None,
                    });
                }
                WriteCondition::Any | WriteCondition::IfNotExists => {
                    creating_new = true;
                    match self
                        .initiate_resumable_upload(mounted, address, None, condition)
                        .await?
                    {
                        ResumableSessionInit::SessionUri(uri) => uri,
                        ResumableSessionInit::TargetMissing => {
                            return Err(not_found_error(address));
                        }
                    }
                }
            },
        };
        Ok((session_uri, creating_new))
    }

    /// Post-create duplicate reconciliation for new Drive blobs (`IfNotExists` and `Any`).
    ///
    /// Google Drive allows two concurrent `POST /files` calls with the same `name`
    /// in the same parent folder. Detects any concurrent sibling, deterministically
    /// keeps the canonical earliest file, and deletes our losing duplicate:
    /// - Under [`WriteCondition::IfNotExists`], emits [`SyncState::Conflict`] and returns
    ///   [`StorageError::Conflict`].
    /// - Under [`WriteCondition::Any`], converges cleanly onto the canonical surviving file
    ///   so concurrent unconditional creates never wedge the blob in permanent conflict.
    async fn reconcile_post_create_duplicates(
        &self,
        mounted: &MountedWorkspace,
        address: &BlobAddress,
        created_file: DriveFile,
        condition: &WriteCondition,
    ) -> Result<(DriveFile, bool), StorageError> {
        let siblings = self
            .find_blob_files(&mounted.folder_id, &address.blob_id)
            .await?;
        if siblings.len() > 1
            && let Some(winner) = select_canonical_file(&siblings)
            && winner.id != created_file.id
        {
            self.best_effort_delete_file_by_id(&created_file.id).await;
            if matches!(condition, WriteCondition::IfNotExists) {
                let winner_version = extract_version_token(winner).ok();
                mounted.emit_event(
                    Some(address.blob_id.clone()),
                    SyncState::Conflict,
                    winner_version.clone(),
                    Some(ConflictDetail::new(None, winner_version.clone())),
                );
                return Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: None,
                    actual: winner_version.map(VersionToken::into_inner),
                });
            }
            return Ok((winner.clone(), true));
        }
        Ok((created_file, false))
    }
}

enum ResumableSessionInit {
    SessionUri(String),
    TargetMissing,
}

enum ChunkOutcome {
    Incomplete(Option<u64>),
    Completed(Box<DriveFile>, Option<String>),
}

impl GoogleDriveInner {
    fn append_root_list_params(&self, params: &mut Vec<(String, String)>) {
        params.push(("supportsAllDrives".to_owned(), "true".to_owned()));
        match &self.config.root {
            GoogleDriveRoot::AppDataFolder => {
                params.push(("spaces".to_owned(), "appDataFolder".to_owned()));
            }
            GoogleDriveRoot::DriveFolder { .. } => {
                params.push(("spaces".to_owned(), "drive".to_owned()));
                params.push(("includeItemsFromAllDrives".to_owned(), "true".to_owned()));
            }
            GoogleDriveRoot::SharedDrive { drive_id, .. } => {
                params.push(("corpora".to_owned(), "drive".to_owned()));
                params.push(("driveId".to_owned(), drive_id.clone()));
                params.push(("includeItemsFromAllDrives".to_owned(), "true".to_owned()));
            }
        }
    }

    /// Query parameters strictly accepted by `GET /drive/v3/changes/startPageToken`.
    ///
    /// Per Google Drive API v3, `changes.getStartPageToken` only supports
    /// `supportsAllDrives` and `driveId` (never `spaces` or `includeItemsFromAllDrives`).
    fn append_start_page_token_params(&self, params: &mut Vec<(String, String)>) {
        params.push(("supportsAllDrives".to_owned(), "true".to_owned()));
        if let GoogleDriveRoot::SharedDrive { drive_id, .. } = &self.config.root {
            params.push(("driveId".to_owned(), drive_id.clone()));
        }
    }

    fn append_root_changes_params(&self, params: &mut Vec<(String, String)>) {
        params.push(("supportsAllDrives".to_owned(), "true".to_owned()));
        match &self.config.root {
            GoogleDriveRoot::AppDataFolder => {
                params.push(("spaces".to_owned(), "appDataFolder".to_owned()));
            }
            GoogleDriveRoot::DriveFolder { .. } => {
                params.push(("spaces".to_owned(), "drive".to_owned()));
                params.push(("includeItemsFromAllDrives".to_owned(), "true".to_owned()));
            }
            GoogleDriveRoot::SharedDrive { drive_id, .. } => {
                params.push(("driveId".to_owned(), drive_id.clone()));
                params.push(("includeItemsFromAllDrives".to_owned(), "true".to_owned()));
            }
        }
    }

    async fn list_files_page(
        &self,
        query: &str,
        page_token: Option<&str>,
        page_size: u32,
        order_by: Option<&str>,
    ) -> Result<(DriveFileList, usize), StorageError> {
        let url = format!("{}/files", self.config.api_base_url.trim_end_matches('/'));
        let response = self
            .execute_with_auth_and_retry(|| {
                let mut params = vec![
                    ("q".to_owned(), query.to_owned()),
                    ("pageSize".to_owned(), page_size.to_string()),
                    ("fields".to_owned(), FILE_LIST_FIELDS.to_owned()),
                ];
                self.append_root_list_params(&mut params);
                if let Some(order) = order_by {
                    params.push(("orderBy".to_owned(), order.to_owned()));
                }
                if let Some(token) = page_token {
                    params.push(("pageToken".to_owned(), token.to_owned()));
                }
                self.http.get(&url).query(&params)
            })
            .await?;

        let status = response.status();
        if !status.is_success() {
            return Err(map_http_error(status, response, None, None).await);
        }
        parse_json_response_bounded(response, MAX_STORAGE_LIST_PAGE_BYTES, "files.list").await
    }

    async fn fetch_start_page_token(&self) -> Result<String, StorageError> {
        let url = format!(
            "{}/changes/startPageToken",
            self.config.api_base_url.trim_end_matches('/')
        );
        let response = self
            .execute_with_auth_and_retry(|| {
                let mut params = Vec::new();
                self.append_start_page_token_params(&mut params);
                self.http.get(&url).query(&params)
            })
            .await?;

        let status = response.status();
        if !status.is_success() {
            return Err(map_http_error(status, response, None, None).await);
        }
        let parsed: StartPageTokenResponse =
            parse_json_response(response, "changes.getStartPageToken").await?;
        if parsed.start_page_token.is_empty() {
            return Err(StorageError::BackendUnavailable(
                "Google Drive returned an empty changes startPageToken".to_owned(),
            ));
        }
        Ok(parsed.start_page_token)
    }

    async fn list_changes_page(
        &self,
        page_token: &str,
    ) -> Result<(DriveChangeList, usize), StorageError> {
        let url = format!("{}/changes", self.config.api_base_url.trim_end_matches('/'));
        let response = self
            .execute_with_auth_and_retry(|| {
                let mut params = vec![
                    ("pageToken".to_owned(), page_token.to_owned()),
                    (
                        "pageSize".to_owned(),
                        self.config.list_page_size.to_string(),
                    ),
                    ("includeRemoved".to_owned(), "true".to_owned()),
                    ("fields".to_owned(), CHANGES_LIST_FIELDS.to_owned()),
                ];
                self.append_root_changes_params(&mut params);
                self.http.get(&url).query(&params)
            })
            .await?;

        let status = response.status();
        if !status.is_success() {
            return Err(map_http_error(status, response, None, None).await);
        }
        parse_json_response_bounded(response, MAX_STORAGE_LIST_PAGE_BYTES, "changes.list").await
    }

    /// Executes an authenticated Google Drive HTTP request with:
    /// - Single HTTP `401 Unauthorized` token refresh-and-retry.
    /// - Exponential backoff retries on HTTP `429`, Drive `403` rate-limit reasons,
    ///   and transient `500`/`502`/`503`/`504` responses (honoring `Retry-After`).
    ///
    /// Security invariant: bearer tokens are NEVER logged or included in error messages.
    async fn execute_with_auth_and_retry<F>(&self, build: F) -> Result<Response, StorageError>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        let mut token: Zeroizing<String> = self.token_provider.access_token().await?;
        let mut refreshed_after_401 = false;
        let mut backoff_attempt: u32 = 0;

        loop {
            let auth_header = build_bearer_auth_header(&token)?;
            let response = build()
                .header(AUTHORIZATION, auth_header)
                .send()
                .await
                .map_err(|err| map_transport_error(&err))?;

            let status = response.status();

            if status == StatusCode::UNAUTHORIZED {
                if refreshed_after_401 {
                    return Err(StorageError::BackendUnavailable(
                        "Google Drive authentication failed (HTTP 401) after OAuth token refresh"
                            .to_owned(),
                    ));
                }
                debug!(
                    "Google Drive returned HTTP 401; refreshing OAuth bearer token and retrying once"
                );
                token = self.token_provider.refresh_token(&token).await?;
                refreshed_after_401 = true;
                continue;
            }

            if status == StatusCode::TOO_MANY_REQUESTS || is_transient_server_error(status) {
                if backoff_attempt < self.config.max_rate_limit_retries {
                    let delay = compute_rate_limit_backoff(
                        &response,
                        backoff_attempt,
                        self.config.initial_backoff,
                        self.config.max_backoff,
                    );
                    debug!(
                        status = status.as_u16(),
                        attempt = backoff_attempt + 1,
                        delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        "Google Drive transient/rate-limit error; backing off before retry"
                    );
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    tokio::time::sleep(delay).await;
                    continue;
                }
                if status == StatusCode::TOO_MANY_REQUESTS {
                    return Err(StorageError::BackendUnavailable(
                        "Google Drive rate limit exceeded (HTTP 429) after retries".to_owned(),
                    ));
                }
                return Ok(response);
            }

            if status == StatusCode::FORBIDDEN
                && backoff_attempt < self.config.max_rate_limit_retries
            {
                let retry_after = parse_retry_after_header(&response, self.config.max_backoff);
                let bounded = read_error_body_bounded(response, MAX_STORAGE_ERROR_BODY_BYTES).await;
                if let BoundedErrorBody::Complete(ref body_bytes) = bounded
                    && is_drive_rate_limit_error(body_bytes)
                {
                    let delay = retry_after.unwrap_or_else(|| {
                        exponential_backoff(
                            backoff_attempt,
                            self.config.initial_backoff,
                            self.config.max_backoff,
                        )
                    });
                    debug!(
                        attempt = backoff_attempt + 1,
                        delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        "Google Drive rate limit (HTTP 403 rateLimitExceeded); backing off before retry"
                    );
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    tokio::time::sleep(delay).await;
                    continue;
                }
                let body_slice = match &bounded {
                    BoundedErrorBody::Complete(bytes) => Some(bytes.as_slice()),
                    BoundedErrorBody::OversizedOrUnavailable => None,
                };
                let detail = sanitized_drive_error_detail(StatusCode::FORBIDDEN, body_slice);
                return Err(StorageError::BackendUnavailable(format!(
                    "Google Drive HTTP 403: {detail}"
                )));
            }

            return Ok(response);
        }
    }
}

impl StorageBackend for GoogleDriveStorageBackend {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            if self
                .inner
                .workspaces
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(workspace_id)
            {
                return Ok(());
            }

            let folder_id = if let Some(explicit_id) =
                self.inner.config.workspace_folder_ids.get(workspace_id)
            {
                explicit_id.clone()
            } else {
                let root_parent = self.resolve_root_parent_id().await?;
                self.find_or_create_folder(&root_parent, workspace_id.as_str())
                    .await?
            };

            let mounted = Arc::new(MountedWorkspace::new(
                workspace_id.clone(),
                folder_id,
                self.inner.config.event_capacity,
            ));

            let mut guard = self
                .inner
                .workspaces
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            guard.entry(workspace_id.clone()).or_insert(mounted);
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
                mounted.watcher.stop();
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
            let mounted = self.get_mounted(&address.workspace_id)?;
            let (file, etag) = self
                .resolve_blob_file(&mounted, address)
                .await?
                .ok_or_else(|| not_found_error(address))?;
            let mut metadata = drive_file_to_metadata(&address.workspace_id, &file)?;

            let url = format!(
                "{}/files/{}",
                self.inner.config.api_base_url.trim_end_matches('/'),
                encode_path_segment(&file.id)
            );
            let response = self
                .inner
                .execute_with_auth_and_retry(|| {
                    self.inner
                        .http
                        .get(&url)
                        .query(&[("alt", "media"), ("supportsAllDrives", "true")])
                })
                .await?;

            let status = response.status();
            if status == StatusCode::NOT_FOUND {
                mounted.evict_blob(&address.blob_id);
                return Err(not_found_error(address));
            }
            if !status.is_success() {
                return Err(map_http_error(status, response, Some(address), None).await);
            }

            if metadata.size_bytes == 0
                && let Some(len) = response
                    .headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
            {
                metadata.size_bytes = len;
            }
            let effective_etag = etag.or_else(|| extract_raw_etag_header(&response));
            mounted.record_blob(
                &metadata.id,
                &file.id,
                &metadata.version,
                effective_etag.as_deref(),
            );

            let stream = BlobStream::from_stream(ReqwestResponseStream::new(response));
            Ok(BlobObject::new(metadata, stream))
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
            let (existing_file, existing_version) = self
                .check_put_precondition(&mounted, address, &condition)
                .await?;

            mounted.emit_event(
                Some(address.blob_id.clone()),
                SyncState::Syncing,
                existing_version,
                None,
            );

            let (session_uri, creating_new) = self
                .open_put_session(&mounted, address, existing_file.as_ref(), &condition)
                .await?;

            let target_file_id = if creating_new {
                None
            } else {
                existing_file.as_ref().map(|f| f.id.as_str())
            };
            let (created_file, etag) = self
                .upload_resumable_stream(
                    &mounted,
                    address,
                    &session_uri,
                    target_file_id,
                    stream,
                    &condition,
                )
                .await?;

            let (final_file, reconciled_to_sibling) = if creating_new {
                self.reconcile_post_create_duplicates(&mounted, address, created_file, &condition)
                    .await?
            } else {
                (created_file, false)
            };

            let metadata = drive_file_to_metadata(&address.workspace_id, &final_file)?;
            let final_etag = if reconciled_to_sibling {
                None
            } else {
                etag.as_deref()
            };
            mounted.record_blob(&metadata.id, &final_file.id, &metadata.version, final_etag);
            mounted.emit_event(
                Some(address.blob_id.clone()),
                SyncState::Synced,
                Some(metadata.version.clone()),
                None,
            );
            Ok(metadata)
        })
    }

    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let mounted = self.get_mounted(&address.workspace_id)?;
            let (file, etag) = self
                .resolve_blob_file(&mounted, address)
                .await?
                .ok_or_else(|| not_found_error(address))?;

            let current_version = extract_version_token(&file)?;
            if let Some(raw_etag) = etag.as_deref() {
                mounted.record_blob(&address.blob_id, &file.id, &current_version, Some(raw_etag));
            }
            if let Some(expected) = expected_version
                && &current_version != expected
            {
                mounted.emit_event(
                    Some(address.blob_id.clone()),
                    SyncState::Conflict,
                    Some(current_version.clone()),
                    Some(ConflictDetail::new(
                        Some(expected.clone()),
                        Some(current_version.clone()),
                    )),
                );
                return Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: Some(expected.as_str().to_owned()),
                    actual: Some(current_version.into_inner()),
                });
            }

            let url = format!(
                "{}/files/{}",
                self.inner.config.api_base_url.trim_end_matches('/'),
                encode_path_segment(&file.id)
            );
            let if_match_header =
                expected_version.map(|tok| mounted.resolve_if_match_header(Some(&file.id), tok));

            let response = self
                .inner
                .execute_with_auth_and_retry(|| {
                    let mut req = self
                        .inner
                        .http
                        .delete(&url)
                        .query(&[("supportsAllDrives", "true")]);
                    if let Some(ref etag_val) = if_match_header {
                        req = req.header(IF_MATCH, etag_val.as_str());
                    }
                    req
                })
                .await?;

            let status = response.status();
            if status == StatusCode::NOT_FOUND {
                mounted.evict_blob(&address.blob_id);
                return Err(not_found_error(address));
            }
            if status == StatusCode::PRECONDITION_FAILED || status == StatusCode::CONFLICT {
                let actual = self.best_effort_current_version(&mounted, address).await;
                let expected = expected_version.cloned();
                mounted.emit_event(
                    Some(address.blob_id.clone()),
                    SyncState::Conflict,
                    actual.clone(),
                    Some(ConflictDetail::new(expected.clone(), actual.clone())),
                );
                return Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: expected.map(VersionToken::into_inner),
                    actual: actual.map(VersionToken::into_inner),
                });
            }
            if !status.is_success() {
                return Err(map_http_error(status, response, Some(address), None).await);
            }

            mounted.evict_blob(&address.blob_id);
            mounted.emit_event(Some(address.blob_id.clone()), SyncState::Synced, None, None);
            Ok(())
        })
    }

    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        Box::pin(async move {
            let mounted = self.get_mounted(workspace_id)?;
            let pairs = self.list_workspace_files_internal(&mounted).await?;
            let mut out = Vec::with_capacity(pairs.len());
            for (file, meta) in pairs {
                mounted.record_blob(&meta.id, &file.id, &meta.version, None);
                out.push(meta);
            }
            Ok(out)
        })
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        Box::pin(async move {
            let mounted = self.get_mounted(workspace_id)?;
            self.ensure_workspace_watcher(&mounted).await?;
            Ok(mounted.broker.subscribe())
        })
    }
}

async fn run_change_watcher_loop(
    weak_inner: Weak<GoogleDriveInner>,
    weak_mounted: Weak<MountedWorkspace>,
    shutdown: Arc<Notify>,
    poll_interval: Duration,
) {
    loop {
        tokio::select! {
            biased;
            () = shutdown.notified() => break,
            () = tokio::time::sleep(poll_interval) => {}
        }

        let (Some(inner), Some(mounted)) = (weak_inner.upgrade(), weak_mounted.upgrade()) else {
            break;
        };
        if mounted.watcher.stopped.load(Ordering::SeqCst) {
            break;
        }

        poll_workspace_changes_once(&inner, &mounted).await;
    }
}

async fn poll_workspace_changes_once(inner: &GoogleDriveInner, mounted: &MountedWorkspace) {
    let mut current_token = {
        let cache = mounted.cache.read().unwrap_or_else(PoisonError::into_inner);
        cache.change_page_token.clone()
    };

    let Some(mut page_token) = current_token.take() else {
        match inner.fetch_start_page_token().await {
            Ok(tok) => {
                mounted
                    .cache
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .change_page_token = Some(tok);
            }
            Err(err) => handle_watcher_poll_error(mounted, &err),
        }
        return;
    };

    let mut seen_tokens = BTreeSet::new();
    seen_tokens.insert(page_token.clone());
    let mut pages_fetched = 0_usize;
    let mut changes_processed = 0_usize;
    let mut cumulative_bytes = 0_usize;
    loop {
        match inner.list_changes_page(&page_token).await {
            Ok((page, page_bytes)) => {
                pages_fetched = pages_fetched.saturating_add(1);
                cumulative_bytes = cumulative_bytes.saturating_add(page_bytes);
                changes_processed = changes_processed.saturating_add(page.changes.len());

                // Recover from Offline posture on successful Drive API response.
                let was_offline = {
                    let mut cache = mounted
                        .cache
                        .write()
                        .unwrap_or_else(PoisonError::into_inner);
                    let prev = cache.offline;
                    cache.offline = false;
                    prev
                };
                if was_offline {
                    mounted.emit_event(None, SyncState::Synced, None, None);
                }

                for change in page.changes {
                    apply_drive_change(mounted, change);
                }

                if let Some(next) = page.next_page_token.filter(|t| !t.is_empty()) {
                    if !seen_tokens.insert(next.clone()) {
                        mounted.emit_event(
                            None,
                            SyncState::Error(
                                "Google Drive changes.list returned a cyclic nextPageToken"
                                    .to_owned(),
                            ),
                            None,
                            None,
                        );
                        break;
                    }
                    // Persist per-page progress so mid-poll errors or per-poll budget yields
                    // resume cleanly at `next` without replaying already-processed pages.
                    mounted
                        .cache
                        .write()
                        .unwrap_or_else(PoisonError::into_inner)
                        .change_page_token = Some(next.clone());
                    if pages_fetched >= MAX_GDRIVE_CHANGE_PAGES_PER_POLL
                        || changes_processed >= MAX_GDRIVE_CHANGE_ITEMS_PER_POLL
                        || cumulative_bytes >= MAX_STORAGE_LIST_TOTAL_BYTES
                    {
                        debug!(
                            workspace_id = %mounted.workspace_id,
                            pages_fetched,
                            changes_processed,
                            "Google Drive changes.list reached per-poll budget; yielding with saved resumable cursor"
                        );
                        break;
                    }
                    page_token = next;
                } else {
                    if let Some(new_start) = page.new_start_page_token.filter(|t| !t.is_empty()) {
                        mounted
                            .cache
                            .write()
                            .unwrap_or_else(PoisonError::into_inner)
                            .change_page_token = Some(new_start);
                    }
                    break;
                }
            }
            Err(err) => {
                handle_watcher_poll_error(mounted, &err);
                break;
            }
        }
    }
}

fn handle_watcher_poll_error(mounted: &MountedWorkspace, err: &StorageError) {
    match err {
        StorageError::Offline(_) => {
            let should_emit = {
                let mut cache = mounted
                    .cache
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                let prev = cache.offline;
                cache.offline = true;
                !prev
            };
            if should_emit {
                mounted.emit_event(None, SyncState::Offline, None, None);
            }
        }
        other => {
            warn!(
                workspace_id = %mounted.workspace_id,
                error = %other,
                "Google Drive changes.list poll encountered error"
            );
            mounted.emit_event(None, SyncState::Error(other.to_string()), None, None);
        }
    }
}

enum ChangeEffect {
    DuplicateConflict {
        local_version: Option<VersionToken>,
        remote_version: VersionToken,
    },
    RemoteUpdated(VersionToken),
    AlreadyKnown,
}

fn evict_tracked_file_id(mounted: &MountedWorkspace, file_id: &str) -> Option<BlobId> {
    let mut cache = mounted
        .cache
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    let blob_id = cache.file_id_to_blob.remove(file_id)?;
    cache.blob_etags.retain(|(fid, _), _| fid != file_id);
    if cache
        .blob_to_file_id
        .get(&blob_id)
        .is_some_and(|id| id == file_id)
    {
        cache.blob_to_file_id.remove(&blob_id);
        cache.known_versions.remove(&blob_id);
    }
    Some(blob_id)
}

fn apply_removed_drive_change(mounted: &MountedWorkspace, change: &DriveChange) {
    let removed_file_id = change
        .file_id
        .as_deref()
        .or_else(|| change.file.as_ref().map(|f| f.id.as_str()));
    let Some(file_id) = removed_file_id else {
        return;
    };

    let resolved_blob_id = evict_tracked_file_id(mounted, file_id).or_else(|| {
        change.file.as_ref().and_then(|file| {
            if file.parents.iter().any(|p| p == &mounted.folder_id) {
                BlobId::new(file.name.as_str()).ok()
            } else {
                None
            }
        })
    });

    if let Some(blob_id) = resolved_blob_id {
        mounted.emit_event(Some(blob_id), SyncState::Synced, None, None);
    }
}

fn apply_drive_change(mounted: &MountedWorkspace, change: DriveChange) {
    let is_removed = change.removed
        || change
            .file
            .as_ref()
            .and_then(|f| f.trashed)
            .unwrap_or(false);

    if is_removed {
        apply_removed_drive_change(mounted, &change);
        return;
    }

    let Some(file) = change.file else {
        return;
    };

    // Strict workspace isolation: if a previously tracked file was reparented out of
    // `mounted.folder_id`, evict it and emit removal; ignore unrelated external files.
    if !file.parents.iter().any(|p| p == &mounted.folder_id) {
        if let Some(evicted_blob) = evict_tracked_file_id(mounted, &file.id) {
            mounted.emit_event(Some(evicted_blob), SyncState::Synced, None, None);
        }
        return;
    }
    if file.mime_type.as_deref() == Some(GOOGLE_DRIVE_FOLDER_MIME_TYPE) {
        return;
    }
    let Ok(blob_id) = BlobId::new(file.name.as_str()) else {
        return;
    };
    let Ok(new_version) = extract_version_token(&file) else {
        return;
    };

    let effect = {
        let mut cache = mounted
            .cache
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        match cache.blob_to_file_id.get(&blob_id) {
            Some(existing_file_id) if existing_file_id != &file.id => {
                let local_version = cache.known_versions.get(&blob_id).cloned();
                ChangeEffect::DuplicateConflict {
                    local_version,
                    remote_version: new_version,
                }
            }
            Some(_)
                if cache
                    .known_versions
                    .get(&blob_id)
                    .is_some_and(|v| v == &new_version) =>
            {
                ChangeEffect::AlreadyKnown
            }
            _ => {
                cache
                    .blob_to_file_id
                    .insert(blob_id.clone(), file.id.clone());
                cache
                    .file_id_to_blob
                    .insert(file.id.clone(), blob_id.clone());
                cache
                    .known_versions
                    .insert(blob_id.clone(), new_version.clone());
                cache.blob_etags.retain(|(fid, _), _| fid != &file.id);
                ChangeEffect::RemoteUpdated(new_version)
            }
        }
    };

    match effect {
        ChangeEffect::DuplicateConflict {
            local_version,
            remote_version,
        } => {
            mounted.emit_event(
                Some(blob_id),
                SyncState::Conflict,
                Some(remote_version.clone()),
                Some(ConflictDetail::new(local_version, Some(remote_version))),
            );
        }
        ChangeEffect::RemoteUpdated(version) => {
            mounted.emit_event(Some(blob_id), SyncState::Synced, Some(version), None);
        }
        ChangeEffect::AlreadyKnown => {}
    }
}

type ChunkReadResult = (Response, Result<Option<Vec<u8>>, reqwest::Error>);
type ChunkReadFuture = BoxFuture<'static, ChunkReadResult>;

enum HttpStreamState {
    Idle(Option<Response>),
    Reading(ChunkReadFuture),
    Done,
}

struct ReqwestResponseStream {
    state: HttpStreamState,
}

impl ReqwestResponseStream {
    const fn new(response: Response) -> Self {
        Self {
            state: HttpStreamState::Idle(Some(response)),
        }
    }
}

impl AsyncByteStream for ReqwestResponseStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>> {
        loop {
            match &mut self.state {
                HttpStreamState::Done => return Poll::Ready(None),
                HttpStreamState::Idle(slot) => {
                    let Some(mut response) = slot.take() else {
                        self.state = HttpStreamState::Done;
                        return Poll::Ready(None);
                    };
                    let fut: ChunkReadFuture = Box::pin(async move {
                        let res = response.chunk().await.map(|opt| opt.map(|b| b.to_vec()));
                        (response, res)
                    });
                    self.state = HttpStreamState::Reading(fut);
                }
                HttpStreamState::Reading(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready((response, Ok(Some(bytes)))) => {
                        self.state = HttpStreamState::Idle(Some(response));
                        if !bytes.is_empty() {
                            return Poll::Ready(Some(Ok(bytes)));
                        }
                    }
                    Poll::Ready((_, Ok(None))) => {
                        self.state = HttpStreamState::Done;
                        return Poll::Ready(None);
                    }
                    Poll::Ready((_, Err(err))) => {
                        self.state = HttpStreamState::Done;
                        return Poll::Ready(Some(Err(StorageError::StreamError(format!(
                            "failed streaming ciphertext chunk from Google Drive: {err}"
                        )))));
                    }
                },
            }
        }
    }
}

fn select_canonical_file(files: &[DriveFile]) -> Option<&DriveFile> {
    files.iter().min_by(|a, b| {
        let key_a = (a.created_time.as_deref().unwrap_or("~"), a.id.as_str());
        let key_b = (b.created_time.as_deref().unwrap_or("~"), b.id.as_str());
        key_a.cmp(&key_b)
    })
}

fn validate_base_urls(config: &GoogleDriveConfig) -> Result<(), StorageError> {
    let _ = validate_base_url(
        &config.api_base_url,
        "api_base_url",
        config.allow_insecure_http,
    )?;
    let _ = validate_base_url(
        &config.upload_base_url,
        "upload_base_url",
        config.allow_insecure_http,
    )?;
    Ok(())
}

fn validate_base_url(
    raw: &str,
    label: &str,
    allow_insecure_http: bool,
) -> Result<Url, StorageError> {
    let parsed = Url::parse(raw).map_err(|err| {
        StorageError::BackendUnavailable(format!("invalid Google Drive `{label}` URL: {err}"))
    })?;
    if !parsed.has_host() {
        return Err(StorageError::BackendUnavailable(format!(
            "invalid Google Drive `{label}` URL: missing host"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(StorageError::BackendUnavailable(format!(
            "invalid Google Drive `{label}` URL: embedded credentials are not permitted"
        )));
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_insecure_http => Ok(parsed),
        "http" => Err(StorageError::BackendUnavailable(format!(
            "Google Drive `{label}` requires HTTPS unless `allow_insecure_http` is explicitly enabled"
        ))),
        other => Err(StorageError::BackendUnavailable(format!(
            "unsupported Google Drive `{label}` URL scheme `{other}`"
        ))),
    }
}

fn drive_file_to_metadata(
    workspace_id: &WorkspaceId,
    file: &DriveFile,
) -> Result<BlobMetadata, StorageError> {
    let id = BlobId::new(file.name.as_str())?;
    let size_bytes = file
        .size
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let version = extract_version_token(file)?;
    let updated_at_ms = file
        .modified_time
        .as_deref()
        .and_then(parse_rfc3339_millis)
        .unwrap_or_else(now_millis);

    Ok(BlobMetadata {
        workspace_id: workspace_id.clone(),
        id,
        size_bytes,
        version,
        updated_at_ms,
        hydration: BlobHydrationState::Hydrated,
    })
}

/// Derives a consistent optimistic concurrency [`VersionToken`] strictly from Drive JSON
/// fields present across `files.get`, `files.list`, upload responses, and `changes.list`:
/// `headRevisionId` → `v{version}` → `id`.
fn extract_version_token(file: &DriveFile) -> Result<VersionToken, StorageError> {
    if let Some(rev) = file.head_revision_id.as_deref().filter(|s| !s.is_empty())
        && let Ok(token) = VersionToken::new(rev)
    {
        return Ok(token);
    }
    if let Some(ver) = file.version.as_deref().filter(|s| !s.is_empty()) {
        let candidate = format!("v{ver}");
        if let Ok(token) = VersionToken::new(candidate) {
            return Ok(token);
        }
    }
    VersionToken::new(file.id.as_str())
}

fn extract_raw_etag_header(response: &Response) -> Option<String> {
    let raw = response.headers().get(ETAG)?.to_str().ok()?.trim();
    if raw.is_empty() {
        None
    } else {
        Some(raw.to_owned())
    }
}

/// Formats an entity-tag as a valid RFC 9110 §13.1.1 `If-Match` value (`*` or a quoted
/// strong entity-tag `"..."`).
fn format_if_match_etag(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "*" {
        return "*".to_owned();
    }
    let without_weak = trimmed.strip_prefix("W/").unwrap_or(trimmed);
    if let Some(inner) = without_weak
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        && !inner.is_empty()
        && !inner.contains('"')
    {
        return format!("\"{inner}\"");
    }
    let escaped = without_weak.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn parse_rfc3339_millis(raw: &str) -> Option<u64> {
    let parsed = DateTime::parse_from_rfc3339(raw).ok()?;
    u64::try_from(parsed.timestamp_millis()).ok()
}

fn parse_range_header_end(raw: &str) -> Option<u64> {
    let range = raw.trim().strip_prefix("bytes=")?;
    let (_, end_str) = range.split_once('-')?;
    end_str.trim().parse::<u64>().ok()
}

/// Resolves and strictly validates a Google Drive resumable upload `Location` header
/// against `upload_base_url`.
///
/// Prevents SSRF and OAuth bearer token exfiltration by rejecting protocol-relative
/// (`//...`) paths, scheme downgrades, embedded credentials, and any host or port
/// differing from `upload_base_url`.
fn resolve_location_url(upload_base_url: &str, location: &str) -> Result<String, StorageError> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") {
        return Err(StorageError::BackendUnavailable(
            "Google Drive returned an invalid or protocol-relative resumable `Location` header"
                .to_owned(),
        ));
    }

    let base = Url::parse(upload_base_url).map_err(|err| {
        StorageError::BackendUnavailable(format!("invalid upload_base_url: {err}"))
    })?;
    let resolved = if trimmed.starts_with('/') {
        base.join(trimmed).map_err(|err| {
            StorageError::BackendUnavailable(format!(
                "invalid relative Google Drive resumable `Location` header: {err}"
            ))
        })?
    } else {
        Url::parse(trimmed).map_err(|err| {
            StorageError::BackendUnavailable(format!(
                "invalid Google Drive resumable `Location` URL: {err}"
            ))
        })?
    };

    if resolved.scheme() != base.scheme()
        || resolved.host_str().is_none()
        || resolved.host_str() != base.host_str()
        || resolved.port_or_known_default() != base.port_or_known_default()
        || !resolved.username().is_empty()
        || resolved.password().is_some()
    {
        return Err(StorageError::BackendUnavailable(
            "Google Drive resumable session `Location` origin does not match `upload_base_url`"
                .to_owned(),
        ));
    }

    Ok(resolved.into())
}

fn escape_drive_query_literal(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '\'' => escaped.push_str("\\'"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn encode_path_segment(segment: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
    out
}

const fn is_transient_server_error(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn parse_retry_after_header(response: &Response, max_backoff: Duration) -> Option<Duration> {
    let raw = response.headers().get(RETRY_AFTER)?.to_str().ok()?.trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs).min(max_backoff))
}

fn exponential_backoff(attempt: u32, initial: Duration, max: Duration) -> Duration {
    let factor = 1_u32.checked_shl(attempt).unwrap_or(u32::MAX);
    initial.saturating_mul(factor).min(max)
}

fn compute_rate_limit_backoff(
    response: &Response,
    attempt: u32,
    initial: Duration,
    max: Duration,
) -> Duration {
    parse_retry_after_header(response, max)
        .unwrap_or_else(|| exponential_backoff(attempt, initial, max))
}

fn is_drive_rate_limit_error(body: &[u8]) -> bool {
    let Ok(envelope) = serde_json::from_slice::<DriveErrorEnvelope>(body) else {
        return false;
    };
    let Some(error) = envelope.error else {
        return false;
    };
    error.errors.iter().any(|detail| {
        matches!(
            detail.reason.as_deref(),
            Some("rateLimitExceeded" | "userRateLimitExceeded" | "sharingRateLimitExceeded")
        )
    })
}

/// Maps Google Drive HTTP status codes and allowlisted error `reason` tokens to fixed
/// static diagnostics so raw provider error messages or bodies never leak into `StorageError`,
/// tracing logs, or `WebView` sync DTOs.
fn sanitized_drive_error_detail(status: StatusCode, body: Option<&[u8]>) -> &'static str {
    if let Some(bytes) = body
        && let Ok(envelope) = serde_json::from_slice::<DriveErrorEnvelope>(bytes)
        && let Some(err_body) = envelope.error
    {
        for detail in &err_body.errors {
            if let Some(reason) = detail.reason.as_deref() {
                let mapped = match reason {
                    "rateLimitExceeded" | "userRateLimitExceeded" | "sharingRateLimitExceeded" => {
                        Some("rate limit exceeded")
                    }
                    "quotaExceeded" | "storageQuotaExceeded" => Some("storage quota exceeded"),
                    "insufficientFilePermissions"
                    | "forbidden"
                    | "appNotAuthorizedToFile"
                    | "cannotModifyInheritedTeamDrivePermission"
                    | "domainPolicy" => Some("insufficient permissions"),
                    "authError" => Some("authentication failed"),
                    "notFound" => Some("resource not found"),
                    "alreadyExists" => Some("resource already exists"),
                    "conditionNotMet" => Some("precondition failed"),
                    "backendError" | "internalError" => Some("backend service error"),
                    "badRequest" | "invalid" => Some("invalid request"),
                    _ => None,
                };
                if let Some(label) = mapped {
                    return label;
                }
            }
        }
    }

    match status {
        StatusCode::BAD_REQUEST => "bad request",
        StatusCode::UNAUTHORIZED => "unauthorized",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::NOT_FOUND => "not found",
        StatusCode::CONFLICT => "conflict",
        StatusCode::PRECONDITION_FAILED => "precondition failed",
        StatusCode::TOO_MANY_REQUESTS => "too many requests",
        StatusCode::INTERNAL_SERVER_ERROR
        | StatusCode::BAD_GATEWAY
        | StatusCode::SERVICE_UNAVAILABLE
        | StatusCode::GATEWAY_TIMEOUT => "service error",
        _ => "unexpected response",
    }
}

async fn parse_json_response<T: for<'de> Deserialize<'de>>(
    response: Response,
    operation: &str,
) -> Result<T, StorageError> {
    let (parsed, _) =
        parse_json_response_bounded(response, MAX_STORAGE_CONTROL_BODY_BYTES, operation).await?;
    Ok(parsed)
}

async fn parse_json_response_bounded<T: for<'de> Deserialize<'de>>(
    response: Response,
    max_bytes: usize,
    operation: &str,
) -> Result<(T, usize), StorageError> {
    read_json_bounded(response, max_bytes, &format!("Google Drive {operation}")).await
}

async fn map_http_error(
    status: StatusCode,
    response: Response,
    address: Option<&BlobAddress>,
    expected_version: Option<&VersionToken>,
) -> StorageError {
    if status == StatusCode::NOT_FOUND
        && let Some(addr) = address
    {
        return not_found_error(addr);
    }
    if (status == StatusCode::PRECONDITION_FAILED || status == StatusCode::CONFLICT)
        && let Some(addr) = address
    {
        return StorageError::Conflict {
            workspace_id: addr.workspace_id.as_str().to_owned(),
            blob_id: addr.blob_id.as_str().to_owned(),
            expected: expected_version.map(|v| v.as_str().to_owned()),
            actual: None,
        };
    }

    let bounded = read_error_body_bounded(response, MAX_STORAGE_ERROR_BODY_BYTES).await;
    let body_slice = match &bounded {
        BoundedErrorBody::Complete(bytes) => Some(bytes.as_slice()),
        BoundedErrorBody::OversizedOrUnavailable => None,
    };
    let detail = sanitized_drive_error_detail(status, body_slice);
    StorageError::BackendUnavailable(format!("Google Drive HTTP {}: {detail}", status.as_u16()))
}

fn map_transport_error(err: &reqwest::Error) -> StorageError {
    let sanitized = sanitize_reqwest_error_url(err);
    if err.is_connect() || err.is_timeout() {
        StorageError::Offline(format!("Google Drive unreachable: {sanitized}"))
    } else {
        StorageError::Io(format!("Google Drive transport error: {sanitized}"))
    }
}

fn not_found_error(address: &BlobAddress) -> StorageError {
    StorageError::NotFound {
        workspace_id: address.workspace_id.as_str().to_owned(),
        blob_id: address.blob_id.as_str().to_owned(),
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn build_bearer_auth_header(token: &str) -> Result<HeaderValue, StorageError> {
    if token.is_empty() || !token.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(StorageError::BackendUnavailable(
            "Google Drive OAuth bearer token is empty or contains invalid header characters"
                .to_owned(),
        ));
    }
    let mut formatted = Zeroizing::new(String::with_capacity(7 + token.len()));
    formatted.push_str("Bearer ");
    formatted.push_str(token);
    let mut header = HeaderValue::from_str(&formatted).map_err(|_| {
        StorageError::BackendUnavailable(
            "Google Drive OAuth bearer token could not be encoded as HTTP Authorization header"
                .to_owned(),
        )
    })?;
    header.set_sensitive(true);
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_token_provider_redacts_secret_in_debug() {
        let secret = "ya29.super-secret-oauth-bearer-token-do-not-log";
        let provider = StaticTokenProvider::new(secret);
        let debug_str = format!("{provider:?}");
        assert!(debug_str.contains("<redacted>"));
        assert!(!debug_str.contains(secret));

        let backend = GoogleDriveStorageBackend::new(
            GoogleDriveConfig::app_data_folder(),
            Arc::new(provider),
        )
        .unwrap();
        let backend_debug = format!("{backend:?}");
        assert!(backend_debug.contains("<redacted>"));
        assert!(!backend_debug.contains(secret));
    }

    #[test]
    fn base_url_validation_enforces_https_by_default_and_rejects_bad_schemes() {
        let provider: Arc<dyn TokenProvider> = Arc::new(StaticTokenProvider::new("tok"));

        // Plaintext HTTP rejected by default in both `new` and `with_http_client`.
        let insecure_cfg = GoogleDriveConfig::app_data_folder().with_endpoints(
            "http://127.0.0.1:8080/drive/v3",
            "http://127.0.0.1:8080/upload/drive/v3",
        );
        assert!(
            GoogleDriveStorageBackend::new(insecure_cfg.clone(), Arc::clone(&provider)).is_err()
        );
        assert!(
            GoogleDriveStorageBackend::with_http_client(
                insecure_cfg.clone(),
                Arc::clone(&provider),
                Client::new(),
            )
            .is_err()
        );

        // Explicitly enabling `allow_insecure_http` allows localhost HTTP for mock testing.
        let allowed_cfg = insecure_cfg.with_allow_insecure_http(true);
        assert!(GoogleDriveStorageBackend::new(allowed_cfg.clone(), Arc::clone(&provider)).is_ok());
        assert!(
            GoogleDriveStorageBackend::with_http_client(
                allowed_cfg,
                Arc::clone(&provider),
                Client::new(),
            )
            .is_ok()
        );

        // Non-HTTP(S) schemes and embedded credentials are always rejected.
        let bad_scheme = GoogleDriveConfig::app_data_folder()
            .with_allow_insecure_http(true)
            .with_api_base_url("ftp://example.com/drive/v3");
        assert!(GoogleDriveStorageBackend::new(bad_scheme, Arc::clone(&provider)).is_err());

        let embedded_creds = GoogleDriveConfig::app_data_folder()
            .with_api_base_url("https://user:pass@www.googleapis.com/drive/v3");
        assert!(GoogleDriveStorageBackend::new(embedded_creds, provider).is_err());
    }

    #[test]
    fn drive_query_escaping_and_path_encoding_prevent_injection() {
        assert_eq!(
            escape_drive_query_literal("Veil's\\Root"),
            "Veil\\'s\\\\Root"
        );
        assert_eq!(encode_path_segment("abc_123-XYZ.~"), "abc_123-XYZ.~");
        assert_eq!(encode_path_segment("a/b?c#d"), "a%2Fb%3Fc%23d");
    }

    #[test]
    fn version_extraction_is_consistent_and_if_match_is_rfc9110_quoted() {
        assert_eq!(format_if_match_etag("rev_99"), "\"rev_99\"");
        assert_eq!(format_if_match_etag("\"etag-2\""), "\"etag-2\"");
        assert_eq!(format_if_match_etag("W/\"etag-1\""), "\"etag-1\"");
        assert_eq!(format_if_match_etag("*"), "*");

        let file = DriveFile {
            id: "file_id_1".to_owned(),
            name: "blob_1".to_owned(),
            size: Some("42".to_owned()),
            mime_type: Some(BLOB_CONTENT_TYPE.to_owned()),
            head_revision_id: Some("rev_99".to_owned()),
            version: Some("7".to_owned()),
            created_time: None,
            modified_time: Some("2026-12-04T12:00:00Z".to_owned()),
            trashed: Some(false),
            parents: vec!["folder_1".to_owned()],
        };
        assert_eq!(extract_version_token(&file).unwrap().as_str(), "rev_99");

        // When headRevisionId is absent (e.g. 0-byte Drive files), strictly uses `v{version}` -> `id`.
        let mut no_rev = file.clone();
        no_rev.head_revision_id = None;
        assert_eq!(extract_version_token(&no_rev).unwrap().as_str(), "v7");

        no_rev.version = None;
        assert_eq!(
            extract_version_token(&no_rev).unwrap().as_str(),
            "file_id_1"
        );
    }

    #[test]
    fn blind_payload_serialization_contains_zero_plaintext_or_indexable_fields() {
        let create_blob = CreateBlobRequest {
            name: "blob_9f86d081",
            mime_type: BLOB_CONTENT_TYPE,
            parents: ["folder_ws_1"],
        };
        let create_json = serde_json::to_value(&create_blob).unwrap();
        let obj = create_json.as_object().unwrap();
        assert_eq!(obj.len(), 3);
        assert_eq!(obj.get("name").unwrap(), "blob_9f86d081");
        assert_eq!(obj.get("mimeType").unwrap(), "application/octet-stream");
        assert!(obj.get("description").is_none());
        assert!(obj.get("indexableText").is_none());
        assert!(obj.get("contentHints").is_none());
        assert!(obj.get("properties").is_none());

        let update_blob = UpdateBlobRequest {
            mime_type: BLOB_CONTENT_TYPE,
        };
        let update_json = serde_json::to_value(&update_blob).unwrap();
        let update_obj = update_json.as_object().unwrap();
        assert_eq!(update_obj.len(), 1);
        assert_eq!(
            update_obj.get("mimeType").unwrap(),
            "application/octet-stream"
        );
    }

    #[test]
    fn resolve_location_enforces_same_origin_and_blocks_ssrf() {
        let https_base = "https://www.googleapis.com/upload/drive/v3";
        assert_eq!(
            resolve_location_url(
                https_base,
                "https://www.googleapis.com/upload/drive/v3/files?upload_id=abc"
            )
            .unwrap(),
            "https://www.googleapis.com/upload/drive/v3/files?upload_id=abc"
        );
        assert_eq!(
            resolve_location_url(https_base, "/upload/drive/v3/files?upload_id=abc").unwrap(),
            "https://www.googleapis.com/upload/drive/v3/files?upload_id=abc"
        );

        // Must reject cross-host, scheme downgrade, port mismatch, protocol-relative `//`, and userinfo.
        for malicious in [
            "https://evil.example/upload/session/1",
            "http://www.googleapis.com/upload/drive/v3/files?upload_id=abc",
            "https://www.googleapis.com:8443/upload/drive/v3/files?upload_id=abc",
            "//evil.example/steal-token",
            "https://user:pass@www.googleapis.com/upload/session/1",
            "relative/no-slash",
            "",
        ] {
            assert!(
                resolve_location_url(https_base, malicious).is_err(),
                "expected malicious Location `{malicious}` to be rejected"
            );
        }

        let local_base = "http://127.0.0.1:9000/upload/drive/v3";
        assert_eq!(
            resolve_location_url(local_base, "http://127.0.0.1:9000/upload/session/1").unwrap(),
            "http://127.0.0.1:9000/upload/session/1"
        );
        assert!(
            resolve_location_url(local_base, "http://127.0.0.1:9001/upload/session/1").is_err()
        );
    }

    #[test]
    fn select_canonical_file_returns_none_for_empty_slice_and_earliest_otherwise() {
        assert!(select_canonical_file(&[]).is_none());

        let newer = DriveFile {
            id: "f2".to_owned(),
            name: "blob_a".to_owned(),
            size: None,
            mime_type: None,
            head_revision_id: None,
            version: None,
            created_time: Some("2026-12-09T02:00:00Z".to_owned()),
            modified_time: None,
            trashed: None,
            parents: Vec::new(),
        };
        let older = DriveFile {
            id: "f1".to_owned(),
            name: "blob_a".to_owned(),
            size: None,
            mime_type: None,
            head_revision_id: None,
            version: None,
            created_time: Some("2026-12-09T01:00:00Z".to_owned()),
            modified_time: None,
            trashed: None,
            parents: Vec::new(),
        };
        assert_eq!(select_canonical_file(&[newer, older]).unwrap().id, "f1");
    }

    #[test]
    fn sanitized_drive_error_detail_never_leaks_raw_provider_messages() {
        let secret_body = br#"{"error":{"message":"RAW_PROVIDER_SECRET_XYZ","errors":[{"reason":"insufficientFilePermissions"}]}}"#;
        let detail = sanitized_drive_error_detail(StatusCode::FORBIDDEN, Some(secret_body));
        assert_eq!(detail, "insufficient permissions");
        assert!(!detail.contains("RAW_PROVIDER_SECRET_XYZ"));

        let unknown_reason = br#"{"error":{"message":"INTERNAL_STACK_TRACE","errors":[{"reason":"customInternalReason"}]}}"#;
        let detail_500 =
            sanitized_drive_error_detail(StatusCode::INTERNAL_SERVER_ERROR, Some(unknown_reason));
        assert_eq!(detail_500, "service error");
        assert!(!detail_500.contains("INTERNAL_STACK_TRACE"));

        let raw_html = b"<html><body>RAW_SECRET_HTML</body></html>";
        let detail_400 = sanitized_drive_error_detail(StatusCode::BAD_REQUEST, Some(raw_html));
        assert_eq!(detail_400, "bad request");
        assert!(!detail_400.contains("RAW_SECRET_HTML"));
    }

    #[test]
    fn parse_range_header_extracts_acknowledged_end_offset() {
        assert_eq!(parse_range_header_end("bytes=0-1023"), Some(1023));
        assert_eq!(parse_range_header_end("bytes=0-0"), Some(0));
        assert_eq!(parse_range_header_end("invalid"), None);
    }

    #[test]
    fn build_bearer_auth_header_marks_header_sensitive_and_rejects_invalid_tokens() {
        let header = build_bearer_auth_header("ya29.top-secret-token").unwrap();
        assert!(header.is_sensitive());
        assert_eq!(header.to_str().unwrap(), "Bearer ya29.top-secret-token");
        let debug_repr = format!("{header:?}");
        assert!(
            !debug_repr.contains("top-secret-token"),
            "sensitive header Debug output leaked bearer token: {debug_repr}"
        );

        for invalid in [
            "",
            "   ",
            "tok with space",
            "tok\r\nX-Inject: 1",
            "tok\0nul",
        ] {
            let err = build_bearer_auth_header(invalid).unwrap_err();
            assert!(matches!(err, StorageError::BackendUnavailable(_)));
            assert!(
                !err.to_string().contains("X-Inject"),
                "error leaked rejected token content: {err}"
            );
        }
    }

    #[tokio::test]
    async fn static_token_provider_returns_zeroizing_token_and_redacts_debug() {
        let provider = StaticTokenProvider::new("ya29.static-secret-999");
        let debug_repr = format!("{provider:?}");
        assert!(!debug_repr.contains("static-secret-999"));
        let token: Zeroizing<String> = provider.access_token().await.unwrap();
        assert_eq!(token.as_str(), "ya29.static-secret-999");
    }
}
