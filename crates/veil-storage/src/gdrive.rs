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
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, IF_MATCH, IF_NONE_MATCH,
    LOCATION, RANGE, RETRY_AFTER,
};
use reqwest::{Client, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::mock::{DEFAULT_EVENT_CAPACITY, verify_write_condition};
use crate::sync::{WorkspaceEventBroker, wake_all};
use crate::{
    AsyncByteStream, BLOB_CONTENT_TYPE, BlobAddress, BlobHydrationState, BlobId, BlobMetadata,
    BlobObject, BlobStream, BoxFuture, ConflictDetail, StorageBackend, StorageError,
    SyncEventStream, SyncState, VersionToken, WorkspaceId, WriteCondition,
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
    /// Returns a currently valid OAuth 2.0 bearer access token.
    fn access_token(&self) -> BoxFuture<'_, Result<String, StorageError>>;

    /// Forces a token refresh after an HTTP `401 Unauthorized` response.
    ///
    /// Receives the rejected bearer token so implementations can coalesce
    /// concurrent refresh requests (single-flight refresh).
    fn refresh_token<'a>(
        &'a self,
        rejected_token: &'a str,
    ) -> BoxFuture<'a, Result<String, StorageError>>;
}

/// Simple [`TokenProvider`] backed by a static bearer token (primarily for tests or
/// short-lived CLI sessions with externally managed credentials).
///
/// Redacts the token value in [`fmt::Debug`].
#[derive(Clone)]
pub struct StaticTokenProvider {
    token: String,
}

impl StaticTokenProvider {
    /// Creates a new [`StaticTokenProvider`] holding `token`.
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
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
    fn access_token(&self) -> BoxFuture<'_, Result<String, StorageError>> {
        let token = self.token.clone();
        Box::pin(async move { Ok(token) })
    }

    fn refresh_token<'a>(
        &'a self,
        _rejected_token: &'a str,
    ) -> BoxFuture<'a, Result<String, StorageError>> {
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
    /// Maximum retry attempts when Drive returns HTTP `429` or rate-limit `403`.
    pub max_rate_limit_retries: u32,
    /// Initial exponential backoff duration for rate-limit retries.
    pub initial_backoff: Duration,
    /// Maximum exponential backoff cap for rate-limit retries.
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
    message: Option<String>,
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

    fn record_blob(&self, blob_id: &BlobId, file_id: &str, version: &VersionToken) {
        let mut cache = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(prev_file_id) = cache
            .blob_to_file_id
            .insert(blob_id.clone(), file_id.to_owned())
            && prev_file_id != file_id
        {
            cache.file_id_to_blob.remove(&prev_file_id);
        }
        cache
            .file_id_to_blob
            .insert(file_id.to_owned(), blob_id.clone());
        cache
            .known_versions
            .insert(blob_id.clone(), version.clone());
    }

    fn evict_blob(&self, blob_id: &BlobId) {
        let mut cache = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        cache.known_versions.remove(blob_id);
        if let Some(file_id) = cache.blob_to_file_id.remove(blob_id) {
            cache.file_id_to_blob.remove(&file_id);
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
    pub fn new(
        config: GoogleDriveConfig,
        token_provider: Arc<dyn TokenProvider>,
    ) -> Result<Self, StorageError> {
        let http = Client::builder()
            .timeout(config.request_timeout)
            .build()
            .map_err(|err| {
                StorageError::BackendUnavailable(format!(
                    "failed to initialize Google Drive HTTP client: {err}"
                ))
            })?;
        Ok(Self::with_http_client(config, token_provider, http))
    }

    /// Creates a new [`GoogleDriveStorageBackend`] with a caller-supplied [`reqwest::Client`].
    #[must_use]
    pub fn with_http_client(
        config: GoogleDriveConfig,
        token_provider: Arc<dyn TokenProvider>,
        http: Client,
    ) -> Self {
        Self {
            inner: Arc::new(GoogleDriveInner {
                config,
                token_provider,
                http,
                root_folder_id: RwLock::new(None),
                workspaces: RwLock::new(BTreeMap::new()),
            }),
        }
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
        let metadata = drive_file_to_metadata(&address.workspace_id, &file, etag.as_deref())?;
        mounted.record_blob(&metadata.id, &file.id, &metadata.version);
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

    async fn find_or_create_folder(
        &self,
        parent_id: &str,
        folder_name: &str,
    ) -> Result<String, StorageError> {
        let query = format!(
            "name = '{}' and '{}' in parents and mimeType = '{}' and trashed = false",
            escape_drive_query_literal(folder_name),
            escape_drive_query_literal(parent_id),
            GOOGLE_DRIVE_FOLDER_MIME_TYPE
        );
        let existing = self.query_files_single_page(&query, Some(10)).await?;
        if let Some(folder) = existing
            .into_iter()
            .find(|f| !f.trashed.unwrap_or(false) && f.name == folder_name)
        {
            return Ok(folder.id);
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
        Ok(created.id)
    }

    async fn query_files_single_page(
        &self,
        query: &str,
        page_size: Option<u32>,
    ) -> Result<Vec<DriveFile>, StorageError> {
        let page = self
            .inner
            .list_files_page(
                query,
                None,
                page_size.unwrap_or(self.inner.config.list_page_size),
            )
            .await?;
        Ok(page.files)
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

        loop {
            let page = self
                .inner
                .list_files_page(
                    &query,
                    page_token.as_deref(),
                    self.inner.config.list_page_size,
                )
                .await?;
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
        let etag = extract_etag_header(&response);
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
            if let Some((file, etag)) = self.fetch_file_metadata_by_id(&cached_id).await?
                && file.name == address.blob_id.as_str()
                && (file.parents.is_empty() || file.parents.iter().any(|p| p == &mounted.folder_id))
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
            let winner = select_canonical_file(&files);
            let actual = extract_version_token(winner, None).ok();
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

        let expected_if_match = match condition {
            WriteCondition::IfMatch(token) => Some(token.as_str().to_owned()),
            WriteCondition::Any | WriteCondition::IfNotExists => None,
        };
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
                if let Some(ref token) = expected_if_match {
                    req = req.header(IF_MATCH, token.as_str());
                } else if is_if_not_exists {
                    req = req.header(IF_NONE_MATCH, "*");
                }
                req
            })
            .await?;

        let status = response.status();
        if status == StatusCode::PRECONDITION_FAILED || status == StatusCode::CONFLICT {
            let actual = self.best_effort_current_version(mounted, address).await;
            let expected = expected_if_match.and_then(|s| VersionToken::new(s).ok());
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
        mut stream: BlobStream,
        condition: &WriteCondition,
    ) -> Result<(DriveFile, Option<String>), StorageError> {
        let chunk_size = self.inner.config.upload_chunk_size.max(1);
        let expected_if_match = match condition {
            WriteCondition::IfMatch(token) => Some(token.as_str().to_owned()),
            WriteCondition::Any | WriteCondition::IfNotExists => None,
        };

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
                                expected_if_match.as_deref(),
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
                            expected_if_match.as_deref(),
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
        expected_if_match: Option<&str>,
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
                if let Some(token) = expected_if_match {
                    req = req.header(IF_MATCH, token);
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
            let expected = expected_if_match.and_then(|s| VersionToken::new(s).ok());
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
            if let Some(expected) = expected_if_match {
                return Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: Some(expected.to_owned()),
                    actual: None,
                });
            }
            return Err(not_found_error(address));
        }
        if status.is_success() {
            let etag = extract_etag_header(&response);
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
        let winner = files.first()?;
        extract_version_token(winner, None).ok()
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

        // Seed the workspace cache with current folder entries so subsequent remote
        // removals/duplicates can be mapped back to opaque BlobIds accurately.
        let initial_blobs = self.list_workspace_files_internal(mounted).await?;
        for (file, meta) in initial_blobs {
            mounted.record_blob(&meta.id, &file.id, &meta.version);
        }

        // Acquire the Drive change-stream startPageToken BEFORE returning SyncEventStream
        // so changes occurring after `watch_sync_state` returns are never missed.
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
        let mut results: BTreeMap<BlobId, (DriveFile, BlobMetadata)> = BTreeMap::new();
        let mut page_token: Option<String> = None;
        let mut seen_tokens = BTreeSet::new();

        loop {
            let page = self
                .inner
                .list_files_page(
                    &query,
                    page_token.as_deref(),
                    self.inner.config.list_page_size,
                )
                .await?;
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
                let metadata = drive_file_to_metadata(&mounted.workspace_id, &file, None)?;
                results.entry(blob_id).or_insert((file, metadata));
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

        Ok(results.into_values().collect())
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
            let winner = select_canonical_file(&existing_files);
            let actual = extract_version_token(winner, None).ok();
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
            Some(file) => Some(extract_version_token(file, None)?),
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

    /// Post-create duplicate check for [`WriteCondition::IfNotExists`].
    ///
    /// Google Drive allows two concurrent `POST /files` calls with the same `name`
    /// in the same parent folder. Detects any concurrent sibling, deterministically
    /// keeps the earliest file, and deletes the losing duplicate before returning
    /// [`StorageError::Conflict`].
    async fn verify_no_post_create_duplicate(
        &self,
        mounted: &MountedWorkspace,
        address: &BlobAddress,
        created_file: &DriveFile,
    ) -> Result<(), StorageError> {
        let siblings = self
            .find_blob_files(&mounted.folder_id, &address.blob_id)
            .await?;
        if siblings.len() > 1 {
            let winner = select_canonical_file(&siblings);
            if winner.id != created_file.id {
                self.best_effort_delete_file_by_id(&created_file.id).await;
                let winner_version = extract_version_token(winner, None).ok();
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
        }
        Ok(())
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
    ) -> Result<DriveFileList, StorageError> {
        let url = format!("{}/files", self.config.api_base_url.trim_end_matches('/'));
        let response = self
            .execute_with_auth_and_retry(|| {
                let mut params = vec![
                    ("q".to_owned(), query.to_owned()),
                    ("pageSize".to_owned(), page_size.to_string()),
                    ("fields".to_owned(), FILE_LIST_FIELDS.to_owned()),
                ];
                self.append_root_list_params(&mut params);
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
        parse_json_response(response, "files.list").await
    }

    async fn fetch_start_page_token(&self) -> Result<String, StorageError> {
        let url = format!(
            "{}/changes/startPageToken",
            self.config.api_base_url.trim_end_matches('/')
        );
        let response = self
            .execute_with_auth_and_retry(|| {
                let mut params = Vec::new();
                self.append_root_changes_params(&mut params);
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

    async fn list_changes_page(&self, page_token: &str) -> Result<DriveChangeList, StorageError> {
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
        parse_json_response(response, "changes.list").await
    }

    /// Executes an authenticated Google Drive HTTP request with:
    /// - Single HTTP `401 Unauthorized` token refresh-and-retry.
    /// - Exponential backoff retries on HTTP `429` (and Drive `403` rate-limit reasons),
    ///   honoring `Retry-After` headers when present.
    ///
    /// Security invariant: bearer tokens are NEVER logged or included in error messages.
    async fn execute_with_auth_and_retry<F>(&self, build: F) -> Result<Response, StorageError>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        let mut token = self.token_provider.access_token().await?;
        let mut refreshed_after_401 = false;
        let mut rate_limit_attempt: u32 = 0;

        loop {
            let response = build()
                .header(AUTHORIZATION, format!("Bearer {token}"))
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

            if status == StatusCode::TOO_MANY_REQUESTS {
                if rate_limit_attempt < self.config.max_rate_limit_retries {
                    let delay = compute_rate_limit_backoff(
                        &response,
                        rate_limit_attempt,
                        self.config.initial_backoff,
                        self.config.max_backoff,
                    );
                    debug!(
                        attempt = rate_limit_attempt + 1,
                        delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        "Google Drive rate limit (HTTP 429); backing off before retry"
                    );
                    rate_limit_attempt = rate_limit_attempt.saturating_add(1);
                    tokio::time::sleep(delay).await;
                    continue;
                }
                return Err(StorageError::BackendUnavailable(
                    "Google Drive rate limit exceeded (HTTP 429) after retries".to_owned(),
                ));
            }

            if status == StatusCode::FORBIDDEN
                && rate_limit_attempt < self.config.max_rate_limit_retries
            {
                let retry_after = parse_retry_after_header(&response, self.config.max_backoff);
                let body_bytes = response
                    .bytes()
                    .await
                    .map_err(|err| map_transport_error(&err))?;
                if is_drive_rate_limit_error(&body_bytes) {
                    let delay = retry_after.unwrap_or_else(|| {
                        exponential_backoff(
                            rate_limit_attempt,
                            self.config.initial_backoff,
                            self.config.max_backoff,
                        )
                    });
                    debug!(
                        attempt = rate_limit_attempt + 1,
                        delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        "Google Drive rate limit (HTTP 403 rateLimitExceeded); backing off before retry"
                    );
                    rate_limit_attempt = rate_limit_attempt.saturating_add(1);
                    tokio::time::sleep(delay).await;
                    continue;
                }
                let detail = extract_drive_error_message(&body_bytes)
                    .unwrap_or_else(|| "forbidden".to_owned());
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
            let mut metadata =
                drive_file_to_metadata(&address.workspace_id, &file, etag.as_deref())?;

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
            mounted.record_blob(&metadata.id, &file.id, &metadata.version);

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

            let (created_file, etag) = self
                .upload_resumable_stream(&mounted, address, &session_uri, stream, &condition)
                .await?;

            if creating_new && matches!(condition, WriteCondition::IfNotExists) {
                self.verify_no_post_create_duplicate(&mounted, address, &created_file)
                    .await?;
            }

            let metadata =
                drive_file_to_metadata(&address.workspace_id, &created_file, etag.as_deref())?;
            mounted.record_blob(&metadata.id, &created_file.id, &metadata.version);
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

            let current_version = extract_version_token(&file, etag.as_deref())?;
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
            let expected_if_match = expected_version.map(|tok| tok.as_str().to_owned());

            let response = self
                .inner
                .execute_with_auth_and_retry(|| {
                    let mut req = self
                        .inner
                        .http
                        .delete(&url)
                        .query(&[("supportsAllDrives", "true")]);
                    if let Some(ref token) = expected_if_match {
                        req = req.header(IF_MATCH, token.as_str());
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
                mounted.record_blob(&meta.id, &file.id, &meta.version);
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
    loop {
        match inner.list_changes_page(&page_token).await {
            Ok(page) => {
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

fn apply_removed_drive_change(mounted: &MountedWorkspace, change: &DriveChange) {
    let removed_file_id = change
        .file_id
        .as_deref()
        .or_else(|| change.file.as_ref().map(|f| f.id.as_str()));
    let Some(file_id) = removed_file_id else {
        return;
    };

    let resolved_blob_id = {
        let mut cache = mounted
            .cache
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(blob_id) = cache.file_id_to_blob.remove(file_id) {
            if cache
                .blob_to_file_id
                .get(&blob_id)
                .is_some_and(|id| id == file_id)
            {
                cache.blob_to_file_id.remove(&blob_id);
                cache.known_versions.remove(&blob_id);
            }
            Some(blob_id)
        } else {
            change.file.as_ref().and_then(|file| {
                if file.parents.iter().any(|p| p == &mounted.folder_id) {
                    BlobId::new(file.name.as_str()).ok()
                } else {
                    None
                }
            })
        }
    };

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

    // Strict workspace isolation: ignore changes outside this workspace's Drive folder.
    if !file.parents.iter().any(|p| p == &mounted.folder_id)
        || file.mime_type.as_deref() == Some(GOOGLE_DRIVE_FOLDER_MIME_TYPE)
    {
        return;
    }
    let Ok(blob_id) = BlobId::new(file.name.as_str()) else {
        return;
    };
    let Ok(new_version) = extract_version_token(&file, None) else {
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

fn select_canonical_file(files: &[DriveFile]) -> &DriveFile {
    files
        .iter()
        .min_by(|a, b| {
            let key_a = (a.created_time.as_deref().unwrap_or("~"), a.id.as_str());
            let key_b = (b.created_time.as_deref().unwrap_or("~"), b.id.as_str());
            key_a.cmp(&key_b)
        })
        .unwrap_or(&files[0])
}

fn drive_file_to_metadata(
    workspace_id: &WorkspaceId,
    file: &DriveFile,
    etag_header: Option<&str>,
) -> Result<BlobMetadata, StorageError> {
    let id = BlobId::new(file.name.as_str())?;
    let size_bytes = file
        .size
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let version = extract_version_token(file, etag_header)?;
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

fn extract_version_token(
    file: &DriveFile,
    etag_header: Option<&str>,
) -> Result<VersionToken, StorageError> {
    if let Some(rev) = file.head_revision_id.as_deref().filter(|s| !s.is_empty())
        && let Ok(token) = VersionToken::new(rev)
    {
        return Ok(token);
    }
    if let Some(etag) = etag_header.and_then(normalize_etag)
        && let Ok(token) = VersionToken::new(etag)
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

fn extract_etag_header(response: &Response) -> Option<String> {
    response
        .headers()
        .get(ETAG)
        .and_then(|val| val.to_str().ok())
        .and_then(normalize_etag)
        .map(str::to_owned)
}

fn normalize_etag(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let without_weak = trimmed.strip_prefix("W/").unwrap_or(trimmed);
    let unquoted = without_weak
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(without_weak);
    if unquoted.is_empty() {
        None
    } else {
        Some(unquoted)
    }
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

fn resolve_location_url(upload_base_url: &str, location: &str) -> Result<String, StorageError> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_owned());
    }
    if location.starts_with('/') {
        let scheme_end = upload_base_url.find("://").ok_or_else(|| {
            StorageError::BackendUnavailable(
                "invalid upload_base_url: missing URL scheme".to_owned(),
            )
        })?;
        let after_scheme = &upload_base_url[scheme_end + 3..];
        let origin_end = after_scheme
            .find('/')
            .map_or(upload_base_url.len(), |idx| scheme_end + 3 + idx);
        let origin = &upload_base_url[..origin_end];
        return Ok(format!("{origin}{location}"));
    }
    Err(StorageError::BackendUnavailable(
        "Google Drive returned an unsupported resumable session `Location` header".to_owned(),
    ))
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

fn extract_drive_error_message(body: &[u8]) -> Option<String> {
    let envelope = serde_json::from_slice::<DriveErrorEnvelope>(body).ok()?;
    envelope.error?.message
}

async fn parse_json_response<T: for<'de> Deserialize<'de>>(
    response: Response,
    operation: &str,
) -> Result<T, StorageError> {
    let bytes = response
        .bytes()
        .await
        .map_err(|err| map_transport_error(&err))?;
    serde_json::from_slice(&bytes).map_err(|err| {
        StorageError::BackendUnavailable(format!(
            "failed parsing Google Drive {operation} JSON response: {err}"
        ))
    })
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

    let body = response.bytes().await.unwrap_or_default();
    let detail = extract_drive_error_message(&body).unwrap_or_else(|| {
        status
            .canonical_reason()
            .unwrap_or("unexpected status")
            .to_owned()
    });
    StorageError::BackendUnavailable(format!("Google Drive HTTP {}: {detail}", status.as_u16()))
}

fn map_transport_error(err: &reqwest::Error) -> StorageError {
    if err.is_connect() || err.is_timeout() {
        StorageError::Offline(format!("Google Drive unreachable: {err}"))
    } else {
        StorageError::Io(format!("Google Drive transport error: {err}"))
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
    fn drive_query_escaping_and_path_encoding_prevent_injection() {
        assert_eq!(
            escape_drive_query_literal("Veil's\\Root"),
            "Veil\\'s\\\\Root"
        );
        assert_eq!(encode_path_segment("abc_123-XYZ.~"), "abc_123-XYZ.~");
        assert_eq!(encode_path_segment("a/b?c#d"), "a%2Fb%3Fc%23d");
    }

    #[test]
    fn etag_normalization_and_version_extraction_prefer_head_revision_id() {
        assert_eq!(normalize_etag("W/\"etag-1\""), Some("etag-1"));
        assert_eq!(normalize_etag("\"etag-2\""), Some("etag-2"));
        assert_eq!(normalize_etag("etag-3"), Some("etag-3"));
        assert_eq!(normalize_etag("\"\""), None);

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
        assert_eq!(
            extract_version_token(&file, Some("\"etag-fallback\""))
                .unwrap()
                .as_str(),
            "rev_99"
        );

        let mut no_rev = file.clone();
        no_rev.head_revision_id = None;
        assert_eq!(
            extract_version_token(&no_rev, Some("W/\"etag-fallback\""))
                .unwrap()
                .as_str(),
            "etag-fallback"
        );
        assert_eq!(extract_version_token(&no_rev, None).unwrap().as_str(), "v7");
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
    fn resolve_location_handles_absolute_and_relative_uris() {
        let base = "http://127.0.0.1:9000/upload/drive/v3";
        assert_eq!(
            resolve_location_url(base, "http://127.0.0.1:9000/upload/session/1").unwrap(),
            "http://127.0.0.1:9000/upload/session/1"
        );
        assert_eq!(
            resolve_location_url(base, "/upload/drive/v3/files?upload_id=abc").unwrap(),
            "http://127.0.0.1:9000/upload/drive/v3/files?upload_id=abc"
        );
        assert!(resolve_location_url(base, "relative/no-slash").is_err());
    }

    #[test]
    fn parse_range_header_extracts_acknowledged_end_offset() {
        assert_eq!(parse_range_header_end("bytes=0-1023"), Some(1023));
        assert_eq!(parse_range_header_end("bytes=0-0"), Some(0));
        assert_eq!(parse_range_header_end("invalid"), None);
    }
}
