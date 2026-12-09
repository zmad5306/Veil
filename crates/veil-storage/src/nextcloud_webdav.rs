//! Direct Nextcloud `WebDAV` HTTPS blind encrypted-blob storage backend (Issue #125).
//!
//! Operates strictly on opaque [`WorkspaceId`]s, scoped [`BlobAddress`]es
//! (`<workspace-id>/<blob-id>`), and raw ciphertext streams (`application/octet-stream`)
//! over Nextcloud's `WebDAV` endpoints:
//!
//! - Blob files: `<base_url>/remote.php/dav/files/<pct-user>/<pct-root>/<workspace-id>/<blob-id>`
//! - Chunked Upload v2 staging: `<base_url>/remote.php/dav/uploads/<pct-user>/<transfer-id>`
//!
//! # Security Invariants
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]` at crate root) and zero dependency on
//!   `veil-crypto`.
//! - HTTPS-only by default; `http://` is permitted ONLY when `allow_insecure_http` is
//!   explicitly enabled AND the target host is loopback (`127.0.0.1`, `::1`, or `localhost`).
//! - HTTP redirects are disabled (`reqwest::redirect::Policy::none()`) and `3xx` responses
//!   fail closed so `Authorization` headers are never forwarded across redirects.
//! - Credentials (`SecretString` App Password or `BearerTokenProvider`) are redacted in all
//!   `Debug`, `Display`, `StorageError`, and `tracing` outputs; outbound `Authorization`
//!   headers are constructed via `Zeroizing<String>` and marked sensitive.
//! - `PROPFIND` XML responses are streamed with a hard byte limit, reject `<!DOCTYPE` /
//!   `<!ENTITY` / custom entities, enforce nesting depth and event caps, and match `DAV:`
//!   elements namespace-aware via `quick-xml`.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use chrono::{DateTime, Utc};
use quick_xml::NsReader;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::{Namespace, ResolveResult};
use reqwest::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HeaderMap, HeaderName, HeaderValue,
    IF_MATCH, IF_NONE_MATCH, LAST_MODIFIED, RETRY_AFTER,
};
use reqwest::{Client, Method, Response, StatusCode, Url};
use tokio::sync::{Notify, RwLock as AsyncRwLock, watch};
use tokio::task::{JoinError, JoinSet};
use tokio::time::Instant;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::mock::DEFAULT_EVENT_CAPACITY;
use crate::nextcloud::{
    DEFAULT_READ_CHUNK_SIZE, NEXTCLOUD_CONFLICT_MARKER, NEXTCLOUD_VEIL_ROOT_DIR,
    parse_nextcloud_conflict_filename,
};
use crate::onedrive::{BearerToken, BearerTokenProvider, StaticBearerTokenProvider};
use crate::s3::SecretString;
use crate::sync::{WorkspaceEventBroker, wake_all};
use crate::{
    AsyncByteStream, BLOB_CONTENT_TYPE, BlobAddress, BlobHydrationState, BlobId, BlobMetadata,
    BlobObject, BlobStream, BoxFuture, ConflictDetail, StorageBackend, StorageError, SyncEvent,
    SyncEventStream, SyncState, VersionToken, WorkspaceId, WriteCondition,
};

// ============================================================================
// Constants & Protocol Defaults
// ============================================================================

/// Default payload threshold (10 MiB) above which [`StorageBackend::put_blob_atomic`]
/// switches from a single `PUT` to Nextcloud Chunked Upload v2.
pub const DEFAULT_NEXTCLOUD_CHUNK_THRESHOLD: usize = 10 * 1024 * 1024;

/// Default chunk size (10 MiB) used for Nextcloud Chunked Upload v2 staging parts.
pub const DEFAULT_NEXTCLOUD_CHUNK_SIZE: usize = 10 * 1024 * 1024;

/// Maximum number of chunks permitted in a single Nextcloud Chunked Upload v2 transfer.
pub const MAX_NEXTCLOUD_UPLOAD_CHUNKS: usize = 10_000;

/// Default maximum byte size (8 MiB) accepted for a single `PROPFIND` XML response body.
pub const DEFAULT_NEXTCLOUD_MAX_PROPFIND_BYTES: usize = 8 * 1024 * 1024;

/// Default polling interval (2 seconds) for [`StorageBackend::watch_sync_state`].
pub const DEFAULT_NEXTCLOUD_WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// Upper bound (60 seconds) on watch-loop exponential backoff during transient outages.
pub const MAX_NEXTCLOUD_WATCH_BACKOFF: Duration = Duration::from_secs(60);

/// Default per-request HTTP timeout (60 seconds) for bounded `WebDAV` metadata/control calls.
pub const DEFAULT_NEXTCLOUD_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Default TCP/TLS connection timeout (10 seconds).
pub const DEFAULT_NEXTCLOUD_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum retry attempts for transient `429` / `5xx` responses.
pub const DEFAULT_NEXTCLOUD_MAX_RETRIES: u32 = 3;

/// Default initial exponential backoff delay (250 ms) for transient HTTP retries.
pub const DEFAULT_NEXTCLOUD_INITIAL_BACKOFF: Duration = Duration::from_millis(250);

/// Default maximum retry backoff delay (30 seconds), also capping server `Retry-After` headers.
pub const DEFAULT_NEXTCLOUD_MAX_BACKOFF: Duration = Duration::from_secs(30);

const BLIND_USER_AGENT: &str = "veil-storage/0.1";
const DAV_NAMESPACE: &str = "DAV:";
const LEGACY_CONFLICT_MARKER: &str = "conflicted copy";
const MAX_PROPFIND_XML_DEPTH: usize = 64;
const MAX_PROPFIND_XML_EVENTS: usize = 500_000;
const MIN_MAX_PROPFIND_BYTES: usize = 256;
const MAX_CONCURRENT_WATCH_POLLS: usize = 8;

const PROPFIND_XML_BODY: &str = concat!(
    r#"<?xml version="1.0" encoding="utf-8"?>"#,
    r#"<d:propfind xmlns:d="DAV:">"#,
    r#"<d:prop>"#,
    r#"<d:getetag/>"#,
    r#"<d:getcontentlength/>"#,
    r#"<d:getlastmodified/>"#,
    r#"<d:resourcetype/>"#,
    r#"</d:prop>"#,
    r#"</d:propfind>"#,
);

const HEADER_DEPTH: HeaderName = HeaderName::from_static("depth");
const HEADER_DESTINATION: HeaderName = HeaderName::from_static("destination");
const HEADER_IF: HeaderName = HeaderName::from_static("if");
const HEADER_OVERWRITE: HeaderName = HeaderName::from_static("overwrite");
const HEADER_OC_ETAG: HeaderName = HeaderName::from_static("oc-etag");
const HEADER_OC_TOTAL_LENGTH: HeaderName = HeaderName::from_static("oc-total-length");

// ============================================================================
// Authentication & Configuration
// ============================================================================

/// Authentication mode for [`NextcloudWebDavBackend`].
///
/// Both modes guarantee zero credential leakage in [`fmt::Debug`], [`StorageError`],
/// and `tracing` logs.
#[derive(Clone)]
pub enum NextcloudWebDavAuth {
    /// HTTP Basic authentication using the configured Nextcloud username and a
    /// revocable Nextcloud App Password wrapped in zeroizing [`SecretString`].
    AppPassword {
        /// Revocable Nextcloud App Password (zeroized on drop, redacted in `Debug`).
        app_password: SecretString,
    },
    /// `OAuth` 2.0 / Nextcloud Login Flow v2 Bearer token supplied dynamically via
    /// [`BearerTokenProvider`] with automatic single-flight `401` refresh-and-retry.
    BearerToken {
        /// Dynamic token provider supplying redacted [`BearerToken`]s.
        token_provider: Arc<dyn BearerTokenProvider>,
    },
}

impl NextcloudWebDavAuth {
    /// Creates Basic authentication credentials from a revocable Nextcloud App Password.
    #[must_use]
    pub fn app_password(app_password: impl Into<SecretString>) -> Self {
        Self::AppPassword {
            app_password: app_password.into(),
        }
    }

    /// Creates Bearer token authentication backed by a static in-memory [`BearerToken`].
    #[must_use]
    pub fn bearer_token(token: BearerToken) -> Self {
        Self::BearerToken {
            token_provider: Arc::new(StaticBearerTokenProvider::new(token)),
        }
    }

    /// Creates Bearer token authentication backed by a dynamic [`BearerTokenProvider`].
    #[must_use]
    pub fn token_provider(token_provider: Arc<dyn BearerTokenProvider>) -> Self {
        Self::BearerToken { token_provider }
    }

    fn validate(&self) -> Result<(), StorageError> {
        match self {
            Self::AppPassword { app_password } => {
                let raw = app_password.expose_secret();
                if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_control()) {
                    return Err(StorageError::BackendUnavailable(
                        "Nextcloud App Password is empty or contains forbidden control characters"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
            Self::BearerToken { .. } => Ok(()),
        }
    }
}

impl fmt::Debug for NextcloudWebDavAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AppPassword { .. } => f
                .debug_struct("AppPassword")
                .field("app_password", &"[REDACTED]")
                .finish(),
            Self::BearerToken { .. } => f
                .debug_struct("BearerToken")
                .field("token_provider", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Configuration for [`NextcloudWebDavBackend`].
#[derive(Clone)]
pub struct NextcloudWebDavConfig {
    /// Base Nextcloud server URL (for example, `https://cloud.example.com` or
    /// `https://cloud.example.com/nextcloud`).
    pub base_url: String,
    /// Nextcloud user identifier used in `/remote.php/dav/files/<user>/...` and Basic Auth.
    pub username: String,
    /// Authentication strategy (`AppPassword` or `BearerToken`).
    pub auth: NextcloudWebDavAuth,
    /// Root folder path under the user's `WebDAV` home housing Veil workspaces (default: `"Veil"`).
    pub root_path: String,
    /// Explicit dev/test opt-in permitting `http://` ONLY for loopback hosts
    /// (`127.0.0.1`, `::1`, or `localhost`). Defaults to `false` (strict HTTPS-only).
    pub allow_insecure_http: bool,
    /// Optional custom PEM-encoded CA certificate for enterprise self-signed Nextcloud TLS.
    pub custom_ca_pem: Option<Vec<u8>>,
    /// Payload size threshold in bytes above which uploads use Nextcloud Chunked Upload v2.
    pub chunk_threshold_bytes: usize,
    /// Size in bytes of each uploaded chunk in Nextcloud Chunked Upload v2.
    pub chunk_size_bytes: usize,
    /// Chunk size in bytes yielded by streaming `get_blob` responses.
    pub read_chunk_size: usize,
    /// Hard maximum byte size accepted for a `PROPFIND` XML response body.
    pub max_propfind_response_bytes: usize,
    /// Per-workspace bounded sync-event ring-buffer capacity before [`StorageError::WatchLagged`].
    pub event_capacity: usize,
    /// Polling interval for [`StorageBackend::watch_sync_state`].
    pub watch_interval: Duration,
    /// Per-request timeout for bounded metadata/upload calls (and idle read timeout on streams).
    pub request_timeout: Duration,
    /// TCP/TLS connection establishment timeout.
    pub connect_timeout: Duration,
    /// Maximum retry attempts on transient `429` / `5xx` responses.
    pub max_retries: u32,
    /// Initial exponential backoff delay for transient HTTP retries.
    pub initial_backoff: Duration,
    /// Maximum backoff delay for HTTP retries (also clamps server `Retry-After` values).
    pub max_backoff: Duration,
}

impl NextcloudWebDavConfig {
    /// Creates a new [`NextcloudWebDavConfig`] with hardened defaults (`allow_insecure_http = false`,
    /// `root_path = "Veil"`).
    #[must_use]
    pub fn new(
        base_url: impl Into<String>,
        username: impl Into<String>,
        auth: NextcloudWebDavAuth,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            username: username.into(),
            auth,
            root_path: NEXTCLOUD_VEIL_ROOT_DIR.to_owned(),
            allow_insecure_http: false,
            custom_ca_pem: None,
            chunk_threshold_bytes: DEFAULT_NEXTCLOUD_CHUNK_THRESHOLD,
            chunk_size_bytes: DEFAULT_NEXTCLOUD_CHUNK_SIZE,
            read_chunk_size: DEFAULT_READ_CHUNK_SIZE,
            max_propfind_response_bytes: DEFAULT_NEXTCLOUD_MAX_PROPFIND_BYTES,
            event_capacity: DEFAULT_EVENT_CAPACITY,
            watch_interval: DEFAULT_NEXTCLOUD_WATCH_INTERVAL,
            request_timeout: DEFAULT_NEXTCLOUD_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_NEXTCLOUD_CONNECT_TIMEOUT,
            max_retries: DEFAULT_NEXTCLOUD_MAX_RETRIES,
            initial_backoff: DEFAULT_NEXTCLOUD_INITIAL_BACKOFF,
            max_backoff: DEFAULT_NEXTCLOUD_MAX_BACKOFF,
        }
    }

    /// Creates a [`NextcloudWebDavConfig`] using a revocable Nextcloud App Password.
    #[must_use]
    pub fn with_app_password(
        base_url: impl Into<String>,
        username: impl Into<String>,
        app_password: impl Into<SecretString>,
    ) -> Self {
        Self::new(
            base_url,
            username,
            NextcloudWebDavAuth::app_password(app_password),
        )
    }

    /// Creates a [`NextcloudWebDavConfig`] using a dynamic `OAuth` 2.0 [`BearerTokenProvider`].
    #[must_use]
    pub fn with_bearer_provider(
        base_url: impl Into<String>,
        username: impl Into<String>,
        token_provider: Arc<dyn BearerTokenProvider>,
    ) -> Self {
        Self::new(
            base_url,
            username,
            NextcloudWebDavAuth::token_provider(token_provider),
        )
    }

    /// Overrides the remote root folder path under `/remote.php/dav/files/<user>/`.
    #[must_use]
    pub fn with_root_path(mut self, root_path: impl Into<String>) -> Self {
        self.root_path = root_path.into();
        self
    }

    /// Enables or disables loopback-only `http://` endpoints for local development/testing.
    ///
    /// Non-loopback `http://` URLs remain rejected even when this flag is `true`.
    #[must_use]
    pub const fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    /// Attaches a custom PEM-encoded CA certificate for self-signed Nextcloud TLS servers.
    #[must_use]
    pub fn with_custom_ca_pem(mut self, pem: Vec<u8>) -> Self {
        self.custom_ca_pem = Some(pem);
        self
    }

    /// Configures the byte threshold above which uploads use Nextcloud Chunked Upload v2.
    #[must_use]
    pub const fn with_chunk_threshold_bytes(mut self, bytes: usize) -> Self {
        self.chunk_threshold_bytes = bytes;
        self
    }

    /// Configures the per-chunk byte size for Nextcloud Chunked Upload v2.
    #[must_use]
    pub const fn with_chunk_size_bytes(mut self, bytes: usize) -> Self {
        self.chunk_size_bytes = bytes;
        self
    }

    /// Configures the streaming download chunk size yielded by [`StorageBackend::get_blob`].
    #[must_use]
    pub const fn with_read_chunk_size(mut self, bytes: usize) -> Self {
        self.read_chunk_size = bytes;
        self
    }

    /// Configures the hard byte cap on `PROPFIND` XML response bodies.
    #[must_use]
    pub const fn with_max_propfind_response_bytes(mut self, bytes: usize) -> Self {
        self.max_propfind_response_bytes = bytes;
        self
    }

    /// Configures the per-workspace sync-event broadcast ring-buffer capacity.
    #[must_use]
    pub const fn with_event_capacity(mut self, capacity: usize) -> Self {
        self.event_capacity = capacity;
        self
    }

    /// Configures the polling interval for [`StorageBackend::watch_sync_state`].
    #[must_use]
    pub const fn with_watch_interval(mut self, interval: Duration) -> Self {
        self.watch_interval = interval;
        self
    }

    /// Configures the bounded HTTP request timeout (and streaming idle read timeout).
    #[must_use]
    pub const fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Configures the TCP/TLS connection timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Configures the maximum retry count on transient `429` / `5xx` responses.
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Configures the initial and maximum exponential backoff durations.
    #[must_use]
    pub const fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    /// Validates all URL, transport security, credential, path, and numeric invariants.
    pub fn validate(&self) -> Result<(), StorageError> {
        let _ = self.validated_parts()?;
        Ok(())
    }

    fn validated_parts(&self) -> Result<ValidatedConfigParts, StorageError> {
        let base_url = validate_base_url(&self.base_url, self.allow_insecure_http)?;
        let (decoded_base_path, encoded_base_path) = normalize_base_path(&base_url)?;
        let encoded_username = validate_and_encode_username(&self.username)?;
        self.auth.validate()?;
        let root_segments = validate_and_encode_root_path(&self.root_path)?;

        if self.chunk_size_bytes == 0 {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV chunk_size_bytes must be at least 1".to_owned(),
            ));
        }
        if self.read_chunk_size == 0 {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV read_chunk_size must be at least 1".to_owned(),
            ));
        }
        if self.max_propfind_response_bytes < MIN_MAX_PROPFIND_BYTES {
            return Err(StorageError::BackendUnavailable(format!(
                "Nextcloud WebDAV max_propfind_response_bytes must be at least {MIN_MAX_PROPFIND_BYTES}"
            )));
        }
        if self.event_capacity == 0 {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV event_capacity must be at least 1".to_owned(),
            ));
        }
        if self.watch_interval.is_zero() {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV watch_interval must be non-zero".to_owned(),
            ));
        }
        if self.request_timeout.is_zero() || self.connect_timeout.is_zero() {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV request_timeout and connect_timeout must be non-zero".to_owned(),
            ));
        }
        if self.initial_backoff > self.max_backoff {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV initial_backoff cannot exceed max_backoff".to_owned(),
            ));
        }

        let origin = format_origin(&base_url)?;
        Ok(ValidatedConfigParts {
            base_url,
            origin,
            decoded_base_path,
            encoded_base_path,
            encoded_username,
            root_segments,
        })
    }
}

impl fmt::Debug for NextcloudWebDavConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NextcloudWebDavConfig")
            .field("base_url", &redact_url_sensitive(&self.base_url))
            .field("username", &self.username)
            .field("auth", &self.auth)
            .field("root_path", &self.root_path)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("has_custom_ca_pem", &self.custom_ca_pem.is_some())
            .field("chunk_threshold_bytes", &self.chunk_threshold_bytes)
            .field("chunk_size_bytes", &self.chunk_size_bytes)
            .field("read_chunk_size", &self.read_chunk_size)
            .field(
                "max_propfind_response_bytes",
                &self.max_propfind_response_bytes,
            )
            .field("event_capacity", &self.event_capacity)
            .field("watch_interval", &self.watch_interval)
            .field("request_timeout", &self.request_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("max_retries", &self.max_retries)
            .field("initial_backoff", &self.initial_backoff)
            .field("max_backoff", &self.max_backoff)
            .finish()
    }
}

#[derive(Debug, Clone)]
struct RootSegment {
    raw: String,
    encoded: String,
}

#[derive(Debug, Clone)]
struct ValidatedConfigParts {
    base_url: Url,
    origin: String,
    decoded_base_path: String,
    encoded_base_path: String,
    encoded_username: String,
    root_segments: Vec<RootSegment>,
}

impl ValidatedConfigParts {
    fn files_prefix_url(&self) -> String {
        format!(
            "{}{}/remote.php/dav/files/{}",
            self.origin, self.encoded_base_path, self.encoded_username
        )
    }

    fn root_prefix_urls(&self) -> Vec<String> {
        let mut urls = Vec::with_capacity(self.root_segments.len());
        let mut current = self.files_prefix_url();
        for seg in &self.root_segments {
            current.push('/');
            current.push_str(&seg.encoded);
            urls.push(current.clone());
        }
        urls
    }

    fn workspace_collection_url(&self, workspace_id: &WorkspaceId) -> String {
        let mut url = self.files_prefix_url();
        for seg in &self.root_segments {
            url.push('/');
            url.push_str(&seg.encoded);
        }
        url.push('/');
        url.push_str(workspace_id.as_str());
        url
    }

    fn workspace_decoded_path(&self, workspace_id: &WorkspaceId, username: &str) -> String {
        let mut path = format!("{}/remote.php/dav/files/{username}", self.decoded_base_path);
        for seg in &self.root_segments {
            path.push('/');
            path.push_str(&seg.raw);
        }
        path.push('/');
        path.push_str(workspace_id.as_str());
        path
    }

    fn blob_url(&self, address: &BlobAddress) -> String {
        let mut url = self.workspace_collection_url(&address.workspace_id);
        url.push('/');
        url.push_str(address.blob_id.as_str());
        url
    }

    fn upload_dir_url(&self, transfer_id: &str) -> String {
        format!(
            "{}{}/remote.php/dav/uploads/{}/{transfer_id}",
            self.origin, self.encoded_base_path, self.encoded_username
        )
    }

    fn upload_chunk_url(&self, transfer_id: &str, chunk_index: usize) -> String {
        format!("{}/{chunk_index:05}", self.upload_dir_url(transfer_id))
    }

    fn upload_assembly_url(&self, transfer_id: &str) -> String {
        format!("{}/.file", self.upload_dir_url(transfer_id))
    }
}

// ============================================================================
// Backend State & Public API
// ============================================================================

#[derive(Debug, Clone)]
struct TrackedBlob {
    metadata: BlobMetadata,
    is_conflict_copy: Option<BlobId>,
}

#[derive(Debug)]
struct ScannedRemoteWorkspace {
    blobs: BTreeMap<BlobId, TrackedBlob>,
    non_opaque_conflicts: BTreeMap<BlobId, BTreeSet<String>>,
}

#[derive(Debug)]
struct WorkspaceSnapshot {
    blobs: BTreeMap<BlobId, TrackedBlob>,
    active_conflicts: BTreeMap<BlobId, BTreeSet<BlobId>>,
    non_opaque_conflicts: BTreeMap<BlobId, BTreeSet<String>>,
    sync_state: SyncState,
    mutation_epoch: u64,
    consecutive_poll_errors: u32,
}

impl WorkspaceSnapshot {
    fn from_scan(scan: ScannedRemoteWorkspace) -> Self {
        let mut active_conflicts: BTreeMap<BlobId, BTreeSet<BlobId>> = BTreeMap::new();
        for (blob_id, entry) in &scan.blobs {
            if let Some(ref orig_id) = entry.is_conflict_copy {
                active_conflicts
                    .entry(orig_id.clone())
                    .or_default()
                    .insert(blob_id.clone());
            }
        }
        Self {
            blobs: scan.blobs,
            active_conflicts,
            non_opaque_conflicts: scan.non_opaque_conflicts,
            sync_state: SyncState::Synced,
            mutation_epoch: 0,
            consecutive_poll_errors: 0,
        }
    }

    fn has_any_conflict_for(&self, orig_id: &BlobId) -> bool {
        self.active_conflicts
            .get(orig_id)
            .is_some_and(|set| !set.is_empty())
            || self
                .non_opaque_conflicts
                .get(orig_id)
                .is_some_and(|set| !set.is_empty())
    }
}

struct MountedWorkspace {
    mount_id: u64,
    workspace_id: WorkspaceId,
    snapshot: Mutex<WorkspaceSnapshot>,
    broker: WorkspaceEventBroker,
    unmount_tx: watch::Sender<bool>,
    unmount_rx: watch::Receiver<bool>,
}

impl MountedWorkspace {
    fn signal_unmount(&self) {
        let _ = self.unmount_tx.send(true);
    }

    fn subscribe_unmount(&self) -> watch::Receiver<bool> {
        self.unmount_rx.clone()
    }
}

struct WatcherDropGuard {
    inner: Weak<NextcloudWebDavInner>,
    shutdown_tx: watch::Sender<bool>,
    nudge_notify: Arc<Notify>,
}

impl Drop for WatcherDropGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.nudge_notify.notify_waiters();
        if let Some(inner) = self.inner.upgrade() {
            let mounted: Vec<Arc<MountedWorkspace>> = inner
                .workspaces
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .values()
                .cloned()
                .collect();
            for ws in mounted {
                ws.signal_unmount();
                wake_all(ws.broker.close_locked());
            }
        }
    }
}

struct NextcloudWebDavInner {
    config: NextcloudWebDavConfig,
    parts: ValidatedConfigParts,
    client: Client,
    refresh_gate: AsyncRwLock<u64>,
    workspaces: RwLock<BTreeMap<WorkspaceId, Arc<MountedWorkspace>>>,
    next_mount_id: AtomicU64,
    watcher_started: AtomicBool,
    shutdown_rx: watch::Receiver<bool>,
    nudge_notify: Arc<Notify>,
    #[cfg(test)]
    watch_loop_iterations: AtomicU64,
}

impl Drop for NextcloudWebDavInner {
    fn drop(&mut self) {
        let mounted: Vec<Arc<MountedWorkspace>> = self
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for ws in mounted {
            ws.signal_unmount();
            wake_all(ws.broker.close_locked());
        }
    }
}

/// Direct HTTPS Nextcloud `WebDAV` blind encrypted-blob storage backend.
#[derive(Clone)]
pub struct NextcloudWebDavBackend {
    // Declared before `inner` so `WatcherDropGuard::drop` runs while `inner` is still
    // strongly referenced and can upgrade its `Weak` handle to close active brokers.
    _watcher_guard: Arc<WatcherDropGuard>,
    inner: Arc<NextcloudWebDavInner>,
}

impl fmt::Debug for NextcloudWebDavBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mounted_count = self
            .inner
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("NextcloudWebDavBackend")
            .field(
                "base_url",
                &redact_url_sensitive(&self.inner.config.base_url),
            )
            .field("username", &self.inner.config.username)
            .field("root_path", &self.inner.config.root_path)
            .field("mounted_workspaces", &mounted_count)
            .finish_non_exhaustive()
    }
}

impl NextcloudWebDavBackend {
    /// Constructs a validated [`NextcloudWebDavBackend`] with a hardened `reqwest::Client`.
    ///
    /// Does not perform network I/O until [`StorageBackend::mount_workspace`] is called.
    pub fn new(config: NextcloudWebDavConfig) -> Result<Self, StorageError> {
        let parts = config.validated_parts()?;

        let mut builder = Client::builder()
            .connect_timeout(config.connect_timeout)
            .read_timeout(config.request_timeout)
            .https_only(!config.allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(BLIND_USER_AGENT);

        if let Some(ref pem) = config.custom_ca_pem {
            let cert = reqwest::Certificate::from_pem(pem).map_err(|err| {
                StorageError::BackendUnavailable(format!(
                    "invalid custom Nextcloud CA PEM certificate: {err}"
                ))
            })?;
            builder = builder.add_root_certificate(cert);
        }

        let client = builder.build().map_err(|err| {
            StorageError::BackendUnavailable(format!(
                "failed to initialize Nextcloud WebDAV HTTP client: {}",
                sanitize_reqwest_error(&err)
            ))
        })?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let nudge_notify = Arc::new(Notify::new());

        let inner = Arc::new(NextcloudWebDavInner {
            config,
            parts,
            client,
            refresh_gate: AsyncRwLock::new(0),
            workspaces: RwLock::new(BTreeMap::new()),
            next_mount_id: AtomicU64::new(1),
            watcher_started: AtomicBool::new(false),
            shutdown_rx,
            nudge_notify: Arc::clone(&nudge_notify),
            #[cfg(test)]
            watch_loop_iterations: AtomicU64::new(0),
        });

        let watcher_guard = Arc::new(WatcherDropGuard {
            inner: Arc::downgrade(&inner),
            shutdown_tx,
            nudge_notify,
        });

        Ok(Self {
            _watcher_guard: watcher_guard,
            inner,
        })
    }

    /// Returns a reference to the active [`NextcloudWebDavConfig`].
    #[must_use]
    pub fn config(&self) -> &NextcloudWebDavConfig {
        &self.inner.config
    }

    /// Returns the non-secret, percent-encoded remote `WebDAV` collection URL for
    /// `workspace_id` (`<origin><base-path>/remote.php/dav/files/<pct-user>/<pct-root>/<workspace-id>`).
    ///
    /// Never contains embedded credentials, query parameters, or fragments.
    #[must_use]
    pub fn workspace_collection_url(&self, workspace_id: &WorkspaceId) -> String {
        self.inner.parts.workspace_collection_url(workspace_id)
    }

    /// Performs a metadata-only `PROPFIND Depth: 0` lookup for an opaque blob without
    /// downloading ciphertext.
    ///
    /// Fails closed with [`StorageError::WorkspaceNotMounted`] if the target workspace is
    /// not mounted.
    pub async fn head_blob(&self, address: &BlobAddress) -> Result<BlobMetadata, StorageError> {
        let _mounted = self.inner.get_mounted(&address.workspace_id)?;
        self.inner.head_blob_remote(address).await
    }

    /// Lists active Nextcloud conflict copies (`<blob-id>_conflict-<suffix>`) present in
    /// `workspace_id`, paired with their target original [`BlobId`].
    ///
    /// Fails closed with [`StorageError::WorkspaceNotMounted`] if `workspace_id` is not mounted.
    pub async fn list_conflicts(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Vec<(BlobId, BlobMetadata)>, StorageError> {
        let _mounted = self.inner.get_mounted(workspace_id)?;
        let scanned = self.inner.scan_workspace_remote(workspace_id).await?;
        let mut conflicts = Vec::new();
        for entry in scanned.blobs.into_values() {
            if let Some(orig_id) = entry.is_conflict_copy {
                conflicts.push((orig_id, entry.metadata));
            }
        }
        Ok(conflicts)
    }

    /// Executes an explicit `PROPFIND Depth: 1` reconciliation pass on `workspace_id`,
    /// emitting normalized [`SyncEvent`]s for remote additions, updates, deletions, or
    /// conflict copies observed since the previous snapshot.
    pub async fn reconcile_workspace(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Vec<SyncEvent>, StorageError> {
        let mounted = self.inner.get_mounted(workspace_id)?;
        let (emitted, _) = reconcile_mounted_workspace(&self.inner, &mounted).await;
        Ok(emitted)
    }
}

impl StorageBackend for NextcloudWebDavBackend {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move { self.inner.mount_workspace(workspace_id).await })
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            self.inner.unmount_workspace(workspace_id);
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
            let _mounted = self.inner.get_mounted(&address.workspace_id)?;
            self.inner.get_blob_remote(address).await
        })
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        Box::pin(async move {
            let mounted = self.inner.get_mounted(&address.workspace_id)?;
            self.inner
                .put_blob_streaming(&mounted, address, stream, condition)
                .await
        })
    }

    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let mounted = self.inner.get_mounted(&address.workspace_id)?;
            self.inner
                .delete_blob_remote(&mounted, address, expected_version)
                .await
        })
    }

    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        Box::pin(async move {
            let _mounted = self.inner.get_mounted(workspace_id)?;
            let scanned = self.inner.scan_workspace_remote(workspace_id).await?;
            Ok(scanned
                .blobs
                .into_values()
                .map(|entry| entry.metadata)
                .collect())
        })
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        Box::pin(async move {
            let mounted = self.inner.get_mounted(workspace_id)?;
            let stream = mounted.broker.subscribe();
            self.inner.ensure_watcher_started();
            self.inner.nudge_notify.notify_one();
            Ok(stream)
        })
    }
}

// ============================================================================
// Core Operations on NextcloudWebDavInner
// ============================================================================

impl NextcloudWebDavInner {
    fn get_mounted(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Arc<MountedWorkspace>, StorageError> {
        let guard = self
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(workspace_id)
            .cloned()
            .ok_or_else(|| StorageError::WorkspaceNotMounted(workspace_id.as_str().to_owned()))
    }

    fn is_current_mount(
        &self,
        workspace_id: &WorkspaceId,
        candidate: &Arc<MountedWorkspace>,
    ) -> bool {
        let guard = self
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(workspace_id)
            .is_some_and(|current| Arc::ptr_eq(current, candidate))
    }

    fn ensure_watcher_started(self: &Arc<Self>) {
        if self
            .watcher_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.watcher_started.store(false, Ordering::SeqCst);
            return;
        };
        let weak_inner = Arc::downgrade(self);
        let interval = self.config.watch_interval;
        let shutdown_rx = self.shutdown_rx.clone();
        let nudge_notify = Arc::clone(&self.nudge_notify);
        handle.spawn(async move {
            run_watch_loop(weak_inner, interval, shutdown_rx, nudge_notify).await;
        });
    }

    async fn mount_workspace(&self, workspace_id: &WorkspaceId) -> Result<(), StorageError> {
        {
            let guard = self
                .workspaces
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.contains_key(workspace_id) {
                return Ok(());
            }
        }

        self.ensure_workspace_collections(workspace_id).await?;
        let initial_scan = self.scan_workspace_remote(workspace_id).await?;

        let (unmount_tx, unmount_rx) = watch::channel(false);
        let mount_id = self.next_mount_id.fetch_add(1, Ordering::Relaxed);
        let mounted = Arc::new(MountedWorkspace {
            mount_id,
            workspace_id: workspace_id.clone(),
            snapshot: Mutex::new(WorkspaceSnapshot::from_scan(initial_scan)),
            broker: WorkspaceEventBroker::new(workspace_id.clone(), self.config.event_capacity),
            unmount_tx,
            unmount_rx,
        });

        {
            let mut guard = self
                .workspaces
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.contains_key(workspace_id) {
                return Ok(());
            }
            guard.insert(workspace_id.clone(), mounted);
        }

        self.nudge_notify.notify_one();
        Ok(())
    }

    fn unmount_workspace(&self, workspace_id: &WorkspaceId) {
        let removed = {
            let mut guard = self
                .workspaces
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            guard.remove(workspace_id)
        };
        if let Some(mounted) = removed {
            mounted.signal_unmount();
            wake_all(mounted.broker.close_locked());
            self.nudge_notify.notify_one();
        }
    }

    async fn ensure_workspace_collections(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<(), StorageError> {
        let mkcol = dav_method(b"MKCOL")?;
        for prefix_url in self.parts.root_prefix_urls() {
            self.mkcol_idempotent(&mkcol, &prefix_url, "create Nextcloud root collection")
                .await?;
        }
        let ws_url = self.parts.workspace_collection_url(workspace_id);
        self.mkcol_idempotent(&mkcol, &ws_url, "create Nextcloud workspace collection")
            .await
    }

    async fn mkcol_idempotent(
        &self,
        mkcol: &Method,
        url: &str,
        operation: &str,
    ) -> Result<(), StorageError> {
        let resp = self
            .send_dav_request(mkcol.clone(), url, true, None, &[], RetryPolicy::Idempotent)
            .await?;
        let status = resp.status();
        if matches!(
            status,
            StatusCode::CREATED
                | StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::OK
                | StatusCode::NO_CONTENT
        ) {
            return Ok(());
        }
        Err(map_unexpected_status(operation, status, None))
    }

    async fn scan_workspace_remote(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<ScannedRemoteWorkspace, StorageError> {
        let propfind = dav_method(b"PROPFIND")?;
        let ws_url = self.parts.workspace_collection_url(workspace_id);
        let headers = vec![
            (
                CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            ),
            (HEADER_DEPTH, HeaderValue::from_static("1")),
        ];
        let resp = self
            .send_dav_request(
                propfind,
                &ws_url,
                true,
                Some(Bytes::from_static(PROPFIND_XML_BODY.as_bytes())),
                &headers,
                RetryPolicy::Idempotent,
            )
            .await?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Err(StorageError::BackendUnavailable(format!(
                "Nextcloud workspace collection `{workspace_id}` was not found (HTTP 404)"
            )));
        }
        if status != StatusCode::MULTI_STATUS {
            return Err(map_unexpected_status("PROPFIND list_blobs", status, None));
        }

        let xml_bytes = read_bounded_body(resp, self.config.max_propfind_response_bytes).await?;
        let entries = parse_propfind_multistatus(&xml_bytes)?;

        let expected_ws_path = self
            .parts
            .workspace_decoded_path(workspace_id, &self.config.username);
        classify_workspace_propfind_entries(
            workspace_id,
            &self.parts.base_url,
            &expected_ws_path,
            entries,
        )
    }

    async fn head_blob_remote(&self, address: &BlobAddress) -> Result<BlobMetadata, StorageError> {
        let propfind = dav_method(b"PROPFIND")?;
        let blob_url = self.parts.blob_url(address);
        let headers = vec![
            (
                CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            ),
            (HEADER_DEPTH, HeaderValue::from_static("0")),
        ];
        let resp = self
            .send_dav_request(
                propfind,
                &blob_url,
                true,
                Some(Bytes::from_static(PROPFIND_XML_BODY.as_bytes())),
                &headers,
                RetryPolicy::Idempotent,
            )
            .await?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
            });
        }
        if status != StatusCode::MULTI_STATUS {
            return Err(map_unexpected_status(
                "PROPFIND head_blob",
                status,
                Some(address),
            ));
        }

        let xml_bytes = read_bounded_body(resp, self.config.max_propfind_response_bytes).await?;
        let entries = parse_propfind_multistatus(&xml_bytes)?;
        let expected_blob_path = format!(
            "{}/{}",
            self.parts
                .workspace_decoded_path(&address.workspace_id, &self.config.username),
            address.blob_id.as_str()
        );

        let matching = entries
            .into_iter()
            .find(|entry| {
                resolve_entry_decoded_path(&self.parts.base_url, &entry.href)
                    .is_ok_and(|p| p == expected_blob_path)
            })
            .ok_or_else(|| StorageError::NotFound {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
            })?;

        if matching.is_collection {
            return Err(StorageError::BackendUnavailable(format!(
                "Nextcloud WebDAV target `{address}` is a collection, not a blob"
            )));
        }

        let raw_etag = matching.etag.as_deref().ok_or_else(|| {
            StorageError::InvalidVersionToken(format!(
                "Nextcloud PROPFIND response for `{address}` omitted getetag"
            ))
        })?;
        let version = normalize_etag(raw_etag)?;
        let size_bytes = matching.content_length.unwrap_or(0);
        let updated_at_ms = matching
            .last_modified
            .as_deref()
            .and_then(parse_http_timestamp_ms)
            .unwrap_or_else(now_epoch_ms);

        Ok(BlobMetadata {
            workspace_id: address.workspace_id.clone(),
            id: address.blob_id.clone(),
            size_bytes,
            version,
            updated_at_ms,
            hydration: BlobHydrationState::Hydrated,
        })
    }

    async fn head_blob_optional(&self, address: &BlobAddress) -> Option<VersionToken> {
        self.head_blob_remote(address)
            .await
            .ok()
            .map(|meta| meta.version)
    }

    async fn get_blob_remote(&self, address: &BlobAddress) -> Result<BlobObject, StorageError> {
        let blob_url = self.parts.blob_url(address);
        let resp = self
            .send_dav_request(
                Method::GET,
                &blob_url,
                false,
                None,
                &[],
                RetryPolicy::Idempotent,
            )
            .await?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
            });
        }
        if status != StatusCode::OK {
            return Err(map_unexpected_status("GET", status, Some(address)));
        }

        let header_etag = extract_etag_from_headers(resp.headers())?;
        let header_size = parse_content_length(resp.headers());
        let header_updated_ms = resp
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_timestamp_ms);

        let (version, size_bytes, updated_at_ms) = if let Some(version) = header_etag {
            (
                version,
                header_size.unwrap_or(0),
                header_updated_ms.unwrap_or_else(now_epoch_ms),
            )
        } else {
            let head_meta = self.head_blob_remote(address).await?;
            (
                head_meta.version,
                header_size.unwrap_or(head_meta.size_bytes),
                header_updated_ms.unwrap_or(head_meta.updated_at_ms),
            )
        };

        let metadata = BlobMetadata {
            workspace_id: address.workspace_id.clone(),
            id: address.blob_id.clone(),
            size_bytes,
            version,
            updated_at_ms,
            hydration: BlobHydrationState::Hydrated,
        };
        let stream = BlobStream::from_stream(HttpResponseChunkStream::new(
            resp,
            self.config.read_chunk_size,
        ));
        Ok(BlobObject::new(metadata, stream))
    }

    async fn put_blob_streaming(
        self: &Arc<Self>,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        mut stream: BlobStream,
        condition: WriteCondition,
    ) -> Result<BlobMetadata, StorageError> {
        // Validate any optimistic-concurrency ETag token up front before polling `stream`
        // or allocating/staging chunks on the Nextcloud server.
        validate_write_condition(&condition)?;

        let threshold = self.config.chunk_threshold_bytes;
        let mut initial_buf = BytesMut::new();
        let mut exceeds_threshold = false;

        while let Some(chunk_res) = stream.next_chunk().await {
            let chunk = chunk_res?;
            if chunk.is_empty() {
                continue;
            }
            initial_buf.extend_from_slice(&chunk);
            if initial_buf.len() > threshold {
                exceeds_threshold = true;
                break;
            }
        }

        if !self.is_current_mount(&address.workspace_id, mounted) {
            return Err(StorageError::WorkspaceNotMounted(
                address.workspace_id.as_str().to_owned(),
            ));
        }

        if exceeds_threshold {
            self.put_chunked_v2(mounted, address, initial_buf, stream, &condition)
                .await
        } else {
            self.put_simple(mounted, address, initial_buf.freeze(), &condition)
                .await
        }
    }

    async fn put_simple(
        &self,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        payload: Bytes,
        condition: &WriteCondition,
    ) -> Result<BlobMetadata, StorageError> {
        let size_bytes = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        let blob_url = self.parts.blob_url(address);
        let mut headers = vec![(CONTENT_TYPE, HeaderValue::from_static(BLOB_CONTENT_TYPE))];
        append_put_condition_headers(&mut headers, condition)?;

        let resp = self
            .send_dav_request(
                Method::PUT,
                &blob_url,
                true,
                Some(payload),
                &headers,
                RetryPolicy::Mutating,
            )
            .await?;

        let status = resp.status();
        if status == StatusCode::PRECONDITION_FAILED {
            return Err(self
                .handle_write_conflict(mounted, address, condition)
                .await);
        }
        if !matches!(
            status,
            StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT
        ) {
            return Err(map_unexpected_status("PUT", status, Some(address)));
        }

        let metadata = self
            .resolve_post_write_metadata(address, resp.headers(), size_bytes)
            .await?;
        record_local_put(mounted, &metadata);
        Ok(metadata)
    }

    /// Uploads a large blob using Nextcloud Chunked Upload v2 (`/remote.php/dav/uploads/<user>/<transfer-id>`).
    ///
    /// # RFC 4918 & `SabreDAV` Precondition Semantics
    /// Per RFC 4918 §9.9 & §10.4, `If-Match` / `If-None-Match` on `MOVE /.file` apply to the
    /// Request-URI (`/.file`), NOT `Destination`, which breaks assembly on Nextcloud/`SabreDAV`.
    /// Instead:
    /// - `WriteCondition::IfNotExists` sends `Overwrite: F` only on `MOVE /.file` (no `If-None-Match`).
    /// - `WriteCondition::IfMatch(token)` performs a fail-fast preflight `PROPFIND Depth: 0` `ETag`
    ///   check before creating staging directories or transferring chunks, and then sends the
    ///   RFC 4918 §10.4.2 destination tagged-list header `If: <destination_url> (["<etag>"])`
    ///   with `Overwrite: T` on `MOVE /.file` (no `If-Match`).
    async fn put_chunked_v2(
        self: &Arc<Self>,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        pending: BytesMut,
        stream: BlobStream,
        condition: &WriteCondition,
    ) -> Result<BlobMetadata, StorageError> {
        if let WriteCondition::IfMatch(expected) = condition {
            self.preflight_verify_etag(mounted, address, expected)
                .await?;
        }

        let transfer_id = format!("veil-{}", Uuid::new_v4());
        let upload_dir_url = self.parts.upload_dir_url(&transfer_id);
        let destination_url = self.parts.blob_url(address);
        let dest_header = header_value_from_url(&destination_url)?;

        let mkcol = dav_method(b"MKCOL")?;
        let mkcol_headers = vec![(HEADER_DESTINATION, dest_header.clone())];
        let mkcol_resp = self
            .send_dav_request(
                mkcol,
                &upload_dir_url,
                true,
                None,
                &mkcol_headers,
                RetryPolicy::Idempotent,
            )
            .await?;
        if !matches!(
            mkcol_resp.status(),
            StatusCode::CREATED | StatusCode::OK | StatusCode::NO_CONTENT
        ) {
            return Err(map_unexpected_status(
                "MKCOL chunked upload staging directory",
                mkcol_resp.status(),
                Some(address),
            ));
        }

        let mut cleanup_guard = ChunkedUploadCleanupGuard::new(Arc::clone(self), upload_dir_url);

        let total_bytes = match self
            .upload_chunked_parts(
                mounted,
                address,
                &transfer_id,
                &dest_header,
                pending,
                stream,
            )
            .await
        {
            Ok(total) => total,
            Err(err) => {
                cleanup_guard.cleanup_now().await;
                return Err(err);
            }
        };

        if !self.is_current_mount(&address.workspace_id, mounted) {
            cleanup_guard.cleanup_now().await;
            return Err(StorageError::WorkspaceNotMounted(
                address.workspace_id.as_str().to_owned(),
            ));
        }

        match self
            .commit_chunked_upload(
                mounted,
                address,
                &transfer_id,
                &destination_url,
                dest_header,
                total_bytes,
                condition,
            )
            .await
        {
            Ok(metadata) => {
                cleanup_guard.disarm();
                record_local_put(mounted, &metadata);
                Ok(metadata)
            }
            Err(err) => {
                cleanup_guard.cleanup_now().await;
                Err(err)
            }
        }
    }

    async fn preflight_verify_etag(
        &self,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        expected: &VersionToken,
    ) -> Result<(), StorageError> {
        match self.head_blob_remote(address).await {
            Ok(meta) if meta.version == *expected => Ok(()),
            Ok(meta) => {
                publish_conflict_event(
                    mounted,
                    &address.blob_id,
                    Some(expected.clone()),
                    Some(meta.version.clone()),
                );
                Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: Some(expected.as_str().to_owned()),
                    actual: Some(meta.version.as_str().to_owned()),
                })
            }
            Err(StorageError::NotFound { .. }) => {
                publish_conflict_event(mounted, &address.blob_id, Some(expected.clone()), None);
                Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: Some(expected.as_str().to_owned()),
                    actual: None,
                })
            }
            Err(err) => Err(err),
        }
    }

    async fn upload_chunked_parts(
        &self,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        transfer_id: &str,
        dest_header: &HeaderValue,
        mut pending: BytesMut,
        mut stream: BlobStream,
    ) -> Result<u64, StorageError> {
        let chunk_size = self.config.chunk_size_bytes;
        let mut chunk_index: usize = 0;
        let mut total_bytes: u64 = 0;

        loop {
            while pending.len() < chunk_size {
                match stream.next_chunk().await {
                    Some(Ok(bytes)) => {
                        if !bytes.is_empty() {
                            pending.extend_from_slice(&bytes);
                        }
                    }
                    Some(Err(err)) => return Err(err),
                    None => break,
                }
            }

            if pending.is_empty() {
                break;
            }

            let take = pending.len().min(chunk_size);
            let chunk_bytes = pending.split_to(take).freeze();

            chunk_index = chunk_index.saturating_add(1);
            if chunk_index > MAX_NEXTCLOUD_UPLOAD_CHUNKS {
                return Err(StorageError::BackendUnavailable(format!(
                    "chunked upload for `{address}` exceeded Nextcloud limit of {MAX_NEXTCLOUD_UPLOAD_CHUNKS} chunks"
                )));
            }

            if !self.is_current_mount(&address.workspace_id, mounted) {
                return Err(StorageError::WorkspaceNotMounted(
                    address.workspace_id.as_str().to_owned(),
                ));
            }

            let chunk_len = u64::try_from(chunk_bytes.len()).unwrap_or(u64::MAX);
            total_bytes = total_bytes.checked_add(chunk_len).ok_or_else(|| {
                StorageError::StreamError("chunked upload byte count overflow".to_owned())
            })?;

            let chunk_url = self.parts.upload_chunk_url(transfer_id, chunk_index);
            let chunk_headers = vec![
                (CONTENT_TYPE, HeaderValue::from_static(BLOB_CONTENT_TYPE)),
                (HEADER_DESTINATION, dest_header.clone()),
            ];
            let chunk_resp = self
                .send_dav_request(
                    Method::PUT,
                    &chunk_url,
                    true,
                    Some(chunk_bytes),
                    &chunk_headers,
                    RetryPolicy::Idempotent,
                )
                .await?;

            if !matches!(
                chunk_resp.status(),
                StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT
            ) {
                return Err(map_unexpected_status(
                    "PUT chunked upload part",
                    chunk_resp.status(),
                    Some(address),
                ));
            }
        }

        Ok(total_bytes)
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_chunked_upload(
        &self,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        transfer_id: &str,
        destination_url: &str,
        dest_header: HeaderValue,
        total_bytes: u64,
        condition: &WriteCondition,
    ) -> Result<BlobMetadata, StorageError> {
        let move_method = dav_method(b"MOVE")?;
        let overwrite = match condition {
            WriteCondition::IfNotExists => HeaderValue::from_static("F"),
            WriteCondition::Any | WriteCondition::IfMatch(_) => HeaderValue::from_static("T"),
        };
        let Ok(total_len_header) = HeaderValue::from_str(&total_bytes.to_string()) else {
            return Err(StorageError::BackendUnavailable(
                "failed to format OC-Total-Length header".to_owned(),
            ));
        };
        let mut move_headers = vec![
            (HEADER_DESTINATION, dest_header),
            (HEADER_OVERWRITE, overwrite),
            (HEADER_OC_TOTAL_LENGTH, total_len_header),
        ];
        // Per RFC 4918 §9.9 & §10.4, NEVER send `If-Match` or `If-None-Match` on `MOVE /.file`
        // because those apply to the staging Request-URI (`/.file`), not `Destination`.
        // `IfNotExists` relies on `Overwrite: F`; `IfMatch` uses a destination tagged-list `If`.
        if let WriteCondition::IfMatch(token) = condition {
            move_headers.push((
                HEADER_IF,
                format_if_destination_etag_header(destination_url, token)?,
            ));
        }

        let assembly_url = self.parts.upload_assembly_url(transfer_id);
        let move_resp = self
            .send_dav_request(
                move_method,
                &assembly_url,
                true,
                None,
                &move_headers,
                RetryPolicy::Mutating,
            )
            .await?;

        let status = move_resp.status();
        if status == StatusCode::PRECONDITION_FAILED {
            return Err(self
                .handle_write_conflict(mounted, address, condition)
                .await);
        }
        if !matches!(
            status,
            StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT
        ) {
            return Err(map_unexpected_status(
                "MOVE chunked upload assembly",
                status,
                Some(address),
            ));
        }

        self.resolve_post_write_metadata(address, move_resp.headers(), total_bytes)
            .await
    }

    async fn resolve_post_write_metadata(
        &self,
        address: &BlobAddress,
        headers: &HeaderMap,
        size_bytes: u64,
    ) -> Result<BlobMetadata, StorageError> {
        let updated_at_ms = headers
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_timestamp_ms)
            .unwrap_or_else(now_epoch_ms);

        if let Some(version) = extract_etag_from_headers(headers)? {
            return Ok(BlobMetadata {
                workspace_id: address.workspace_id.clone(),
                id: address.blob_id.clone(),
                size_bytes,
                version,
                updated_at_ms,
                hydration: BlobHydrationState::Hydrated,
            });
        }

        let mut head = self.head_blob_remote(address).await?;
        head.size_bytes = size_bytes;
        Ok(head)
    }

    async fn handle_write_conflict(
        &self,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        condition: &WriteCondition,
    ) -> StorageError {
        let actual = self.head_blob_optional(address).await;
        let expected_tok = match condition {
            WriteCondition::IfMatch(tok) => Some(tok.clone()),
            WriteCondition::Any | WriteCondition::IfNotExists => None,
        };
        publish_conflict_event(
            mounted,
            &address.blob_id,
            expected_tok.clone(),
            actual.clone(),
        );
        StorageError::Conflict {
            workspace_id: address.workspace_id.as_str().to_owned(),
            blob_id: address.blob_id.as_str().to_owned(),
            expected: expected_tok.map(|v| v.as_str().to_owned()),
            actual: actual.map(|v| v.as_str().to_owned()),
        }
    }

    async fn delete_blob_remote(
        &self,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        expected_version: Option<&VersionToken>,
    ) -> Result<(), StorageError> {
        let blob_url = self.parts.blob_url(address);
        let mut headers = Vec::new();
        if let Some(tok) = expected_version {
            headers.push((IF_MATCH, format_etag_header(tok)?));
        }

        let resp = self
            .send_dav_request(
                Method::DELETE,
                &blob_url,
                true,
                None,
                &headers,
                RetryPolicy::Mutating,
            )
            .await?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
            });
        }
        if status == StatusCode::PRECONDITION_FAILED {
            let actual = self.head_blob_optional(address).await;
            publish_conflict_event(
                mounted,
                &address.blob_id,
                expected_version.cloned(),
                actual.clone(),
            );
            return Err(StorageError::Conflict {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
                expected: expected_version.map(|v| v.as_str().to_owned()),
                actual: actual.map(|v| v.as_str().to_owned()),
            });
        }
        if !matches!(status, StatusCode::OK | StatusCode::NO_CONTENT) {
            return Err(map_unexpected_status("DELETE", status, Some(address)));
        }

        record_local_delete(mounted, &address.blob_id, expected_version.cloned());
        Ok(())
    }

    async fn delete_staging_dir_best_effort(&self, upload_dir_url: &str) {
        match self
            .send_dav_request(
                Method::DELETE,
                upload_dir_url,
                true,
                None,
                &[],
                RetryPolicy::NoRetry,
            )
            .await
        {
            Ok(resp)
                if matches!(
                    resp.status(),
                    StatusCode::OK | StatusCode::NO_CONTENT | StatusCode::NOT_FOUND
                ) => {}
            Ok(resp) => {
                tracing::warn!(
                    status = resp.status().as_u16(),
                    "best-effort Nextcloud chunked upload staging cleanup returned unexpected status"
                );
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "best-effort Nextcloud chunked upload staging cleanup failed"
                );
            }
        }
    }

    // ========================================================================
    // Centralized Hardened HTTP Request Pipeline
    // ========================================================================

    async fn current_auth_header(&self) -> Result<(HeaderValue, Option<u64>), StorageError> {
        match &self.config.auth {
            NextcloudWebDavAuth::AppPassword { app_password } => {
                let header = build_basic_auth_header(&self.config.username, app_password)?;
                Ok((header, None))
            }
            NextcloudWebDavAuth::BearerToken { token_provider } => {
                let gate = self.refresh_gate.read().await;
                let token = token_provider.access_token().await?;
                let generation = *gate;
                drop(gate);
                let header = build_bearer_header(&token)?;
                Ok((header, Some(generation)))
            }
        }
    }

    async fn refresh_bearer_serialized(
        &self,
        observed_generation: u64,
    ) -> Result<HeaderValue, StorageError> {
        let NextcloudWebDavAuth::BearerToken { token_provider } = &self.config.auth else {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV authentication failed (HTTP 401)".to_owned(),
            ));
        };
        let mut gate = self.refresh_gate.write().await;
        let token = if *gate == observed_generation {
            let refreshed = token_provider.refresh_token().await?;
            *gate = gate.saturating_add(1);
            refreshed
        } else {
            token_provider.access_token().await?
        };
        drop(gate);
        build_bearer_header(&token)
    }

    async fn send_dav_request(
        &self,
        method: Method,
        url: &str,
        apply_total_timeout: bool,
        body: Option<Bytes>,
        extra_headers: &[(HeaderName, HeaderValue)],
        retry_policy: RetryPolicy,
    ) -> Result<Response, StorageError> {
        let parsed = Url::parse(url).map_err(|_| {
            StorageError::BackendUnavailable("failed to construct Nextcloud WebDAV URL".to_owned())
        })?;
        if !is_same_origin(&self.parts.base_url, &parsed) {
            return Err(StorageError::BackendUnavailable(
                "refusing to send Nextcloud WebDAV credentials to cross-origin URL".to_owned(),
            ));
        }

        let (mut auth_header, mut bearer_gen) = self.current_auth_header().await?;
        let mut refreshed_once = false;
        let mut retry_attempt: u32 = 0;
        let max_retries = match retry_policy {
            RetryPolicy::NoRetry => 0,
            RetryPolicy::Idempotent | RetryPolicy::Mutating => self.config.max_retries,
        };

        loop {
            let mut req = self
                .client
                .request(method.clone(), parsed.clone())
                .header(AUTHORIZATION, auth_header.clone());

            if apply_total_timeout {
                req = req.timeout(self.config.request_timeout);
            }
            for (name, val) in extra_headers {
                req = req.header(name, val.clone());
            }
            if let Some(ref payload) = body {
                req = req.body(payload.clone());
            }

            let resp = req
                .send()
                .await
                .map_err(|err| classify_transport_error(&err))?;
            let status = resp.status();

            if status.is_redirection() {
                return Err(StorageError::BackendUnavailable(format!(
                    "Nextcloud WebDAV server returned unexpected HTTP redirect ({}); redirects are disabled for security",
                    status.as_u16()
                )));
            }

            if status == StatusCode::UNAUTHORIZED {
                if !refreshed_once && let Some(observed_gen) = bearer_gen {
                    auth_header = self.refresh_bearer_serialized(observed_gen).await?;
                    bearer_gen = None;
                    refreshed_once = true;
                    continue;
                }
                return Err(StorageError::BackendUnavailable(
                    "Nextcloud WebDAV authentication failed (HTTP 401)".to_owned(),
                ));
            }

            if is_retryable_status(status, retry_policy) && retry_attempt < max_retries {
                let delay = compute_retry_delay(
                    resp.headers(),
                    retry_attempt,
                    self.config.initial_backoff,
                    self.config.max_backoff,
                );
                retry_attempt = retry_attempt.saturating_add(1);
                tokio::time::sleep(delay).await;
                continue;
            }

            return Ok(resp);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryPolicy {
    /// Safe to retry on `429`, `500`, `502`, `503`, `504` up to `config.max_retries`
    /// (`GET`, `PROPFIND`, `MKCOL`, and chunk staging `PUT`s under a unique `transfer_id`).
    Idempotent,
    /// State-mutating target operation (`PUT` target blob, `MOVE /.file`, `DELETE` target blob):
    /// NEVER retry on ambiguous `500`/`502`/`504` where the server may have already committed
    /// the mutation; only retry explicit throttling/pre-execution overload (`429`, `503`).
    Mutating,
    /// Best-effort cleanup (`DELETE` staging directory): zero retries so error/cancellation
    /// paths never stall waiting on backoff.
    NoRetry,
}

// ============================================================================
// RAII Chunked Upload Cleanup Guard
// ============================================================================

struct ChunkedUploadCleanupGuard {
    inner: Arc<NextcloudWebDavInner>,
    upload_dir_url: String,
    armed: bool,
}

impl ChunkedUploadCleanupGuard {
    const fn new(inner: Arc<NextcloudWebDavInner>, upload_dir_url: String) -> Self {
        Self {
            inner,
            upload_dir_url,
            armed: true,
        }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }

    async fn cleanup_now(&mut self) {
        if self.armed {
            // Disarm ONLY after the cleanup HTTP request completes so that if this future
            // is cancelled mid-await, `Drop` still falls back to spawning cleanup.
            self.inner
                .delete_staging_dir_best_effort(&self.upload_dir_url)
                .await;
            self.armed = false;
        }
    }
}

impl Drop for ChunkedUploadCleanupGuard {
    fn drop(&mut self) {
        if self.armed
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            self.armed = false;
            let inner = Arc::clone(&self.inner);
            let upload_dir_url = self.upload_dir_url.clone();
            handle.spawn(async move {
                inner.delete_staging_dir_best_effort(&upload_dir_url).await;
            });
        }
    }
}

// ============================================================================
// Streaming HTTP Download Adapter
// ============================================================================

type HttpChunkReadFuture =
    Pin<Box<dyn Future<Output = (Response, Result<Option<Bytes>, reqwest::Error>)> + Send>>;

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
                    let fut: HttpChunkReadFuture = Box::pin(async move {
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
                            "failed streaming ciphertext chunk from Nextcloud WebDAV: {}",
                            sanitize_reqwest_error(&err)
                        )))));
                    }
                },
            }
        }
    }
}

// ============================================================================
// Watch Loop & Snapshot Reconciliation
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReconcileStatus {
    Ok,
    Error { consecutive_errors: u32 },
    StaleEpoch,
    Unmounted,
}

fn compute_watch_backoff(base_interval: Duration, consecutive_errors: u32) -> Duration {
    if consecutive_errors == 0 {
        return base_interval;
    }
    let shift = consecutive_errors.min(5);
    let factor = 1_u32 << shift;
    let cap = MAX_NEXTCLOUD_WATCH_BACKOFF.max(base_interval);
    base_interval.saturating_mul(factor).min(cap)
}

fn compute_earliest_due(
    next_poll_at: &BTreeMap<u64, Instant>,
    in_flight: &BTreeSet<u64>,
) -> Option<Instant> {
    if in_flight.len() >= MAX_CONCURRENT_WATCH_POLLS {
        return None;
    }
    next_poll_at
        .iter()
        .filter(|(mount_id, _)| !in_flight.contains(mount_id))
        .map(|(_, due)| *due)
        .min()
}

fn record_poll_completion(
    next_poll_at: &mut BTreeMap<u64, Instant>,
    in_flight: &mut BTreeSet<u64>,
    mount_id: u64,
    status: ReconcileStatus,
    finished: Instant,
    interval: Duration,
) {
    in_flight.remove(&mount_id);
    match status {
        ReconcileStatus::Ok => {
            next_poll_at.insert(mount_id, finished + interval);
        }
        ReconcileStatus::Error { consecutive_errors } => {
            let backoff = compute_watch_backoff(interval, consecutive_errors);
            next_poll_at.insert(mount_id, finished + backoff);
        }
        ReconcileStatus::StaleEpoch => {
            let retry_delay = interval.min(Duration::from_millis(10));
            next_poll_at.insert(mount_id, finished + retry_delay);
        }
        ReconcileStatus::Unmounted => {
            next_poll_at.remove(&mount_id);
        }
    }
}

fn handle_poll_join_result(
    join_res: Result<(tokio::task::Id, (u64, ReconcileStatus, Instant)), JoinError>,
    next_poll_at: &mut BTreeMap<u64, Instant>,
    in_flight: &mut BTreeSet<u64>,
    task_mounts: &mut HashMap<tokio::task::Id, u64>,
    join_set_is_empty: bool,
    interval: Duration,
) {
    match join_res {
        Ok((task_id, (mount_id, status, finished))) => {
            task_mounts.remove(&task_id);
            record_poll_completion(
                next_poll_at,
                in_flight,
                mount_id,
                status,
                finished,
                interval,
            );
        }
        Err(join_err) => {
            let task_id = join_err.id();
            if let Some(mount_id) = task_mounts.remove(&task_id) {
                in_flight.remove(&mount_id);
                if next_poll_at.contains_key(&mount_id) {
                    next_poll_at.insert(mount_id, Instant::now() + interval);
                }
            }
            tracing::warn!(
                cancelled = join_err.is_cancelled(),
                panicked = join_err.is_panic(),
                "Nextcloud WebDAV workspace watch poll task terminated abnormally; releasing slot"
            );
        }
    }
    if join_set_is_empty {
        in_flight.clear();
        task_mounts.clear();
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_due_workspace_polls(
    inner: &Arc<NextcloudWebDavInner>,
    subscribed_workspaces: &[Arc<MountedWorkspace>],
    interval: Duration,
    shutdown_rx: &watch::Receiver<bool>,
    next_poll_at: &mut BTreeMap<u64, Instant>,
    in_flight: &mut BTreeSet<u64>,
    task_mounts: &mut HashMap<tokio::task::Id, u64>,
    join_set: &mut JoinSet<(u64, ReconcileStatus, Instant)>,
) {
    let now = Instant::now();
    for mounted in subscribed_workspaces {
        let due = *next_poll_at
            .entry(mounted.mount_id)
            .or_insert_with(|| now + interval);
        if now >= due
            && !in_flight.contains(&mounted.mount_id)
            && in_flight.len() < MAX_CONCURRENT_WATCH_POLLS
        {
            let mount_id = mounted.mount_id;
            in_flight.insert(mount_id);
            let task_inner = Arc::clone(inner);
            let task_mounted = Arc::clone(mounted);
            let mut task_shutdown = shutdown_rx.clone();
            let abort_handle = join_set.spawn(async move {
                let mut unmount_rx = task_mounted.subscribe_unmount();
                let status = tokio::select! {
                    biased;
                    () = wait_for_cancel(&mut task_shutdown) => ReconcileStatus::Unmounted,
                    () = wait_for_cancel(&mut unmount_rx) => ReconcileStatus::Unmounted,
                    (_, status) = reconcile_mounted_workspace(&task_inner, &task_mounted) => status,
                };
                (mount_id, status, Instant::now())
            });
            task_mounts.insert(abort_handle.id(), mount_id);
        }
    }
}

async fn run_watch_loop(
    weak_inner: Weak<NextcloudWebDavInner>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
    nudge_notify: Arc<Notify>,
) {
    let mut next_poll_at: BTreeMap<u64, Instant> = BTreeMap::new();
    let mut in_flight: BTreeSet<u64> = BTreeSet::new();
    let mut task_mounts: HashMap<tokio::task::Id, u64> = HashMap::new();
    let mut join_set: JoinSet<(u64, ReconcileStatus, Instant)> = JoinSet::new();

    loop {
        if *shutdown_rx.borrow_and_update() {
            join_set.abort_all();
            return;
        }
        let Some(inner) = weak_inner.upgrade() else {
            join_set.abort_all();
            return;
        };

        #[cfg(test)]
        inner.watch_loop_iterations.fetch_add(1, Ordering::Relaxed);

        let subscribed_workspaces: Vec<Arc<MountedWorkspace>> = inner
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|ws| ws.broker.has_subscribers())
            .cloned()
            .collect();

        next_poll_at.retain(|mount_id, _| {
            subscribed_workspaces
                .iter()
                .any(|ws| ws.mount_id == *mount_id)
        });

        spawn_due_workspace_polls(
            &inner,
            &subscribed_workspaces,
            interval,
            &shutdown_rx,
            &mut next_poll_at,
            &mut in_flight,
            &mut task_mounts,
            &mut join_set,
        );
        drop(inner);

        if *shutdown_rx.borrow_and_update() {
            join_set.abort_all();
            return;
        }

        let earliest_due = compute_earliest_due(&next_poll_at, &in_flight);
        let has_in_flight = !join_set.is_empty();
        if let Some(deadline) = earliest_due {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        join_set.abort_all();
                        return;
                    }
                }
                Some(join_res) = join_set.join_next_with_id(), if has_in_flight => {
                    handle_poll_join_result(
                        join_res,
                        &mut next_poll_at,
                        &mut in_flight,
                        &mut task_mounts,
                        join_set.is_empty(),
                        interval,
                    );
                }
                () = nudge_notify.notified() => {}
                () = tokio::time::sleep_until(deadline) => {}
            }
        } else {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        join_set.abort_all();
                        return;
                    }
                }
                Some(join_res) = join_set.join_next_with_id(), if has_in_flight => {
                    handle_poll_join_result(
                        join_res,
                        &mut next_poll_at,
                        &mut in_flight,
                        &mut task_mounts,
                        join_set.is_empty(),
                        interval,
                    );
                }
                () = nudge_notify.notified() => {}
            }
        }
    }
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

async fn reconcile_mounted_workspace(
    inner: &NextcloudWebDavInner,
    mounted: &Arc<MountedWorkspace>,
) -> (Vec<SyncEvent>, ReconcileStatus) {
    if !inner.is_current_mount(&mounted.workspace_id, mounted) {
        return (Vec::new(), ReconcileStatus::Unmounted);
    }

    let start_epoch = mounted
        .snapshot
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .mutation_epoch;

    let scan_res = inner.scan_workspace_remote(&mounted.workspace_id).await;

    if !inner.is_current_mount(&mounted.workspace_id, mounted) {
        return (Vec::new(), ReconcileStatus::Unmounted);
    }

    let ts = now_epoch_ms();
    let mut emitted = Vec::new();
    let mut wakers: Vec<Waker> = Vec::new();

    let status = {
        let mut snap = mounted
            .snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        if !inner.is_current_mount(&mounted.workspace_id, mounted) {
            return (Vec::new(), ReconcileStatus::Unmounted);
        }
        if snap.mutation_epoch != start_epoch {
            drop(snap);
            if mounted.broker.has_subscribers() {
                inner.nudge_notify.notify_one();
            }
            return (Vec::new(), ReconcileStatus::StaleEpoch);
        }

        apply_reconcile_result(mounted, &mut snap, scan_res, ts, &mut emitted, &mut wakers)
    };

    wake_all(wakers);
    (emitted, status)
}

fn apply_reconcile_result(
    mounted: &MountedWorkspace,
    snap: &mut WorkspaceSnapshot,
    scan_res: Result<ScannedRemoteWorkspace, StorageError>,
    ts: u64,
    emitted: &mut Vec<SyncEvent>,
    wakers: &mut Vec<Waker>,
) -> ReconcileStatus {
    match scan_res {
        Err(err) => {
            snap.consecutive_poll_errors = snap.consecutive_poll_errors.saturating_add(1);
            let next_state = match &err {
                StorageError::Offline(_) => SyncState::Offline,
                other => SyncState::Error(other.to_string()),
            };
            if snap.sync_state != next_state {
                snap.sync_state = next_state.clone();
                let (evt, w) = mounted
                    .broker
                    .publish_locked(None, next_state, None, None, ts);
                emitted.push(evt);
                wakers.extend(w);
            }
            ReconcileStatus::Error {
                consecutive_errors: snap.consecutive_poll_errors,
            }
        }
        Ok(scanned) => {
            snap.consecutive_poll_errors = 0;
            if snap.sync_state != SyncState::Synced {
                snap.sync_state = SyncState::Synced;
                let (evt, w) =
                    mounted
                        .broker
                        .publish_locked(None, SyncState::Synced, None, None, ts);
                emitted.push(evt);
                wakers.extend(w);
            }

            reconcile_changed_blobs(mounted, snap, &scanned.blobs, ts, emitted, wakers);
            reconcile_non_opaque_conflicts(
                mounted,
                snap,
                scanned.non_opaque_conflicts,
                &scanned.blobs,
                ts,
                emitted,
                wakers,
            );
            reconcile_removed_blobs(mounted, snap, &scanned.blobs, ts, emitted, wakers);
            snap.blobs = scanned.blobs;
            ReconcileStatus::Ok
        }
    }
}

fn reconcile_changed_blobs(
    mounted: &MountedWorkspace,
    snap: &mut WorkspaceSnapshot,
    scanned_blobs: &BTreeMap<BlobId, TrackedBlob>,
    ts: u64,
    emitted: &mut Vec<SyncEvent>,
    wakers: &mut Vec<Waker>,
) {
    for (blob_id, current) in scanned_blobs {
        let changed = snap.blobs.get(blob_id).is_none_or(|prev| {
            prev.metadata.version != current.metadata.version
                || prev.metadata.size_bytes != current.metadata.size_bytes
        });
        if !changed {
            continue;
        }

        if let Some(ref orig_id) = current.is_conflict_copy {
            snap.active_conflicts
                .entry(orig_id.clone())
                .or_default()
                .insert(blob_id.clone());

            let orig_version = scanned_blobs
                .get(orig_id)
                .map(|o| o.metadata.version.clone());
            let detail =
                ConflictDetail::new(Some(current.metadata.version.clone()), orig_version.clone())
                    .with_conflicting_blob_id(blob_id.clone());
            let (evt, w) = mounted.broker.publish_locked(
                Some(orig_id.clone()),
                SyncState::Conflict,
                orig_version,
                Some(detail),
                ts,
            );
            emitted.push(evt);
            wakers.extend(w);
        } else {
            let (evt, w) = mounted.broker.publish_locked(
                Some(blob_id.clone()),
                SyncState::Synced,
                Some(current.metadata.version.clone()),
                None,
                ts,
            );
            emitted.push(evt);
            wakers.extend(w);
        }
    }
}

fn reconcile_non_opaque_conflicts(
    mounted: &MountedWorkspace,
    snap: &mut WorkspaceSnapshot,
    scanned_conflicts: BTreeMap<BlobId, BTreeSet<String>>,
    scanned_blobs: &BTreeMap<BlobId, TrackedBlob>,
    ts: u64,
    emitted: &mut Vec<SyncEvent>,
    wakers: &mut Vec<Waker>,
) {
    for (orig_id, names) in &scanned_conflicts {
        let prev_names = snap.non_opaque_conflicts.get(orig_id);
        let has_new = names
            .iter()
            .any(|name| prev_names.is_none_or(|prev| !prev.contains(name)));
        if has_new {
            let orig_version = scanned_blobs
                .get(orig_id)
                .map(|o| o.metadata.version.clone());
            let detail = ConflictDetail::new(None, orig_version.clone());
            let (evt, w) = mounted.broker.publish_locked(
                Some(orig_id.clone()),
                SyncState::Conflict,
                orig_version,
                Some(detail),
                ts,
            );
            emitted.push(evt);
            wakers.extend(w);
        }
    }

    let cleared_targets: Vec<BlobId> = snap
        .non_opaque_conflicts
        .keys()
        .filter(|orig_id| !scanned_conflicts.contains_key(*orig_id))
        .cloned()
        .collect();
    snap.non_opaque_conflicts = scanned_conflicts;

    for orig_id in cleared_targets {
        if !snap.has_any_conflict_for(&orig_id)
            && let Some(orig) = scanned_blobs.get(&orig_id)
        {
            let (evt, w) = mounted.broker.publish_locked(
                Some(orig_id),
                SyncState::Synced,
                Some(orig.metadata.version.clone()),
                None,
                ts,
            );
            emitted.push(evt);
            wakers.extend(w);
        }
    }
}

fn reconcile_removed_blobs(
    mounted: &MountedWorkspace,
    snap: &mut WorkspaceSnapshot,
    scanned_blobs: &BTreeMap<BlobId, TrackedBlob>,
    ts: u64,
    emitted: &mut Vec<SyncEvent>,
    wakers: &mut Vec<Waker>,
) {
    let removed: Vec<(BlobId, Option<BlobId>)> = snap
        .blobs
        .iter()
        .filter(|(id, _)| !scanned_blobs.contains_key(*id))
        .map(|(id, entry)| (id.clone(), entry.is_conflict_copy.clone()))
        .collect();

    for (removed_id, conflict_target) in removed {
        let (evt, w) = mounted.broker.publish_locked(
            Some(removed_id.clone()),
            SyncState::Synced,
            None,
            None,
            ts,
        );
        emitted.push(evt);
        wakers.extend(w);

        if let Some(orig_id) = conflict_target {
            if let Some(set) = snap.active_conflicts.get_mut(&orig_id) {
                set.remove(&removed_id);
                if set.is_empty() {
                    snap.active_conflicts.remove(&orig_id);
                }
            }
            if !snap.has_any_conflict_for(&orig_id)
                && let Some(orig) = scanned_blobs.get(&orig_id)
            {
                let (evt2, w2) = mounted.broker.publish_locked(
                    Some(orig_id),
                    SyncState::Synced,
                    Some(orig.metadata.version.clone()),
                    None,
                    ts,
                );
                emitted.push(evt2);
                wakers.extend(w2);
            }
        }
    }
}

fn record_local_put(mounted: &MountedWorkspace, meta: &BlobMetadata) {
    let ts = now_epoch_ms();
    let is_conflict_copy =
        parse_nextcloud_conflict_filename(meta.id.as_str()).map(|(orig_id, _)| orig_id);
    let wakers = {
        let mut snap = mounted
            .snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prev = snap.blobs.get(&meta.id).map(|m| m.metadata.version.clone());
        if let Some(ref orig_id) = is_conflict_copy {
            snap.active_conflicts
                .entry(orig_id.clone())
                .or_default()
                .insert(meta.id.clone());
        }
        snap.blobs.insert(
            meta.id.clone(),
            TrackedBlob {
                metadata: meta.clone(),
                is_conflict_copy,
            },
        );
        snap.sync_state = SyncState::Synced;
        snap.mutation_epoch = snap.mutation_epoch.wrapping_add(1);
        snap.consecutive_poll_errors = 0;

        let (_, mut w1) = mounted.broker.publish_locked(
            Some(meta.id.clone()),
            SyncState::Syncing,
            prev,
            None,
            ts,
        );
        let (_, w2) = mounted.broker.publish_locked(
            Some(meta.id.clone()),
            SyncState::Synced,
            Some(meta.version.clone()),
            None,
            now_epoch_ms(),
        );
        w1.extend(w2);
        w1
    };
    wake_all(wakers);
}

fn record_local_delete(
    mounted: &MountedWorkspace,
    blob_id: &BlobId,
    previous_version: Option<VersionToken>,
) {
    let ts = now_epoch_ms();
    let wakers = {
        let mut snap = mounted
            .snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let removed_entry = snap.blobs.remove(blob_id);
        let cleared_orig = removed_entry
            .as_ref()
            .and_then(|e| e.is_conflict_copy.clone())
            .and_then(|orig_id| {
                if let Some(set) = snap.active_conflicts.get_mut(&orig_id) {
                    set.remove(blob_id);
                    if set.is_empty() {
                        snap.active_conflicts.remove(&orig_id);
                    }
                }
                if snap.has_any_conflict_for(&orig_id) {
                    None
                } else {
                    snap.blobs
                        .get(&orig_id)
                        .map(|orig| (orig_id, orig.metadata.version.clone()))
                }
            });

        snap.sync_state = SyncState::Synced;
        snap.mutation_epoch = snap.mutation_epoch.wrapping_add(1);
        snap.consecutive_poll_errors = 0;

        let (_, mut w1) = mounted.broker.publish_locked(
            Some(blob_id.clone()),
            SyncState::Syncing,
            previous_version,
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
        w1.extend(w2);
        if let Some((orig_id, orig_ver)) = cleared_orig {
            let (_, w3) = mounted.broker.publish_locked(
                Some(orig_id),
                SyncState::Synced,
                Some(orig_ver),
                None,
                now_epoch_ms(),
            );
            w1.extend(w3);
        }
        w1
    };
    wake_all(wakers);
}

fn publish_conflict_event(
    mounted: &MountedWorkspace,
    blob_id: &BlobId,
    expected: Option<VersionToken>,
    actual: Option<VersionToken>,
) {
    let detail = ConflictDetail::new(expected, actual.clone());
    let (_, wakers) = mounted.broker.publish_locked(
        Some(blob_id.clone()),
        SyncState::Conflict,
        actual,
        Some(detail),
        now_epoch_ms(),
    );
    wake_all(wakers);
}

// ============================================================================
// Hardened PROPFIND XML Parser (quick-xml 0.42)
// ============================================================================

#[derive(Debug, Default)]
struct DavResponseEntry {
    href: String,
    etag: Option<String>,
    content_length: Option<u64>,
    last_modified: Option<String>,
    is_collection: bool,
}

#[derive(Debug, Default)]
struct PropstatBuilder {
    status: String,
    etag: Option<String>,
    content_length: Option<u64>,
    last_modified: Option<String>,
    is_collection: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextFieldTarget {
    Href,
    Status,
    GetEtag,
    GetContentLength,
    GetLastModified,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum DavParseScope {
    #[default]
    Root,
    Response,
    Propstat,
    Prop,
    ResourceType,
}

#[derive(Debug, Default)]
struct PropfindParseState {
    entries: Vec<DavResponseEntry>,
    scope: DavParseScope,
    current_response: DavResponseEntry,
    current_propstat: PropstatBuilder,
    active_text_field: Option<TextFieldTarget>,
    text_buf: String,
    depth: usize,
    root_count: usize,
}

async fn read_bounded_body(mut resp: Response, max_bytes: usize) -> Result<Vec<u8>, StorageError> {
    if let Some(len) = parse_content_length(resp.headers())
        && len > u64::try_from(max_bytes).unwrap_or(u64::MAX)
    {
        return Err(StorageError::BackendUnavailable(format!(
            "Nextcloud PROPFIND response exceeded maximum allowed size of {max_bytes} byte(s)"
        )));
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        StorageError::StreamError(format!(
            "failed reading Nextcloud PROPFIND XML body: {}",
            sanitize_reqwest_error(&err)
        ))
    })? {
        let remaining = max_bytes.saturating_sub(body.len());
        if chunk.len() > remaining {
            return Err(StorageError::BackendUnavailable(format!(
                "Nextcloud PROPFIND response exceeded maximum allowed size of {max_bytes} byte(s)"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn parse_propfind_multistatus(raw_bytes: &[u8]) -> Result<Vec<DavResponseEntry>, StorageError> {
    let xml = raw_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(raw_bytes);
    if xml.is_empty() {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML response is empty".to_owned(),
        ));
    }
    if std::str::from_utf8(xml).is_err() {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML response is not valid UTF-8".to_owned(),
        ));
    }
    if contains_ascii_case_insensitive(xml, b"<!doctype")
        || contains_ascii_case_insensitive(xml, b"<!entity")
    {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML response contains forbidden DTD/ENTITY declaration".to_owned(),
        ));
    }

    let mut reader = NsReader::from_reader(xml);
    {
        let cfg = reader.config_mut();
        cfg.check_end_names = true;
        cfg.check_comments = true;
    }

    let mut buf = Vec::new();
    let mut event_count: usize = 0;
    let mut state = PropfindParseState::default();

    loop {
        buf.clear();
        event_count = event_count.saturating_add(1);
        if event_count > MAX_PROPFIND_XML_EVENTS {
            return Err(StorageError::BackendUnavailable(format!(
                "Nextcloud PROPFIND XML response exceeded event limit ({MAX_PROPFIND_XML_EVENTS})"
            )));
        }

        let (ns, event) = reader.read_resolved_event_into(&mut buf).map_err(|err| {
            StorageError::BackendUnavailable(format!(
                "malformed Nextcloud PROPFIND XML response: {err}"
            ))
        })?;

        if matches!(event, Event::Eof) {
            break;
        }
        process_propfind_event(&mut state, &ns, event)?;
    }

    if state.depth != 0 || state.root_count != 1 {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML response is truncated or missing root multistatus element"
                .to_owned(),
        ));
    }

    Ok(state.entries)
}

fn process_propfind_event(
    state: &mut PropfindParseState,
    ns: &ResolveResult<'_>,
    event: Event<'_>,
) -> Result<(), StorageError> {
    let is_dav = matches!(ns, ResolveResult::Bound(Namespace(DAV_NAMESPACE)));
    match event {
        Event::Start(e) => {
            validate_xml_attributes(&e)?;
            let local = e.local_name();
            if state.depth == 0 {
                validate_multistatus_root(state.root_count, is_dav, local.as_ref())?;
                state.root_count = 1;
            }
            state.depth = state.depth.saturating_add(1);
            if state.depth > MAX_PROPFIND_XML_DEPTH {
                return Err(StorageError::BackendUnavailable(format!(
                    "Nextcloud PROPFIND XML response exceeded nesting depth ({MAX_PROPFIND_XML_DEPTH})"
                )));
            }
            handle_dav_start(state, is_dav, local.as_ref());
        }
        Event::Empty(e) => {
            validate_xml_attributes(&e)?;
            let local = e.local_name();
            if state.depth == 0 {
                validate_multistatus_root(state.root_count, is_dav, local.as_ref())?;
                state.root_count = 1;
            }
            if state.depth.saturating_add(1) > MAX_PROPFIND_XML_DEPTH {
                return Err(StorageError::BackendUnavailable(format!(
                    "Nextcloud PROPFIND XML response exceeded nesting depth ({MAX_PROPFIND_XML_DEPTH})"
                )));
            }
            handle_dav_empty(state, is_dav, local.as_ref());
        }
        Event::End(e) => {
            let Some(next_depth) = state.depth.checked_sub(1) else {
                return Err(StorageError::BackendUnavailable(
                    "Nextcloud PROPFIND XML response has unexpected closing tag".to_owned(),
                ));
            };
            handle_dav_end(state, is_dav, e.local_name().as_ref())?;
            state.depth = next_depth;
        }
        Event::Text(t) => {
            let raw_text: &str = t.as_ref();
            if state.depth == 0 && raw_text.bytes().any(|b| !b.is_ascii_whitespace()) {
                return Err(StorageError::BackendUnavailable(
                    "Nextcloud PROPFIND XML contains unexpected text outside root".to_owned(),
                ));
            }
            if raw_text.contains('<') {
                return Err(StorageError::BackendUnavailable(
                    "Nextcloud PROPFIND XML contains malformed text node".to_owned(),
                ));
            }
            append_xml_text(state, raw_text);
        }
        Event::CData(c) => {
            if state.depth == 0 {
                return Err(StorageError::BackendUnavailable(
                    "Nextcloud PROPFIND XML contains CDATA outside root".to_owned(),
                ));
            }
            append_xml_text(state, c.as_ref());
        }
        Event::GeneralRef(entity) => {
            if state.depth == 0 {
                return Err(StorageError::BackendUnavailable(
                    "Nextcloud PROPFIND XML contains entity outside root".to_owned(),
                ));
            }
            let decoded = decode_safe_xml_entity(entity.as_ref())?;
            if state.active_text_field.is_some() {
                state.text_buf.push(decoded);
            }
        }
        Event::DocType(_) => {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud PROPFIND XML contains forbidden DOCTYPE declaration".to_owned(),
            ));
        }
        Event::Decl(_) => {
            if state.depth != 0 || state.root_count != 0 {
                return Err(StorageError::BackendUnavailable(
                    "Nextcloud PROPFIND XML contains misplaced XML declaration".to_owned(),
                ));
            }
        }
        Event::Comment(_) | Event::PI(_) | Event::Eof => {}
    }
    Ok(())
}

fn append_xml_text(state: &mut PropfindParseState, text: &str) {
    if state.active_text_field.is_some() {
        state.text_buf.push_str(text);
    }
}

fn validate_multistatus_root(
    root_count: usize,
    is_dav: bool,
    local_name: &str,
) -> Result<(), StorageError> {
    if root_count >= 1 {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML contains multiple root elements".to_owned(),
        ));
    }
    if !is_dav || local_name != "multistatus" {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML root element is not DAV:multistatus".to_owned(),
        ));
    }
    Ok(())
}

fn validate_xml_attributes(elem: &BytesStart<'_>) -> Result<(), StorageError> {
    if elem.name().as_ref().is_empty() {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML contains empty element name".to_owned(),
        ));
    }
    for attr in elem.attributes() {
        attr.map_err(|err| {
            StorageError::BackendUnavailable(format!(
                "Nextcloud PROPFIND XML contains malformed attribute: {err}"
            ))
        })?;
    }
    Ok(())
}

fn decode_safe_xml_entity(entity_name: &str) -> Result<char, StorageError> {
    match entity_name {
        "amp" => Ok('&'),
        "lt" => Ok('<'),
        "gt" => Ok('>'),
        "quot" => Ok('"'),
        "apos" => Ok('\''),
        other => {
            if let Some(hex_digits) = other.strip_prefix("#x") {
                decode_numeric_char_ref(hex_digits, 16)
            } else if let Some(dec_digits) = other.strip_prefix('#') {
                decode_numeric_char_ref(dec_digits, 10)
            } else {
                Err(StorageError::BackendUnavailable(
                    "Nextcloud PROPFIND XML contains forbidden custom entity reference".to_owned(),
                ))
            }
        }
    }
}

fn decode_numeric_char_ref(digits: &str, radix: u32) -> Result<char, StorageError> {
    let valid_digits = match radix {
        10 => digits.bytes().all(|b| b.is_ascii_digit()),
        16 => digits.bytes().all(|b| b.is_ascii_hexdigit()),
        _ => false,
    };
    if digits.is_empty() || digits.len() > 7 || !valid_digits {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML contains invalid numeric character reference".to_owned(),
        ));
    }
    let codepoint = u32::from_str_radix(digits, radix).map_err(|_| {
        StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML contains unparseable numeric character reference".to_owned(),
        )
    })?;
    let ch = char::from_u32(codepoint).ok_or_else(|| {
        StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML contains out-of-range Unicode character reference".to_owned(),
        )
    })?;
    if !is_valid_xml_char(ch) {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud PROPFIND XML contains forbidden XML control character reference".to_owned(),
        ));
    }
    Ok(ch)
}

const fn is_valid_xml_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x0010_FFFF
    )
}

fn handle_dav_start(state: &mut PropfindParseState, is_dav: bool, local: &str) {
    if !is_dav {
        return;
    }
    match (state.depth, state.scope, local) {
        (2, DavParseScope::Root, "response") => {
            state.scope = DavParseScope::Response;
            state.current_response = DavResponseEntry::default();
        }
        (3, DavParseScope::Response, "href") => {
            state.active_text_field = Some(TextFieldTarget::Href);
            state.text_buf.clear();
        }
        (3, DavParseScope::Response, "propstat") => {
            state.scope = DavParseScope::Propstat;
            state.current_propstat = PropstatBuilder::default();
        }
        (4, DavParseScope::Propstat, "status") => {
            state.active_text_field = Some(TextFieldTarget::Status);
            state.text_buf.clear();
        }
        (4, DavParseScope::Propstat, "prop") => {
            state.scope = DavParseScope::Prop;
        }
        (5, DavParseScope::Prop, "getetag") => {
            state.active_text_field = Some(TextFieldTarget::GetEtag);
            state.text_buf.clear();
        }
        (5, DavParseScope::Prop, "getcontentlength") => {
            state.active_text_field = Some(TextFieldTarget::GetContentLength);
            state.text_buf.clear();
        }
        (5, DavParseScope::Prop, "getlastmodified") => {
            state.active_text_field = Some(TextFieldTarget::GetLastModified);
            state.text_buf.clear();
        }
        (5, DavParseScope::Prop, "resourcetype") => {
            state.scope = DavParseScope::ResourceType;
        }
        (6, DavParseScope::ResourceType, "collection") => {
            state.current_propstat.is_collection = true;
        }
        _ => {}
    }
}

fn handle_dav_empty(state: &mut PropfindParseState, is_dav: bool, local: &str) {
    if is_dav
        && state.depth == 5
        && state.scope == DavParseScope::ResourceType
        && local == "collection"
    {
        state.current_propstat.is_collection = true;
    }
}

fn handle_dav_end(
    state: &mut PropfindParseState,
    is_dav: bool,
    local: &str,
) -> Result<(), StorageError> {
    if !is_dav {
        return Ok(());
    }
    match (state.depth, state.scope, local) {
        (2, DavParseScope::Response, "response") => {
            state.scope = DavParseScope::Root;
            let completed = std::mem::take(&mut state.current_response);
            state.entries.push(completed);
        }
        (3, DavParseScope::Response, "href")
            if state.active_text_field == Some(TextFieldTarget::Href) =>
        {
            state.active_text_field = None;
            state
                .text_buf
                .trim()
                .clone_into(&mut state.current_response.href);
            state.text_buf.clear();
        }
        (3, DavParseScope::Propstat, "propstat") => {
            state.scope = DavParseScope::Response;
            let propstat = std::mem::take(&mut state.current_propstat);
            if propstat_is_ok(&propstat.status) {
                if propstat.etag.is_some() {
                    state.current_response.etag = propstat.etag;
                }
                if propstat.content_length.is_some() {
                    state.current_response.content_length = propstat.content_length;
                }
                if propstat.last_modified.is_some() {
                    state.current_response.last_modified = propstat.last_modified;
                }
                if propstat.is_collection {
                    state.current_response.is_collection = true;
                }
            }
        }
        (4, DavParseScope::Propstat, "status")
            if state.active_text_field == Some(TextFieldTarget::Status) =>
        {
            state.active_text_field = None;
            state.current_propstat.status = std::mem::take(&mut state.text_buf);
        }
        (4, DavParseScope::Prop, "prop") => {
            state.scope = DavParseScope::Propstat;
        }
        (5, DavParseScope::Prop, "getetag")
            if state.active_text_field == Some(TextFieldTarget::GetEtag) =>
        {
            state.active_text_field = None;
            let raw = std::mem::take(&mut state.text_buf);
            if !raw.is_empty() {
                state.current_propstat.etag = Some(raw);
            }
        }
        (5, DavParseScope::Prop, "getcontentlength")
            if state.active_text_field == Some(TextFieldTarget::GetContentLength) =>
        {
            state.active_text_field = None;
            let raw = std::mem::take(&mut state.text_buf);
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let len = trimmed.parse::<u64>().map_err(|_| {
                    StorageError::BackendUnavailable(
                        "Nextcloud PROPFIND getcontentlength is not a valid non-negative integer"
                            .to_owned(),
                    )
                })?;
                state.current_propstat.content_length = Some(len);
            }
        }
        (5, DavParseScope::Prop, "getlastmodified")
            if state.active_text_field == Some(TextFieldTarget::GetLastModified) =>
        {
            state.active_text_field = None;
            let raw = std::mem::take(&mut state.text_buf);
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                state.current_propstat.last_modified = Some(trimmed.to_owned());
            }
        }
        (5, DavParseScope::ResourceType, "resourcetype") => {
            state.scope = DavParseScope::Prop;
        }
        _ => {}
    }
    Ok(())
}

fn propstat_is_ok(status_line: &str) -> bool {
    let mut parts = status_line.split_whitespace();
    let Some(proto) = parts.next() else {
        return false;
    };
    if !proto.strip_prefix("HTTP/").is_some_and(|ver| {
        !ver.is_empty()
            && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && !ver.starts_with('.')
            && !ver.ends_with('.')
            && ver.bytes().filter(|&b| b == b'.').count() <= 1
    }) {
        return false;
    }
    let Some(code_str) = parts.next() else {
        return false;
    };
    code_str == "200"
}

fn classify_workspace_propfind_entries(
    workspace_id: &WorkspaceId,
    base_url: &Url,
    expected_ws_path: &str,
    entries: Vec<DavResponseEntry>,
) -> Result<ScannedRemoteWorkspace, StorageError> {
    let mut blobs: BTreeMap<BlobId, TrackedBlob> = BTreeMap::new();
    let mut non_opaque_conflicts: BTreeMap<BlobId, BTreeSet<String>> = BTreeMap::new();
    let mut saw_workspace_root = false;
    let prefix = format!("{expected_ws_path}/");

    for entry in entries {
        if entry.href.is_empty() {
            continue;
        }
        let Ok(decoded_path) = resolve_entry_decoded_path(base_url, &entry.href) else {
            continue;
        };

        if decoded_path == expected_ws_path {
            if !entry.is_collection {
                return Err(StorageError::BackendUnavailable(format!(
                    "Nextcloud workspace path `{workspace_id}` exists as a non-collection resource"
                )));
            }
            saw_workspace_root = true;
            continue;
        }
        if entry.is_collection {
            continue;
        }

        let Some(child_name) = decoded_path.strip_prefix(&prefix) else {
            continue;
        };
        if child_name.is_empty() || child_name.contains('/') {
            continue;
        }

        let Ok(blob_id) = BlobId::new(child_name) else {
            record_non_opaque_conflict_if_applicable(
                workspace_id,
                child_name,
                &mut non_opaque_conflicts,
            );
            continue;
        };

        let raw_etag = entry.etag.as_deref().ok_or_else(|| {
            StorageError::InvalidVersionToken(format!(
                "Nextcloud PROPFIND entry `{workspace_id}/{blob_id}` omitted getetag"
            ))
        })?;
        let version = normalize_etag(raw_etag)?;
        let size_bytes = entry.content_length.unwrap_or(0);
        let updated_at_ms = entry
            .last_modified
            .as_deref()
            .and_then(parse_http_timestamp_ms)
            .unwrap_or_else(now_epoch_ms);

        let is_conflict_copy =
            parse_nextcloud_conflict_filename(child_name).map(|(orig_id, _)| orig_id);

        blobs.insert(
            blob_id.clone(),
            TrackedBlob {
                metadata: BlobMetadata {
                    workspace_id: workspace_id.clone(),
                    id: blob_id,
                    size_bytes,
                    version,
                    updated_at_ms,
                    hydration: BlobHydrationState::Hydrated,
                },
                is_conflict_copy,
            },
        );
    }

    if !saw_workspace_root {
        return Err(StorageError::BackendUnavailable(format!(
            "Nextcloud PROPFIND response for workspace `{workspace_id}` omitted the workspace collection entry"
        )));
    }

    Ok(ScannedRemoteWorkspace {
        blobs,
        non_opaque_conflicts,
    })
}

fn record_non_opaque_conflict_if_applicable(
    workspace_id: &WorkspaceId,
    file_name: &str,
    non_opaque_conflicts: &mut BTreeMap<BlobId, BTreeSet<String>>,
) {
    let lower = file_name.to_ascii_lowercase();
    let is_conflict_like =
        file_name.contains(NEXTCLOUD_CONFLICT_MARKER) || lower.contains(LEGACY_CONFLICT_MARKER);
    if !is_conflict_like {
        return;
    }

    tracing::warn!(
        workspace_id = %workspace_id,
        "Nextcloud conflict filename is not a valid opaque BlobId; surfacing conflict on target blob"
    );

    let orig_prefix = file_name
        .find(NEXTCLOUD_CONFLICT_MARKER)
        .map(|idx| &file_name[..idx])
        .or_else(|| {
            lower
                .find(LEGACY_CONFLICT_MARKER)
                .map(|idx| file_name[..idx].trim_end_matches([' ', '(', '_']))
        });

    if let Some(orig_raw) = orig_prefix
        && let Ok(orig_id) = BlobId::new(orig_raw)
    {
        non_opaque_conflicts
            .entry(orig_id)
            .or_default()
            .insert(file_name.to_owned());
    }
}

fn resolve_entry_decoded_path(base_url: &Url, href: &str) -> Result<String, StorageError> {
    let raw_path = if href.starts_with('/') {
        if href.starts_with("//") {
            return Err(StorageError::BackendUnavailable(
                "PROPFIND href must not use protocol-relative URL".to_owned(),
            ));
        }
        href.split(['?', '#']).next().unwrap_or(href).to_owned()
    } else if href.contains("://") {
        let parsed = Url::parse(href).map_err(|_| {
            StorageError::BackendUnavailable("malformed absolute URL in PROPFIND href".to_owned())
        })?;
        if !is_same_origin(base_url, &parsed) {
            return Err(StorageError::BackendUnavailable(
                "PROPFIND href points to a different origin".to_owned(),
            ));
        }
        parsed.path().to_owned()
    } else {
        return Err(StorageError::BackendUnavailable(
            "PROPFIND href must be an absolute path or same-origin URL".to_owned(),
        ));
    };

    // Strip literal trailing slashes BEFORE decoding segments so a percent-encoded `%2F`
    // inside a segment cannot collapse into a trailing slash or traverse path boundaries.
    let trimmed = raw_path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let Some(rest) = trimmed.strip_prefix('/') else {
        return Err(StorageError::BackendUnavailable(
            "PROPFIND href path must start with '/'".to_owned(),
        ));
    };
    let mut decoded = String::with_capacity(trimmed.len());
    for seg in rest.split('/') {
        let decoded_seg = percent_decode_path(seg)?;
        if decoded_seg.contains('/') {
            return Err(StorageError::BackendUnavailable(
                "PROPFIND href segment contains forbidden percent-encoded path separator"
                    .to_owned(),
            ));
        }
        decoded.push('/');
        decoded.push_str(&decoded_seg);
    }
    Ok(decoded)
}

// ============================================================================
// Validation, Encoding, ETag & HTTP Helper Utilities
// ============================================================================

fn validate_base_url(raw: &str, allow_insecure_http: bool) -> Result<Url, StorageError> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud WebDAV base_url is empty or contains forbidden control or whitespace characters"
                .to_owned(),
        ));
    }

    let Some((scheme_raw, after_scheme)) = raw.split_once("://") else {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud WebDAV base_url must use explicit https:// (or loopback http:// when explicitly allowed)"
                .to_owned(),
        ));
    };
    if !(scheme_raw.eq_ignore_ascii_case("https") || scheme_raw.eq_ignore_ascii_case("http"))
        || after_scheme.is_empty()
        || after_scheme.starts_with('/')
    {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud WebDAV base_url must use explicit https:// or http:// followed directly by a host"
                .to_owned(),
        ));
    }

    if raw_url_has_authority_at(raw) {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud WebDAV base_url must not contain embedded userinfo credentials".to_owned(),
        ));
    }

    if raw.contains('\\') || raw_url_has_dot_segments(raw) {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud WebDAV base_url path must not contain traversal segments or backslashes"
                .to_owned(),
        ));
    }

    let parsed = Url::parse(raw).map_err(|_| {
        StorageError::BackendUnavailable("Nextcloud WebDAV base_url is not a valid URL".to_owned())
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud WebDAV base_url must not contain embedded userinfo credentials".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud WebDAV base_url must not contain query parameters or fragments".to_owned(),
        ));
    }

    match parsed.scheme() {
        "https" => {
            if parsed.host().is_none() {
                return Err(StorageError::BackendUnavailable(
                    "Nextcloud WebDAV base_url must include a host".to_owned(),
                ));
            }
        }
        "http" => {
            if !allow_insecure_http {
                return Err(StorageError::BackendUnavailable(
                    "Nextcloud WebDAV requires HTTPS; set allow_insecure_http only for local loopback dev/test"
                        .to_owned(),
                ));
            }
            if !is_loopback_host(&parsed) {
                return Err(StorageError::BackendUnavailable(
                    "Nextcloud WebDAV insecure http:// is permitted only for loopback hosts (127.0.0.1, ::1, localhost)"
                        .to_owned(),
                ));
            }
        }
        _ => {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV base_url must use https:// (or loopback http:// when explicitly allowed)"
                    .to_owned(),
            ));
        }
    }

    Ok(parsed)
}

fn raw_url_has_authority_at(raw: &str) -> bool {
    let Some((_, after_scheme)) = raw.split_once("://") else {
        return false;
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    authority.contains('@')
}

fn raw_url_has_dot_segments(raw: &str) -> bool {
    let Some((_, after_scheme)) = raw.split_once("://") else {
        return false;
    };
    let without_query = after_scheme
        .split(['?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let Some((_, path)) = without_query.split_once('/') else {
        return false;
    };
    path.split('/').any(|seg| {
        seg == "."
            || seg == ".."
            || percent_decode_path(seg).is_ok_and(|dec| dec == "." || dec == "..")
    })
}

fn is_loopback_host(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn format_origin(url: &Url) -> Result<String, StorageError> {
    let host = url.host_str().ok_or_else(|| {
        StorageError::BackendUnavailable("Nextcloud WebDAV base_url missing host".to_owned())
    })?;
    let scheme = url.scheme();
    Ok(match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

fn normalize_base_path(url: &Url) -> Result<(String, String), StorageError> {
    let trimmed = url.path().trim_matches('/');
    if trimmed.is_empty() {
        return Ok((String::new(), String::new()));
    }
    let mut decoded_path = String::new();
    let mut encoded_path = String::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV base_url path contains forbidden traversal or empty segment"
                    .to_owned(),
            ));
        }
        let decoded = percent_decode_path(segment)?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.bytes().any(|b| b.is_ascii_control())
        {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV base_url path contains forbidden decoded segment".to_owned(),
            ));
        }
        decoded_path.push('/');
        decoded_path.push_str(&decoded);
        encoded_path.push('/');
        encoded_path.push_str(&percent_encode_segment(&decoded));
    }
    Ok((decoded_path, encoded_path))
}

fn validate_and_encode_username(username: &str) -> Result<String, StorageError> {
    if username.is_empty()
        || username.trim().is_empty()
        || username == "."
        || username == ".."
        || username.contains(':')
        || username.contains('/')
        || username.contains('\\')
        || username.contains('?')
        || username.contains('#')
        || username.bytes().any(|b| b.is_ascii_control())
    {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud WebDAV username is empty or contains forbidden characters".to_owned(),
        ));
    }
    Ok(percent_encode_segment(username))
}

fn validate_and_encode_root_path(root_path: &str) -> Result<Vec<RootSegment>, StorageError> {
    if root_path.bytes().any(|b| b.is_ascii_control()) || root_path.contains('\\') {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud WebDAV root_path contains forbidden control characters or backslashes"
                .to_owned(),
        ));
    }
    let trimmed = root_path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('?') || seg.contains('#') {
            return Err(StorageError::BackendUnavailable(
                "Nextcloud WebDAV root_path contains forbidden traversal or empty segment"
                    .to_owned(),
            ));
        }
        segments.push(RootSegment {
            raw: seg.to_owned(),
            encoded: percent_encode_segment(seg),
        });
    }
    Ok(segments)
}

/// Percent-encodes a single URI path segment using the RFC 3986 unreserved character set
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
fn percent_encode_segment(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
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

fn percent_decode_path(raw: &str) -> Result<String, StorageError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(StorageError::BackendUnavailable(
                    "malformed percent-encoding in Nextcloud WebDAV path".to_owned(),
                ));
            }
            let hi = decode_hex_nibble(bytes[idx + 1])?;
            let lo = decode_hex_nibble(bytes[idx + 2])?;
            let decoded_byte = (hi << 4) | lo;
            if decoded_byte == 0 {
                return Err(StorageError::BackendUnavailable(
                    "NUL byte forbidden in Nextcloud WebDAV path".to_owned(),
                ));
            }
            out.push(decoded_byte);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        StorageError::BackendUnavailable(
            "Nextcloud WebDAV percent-decoded path is not valid UTF-8".to_owned(),
        )
    })
}

fn decode_hex_nibble(byte: u8) -> Result<u8, StorageError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(StorageError::BackendUnavailable(
            "invalid hex escape in Nextcloud WebDAV path".to_owned(),
        )),
    }
}

/// Encodes `username:app_password` as RFC 4648 Basic Auth directly inside a pre-allocated
/// `Zeroizing<String>` and marks the resulting `HeaderValue` as sensitive.
fn build_basic_auth_header(
    username: &str,
    app_password: &SecretString,
) -> Result<HeaderValue, StorageError> {
    let password = app_password.expose_secret();
    let mut raw_creds = Zeroizing::new(String::with_capacity(
        username
            .len()
            .saturating_add(1)
            .saturating_add(password.len()),
    ));
    raw_creds.push_str(username);
    raw_creds.push(':');
    raw_creds.push_str(password);
    let encoded = encode_base64_zeroizing(raw_creds.as_bytes(), "Basic ");
    let mut header = HeaderValue::from_str(&encoded).map_err(|_| {
        StorageError::BackendUnavailable(
            "failed to encode Nextcloud Basic Authorization header".to_owned(),
        )
    })?;
    header.set_sensitive(true);
    Ok(header)
}

fn build_bearer_header(token: &BearerToken) -> Result<HeaderValue, StorageError> {
    let raw = token.expose_secret();
    let mut formatted = Zeroizing::new(String::with_capacity(
        "Bearer ".len().saturating_add(raw.len()),
    ));
    formatted.push_str("Bearer ");
    formatted.push_str(raw);
    let mut header = HeaderValue::from_str(&formatted).map_err(|_| {
        StorageError::BackendUnavailable(
            "failed to encode Nextcloud Bearer Authorization header".to_owned(),
        )
    })?;
    header.set_sensitive(true);
    Ok(header)
}

/// Pure-Rust RFC 4648 standard Base64 encoder writing directly into a [`Zeroizing<String>`].
fn encode_base64_zeroizing(input: &[u8], prefix: &str) -> Zeroizing<String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let encoded_len = input.len().div_ceil(3).saturating_mul(4);
    let mut out = Zeroizing::new(String::with_capacity(prefix.len() + encoded_len));
    out.push_str(prefix);

    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 0x3F) as usize]));
        out.push(char::from(TABLE[(n & 0x3F) as usize]));
    }

    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(char::from(TABLE[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3F) as usize]));
            out.push(char::from(TABLE[((n >> 6) & 0x3F) as usize]));
            out.push('=');
        }
        _ => {}
    }

    out
}

/// Normalizes a raw HTTP or `PROPFIND` `ETag` into a validated [`VersionToken`].
///
/// Rejects CR, LF, NUL, or any ASCII control byte BEFORE trimming ASCII spaces, strips
/// optional `W/` weak prefix (requiring RFC 9110 double quotes `"..."` after `W/`) and
/// matching outer quotes `"..."`, and rejects mismatched or embedded quotes/backslashes.
fn normalize_etag(raw: &str) -> Result<VersionToken, StorageError> {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(StorageError::InvalidVersionToken(
            "Nextcloud ETag contains forbidden ASCII control characters".to_owned(),
        ));
    }

    let trimmed = raw.trim_matches(' ');
    let (is_weak, without_weak) = match trimmed.strip_prefix("W/") {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };

    if is_weak
        && !(without_weak.len() >= 2
            && without_weak.starts_with('"')
            && without_weak.ends_with('"'))
    {
        return Err(StorageError::InvalidVersionToken(
            "Nextcloud weak ETag must enclose opaque tag in double quotes".to_owned(),
        ));
    }

    let stripped = if without_weak.starts_with('"') || without_weak.ends_with('"') {
        if without_weak.len() < 2 || !without_weak.starts_with('"') || !without_weak.ends_with('"')
        {
            return Err(StorageError::InvalidVersionToken(
                "Nextcloud ETag has mismatched quotes".to_owned(),
            ));
        }
        &without_weak[1..without_weak.len() - 1]
    } else {
        without_weak
    };

    if stripped.is_empty() || stripped.contains('"') || stripped.contains('\\') {
        return Err(StorageError::InvalidVersionToken(
            "Nextcloud ETag is empty or contains forbidden quote/escape characters".to_owned(),
        ));
    }

    VersionToken::new(stripped)
}

fn validate_etag_for_header(token: &VersionToken) -> Result<&str, StorageError> {
    let raw = token.as_str();
    if raw
        .bytes()
        .any(|b| b.is_ascii_control() || b == b'"' || b == b'\\')
    {
        return Err(StorageError::InvalidVersionToken(
            "optimistic concurrency version token contains forbidden HTTP ETag characters"
                .to_owned(),
        ));
    }
    Ok(raw)
}

fn format_etag_header(token: &VersionToken) -> Result<HeaderValue, StorageError> {
    let raw = validate_etag_for_header(token)?;
    HeaderValue::from_str(&format!("\"{raw}\"")).map_err(|_| {
        StorageError::InvalidVersionToken(
            "optimistic concurrency version token cannot be formatted as HTTP header".to_owned(),
        )
    })
}

/// Formats an RFC 4918 §10.4.2 destination tagged-list `If` header (`<destination_url> (["<etag>"])`)
/// so `MOVE /.file` binds its `ETag` precondition to `Destination` rather than the staging URI.
fn format_if_destination_etag_header(
    destination_url: &str,
    token: &VersionToken,
) -> Result<HeaderValue, StorageError> {
    let raw_etag = validate_etag_for_header(token)?;
    if destination_url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'<' || b == b'>')
    {
        return Err(StorageError::BackendUnavailable(
            "Nextcloud WebDAV Destination URL contains invalid RFC 4918 If-header bytes".to_owned(),
        ));
    }
    HeaderValue::from_str(&format!("<{destination_url}> ([\"{raw_etag}\"])")).map_err(|_| {
        StorageError::InvalidVersionToken(
            "optimistic concurrency destination precondition cannot be formatted as HTTP header"
                .to_owned(),
        )
    })
}

fn validate_write_condition(condition: &WriteCondition) -> Result<(), StorageError> {
    if let WriteCondition::IfMatch(token) = condition {
        let _ = format_etag_header(token)?;
    }
    Ok(())
}

fn extract_etag_from_headers(headers: &HeaderMap) -> Result<Option<VersionToken>, StorageError> {
    for val in [headers.get(ETAG), headers.get(HEADER_OC_ETAG)]
        .into_iter()
        .flatten()
    {
        if val.as_bytes().iter().any(u8::is_ascii_control) {
            return Err(StorageError::InvalidVersionToken(
                "Nextcloud HTTP ETag header contains forbidden control bytes".to_owned(),
            ));
        }
        let raw = val.to_str().map_err(|_| {
            StorageError::InvalidVersionToken(
                "Nextcloud HTTP ETag header is not valid ASCII".to_owned(),
            )
        })?;
        if raw.trim_matches(' ').is_empty() {
            continue;
        }
        return normalize_etag(raw).map(Some);
    }
    Ok(None)
}

fn append_put_condition_headers(
    headers: &mut Vec<(HeaderName, HeaderValue)>,
    condition: &WriteCondition,
) -> Result<(), StorageError> {
    match condition {
        WriteCondition::Any => Ok(()),
        WriteCondition::IfNotExists => {
            headers.push((IF_NONE_MATCH, HeaderValue::from_static("*")));
            Ok(())
        }
        WriteCondition::IfMatch(token) => {
            headers.push((IF_MATCH, format_etag_header(token)?));
            Ok(())
        }
    }
}

fn header_value_from_url(url: &str) -> Result<HeaderValue, StorageError> {
    HeaderValue::from_str(url).map_err(|_| {
        StorageError::BackendUnavailable(
            "Nextcloud WebDAV Destination URL contains invalid HTTP header bytes".to_owned(),
        )
    })
}

fn dav_method(bytes: &[u8]) -> Result<Method, StorageError> {
    Method::from_bytes(bytes).map_err(|_| {
        StorageError::BackendUnavailable("failed to construct WebDAV HTTP method".to_owned())
    })
}

fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

fn parse_http_timestamp_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        return u64::try_from(dt.timestamp_millis()).ok();
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return u64::try_from(dt.timestamp_millis()).ok();
    }
    None
}

fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str()
            .zip(b.host_str())
            .is_some_and(|(h1, h2)| h1.eq_ignore_ascii_case(h2))
        && a.port_or_known_default() == b.port_or_known_default()
}

const fn is_retryable_status(status: StatusCode, policy: RetryPolicy) -> bool {
    match policy {
        RetryPolicy::Idempotent => matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS
                | StatusCode::INTERNAL_SERVER_ERROR
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
        ),
        RetryPolicy::Mutating => matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
        ),
        RetryPolicy::NoRetry => false,
    }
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
            "Nextcloud WebDAV endpoint unreachable or timed out: {}",
            sanitize_reqwest_error(err)
        ))
    } else if err.is_body() || err.is_decode() {
        StorageError::StreamError(format!(
            "Nextcloud WebDAV body/stream error: {}",
            sanitize_reqwest_error(err)
        ))
    } else {
        StorageError::Io(format!(
            "Nextcloud WebDAV transport error: {}",
            sanitize_reqwest_error(err)
        ))
    }
}

fn map_unexpected_status(
    operation: &str,
    status: StatusCode,
    address: Option<&BlobAddress>,
) -> StorageError {
    let target = address.map_or_else(String::new, |addr| format!(" for `{addr}`"));
    match status {
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
            StorageError::Offline(format!(
                "Nextcloud WebDAV {operation}{target} failed with transient gateway status (HTTP {})",
                status.as_u16()
            ))
        }
        StatusCode::INSUFFICIENT_STORAGE => StorageError::BackendUnavailable(format!(
            "Nextcloud WebDAV {operation}{target} failed: insufficient storage quota (HTTP 507)"
        )),
        StatusCode::LOCKED => StorageError::BackendUnavailable(format!(
            "Nextcloud WebDAV {operation}{target} failed: resource locked (HTTP 423)"
        )),
        _ => StorageError::BackendUnavailable(format!(
            "Nextcloud WebDAV {operation}{target} failed with unexpected HTTP status {}",
            status.as_u16()
        )),
    }
}

fn is_ignorable_edge_char(c: char) -> bool {
    c.is_whitespace() || c.is_control() || matches!(c, '\u{200B}'..='\u{200D}' | '\u{FEFF}')
}

fn strip_query_and_fragment(s: &str) -> (&str, bool) {
    match s.find(['?', '#']) {
        Some(idx) => (&s[..idx], true),
        None => (s, false),
    }
}

fn is_known_web_or_dav_scheme(scheme: &str) -> bool {
    let normalized: String = scheme
        .chars()
        .filter(|&c| !is_ignorable_edge_char(c))
        .collect();
    normalized.eq_ignore_ascii_case("http")
        || normalized.eq_ignore_ascii_case("https")
        || normalized.eq_ignore_ascii_case("dav")
        || normalized.eq_ignore_ascii_case("davs")
}

fn looks_like_split_userinfo(authority: &str) -> bool {
    if authority == ":" || authority.contains(['?', '#', '\\']) {
        return true;
    }
    if let Some((inside, after_bracket)) =
        authority.strip_prefix('[').and_then(|s| s.split_once(']'))
    {
        if inside.parse::<std::net::Ipv6Addr>().is_ok() {
            return match after_bracket {
                "" => false,
                rest => rest.strip_prefix(':').is_none_or(|port| {
                    !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit())
                }),
            };
        }
        return true;
    }
    authority.split_once(':').is_some_and(|(_, after_colon)| {
        !after_colon.is_empty() && !after_colon.bytes().all(|b| b.is_ascii_digit())
    })
}

fn redact_url_sensitive(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw)
        && !parsed.cannot_be_a_base()
        && parsed.set_username("").is_ok()
        && parsed.set_password(None).is_ok()
    {
        parsed.set_query(None);
        parsed.set_fragment(None);
        return parsed.into();
    }

    let cleaned = raw.trim_matches(is_ignorable_edge_char);
    if cleaned.starts_with('/') && !cleaned.starts_with("//") {
        let (path_only, _) = strip_query_and_fragment(cleaned);
        return path_only.to_owned();
    }

    let (prefix, rest) = if cleaned.starts_with("//") {
        let after_slashes = cleaned.trim_start_matches('/');
        let slashes_len = cleaned.len() - after_slashes.len();
        (&cleaned[..slashes_len], after_slashes)
    } else if let Some(delim_idx) = cleaned.find("://")
        && !cleaned[..delim_idx].contains([':', '/', '@', '?', '#'])
    {
        let after_delim = &cleaned[delim_idx + 3..];
        let after_slashes = after_delim.trim_start_matches('/');
        let prefix_len = cleaned.len() - after_slashes.len();
        (&cleaned[..prefix_len], after_slashes)
    } else if let Some(colon_idx) = cleaned.find(':')
        && !cleaned[..colon_idx].contains(['/', '@', '?', '#'])
    {
        let scheme = &cleaned[..colon_idx];
        let after_colon = &cleaned[colon_idx + 1..];
        if after_colon.starts_with('/') || (colon_idx > 0 && is_known_web_or_dav_scheme(scheme)) {
            let after_slashes = after_colon.trim_start_matches('/');
            let prefix_len = cleaned.len() - after_slashes.len();
            (&cleaned[..prefix_len], after_slashes)
        } else {
            ("", cleaned)
        }
    } else {
        ("", cleaned)
    };

    let (raw_authority, raw_path_and_qf) = match rest.find('/') {
        Some(idx) => rest.split_at(idx),
        None => (rest, ""),
    };

    if let Some((_, host_part_with_qf)) = raw_authority.rsplit_once('@') {
        if looks_like_split_userinfo(host_part_with_qf) && raw_path_and_qf.contains('@') {
            return "<redacted-invalid-url>".to_owned();
        }
        let (host_part, had_qf) = strip_query_and_fragment(host_part_with_qf);
        let path_suffix = if had_qf {
            ""
        } else {
            strip_query_and_fragment(raw_path_and_qf).0
        };
        return format!("{prefix}{host_part}{path_suffix}");
    }

    if looks_like_split_userinfo(raw_authority) && raw_path_and_qf.contains('@') {
        return "<redacted-invalid-url>".to_owned();
    }

    let (authority, had_qf) = strip_query_and_fragment(raw_authority);
    let path_suffix = if had_qf {
        ""
    } else {
        strip_query_and_fragment(raw_path_and_qf).0
    };
    format!("{prefix}{authority}{path_suffix}")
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

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|window| window.eq_ignore_ascii_case(needle_lower))
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_zeroizing_matches_rfc4648_vectors() {
        assert_eq!(encode_base64_zeroizing(b"", "").as_str(), "");
        assert_eq!(encode_base64_zeroizing(b"f", "").as_str(), "Zg==");
        assert_eq!(encode_base64_zeroizing(b"fo", "").as_str(), "Zm8=");
        assert_eq!(encode_base64_zeroizing(b"foo", "").as_str(), "Zm9v");
        assert_eq!(
            encode_base64_zeroizing(b"alice:app-pass-123", "Basic ").as_str(),
            "Basic YWxpY2U6YXBwLXBhc3MtMTIz"
        );
    }

    #[test]
    fn config_enforces_https_default_and_loopback_only_http() {
        let insecure_loopback =
            NextcloudWebDavConfig::with_app_password("http://127.0.0.1:8088", "alice", "secret");
        assert!(insecure_loopback.validate().is_err());

        let allowed_loopback = insecure_loopback.with_allow_insecure_http(true);
        assert!(allowed_loopback.validate().is_ok());

        let allowed_localhost = NextcloudWebDavConfig::with_app_password(
            "http://localhost:8088/nextcloud",
            "alice",
            "secret",
        )
        .with_allow_insecure_http(true);
        assert!(allowed_localhost.validate().is_ok());

        let allowed_ipv6_loopback =
            NextcloudWebDavConfig::with_app_password("http://[::1]:8088", "alice", "secret")
                .with_allow_insecure_http(true);
        assert!(allowed_ipv6_loopback.validate().is_ok());

        let non_loopback_http =
            NextcloudWebDavConfig::with_app_password("http://cloud.example.com", "alice", "secret")
                .with_allow_insecure_http(true);
        assert!(non_loopback_http.validate().is_err());

        let https_remote = NextcloudWebDavConfig::with_app_password(
            "https://cloud.example.com/nextcloud/",
            "alice@example.com",
            "secret",
        )
        .with_root_path("/Team Veil/Sub/");
        let parts = https_remote.validated_parts().unwrap();
        let ws = WorkspaceId::new("ws_01").unwrap();
        let blob = BlobId::new("blob_01").unwrap();
        let addr = BlobAddress::new(ws.clone(), blob);
        assert_eq!(
            parts.blob_url(&addr),
            "https://cloud.example.com/nextcloud/remote.php/dav/files/alice%40example.com/Team%20Veil/Sub/ws_01/blob_01"
        );
        assert_eq!(
            parts.upload_chunk_url("veil-123", 7),
            "https://cloud.example.com/nextcloud/remote.php/dav/uploads/alice%40example.com/veil-123/00007"
        );
        assert_eq!(
            parts.upload_assembly_url("veil-123"),
            "https://cloud.example.com/nextcloud/remote.php/dav/uploads/alice%40example.com/veil-123/.file"
        );
    }

    #[test]
    fn config_rejects_embedded_credentials_query_fragment_traversal_and_bad_username() {
        for bad_url in [
            "https://user:pass@cloud.example.com",
            "https://cloud.example.com?token=secret",
            "https://cloud.example.com#frag",
            "ftp://cloud.example.com",
            "https://cloud.example.com/nextcloud/../evil",
        ] {
            let cfg = NextcloudWebDavConfig::with_app_password(bad_url, "alice", "pw");
            let err = cfg.validate().unwrap_err();
            assert!(!err.to_string().contains("pass"));
            assert!(!err.to_string().contains("token=secret"));
        }

        for bad_user in ["", "   ", "alice:bob", "alice/bob", "..", "alice\r\nbob"] {
            let cfg = NextcloudWebDavConfig::with_app_password(
                "https://cloud.example.com",
                bad_user,
                "pw",
            );
            assert!(cfg.validate().is_err(), "expected failure for `{bad_user}`");
        }

        for bad_root in ["../escape", "Veil/../escape", "a//b", "Veil\\sub", "Veil\n"] {
            let cfg = NextcloudWebDavConfig::with_app_password(
                "https://cloud.example.com",
                "alice",
                "pw",
            )
            .with_root_path(bad_root);
            assert!(cfg.validate().is_err(), "expected failure for `{bad_root}`");
        }
    }

    #[test]
    fn etag_normalization_strips_weak_and_quotes_and_rejects_crlf() {
        assert_eq!(normalize_etag("\"abc-123\"").unwrap().as_str(), "abc-123");
        assert_eq!(normalize_etag("W/\"abc-123\"").unwrap().as_str(), "abc-123");
        assert_eq!(
            normalize_etag("  \"abc-123\"  ").unwrap().as_str(),
            "abc-123"
        );
        assert_eq!(normalize_etag("plain_etag").unwrap().as_str(), "plain_etag");

        for bad in [
            "",
            "\"\"",
            "\"unclosed",
            "\"abc\"\r\nX-Evil: 1",
            "\"abc\"\n",
            "\"abc\0def\"",
            "\"a\"b\"",
            "\"a\\b\"",
        ] {
            assert!(
                matches!(
                    normalize_etag(bad),
                    Err(StorageError::InvalidVersionToken(_))
                ),
                "expected InvalidVersionToken for {bad:?}"
            );
        }
    }

    #[test]
    fn propfind_parser_handles_namespaces_entities_propstats_and_rejects_xxe() {
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:oc="http://owncloud.org/ns">
  <D:response>
    <D:href>/nextcloud/remote.php/dav/files/alice%40example.com/Veil/ws_01/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/></D:resourcetype>
        <D:getetag>&quot;dir-etag&quot;</D:getetag>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/nextcloud/remote.php/dav/files/alice%40example.com/Veil/ws_01/blob_01</D:href>
    <D:propstat>
      <D:prop>
        <D:getetag>&quot;etag-v1&quot;</D:getetag>
        <D:getcontentlength>42</D:getcontentlength>
        <D:getlastmodified>Mon, 08 Dec 2026 12:00:00 GMT</D:getlastmodified>
        <D:resourcetype/>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
    <D:propstat>
      <D:prop>
        <D:getetag>&quot;ignored-404&quot;</D:getetag>
      </D:prop>
      <D:status>HTTP/1.1 404 Not Found</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let entries = parse_propfind_multistatus(xml).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_collection);
        assert!(!entries[1].is_collection);
        assert_eq!(entries[1].etag.as_deref(), Some("\"etag-v1\""));
        assert_eq!(entries[1].content_length, Some(42));

        let xxe = br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><d:multistatus xmlns:d="DAV:"><d:response><d:href>&xxe;</d:href></d:response></d:multistatus>"#;
        assert!(parse_propfind_multistatus(xxe).is_err());

        let custom_entity = br#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href><d:propstat><d:prop><d:getetag>&custom;</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#;
        assert!(parse_propfind_multistatus(custom_entity).is_err());

        let truncated = br#"<d:multistatus xmlns:d="DAV:"><d:response>"#;
        assert!(parse_propfind_multistatus(truncated).is_err());
    }

    #[test]
    fn debug_output_redacts_secrets_and_basic_auth_encodings() {
        let secret = "super-secret-nextcloud-app-password-999";
        let cfg =
            NextcloudWebDavConfig::with_app_password("https://cloud.example.com", "alice", secret);
        let encoded = encode_base64_zeroizing(format!("alice:{secret}").as_bytes(), "");
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains(secret));
        assert!(!cfg_dbg.contains(encoded.as_str()));
        assert!(cfg_dbg.contains("[REDACTED]"));

        let backend = NextcloudWebDavBackend::new(cfg).unwrap();
        let backend_dbg = format!("{backend:?}");
        assert!(!backend_dbg.contains(secret));
        assert!(!backend_dbg.contains(encoded.as_str()));

        let bearer_secret = "oauth-bearer-token-secret-777";
        let auth = NextcloudWebDavAuth::bearer_token(BearerToken::new(bearer_secret).unwrap());
        let auth_dbg = format!("{auth:?}");
        assert!(!auth_dbg.contains(bearer_secret));
        assert!(auth_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn config_rejects_trailing_space_traversal_urls_and_bare_at_userinfo() {
        for bad_url in [
            "https://127.0.0.1/nextcloud/.. ",
            "https://127.0.0.1/nextcloud/%2e%2e ",
            "https://127.0.0.1/nextcloud/%2E%2E ",
            "https://127.0.0.1/nextcloud/. ",
            " https://127.0.0.1/nextcloud",
            "https://127.0.0.1/nextcloud/path with space",
            "https://@127.0.0.1",
            "https://:@127.0.0.1",
            "https://@127.0.0.1/nextcloud",
            "https://:@127.0.0.1/nextcloud",
        ] {
            let cfg = NextcloudWebDavConfig::with_app_password(bad_url, "alice", "pw");
            assert!(
                cfg.validate().is_err(),
                "expected validate() to reject `{bad_url}`"
            );
        }

        // An '@' inside the path (after the authority) is not userinfo and remains valid.
        let path_at_cfg = NextcloudWebDavConfig::with_app_password(
            "https://cloud.example.com/tenant@org/nextcloud",
            "alice",
            "pw",
        );
        assert!(path_at_cfg.validate().is_ok());
    }

    #[test]
    fn propfind_parser_rejects_malformed_numeric_char_refs_and_enforces_strict_collection_and_200()
    {
        for bad_ref in ["&#+34;", "&#x+22;", "&#X22;", "&#xFFFE;", "&#xFFFF;"] {
            let xml = format!(
                r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href><d:propstat><d:prop><d:getetag>{bad_ref}etag{bad_ref}</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#
            );
            assert!(
                parse_propfind_multistatus(xml.as_bytes()).is_err(),
                "expected parse_propfind_multistatus to reject `{bad_ref}`"
            );
        }

        // Valid lowercase hex & decimal char refs continue to decode properly.
        let valid_xml = br#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href><d:propstat><d:prop><d:getetag>&#34;etag&#x2d;ok&#x22;</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#;
        let entries = parse_propfind_multistatus(valid_xml).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].etag.as_deref(), Some("\"etag-ok\""));

        // Nested <d:collection/> inside a non-standard child of <d:resourcetype> must not mark is_collection.
        let nested_col_xml = br#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:x="urn:test"><d:response><d:href>/a</d:href><d:propstat><d:prop><d:resourcetype><x:custom><d:collection/></x:custom></d:resourcetype><d:getetag>&quot;e1&quot;</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#;
        let nested_entries = parse_propfind_multistatus(nested_col_xml).unwrap();
        assert_eq!(nested_entries.len(), 1);
        assert!(!nested_entries[0].is_collection);

        // Non-200 2xx propstat (e.g., 204 No Content) must be ignored per RFC 4918 §14.22.
        let non_200_propstat = br#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href><d:propstat><d:prop><d:getetag>&quot;ignored-204&quot;</d:getetag></d:prop><d:status>HTTP/1.1 204 No Content</d:status></d:propstat></d:response></d:multistatus>"#;
        let non_200_entries = parse_propfind_multistatus(non_200_propstat).unwrap();
        assert_eq!(non_200_entries.len(), 1);
        assert_eq!(non_200_entries[0].etag, None);
    }

    #[test]
    fn debug_redacts_malformed_multi_at_url_passwords() {
        let malformed_url = "https://alice:foo@SuperSecretPwd999@bad host:99999";
        let cfg = NextcloudWebDavConfig::with_app_password(malformed_url, "alice", "app-pw");
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains("SuperSecretPwd999"));
        assert!(!cfg_dbg.contains("foo@"));
        assert!(cfg_dbg.contains("https://bad host:99999"));

        // With path containing '@', query, and fragment on malformed URL:
        let malformed_with_path = "https://alice:foo@SuperSecretPwd999@bad host:99999/nextcloud/user@org?tok=LeakTok#frag";
        let redacted = redact_url_sensitive(malformed_with_path);
        assert!(!redacted.contains("SuperSecretPwd999"));
        assert!(!redacted.contains("LeakTok"));
        assert!(!redacted.contains("frag"));
        assert_eq!(redacted, "https://bad host:99999/nextcloud/user@org");
    }

    #[test]
    fn config_rejects_whatwg_scheme_slash_traversal_and_bare_at_bypasses() {
        for bad_url in [
            "https:127.0.0.1/nextcloud/..",
            "https:127.0.0.1/nextcloud/%2e%2e",
            "https:127.0.0.1/nextcloud/%2E%2E",
            "https:127.0.0.1/nextcloud/.",
            "https:/127.0.0.1/nextcloud/..",
            "https:/127.0.0.1/nextcloud/%2e%2e",
            "HTTPS:127.0.0.1/nextcloud/..",
            "https:@127.0.0.1",
            "https::@127.0.0.1",
            "https:/@127.0.0.1",
            "https:/:@127.0.0.1",
            "https:///@127.0.0.1",
            "https:///:@127.0.0.1",
            "https://///@127.0.0.1",
            "https://",
            "https:///127.0.0.1/nextcloud",
        ] {
            let cfg = NextcloudWebDavConfig::with_app_password(bad_url, "alice", "pw");
            assert!(
                cfg.validate().is_err(),
                "expected validate() to reject `{bad_url}`"
            );
        }

        let valid_path_at = NextcloudWebDavConfig::with_app_password(
            "https://127.0.0.1/tenant@org/nextcloud",
            "alice",
            "pw",
        );
        assert!(valid_path_at.validate().is_ok());

        let valid_ipv6 =
            NextcloudWebDavConfig::with_app_password("http://[::1]:8080/nextcloud", "alice", "pw")
                .with_allow_insecure_http(true);
        assert!(valid_ipv6.validate().is_ok());
    }

    #[test]
    fn propstat_is_ok_rejects_non_canonical_200_status_codes() {
        for valid in [
            "HTTP/1.1 200 OK",
            "HTTP/1.0 200 OK",
            "HTTP/2 200",
            "HTTP/2.0 200 OK",
            "HTTP/3 200",
        ] {
            assert!(
                propstat_is_ok(valid),
                "expected propstat_is_ok to accept `{valid}`"
            );
        }

        for invalid in [
            "HTTP/1.1 +200 OK",
            "HTTP/1.1 0200 OK",
            "HTTP/ 200 OK",
            "HTTP/junk 200 OK",
            "HTTP/.1 200 OK",
            "HTTP/1. 200 OK",
            "HTTP/1..1 200 OK",
            "HTTP/1.1.1 200 OK",
            "HTTP/1.1a 200 OK",
            "http/1.1 200 OK",
            "HTTPS/1.1 200 OK",
        ] {
            assert!(
                !propstat_is_ok(invalid),
                "expected propstat_is_ok to reject `{invalid}`"
            );
        }

        for status in [
            "HTTP/1.1 +200 OK",
            "HTTP/1.1 0200 OK",
            "HTTP/ 200 OK",
            "HTTP/junk 200 OK",
            "HTTP/1..1 200 OK",
            "HTTP/1.1.1 200 OK",
        ] {
            let xml = format!(
                r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:href><d:propstat><d:prop><d:getetag>&quot;ignored&quot;</d:getetag></d:prop><d:status>{status}</d:status></d:propstat></d:response></d:multistatus>"#
            );
            let entries = parse_propfind_multistatus(xml.as_bytes()).unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(
                entries[0].etag, None,
                "expected non-canonical status `{status}` to be ignored"
            );
        }
    }

    #[test]
    fn debug_redacts_malformed_scheme_slash_url_passwords_and_preserves_paths() {
        for bad_url in [
            "https:///alice:SuperSecretPwd999@bad host:99999",
            "https:///@alice:SuperSecretPwd999@bad host:99999",
            "https:alice:SuperSecretPwd999@bad host:99999",
            "https:/alice:SuperSecretPwd999@bad host:99999",
            "alice:SuperSecretPwd999@cloud.example.com",
            "davs:alice:SuperSecretPwd999@cloud.example.com",
            "htps:alice:SuperSecretPwd999@cloud.example.com",
            " https://alice:SuperSecretPwd999@bad host:99999",
            "\thttps://alice:SuperSecretPwd999@bad host:99999",
            "\nhttps://alice:SuperSecretPwd999@bad host:99999",
            "\u{a0}https://alice:SuperSecretPwd999@127.0.0.1",
            "https\u{200b}://alice:SuperSecretPwd999@127.0.0.1",
            "//alice:SuperSecretPwd999@cloud.example.com",
            "alice_1:SuperSecretPwd999@cloud.example.com/path@keep",
            "ht\ntps://alice:SuperSecretPwd999@bad host:99999",
            "file://alice:SuperSecretPwd999@host/path",
            "https://alice:SuperSecretPwd999?x@127.0.0.1",
            "https://alice:SuperSecretPwd999#x@127.0.0.1",
            "https://alice:SuperSecretPwd999?x/y@127.0.0.1",
            "https://alice:SuperSecretPwd999\\@bad host",
            "https://alice:SuperSecretPwd999?x/y@127.0.0.1/path@keep?tok=LeakTok#frag",
            "alice:http://SuperSecretPwd999@cloud.example.com",
            "https://alice@example.com:SuperSecretPwd999/sub@cloud.example.com",
            "https://alice@example.com:SuperSecretPwd999?x/y@cloud.example.com",
            "https://alice@example.com:SuperSecretPwd999#x/y@cloud.example.com",
            "https://alice@example.com:SuperSecretPwd999\\x/y@cloud.example.com",
            "https:///@alice:SuperSecretPwd999?x/y@cloud.example.com",
            "https:///@alice:SuperSecretPwd999/sub@cloud.example.com",
            ":/alice:SuperSecretPwd999@cloud.example.com",
            ":/alice:SuperSecretPwd999/sub@cloud.example.com",
            "https://[alice:SuperSecretPwd999/sub@cloud.example.com",
        ] {
            let cfg = NextcloudWebDavConfig::with_app_password(bad_url, "alice", "AppSecret777");
            let cfg_dbg = format!("{cfg:?}");
            assert!(
                !cfg_dbg.contains("SuperSecretPwd999"),
                "Debug leaked password for `{bad_url}`: {cfg_dbg}"
            );
            assert!(
                !cfg_dbg.contains("alice:"),
                "Debug leaked username prefix for `{bad_url}`: {cfg_dbg}"
            );
            assert!(
                !cfg_dbg.contains("alice_1:"),
                "Debug leaked underscore username prefix for `{bad_url}`: {cfg_dbg}"
            );
            assert!(
                !cfg_dbg.contains("AppSecret777"),
                "Debug leaked app password for `{bad_url}`: {cfg_dbg}"
            );
            assert!(
                !cfg_dbg.contains("LeakTok"),
                "Debug leaked query token for `{bad_url}`: {cfg_dbg}"
            );
            assert!(
                !cfg_dbg.contains("#frag"),
                "Debug leaked fragment for `{bad_url}`: {cfg_dbg}"
            );
        }

        // Preservation controls:
        assert_eq!(redact_url_sensitive("/path@keep"), "/path@keep");
        assert_eq!(redact_url_sensitive("/path@keep?tok=1#frag"), "/path@keep");
        assert_eq!(
            redact_url_sensitive("https://bad host/user@path"),
            "https://bad host/user@path"
        );
        let preserved_cfg = NextcloudWebDavConfig::with_app_password(
            "https://bad host/user@path",
            "alice",
            "app-pw",
        );
        assert!(format!("{preserved_cfg:?}").contains("https://bad host/user@path"));

        assert_eq!(
            redact_url_sensitive("https:///alice:a@b@bad host/path@keep?tok=1#frag"),
            "https:///bad host/path@keep"
        );
        assert_eq!(
            redact_url_sensitive("alice_1:SuperSecretPwd999@cloud.example.com/path@keep"),
            "cloud.example.com/path@keep"
        );
        assert_eq!(
            redact_url_sensitive("https://alice:a@b@c@bad host/path@keep?secret=1#frag"),
            "https://bad host/path@keep"
        );
        assert_eq!(
            redact_url_sensitive("https://[::1]:8443/user@path"),
            "https://[::1]:8443/user@path"
        );
        assert_eq!(
            redact_url_sensitive("https://[::1]:99999/user@path"),
            "https://[::1]:99999/user@path"
        );
    }

    #[test]
    fn debug_redacts_split_userinfo_after_at_and_leading_colon_slash() {
        for fail_closed_url in [
            "https://alice@example.com:SuperSecretPwd999/sub@cloud.example.com",
            "https://alice@example.com:SuperSecretPwd999?x/y@cloud.example.com",
            "https://alice@example.com:SuperSecretPwd999#x/y@cloud.example.com",
            "https://alice@example.com:SuperSecretPwd999\\x/y@cloud.example.com",
            "https:///@alice:SuperSecretPwd999?x/y@cloud.example.com",
            "https:///@alice:SuperSecretPwd999/sub@cloud.example.com",
            ":/alice:SuperSecretPwd999/sub@cloud.example.com",
            "https://[alice:SuperSecretPwd999/sub@cloud.example.com",
        ] {
            assert_eq!(
                redact_url_sensitive(fail_closed_url),
                "<redacted-invalid-url>",
                "expected fail-closed redaction for `{fail_closed_url}`"
            );
            let cfg =
                NextcloudWebDavConfig::with_app_password(fail_closed_url, "alice", "AppSecret777");
            let cfg_dbg = format!("{cfg:?}");
            assert!(!cfg_dbg.contains("SuperSecretPwd999"));
            assert!(!cfg_dbg.contains("alice:"));
            assert!(!cfg_dbg.contains("AppSecret777"));
        }

        let leading_colon_slash = ":/alice:SuperSecretPwd999@cloud.example.com";
        assert_eq!(
            redact_url_sensitive(leading_colon_slash),
            ":/cloud.example.com"
        );
        let cfg =
            NextcloudWebDavConfig::with_app_password(leading_colon_slash, "alice", "AppSecret777");
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains("SuperSecretPwd999"));
        assert!(!cfg_dbg.contains("alice:"));
        assert!(!cfg_dbg.contains("AppSecret777"));

        // UTF-8 multi-byte characters in userinfo, host, and path must redact cleanly without panics
        // on both the Url::parse fast path and the fallback path.
        let utf8_fast = redact_url_sensitive("https:///ü:päss@bäd/pfäd");
        assert!(!utf8_fast.contains("päss"));
        assert!(!utf8_fast.contains("ü:"));
        assert_eq!(utf8_fast, "https://xn--bd-via/pf%C3%A4d");

        let utf8_fallback = redact_url_sensitive("https:///ü:päss@bäd host:99999/pfäd");
        assert!(!utf8_fallback.contains("päss"));
        assert!(!utf8_fallback.contains("ü:"));
        assert_eq!(utf8_fallback, "https:///bäd host:99999/pfäd");
    }

    #[test]
    fn debug_redacts_bracketed_split_userinfo_and_preserves_ipv6_controls() {
        for bad_url in [
            "https://[alice:SuperSecretPwd999]/sub@cloud.example.com",
            "https://[alice:SuperSecretPwd999]:8443/sub@cloud.example.com",
            "https://[alice]bob:SuperSecretPwd999/sub@cloud.example.com",
            "https://alice@[bob]x:SuperSecretPwd999/sub@cloud.example.com",
            "https://alice@[bob:SuperSecretPwd999]/sub@cloud.example.com",
            "https://[::1]x:SuperSecretPwd999/sub@cloud.example.com",
        ] {
            assert_eq!(
                redact_url_sensitive(bad_url),
                "<redacted-invalid-url>",
                "expected fail-closed redaction for `{bad_url}`"
            );
            let cfg = NextcloudWebDavConfig::with_app_password(bad_url, "alice", "AppSecret777");
            let cfg_dbg = format!("{cfg:?}");
            assert!(
                cfg_dbg.contains("<redacted-invalid-url>"),
                "expected <redacted-invalid-url> in Debug for `{bad_url}`: {cfg_dbg}"
            );
            assert!(
                !cfg_dbg.contains("SuperSecretPwd999"),
                "Debug leaked password for `{bad_url}`: {cfg_dbg}"
            );
            assert!(
                !cfg_dbg.contains("AppSecret777"),
                "Debug leaked app password for `{bad_url}`: {cfg_dbg}"
            );
        }

        // All 8 positive preservation controls must remain verbatim.
        for (raw, expected) in [
            ("/path@keep", "/path@keep"),
            ("/path@keep?tok=1#frag", "/path@keep"),
            ("https://bad host/user@path", "https://bad host/user@path"),
            (
                "https:///alice:a@b@bad host/path@keep?tok=1#frag",
                "https:///bad host/path@keep",
            ),
            (
                "alice_1:SuperSecretPwd999@cloud.example.com/path@keep",
                "cloud.example.com/path@keep",
            ),
            (
                "https://[::1]:8443/user@path",
                "https://[::1]:8443/user@path",
            ),
            (
                "https://[::1]:99999/user@path",
                "https://[::1]:99999/user@path",
            ),
            ("https://[::1]/user@path", "https://[::1]/user@path"),
        ] {
            assert_eq!(
                redact_url_sensitive(raw),
                expected,
                "unexpected redaction output for preservation control `{raw}`"
            );
            let cfg = NextcloudWebDavConfig::with_app_password(raw, "alice", "AppSecret777");
            let cfg_dbg = format!("{cfg:?}");
            assert!(
                cfg_dbg.contains(expected),
                "expected `{expected}` in Debug for `{raw}`: {cfg_dbg}"
            );
            assert!(
                !cfg_dbg.contains("SuperSecretPwd999"),
                "Debug leaked password for `{raw}`: {cfg_dbg}"
            );
            assert!(
                !cfg_dbg.contains("AppSecret777"),
                "Debug leaked app password for `{raw}`: {cfg_dbg}"
            );
        }
    }

    #[test]
    fn loopback_lookalike_urls_are_rejected_even_with_allow_insecure_http() {
        for lookalike in [
            "http://localhost.evil.com",
            "http://localhost.evil.com:8088",
            "http://0.0.0.0:8088",
            "http://[::]:8088",
            "http://[::ffff:127.0.0.1]:8088",
        ] {
            let cfg = NextcloudWebDavConfig::with_app_password(lookalike, "alice", "pw")
                .with_allow_insecure_http(true);
            assert!(
                cfg.validate().is_err(),
                "expected loopback-lookalike URL `{lookalike}` to be rejected"
            );
        }
    }

    #[test]
    fn etag_edge_cases_require_quotes_after_weak_and_skip_empty_etag_to_oc_etag() {
        // Weak ETags MUST enclose opaque tag in double quotes per RFC 9110 §8.8.3.
        for bad_weak in ["W/", "W/abc", "W/\"unclosed", "W/unopened\"", "W/\"\""] {
            assert!(
                matches!(
                    normalize_etag(bad_weak),
                    Err(StorageError::InvalidVersionToken(_))
                ),
                "expected InvalidVersionToken for `{bad_weak}`"
            );
        }
        assert_eq!(normalize_etag("W/\"ok-1\"").unwrap().as_str(), "ok-1");

        // Empty or space-only ETag: header falls back to OC-ETag:.
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static(""));
        headers.insert(
            HEADER_OC_ETAG,
            HeaderValue::from_static("\"oc-fallback-1\""),
        );
        assert_eq!(
            extract_etag_from_headers(&headers)
                .unwrap()
                .unwrap()
                .as_str(),
            "oc-fallback-1"
        );

        let mut spaces = HeaderMap::new();
        spaces.insert(ETAG, HeaderValue::from_static("   "));
        spaces.insert(
            HEADER_OC_ETAG,
            HeaderValue::from_static("\"oc-fallback-2\""),
        );
        assert_eq!(
            extract_etag_from_headers(&spaces)
                .unwrap()
                .unwrap()
                .as_str(),
            "oc-fallback-2"
        );

        // Both empty returns Ok(None) so PROPFIND Depth: 0 fallback can run.
        let mut both_empty = HeaderMap::new();
        both_empty.insert(ETAG, HeaderValue::from_static(""));
        both_empty.insert(HEADER_OC_ETAG, HeaderValue::from_static("  "));
        assert!(extract_etag_from_headers(&both_empty).unwrap().is_none());
    }

    #[test]
    fn resolve_entry_decoded_path_handles_leading_slash_with_colon_and_rejects_encoded_slash() {
        let base = Url::parse("https://cloud.example.com").unwrap();

        // Leading '/' takes precedence over internal "://" in a path segment.
        assert_eq!(
            resolve_entry_decoded_path(&base, "/remote.php/dav/files/alice/Veil/ws_01/foo://bar")
                .unwrap(),
            "/remote.php/dav/files/alice/Veil/ws_01/foo://bar"
        );

        // Protocol-relative "//" href is rejected.
        assert!(resolve_entry_decoded_path(&base, "//evil.example.com/remote.php/dav").is_err());

        // Percent-encoded %2F must NOT collapse into a trailing slash matching the workspace root!
        assert!(
            resolve_entry_decoded_path(&base, "/remote.php/dav/files/alice/Veil/ws_01%2F").is_err()
        );
        assert!(
            resolve_entry_decoded_path(&base, "/remote.php/dav/files/alice/Veil/ws_01/a%2Fb")
                .is_err()
        );

        // Normal trailing literal slash still trims cleanly.
        assert_eq!(
            resolve_entry_decoded_path(
                &base,
                "/remote.php/dav/files/alice%40example.com/Veil/ws_01/"
            )
            .unwrap(),
            "/remote.php/dav/files/alice@example.com/Veil/ws_01"
        );
    }

    #[test]
    fn backend_workspace_collection_url_percent_encodes_user_and_root_segments() {
        let cfg = NextcloudWebDavConfig::with_app_password(
            "https://cloud.example.com/nextcloud/",
            "alice@example.com",
            "secret-pw",
        )
        .with_root_path("Team Veil/Sub Dir");
        let backend = NextcloudWebDavBackend::new(cfg).unwrap();
        let ws = WorkspaceId::new("ws_01").unwrap();
        assert_eq!(
            backend.workspace_collection_url(&ws),
            "https://cloud.example.com/nextcloud/remote.php/dav/files/alice%40example.com/Team%20Veil/Sub%20Dir/ws_01"
        );
    }

    #[test]
    fn compute_earliest_due_returns_none_when_concurrency_slots_are_saturated() {
        let now = Instant::now();
        let past = now.checked_sub(Duration::from_secs(5)).unwrap_or(now);
        let mut next_poll_at = BTreeMap::new();
        let mut in_flight = BTreeSet::new();
        for id in 1..=10_u64 {
            next_poll_at.insert(id, past);
        }
        for id in 1..=(MAX_CONCURRENT_WATCH_POLLS as u64) {
            in_flight.insert(id);
        }
        // Workspaces 9 and 10 are overdue, but all 8 slots are saturated -> MUST return None
        // so run_watch_loop parks on join_set instead of busy-spinning on sleep_until(past).
        assert_eq!(compute_earliest_due(&next_poll_at, &in_flight), None);

        // Releasing a single slot immediately surfaces the waiting overdue deadline.
        in_flight.remove(&1);
        assert_eq!(compute_earliest_due(&next_poll_at, &in_flight), Some(past));
    }

    #[tokio::test]
    async fn handle_poll_join_result_releases_slot_on_cancelled_and_panicked_tasks() {
        let interval = Duration::from_secs(1);
        let mut next_poll_at = BTreeMap::new();
        let mut in_flight = BTreeSet::new();
        let mut task_mounts = HashMap::new();
        let mut join_set: JoinSet<(u64, ReconcileStatus, Instant)> = JoinSet::new();

        // 1. Aborted (cancelled) task releases its concurrency slot via JoinError::id().
        next_poll_at.insert(101, Instant::now());
        in_flight.insert(101);
        let abort_h = join_set.spawn(async {
            futures_util::future::pending::<(u64, ReconcileStatus, Instant)>().await
        });
        task_mounts.insert(abort_h.id(), 101);
        abort_h.abort();
        let join_res = join_set.join_next_with_id().await.unwrap();
        assert!(join_res.is_err());
        handle_poll_join_result(
            join_res,
            &mut next_poll_at,
            &mut in_flight,
            &mut task_mounts,
            join_set.is_empty(),
            interval,
        );
        assert!(in_flight.is_empty());
        assert!(task_mounts.is_empty());

        // 2. Panicked task releases its concurrency slot via JoinError::id().
        next_poll_at.insert(202, Instant::now());
        in_flight.insert(202);
        let panic_h = join_set.spawn(async {
            panic!("simulated watch poll panic");
        });
        task_mounts.insert(panic_h.id(), 202);
        let join_res = join_set.join_next_with_id().await.unwrap();
        assert!(join_res.is_err());
        handle_poll_join_result(
            join_res,
            &mut next_poll_at,
            &mut in_flight,
            &mut task_mounts,
            join_set.is_empty(),
            interval,
        );
        assert!(in_flight.is_empty());
        assert!(task_mounts.is_empty());
    }

    #[tokio::test]
    async fn watch_loop_does_not_busy_spin_when_more_than_max_concurrent_workspaces_are_saturated()
    {
        use std::sync::atomic::AtomicUsize;

        // Minimal hanging TCP listener that accepts connections and never replies,
        // keeping all MAX_CONCURRENT_WATCH_POLLS (8) poll tasks parked in-flight.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let saturated_notify = Arc::new(Notify::new());
        let accepted_bg = Arc::clone(&accepted);
        let saturated_bg = Arc::clone(&saturated_notify);
        let server_task = tokio::spawn(async move {
            let mut held_sockets = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held_sockets.push(socket);
                let count = accepted_bg.fetch_add(1, Ordering::SeqCst) + 1;
                if count >= MAX_CONCURRENT_WATCH_POLLS {
                    saturated_bg.notify_waiters();
                }
            }
        });

        let cfg = NextcloudWebDavConfig::with_app_password(
            format!("http://{addr}"),
            "alice",
            "pw-saturation",
        )
        .with_allow_insecure_http(true)
        .with_watch_interval(Duration::from_millis(15))
        .with_request_timeout(Duration::from_secs(30))
        .with_max_retries(0);
        let backend = NextcloudWebDavBackend::new(cfg).unwrap();

        // Insert 10 (> MAX_CONCURRENT_WATCH_POLLS = 8) mounted workspaces directly and subscribe
        // to all 10 so all 10 become due simultaneously.
        let mut streams = Vec::with_capacity(10);
        for idx in 0..10_u64 {
            let ws_id = WorkspaceId::new(format!("ws_sat_{idx:02}")).unwrap();
            let (unmount_tx, unmount_rx) = watch::channel(false);
            let mounted = Arc::new(MountedWorkspace {
                mount_id: backend.inner.next_mount_id.fetch_add(1, Ordering::Relaxed),
                workspace_id: ws_id.clone(),
                snapshot: Mutex::new(WorkspaceSnapshot::from_scan(ScannedRemoteWorkspace {
                    blobs: BTreeMap::new(),
                    non_opaque_conflicts: BTreeMap::new(),
                })),
                broker: WorkspaceEventBroker::new(ws_id.clone(), DEFAULT_EVENT_CAPACITY),
                unmount_tx,
                unmount_rx,
            });
            backend
                .inner
                .workspaces
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(ws_id.clone(), mounted);
            streams.push(backend.watch_sync_state(&ws_id).await.unwrap());
        }

        // Wait until all 8 concurrency slots are occupied in-flight (with workspaces 9 & 10 overdue).
        tokio::time::timeout(Duration::from_secs(2), async {
            while accepted.load(Ordering::SeqCst) < MAX_CONCURRENT_WATCH_POLLS {
                saturated_notify.notified().await;
            }
        })
        .await
        .expect("all 8 concurrent watch poll slots should saturate promptly");

        // Give one brief tick for the loop to park, then verify it stays completely idle
        // across multiple watch intervals (zero busy-spinning!).
        tokio::time::sleep(Duration::from_millis(20)).await;
        let iters_before = backend.inner.watch_loop_iterations.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(120)).await;
        let iters_after = backend.inner.watch_loop_iterations.load(Ordering::Relaxed);
        let delta = iters_after.saturating_sub(iters_before);
        assert!(
            delta <= 2,
            "watch loop busy-spun while saturated with 10 workspaces (iterations delta = {delta})"
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            MAX_CONCURRENT_WATCH_POLLS,
            "must never exceed MAX_CONCURRENT_WATCH_POLLS concurrent polls"
        );

        drop(streams);
        drop(backend);
        server_task.abort();
    }
}
