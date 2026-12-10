//! Workspace-partitioned S3-compatible blind object storage driver (HLR §2, §4, §6; Story #28).
//!
//! [`S3StorageBackend`] implements [`StorageBackend`] directly over S3-compatible REST APIs
//! (AWS S3, `MinIO`, Ceph RGW) using AWS Signature Version 4 (`AWS4-HMAC-SHA256`) authentication
//! with zero vendor lock-in and zero dependency on `veil-crypto`.
//!
//! # Zero-Knowledge Blind-Storage Guarantees
//! - Object keys are strictly `<workspace-id>/<blob-id>` (or `<sanitized-prefix>/<workspace-id>/<blob-id>`).
//! - Every uploaded object uses `Content-Type: application/octet-stream` with zero custom
//!   `x-amz-meta-*` headers, zero `Content-Disposition` headers, and zero plaintext filenames.
//! - Credentials are wrapped in [`SecretString`] (zeroized on drop) and redacted from all
//!   [`core::fmt::Debug`] output.
//! - TLS (`https://`) is enforced by default (including `https_only(true)` on the HTTP client
//!   to prevent redirect downgrades); plaintext `http://` requires explicit local-testing opt-in.
//! - Strict workspace mount isolation: unmounted workspaces are never queried, listed, or watched.
//! - Large encrypted blobs stream via multipart upload (configurable part size ≥ 5 MiB) and
//!   cleanly abort in-flight multipart uploads on stream, transport, or precondition failure so
//!   zero orphan parts remain on the object store.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use reqwest::header::{
    CONTENT_LENGTH, CONTENT_TYPE, ETAG, HOST, HeaderMap, HeaderName, HeaderValue, IF_MATCH,
    IF_NONE_MATCH, LAST_MODIFIED,
};
use reqwest::{Client, Method, Response, StatusCode, Url};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::http_bounds::{
    BoundedErrorBody, MAX_STORAGE_CONTROL_BODY_BYTES, MAX_STORAGE_ERROR_BODY_BYTES,
    MAX_STORAGE_LIST_ITEMS, MAX_STORAGE_LIST_PAGE_BYTES, MAX_STORAGE_LIST_PAGES,
    MAX_STORAGE_LIST_TOTAL_BYTES, read_error_body_bounded, read_response_text_bounded,
};
use crate::mock::DEFAULT_EVENT_CAPACITY;
use crate::sync::{WorkspaceEventBroker, wake_all};
use crate::{
    AsyncByteStream, BLOB_CONTENT_TYPE, BlobAddress, BlobHydrationState, BlobId, BlobMetadata,
    BlobObject, BlobStream, BoxFuture, ConflictDetail, StorageBackend, StorageError, SyncEvent,
    SyncEventStream, SyncState, VersionToken, WorkspaceId, WriteCondition,
};

/// S3 minimum multipart upload part size (5 MiB) enforced by AWS S3, `MinIO`, and Ceph RGW.
pub const MIN_S3_MULTIPART_PART_SIZE: usize = 5 * 1024 * 1024;

/// Default streaming multipart upload part size (8 MiB).
pub const DEFAULT_S3_MULTIPART_PART_SIZE: usize = 8 * 1024 * 1024;

/// Maximum number of parts permitted in a single S3 multipart upload.
pub const MAX_S3_MULTIPART_PARTS: usize = 10_000;

/// Maximum number of `ListObjectsV2` pages followed in a single workspace listing pass.
pub const MAX_S3_LIST_PAGES: usize = MAX_STORAGE_LIST_PAGES;

/// Default background polling interval for [`StorageBackend::watch_sync_state`] (2 seconds).
pub const DEFAULT_S3_WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// Maximum exponential backoff interval for background sync polling after consecutive errors (60 seconds).
pub const MAX_S3_WATCH_BACKOFF: Duration = Duration::from_secs(60);

/// Default per-request HTTP timeout for bounded S3 control/metadata calls and per-read idle stall timeout (60 seconds).
pub const DEFAULT_S3_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Default TCP/TLS connection timeout for S3 API calls (10 seconds).
pub const DEFAULT_S3_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// AWS Signature Version 4 signing algorithm identifier.
const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// AWS Signature Version 4 service scope for S3-compatible APIs.
const SIGV4_SERVICE: &str = "s3";

/// AWS Signature Version 4 scope terminator.
const SIGV4_TERMINATOR: &str = "aws4_request";

/// SHA-256 hex digest of an empty byte slice.
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// S3 XML namespace for `CompleteMultipartUpload` requests.
const S3_XML_NAMESPACE: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// Zeroized secret string wrapper that redacts its contents in all [`fmt::Debug`] output.
///
/// Used for S3 secret access keys and temporary STS session tokens so credential material
/// is scrubbed from memory on drop and never printed in logs or diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps a secret string value so it is zeroized on drop and redacted in `Debug`.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Exposes the underlying secret string slice for signing operations.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Returns `true` if the underlying secret string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// AWS Signature Version 4 credentials for authenticating against an S3-compatible store.
///
/// All credential fields are redacted in [`fmt::Debug`] output, and secret material is
/// zeroized on drop via [`SecretString`].
#[derive(Clone, PartialEq, Eq)]
pub struct S3Credentials {
    access_key_id: Zeroizing<String>,
    secret_access_key: SecretString,
    session_token: Option<SecretString>,
}

impl S3Credentials {
    /// Creates static access-key credentials for `SigV4` request signing.
    #[must_use]
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<SecretString>,
    ) -> Self {
        Self {
            access_key_id: Zeroizing::new(access_key_id.into()),
            secret_access_key: secret_access_key.into(),
            session_token: None,
        }
    }

    /// Attaches an optional temporary STS session token (`x-amz-security-token`).
    #[must_use]
    pub fn with_session_token(mut self, token: impl Into<SecretString>) -> Self {
        self.session_token = Some(token.into());
        self
    }

    /// Returns the access key identifier.
    #[must_use]
    pub fn access_key_id(&self) -> &str {
        self.access_key_id.as_str()
    }

    /// Returns a reference to the secret access key wrapper.
    #[must_use]
    pub const fn secret_access_key(&self) -> &SecretString {
        &self.secret_access_key
    }

    /// Returns the optional temporary session token wrapper.
    #[must_use]
    pub const fn session_token(&self) -> Option<&SecretString> {
        self.session_token.as_ref()
    }
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

/// Configuration for [`S3StorageBackend`].
///
/// Enforces TLS (`https://`) by default, validates bucket/region/prefix/part-size bounds,
/// and redacts credentials in [`fmt::Debug`] output.
#[derive(Clone, PartialEq, Eq)]
pub struct S3StorageConfig {
    /// Custom S3-compatible endpoint URL (e.g. `https://s3.us-east-1.amazonaws.com`,
    /// `https://minio.internal:9000`, or `http://127.0.0.1:9000` with `allow_insecure_http`).
    pub endpoint: String,
    /// Target S3 bucket name hosting workspace-partitioned opaque blobs.
    pub bucket: String,
    /// Signing region (e.g. `"us-east-1"`).
    pub region: String,
    /// `SigV4` credentials (redacted in `Debug`, zeroized on drop).
    pub credentials: S3Credentials,
    /// Optional sanitized key prefix prepended before `<workspace-id>/<blob-id>`.
    pub key_prefix: Option<String>,
    /// Use path-style addressing (`<endpoint>/<bucket>/<key>`) instead of virtual-hosted
    /// style (`<scheme>://<bucket>.<host>/<key>`). Required for most MinIO/Ceph RGW/local setups.
    pub force_path_style: bool,
    /// Explicit opt-in allowing plaintext `http://` endpoints for local testing only.
    /// Defaults to `false` (TLS `https://` strictly enforced).
    pub allow_insecure_http: bool,
    /// Optional custom PEM-encoded CA certificate for self-signed enterprise TLS endpoints.
    pub custom_ca_pem: Option<Vec<u8>>,
    /// Multipart upload part size in bytes (must be ≥ [`MIN_S3_MULTIPART_PART_SIZE`], i.e. 5 MiB).
    pub multipart_part_size: usize,
    /// Per-workspace bounded sync-event broadcast ring-buffer capacity.
    pub event_capacity: usize,
    /// Background polling interval for [`StorageBackend::watch_sync_state`].
    pub watch_interval: Duration,
    /// Per-request HTTP timeout.
    pub request_timeout: Duration,
    /// TCP/TLS connection timeout.
    pub connect_timeout: Duration,
}

impl fmt::Debug for S3StorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3StorageConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("credentials", &self.credentials)
            .field("key_prefix", &self.key_prefix)
            .field("force_path_style", &self.force_path_style)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("has_custom_ca_pem", &self.custom_ca_pem.is_some())
            .field("multipart_part_size", &self.multipart_part_size)
            .field("event_capacity", &self.event_capacity)
            .field("watch_interval", &self.watch_interval)
            .field("request_timeout", &self.request_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl S3StorageConfig {
    /// Creates a new TLS-enforcing [`S3StorageConfig`] with sensible defaults.
    #[must_use]
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        region: impl Into<String>,
        credentials: S3Credentials,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            bucket: bucket.into(),
            region: region.into(),
            credentials,
            key_prefix: None,
            force_path_style: false,
            allow_insecure_http: false,
            custom_ca_pem: None,
            multipart_part_size: DEFAULT_S3_MULTIPART_PART_SIZE,
            event_capacity: DEFAULT_EVENT_CAPACITY,
            watch_interval: DEFAULT_S3_WATCH_INTERVAL,
            request_timeout: DEFAULT_S3_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_S3_CONNECT_TIMEOUT,
        }
    }

    /// Sets an optional opaque key prefix placed before `<workspace-id>/<blob-id>`.
    #[must_use]
    pub fn with_key_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.key_prefix = Some(prefix.into());
        self
    }

    /// Enables or disables path-style S3 addressing (`<endpoint>/<bucket>/<key>`).
    #[must_use]
    pub const fn with_force_path_style(mut self, force_path_style: bool) -> Self {
        self.force_path_style = force_path_style;
        self
    }

    /// Explicitly opts in (or out) of plaintext `http://` endpoints for local testing.
    ///
    /// Production deployments MUST keep this `false` so TLS (`https://`) is enforced.
    #[must_use]
    pub const fn with_allow_insecure_http(mut self, allow_insecure_http: bool) -> Self {
        self.allow_insecure_http = allow_insecure_http;
        self
    }

    /// Attaches a custom PEM-encoded CA certificate for enterprise self-signed TLS endpoints.
    #[must_use]
    pub fn with_custom_ca_pem(mut self, pem: Vec<u8>) -> Self {
        self.custom_ca_pem = Some(pem);
        self
    }

    /// Configures the multipart upload part size in bytes (validated to be ≥ 5 MiB).
    #[must_use]
    pub const fn with_multipart_part_size(mut self, part_size: usize) -> Self {
        self.multipart_part_size = part_size;
        self
    }

    /// Configures the per-workspace sync-event broadcast ring-buffer capacity.
    #[must_use]
    pub fn with_event_capacity(mut self, capacity: usize) -> Self {
        self.event_capacity = capacity.max(1);
        self
    }

    /// Configures the background change-observation polling interval (clamped to ≥ 5 ms).
    #[must_use]
    pub fn with_watch_interval(mut self, interval: Duration) -> Self {
        self.watch_interval = interval.max(Duration::from_millis(5));
        self
    }

    /// Configures the per-request HTTP timeout.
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

    /// Validates endpoint TLS policy, bucket name, region, credentials, sanitized prefix,
    /// and multipart part size bounds.
    pub fn validate(&self) -> Result<(), StorageError> {
        let _ = self.validated_parts()?;
        Ok(())
    }

    /// Computes the validated S3 object key (`<workspace-id>/<blob-id>` or
    /// `<sanitized-prefix>/<workspace-id>/<blob-id>`) for `address`.
    pub fn object_key(&self, address: &BlobAddress) -> Result<String, StorageError> {
        let prefix = sanitize_key_prefix(self.key_prefix.as_deref())?;
        Ok(address.s3_key(prefix.as_deref()))
    }

    fn validated_parts(&self) -> Result<(Url, Option<String>), StorageError> {
        let endpoint_url = validate_endpoint_url(&self.endpoint, self.allow_insecure_http)?;
        validate_bucket_name(&self.bucket)?;
        validate_region(&self.region)?;
        validate_credentials(&self.credentials)?;
        let sanitized_prefix = sanitize_key_prefix(self.key_prefix.as_deref())?;

        if self.multipart_part_size < MIN_S3_MULTIPART_PART_SIZE {
            return Err(StorageError::BackendUnavailable(format!(
                "S3 multipart_part_size ({} bytes) must be at least {MIN_S3_MULTIPART_PART_SIZE} bytes (5 MiB)",
                self.multipart_part_size
            )));
        }

        if self.request_timeout.is_zero() || self.connect_timeout.is_zero() {
            return Err(StorageError::BackendUnavailable(
                "S3 request_timeout and connect_timeout must be non-zero".to_owned(),
            ));
        }

        Ok((endpoint_url, sanitized_prefix))
    }
}

fn validate_endpoint_url(endpoint: &str, allow_insecure_http: bool) -> Result<Url, StorageError> {
    let url = Url::parse(endpoint).map_err(|err| {
        StorageError::BackendUnavailable(format!("invalid S3 endpoint URL `{endpoint}`: {err}"))
    })?;

    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            return Err(StorageError::BackendUnavailable(
                "plaintext http:// S3 endpoint rejected by TLS policy; use https:// or explicitly set allow_insecure_http(true) for local testing".to_owned(),
            ));
        }
        other => {
            return Err(StorageError::BackendUnavailable(format!(
                "unsupported S3 endpoint URL scheme `{other}`; expected https"
            )));
        }
    }

    if url.host_str().is_none() {
        return Err(StorageError::BackendUnavailable(
            "S3 endpoint URL must include a valid host".to_owned(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(StorageError::BackendUnavailable(
            "S3 endpoint URL must not embed credentials".to_owned(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(StorageError::BackendUnavailable(
            "S3 endpoint URL must not contain query parameters or fragments".to_owned(),
        ));
    }

    Ok(url)
}

fn validate_bucket_name(bucket: &str) -> Result<(), StorageError> {
    if bucket.len() < 3 || bucket.len() > 63 {
        return Err(StorageError::BackendUnavailable(format!(
            "invalid S3 bucket name `{bucket}`: must be 3..=63 characters"
        )));
    }
    let bytes = bucket.as_bytes();
    let valid_ends = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let valid_chars = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'.');
    if !valid_ends || !valid_chars || bucket.contains("..") {
        return Err(StorageError::BackendUnavailable(format!(
            "invalid S3 bucket name `{bucket}`: must contain only lowercase ASCII letters, digits, `-`, or `.` without `..`"
        )));
    }
    Ok(())
}

fn validate_region(region: &str) -> Result<(), StorageError> {
    if region.is_empty()
        || region.len() > 64
        || !region
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(StorageError::BackendUnavailable(format!(
            "invalid S3 signing region `{region}`"
        )));
    }
    Ok(())
}

fn validate_credentials(credentials: &S3Credentials) -> Result<(), StorageError> {
    if credentials.access_key_id().trim().is_empty() {
        return Err(StorageError::BackendUnavailable(
            "S3 access_key_id must not be empty".to_owned(),
        ));
    }
    if credentials.secret_access_key().is_empty() {
        return Err(StorageError::BackendUnavailable(
            "S3 secret_access_key must not be empty".to_owned(),
        ));
    }
    if let Some(token) = credentials.session_token()
        && token.is_empty()
    {
        return Err(StorageError::BackendUnavailable(
            "S3 session_token must not be empty when provided".to_owned(),
        ));
    }
    Ok(())
}

fn sanitize_key_prefix(raw: Option<&str>) -> Result<Option<String>, StorageError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut segments = Vec::new();
    for segment in trimmed.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(StorageError::BackendUnavailable(format!(
                "invalid S3 key_prefix `{raw}`: prefix segments must be opaque ASCII alphanumeric, `-`, or `_`"
            )));
        }
        segments.push(segment);
    }
    Ok(Some(segments.join("/")))
}

#[derive(Debug)]
struct WorkspaceSnapshot {
    blobs: BTreeMap<BlobId, BlobMetadata>,
    sync_state: SyncState,
    mutation_epoch: u64,
    consecutive_poll_errors: u32,
}

impl WorkspaceSnapshot {
    const fn new() -> Self {
        Self {
            blobs: BTreeMap::new(),
            sync_state: SyncState::Synced,
            mutation_epoch: 0,
            consecutive_poll_errors: 0,
        }
    }
}

#[derive(Debug)]
struct MountedWorkspace {
    workspace_id: WorkspaceId,
    snapshot: Mutex<WorkspaceSnapshot>,
    broker: WorkspaceEventBroker,
}

struct WatcherDropGuard {
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for WatcherDropGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct S3Inner {
    config: S3StorageConfig,
    endpoint_url: Url,
    sanitized_prefix: Option<String>,
    client: Client,
    workspaces: RwLock<BTreeMap<WorkspaceId, Arc<MountedWorkspace>>>,
    watcher_started: AtomicBool,
    shutdown_rx: watch::Receiver<bool>,
    nudge_notify: Arc<Notify>,
}

impl fmt::Debug for S3Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mounted_count = self
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("S3Inner")
            .field("endpoint", &self.config.endpoint)
            .field("bucket", &self.config.bucket)
            .field("region", &self.config.region)
            .field("key_prefix", &self.sanitized_prefix)
            .field("force_path_style", &self.config.force_path_style)
            .field("mounted_workspaces", &mounted_count)
            .finish_non_exhaustive()
    }
}

/// Workspace-partitioned S3-compatible blind object store driver implementing [`StorageBackend`].
///
/// Cloning [`S3StorageBackend`] produces a lightweight handle sharing the same HTTP connection
/// pool, mounted workspace registry, and background change-observation watcher. When the last
/// handle drops, the background polling watcher terminates cleanly.
#[derive(Clone)]
pub struct S3StorageBackend {
    inner: Arc<S3Inner>,
    _watcher_guard: Arc<WatcherDropGuard>,
}

impl fmt::Debug for S3StorageBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3StorageBackend")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl S3StorageBackend {
    /// Creates a new [`S3StorageBackend`] after validating TLS policy, bucket, region,
    /// credentials, sanitized prefix, and multipart upload part size.
    ///
    /// No remote workspaces are queried or watched until explicitly mounted via
    /// [`StorageBackend::mount_workspace`].
    pub fn new(config: S3StorageConfig) -> Result<Self, StorageError> {
        let (endpoint_url, sanitized_prefix) = config.validated_parts()?;

        // Use per-read idle stall timeout (`read_timeout`) on the shared client so
        // multi-GiB streaming downloads/uploads are not aborted by a fixed wall-clock cap
        // while bytes are actively flowing; bounded control/metadata calls additionally
        // apply `.timeout(config.request_timeout)` per request.
        let mut builder = Client::builder()
            .connect_timeout(config.connect_timeout)
            .read_timeout(config.request_timeout)
            .https_only(!config.allow_insecure_http)
            .redirect(reqwest::redirect::Policy::none());

        if let Some(ref pem) = config.custom_ca_pem {
            let cert = reqwest::Certificate::from_pem(pem).map_err(|err| {
                StorageError::BackendUnavailable(format!(
                    "invalid custom S3 CA PEM certificate: {err}"
                ))
            })?;
            builder = builder.add_root_certificate(cert);
        }

        let client = builder.build().map_err(|err| {
            StorageError::BackendUnavailable(format!("failed to initialize S3 HTTP client: {err}"))
        })?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let nudge_notify = Arc::new(Notify::new());

        let inner = Arc::new(S3Inner {
            config,
            endpoint_url,
            sanitized_prefix,
            client,
            workspaces: RwLock::new(BTreeMap::new()),
            watcher_started: AtomicBool::new(false),
            shutdown_rx,
            nudge_notify,
        });

        Ok(Self {
            inner,
            _watcher_guard: Arc::new(WatcherDropGuard { shutdown_tx }),
        })
    }

    /// Returns a reference to the validated [`S3StorageConfig`].
    #[must_use]
    pub fn config(&self) -> &S3StorageConfig {
        &self.inner.config
    }

    /// Computes the exact blind S3 object key (`<workspace-id>/<blob-id>` or
    /// `<prefix>/<workspace-id>/<blob-id>`) for `address`.
    #[must_use]
    pub fn object_key(&self, address: &BlobAddress) -> String {
        address.s3_key(self.inner.sanitized_prefix.as_deref())
    }

    /// Fetches blind metadata (`HeadObject`) for an opaque blob without downloading
    /// ciphertext bytes.
    ///
    /// Returns [`StorageError::WorkspaceNotMounted`] if `address.workspace_id` is not mounted
    /// and [`StorageError::NotFound`] if the object does not exist.
    pub async fn head_blob(&self, address: &BlobAddress) -> Result<BlobMetadata, StorageError> {
        let _mounted = self.inner.get_mounted(&address.workspace_id)?;
        self.inner.head_object_remote(address).await
    }

    /// Performs an explicit metadata-only remote listing reconciliation pass (`ListObjectsV2`)
    /// on `workspace_id`, emitting normalized [`SyncEvent`]s for remote additions, `ETag` updates,
    /// deletions, or offline/recovery posture transitions.
    pub async fn reconcile_workspace(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Vec<SyncEvent>, StorageError> {
        let mounted = self.inner.get_mounted(workspace_id)?;
        let (events, _) = reconcile_mounted_workspace(&self.inner, &mounted).await;
        Ok(events)
    }

    fn ensure_watcher_started(&self) {
        if self.inner.watcher_started.load(Ordering::Acquire) {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current()
            && !self.inner.watcher_started.swap(true, Ordering::AcqRel)
        {
            let weak_inner = Arc::downgrade(&self.inner);
            let interval = self
                .inner
                .config
                .watch_interval
                .max(Duration::from_millis(5));
            let shutdown_rx = self.inner.shutdown_rx.clone();
            let nudge_notify = Arc::clone(&self.inner.nudge_notify);

            handle.spawn(async move {
                run_s3_watch_loop(weak_inner, interval, shutdown_rx, nudge_notify).await;
            });
        }
    }
}

impl StorageBackend for S3StorageBackend {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            // Fast path: mounting an already-mounted workspace is idempotent.
            {
                let guard = self
                    .inner
                    .workspaces
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                if guard.contains_key(workspace_id) {
                    return Ok(());
                }
            }

            // Seed initial blind metadata snapshot strictly scoped to `workspace_id/`.
            let initial_blobs = self.inner.list_workspace_remote(workspace_id).await?;
            let mut snapshot = WorkspaceSnapshot::new();
            for meta in initial_blobs {
                snapshot.blobs.insert(meta.id.clone(), meta);
            }

            let mounted = Arc::new(MountedWorkspace {
                workspace_id: workspace_id.clone(),
                snapshot: Mutex::new(snapshot),
                broker: WorkspaceEventBroker::new(
                    workspace_id.clone(),
                    self.inner.config.event_capacity,
                ),
            });

            {
                let mut guard = self
                    .inner
                    .workspaces
                    .write()
                    .unwrap_or_else(PoisonError::into_inner);
                if guard.contains_key(workspace_id) {
                    return Ok(());
                }
                guard.insert(workspace_id.clone(), mounted);
            }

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
                wake_all(mounted.broker.close_locked());
                self.inner.nudge_notify.notify_one();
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
            let _mounted = self.inner.get_mounted(&address.workspace_id)?;
            let key = self.object_key(address);

            let resp = self
                .inner
                .send_signed_transfer(Method::GET, Some(&key), &[], &[], Bytes::new())
                .await?;

            let status = resp.status();
            if status == StatusCode::OK {
                let metadata = parse_object_headers_metadata(address, resp.headers())?;
                let stream = BlobStream::from_stream(S3ResponseStream::new(resp));
                return Ok(BlobObject::new(metadata, stream));
            }

            let err_body = read_s3_error_text(resp).await;
            Err(map_s3_error_response(status, &err_body, Some(address)))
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
                .put_blob_atomic_inner(&mounted, address, stream, condition)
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
            let key = self.object_key(address);

            // Standard S3 DELETE returns 204 even for missing objects; HEAD first so
            // `StorageBackend::delete_blob` deterministically returns `NotFound` when absent
            // and surfaces stale-version conflicts cleanly before mutating remote state.
            let existing = match self.inner.head_object_remote(address).await {
                Ok(meta) => meta,
                Err(StorageError::NotFound { .. }) => {
                    return Err(StorageError::NotFound {
                        workspace_id: address.workspace_id.as_str().to_owned(),
                        blob_id: address.blob_id.as_str().to_owned(),
                    });
                }
                Err(err) => return Err(err),
            };

            if let Some(expected) = expected_version
                && &existing.version != expected
            {
                publish_conflict_event(
                    &mounted,
                    &address.blob_id,
                    Some(expected.clone()),
                    Some(existing.version.clone()),
                );
                return Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: Some(expected.as_str().to_owned()),
                    actual: Some(existing.version.as_str().to_owned()),
                });
            }

            // Re-verify workspace is still mounted before issuing remote mutation.
            if !self.inner.is_current_mount(&address.workspace_id, &mounted) {
                return Err(StorageError::WorkspaceNotMounted(
                    address.workspace_id.as_str().to_owned(),
                ));
            }

            let mut extra_headers: Vec<(HeaderName, String)> = Vec::new();
            if let Some(expected) = expected_version {
                extra_headers.push((IF_MATCH, format_etag_header(expected)));
            }

            let resp = self
                .inner
                .send_signed_control(
                    Method::DELETE,
                    Some(&key),
                    &[],
                    &extra_headers,
                    Bytes::new(),
                )
                .await?;
            let status = resp.status();

            if status == StatusCode::NO_CONTENT || status == StatusCode::OK {
                record_local_delete(&mounted, &address.blob_id, Some(existing.version));
                return Ok(());
            }

            if status == StatusCode::PRECONDITION_FAILED || status == StatusCode::CONFLICT {
                let actual = self.inner.fetch_current_version_best_effort(address).await;
                publish_conflict_event(
                    &mounted,
                    &address.blob_id,
                    expected_version.cloned(),
                    actual.clone(),
                );
                return Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: expected_version.map(|tok| tok.as_str().to_owned()),
                    actual: actual.map(|tok| tok.as_str().to_owned()),
                });
            }

            let err_body = read_s3_error_text(resp).await;
            Err(map_s3_error_response(status, &err_body, Some(address)))
        })
    }

    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        Box::pin(async move {
            let _mounted = self.inner.get_mounted(workspace_id)?;
            self.inner.list_workspace_remote(workspace_id).await
        })
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        Box::pin(async move {
            let mounted = self.inner.get_mounted(workspace_id)?;
            let stream = mounted.broker.subscribe();
            self.ensure_watcher_started();
            self.inner.nudge_notify.notify_one();
            Ok(stream)
        })
    }
}

impl S3Inner {
    fn get_mounted(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Arc<MountedWorkspace>, StorageError> {
        self.workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(workspace_id)
            .cloned()
            .ok_or_else(|| StorageError::WorkspaceNotMounted(workspace_id.as_str().to_owned()))
    }

    fn is_current_mount(
        &self,
        workspace_id: &WorkspaceId,
        mounted: &Arc<MountedWorkspace>,
    ) -> bool {
        self.workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(workspace_id)
            .is_some_and(|current| Arc::ptr_eq(current, mounted))
    }

    fn object_key(&self, address: &BlobAddress) -> String {
        address.s3_key(self.sanitized_prefix.as_deref())
    }

    fn workspace_list_prefix(&self, workspace_id: &WorkspaceId) -> String {
        match self.sanitized_prefix.as_deref() {
            Some(prefix) => format!("{prefix}/{}/", workspace_id.as_str()),
            None => format!("{}/", workspace_id.as_str()),
        }
    }

    async fn head_object_remote(
        &self,
        address: &BlobAddress,
    ) -> Result<BlobMetadata, StorageError> {
        let key = self.object_key(address);
        let resp = self
            .send_signed_control(Method::HEAD, Some(&key), &[], &[], Bytes::new())
            .await?;

        let status = resp.status();
        if status == StatusCode::OK {
            return parse_object_headers_metadata(address, resp.headers());
        }
        if status == StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
            });
        }

        let err_body = read_s3_error_text(resp).await;
        Err(map_s3_error_response(status, &err_body, Some(address)))
    }

    async fn fetch_current_version_best_effort(
        &self,
        address: &BlobAddress,
    ) -> Option<VersionToken> {
        self.head_object_remote(address)
            .await
            .ok()
            .map(|meta| meta.version)
    }

    async fn list_workspace_remote(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Vec<BlobMetadata>, StorageError> {
        let ws_prefix = self.workspace_list_prefix(workspace_id);
        let mut blobs: BTreeMap<BlobId, BlobMetadata> = BTreeMap::new();
        let mut continuation_token: Option<String> = None;
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();
        let mut pages = 0_usize;
        let mut inspected_items = 0_usize;
        let mut cumulative_bytes = 0_usize;

        loop {
            if pages >= MAX_S3_LIST_PAGES {
                return Err(StorageError::BackendUnavailable(format!(
                    "S3 ListObjectsV2 exceeded maximum page limit ({MAX_S3_LIST_PAGES}) for workspace `{workspace_id}`"
                )));
            }
            pages += 1;

            let mut query: Vec<(&str, &str)> = vec![
                ("delimiter", "/"),
                ("list-type", "2"),
                ("prefix", ws_prefix.as_str()),
            ];
            if let Some(ref token) = continuation_token {
                query.push(("continuation-token", token.as_str()));
            }

            let resp = self
                .send_signed_control(Method::GET, None, &query, &[], Bytes::new())
                .await?;
            let status = resp.status();
            if status != StatusCode::OK {
                let err_body = read_s3_error_text(resp).await;
                return Err(map_s3_error_response(status, &err_body, None));
            }

            let body = read_response_text_bounded(
                resp,
                MAX_STORAGE_LIST_PAGE_BYTES,
                "S3 ListObjectsV2 XML response",
            )
            .await?;
            cumulative_bytes = cumulative_bytes.saturating_add(body.len());
            if cumulative_bytes > MAX_STORAGE_LIST_TOTAL_BYTES {
                return Err(StorageError::BackendUnavailable(format!(
                    "S3 ListObjectsV2 exceeded cumulative byte budget ({MAX_STORAGE_LIST_TOTAL_BYTES}) for workspace `{workspace_id}`"
                )));
            }

            let page = parse_list_objects_v2_xml(&body)?;
            inspected_items = inspected_items.saturating_add(page.contents.len());
            if inspected_items > MAX_STORAGE_LIST_ITEMS {
                return Err(StorageError::BackendUnavailable(format!(
                    "S3 ListObjectsV2 exceeded maximum item limit ({MAX_STORAGE_LIST_ITEMS}) for workspace `{workspace_id}`"
                )));
            }
            for item in page.contents {
                let Some(remainder) = item.key.strip_prefix(&ws_prefix) else {
                    continue;
                };
                if remainder.is_empty() || remainder.contains('/') {
                    continue;
                }
                let Ok(blob_id) = BlobId::new(remainder) else {
                    continue;
                };
                let version = normalize_etag(&item.etag)?;
                let updated_at_ms =
                    parse_s3_timestamp_ms(&item.last_modified).unwrap_or_else(now_epoch_ms);
                let meta = BlobMetadata {
                    workspace_id: workspace_id.clone(),
                    id: blob_id.clone(),
                    size_bytes: item.size,
                    version,
                    updated_at_ms,
                    hydration: BlobHydrationState::Hydrated,
                };
                blobs.insert(blob_id, meta);
            }

            if page.is_truncated {
                let Some(next) = page.next_continuation_token.filter(|t| !t.is_empty()) else {
                    return Err(StorageError::BackendUnavailable(
                        "S3 ListObjectsV2 returned IsTruncated=true without NextContinuationToken"
                            .to_owned(),
                    ));
                };
                if !seen_tokens.insert(next.clone()) {
                    return Err(StorageError::BackendUnavailable(format!(
                        "S3 ListObjectsV2 returned cyclic or non-progressing NextContinuationToken for workspace `{workspace_id}`"
                    )));
                }
                continuation_token = Some(next);
            } else {
                break;
            }
        }

        Ok(blobs.into_values().collect())
    }

    async fn put_blob_atomic_inner(
        self: &Arc<Self>,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        mut stream: BlobStream,
        condition: WriteCondition,
    ) -> Result<BlobMetadata, StorageError> {
        let part_size = self.config.multipart_part_size;
        let mut first_part = Vec::new();
        let mut overflow: Option<Vec<u8>> = None;

        // Stream into a bounded `part_size` window so payloads <= `part_size` use a single
        // atomic PUT while larger blobs seamlessly spill into streaming multipart upload.
        while let Some(chunk_res) = stream.next_chunk().await {
            let chunk = chunk_res?;
            if chunk.is_empty() {
                continue;
            }
            first_part.extend_from_slice(&chunk);
            if first_part.len() > part_size {
                overflow = Some(first_part.split_off(part_size));
                break;
            }
        }

        if !self.is_current_mount(&address.workspace_id, mounted) {
            return Err(StorageError::WorkspaceNotMounted(
                address.workspace_id.as_str().to_owned(),
            ));
        }

        match overflow {
            None => {
                self.put_single_part(mounted, address, first_part, &condition)
                    .await
            }
            Some(spill) => {
                self.put_multipart_streaming(
                    mounted, address, first_part, spill, stream, &condition,
                )
                .await
            }
        }
    }

    async fn put_single_part(
        &self,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        payload: Vec<u8>,
        condition: &WriteCondition,
    ) -> Result<BlobMetadata, StorageError> {
        let key = self.object_key(address);
        let size_bytes = u64::try_from(payload.len()).unwrap_or(u64::MAX);

        let mut headers = vec![(CONTENT_TYPE, BLOB_CONTENT_TYPE.to_owned())];
        append_write_condition_headers(&mut headers, condition);

        let resp = self
            .send_signed_transfer(Method::PUT, Some(&key), &[], &headers, Bytes::from(payload))
            .await?;
        let status = resp.status();

        if status == StatusCode::OK || status == StatusCode::CREATED {
            let etag_raw = resp
                .headers()
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    StorageError::BackendUnavailable(format!(
                        "S3 PutObject response for `{address}` omitted ETag header"
                    ))
                })?;
            let version = normalize_etag(etag_raw)?;
            let updated_at_ms = resp
                .headers()
                .get(LAST_MODIFIED)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_s3_timestamp_ms)
                .unwrap_or_else(now_epoch_ms);

            let meta = BlobMetadata {
                workspace_id: address.workspace_id.clone(),
                id: address.blob_id.clone(),
                size_bytes,
                version,
                updated_at_ms,
                hydration: BlobHydrationState::Hydrated,
            };
            record_local_put(mounted, &meta);
            return Ok(meta);
        }

        let body = read_s3_error_text(resp).await;
        if is_conditional_put_conflict(status, &body, condition) {
            return Err(self.handle_put_conflict(mounted, address, condition).await);
        }

        Err(map_s3_error_response(status, &body, Some(address)))
    }

    async fn put_multipart_streaming(
        self: &Arc<Self>,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        first_part: Vec<u8>,
        spill: Vec<u8>,
        stream: BlobStream,
        condition: &WriteCondition,
    ) -> Result<BlobMetadata, StorageError> {
        // Fast-fail optimistic concurrency check before initiating a multipart upload so
        // stale writers avoid uploading multi-megabyte parts unnecessarily.
        self.fast_check_multipart_precondition(mounted, address, condition)
            .await?;

        let key = self.object_key(address);
        let upload_id = self.create_multipart_upload(&key, address).await?;
        let mut abort_guard =
            MultipartAbortGuard::new(Arc::clone(self), key.clone(), upload_id.clone());

        let outcome = self
            .stream_and_complete_multipart(
                mounted, address, &key, &upload_id, first_part, spill, stream, condition,
            )
            .await;

        match outcome {
            Ok(meta) => {
                abort_guard.disarm();
                record_local_put(mounted, &meta);
                Ok(meta)
            }
            Err(err) => {
                // Deterministically abort the multipart upload before returning so no orphan
                // parts are left behind on the S3 server.
                abort_guard.abort_now().await;
                if matches!(err, StorageError::Conflict { .. }) {
                    return Err(self.handle_put_conflict(mounted, address, condition).await);
                }
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn stream_and_complete_multipart(
        &self,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        key: &str,
        upload_id: &str,
        first_part: Vec<u8>,
        spill: Vec<u8>,
        mut stream: BlobStream,
        condition: &WriteCondition,
    ) -> Result<BlobMetadata, StorageError> {
        let part_size = self.config.multipart_part_size;
        let mut completed_parts: Vec<(u32, String)> = Vec::new();
        let mut total_bytes = u64::try_from(first_part.len()).unwrap_or(u64::MAX);

        let initial_etag = self
            .upload_part(key, upload_id, 1, Bytes::from(first_part), address)
            .await?;
        completed_parts.push((1, initial_etag));

        let mut current_part = spill;
        let mut next_part_number: u32 = 2;

        loop {
            while current_part.len() >= part_size {
                ensure_part_number_in_bounds(next_part_number)?;
                let remainder = current_part.split_off(part_size);
                let chunk_len = u64::try_from(current_part.len()).unwrap_or(u64::MAX);
                let uploaded_etag = self
                    .upload_part(
                        key,
                        upload_id,
                        next_part_number,
                        Bytes::from(current_part),
                        address,
                    )
                    .await?;
                total_bytes = total_bytes.saturating_add(chunk_len);
                completed_parts.push((next_part_number, uploaded_etag));
                next_part_number = next_part_number.saturating_add(1);
                current_part = remainder;
            }

            match stream.next_chunk().await {
                Some(Ok(chunk)) => {
                    if !chunk.is_empty() {
                        current_part.extend_from_slice(&chunk);
                    }
                }
                Some(Err(err)) => return Err(err),
                None => break,
            }
        }

        if !current_part.is_empty() {
            ensure_part_number_in_bounds(next_part_number)?;
            let chunk_len = u64::try_from(current_part.len()).unwrap_or(u64::MAX);
            let final_etag = self
                .upload_part(
                    key,
                    upload_id,
                    next_part_number,
                    Bytes::from(current_part),
                    address,
                )
                .await?;
            total_bytes = total_bytes.saturating_add(chunk_len);
            completed_parts.push((next_part_number, final_etag));
        }

        // Re-verify workspace mount before committing the multipart upload.
        if !self.is_current_mount(&address.workspace_id, mounted) {
            return Err(StorageError::WorkspaceNotMounted(
                address.workspace_id.as_str().to_owned(),
            ));
        }

        let version = self
            .complete_multipart_upload(key, upload_id, &completed_parts, condition, address)
            .await?;

        Ok(BlobMetadata {
            workspace_id: address.workspace_id.clone(),
            id: address.blob_id.clone(),
            size_bytes: total_bytes,
            version,
            updated_at_ms: now_epoch_ms(),
            hydration: BlobHydrationState::Hydrated,
        })
    }

    async fn fast_check_multipart_precondition(
        &self,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        condition: &WriteCondition,
    ) -> Result<(), StorageError> {
        match condition {
            WriteCondition::Any => Ok(()),
            WriteCondition::IfNotExists => match self.head_object_remote(address).await {
                Ok(existing) => {
                    publish_conflict_event(
                        mounted,
                        &address.blob_id,
                        None,
                        Some(existing.version.clone()),
                    );
                    Err(StorageError::Conflict {
                        workspace_id: address.workspace_id.as_str().to_owned(),
                        blob_id: address.blob_id.as_str().to_owned(),
                        expected: None,
                        actual: Some(existing.version.as_str().to_owned()),
                    })
                }
                Err(StorageError::NotFound { .. }) => Ok(()),
                Err(err) => Err(err),
            },
            WriteCondition::IfMatch(expected) => match self.head_object_remote(address).await {
                Ok(existing) if &existing.version == expected => Ok(()),
                Ok(existing) => {
                    publish_conflict_event(
                        mounted,
                        &address.blob_id,
                        Some(expected.clone()),
                        Some(existing.version.clone()),
                    );
                    Err(StorageError::Conflict {
                        workspace_id: address.workspace_id.as_str().to_owned(),
                        blob_id: address.blob_id.as_str().to_owned(),
                        expected: Some(expected.as_str().to_owned()),
                        actual: Some(existing.version.as_str().to_owned()),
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
            },
        }
    }

    async fn create_multipart_upload(
        &self,
        key: &str,
        address: &BlobAddress,
    ) -> Result<String, StorageError> {
        let headers = vec![(CONTENT_TYPE, BLOB_CONTENT_TYPE.to_owned())];
        let resp = self
            .send_signed_control(
                Method::POST,
                Some(key),
                &[("uploads", "")],
                &headers,
                Bytes::new(),
            )
            .await?;
        let status = resp.status();
        if status != StatusCode::OK {
            let err_body = read_s3_error_text(resp).await;
            return Err(map_s3_error_response(status, &err_body, Some(address)));
        }

        let body = read_response_text_bounded(
            resp,
            MAX_STORAGE_CONTROL_BODY_BYTES,
            "S3 CreateMultipartUpload response",
        )
        .await?;

        extract_xml_tag(&body, "UploadId")
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                StorageError::BackendUnavailable(format!(
                    "S3 CreateMultipartUpload response for `{address}` omitted <UploadId>"
                ))
            })
    }

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        payload: Bytes,
        address: &BlobAddress,
    ) -> Result<String, StorageError> {
        let part_num_str = part_number.to_string();
        let query = [
            ("partNumber", part_num_str.as_str()),
            ("uploadId", upload_id),
        ];

        let resp = self
            .send_signed_transfer(Method::PUT, Some(key), &query, &[], payload)
            .await?;
        let status = resp.status();

        if status == StatusCode::OK {
            let etag = resp
                .headers()
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StorageError::BackendUnavailable(format!(
                        "S3 UploadPart #{part_number} for `{address}` omitted ETag header"
                    ))
                })?;
            return Ok(etag.to_owned());
        }

        let err_body = read_s3_error_text(resp).await;
        Err(map_s3_error_response(status, &err_body, Some(address)))
    }

    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
        condition: &WriteCondition,
        address: &BlobAddress,
    ) -> Result<VersionToken, StorageError> {
        let xml_body = build_complete_multipart_xml(parts);
        let mut headers = vec![(CONTENT_TYPE, "application/xml".to_owned())];
        append_write_condition_headers(&mut headers, condition);

        let resp = self
            .send_signed_control(
                Method::POST,
                Some(key),
                &[("uploadId", upload_id)],
                &headers,
                Bytes::from(xml_body),
            )
            .await?;
        let status = resp.status();
        let header_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        if status != StatusCode::OK {
            let err_body = read_s3_error_text(resp).await;
            if is_conditional_put_conflict(status, &err_body, condition) {
                return Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: match condition {
                        WriteCondition::IfMatch(tok) => Some(tok.as_str().to_owned()),
                        WriteCondition::Any | WriteCondition::IfNotExists => None,
                    },
                    actual: None,
                });
            }
            return Err(map_s3_error_response(status, &err_body, Some(address)));
        }

        let body = read_response_text_bounded(
            resp,
            MAX_STORAGE_CONTROL_BODY_BYTES,
            "S3 CompleteMultipartUpload response",
        )
        .await?;

        // Per S3 specification, CompleteMultipartUpload can return HTTP 200 OK with an
        // `<Error>` XML body if server-side assembly fails.
        if body.contains("<Error>") || body.contains("<Error ") {
            let code = extract_xml_tag(&body, "Code").unwrap_or_else(|| "InternalError".to_owned());
            let msg = extract_xml_tag(&body, "Message").unwrap_or_default();
            if is_conditional_put_error_code(&code, condition) {
                return Err(StorageError::Conflict {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                    expected: match condition {
                        WriteCondition::IfMatch(tok) => Some(tok.as_str().to_owned()),
                        WriteCondition::Any | WriteCondition::IfNotExists => None,
                    },
                    actual: None,
                });
            }
            return Err(StorageError::BackendUnavailable(format!(
                "S3 CompleteMultipartUpload failed ({code}): {msg}"
            )));
        }

        let raw_etag = extract_xml_tag(&body, "ETag")
            .or(header_etag)
            .ok_or_else(|| {
                StorageError::BackendUnavailable(format!(
                    "S3 CompleteMultipartUpload response for `{address}` omitted ETag"
                ))
            })?;
        normalize_etag(&raw_etag)
    }

    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) {
        let res = self
            .send_signed_control(
                Method::DELETE,
                Some(key),
                &[("uploadId", upload_id)],
                &[],
                Bytes::new(),
            )
            .await;
        if let Err(err) = res {
            tracing::warn!(
                object_key = %key,
                upload_id = %upload_id,
                error = %err,
                "failed to abort S3 multipart upload cleanly"
            );
        }
    }

    async fn handle_put_conflict(
        &self,
        mounted: &Arc<MountedWorkspace>,
        address: &BlobAddress,
        condition: &WriteCondition,
    ) -> StorageError {
        let actual = self.fetch_current_version_best_effort(address).await;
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
            expected: expected_tok.map(|tok| tok.as_str().to_owned()),
            actual: actual.map(|tok| tok.as_str().to_owned()),
        }
    }

    /// Sends a bounded control/metadata S3 request enforcing a per-request total timeout.
    async fn send_signed_control(
        &self,
        method: Method,
        object_key: Option<&str>,
        query_params: &[(&str, &str)],
        extra_headers: &[(HeaderName, String)],
        body: Bytes,
    ) -> Result<Response, StorageError> {
        self.send_signed_inner(
            method,
            object_key,
            query_params,
            extra_headers,
            body,
            Some(self.config.request_timeout),
        )
        .await
    }

    /// Sends a data-transfer S3 request (streaming GET / object PUT / part PUT) relying
    /// on the client's `connect_timeout` and per-read `read_timeout` rather than a total wall-clock cap.
    async fn send_signed_transfer(
        &self,
        method: Method,
        object_key: Option<&str>,
        query_params: &[(&str, &str)],
        extra_headers: &[(HeaderName, String)],
        body: Bytes,
    ) -> Result<Response, StorageError> {
        self.send_signed_inner(method, object_key, query_params, extra_headers, body, None)
            .await
    }

    async fn send_signed_inner(
        &self,
        method: Method,
        object_key: Option<&str>,
        query_params: &[(&str, &str)],
        extra_headers: &[(HeaderName, String)],
        body: Bytes,
        total_timeout: Option<Duration>,
    ) -> Result<Response, StorageError> {
        let target = build_s3_request_target(
            &self.endpoint_url,
            &self.config.bucket,
            self.config.force_path_style,
            object_key,
            query_params,
        )?;

        let payload_hash = if body.is_empty() {
            EMPTY_SHA256_HEX.to_owned()
        } else {
            hex::encode(Sha256::digest(&body))
        };

        let now = Utc::now();
        let signed = sign_sigv4_request(
            &method,
            &target.canonical_uri,
            &target.canonical_query,
            &target.host_header,
            &payload_hash,
            extra_headers,
            &self.config.credentials,
            &self.config.region,
            now,
        )?;

        let mut req = self.client.request(method, &target.full_url);
        if let Some(timeout) = total_timeout {
            req = req.timeout(timeout);
        }
        for (name, value) in signed.headers {
            req = req.header(name, value);
        }
        if !body.is_empty() {
            req = req.body(body);
        }

        req.send()
            .await
            .map_err(|err| map_reqwest_transport_error(&err))
    }
}

struct MultipartAbortGuard {
    inner: Arc<S3Inner>,
    key: String,
    upload_id: String,
    armed: bool,
}

impl MultipartAbortGuard {
    const fn new(inner: Arc<S3Inner>, key: String, upload_id: String) -> Self {
        Self {
            inner,
            key,
            upload_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    async fn abort_now(&mut self) {
        if self.armed {
            self.armed = false;
            self.inner
                .abort_multipart_upload(&self.key, &self.upload_id)
                .await;
        }
    }
}

impl Drop for MultipartAbortGuard {
    fn drop(&mut self) {
        if self.armed
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            self.armed = false;
            let inner = Arc::clone(&self.inner);
            let key = self.key.clone();
            let upload_id = self.upload_id.clone();
            handle.spawn(async move {
                inner.abort_multipart_upload(&key, &upload_id).await;
            });
        }
    }
}

type NextChunkFuture =
    Pin<Box<dyn Future<Output = (Response, Result<Option<Bytes>, reqwest::Error>)> + Send>>;

enum S3ReadState {
    Idle(Option<Response>),
    Reading(NextChunkFuture),
    Done,
}

/// Streaming [`AsyncByteStream`] backed directly by an HTTP [`reqwest::Response`].
///
/// Pulls chunks incrementally from the underlying socket via [`Response::chunk`] without
/// buffering the entire encrypted blob in memory.
struct S3ResponseStream {
    state: S3ReadState,
}

impl S3ResponseStream {
    const fn new(response: Response) -> Self {
        Self {
            state: S3ReadState::Idle(Some(response)),
        }
    }
}

impl AsyncByteStream for S3ResponseStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>> {
        loop {
            match &mut self.state {
                S3ReadState::Done => return Poll::Ready(None),
                S3ReadState::Idle(slot) => {
                    let Some(mut response) = slot.take() else {
                        self.state = S3ReadState::Done;
                        return Poll::Ready(None);
                    };
                    let fut: NextChunkFuture = Box::pin(async move {
                        let res = response.chunk().await;
                        (response, res)
                    });
                    self.state = S3ReadState::Reading(fut);
                }
                S3ReadState::Reading(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready((response, Ok(Some(bytes)))) => {
                        if bytes.is_empty() {
                            self.state = S3ReadState::Idle(Some(response));
                            continue;
                        }
                        self.state = S3ReadState::Idle(Some(response));
                        return Poll::Ready(Some(Ok(bytes.to_vec())));
                    }
                    Poll::Ready((_, Ok(None))) => {
                        self.state = S3ReadState::Done;
                        return Poll::Ready(None);
                    }
                    Poll::Ready((_, Err(err))) => {
                        self.state = S3ReadState::Done;
                        return Poll::Ready(Some(Err(StorageError::StreamError(format!(
                            "failed reading S3 object byte stream: {err}"
                        )))));
                    }
                },
            }
        }
    }
}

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
    let cap = MAX_S3_WATCH_BACKOFF.max(base_interval);
    base_interval.saturating_mul(factor).min(cap)
}

async fn run_s3_watch_loop(
    weak_inner: Weak<S3Inner>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
    nudge_notify: Arc<Notify>,
) {
    let mut next_poll_at: BTreeMap<WorkspaceId, Instant> = BTreeMap::new();

    loop {
        if *shutdown_rx.borrow_and_update() {
            return;
        }
        let Some(inner) = weak_inner.upgrade() else {
            return;
        };

        let subscribed_workspaces: Vec<Arc<MountedWorkspace>> = inner
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|ws| ws.broker.has_subscribers())
            .cloned()
            .collect();

        // Prune schedules for workspaces that were unmounted or lost all subscribers.
        next_poll_at.retain(|ws_id, _| {
            subscribed_workspaces
                .iter()
                .any(|ws| &ws.workspace_id == ws_id)
        });

        if subscribed_workspaces.is_empty() {
            drop(inner);
            tokio::select! {
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
                () = nudge_notify.notified() => {}
            }
            continue;
        }

        let now = Instant::now();
        let mut due_workspaces = Vec::new();
        for mounted in &subscribed_workspaces {
            let due = *next_poll_at
                .entry(mounted.workspace_id.clone())
                .or_insert_with(|| now + interval);
            if now >= due {
                due_workspaces.push(Arc::clone(mounted));
            }
        }

        for mounted in due_workspaces {
            if *shutdown_rx.borrow_and_update() {
                return;
            }
            let (_, status) = reconcile_mounted_workspace(&inner, &mounted).await;
            let finished = Instant::now();
            match status {
                ReconcileStatus::Ok => {
                    next_poll_at.insert(mounted.workspace_id.clone(), finished + interval);
                }
                ReconcileStatus::Error { consecutive_errors } => {
                    let backoff = compute_watch_backoff(interval, consecutive_errors);
                    next_poll_at.insert(mounted.workspace_id.clone(), finished + backoff);
                }
                ReconcileStatus::StaleEpoch => {
                    // Schedule a prompt follow-up pass after discarding a stale listing.
                    let retry_delay = interval.min(Duration::from_millis(10));
                    next_poll_at.insert(mounted.workspace_id.clone(), finished + retry_delay);
                }
                ReconcileStatus::Unmounted => {
                    next_poll_at.remove(&mounted.workspace_id);
                }
            }
        }
        drop(inner);

        if *shutdown_rx.borrow_and_update() {
            return;
        }

        let Some(earliest_due) = next_poll_at.values().copied().min() else {
            continue;
        };

        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            () = nudge_notify.notified() => {}
            () = tokio::time::sleep_until(earliest_due) => {}
        }
    }
}

async fn reconcile_mounted_workspace(
    inner: &S3Inner,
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

    let list_res = inner.list_workspace_remote(&mounted.workspace_id).await;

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

        apply_reconcile_result(mounted, &mut snap, list_res, ts, &mut emitted, &mut wakers)
    };

    wake_all(wakers);
    (emitted, status)
}

fn apply_reconcile_result(
    mounted: &MountedWorkspace,
    snap: &mut WorkspaceSnapshot,
    list_res: Result<Vec<BlobMetadata>, StorageError>,
    ts: u64,
    emitted: &mut Vec<SyncEvent>,
    wakers: &mut Vec<Waker>,
) -> ReconcileStatus {
    match list_res {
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
        Ok(remote_list) => {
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

            let mut next_blobs: BTreeMap<BlobId, BlobMetadata> = BTreeMap::new();
            for meta in remote_list {
                let changed = match snap.blobs.get(&meta.id) {
                    None => true,
                    Some(prev) => {
                        prev.version != meta.version || prev.size_bytes != meta.size_bytes
                    }
                };
                if changed {
                    let (evt, w) = mounted.broker.publish_locked(
                        Some(meta.id.clone()),
                        SyncState::Synced,
                        Some(meta.version.clone()),
                        None,
                        ts,
                    );
                    emitted.push(evt);
                    wakers.extend(w);
                }
                next_blobs.insert(meta.id.clone(), meta);
            }

            for old_id in snap.blobs.keys() {
                if !next_blobs.contains_key(old_id) {
                    let (evt, w) = mounted.broker.publish_locked(
                        Some(old_id.clone()),
                        SyncState::Synced,
                        None,
                        None,
                        ts,
                    );
                    emitted.push(evt);
                    wakers.extend(w);
                }
            }

            snap.blobs = next_blobs;
            ReconcileStatus::Ok
        }
    }
}

fn record_local_put(mounted: &MountedWorkspace, meta: &BlobMetadata) {
    let ts = now_epoch_ms();
    let wakers = {
        let mut snap = mounted
            .snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prev = snap.blobs.get(&meta.id).map(|m| m.version.clone());
        snap.blobs.insert(meta.id.clone(), meta.clone());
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
        let _ = snap.blobs.remove(blob_id);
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

fn ensure_part_number_in_bounds(part_number: u32) -> Result<(), StorageError> {
    let max_parts = u32::try_from(MAX_S3_MULTIPART_PARTS).unwrap_or(10_000);
    if part_number == 0 || part_number > max_parts {
        return Err(StorageError::StreamError(format!(
            "S3 multipart upload exceeded maximum of {MAX_S3_MULTIPART_PARTS} parts"
        )));
    }
    Ok(())
}

fn append_write_condition_headers(
    headers: &mut Vec<(HeaderName, String)>,
    condition: &WriteCondition,
) {
    match condition {
        WriteCondition::Any => {}
        WriteCondition::IfNotExists => {
            headers.push((IF_NONE_MATCH, "*".to_owned()));
        }
        WriteCondition::IfMatch(token) => {
            headers.push((IF_MATCH, format_etag_header(token)));
        }
    }
}

fn format_etag_header(token: &VersionToken) -> String {
    let bare = token.as_str().trim_matches('"');
    format!("\"{bare}\"")
}

fn normalize_etag(raw: &str) -> Result<VersionToken, StorageError> {
    let trimmed = raw.trim();
    let without_weak = trimmed.strip_prefix("W/").unwrap_or(trimmed);
    let stripped = without_weak.trim_matches('"');
    VersionToken::new(stripped)
}

fn parse_object_headers_metadata(
    address: &BlobAddress,
    headers: &HeaderMap,
) -> Result<BlobMetadata, StorageError> {
    let etag_raw = headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            StorageError::BackendUnavailable(format!(
                "S3 response for `{address}` omitted ETag header"
            ))
        })?;
    let version = normalize_etag(etag_raw)?;

    let size_bytes = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    let updated_at_ms = headers
        .get(LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_s3_timestamp_ms)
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

fn parse_s3_timestamp_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return u64::try_from(dt.timestamp_millis()).ok();
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        return u64::try_from(dt.timestamp_millis()).ok();
    }
    None
}

fn map_reqwest_transport_error(err: &reqwest::Error) -> StorageError {
    if err.is_connect() || err.is_timeout() {
        StorageError::Offline(format!("S3 endpoint unreachable: {err}"))
    } else if err.is_body() || err.is_decode() {
        StorageError::StreamError(format!("S3 HTTP body error: {err}"))
    } else {
        StorageError::Io(format!("S3 transport error: {err}"))
    }
}

fn is_conditional_put_error_code(code: &str, condition: &WriteCondition) -> bool {
    matches!(code, "PreconditionFailed" | "ConditionalRequestConflict")
        || (matches!(condition, WriteCondition::IfMatch(_))
            && matches!(code, "NoSuchKey" | "NotFound"))
}

fn is_conditional_put_conflict(status: StatusCode, body: &str, condition: &WriteCondition) -> bool {
    if status == StatusCode::PRECONDITION_FAILED || status == StatusCode::CONFLICT {
        return true;
    }
    let code = extract_xml_tag(body, "Code");
    if let Some(ref c) = code
        && is_conditional_put_error_code(c, condition)
    {
        return true;
    }
    // Per AWS S3 Conditional Writes specification, PutObject / CompleteMultipartUpload
    // with `If-Match` returns HTTP 404 (`NoSuchKey`) when the target object does not exist.
    // Exclude non-key 404s such as `NoSuchBucket` or `NoSuchUpload`.
    status == StatusCode::NOT_FOUND
        && matches!(condition, WriteCondition::IfMatch(_))
        && code.is_none()
}

fn map_s3_error_response(
    status: StatusCode,
    body: &str,
    address: Option<&BlobAddress>,
) -> StorageError {
    let code = extract_xml_tag(body, "Code");
    let message = extract_xml_tag(body, "Message");

    let is_object_not_found = matches!(code.as_deref(), Some("NoSuchKey" | "NotFound"))
        || (status == StatusCode::NOT_FOUND && code.is_none());
    if is_object_not_found && let Some(addr) = address {
        return StorageError::NotFound {
            workspace_id: addr.workspace_id.as_str().to_owned(),
            blob_id: addr.blob_id.as_str().to_owned(),
        };
    }

    if (status == StatusCode::PRECONDITION_FAILED
        || status == StatusCode::CONFLICT
        || matches!(
            code.as_deref(),
            Some("PreconditionFailed" | "ConditionalRequestConflict")
        ))
        && let Some(addr) = address
    {
        return StorageError::Conflict {
            workspace_id: addr.workspace_id.as_str().to_owned(),
            blob_id: addr.blob_id.as_str().to_owned(),
            expected: None,
            actual: None,
        };
    }

    let detail = match (code, message) {
        (Some(c), Some(m)) if !m.is_empty() => format!("S3 HTTP {} ({c}): {m}", status.as_u16()),
        (Some(c), _) => format!("S3 HTTP {} ({c})", status.as_u16()),
        (None, Some(m)) if !m.is_empty() => format!("S3 HTTP {}: {m}", status.as_u16()),
        _ => format!("S3 HTTP {}", status.as_u16()),
    };

    StorageError::BackendUnavailable(detail)
}

struct S3RequestTarget {
    full_url: String,
    canonical_uri: String,
    canonical_query: String,
    host_header: String,
}

fn build_s3_request_target(
    endpoint_url: &Url,
    bucket: &str,
    force_path_style: bool,
    object_key: Option<&str>,
    query_params: &[(&str, &str)],
) -> Result<S3RequestTarget, StorageError> {
    let scheme = endpoint_url.scheme();
    let base_host = endpoint_url.host_str().ok_or_else(|| {
        StorageError::BackendUnavailable("S3 endpoint URL missing host".to_owned())
    })?;

    let effective_host = if force_path_style {
        base_host.to_owned()
    } else {
        format!("{bucket}.{base_host}")
    };

    let default_port = match scheme {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    };
    let port_suffix = match endpoint_url.port() {
        Some(port) if Some(port) != default_port => format!(":{port}"),
        _ => String::new(),
    };
    let host_header = format!("{effective_host}{port_suffix}");

    // `endpoint_url.path()` is already percent-encoded by `url::Url::parse`; decode each
    // segment once before re-encoding per SigV4 RFC 3986 rules to avoid double-encoding `%`.
    let base_path = endpoint_url.path().trim_end_matches('/');
    let mut path_segments: Vec<String> = Vec::new();
    if !base_path.is_empty() {
        for seg in base_path.trim_start_matches('/').split('/') {
            if !seg.is_empty() {
                let decoded = percent_decode_bytes(seg);
                path_segments.push(sigv4_uri_encode_bytes(&decoded, true));
            }
        }
    }
    if force_path_style {
        path_segments.push(sigv4_uri_encode(bucket, true));
    }
    if let Some(key) = object_key {
        for seg in key.split('/') {
            path_segments.push(sigv4_uri_encode(seg, true));
        }
    }

    let canonical_uri = if path_segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", path_segments.join("/"))
    };

    let mut encoded_query: Vec<(String, String)> = query_params
        .iter()
        .map(|(k, v)| (sigv4_uri_encode(k, true), sigv4_uri_encode(v, true)))
        .collect();
    encoded_query.sort();

    let canonical_query = encoded_query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let full_url = if canonical_query.is_empty() {
        format!("{scheme}://{host_header}{canonical_uri}")
    } else {
        format!("{scheme}://{host_header}{canonical_uri}?{canonical_query}")
    };

    Ok(S3RequestTarget {
        full_url,
        canonical_uri,
        canonical_query,
        host_header,
    })
}

struct SignedHeadersOutput {
    headers: Vec<(HeaderName, HeaderValue)>,
}

#[allow(clippy::too_many_arguments)]
fn sign_sigv4_request(
    method: &Method,
    canonical_uri: &str,
    canonical_query: &str,
    host_header: &str,
    payload_sha256_hex: &str,
    extra_headers: &[(HeaderName, String)],
    credentials: &S3Credentials,
    region: &str,
    timestamp: DateTime<Utc>,
) -> Result<SignedHeadersOutput, StorageError> {
    let amz_date = timestamp.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = timestamp.format("%Y%m%d").to_string();

    let mut canonical_map: BTreeMap<String, String> = BTreeMap::new();
    canonical_map.insert("host".to_owned(), normalize_header_value(host_header));
    canonical_map.insert(
        "x-amz-content-sha256".to_owned(),
        payload_sha256_hex.to_owned(),
    );
    canonical_map.insert("x-amz-date".to_owned(), amz_date.clone());

    if let Some(session_token) = credentials.session_token() {
        canonical_map.insert(
            "x-amz-security-token".to_owned(),
            normalize_header_value(session_token.expose_secret()),
        );
    }

    for (name, value) in extra_headers {
        canonical_map.insert(
            name.as_str().to_ascii_lowercase(),
            normalize_header_value(value),
        );
    }

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(canonical_map.len());
    for (name, value) in &canonical_map {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(value);
        canonical_headers.push('\n');
        signed_header_names.push(name.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let canonical_request = format!(
        "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256_hex}",
        method.as_str()
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

    let credential_scope = format!("{date_stamp}/{region}/{SIGV4_SERVICE}/{SIGV4_TERMINATOR}");
    let string_to_sign =
        format!("{SIGV4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let signing_key = derive_sigv4_signing_key(
        credentials.secret_access_key().expose_secret(),
        &date_stamp,
        region,
        SIGV4_SERVICE,
    );
    let signature =
        hex::encode(hmac_sha256(signing_key.as_slice(), string_to_sign.as_bytes()).as_slice());

    let authorization = format!(
        "{SIGV4_ALGORITHM} Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key_id()
    );

    let mut out_headers: Vec<(HeaderName, HeaderValue)> =
        Vec::with_capacity(extra_headers.len() + 5);
    out_headers.push((HOST, to_header_value(host_header, "host")?));
    out_headers.push((
        HeaderName::from_static("x-amz-content-sha256"),
        to_header_value(payload_sha256_hex, "x-amz-content-sha256")?,
    ));
    out_headers.push((
        HeaderName::from_static("x-amz-date"),
        to_header_value(&amz_date, "x-amz-date")?,
    ));
    if let Some(session_token) = credentials.session_token() {
        let mut token_val = to_header_value(session_token.expose_secret(), "x-amz-security-token")?;
        token_val.set_sensitive(true);
        out_headers.push((HeaderName::from_static("x-amz-security-token"), token_val));
    }
    for (name, value) in extra_headers {
        out_headers.push((name.clone(), to_header_value(value, name.as_str())?));
    }
    let mut auth_val = to_header_value(&authorization, "authorization")?;
    auth_val.set_sensitive(true);
    out_headers.push((reqwest::header::AUTHORIZATION, auth_val));

    Ok(SignedHeadersOutput {
        headers: out_headers,
    })
}

fn to_header_value(value: &str, name: &str) -> Result<HeaderValue, StorageError> {
    HeaderValue::from_str(value).map_err(|err| {
        StorageError::BackendUnavailable(format!("invalid S3 HTTP header `{name}`: {err}"))
    })
}

fn normalize_header_value(value: &str) -> String {
    let trimmed = value.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn derive_sigv4_signing_key(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let k_secret = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(k_date.as_slice(), region.as_bytes());
    let k_service = hmac_sha256(k_region.as_slice(), service.as_bytes());
    hmac_sha256(k_service.as_slice(), SIGV4_TERMINATOR.as_bytes())
}

/// Pure-safe RFC 2104 HMAC-SHA256 using `sha2::Sha256` with zeroized key pads.
fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    const BLOCK_SIZE: usize = 64;

    let mut key_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&outer_digest);
    out
}

/// Decodes `%XX` percent-encoded sequences once into raw bytes.
fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = core::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// AWS `SigV4` RFC 3986 URI percent-encoding over raw bytes.
fn sigv4_uri_encode_bytes(input: &[u8], encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(input.len());
    for &byte in input {
        let is_unreserved = byte.is_ascii_alphanumeric()
            || byte == b'-'
            || byte == b'_'
            || byte == b'.'
            || byte == b'~'
            || (!encode_slash && byte == b'/');
        if is_unreserved {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    encoded
}

/// AWS `SigV4` RFC 3986 URI percent-encoding.
fn sigv4_uri_encode(input: &str, encode_slash: bool) -> String {
    sigv4_uri_encode_bytes(input.as_bytes(), encode_slash)
}

fn build_complete_multipart_xml(parts: &[(u32, String)]) -> String {
    let mut xml = format!("<CompleteMultipartUpload xmlns=\"{S3_XML_NAMESPACE}\">");
    for (part_number, etag) in parts {
        let quoted = if etag.starts_with('"') && etag.ends_with('"') {
            etag.clone()
        } else {
            format!("\"{}\"", etag.trim_matches('"'))
        };
        xml.push_str("<Part><PartNumber>");
        xml.push_str(&part_number.to_string());
        xml.push_str("</PartNumber><ETag>");
        xml.push_str(&xml_escape(&quoted));
        xml.push_str("</ETag></Part>");
    }
    xml.push_str("</CompleteMultipartUpload>");
    xml
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

async fn read_s3_error_text(resp: Response) -> String {
    match read_error_body_bounded(resp, MAX_STORAGE_ERROR_BODY_BYTES).await {
        BoundedErrorBody::Complete(bytes) => String::from_utf8(bytes).unwrap_or_default(),
        BoundedErrorBody::OversizedOrUnavailable => String::new(),
    }
}

fn decode_xml_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            u32::from_str_radix(&entity[2..], 16)
                .ok()
                .and_then(char::from_u32)
        }
        _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
        _ => None,
    }
}

fn xml_unescape(input: &str) -> String {
    // Bounded single-pass lookahead: supported named/numeric entities are <= 16 bytes
    // between `&` and `;`, and scanning stops immediately on `&` or non-entity bytes.
    const MAX_ENTITY_BODY_LEN: usize = 16;

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0_usize;
    let mut plain_start = 0_usize;

    while i < bytes.len() {
        if bytes[i] != b'&' {
            i += 1;
            continue;
        }
        let body_start = i + 1;
        let scan_limit = bytes.len().min(body_start + MAX_ENTITY_BODY_LEN);
        let mut semi_pos = None;
        let mut j = body_start;
        while j < scan_limit {
            let b = bytes[j];
            if b == b';' {
                semi_pos = Some(j);
                break;
            }
            if b == b'&' || !(b.is_ascii_alphanumeric() || b == b'#') {
                break;
            }
            j += 1;
        }
        if let Some(semi) = semi_pos
            && let Some(ch) = decode_xml_entity(&input[body_start..semi])
        {
            out.push_str(&input[plain_start..i]);
            out.push(ch);
            i = semi + 1;
            plain_start = i;
            continue;
        }
        i += 1;
    }
    out.push_str(&input[plain_start..]);
    out
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut search_from = 0;

    while let Some(rel_start) = xml[search_from..].find(&open_prefix) {
        let start = search_from + rel_start;
        let after_name = start + open_prefix.len();
        let next_byte = xml.as_bytes().get(after_name).copied();
        match next_byte {
            Some(b'>') => {
                let content_start = after_name + 1;
                let end = xml[content_start..].find(&close_tag)? + content_start;
                return Some(xml_unescape(&xml[content_start..end]));
            }
            Some(b' ' | b'\t' | b'\r' | b'\n') => {
                let gt_rel = xml[after_name..].find('>')?;
                let gt_pos = after_name + gt_rel;
                if xml.as_bytes().get(gt_pos.saturating_sub(1)) == Some(&b'/') {
                    return Some(String::new());
                }
                let content_start = gt_pos + 1;
                let end = xml[content_start..].find(&close_tag)? + content_start;
                return Some(xml_unescape(&xml[content_start..end]));
            }
            Some(b'/') if xml.as_bytes().get(after_name + 1) == Some(&b'>') => {
                return Some(String::new());
            }
            _ => {
                search_from = after_name;
            }
        }
    }
    None
}

fn extract_all_xml_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut blocks = Vec::new();
    let mut cursor = 0;

    while let Some(rel_start) = xml[cursor..].find(&open_prefix) {
        let start = cursor + rel_start;
        let after_name = start + open_prefix.len();
        let next_byte = xml.as_bytes().get(after_name).copied();
        let content_start = match next_byte {
            Some(b'>') => after_name + 1,
            Some(b' ' | b'\t' | b'\r' | b'\n') => {
                let Some(gt_rel) = xml[after_name..].find('>') else {
                    break;
                };
                let gt_pos = after_name + gt_rel;
                if xml.as_bytes().get(gt_pos.saturating_sub(1)) == Some(&b'/') {
                    cursor = gt_pos + 1;
                    continue;
                }
                gt_pos + 1
            }
            _ => {
                cursor = after_name;
                continue;
            }
        };
        let Some(end_rel) = xml[content_start..].find(&close_tag) else {
            break;
        };
        let content_end = content_start + end_rel;
        blocks.push(&xml[content_start..content_end]);
        cursor = content_end + close_tag.len();
    }

    blocks
}

#[derive(Debug, PartialEq, Eq)]
struct ListObjectEntry {
    key: String,
    etag: String,
    size: u64,
    last_modified: String,
}

#[derive(Debug, PartialEq, Eq)]
struct ListObjectsV2Page {
    contents: Vec<ListObjectEntry>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

fn parse_list_objects_v2_xml(xml: &str) -> Result<ListObjectsV2Page, StorageError> {
    if xml.contains("<Error>") || xml.contains("<Error ") {
        let code = extract_xml_tag(xml, "Code").unwrap_or_else(|| "Unknown".to_owned());
        let msg = extract_xml_tag(xml, "Message").unwrap_or_default();
        return Err(StorageError::BackendUnavailable(format!(
            "S3 ListObjectsV2 XML error ({code}): {msg}"
        )));
    }

    let is_truncated =
        extract_xml_tag(xml, "IsTruncated").is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let next_continuation_token = extract_xml_tag(xml, "NextContinuationToken")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let mut contents = Vec::new();
    for block in extract_all_xml_blocks(xml, "Contents") {
        let Some(key) = extract_xml_tag(block, "Key") else {
            continue;
        };
        let etag = extract_xml_tag(block, "ETag").unwrap_or_default();
        let size = extract_xml_tag(block, "Size")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let last_modified = extract_xml_tag(block, "LastModified").unwrap_or_default();
        contents.push(ListObjectEntry {
            key,
            etag,
            size,
            last_modified,
        });
    }

    Ok(ListObjectsV2Page {
        contents,
        is_truncated,
        next_continuation_token,
    })
}

fn now_epoch_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn test_creds() -> S3Credentials {
        S3Credentials::new(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        )
    }

    #[test]
    fn tls_policy_rejects_plaintext_http_unless_explicitly_opted_in() {
        let http_default = S3StorageConfig::new(
            "http://127.0.0.1:9000",
            "veil-blobs",
            "us-east-1",
            test_creds(),
        );
        let err = S3StorageBackend::new(http_default.clone()).unwrap_err();
        assert!(
            err.to_string().contains("plaintext http://"),
            "unexpected error: {err}"
        );

        let http_opt_in = http_default.with_allow_insecure_http(true);
        assert!(http_opt_in.validate().is_ok());
        assert!(S3StorageBackend::new(http_opt_in).is_ok());

        let https_cfg = S3StorageConfig::new(
            "https://s3.us-east-1.amazonaws.com",
            "veil-blobs",
            "us-east-1",
            test_creds(),
        );
        assert!(https_cfg.validate().is_ok());
        assert!(S3StorageBackend::new(https_cfg).is_ok());

        // Unsupported schemes and embedded credentials are always rejected.
        for bad_endpoint in [
            "ftp://minio.local:9000",
            "https://user:pass@s3.amazonaws.com",
            "https://s3.amazonaws.com?foo=bar",
            "https://s3.amazonaws.com#frag",
        ] {
            let cfg = S3StorageConfig::new(bad_endpoint, "veil-blobs", "us-east-1", test_creds())
                .with_allow_insecure_http(true);
            assert!(
                cfg.validate().is_err(),
                "expected `{bad_endpoint}` to be rejected"
            );
        }
    }

    #[test]
    fn config_validation_enforces_part_size_bucket_region_prefix_and_credentials() {
        let too_small = S3StorageConfig::new(
            "https://s3.us-east-1.amazonaws.com",
            "veil-blobs",
            "us-east-1",
            test_creds(),
        )
        .with_multipart_part_size(MIN_S3_MULTIPART_PART_SIZE - 1);
        assert!(too_small.validate().is_err());

        let exact_min = S3StorageConfig::new(
            "https://s3.us-east-1.amazonaws.com",
            "veil-blobs",
            "us-east-1",
            test_creds(),
        )
        .with_multipart_part_size(MIN_S3_MULTIPART_PART_SIZE);
        assert!(exact_min.validate().is_ok());

        for bad_bucket in [
            "ab",
            "UPPERCASE",
            "-leading",
            "trailing-",
            "has..dots",
            "a/b",
        ] {
            let cfg = S3StorageConfig::new(
                "https://s3.us-east-1.amazonaws.com",
                bad_bucket,
                "us-east-1",
                test_creds(),
            );
            assert!(cfg.validate().is_err(), "bucket `{bad_bucket}` should fail");
        }

        for bad_prefix in [
            "../escape",
            "org/has space",
            "org/report.docx",
            "org//double",
        ] {
            let cfg = S3StorageConfig::new(
                "https://s3.us-east-1.amazonaws.com",
                "veil-blobs",
                "us-east-1",
                test_creds(),
            )
            .with_key_prefix(bad_prefix);
            assert!(cfg.validate().is_err(), "prefix `{bad_prefix}` should fail");
        }

        let valid_prefix = S3StorageConfig::new(
            "https://s3.us-east-1.amazonaws.com",
            "veil-blobs",
            "us-east-1",
            test_creds(),
        )
        .with_key_prefix("/org-vault/tenant_1/");
        assert!(valid_prefix.validate().is_ok());
        let addr = BlobAddress::new(
            WorkspaceId::new("ws_01").unwrap(),
            BlobId::new("blob_01").unwrap(),
        );
        assert_eq!(
            valid_prefix.object_key(&addr).unwrap(),
            "org-vault/tenant_1/ws_01/blob_01"
        );

        let empty_secret = S3StorageConfig::new(
            "https://s3.us-east-1.amazonaws.com",
            "veil-blobs",
            "us-east-1",
            S3Credentials::new("AKIA123", ""),
        );
        assert!(empty_secret.validate().is_err());
    }

    #[test]
    fn debug_redacts_secret_string_credentials_config_and_backend() {
        let secret = SecretString::new("super-secret-access-key-999");
        let token = SecretString::new("sts-session-token-xyz");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert!(!format!("{secret:?}").contains("super-secret"));

        let creds = S3Credentials::new("AKIA_TEST_ACCESS_KEY", secret).with_session_token(token);
        let creds_dbg = format!("{creds:?}");
        assert!(creds_dbg.contains("[REDACTED]"));
        assert!(!creds_dbg.contains("AKIA_TEST_ACCESS_KEY"));
        assert!(!creds_dbg.contains("super-secret-access-key-999"));
        assert!(!creds_dbg.contains("sts-session-token-xyz"));

        let cfg = S3StorageConfig::new(
            "https://minio.corp.example:9000",
            "veil-blobs",
            "us-east-1",
            creds,
        );
        let cfg_dbg = format!("{cfg:?}");
        assert!(cfg_dbg.contains("[REDACTED]"));
        assert!(!cfg_dbg.contains("AKIA_TEST_ACCESS_KEY"));
        assert!(!cfg_dbg.contains("super-secret-access-key-999"));
        assert!(!cfg_dbg.contains("sts-session-token-xyz"));

        let backend = S3StorageBackend::new(cfg).unwrap();
        let backend_dbg = format!("{backend:?}");
        assert!(!backend_dbg.contains("AKIA_TEST_ACCESS_KEY"));
        assert!(!backend_dbg.contains("super-secret-access-key-999"));
        assert!(!backend_dbg.contains("sts-session-token-xyz"));
    }

    #[test]
    fn path_style_and_virtual_hosted_urls_build_correctly() {
        let endpoint = Url::parse("https://s3.us-east-1.amazonaws.com").unwrap();

        let vh = build_s3_request_target(&endpoint, "veil-bucket", false, Some("ws_1/blob_1"), &[])
            .unwrap();
        assert_eq!(
            vh.full_url,
            "https://veil-bucket.s3.us-east-1.amazonaws.com/ws_1/blob_1"
        );
        assert_eq!(vh.host_header, "veil-bucket.s3.us-east-1.amazonaws.com");
        assert_eq!(vh.canonical_uri, "/ws_1/blob_1");

        let minio = Url::parse("http://127.0.0.1:9000").unwrap();
        let ps = build_s3_request_target(
            &minio,
            "veil-bucket",
            true,
            Some("ws_1/blob_1"),
            &[("uploadId", "u/1"), ("partNumber", "2")],
        )
        .unwrap();
        assert_eq!(
            ps.full_url,
            "http://127.0.0.1:9000/veil-bucket/ws_1/blob_1?partNumber=2&uploadId=u%2F1"
        );
        assert_eq!(ps.host_header, "127.0.0.1:9000");
        assert_eq!(ps.canonical_uri, "/veil-bucket/ws_1/blob_1");
        assert_eq!(ps.canonical_query, "partNumber=2&uploadId=u%2F1");
    }

    #[test]
    fn sigv4_matches_official_aws_s3_get_object_test_vector() {
        // Official AWS S3 SigV4 documentation example:
        // GET /test.txt HTTP/1.1
        // Host: examplebucket.s3.amazonaws.com
        // Range: bytes=0-9
        // x-amz-content-sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        // x-amz-date: 20130524T000000Z
        let creds = test_creds();
        let ts = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let signed = sign_sigv4_request(
            &Method::GET,
            "/test.txt",
            "",
            "examplebucket.s3.amazonaws.com",
            EMPTY_SHA256_HEX,
            &[(HeaderName::from_static("range"), "bytes=0-9".to_owned())],
            &creds,
            "us-east-1",
            ts,
        )
        .unwrap();

        let auth = signed
            .headers
            .iter()
            .find(|(k, _)| k == reqwest::header::AUTHORIZATION)
            .map(|(_, v)| v.to_str().unwrap())
            .unwrap();
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn xml_parsers_handle_list_objects_v2_entities_and_200_ok_errors() {
        let list_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>veil-bucket</Name>
  <Prefix>ws_1/</Prefix>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok&amp;123</NextContinuationToken>
  <Contents>
    <Key>ws_1/blob_b</Key>
    <LastModified>2026-12-04T13:40:00.000Z</LastModified>
    <ETag>&quot;abc123&quot;</ETag>
    <Size>42</Size>
  </Contents>
</ListBucketResult>"#;

        let page = parse_list_objects_v2_xml(list_xml).unwrap();
        assert!(page.is_truncated);
        assert_eq!(page.next_continuation_token.as_deref(), Some("tok&123"));
        assert_eq!(page.contents.len(), 1);
        assert_eq!(page.contents[0].key, "ws_1/blob_b");
        assert_eq!(page.contents[0].etag, "\"abc123\"");
        assert_eq!(page.contents[0].size, 42);
        assert_eq!(
            normalize_etag(&page.contents[0].etag).unwrap().as_str(),
            "abc123"
        );
        assert!(parse_s3_timestamp_ms(&page.contents[0].last_modified).is_some());
        assert!(parse_s3_timestamp_ms("Fri, 04 Dec 2026 13:40:00 GMT").is_some());

        let err_xml = "<Error><Code>InternalError</Code><Message>disk full</Message></Error>";
        let err = parse_list_objects_v2_xml(err_xml).unwrap_err();
        assert!(err.to_string().contains("InternalError"));
    }

    #[test]
    fn error_mapping_distinguishes_no_such_key_from_no_such_bucket_and_no_such_upload() {
        let addr = BlobAddress::new(
            WorkspaceId::new("ws_err").unwrap(),
            BlobId::new("blob_err").unwrap(),
        );

        let no_such_key = map_s3_error_response(
            StatusCode::NOT_FOUND,
            "<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>",
            Some(&addr),
        );
        assert!(no_such_key.is_not_found());

        let bare_404 = map_s3_error_response(StatusCode::NOT_FOUND, "", Some(&addr));
        assert!(bare_404.is_not_found());

        let no_such_bucket = map_s3_error_response(
            StatusCode::NOT_FOUND,
            "<Error><Code>NoSuchBucket</Code><Message>bucket gone</Message></Error>",
            Some(&addr),
        );
        assert!(!no_such_bucket.is_not_found());
        assert!(
            matches!(no_such_bucket, StorageError::BackendUnavailable(ref m) if m.contains("NoSuchBucket"))
        );

        let no_such_upload = map_s3_error_response(
            StatusCode::NOT_FOUND,
            "<Error><Code>NoSuchUpload</Code><Message>upload expired</Message></Error>",
            Some(&addr),
        );
        assert!(!no_such_upload.is_not_found());
        assert!(
            matches!(no_such_upload, StorageError::BackendUnavailable(ref m) if m.contains("NoSuchUpload"))
        );

        // Conditional PUT `IfMatch` treats 404 NoSuchKey as conflict, but NOT 404 NoSuchBucket.
        let if_match = WriteCondition::if_match(VersionToken::new("etag1").unwrap());
        assert!(is_conditional_put_conflict(
            StatusCode::NOT_FOUND,
            "<Error><Code>NoSuchKey</Code></Error>",
            &if_match
        ));
        assert!(!is_conditional_put_conflict(
            StatusCode::NOT_FOUND,
            "<Error><Code>NoSuchBucket</Code></Error>",
            &if_match
        ));
        assert!(!is_conditional_put_conflict(
            StatusCode::NOT_FOUND,
            "<Error><Code>NoSuchKey</Code></Error>",
            &WriteCondition::any()
        ));
    }

    #[test]
    fn sigv4_marks_authorization_and_session_token_headers_sensitive() {
        let secret_token = "FwoGZXIvYXdz_secret_sts_token_value";
        let creds = test_creds().with_session_token(secret_token);
        let ts = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let signed = sign_sigv4_request(
            &Method::GET,
            "/veil-bucket/ws_1/blob_1",
            "",
            "127.0.0.1:9000",
            EMPTY_SHA256_HEX,
            &[],
            &creds,
            "us-east-1",
            ts,
        )
        .unwrap();

        let mut map = HeaderMap::new();
        for (name, value) in signed.headers {
            if name == reqwest::header::AUTHORIZATION || name.as_str() == "x-amz-security-token" {
                assert!(
                    value.is_sensitive(),
                    "header `{name}` must be marked sensitive"
                );
            }
            map.insert(name, value);
        }

        let dbg = format!("{map:?}");
        assert!(dbg.contains("Sensitive"));
        assert!(!dbg.contains(secret_token));
        assert!(!dbg.contains("Signature="));
    }

    #[test]
    fn endpoint_base_path_is_not_double_percent_encoded() {
        let endpoint = Url::parse("https://minio.example.com/s3%20v1/gateway").unwrap();
        let target =
            build_s3_request_target(&endpoint, "veil-bucket", true, Some("ws_1/blob_1"), &[])
                .unwrap();
        assert_eq!(
            target.canonical_uri,
            "/s3%20v1/gateway/veil-bucket/ws_1/blob_1"
        );
        assert_eq!(
            target.full_url,
            "https://minio.example.com/s3%20v1/gateway/veil-bucket/ws_1/blob_1"
        );
        assert!(!target.canonical_uri.contains("%2520"));
    }

    #[test]
    fn watch_backoff_grows_exponentially_and_caps_cleanly() {
        let base = Duration::from_secs(2);
        assert_eq!(compute_watch_backoff(base, 0), Duration::from_secs(2));
        assert_eq!(compute_watch_backoff(base, 1), Duration::from_secs(4));
        assert_eq!(compute_watch_backoff(base, 2), Duration::from_secs(8));
        assert_eq!(compute_watch_backoff(base, 3), Duration::from_secs(16));
        assert_eq!(compute_watch_backoff(base, 4), Duration::from_secs(32));
        assert_eq!(compute_watch_backoff(base, 5), MAX_S3_WATCH_BACKOFF);
        assert_eq!(compute_watch_backoff(base, 100), MAX_S3_WATCH_BACKOFF);

        // Large base intervals > MAX_S3_WATCH_BACKOFF never shrink below base.
        let large_base = Duration::from_secs(120);
        assert_eq!(compute_watch_backoff(large_base, 3), large_base);
    }

    #[test]
    fn xml_unescape_is_linear_on_pathological_ampersands_and_preserves_valid_entities() {
        assert_eq!(
            xml_unescape("&amp;&lt;&gt;&quot;&apos;&#38;&#x26;&#X1F600;"),
            "&<>\"'&&😀"
        );
        assert_eq!(
            xml_unescape("&bogus;&&amp;&#xFFFFFFFF;日本語"),
            "&bogus;&&&#xFFFFFFFF;日本語"
        );

        let amps = "&".repeat(200_000);
        let start = std::time::Instant::now();
        let unescaped = xml_unescape(&amps);
        let elapsed = start.elapsed();
        assert_eq!(unescaped.len(), 200_000);
        assert!(
            elapsed < Duration::from_secs(2),
            "linear xml_unescape took unexpectedly long: {elapsed:?}"
        );

        let amps_semi = format!("{}a;", "&".repeat(100_000));
        assert_eq!(xml_unescape(&amps_semi), amps_semi);
    }
}
