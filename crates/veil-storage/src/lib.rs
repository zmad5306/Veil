//! Pluggable blind encrypted-blob storage layer for Veil.
//!
//! This crate operates exclusively on opaque [`WorkspaceId`]s, scoped
//! [`BlobAddress`]es (`<workspace-id>/<blob-id>`), and raw ciphertext byte
//! streams (`application/octet-stream`). It never handles plaintext filenames,
//! document content, or cryptographic keys (HLR §2, §4, §6).

#![forbid(unsafe_code)]

pub mod backend;
pub mod error;
pub mod gdrive;
pub(crate) mod http_bounds;
pub mod mock;
pub mod nextcloud;
pub mod nextcloud_webdav;
pub mod onedrive;
pub mod s3;
pub mod stream;
pub mod sync;

pub use backend::{
    BlobAddress, BlobHydrationState, BlobId, BlobMetadata, BlobObject, MAX_BLOB_ID_LEN,
    MAX_VERSION_TOKEN_LEN, MAX_WORKSPACE_ID_LEN, OPAQUE_WORKSPACE_PREFIX, StorageBackend,
    VersionToken, WorkspaceId, WriteCondition,
};
pub use error::StorageError;
pub use gdrive::{
    DEFAULT_INITIAL_BACKOFF, DEFAULT_LIST_PAGE_SIZE, DEFAULT_MAX_BACKOFF,
    DEFAULT_MAX_RATE_LIMIT_RETRIES, DEFAULT_REQUEST_TIMEOUT, DEFAULT_UPLOAD_CHUNK_SIZE,
    DEFAULT_WATCH_POLL_INTERVAL, GOOGLE_DRIVE_API_BASE_URL, GOOGLE_DRIVE_FOLDER_MIME_TYPE,
    GOOGLE_DRIVE_RESUMABLE_CHUNK_GRANULARITY, GOOGLE_DRIVE_UPLOAD_BASE_URL,
    GOOGLE_DRIVE_VEIL_ROOT_FOLDER, GoogleDriveConfig, GoogleDriveRoot, GoogleDriveStorageBackend,
    MAX_GDRIVE_CHANGE_PAGES_PER_POLL, MAX_GDRIVE_LIST_PAGES, StaticTokenProvider,
    TokenProvider as GoogleDriveTokenProvider,
};
pub use mock::{
    DEFAULT_CLOCK_STEP_MS, DEFAULT_EPOCH_MS, DEFAULT_EVENT_CAPACITY, InMemoryBlobStore, MockConfig,
};
pub use nextcloud::{
    DEFAULT_MAX_DIR_ENTRIES, DEFAULT_READ_CHUNK_SIZE, DEFAULT_WATCH_INTERVAL,
    NEXTCLOUD_CONFLICT_MARKER, NEXTCLOUD_VEIL_ROOT_DIR, NEXTCLOUD_VFS_SUFFIX, NextcloudSyncBackend,
    NextcloudSyncConfig, NextcloudWebDavHook, NextcloudWebDavHookConfig,
    parse_nextcloud_conflict_filename,
};
pub use nextcloud_webdav::{
    DEFAULT_NEXTCLOUD_CHUNK_SIZE, DEFAULT_NEXTCLOUD_CHUNK_THRESHOLD,
    DEFAULT_NEXTCLOUD_CONNECT_TIMEOUT, DEFAULT_NEXTCLOUD_INITIAL_BACKOFF,
    DEFAULT_NEXTCLOUD_MAX_BACKOFF, DEFAULT_NEXTCLOUD_MAX_PROPFIND_BYTES,
    DEFAULT_NEXTCLOUD_MAX_RETRIES, DEFAULT_NEXTCLOUD_REQUEST_TIMEOUT,
    DEFAULT_NEXTCLOUD_WATCH_INTERVAL, MAX_NEXTCLOUD_UPLOAD_CHUNKS, MAX_NEXTCLOUD_WATCH_BACKOFF,
    NextcloudWebDavAuth, NextcloudWebDavBackend, NextcloudWebDavConfig,
};
pub use onedrive::{
    BearerToken, BearerTokenProvider, DEFAULT_ONEDRIVE_DELTA_INTERVAL,
    DEFAULT_ONEDRIVE_INITIAL_BACKOFF, DEFAULT_ONEDRIVE_MAX_BACKOFF,
    DEFAULT_ONEDRIVE_MAX_RATE_LIMIT_RETRIES, DEFAULT_ONEDRIVE_REQUEST_TIMEOUT,
    DEFAULT_ONEDRIVE_UPLOAD_CHUNK_SIZE, MAX_GRAPH_PAGINATION_PAGES, ONEDRIVE_CONFLICT_MARKER,
    ONEDRIVE_GRAPH_BASE_URL, ONEDRIVE_MAX_UPLOAD_CHUNK_BYTES, ONEDRIVE_SIMPLE_UPLOAD_LIMIT_BYTES,
    ONEDRIVE_UPLOAD_CHUNK_ALIGNMENT, ONEDRIVE_VEIL_ROOT_PATH, OneDriveConfig, OneDriveDriveTarget,
    OneDriveLocalFolder, OneDriveLocalFolderKind, OneDriveStorageBackend,
    StaticBearerTokenProvider, TokenProvider, detect_local_onedrive_sync_folders,
    detect_local_onedrive_sync_folders_with_env, parse_onedrive_conflict_filename,
};
pub use s3::{
    DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_MULTIPART_PART_SIZE, DEFAULT_S3_REQUEST_TIMEOUT,
    DEFAULT_S3_WATCH_INTERVAL, MAX_S3_LIST_PAGES, MAX_S3_MULTIPART_PARTS, MAX_S3_WATCH_BACKOFF,
    MIN_S3_MULTIPART_PART_SIZE, S3Credentials, S3StorageBackend, S3StorageConfig, SecretString,
};
pub use stream::{AsyncByteStream, BLOB_CONTENT_TYPE, BlobStream, BoxFuture};
pub use sync::{AsyncSyncEventStream, ConflictDetail, SyncEvent, SyncEventStream, SyncState};
