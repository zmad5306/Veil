//! Workspace-partitioned Nextcloud local sync folder driver with VFS safety,
//! continuous sync-state observation, atomic encrypted writes, and a clean
//! `WebDAV` on-demand fetch extension seam (HLR §2, §4; Story #26).
//!
//! # Storage Layout
//! Each mounted [`WorkspaceId`] maps 1-to-1 to a local Nextcloud shared folder:
//! `<sync_root>/<opaque-workspace-id>/<opaque-blob-id>` (conventionally
//! `/Veil/<opaque-workspace-id>/<opaque-blob-id>`). Unmounted organization
//! workspaces are never watched, listed, or accessed by this client.
//!
//! # Nextcloud Virtual Files (VFS) Safety
//! [`NextcloudSyncBackend::list_blobs`] and the continuous filesystem watcher
//! inspect directory entries exclusively via `read_dir` + `symlink_metadata`
//! (`lstat` / Windows directory attributes). They NEVER open or read file
//! contents, ensuring dehydrated VFS placeholders (`*.nextcloud` suffix files or
//! Windows CFAPI offline/recall placeholders) are never accidentally hydrated.
//! Only explicit [`StorageBackend::get_blob`] calls open and stream a blob (or
//! invoke the optional [`NextcloudWebDavHook`] for on-demand remote fetch).
//!
//! # Async Executor Hygiene
//! When called inside a Tokio runtime, blocking filesystem operations (including
//! potentially slow OS-native VFS hydration on `File::open` / `File::read`) are
//! offloaded via `tokio::task::spawn_blocking` so async worker threads and UI
//! executors are never starved. When called on a minimal non-Tokio executor,
//! operations gracefully fall back to inline `std::fs` execution.
//!
//! # Atomic Encrypted Writes
//! [`StorageBackend::put_blob_atomic`] streams opaque ciphertext bytes directly
//! into a hidden owner-only temporary staging file (`.veil-tmp-<blob-id>-<uuid>`)
//! inside the target workspace directory, flushes to storage (`sync_all`), closes
//! the descriptor, re-verifies mount ownership and optimistic concurrency under
//! the per-workspace lock, and atomically renames it over `<blob-id>`. Any
//! mid-stream failure, unmount race, or concurrency mismatch deletes the staging
//! file via an RAII guard so Nextcloud sync daemons never observe partial
//! ciphertext or plaintext files on disk.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::mock::{DEFAULT_EVENT_CAPACITY, verify_write_condition};
use crate::sync::{WorkspaceEventBroker, wake_all};
use crate::{
    AsyncByteStream, BlobAddress, BlobHydrationState, BlobId, BlobMetadata, BlobObject, BlobStream,
    BoxFuture, ConflictDetail, StorageBackend, StorageError, SyncEvent, SyncEventStream, SyncState,
    VersionToken, WorkspaceId, WriteCondition,
};

/// Canonical Nextcloud root folder name housing Veil workspace partitions (`/Veil`).
pub const NEXTCLOUD_VEIL_ROOT_DIR: &str = "Veil";

/// Filename suffix used by Nextcloud Virtual Files (VFS) suffix mode for dehydrated placeholders.
pub const NEXTCLOUD_VFS_SUFFIX: &str = ".nextcloud";

/// Filename marker inserted by Nextcloud desktop clients when materializing conflict copies.
pub const NEXTCLOUD_CONFLICT_MARKER: &str = "_conflict-";

/// Legacy Nextcloud conflict filename marker (matched case-insensitively).
const LEGACY_CONFLICT_MARKER: &str = "conflicted copy";

/// Hidden filename prefix used for Veil's atomic encrypted staging files inside a workspace dir.
const STAGING_FILE_PREFIX: &str = ".veil-tmp-";

/// Default streaming chunk size (64 KiB) used when reading opaque blobs from disk.
pub const DEFAULT_READ_CHUNK_SIZE: usize = 64 * 1024;

/// Default metadata-only continuous filesystem observation interval (100 ms).
pub const DEFAULT_WATCH_INTERVAL: Duration = Duration::from_millis(100);

/// Default maximum directory entries inspected in a single workspace scan or reconciliation pass.
pub const DEFAULT_MAX_DIR_ENTRIES: usize = 50_000;

#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const WIN_FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
const WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
const WIN_FILE_ATTRIBUTE_PINNED: u32 = 0x0008_0000;
const WIN_FILE_ATTRIBUTE_UNPINNED: u32 = 0x0010_0000;
const WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
const WIN_CFAPI_DEHYDRATED_ATTR_MASK: u32 = WIN_FILE_ATTRIBUTE_OFFLINE
    | WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN
    | WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
const WIN_CFAPI_ANY_ATTR_MASK: u32 =
    WIN_CFAPI_DEHYDRATED_ATTR_MASK | WIN_FILE_ATTRIBUTE_PINNED | WIN_FILE_ATTRIBUTE_UNPINNED;

/// Classification of a Windows filesystem entry's symlink and NTFS reparse attributes.
///
/// Rust's `FileType::is_symlink()` on Windows inspects the NTFS reparse tag via
/// `IsReparseTagNameSurrogate`, returning `true` for file/directory symlinks
/// (`IO_REPARSE_TAG_SYMLINK`), NTFS junctions and mount points (`IO_REPARSE_TAG_MOUNT_POINT`),
/// and WSL symlinks, while returning `false` for Cloud Files API (`IO_REPARSE_TAG_CLOUD*`)
/// sync roots and placeholders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowsReparseVerdict {
    /// Ordinary non-reparse regular file or directory.
    Regular,
    /// Verified non-symlink dehydrated Windows CFAPI placeholder (`OFFLINE`/`RECALL_*`).
    CfapiDehydratedPlaceholder,
    /// Verified non-symlink Windows CFAPI sync root directory or hydrated cloud placeholder.
    CfapiHydratedOrSyncRoot,
    /// Disallowed symlink, NTFS junction/mount point, or unknown non-CFAPI reparse point.
    Disallowed,
}

#[cfg_attr(not(windows), allow(dead_code))]
const fn classify_windows_reparse_attributes(
    is_symlink: bool,
    is_dir: bool,
    file_attributes: u32,
    len: u64,
) -> WindowsReparseVerdict {
    if is_symlink {
        return WindowsReparseVerdict::Disallowed;
    }
    if (file_attributes & WIN_FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
        return WindowsReparseVerdict::Regular;
    }
    if is_dir {
        // Non-symlink directory reparse point (CFAPI sync root / cloud directory).
        // Directory symlinks and NTFS junctions have `is_symlink == true` and are
        // rejected above.
        return WindowsReparseVerdict::CfapiHydratedOrSyncRoot;
    }
    if (file_attributes & WIN_CFAPI_DEHYDRATED_ATTR_MASK) != 0 {
        return WindowsReparseVerdict::CfapiDehydratedPlaceholder;
    }
    if (file_attributes & WIN_CFAPI_ANY_ATTR_MASK) != 0 || len > 0 {
        return WindowsReparseVerdict::CfapiHydratedOrSyncRoot;
    }
    // Reject unknown 0-byte non-CFAPI reparse points (e.g., APPEXECLINK / AF_UNIX).
    WindowsReparseVerdict::Disallowed
}

/// Configuration for optional direct Nextcloud `WebDAV` remote fetch integration hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextcloudWebDavHookConfig {
    /// Base `WebDAV` URL (for example, `http://127.0.0.1:8088/remote.php/dav/files/veil_dev`).
    pub base_url: String,
    /// Remote root directory housing Veil workspace partitions (default: `"/Veil"`).
    pub remote_root_path: String,
}

impl NextcloudWebDavHookConfig {
    /// Creates a new [`NextcloudWebDavHookConfig`] rooted at `"/Veil"`.
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            remote_root_path: format!("/{NEXTCLOUD_VEIL_ROOT_DIR}"),
        }
    }

    /// Overrides the remote root folder path (e.g. `"/Veil"`).
    #[must_use]
    pub fn with_remote_root_path(mut self, remote_root_path: impl Into<String>) -> Self {
        self.remote_root_path = remote_root_path.into();
        self
    }

    /// Builds the full `WebDAV` URL for an opaque workspace-partitioned [`BlobAddress`].
    #[must_use]
    pub fn blob_url(&self, address: &BlobAddress) -> String {
        let base = self.base_url.trim_end_matches('/');
        let path = address.nextcloud_path(&self.remote_root_path);
        format!("{base}{path}")
    }
}

/// Optional extension point for direct remote Nextcloud `WebDAV` on-demand blob fetch
/// and metadata lookup (HLR §2, §4; Story #26).
///
/// Attaching a [`NextcloudWebDavHook`] to [`NextcloudSyncBackend`] enables transparent
/// on-demand hydration of dehydrated VFS placeholders (`*.nextcloud` or Windows CFAPI
/// offline/recall placeholders) or uncached remote blobs during [`StorageBackend::get_blob`]
/// without refactoring any callers.
pub trait NextcloudWebDavHook: Send + Sync {
    /// Fetches an opaque encrypted blob directly from Nextcloud `WebDAV`.
    fn fetch_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<BlobObject, StorageError>>;

    /// Performs a metadata-only remote `PROPFIND` lookup without downloading ciphertext.
    fn head_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
    ) -> BoxFuture<'a, Result<Option<BlobMetadata>, StorageError>>;
}

/// Configuration for [`NextcloudSyncBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextcloudSyncConfig {
    /// Base local directory containing workspace-partitioned Nextcloud folders
    /// (typically `<nextcloud-sync-dir>/Veil`).
    pub sync_root: PathBuf,
    /// Optional explicit per-workspace local folder overrides (e.g. shared folders
    /// mounted outside `sync_root/<workspace-id>`).
    pub workspace_folders: BTreeMap<WorkspaceId, PathBuf>,
    /// Create missing local workspace directories automatically on `mount_workspace`.
    pub create_missing_dirs: bool,
    /// Chunk size in bytes for streaming reads in `get_blob`.
    pub read_chunk_size: usize,
    /// Per-workspace bounded sync-event buffer capacity before [`StorageError::WatchLagged`].
    pub event_capacity: usize,
    /// Continuous metadata-only filesystem observation interval.
    pub watch_interval: Duration,
    /// Optional Nextcloud `WebDAV` endpoint configuration for remote fetch hooks.
    pub webdav: Option<NextcloudWebDavHookConfig>,
    /// Maximum directory entries inspected during a single scan/reconciliation pass.
    pub max_dir_entries: usize,
}

impl NextcloudSyncConfig {
    /// Creates configuration targeting `veil_sync_root` directly (where each workspace
    /// maps to `<veil_sync_root>/<opaque-workspace-id>`).
    #[must_use]
    pub fn new(veil_sync_root: impl Into<PathBuf>) -> Self {
        Self {
            sync_root: veil_sync_root.into(),
            workspace_folders: BTreeMap::new(),
            create_missing_dirs: true,
            read_chunk_size: DEFAULT_READ_CHUNK_SIZE,
            event_capacity: DEFAULT_EVENT_CAPACITY,
            watch_interval: DEFAULT_WATCH_INTERVAL,
            webdav: None,
            max_dir_entries: DEFAULT_MAX_DIR_ENTRIES,
        }
    }

    /// Creates configuration from a top-level Nextcloud client sync directory,
    /// automatically appending `/Veil` (`<nextcloud_root>/Veil/<workspace-id>`).
    #[must_use]
    pub fn from_nextcloud_root(nextcloud_root: impl Into<PathBuf>) -> Self {
        Self::new(nextcloud_root.into().join(NEXTCLOUD_VEIL_ROOT_DIR))
    }

    /// Registers an explicit local folder mapping for a specific [`WorkspaceId`].
    #[must_use]
    pub fn with_workspace_folder(
        mut self,
        workspace_id: WorkspaceId,
        folder: impl Into<PathBuf>,
    ) -> Self {
        self.workspace_folders.insert(workspace_id, folder.into());
        self
    }

    /// Controls whether `mount_workspace` creates missing workspace directories on disk.
    #[must_use]
    pub const fn with_create_missing_dirs(mut self, create: bool) -> Self {
        self.create_missing_dirs = create;
        self
    }

    /// Configures the streaming read chunk size for `get_blob`.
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

    /// Configures the continuous metadata-only observation interval (clamped to >= 5 ms).
    #[must_use]
    pub fn with_watch_interval(mut self, interval: Duration) -> Self {
        self.watch_interval = interval.max(Duration::from_millis(5));
        self
    }

    /// Attaches optional Nextcloud `WebDAV` endpoint configuration.
    #[must_use]
    pub fn with_webdav_config(mut self, config: NextcloudWebDavHookConfig) -> Self {
        self.webdav = Some(config);
        self
    }

    /// Configures the maximum directory entries inspected in a single scan/reconciliation pass.
    #[must_use]
    pub fn with_max_dir_entries(mut self, max_entries: usize) -> Self {
        self.max_dir_entries = max_entries.max(1);
        self
    }

    /// Resolves the local workspace folder path for `workspace_id`.
    #[must_use]
    pub fn resolve_workspace_dir(&self, workspace_id: &WorkspaceId) -> PathBuf {
        self.workspace_folders
            .get(workspace_id)
            .cloned()
            .unwrap_or_else(|| self.sync_root.join(workspace_id.as_str()))
    }
}

/// Parses a Nextcloud conflict artifact filename (`<opaque-blob-id>_conflict-<suffix>`
/// or `<opaque-blob-id>_conflict-<suffix>.nextcloud`) into `(original_blob_id, conflict_blob_id)`.
///
/// Returns `None` if the filename does not match Nextcloud's conflict naming convention
/// or contains non-opaque characters.
#[must_use]
pub fn parse_nextcloud_conflict_filename(filename: &str) -> Option<(BlobId, BlobId)> {
    let stem = filename
        .strip_suffix(NEXTCLOUD_VFS_SUFFIX)
        .unwrap_or(filename);
    let idx = stem.find(NEXTCLOUD_CONFLICT_MARKER)?;
    let orig_raw = &stem[..idx];
    let suffix = &stem[idx + NEXTCLOUD_CONFLICT_MARKER.len()..];
    if orig_raw.is_empty() || suffix.is_empty() {
        return None;
    }
    let original_blob_id = BlobId::new(orig_raw).ok()?;
    let conflict_blob_id = BlobId::new(stem).ok()?;
    Some((original_blob_id, conflict_blob_id))
}

#[derive(Debug, Clone)]
struct TrackedBlob {
    metadata: BlobMetadata,
    is_conflict_copy: Option<BlobId>,
}

#[derive(Debug)]
struct ScannedWorkspace {
    blobs: BTreeMap<BlobId, TrackedBlob>,
    active_partials: BTreeSet<BlobId>,
    non_opaque_conflicts: BTreeMap<BlobId, BTreeSet<String>>,
}

#[derive(Debug)]
struct WorkspaceSnapshot {
    blobs: BTreeMap<BlobId, TrackedBlob>,
    active_conflicts: BTreeMap<BlobId, BTreeSet<BlobId>>,
    non_opaque_conflicts: BTreeMap<BlobId, BTreeSet<String>>,
    active_partials: BTreeSet<BlobId>,
    sync_state: SyncState,
}

impl WorkspaceSnapshot {
    fn new() -> Self {
        Self {
            blobs: BTreeMap::new(),
            active_conflicts: BTreeMap::new(),
            non_opaque_conflicts: BTreeMap::new(),
            active_partials: BTreeSet::new(),
            sync_state: SyncState::Synced,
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

#[derive(Debug)]
struct MountedWorkspace {
    workspace_id: WorkspaceId,
    dir: PathBuf,
    canonical_dir: PathBuf,
    max_dir_entries: usize,
    write_generation: AtomicU64,
    write_lock: Mutex<()>,
    snapshot: Mutex<WorkspaceSnapshot>,
    broker: WorkspaceEventBroker,
}

impl MountedWorkspace {
    fn blob_path(&self, blob_id: &BlobId) -> PathBuf {
        self.dir.join(blob_id.as_str())
    }

    fn anchored_child_path(&self, name: &str) -> Result<PathBuf, StorageError> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(StorageError::Io(format!(
                "refusing invalid workspace child filename `{name}`"
            )));
        }
        Ok(self.canonical_dir.join(name))
    }

    fn anchored_blob_path(&self, blob_id: &BlobId) -> Result<PathBuf, StorageError> {
        self.anchored_child_path(blob_id.as_str())
    }

    fn anchored_vfs_placeholder_path(&self, blob_id: &BlobId) -> Result<PathBuf, StorageError> {
        let name = format!("{}{}", blob_id.as_str(), NEXTCLOUD_VFS_SUFFIX);
        self.anchored_child_path(&name)
    }
}

struct WatcherControl {
    state: Mutex<WatcherSignal>,
    condvar: Condvar,
}

struct WatcherSignal {
    shutdown: bool,
    wake_generation: u64,
}

impl WatcherControl {
    const fn new() -> Self {
        Self {
            state: Mutex::new(WatcherSignal {
                shutdown: false,
                wake_generation: 0,
            }),
            condvar: Condvar::new(),
        }
    }

    fn nudge(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.wake_generation = guard.wake_generation.saturating_add(1);
        self.condvar.notify_all();
    }

    fn shutdown(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.shutdown = true;
        self.condvar.notify_all();
    }
}

struct WatcherLifecycle {
    control: Arc<WatcherControl>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for WatcherLifecycle {
    fn drop(&mut self) {
        self.control.shutdown();
        if let Some(handle) = self
            .handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }
}

struct NextcloudInner {
    config: NextcloudSyncConfig,
    workspaces: RwLock<BTreeMap<WorkspaceId, Arc<MountedWorkspace>>>,
    webdav_hook: RwLock<Option<Arc<dyn NextcloudWebDavHook>>>,
    watcher_control: Arc<WatcherControl>,
}

impl core::fmt::Debug for NextcloudInner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mounted_count = self
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        let has_hook = self
            .webdav_hook
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        f.debug_struct("NextcloudInner")
            .field("sync_root", &self.config.sync_root)
            .field("mounted_workspaces", &mounted_count)
            .field("webdav_hook_attached", &has_hook)
            .finish_non_exhaustive()
    }
}

/// Workspace-partitioned Nextcloud local sync folder driver implementing [`StorageBackend`].
///
/// Cloning [`NextcloudSyncBackend`] produces a lightweight handle sharing the exact same
/// mounted workspace registry, background metadata-only watcher, and per-workspace
/// sync-event brokers. When the last handle drops, the background watcher shuts down cleanly.
#[derive(Clone)]
pub struct NextcloudSyncBackend {
    inner: Arc<NextcloudInner>,
    _watcher: Arc<WatcherLifecycle>,
}

impl core::fmt::Debug for NextcloudSyncBackend {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NextcloudSyncBackend")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl NextcloudSyncBackend {
    /// Initializes a [`NextcloudSyncBackend`] with a continuous metadata-only filesystem
    /// watcher observing ONLY mounted workspace folders.
    ///
    /// No directories are scanned or watched until explicitly mounted via
    /// [`StorageBackend::mount_workspace`] or [`Self::mount_workspace_at`].
    pub fn new(config: NextcloudSyncConfig) -> Result<Self, StorageError> {
        let interval = config.watch_interval.max(Duration::from_millis(5));
        let watcher_control = Arc::new(WatcherControl::new());

        let inner = Arc::new(NextcloudInner {
            config,
            workspaces: RwLock::new(BTreeMap::new()),
            webdav_hook: RwLock::new(None),
            watcher_control: Arc::clone(&watcher_control),
        });

        let weak_inner = Arc::downgrade(&inner);
        let thread_control = Arc::clone(&watcher_control);
        let join_handle = thread::Builder::new()
            .name("veil-nextcloud-watcher".to_owned())
            .spawn(move || {
                run_metadata_watch_loop(&weak_inner, &thread_control, interval);
            })
            .map_err(|err| {
                StorageError::BackendUnavailable(format!(
                    "failed to spawn Nextcloud filesystem watcher thread: {err}"
                ))
            })?;

        Ok(Self {
            inner,
            _watcher: Arc::new(WatcherLifecycle {
                control: watcher_control,
                handle: Mutex::new(Some(join_handle)),
            }),
        })
    }

    /// Attaches an optional [`NextcloudWebDavHook`] for direct remote on-demand fetch.
    #[must_use]
    pub fn with_webdav_hook(self, hook: Arc<dyn NextcloudWebDavHook>) -> Self {
        self.set_webdav_hook(Some(hook));
        self
    }

    /// Replaces or clears the attached [`NextcloudWebDavHook`] at runtime.
    pub fn set_webdav_hook(&self, hook: Option<Arc<dyn NextcloudWebDavHook>>) {
        *self
            .inner
            .webdav_hook
            .write()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    /// Returns the configured [`NextcloudWebDavHookConfig`], if any.
    #[must_use]
    pub fn webdav_config(&self) -> Option<&NextcloudWebDavHookConfig> {
        self.inner.config.webdav.as_ref()
    }

    /// Mounts `workspace_id` at an explicit local shared folder path, performs an initial
    /// VFS-safe metadata snapshot, and begins continuously observing ONLY that folder.
    pub fn mount_workspace_at(
        &self,
        workspace_id: WorkspaceId,
        folder: impl Into<PathBuf>,
    ) -> Result<(), StorageError> {
        self.mount_workspace_dir(workspace_id, folder.into())
    }

    /// Returns the local filesystem directory currently mapped to `workspace_id`, if mounted.
    #[must_use]
    pub fn workspace_dir(&self, workspace_id: &WorkspaceId) -> Option<PathBuf> {
        self.inner
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(workspace_id)
            .map(|ws| ws.dir.clone())
    }

    /// Returns the local filesystem path for an opaque [`BlobAddress`] inside a mounted workspace.
    pub fn blob_path(&self, address: &BlobAddress) -> Result<PathBuf, StorageError> {
        let mounted = self.get_mounted(&address.workspace_id)?;
        Ok(mounted.blob_path(&address.blob_id))
    }

    /// Returns metadata for all active opaque Nextcloud conflict copies (`*_conflict-*`)
    /// currently present in `workspace_id` paired with their target original [`BlobId`],
    /// strictly using directory metadata without opening any files.
    pub fn list_conflicts(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Vec<(BlobId, BlobMetadata)>, StorageError> {
        let mounted = self.get_mounted(workspace_id)?;
        verify_mounted_dir_anchor(&mounted)?;
        let scanned = scan_workspace_dir_metadata(
            &mounted.workspace_id,
            &mounted.canonical_dir,
            mounted.max_dir_entries,
        )?;
        let mut conflicts = Vec::new();
        for entry in scanned.blobs.into_values() {
            if let Some(orig_id) = entry.is_conflict_copy {
                conflicts.push((orig_id, entry.metadata));
            }
        }
        Ok(conflicts)
    }

    /// Performs an explicit VFS-safe metadata-only reconciliation pass on `workspace_id`,
    /// emitting normalized [`SyncEvent`]s for any remote updates, deletions, or Nextcloud
    /// conflict copies (`*_conflict-*`) observed since the previous snapshot.
    pub fn reconcile_workspace(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Vec<SyncEvent>, StorageError> {
        let mounted = self.get_mounted(workspace_id)?;
        Ok(reconcile_mounted_workspace(&mounted))
    }

    #[allow(clippy::too_many_lines)]
    fn mount_workspace_dir(
        &self,
        workspace_id: WorkspaceId,
        dir: PathBuf,
    ) -> Result<(), StorageError> {
        {
            let guard = self
                .inner
                .workspaces
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if guard
                .get(&workspace_id)
                .is_some_and(|existing| existing.dir == dir)
            {
                return Ok(());
            }
        }

        // Reject symlinked/reparse sync_root when mounting under the configured sync root.
        if dir.starts_with(&self.inner.config.sync_root)
            && let Ok(root_meta) = fs::symlink_metadata(&self.inner.config.sync_root)
            && (is_symlink_or_reparse_point(&root_meta) || !root_meta.is_dir())
        {
            return Err(StorageError::Io(format!(
                "refusing to mount workspace under symlinked or non-directory sync root `{}`",
                self.inner.config.sync_root.display()
            )));
        }

        match fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if is_symlink_or_reparse_point(&meta) {
                    return Err(StorageError::Io(format!(
                        "refusing to mount symlinked workspace directory `{}`",
                        dir.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(StorageError::Io(format!(
                        "workspace mount path `{}` is not a directory",
                        dir.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if !self.inner.config.create_missing_dirs {
                    return Err(StorageError::Offline(format!(
                        "workspace directory `{}` is not accessible: {err}",
                        dir.display()
                    )));
                }
                if dir.starts_with(&self.inner.config.sync_root) {
                    if let Err(root_err) = fs::create_dir_all(&self.inner.config.sync_root) {
                        return Err(StorageError::Io(format!(
                            "failed to create Nextcloud sync root `{}`: {root_err}",
                            self.inner.config.sync_root.display()
                        )));
                    }
                    let root_meta =
                        fs::symlink_metadata(&self.inner.config.sync_root).map_err(|e| {
                            StorageError::Io(format!(
                                "failed to stat Nextcloud sync root `{}`: {e}",
                                self.inner.config.sync_root.display()
                            ))
                        })?;
                    if is_symlink_or_reparse_point(&root_meta) || !root_meta.is_dir() {
                        return Err(StorageError::Io(format!(
                            "refusing to mount workspace under symlinked sync root `{}`",
                            self.inner.config.sync_root.display()
                        )));
                    }
                }
                fs::create_dir_all(&dir).map_err(|create_err| {
                    StorageError::Io(format!(
                        "failed to create workspace directory `{}`: {create_err}",
                        dir.display()
                    ))
                })?;
                let created_meta = fs::symlink_metadata(&dir).map_err(|stat_err| {
                    StorageError::Io(format!(
                        "failed to stat created workspace directory `{}`: {stat_err}",
                        dir.display()
                    ))
                })?;
                if is_symlink_or_reparse_point(&created_meta) || !created_meta.is_dir() {
                    return Err(StorageError::Io(format!(
                        "refusing to mount symlinked or non-directory workspace `{}`",
                        dir.display()
                    )));
                }
            }
            Err(err) => {
                return Err(StorageError::Offline(format!(
                    "workspace directory `{}` is not accessible: {err}",
                    dir.display()
                )));
            }
        }

        let canonical_dir = fs::canonicalize(&dir).map_err(|err| {
            StorageError::Io(format!(
                "failed to canonicalize mounted workspace directory `{}`: {err}",
                dir.display()
            ))
        })?;

        let initial_scan = scan_workspace_dir_metadata(
            &workspace_id,
            &canonical_dir,
            self.inner.config.max_dir_entries,
        )?;

        let mut initial_snapshot = WorkspaceSnapshot::new();
        for (blob_id, entry) in initial_scan.blobs {
            if let Some(ref orig_id) = entry.is_conflict_copy {
                initial_snapshot
                    .active_conflicts
                    .entry(orig_id.clone())
                    .or_default()
                    .insert(blob_id.clone());
            }
            initial_snapshot.blobs.insert(blob_id, entry);
        }
        initial_snapshot.active_partials = initial_scan.active_partials;
        initial_snapshot.non_opaque_conflicts = initial_scan.non_opaque_conflicts;

        let mounted = Arc::new(MountedWorkspace {
            workspace_id: workspace_id.clone(),
            dir,
            canonical_dir,
            max_dir_entries: self.inner.config.max_dir_entries,
            write_generation: AtomicU64::new(0),
            write_lock: Mutex::new(()),
            snapshot: Mutex::new(initial_snapshot),
            broker: WorkspaceEventBroker::new(
                workspace_id.clone(),
                self.inner.config.event_capacity,
            ),
        });

        // Re-check idempotency under the write lock so concurrent `mount_workspace` calls
        // for the same folder never overwrite and close an already-active watcher.
        let replaced = {
            let mut guard = self
                .inner
                .workspaces
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if guard
                .get(&workspace_id)
                .is_some_and(|existing| existing.dir == mounted.dir)
            {
                return Ok(());
            }
            guard.insert(workspace_id, mounted)
        };

        if let Some(old) = replaced {
            // Drain any in-flight write on the replaced mount before closing its watchers.
            let write_drain = old
                .write_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            drop(write_drain);
            wake_all(old.broker.close_locked());
        }

        self.inner.watcher_control.nudge();
        Ok(())
    }

    fn unmount_workspace_inner(&self, workspace_id: &WorkspaceId) {
        let removed = self
            .inner
            .workspaces
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(workspace_id);

        if let Some(mounted) = removed {
            // Linearize unmount with any in-flight commit/delete holding `write_lock`.
            let write_drain = mounted
                .write_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            drop(write_drain);
            wake_all(mounted.broker.close_locked());
            self.inner.watcher_control.nudge();
        }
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

    fn current_webdav_hook(&self) -> Option<Arc<dyn NextcloudWebDavHook>> {
        self.inner
            .webdav_hook
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

enum LocalGetOutcome {
    Opened(BlobObject),
    DelegateToWebDav,
    DehydratedWithoutHook,
    NotFound,
}

impl StorageBackend for NextcloudSyncBackend {
    fn mount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let this = self.clone();
            let ws_id = workspace_id.clone();
            let dir = self.inner.config.resolve_workspace_dir(workspace_id);
            run_blocking(move || this.mount_workspace_dir(ws_id, dir)).await?
        })
    }

    fn unmount_workspace<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let this = self.clone();
            let ws_id = workspace_id.clone();
            run_blocking(move || {
                this.unmount_workspace_inner(&ws_id);
            })
            .await?;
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
            let hook = self.current_webdav_hook();
            let has_hook = hook.is_some();
            let chunk_size = self.inner.config.read_chunk_size.max(1);
            let addr_owned = address.clone();

            let outcome = run_blocking(move || {
                open_local_blob_or_classify(&mounted, &addr_owned, chunk_size, has_hook)
            })
            .await??;

            match outcome {
                LocalGetOutcome::Opened(obj) => Ok(obj),
                LocalGetOutcome::DelegateToWebDav => match hook {
                    Some(webdav) => webdav.fetch_blob(address).await,
                    None => Err(StorageError::NotFound {
                        workspace_id: address.workspace_id.as_str().to_owned(),
                        blob_id: address.blob_id.as_str().to_owned(),
                    }),
                },
                LocalGetOutcome::DehydratedWithoutHook => {
                    Err(StorageError::BackendUnavailable(format!(
                        "opaque blob `{address}` is a dehydrated Nextcloud VFS placeholder (`{NEXTCLOUD_VFS_SUFFIX}`) and no WebDAV on-demand fetch hook is configured"
                    )))
                }
                LocalGetOutcome::NotFound => Err(StorageError::NotFound {
                    workspace_id: address.workspace_id.as_str().to_owned(),
                    blob_id: address.blob_id.as_str().to_owned(),
                }),
            }
        })
    }

    fn put_blob_atomic<'a>(
        &'a self,
        address: &'a BlobAddress,
        mut stream: BlobStream,
        condition: WriteCondition,
    ) -> BoxFuture<'a, Result<BlobMetadata, StorageError>> {
        Box::pin(async move {
            let mounted = self.get_mounted(&address.workspace_id)?;

            // Fast-fail online & optimistic concurrency check before streaming ciphertext.
            {
                let mounted_check = Arc::clone(&mounted);
                let addr_check = address.clone();
                let cond_check = condition.clone();
                let check_res = run_blocking(move || {
                    fast_check_put_precondition(&mounted_check, &addr_check, &cond_check)
                })
                .await?;
                let (pre_result, wakers) = check_res;
                wake_all(wakers);
                pre_result?;
            }

            let staging_name = format!(
                "{STAGING_FILE_PREFIX}{}-{}",
                address.blob_id.as_str(),
                Uuid::new_v4()
            );
            let staging_path = mounted.anchored_child_path(&staging_name)?;

            let mounted_stage = Arc::clone(&mounted);
            let open_path = staging_path.clone();
            let (mut file, staging_guard) =
                run_blocking(move || create_staging_file(&mounted_stage, &open_path)).await??;

            while let Some(chunk_res) = stream.next_chunk().await {
                let chunk = chunk_res?;
                let addr_label = address.relative_path();
                file = run_blocking(move || {
                    file.write_all(&chunk).map_err(|err| {
                        StorageError::Io(format!(
                            "failed writing encrypted staging chunk for `{addr_label}`: {err}"
                        ))
                    })?;
                    Ok::<File, StorageError>(file)
                })
                .await??;
            }

            let inner_commit = Arc::clone(&self.inner);
            let mounted_commit = Arc::clone(&mounted);
            let addr_commit = address.clone();
            let (result, wakers) = run_blocking(move || {
                commit_staged_blob(
                    &inner_commit,
                    &mounted_commit,
                    &addr_commit,
                    &staging_path,
                    staging_guard,
                    file,
                    &condition,
                )
            })
            .await?;

            wake_all(wakers);
            result
        })
    }

    fn delete_blob<'a>(
        &'a self,
        address: &'a BlobAddress,
        expected_version: Option<&'a VersionToken>,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        Box::pin(async move {
            let mounted = self.get_mounted(&address.workspace_id)?;
            let inner = Arc::clone(&self.inner);
            let addr_owned = address.clone();
            let expected_owned = expected_version.cloned();

            let (result, wakers) = run_blocking(move || {
                verify_mounted_dir_anchor(&mounted).map_or_else(
                    |err| (Err(err), Vec::new()),
                    |()| delete_blob_locked(&inner, &mounted, &addr_owned, expected_owned.as_ref()),
                )
            })
            .await?;

            wake_all(wakers);
            result
        })
    }

    fn list_blobs<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<Vec<BlobMetadata>, StorageError>> {
        Box::pin(async move {
            let mounted = self.get_mounted(workspace_id)?;
            run_blocking(move || {
                verify_mounted_dir_anchor(&mounted)?;
                // Strictly inspects directory entries and `symlink_metadata` — never opens files,
                // guaranteeing Nextcloud VFS placeholders remain dehydrated.
                let scanned = scan_workspace_dir_metadata(
                    &mounted.workspace_id,
                    &mounted.canonical_dir,
                    mounted.max_dir_entries,
                )?;
                Ok(scanned
                    .blobs
                    .into_values()
                    .map(|entry| entry.metadata)
                    .collect())
            })
            .await?
        })
    }

    fn watch_sync_state<'a>(
        &'a self,
        workspace_id: &'a WorkspaceId,
    ) -> BoxFuture<'a, Result<SyncEventStream, StorageError>> {
        Box::pin(async move {
            let mounted = self.get_mounted(workspace_id)?;
            Ok(mounted.broker.subscribe())
        })
    }
}

/// Offloads blocking filesystem operations onto Tokio's blocking thread pool when a Tokio
/// runtime is active, falling back gracefully to inline execution on non-Tokio executors.
async fn run_blocking<F, T>(f: F) -> Result<T, StorageError>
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

/// RAII cleanup guard ensuring temporary encrypted staging files are ALWAYS removed
/// safely inside the anchored workspace directory on error, cancellation, or drop unless
/// explicitly disarmed after atomic rename.
struct StagingFileGuard {
    mounted: Arc<MountedWorkspace>,
    path: Option<PathBuf>,
    #[cfg(unix)]
    dev_ino: (u64, u64),
}

impl StagingFileGuard {
    fn new(mounted: Arc<MountedWorkspace>, path: PathBuf, meta: &Metadata) -> Self {
        #[cfg(unix)]
        let dev_ino = {
            use std::os::unix::fs::MetadataExt as _;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let _ = meta;
        Self {
            mounted,
            path: Some(path),
            #[cfg(unix)]
            dev_ino,
        }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for StagingFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take()
            && verify_mounted_dir_anchor(&self.mounted).is_ok()
            && let Ok(meta) = fs::symlink_metadata(&path)
            && !is_symlink_or_reparse_point(&meta)
            && meta.is_file()
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if (meta.dev(), meta.ino()) != self.dev_ino {
                    return;
                }
            }
            let _ = fs::remove_file(path);
        }
    }
}

enum FileReadState {
    Idle(Option<File>),
    Reading(tokio::task::JoinHandle<(File, io::Result<Vec<u8>>)>),
    Done,
}

/// Chunked streaming reader over an explicitly opened opaque blob file.
///
/// Offloads each `File::read` call to `tokio::task::spawn_blocking` when polled on a
/// Tokio runtime so OS-native VFS hydration never blocks async executor threads.
struct FileChunkStream {
    state: FileReadState,
    chunk_size: usize,
}

impl FileChunkStream {
    const fn new(file: File, chunk_size: usize) -> Self {
        Self {
            state: FileReadState::Idle(Some(file)),
            chunk_size,
        }
    }
}

fn read_single_chunk(file: &mut File, chunk_size: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; chunk_size];
    loop {
        match file.read(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

impl AsyncByteStream for FileChunkStream {
    fn poll_next_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Vec<u8>, StorageError>>> {
        let chunk_size = self.chunk_size;
        loop {
            match &mut self.state {
                FileReadState::Done => return Poll::Ready(None),
                FileReadState::Idle(slot) => {
                    let Some(mut file) = slot.take() else {
                        self.state = FileReadState::Done;
                        return Poll::Ready(None);
                    };

                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let join = handle.spawn_blocking(move || {
                            let res = read_single_chunk(&mut file, chunk_size);
                            (file, res)
                        });
                        self.state = FileReadState::Reading(join);
                    } else {
                        match read_single_chunk(&mut file, chunk_size) {
                            Ok(buf) if buf.is_empty() => {
                                self.state = FileReadState::Done;
                                return Poll::Ready(None);
                            }
                            Ok(buf) => {
                                self.state = FileReadState::Idle(Some(file));
                                return Poll::Ready(Some(Ok(buf)));
                            }
                            Err(err) => {
                                self.state = FileReadState::Done;
                                return Poll::Ready(Some(Err(StorageError::StreamError(format!(
                                    "failed reading opaque blob chunk: {err}"
                                )))));
                            }
                        }
                    }
                }
                FileReadState::Reading(join) => match Pin::new(join).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok((file, Ok(buf)))) => {
                        if buf.is_empty() {
                            self.state = FileReadState::Done;
                            return Poll::Ready(None);
                        }
                        self.state = FileReadState::Idle(Some(file));
                        return Poll::Ready(Some(Ok(buf)));
                    }
                    Poll::Ready(Ok((_, Err(err)))) => {
                        self.state = FileReadState::Done;
                        return Poll::Ready(Some(Err(StorageError::StreamError(format!(
                            "failed reading opaque blob chunk: {err}"
                        )))));
                    }
                    Poll::Ready(Err(join_err)) => {
                        self.state = FileReadState::Done;
                        return Poll::Ready(Some(Err(StorageError::StreamError(format!(
                            "blocking blob read task failed: {join_err}"
                        )))));
                    }
                },
            }
        }
    }
}

fn open_local_blob_or_classify(
    mounted: &MountedWorkspace,
    address: &BlobAddress,
    chunk_size: usize,
    has_webdav_hook: bool,
) -> Result<LocalGetOutcome, StorageError> {
    verify_mounted_dir_anchor(mounted)?;

    let target_path = mounted.anchored_blob_path(&address.blob_id)?;
    let vfs_path = mounted.anchored_vfs_placeholder_path(&address.blob_id)?;

    match fs::symlink_metadata(&target_path) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
                return Err(StorageError::Io(format!(
                    "refusing to read non-regular blob path `{}`",
                    target_path.display()
                )));
            }
            // On Windows CFAPI VFS, dehydrated placeholders live at `<blob_id>` with
            // OFFLINE/RECALL attributes. Prefer an attached WebDAV hook over forcing
            // OS-level disk hydration when one is configured.
            if detect_os_vfs_hydration(&meta).is_dehydrated() && has_webdav_hook {
                return Ok(LocalGetOutcome::DelegateToWebDav);
            }

            // Explicit `get_blob` is the ONLY path permitted to open/hydrate a file.
            // Open with `FILE_FLAG_OPEN_REPARSE_POINT` everywhere EXCEPT when intentionally
            // hydrating a verified non-symlink dehydrated Windows CFAPI placeholder.
            let allow_cfapi_hydration = is_verified_dehydrated_cfapi_placeholder(&meta);
            let file = open_regular_file_no_follow(&target_path, address, allow_cfapi_hydration)?;
            let opened_meta = file.metadata().map_err(|err| {
                StorageError::Io(format!(
                    "failed to inspect opened opaque blob `{address}` metadata: {err}"
                ))
            })?;
            if is_symlink_or_reparse_point(&opened_meta) || !opened_meta.file_type().is_file() {
                return Err(StorageError::Io(format!(
                    "refusing to read symlink or non-regular blob handle for `{address}`"
                )));
            }
            verify_mounted_dir_anchor(mounted)?;
            let blob_meta = build_blob_metadata(
                &address.workspace_id,
                &address.blob_id,
                &opened_meta,
                BlobHydrationState::Hydrated,
            );
            let stream = BlobStream::from_stream(FileChunkStream::new(file, chunk_size));
            Ok(LocalGetOutcome::Opened(BlobObject::new(blob_meta, stream)))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let has_vfs_placeholder = fs::symlink_metadata(&vfs_path)
                .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.is_file());

            if has_webdav_hook {
                return Ok(LocalGetOutcome::DelegateToWebDav);
            }
            if has_vfs_placeholder {
                return Ok(LocalGetOutcome::DehydratedWithoutHook);
            }
            Ok(LocalGetOutcome::NotFound)
        }
        Err(err) => Err(StorageError::Io(format!(
            "failed to stat opaque blob `{address}`: {err}"
        ))),
    }
}

fn fast_check_put_precondition(
    mounted: &MountedWorkspace,
    address: &BlobAddress,
    condition: &WriteCondition,
) -> (Result<(), StorageError>, Vec<Waker>) {
    if let Err(err) = verify_mounted_dir_anchor(mounted) {
        return (Err(err), Vec::new());
    }
    let _guard = mounted
        .write_lock
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let existing = match read_current_blob_version(mounted, &address.blob_id) {
        Ok(ver) => ver,
        Err(err) => return (Err(err), Vec::new()),
    };
    if let Err(conflict_err) = verify_write_condition(address, existing.as_ref(), condition) {
        let wakers = publish_write_conflict(mounted, &address.blob_id, condition, existing);
        return (Err(conflict_err), wakers);
    }
    (Ok(()), Vec::new())
}

fn is_current_mount(
    inner: &NextcloudInner,
    workspace_id: &WorkspaceId,
    mounted: &Arc<MountedWorkspace>,
) -> bool {
    inner
        .workspaces
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .get(workspace_id)
        .is_some_and(|current| Arc::ptr_eq(current, mounted))
}

fn run_metadata_watch_loop(
    weak_inner: &Weak<NextcloudInner>,
    control: &WatcherControl,
    interval: Duration,
) {
    let mut seen_generation = 0_u64;
    loop {
        let Some(inner) = weak_inner.upgrade() else {
            return;
        };

        let mounted_list: Vec<Arc<MountedWorkspace>> = inner
            .workspaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();

        for mounted in mounted_list {
            let _ = reconcile_mounted_workspace(&mounted);
        }
        drop(inner);

        let mut guard = control.state.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.shutdown {
            return;
        }
        if guard.wake_generation != seen_generation {
            seen_generation = guard.wake_generation;
            continue;
        }
        let (next_guard, _) = control
            .condvar
            .wait_timeout(guard, interval)
            .unwrap_or_else(PoisonError::into_inner);
        guard = next_guard;
        if guard.shutdown {
            return;
        }
        seen_generation = guard.wake_generation;
    }
}

fn is_symlink_or_reparse_point(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        classify_windows_reparse_attributes(
            meta.file_type().is_symlink(),
            meta.is_dir(),
            meta.file_attributes(),
            meta.len(),
        ) == WindowsReparseVerdict::Disallowed
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_verified_dehydrated_cfapi_placeholder(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        classify_windows_reparse_attributes(
            meta.file_type().is_symlink(),
            meta.is_dir(),
            meta.file_attributes(),
            meta.len(),
        ) == WindowsReparseVerdict::CfapiDehydratedPlaceholder
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn open_regular_file_no_follow(
    path: &Path,
    address: &BlobAddress,
    allow_cfapi_hydration: bool,
) -> Result<File, StorageError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = allow_cfapi_hydration;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        if !allow_cfapi_hydration {
            opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
        }
    }
    opts.open(path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return StorageError::Io(format!(
                "refusing to follow symbolic link for opaque blob `{address}`"
            ));
        }
        StorageError::Io(format!("failed to open opaque blob `{address}`: {err}"))
    })
}

fn create_staging_file(
    mounted: &Arc<MountedWorkspace>,
    path: &Path,
) -> Result<(File, StagingFileGuard), StorageError> {
    verify_mounted_dir_anchor(mounted)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path).map_err(|err| {
        StorageError::Io(format!(
            "failed to create encrypted staging file `{}`: {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|err| {
        StorageError::Io(format!(
            "failed to inspect encrypted staging file `{}`: {err}",
            path.display()
        ))
    })?;
    if is_symlink_or_reparse_point(&meta) || !meta.file_type().is_file() {
        return Err(StorageError::Io(format!(
            "refusing non-regular staging file `{}`",
            path.display()
        )));
    }
    let guard = StagingFileGuard::new(Arc::clone(mounted), path.to_path_buf(), &meta);
    Ok((file, guard))
}

fn sync_parent_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        if let Ok(dir_file) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(dir)
        {
            let _ = dir_file.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

/// Verifies that the mounted workspace directory still exists as a real non-symlinked
/// directory resolving to its anchored canonical path (rejecting symlink swaps while
/// preserving offline-removal + real-recreate recovery).
fn verify_mounted_dir_anchor(mounted: &MountedWorkspace) -> Result<(), StorageError> {
    match fs::symlink_metadata(&mounted.dir) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) {
                return Err(StorageError::Io(format!(
                    "mounted workspace directory `{}` was replaced with a symlink or reparse point",
                    mounted.dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(StorageError::Offline(format!(
                    "mounted workspace path `{}` is no longer a directory",
                    mounted.dir.display()
                )));
            }
        }
        Err(err) => {
            return Err(StorageError::Offline(format!(
                "mounted workspace `{}` is offline or unreachable at `{}`: {err}",
                mounted.workspace_id,
                mounted.dir.display()
            )));
        }
    }

    let resolved = fs::canonicalize(&mounted.dir).map_err(|err| {
        StorageError::Offline(format!(
            "mounted workspace `{}` is offline or unreachable at `{}`: {err}",
            mounted.workspace_id,
            mounted.dir.display()
        ))
    })?;
    if resolved != mounted.canonical_dir {
        return Err(StorageError::Io(format!(
            "mounted workspace directory `{}` escaped its anchored canonical path",
            mounted.dir.display()
        )));
    }
    Ok(())
}

fn read_current_blob_version(
    mounted: &MountedWorkspace,
    blob_id: &BlobId,
) -> Result<Option<VersionToken>, StorageError> {
    let target_path = mounted.anchored_blob_path(blob_id)?;
    match fs::symlink_metadata(&target_path) {
        Ok(meta) if !is_symlink_or_reparse_point(&meta) && meta.is_file() => {
            let hydration = detect_os_vfs_hydration(&meta);
            return Ok(Some(version_token_from_metadata(&meta, hydration)));
        }
        Ok(_) => {
            return Err(StorageError::Io(format!(
                "blob target `{}` is not a regular file",
                target_path.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(StorageError::Io(format!(
                "failed to stat `{}`: {err}",
                target_path.display()
            )));
        }
    }

    let vfs_path = mounted.anchored_vfs_placeholder_path(blob_id)?;
    match fs::symlink_metadata(&vfs_path) {
        Ok(meta) if !is_symlink_or_reparse_point(&meta) && meta.is_file() => Ok(Some(
            version_token_from_metadata(&meta, BlobHydrationState::DehydratedPlaceholder),
        )),
        Ok(_) | Err(_) => Ok(None),
    }
}

fn publish_write_conflict(
    mounted: &MountedWorkspace,
    blob_id: &BlobId,
    condition: &WriteCondition,
    existing: Option<VersionToken>,
) -> Vec<Waker> {
    let expected_tok = match condition {
        WriteCondition::IfMatch(tok) => Some(tok.clone()),
        WriteCondition::Any | WriteCondition::IfNotExists => None,
    };
    let detail = ConflictDetail::new(expected_tok, existing.clone());
    let (_, wakers) = mounted.broker.publish_locked(
        Some(blob_id.clone()),
        SyncState::Conflict,
        existing,
        Some(detail),
        now_epoch_ms(),
    );
    wakers
}

/// Scans a mounted workspace directory purely via `read_dir` + `symlink_metadata` (never
/// calling `open()` or reading bytes), enforcing a strict `max_dir_entries` work budget
/// across ALL directory entries and returning deterministic `BlobId`-ordered metadata.
fn scan_workspace_dir_metadata(
    workspace_id: &WorkspaceId,
    dir: &Path,
    max_dir_entries: usize,
) -> Result<ScannedWorkspace, StorageError> {
    let read_dir = fs::read_dir(dir).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            StorageError::Offline(format!(
                "workspace directory `{}` is missing or offline: {err}",
                dir.display()
            ))
        } else {
            StorageError::Io(format!(
                "failed to read workspace directory `{}`: {err}",
                dir.display()
            ))
        }
    })?;

    let mut blobs: BTreeMap<BlobId, TrackedBlob> = BTreeMap::new();
    let mut active_partials: BTreeSet<BlobId> = BTreeSet::new();
    let mut non_opaque_conflicts: BTreeMap<BlobId, BTreeSet<String>> = BTreeMap::new();
    let mut seen_entries = 0_usize;

    for entry_res in read_dir {
        seen_entries = seen_entries.saturating_add(1);
        if seen_entries > max_dir_entries {
            return Err(StorageError::BackendUnavailable(format!(
                "Nextcloud workspace directory `{workspace_id}` exceeded maximum directory entry budget ({max_dir_entries})"
            )));
        }

        let entry = entry_res.map_err(|err| {
            StorageError::Io(format!(
                "failed iterating workspace directory `{}`: {err}",
                dir.display()
            ))
        })?;

        let file_name_os = entry.file_name();
        let Some(file_name) = file_name_os.to_str() else {
            continue;
        };

        if let Some(partial_target) = extract_partial_transfer_blob_id(file_name) {
            active_partials.insert(partial_target);
            continue;
        }
        if should_ignore_entry_name(file_name) {
            continue;
        }

        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }

        let (stem, is_vfs_suffix) = match file_name.strip_suffix(NEXTCLOUD_VFS_SUFFIX) {
            Some(stripped) => (stripped, true),
            None => (file_name, false),
        };

        let Ok(blob_id) = BlobId::new(stem) else {
            record_non_opaque_conflict_if_applicable(
                workspace_id,
                file_name,
                stem,
                &mut non_opaque_conflicts,
            );
            continue;
        };

        let hydration = if is_vfs_suffix {
            BlobHydrationState::DehydratedPlaceholder
        } else {
            detect_os_vfs_hydration(&meta)
        };

        let blob_meta = build_blob_metadata(workspace_id, &blob_id, &meta, hydration);
        let is_conflict_copy =
            parse_nextcloud_conflict_filename(file_name).map(|(orig_id, _)| orig_id);

        if let Some(existing) = blobs.get(&blob_id)
            && !existing.metadata.is_dehydrated()
            && hydration.is_dehydrated()
        {
            continue;
        }

        blobs.insert(
            blob_id,
            TrackedBlob {
                metadata: blob_meta,
                is_conflict_copy,
            },
        );
    }

    Ok(ScannedWorkspace {
        blobs,
        active_partials,
        non_opaque_conflicts,
    })
}

fn record_non_opaque_conflict_if_applicable(
    workspace_id: &WorkspaceId,
    file_name: &str,
    stem: &str,
    non_opaque_conflicts: &mut BTreeMap<BlobId, BTreeSet<String>>,
) {
    let lower = stem.to_ascii_lowercase();
    let is_conflict_like =
        stem.contains(NEXTCLOUD_CONFLICT_MARKER) || lower.contains(LEGACY_CONFLICT_MARKER);
    if !is_conflict_like {
        return;
    }

    tracing::warn!(
        workspace_id = %workspace_id,
        file_name = %file_name,
        "Nextcloud conflict filename is not a valid opaque BlobId; surfacing conflict on target blob"
    );

    let orig_prefix = stem
        .find(NEXTCLOUD_CONFLICT_MARKER)
        .map(|idx| &stem[..idx])
        .or_else(|| {
            lower
                .find(LEGACY_CONFLICT_MARKER)
                .map(|idx| stem[..idx].trim_end_matches([' ', '(', '_']))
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

#[allow(clippy::too_many_lines)]
fn commit_staged_blob(
    inner: &NextcloudInner,
    mounted: &Arc<MountedWorkspace>,
    address: &BlobAddress,
    staging_path: &Path,
    mut staging_guard: StagingFileGuard,
    file: File,
    condition: &WriteCondition,
) -> (Result<BlobMetadata, StorageError>, Vec<Waker>) {
    if let Err(err) = file.sync_all() {
        drop(file);
        drop(staging_guard);
        return (
            Err(StorageError::Io(format!(
                "failed flushing encrypted staging file for `{address}`: {err}"
            ))),
            Vec::new(),
        );
    }

    let mut wakers_to_notify = Vec::new();
    let _write_guard = mounted
        .write_lock
        .lock()
        .unwrap_or_else(PoisonError::into_inner);

    // Re-verify the workspace is still mounted at the exact same mount instance after
    // streaming completed; abort cleanly without renaming into an unmounted folder.
    if !is_current_mount(inner, &address.workspace_id, mounted) {
        drop(file);
        drop(staging_guard);
        return (
            Err(StorageError::WorkspaceNotMounted(
                address.workspace_id.as_str().to_owned(),
            )),
            wakers_to_notify,
        );
    }

    if let Err(err) = verify_mounted_dir_anchor(mounted) {
        drop(file);
        drop(staging_guard);
        return (Err(err), wakers_to_notify);
    }

    let existing = match read_current_blob_version(mounted, &address.blob_id) {
        Ok(ver) => ver,
        Err(err) => {
            drop(file);
            drop(staging_guard);
            return (Err(err), wakers_to_notify);
        }
    };
    if let Err(conflict_err) = verify_write_condition(address, existing.as_ref(), condition) {
        drop(file);
        drop(staging_guard);
        let wakers = publish_write_conflict(mounted, &address.blob_id, condition, existing);
        wakers_to_notify.extend(wakers);
        return (Err(conflict_err), wakers_to_notify);
    }

    bump_mtime_if_version_collides(&file, existing.as_ref());
    let stage_handle_meta = match file.metadata() {
        Ok(m) => m,
        Err(err) => {
            drop(file);
            drop(staging_guard);
            return (
                Err(StorageError::Io(format!(
                    "failed inspecting staged handle metadata for `{address}`: {err}"
                ))),
                wakers_to_notify,
            );
        }
    };
    // Close the file descriptor before atomic rename (required on Windows).
    drop(file);

    if let Err(err) = verify_mounted_dir_anchor(mounted) {
        drop(staging_guard);
        return (Err(err), wakers_to_notify);
    }

    match fs::symlink_metadata(staging_path) {
        Ok(stage_lstat) if !is_symlink_or_reparse_point(&stage_lstat) && stage_lstat.is_file() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if (stage_lstat.dev(), stage_lstat.ino())
                    != (stage_handle_meta.dev(), stage_handle_meta.ino())
                {
                    drop(staging_guard);
                    return (
                        Err(StorageError::Io(format!(
                            "staging file identity changed before commit for `{address}`"
                        ))),
                        wakers_to_notify,
                    );
                }
            }
            #[cfg(not(unix))]
            let _ = &stage_handle_meta;
        }
        _ => {
            drop(staging_guard);
            return (
                Err(StorageError::Io(format!(
                    "staging file missing or replaced before commit for `{address}`"
                ))),
                wakers_to_notify,
            );
        }
    }

    let target_path = match mounted.anchored_blob_path(&address.blob_id) {
        Ok(p) => p,
        Err(err) => {
            drop(staging_guard);
            return (Err(err), wakers_to_notify);
        }
    };
    match fs::symlink_metadata(&target_path) {
        Ok(meta) if is_symlink_or_reparse_point(&meta) || !meta.is_file() => {
            drop(staging_guard);
            return (
                Err(StorageError::Io(format!(
                    "refusing to rename over symlink or non-regular target `{}`",
                    target_path.display()
                ))),
                wakers_to_notify,
            );
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            drop(staging_guard);
            return (
                Err(StorageError::Io(format!(
                    "failed to stat commit target `{address}`: {err}"
                ))),
                wakers_to_notify,
            );
        }
    }

    if let Err(err) = fs::rename(staging_path, &target_path) {
        drop(staging_guard);
        return (
            Err(StorageError::Io(format!(
                "atomic rename failed for `{address}`: {err}"
            ))),
            wakers_to_notify,
        );
    }
    staging_guard.disarm();

    if let Ok(vfs_placeholder) = mounted.anchored_vfs_placeholder_path(&address.blob_id)
        && verify_mounted_dir_anchor(mounted).is_ok()
        && fs::symlink_metadata(&vfs_placeholder)
            .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.is_file())
    {
        let _ = fs::remove_file(&vfs_placeholder);
    }
    sync_parent_dir_best_effort(&mounted.canonical_dir);

    let final_fs_meta = match fs::symlink_metadata(&target_path) {
        Ok(meta) => meta,
        Err(err) => {
            return (
                Err(StorageError::Io(format!(
                    "failed to stat published blob `{address}`: {err}"
                ))),
                wakers_to_notify,
            );
        }
    };
    let blob_meta = build_blob_metadata(
        &address.workspace_id,
        &address.blob_id,
        &final_fs_meta,
        BlobHydrationState::Hydrated,
    );

    record_published_blob_in_snapshot(mounted, &address.blob_id, &blob_meta);
    mounted.write_generation.fetch_add(1, Ordering::SeqCst);

    // Emit Syncing -> Synced only after atomic rename succeeds so failed renames never
    // leave subscribers stuck in Syncing.
    let ts = now_epoch_ms();
    let (_, w1) = mounted.broker.publish_locked(
        Some(address.blob_id.clone()),
        SyncState::Syncing,
        existing,
        None,
        ts,
    );
    let (_, w2) = mounted.broker.publish_locked(
        Some(address.blob_id.clone()),
        SyncState::Synced,
        Some(blob_meta.version.clone()),
        None,
        now_epoch_ms(),
    );
    wakers_to_notify.extend(w1);
    wakers_to_notify.extend(w2);
    (Ok(blob_meta), wakers_to_notify)
}

fn bump_mtime_if_version_collides(file: &File, existing: Option<&VersionToken>) {
    if let Some(prev_ver) = existing
        && let Ok(stage_meta) = file.metadata()
        && &version_token_from_metadata(&stage_meta, BlobHydrationState::Hydrated) == prev_ver
    {
        let bumped =
            stage_meta.modified().unwrap_or_else(|_| SystemTime::now()) + Duration::from_millis(2);
        let _ = file.set_modified(bumped);
        let _ = file.sync_all();
    }
}

fn record_published_blob_in_snapshot(
    mounted: &MountedWorkspace,
    blob_id: &BlobId,
    blob_meta: &BlobMetadata,
) {
    let mut snap = mounted
        .snapshot
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let is_conflict_copy =
        parse_nextcloud_conflict_filename(blob_id.as_str()).map(|(orig, _)| orig);
    if let Some(ref orig_id) = is_conflict_copy {
        snap.active_conflicts
            .entry(orig_id.clone())
            .or_default()
            .insert(blob_id.clone());
    }
    snap.blobs.insert(
        blob_id.clone(),
        TrackedBlob {
            metadata: blob_meta.clone(),
            is_conflict_copy,
        },
    );
}

fn resolve_deletable_blob_path(
    mounted: &MountedWorkspace,
    address: &BlobAddress,
) -> Result<(PathBuf, VersionToken), StorageError> {
    let target_path = mounted.anchored_blob_path(&address.blob_id)?;
    if let Ok(meta) = fs::symlink_metadata(&target_path) {
        if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
            return Err(StorageError::Io(format!(
                "refusing to delete non-regular blob path `{}`",
                target_path.display()
            )));
        }
        let hydration = detect_os_vfs_hydration(&meta);
        return Ok((target_path, version_token_from_metadata(&meta, hydration)));
    }

    let vfs_path = mounted.anchored_vfs_placeholder_path(&address.blob_id)?;
    if let Ok(meta) = fs::symlink_metadata(&vfs_path) {
        if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
            return Err(StorageError::Io(format!(
                "refusing to delete non-regular placeholder path `{}`",
                vfs_path.display()
            )));
        }
        return Ok((
            vfs_path,
            version_token_from_metadata(&meta, BlobHydrationState::DehydratedPlaceholder),
        ));
    }

    Err(StorageError::NotFound {
        workspace_id: address.workspace_id.as_str().to_owned(),
        blob_id: address.blob_id.as_str().to_owned(),
    })
}

fn delete_blob_locked(
    inner: &NextcloudInner,
    mounted: &Arc<MountedWorkspace>,
    address: &BlobAddress,
    expected_version: Option<&VersionToken>,
) -> (Result<(), StorageError>, Vec<Waker>) {
    let mut wakers_to_notify = Vec::new();
    let _write_guard = mounted
        .write_lock
        .lock()
        .unwrap_or_else(PoisonError::into_inner);

    if !is_current_mount(inner, &address.workspace_id, mounted) {
        return (
            Err(StorageError::WorkspaceNotMounted(
                address.workspace_id.as_str().to_owned(),
            )),
            wakers_to_notify,
        );
    }

    if let Err(err) = verify_mounted_dir_anchor(mounted) {
        return (Err(err), wakers_to_notify);
    }

    let (remove_path, current_version) = match resolve_deletable_blob_path(mounted, address) {
        Ok(found) => found,
        Err(err) => return (Err(err), wakers_to_notify),
    };

    if let Some(expected) = expected_version
        && expected != &current_version
    {
        let detail = ConflictDetail::new(Some(expected.clone()), Some(current_version.clone()));
        let (_, wakers) = mounted.broker.publish_locked(
            Some(address.blob_id.clone()),
            SyncState::Conflict,
            Some(current_version.clone()),
            Some(detail),
            now_epoch_ms(),
        );
        wakers_to_notify.extend(wakers);
        return (
            Err(StorageError::Conflict {
                workspace_id: address.workspace_id.as_str().to_owned(),
                blob_id: address.blob_id.as_str().to_owned(),
                expected: Some(expected.as_str().to_owned()),
                actual: Some(current_version.as_str().to_owned()),
            }),
            wakers_to_notify,
        );
    }

    if let Err(err) = verify_mounted_dir_anchor(mounted) {
        return (Err(err), wakers_to_notify);
    }

    if let Err(err) = fs::remove_file(&remove_path) {
        return (
            Err(StorageError::Io(format!(
                "failed to delete opaque blob `{address}`: {err}"
            ))),
            wakers_to_notify,
        );
    }

    // Also remove any transiently coexisting `.nextcloud` placeholder so the deleted blob
    // cannot be resurrected by the next watcher scan (only if still a real non-symlink file).
    if let Ok(vfs_placeholder) = mounted.anchored_vfs_placeholder_path(&address.blob_id)
        && remove_path != vfs_placeholder
        && verify_mounted_dir_anchor(mounted).is_ok()
        && fs::symlink_metadata(&vfs_placeholder)
            .is_ok_and(|m| !is_symlink_or_reparse_point(&m) && m.is_file())
    {
        let _ = fs::remove_file(&vfs_placeholder);
    }
    sync_parent_dir_best_effort(&mounted.canonical_dir);

    let resolved_orig = remove_blob_from_snapshot(mounted, &address.blob_id);
    mounted.write_generation.fetch_add(1, Ordering::SeqCst);

    // Emit Syncing -> Synced only after removal succeeds so failed deletes never leave
    // subscribers stuck in Syncing.
    let (_, w1) = mounted.broker.publish_locked(
        Some(address.blob_id.clone()),
        SyncState::Syncing,
        Some(current_version),
        None,
        now_epoch_ms(),
    );
    let (_, w2) = mounted.broker.publish_locked(
        Some(address.blob_id.clone()),
        SyncState::Synced,
        None,
        None,
        now_epoch_ms(),
    );
    wakers_to_notify.extend(w1);
    wakers_to_notify.extend(w2);

    if let Some((orig_id, orig_ver)) = resolved_orig {
        let (_, w3) = mounted.broker.publish_locked(
            Some(orig_id),
            SyncState::Synced,
            orig_ver,
            None,
            now_epoch_ms(),
        );
        wakers_to_notify.extend(w3);
    }

    (Ok(()), wakers_to_notify)
}

fn remove_blob_from_snapshot(
    mounted: &MountedWorkspace,
    blob_id: &BlobId,
) -> Option<(BlobId, Option<VersionToken>)> {
    let mut snap = mounted
        .snapshot
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let orig_id = snap
        .blobs
        .remove(blob_id)
        .and_then(|entry| entry.is_conflict_copy)?;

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
            .map(|orig| (orig_id, Some(orig.metadata.version.clone())))
    }
}

fn should_ignore_entry_name(file_name: &str) -> bool {
    file_name.starts_with('.')
        || Path::new(file_name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("part"))
        || file_name.ends_with('~')
        || file_name.contains(".~")
}

fn extract_partial_transfer_blob_id(file_name: &str) -> Option<BlobId> {
    let ext = Path::new(file_name).extension()?;
    if !ext.eq_ignore_ascii_case("part") {
        return None;
    }
    let stem = file_name.get(..file_name.len().saturating_sub(5))?;
    let candidate = stem.strip_prefix('.').unwrap_or(stem);
    if candidate.starts_with("veil-tmp-") {
        return None;
    }
    let base = candidate.split('.').next()?;
    BlobId::new(base).ok()
}

fn detect_os_vfs_hydration(meta: &Metadata) -> BlobHydrationState {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
        const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
        const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
        const VFS_DEHYDRATED_MASK: u32 = FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;

        if (meta.file_attributes() & VFS_DEHYDRATED_MASK) != 0 {
            return BlobHydrationState::DehydratedPlaceholder;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
    }
    BlobHydrationState::Hydrated
}

fn build_blob_metadata(
    workspace_id: &WorkspaceId,
    blob_id: &BlobId,
    meta: &Metadata,
    hydration: BlobHydrationState,
) -> BlobMetadata {
    let updated_at_ms = metadata_mtime_ms(meta);
    let version = version_token_from_metadata(meta, hydration);
    BlobMetadata {
        workspace_id: workspace_id.clone(),
        id: blob_id.clone(),
        size_bytes: meta.len(),
        version,
        updated_at_ms,
        hydration,
    }
}

fn metadata_mtime_ms(meta: &Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn version_token_from_metadata(meta: &Metadata, hydration: BlobHydrationState) -> VersionToken {
    let size = meta.len();
    let (secs, nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0_u64, 0_u32), |d| (d.as_secs(), d.subsec_nanos()));
    let suffix = if hydration.is_dehydrated() {
        "-vfs"
    } else {
        ""
    };

    #[cfg(unix)]
    let raw = {
        use std::os::unix::fs::MetadataExt;
        format!("nc-{}-{size}-{secs}-{nanos}{suffix}", meta.ino())
    };
    #[cfg(not(unix))]
    let raw = format!("nc-{size}-{secs}-{nanos}{suffix}");

    VersionToken::new(raw).unwrap_or_else(|_| VersionToken::from_revision(0))
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn transition_workspace_posture_locked(
    mounted: &MountedWorkspace,
    new_state: SyncState,
) -> (Vec<SyncEvent>, Vec<Waker>) {
    let mut emitted = Vec::new();
    let mut wakers = Vec::new();
    let mut snap = mounted
        .snapshot
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if snap.sync_state != new_state {
        snap.sync_state = new_state.clone();
        let (evt, w) = mounted
            .broker
            .publish_locked(None, new_state, None, None, now_epoch_ms());
        emitted.push(evt);
        wakers.extend(w);
    }
    (emitted, wakers)
}

/// Reconciles a mounted workspace directory purely via metadata (`read_dir` + `symlink_metadata`),
/// scanning directory entries WITHOUT holding `mounted.write_lock` so concurrent `put_blob_atomic`/
/// `delete_blob` operations are never starved, then briefly acquiring `write_lock` to validate
/// `write_generation` and apply the snapshot diff (strict lock order `write_lock -> snapshot -> broker`).
///
/// On directory entry budget or I/O errors, preserves the last complete `snap.blobs` intact so
/// partial scans never emit phantom deletions.
#[allow(clippy::too_many_lines)]
fn reconcile_mounted_workspace(mounted: &MountedWorkspace) -> Vec<SyncEvent> {
    const MAX_CONCURRENT_WRITE_RETRIES: usize = 2;

    for _attempt in 0..=MAX_CONCURRENT_WRITE_RETRIES {
        let gen_before = mounted.write_generation.load(Ordering::SeqCst);
        let scan_res = verify_mounted_dir_anchor(mounted).and_then(|()| {
            scan_workspace_dir_metadata(
                &mounted.workspace_id,
                &mounted.canonical_dir,
                mounted.max_dir_entries,
            )
        });

        match scan_res {
            Err(StorageError::Offline(_)) => {
                let _write_guard = mounted
                    .write_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                return wake_and_return(transition_workspace_posture_locked(
                    mounted,
                    SyncState::Offline,
                ));
            }
            Err(err) => {
                tracing::warn!(
                    workspace_id = %mounted.workspace_id,
                    error = %err,
                    "Nextcloud workspace metadata scan failed; preserving last complete snapshot"
                );
                let _write_guard = mounted
                    .write_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                return wake_and_return(transition_workspace_posture_locked(
                    mounted,
                    SyncState::Error(err.to_string()),
                ));
            }
            Ok(scanned) => {
                let (emitted, wakers) = {
                    let _write_guard = mounted
                        .write_lock
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);

                    if mounted.write_generation.load(Ordering::SeqCst) != gen_before {
                        // A local commit/delete raced with our unlocked scan; retry cleanly
                        // without applying a stale directory view or emitting phantom deletions.
                        continue;
                    }

                    let mut emitted = Vec::new();
                    let mut wakers = Vec::new();
                    let ts = now_epoch_ms();

                    {
                        let mut snap = mounted
                            .snapshot
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);

                        if snap.sync_state != SyncState::Synced {
                            snap.sync_state = SyncState::Synced;
                            let (evt, w) = mounted.broker.publish_locked(
                                None,
                                SyncState::Synced,
                                None,
                                None,
                                ts,
                            );
                            emitted.push(evt);
                            wakers.extend(w);
                        }

                        let changed_ids = reconcile_changed_blobs(
                            mounted,
                            &mut snap,
                            &scanned.blobs,
                            ts,
                            &mut emitted,
                            &mut wakers,
                        );
                        reconcile_partial_transfers(
                            mounted,
                            &mut snap,
                            scanned.active_partials,
                            &scanned.blobs,
                            &changed_ids,
                            ts,
                            &mut emitted,
                            &mut wakers,
                        );
                        reconcile_non_opaque_conflicts(
                            mounted,
                            &mut snap,
                            scanned.non_opaque_conflicts,
                            &scanned.blobs,
                            ts,
                            &mut emitted,
                            &mut wakers,
                        );
                        reconcile_removed_blobs(
                            mounted,
                            &mut snap,
                            &scanned.blobs,
                            ts,
                            &mut emitted,
                            &mut wakers,
                        );
                        snap.blobs = scanned.blobs;
                    }

                    (emitted, wakers)
                };

                wake_all(wakers);
                return emitted;
            }
        }
    }

    Vec::new()
}

fn wake_and_return((emitted, wakers): (Vec<SyncEvent>, Vec<Waker>)) -> Vec<SyncEvent> {
    wake_all(wakers);
    emitted
}

#[allow(clippy::too_many_arguments)]
fn reconcile_partial_transfers(
    mounted: &MountedWorkspace,
    snap: &mut WorkspaceSnapshot,
    active_partials: BTreeSet<BlobId>,
    scanned_blobs: &BTreeMap<BlobId, TrackedBlob>,
    changed_ids: &BTreeSet<BlobId>,
    ts: u64,
    emitted: &mut Vec<SyncEvent>,
    wakers: &mut Vec<Waker>,
) {
    // Emit `Syncing` for newly observed `.part` transfers.
    for partial_id in &active_partials {
        if !snap.active_partials.contains(partial_id) {
            let (evt, w) = mounted.broker.publish_locked(
                Some(partial_id.clone()),
                SyncState::Syncing,
                None,
                None,
                ts,
            );
            emitted.push(evt);
            wakers.extend(w);
        }
    }

    // Clear `Syncing` when a `.part` transfer disappears WITHOUT creating/modifying the blob
    // (for example, an aborted or cancelled Nextcloud download).
    for prev_partial in &snap.active_partials {
        if !active_partials.contains(prev_partial) && !changed_ids.contains(prev_partial) {
            let existing_ver = scanned_blobs
                .get(prev_partial)
                .map(|b| b.metadata.version.clone());
            let (evt, w) = mounted.broker.publish_locked(
                Some(prev_partial.clone()),
                SyncState::Synced,
                existing_ver,
                None,
                ts,
            );
            emitted.push(evt);
            wakers.extend(w);
        }
    }

    snap.active_partials = active_partials;
}

fn reconcile_changed_blobs(
    mounted: &MountedWorkspace,
    snap: &mut WorkspaceSnapshot,
    scanned_blobs: &BTreeMap<BlobId, TrackedBlob>,
    ts: u64,
    emitted: &mut Vec<SyncEvent>,
    wakers: &mut Vec<Waker>,
) -> BTreeSet<BlobId> {
    let mut changed_ids = BTreeSet::new();
    for (blob_id, current) in scanned_blobs {
        let changed = snap.blobs.get(blob_id).is_none_or(|prev| {
            prev.metadata.version != current.metadata.version
                || prev.metadata.hydration != current.metadata.hydration
        });
        if !changed {
            continue;
        }
        changed_ids.insert(blob_id.clone());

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
    changed_ids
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
    let removed_ids: Vec<(BlobId, Option<BlobId>)> = snap
        .blobs
        .iter()
        .filter(|(id, _)| !scanned_blobs.contains_key(*id))
        .map(|(id, entry)| (id.clone(), entry.is_conflict_copy.clone()))
        .collect();

    for (removed_id, conflict_target) in removed_ids {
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
        } else {
            let (evt, w) =
                mounted
                    .broker
                    .publish_locked(Some(removed_id), SyncState::Synced, None, None, ts);
            emitted.push(evt);
            wakers.extend(w);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_filename_parser_handles_hydrated_and_vfs_nextcloud_conflicts() {
        let (orig, copy) =
            parse_nextcloud_conflict_filename("blob_0194f1e0_conflict-20261203-104500").unwrap();
        assert_eq!(orig.as_str(), "blob_0194f1e0");
        assert_eq!(copy.as_str(), "blob_0194f1e0_conflict-20261203-104500");

        let (orig_vfs, copy_vfs) = parse_nextcloud_conflict_filename(
            "blob_0194f1e0_conflict-20261203-104500-alice.nextcloud",
        )
        .unwrap();
        assert_eq!(orig_vfs.as_str(), "blob_0194f1e0");
        assert_eq!(
            copy_vfs.as_str(),
            "blob_0194f1e0_conflict-20261203-104500-alice"
        );

        // Regular blobs, missing suffixes, and non-opaque filenames must return None.
        assert!(parse_nextcloud_conflict_filename("blob_0194f1e0").is_none());
        assert!(parse_nextcloud_conflict_filename("blob_0194f1e0_conflict-").is_none());
        assert!(parse_nextcloud_conflict_filename("_conflict-20261203").is_none());
        assert!(parse_nextcloud_conflict_filename("report.docx_conflict-20261203").is_none());
    }

    #[test]
    fn webdav_config_maps_blob_address_to_expected_remote_url() {
        let cfg =
            NextcloudWebDavHookConfig::new("http://127.0.0.1:8088/remote.php/dav/files/veil_dev/");
        let ws = WorkspaceId::new("ws_0194f1e0").unwrap();
        let blob = BlobId::new("blob_abcdef01").unwrap();
        let addr = BlobAddress::new(ws, blob);

        assert_eq!(
            cfg.blob_url(&addr),
            "http://127.0.0.1:8088/remote.php/dav/files/veil_dev/Veil/ws_0194f1e0/blob_abcdef01"
        );
    }

    #[test]
    fn windows_reparse_classifier_allows_cfapi_and_rejects_symlinks_junctions_and_unknown_reparse()
    {
        const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

        // Regular file and directory.
        assert_eq!(
            classify_windows_reparse_attributes(false, false, FILE_ATTRIBUTE_ARCHIVE, 128),
            WindowsReparseVerdict::Regular
        );
        assert_eq!(
            classify_windows_reparse_attributes(false, true, FILE_ATTRIBUTE_DIRECTORY, 0),
            WindowsReparseVerdict::Regular
        );

        // Symlink file & NTFS directory junction (`is_symlink == true`) MUST be rejected.
        assert_eq!(
            classify_windows_reparse_attributes(
                true,
                false,
                WIN_FILE_ATTRIBUTE_REPARSE_POINT | WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
                128
            ),
            WindowsReparseVerdict::Disallowed
        );
        assert_eq!(
            classify_windows_reparse_attributes(
                true,
                true,
                FILE_ATTRIBUTE_DIRECTORY | WIN_FILE_ATTRIBUTE_REPARSE_POINT,
                0
            ),
            WindowsReparseVerdict::Disallowed
        );

        // CFAPI sync root directory (`is_dir == true`, `!is_symlink`, `REPARSE_POINT`) is allowed.
        assert_eq!(
            classify_windows_reparse_attributes(
                false,
                true,
                FILE_ATTRIBUTE_DIRECTORY | WIN_FILE_ATTRIBUTE_REPARSE_POINT,
                0
            ),
            WindowsReparseVerdict::CfapiHydratedOrSyncRoot
        );

        // Dehydrated CFAPI placeholders (`OFFLINE`, `RECALL_ON_OPEN`, `RECALL_ON_DATA_ACCESS`)
        // are allowed and specifically classified for WebDAV delegation / intentional hydration.
        for attr in [
            WIN_FILE_ATTRIBUTE_OFFLINE,
            WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN,
            WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
        ] {
            assert_eq!(
                classify_windows_reparse_attributes(
                    false,
                    false,
                    WIN_FILE_ATTRIBUTE_REPARSE_POINT | attr,
                    0
                ),
                WindowsReparseVerdict::CfapiDehydratedPlaceholder
            );
        }

        // Hydrated CFAPI placeholders (`PINNED`, `UNPINNED`, or non-zero `$DATA` stream) are allowed.
        assert_eq!(
            classify_windows_reparse_attributes(
                false,
                false,
                WIN_FILE_ATTRIBUTE_REPARSE_POINT | WIN_FILE_ATTRIBUTE_PINNED,
                0
            ),
            WindowsReparseVerdict::CfapiHydratedOrSyncRoot
        );
        assert_eq!(
            classify_windows_reparse_attributes(
                false,
                false,
                WIN_FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_ARCHIVE,
                4096
            ),
            WindowsReparseVerdict::CfapiHydratedOrSyncRoot
        );

        // Unknown 0-byte non-CFAPI reparse point (e.g., APPEXECLINK / AF_UNIX) MUST be rejected.
        assert_eq!(
            classify_windows_reparse_attributes(
                false,
                false,
                WIN_FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_ARCHIVE,
                0
            ),
            WindowsReparseVerdict::Disallowed
        );
    }
}
