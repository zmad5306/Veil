//! Authenticated desktop workspace browser, Rust-side virtual folder/file tree
//! construction with effective permissions, and live [`StorageBackend::watch_sync_state`]
//! synchronization manager (Story #34; HLR §2, §3, §4, §6).
//!
//! # Zero-Knowledge & Concurrency Guarantees
//! - All `EncryptedWorkspaceManifest` decryption, Ed25519 capability verification,
//!   WKEK unwrapping, and effective permission derivation execute strictly in Rust.
//! - Live [`StorageBackend::watch_sync_state`] streams run inside cancellable Tokio
//!   background tasks guarded by both a monotonic watcher `generation` counter and
//!   `expected_session_id` session-continuity checks across every `.await` boundary.
//! - Switching workspaces, locking the session, logging out, closing the window, or
//!   exiting the application immediately cancels the active watcher task, clears all
//!   cached sync/conflict state, and purges all open Rust-side decrypted document
//!   sessions (`PurgeRegistry::on_file_close()`).
//! - All sync and conflict payloads emitted over [`EVENT_WORKSPACE_SYNC`] contain
//!   strictly opaque identifiers (`workspace_id`, `blob_id`, `version`,
//!   `conflicting_blob_id`) and never expose plaintext paths, keys, or tokens.

use core::cmp::Ordering;
use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter as _, State};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use uuid::Uuid;
use veil_cli::{CapabilityAccessMode, SecretText};
use veil_core::WorkspaceId;
use veil_storage::{
    ConflictDetail, StorageBackend, StorageError, SyncEvent, SyncEventStream, SyncState,
};

use crate::error::DesktopError;
use crate::ipc::{ListWorkspaceEntriesRequest, WorkspaceEntriesDto, WorkspaceEntryDto};
use crate::state::DesktopAppState;

/// Non-secret Tauri event emitted whenever the active workspace's blind storage
/// backend reports a normalized [`SyncState`] transition (`Synced`, `Syncing`,
/// `Conflict`, `Offline`, `Error`).
pub const EVENT_WORKSPACE_SYNC: &str = "veil://workspace-sync";

// ---------------------------------------------------------------------------
// Effective Permission & Format Classification (HLR §6)
// ---------------------------------------------------------------------------

/// Effective client document permission derived strictly in Rust from the
/// server-signed [`CapabilityAccessMode`] and the document format policy (HLR §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectivePermission {
    /// Document may be opened in the embedded editable document runtime.
    Edit,
    /// Document is restricted to view-only rendering with zero storage writes.
    ViewOnly,
}

/// Rationale explaining how [`EffectivePermission`] was derived in Rust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionReason {
    /// Verified server capability grants `Editable` access and the format is editable.
    CapabilityEditable,
    /// Verified server capability enforces `ViewOnly` policy across the workspace.
    CapabilityViewOnly,
    /// Capability is `Editable`, but this file format is not in the HLR §6 editable
    /// allowlist (`.pdf`, images, extensionless, and unknown binary formats fail closed
    /// to view-only).
    FormatViewOnly,
}

/// Rust-derived format metadata and effective permission for a decrypted virtual file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileClassification {
    /// Deterministic MIME type hint inferred from the decrypted filename extension.
    pub mime_hint: String,
    /// Effective client permission (`Edit` vs `ViewOnly`).
    pub effective_permission: EffectivePermission,
    /// Audit-friendly explanation for [`Self::effective_permission`].
    pub permission_reason: PermissionReason,
}

/// Derives deterministic MIME metadata and [`EffectivePermission`] strictly in Rust
/// from a decrypted `virtual_path` and verified [`CapabilityAccessMode`].
///
/// Uses a fail-closed HLR §6 editable-format allowlist (`docx`, `xlsx`, `pptx`, `txt`,
/// `md`, `csv`, `json`); PDFs, all image formats, extensionless files, and unknown
/// formats default to [`EffectivePermission::ViewOnly`] (`FormatViewOnly`).
#[must_use]
pub fn classify_virtual_file(
    virtual_path: &str,
    capability_access_mode: CapabilityAccessMode,
) -> FileClassification {
    let ext = extract_lowercase_extension(virtual_path);
    let mime_hint = match ext.as_deref() {
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Some("xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Some("pptx") => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        Some("txt") => "text/plain",
        Some("md" | "markdown") => "text/markdown",
        Some("csv") => "text/csv",
        Some("json") => "application/json",
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("heic") => "image/heic",
        Some("avif") => "image/avif",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("bmp") => "image/bmp",
        Some("tif" | "tiff") => "image/tiff",
        _ => "application/octet-stream",
    }
    .to_owned();

    let is_editable_format = matches!(
        ext.as_deref(),
        Some("docx" | "xlsx" | "pptx" | "txt" | "md" | "markdown" | "csv" | "json")
    );

    let (effective_permission, permission_reason) = match capability_access_mode {
        CapabilityAccessMode::ViewOnly => (
            EffectivePermission::ViewOnly,
            PermissionReason::CapabilityViewOnly,
        ),
        CapabilityAccessMode::Editable if is_editable_format => (
            EffectivePermission::Edit,
            PermissionReason::CapabilityEditable,
        ),
        CapabilityAccessMode::Editable => (
            EffectivePermission::ViewOnly,
            PermissionReason::FormatViewOnly,
        ),
    };

    FileClassification {
        mime_hint,
        effective_permission,
        permission_reason,
    }
}

fn extract_lowercase_extension(virtual_path: &str) -> Option<String> {
    if virtual_path.chars().any(char::is_control) {
        return None;
    }
    let (_, leaf) = split_virtual_path(virtual_path);
    let trimmed = leaf.rsplit(['/', '\\']).next().unwrap_or(&leaf).trim();
    if trimmed.is_empty() {
        return None;
    }
    let (stem, ext) = trimmed.rsplit_once('.')?;
    if stem
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .is_empty()
        || ext.is_empty()
    {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// Sync Status DTOs & Event Sink Abstraction
// ---------------------------------------------------------------------------

/// Normalized workspace synchronization status serialized to the `WebView` UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncStatusKind {
    /// No active workspace sync watcher is currently running.
    Idle,
    /// Local and remote encrypted blobs are synchronized.
    Synced,
    /// Storage synchronization or reconciliation is in flight.
    Syncing,
    /// Divergent opaque versions require conflict attention.
    Conflict,
    /// Storage backend is currently unreachable (offline posture).
    Offline,
    /// Storage driver reported a synchronization error or watch lag.
    Error,
}

/// Strictly opaque conflict metadata forwarded to the `WebView` UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictDetailDto {
    /// Expected or local opaque version token involved in the conflict, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_version: Option<String>,
    /// Divergent remote opaque version token, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_version: Option<String>,
    /// Optional opaque blob identifier for a backend-materialized conflict sibling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflicting_blob_id: Option<String>,
}

impl From<&ConflictDetail> for ConflictDetailDto {
    fn from(detail: &ConflictDetail) -> Self {
        Self {
            local_version: detail.local_version.as_ref().map(|v| v.as_str().to_owned()),
            remote_version: detail
                .remote_version
                .as_ref()
                .map(|v| v.as_str().to_owned()),
            conflicting_blob_id: detail
                .conflicting_blob_id
                .as_ref()
                .map(|id| id.as_str().to_owned()),
        }
    }
}

const fn default_watching_true() -> bool {
    true
}

/// Normalized live synchronization event emitted on [`EVENT_WORKSPACE_SYNC`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSyncEventDto {
    /// Opaque workspace identifier this sync event belongs to.
    pub workspace_id: String,
    /// Opaque blob identifier affected, or `None` for workspace-wide state transitions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_id: Option<String>,
    /// Normalized synchronization state.
    pub state: SyncStatusKind,
    /// Whether the live workspace sync watcher remains active after this event.
    #[serde(default = "default_watching_true")]
    pub watching: bool,
    /// Safe non-secret error description when `state == SyncStatusKind::Error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Latest opaque version token associated with this event, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Opaque conflict metadata when `state == SyncStatusKind::Conflict`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<ConflictDetailDto>,
    /// Monotonic per-workspace sequence number reported by the storage backend.
    pub sequence: u64,
    /// UTC event observation timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: u64,
}

impl WorkspaceSyncEventDto {
    /// Converts a storage-layer [`SyncEvent`] into a secret-free [`WorkspaceSyncEventDto`].
    #[must_use]
    pub fn from_storage_event(event: &SyncEvent) -> Self {
        let (state, error_message) = match &event.state {
            SyncState::Synced => (SyncStatusKind::Synced, None),
            SyncState::Syncing => (SyncStatusKind::Syncing, None),
            SyncState::Conflict => (SyncStatusKind::Conflict, None),
            SyncState::Offline => (SyncStatusKind::Offline, None),
            SyncState::Error(msg) => (SyncStatusKind::Error, Some(msg.clone())),
        };

        Self {
            workspace_id: event.workspace_id.as_str().to_owned(),
            blob_id: event.blob_id.as_ref().map(|id| id.as_str().to_owned()),
            state,
            watching: true,
            error_message,
            version: event.version.as_ref().map(|v| v.as_str().to_owned()),
            conflict: event.conflict.as_ref().map(ConflictDetailDto::from),
            sequence: event.sequence,
            timestamp_ms: event.timestamp_ms,
        }
    }
}

/// Snapshot of the active workspace's live synchronization and opaque conflict state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSyncSnapshotDto {
    /// Opaque workspace identifier currently watched, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// Whether a live [`StorageBackend::watch_sync_state`] task is active.
    pub watching: bool,
    /// Current aggregate workspace synchronization state.
    pub state: SyncStatusKind,
    /// Safe non-secret error message if `state == SyncStatusKind::Error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Highest observed sync event sequence number for the active workspace.
    pub last_sequence: u64,
    /// Observation timestamp (ms since Unix epoch) of the most recent sync event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_event_timestamp_ms: Option<u64>,
    /// Most recent normalized sync state per opaque blob identifier.
    #[serde(default)]
    pub blob_states: BTreeMap<String, SyncStatusKind>,
    /// Active opaque conflict details keyed by affected opaque blob identifier.
    #[serde(default)]
    pub active_conflicts: BTreeMap<String, ConflictDetailDto>,
}

impl Default for WorkspaceSyncSnapshotDto {
    fn default() -> Self {
        Self {
            workspace_id: None,
            watching: false,
            state: SyncStatusKind::Idle,
            error_message: None,
            last_sequence: 0,
            last_event_timestamp_ms: None,
            blob_states: BTreeMap::new(),
            active_conflicts: BTreeMap::new(),
        }
    }
}

/// Injectable event sink for forwarding [`WorkspaceSyncEventDto`] notifications
/// to Tauri's `WebView` event bus or deterministic integration test channels.
pub trait WorkspaceSyncEventSink: Send + Sync + fmt::Debug {
    /// Emits a single normalized workspace synchronization event.
    fn emit_sync_event(&self, event: WorkspaceSyncEventDto);
}

/// Production sink forwarding sync events via Tauri's `EVENT_WORKSPACE_SYNC` bus.
#[derive(Clone)]
pub struct TauriSyncEventSink {
    app: AppHandle,
}

impl TauriSyncEventSink {
    /// Creates a new [`TauriSyncEventSink`] bound to `app`.
    #[must_use]
    pub const fn new(app: AppHandle) -> Self {
        Self { app }
    }
}

impl fmt::Debug for TauriSyncEventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TauriSyncEventSink").finish_non_exhaustive()
    }
}

impl WorkspaceSyncEventSink for TauriSyncEventSink {
    fn emit_sync_event(&self, event: WorkspaceSyncEventDto) {
        let _ = self.app.emit(EVENT_WORKSPACE_SYNC, event);
    }
}

/// Deterministic channel-backed sink for Rust integration tests without a GUI window.
#[derive(Debug, Clone)]
pub struct ChannelSyncEventSink {
    tx: mpsc::UnboundedSender<WorkspaceSyncEventDto>,
}

impl ChannelSyncEventSink {
    /// Creates a paired `(`[`Arc<ChannelSyncEventSink>`]`, `[`mpsc::UnboundedReceiver<WorkspaceSyncEventDto>`]`)`.
    #[must_use]
    pub fn channel() -> (Arc<Self>, mpsc::UnboundedReceiver<WorkspaceSyncEventDto>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Arc::new(Self { tx }), rx)
    }
}

impl WorkspaceSyncEventSink for ChannelSyncEventSink {
    fn emit_sync_event(&self, event: WorkspaceSyncEventDto) {
        let _ = self.tx.send(event);
    }
}

// ---------------------------------------------------------------------------
// Hierarchical Virtual Folder & File Tree DTOs
// ---------------------------------------------------------------------------

/// Enriched non-secret file entry derived strictly in Rust from a decrypted manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceBrowserEntryDto {
    /// Decrypted leaf filename.
    pub name: String,
    /// Decrypted parent virtual folder path (`"/"` for root-level files).
    pub folder_path: String,
    /// Canonical decrypted virtual path from `WorkspaceManifest`.
    pub virtual_path: String,
    /// Associated opaque resource identifier, if indexed in the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Opaque encrypted blob identifier in blind storage.
    pub opaque_blob_id: String,
    /// Ciphertext size in bytes reported by blind storage metadata.
    pub size_bytes: u64,
    /// Deterministic MIME type hint derived in Rust from the virtual filename.
    pub mime_hint: String,
    /// Effective document permission (`edit` or `view_only`) derived in Rust.
    pub effective_permission: EffectivePermission,
    /// Explanation for [`Self::effective_permission`].
    pub permission_reason: PermissionReason,
    /// VFS local materialization posture (`hydrated`, `dehydrated_placeholder`, or `missing`).
    pub hydration: String,
    /// Normalized sync posture (`synced`, `syncing`, `conflict`, `offline`, `missing_on_storage`).
    pub sync_status: String,
    /// Opaque conflict sibling blob IDs observed on storage, if any.
    #[serde(default)]
    pub conflict_blobs: Vec<String>,
}

/// Deterministic hierarchical virtual tree node returned to the desktop `WebView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkspaceTreeNodeDto {
    /// Virtual folder containing sorted child folders and files.
    Folder {
        /// Decrypted folder segment name.
        name: String,
        /// Normalized virtual folder path (for example, `"/Confidential/Q4"`).
        path: String,
        /// Recursive count of decrypted files within this folder subtree.
        file_count: usize,
        /// Recursive count of files with conflicts within this folder subtree.
        conflict_count: usize,
        /// Deterministically sorted child nodes (folders first, then files).
        children: Vec<WorkspaceTreeNodeDto>,
    },
    /// Decrypted virtual file leaf with Rust-derived effective permissions.
    File {
        /// Decrypted leaf filename.
        name: String,
        /// Canonical decrypted virtual path.
        virtual_path: String,
        /// Associated opaque resource identifier, if indexed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource_id: Option<String>,
        /// Opaque encrypted blob identifier in blind storage.
        opaque_blob_id: String,
        /// Ciphertext size in bytes reported by blind storage.
        size_bytes: u64,
        /// Deterministic MIME hint inferred in Rust.
        mime_hint: String,
        /// Effective document permission (`edit` vs `view_only`).
        effective_permission: EffectivePermission,
        /// Reason explaining [`EffectivePermission`].
        permission_reason: PermissionReason,
        /// VFS hydration status.
        hydration: String,
        /// Normalized per-file sync status.
        sync_status: String,
        /// Opaque conflict sibling blob IDs, if any.
        #[serde(default)]
        conflict_blobs: Vec<String>,
    },
}

/// Full Rust-decrypted virtual folder/file tree and live sync posture returned by
/// `browse_workspace_tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTreeDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Decrypted client-side workspace display name.
    pub display_name: String,
    /// Monotonic workspace manifest revision.
    pub manifest_revision: u64,
    /// Opaque blob identifier storing the encrypted workspace manifest.
    pub manifest_blob_id: String,
    /// Verified server-signed capability access mode (`editable` or `view_only`).
    pub access_mode: CapabilityAccessMode,
    /// Total decrypted file count across the workspace.
    pub total_files: usize,
    /// Total virtual folder count across the workspace.
    pub total_folders: usize,
    /// Number of files with effective `Edit` permission.
    pub editable_file_count: usize,
    /// Number of files with effective `ViewOnly` permission.
    pub view_only_file_count: usize,
    /// Number of files currently reporting conflicts.
    pub conflict_file_count: usize,
    /// Top-level deterministically sorted virtual folder and file nodes.
    pub nodes: Vec<WorkspaceTreeNodeDto>,
    /// Flat deterministically sorted list of enriched entries.
    pub entries: Vec<WorkspaceBrowserEntryDto>,
    /// Opaque blobs on blind storage not indexed in the workspace manifest.
    #[serde(default)]
    pub unindexed_blobs: Vec<String>,
    /// Initial live sync watcher snapshot for this workspace.
    pub sync_snapshot: WorkspaceSyncSnapshotDto,
    /// Number of open decrypted document sessions purged if this browse switched workspaces.
    pub purged_previous_document_sessions: usize,
    /// Collectives-compatible in-memory Markdown wiki tree derived from decrypted entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wiki_tree: Option<crate::markdown_wiki::WorkspaceWikiTreeDto>,
    /// Current server-side workspace key (WKEK) version for this workspace manifest.
    #[serde(default)]
    pub wk_version: u32,
    /// `true` when the workspace manifest's WKEK epoch is stale after a revocation.
    #[serde(default)]
    pub wkek_stale: bool,
    /// Optional server-reported stale reason (`DEVICE_REVOKED`, `ACCOUNT_REVOKED`,
    /// `MEMBER_ROLE_REVOKED`, or `ENVELOPE_REVOKED`), serialized explicitly as `null` when absent.
    #[serde(default)]
    pub wkek_stale_reason: Option<String>,
    /// Optional UTC timestamp when the workspace transitioned to stale, serialized explicitly as
    /// `null` when absent.
    #[serde(default)]
    pub wkek_stale_since: Option<DateTime<Utc>>,
    /// `true` when the authenticated caller holds sufficient permissions (Owner/Admin) to rotate
    /// workspace keys.
    #[serde(default)]
    pub caller_can_rotate_wkek: bool,
    /// Latest verified signed `WorkspaceAuthorityStatement` sequence number (`None` for legacy
    /// unsigned workspaces).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_seq: Option<u64>,
    /// Optional canonical ADR-005 security alert code surfaced to the workspace hub banner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_alert_code: Option<String>,
}

/// Request payload for `browse_workspace_tree` (`Deserialize` ONLY — NEVER `Serialize`).
#[derive(Deserialize)]
pub struct BrowseWorkspaceRequest {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    pub workspace_id: String,
    /// Optional explicit enrolled device identifier override.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional local device keystore passphrase wrapped in zeroizing [`SecretText`].
    /// When omitted, uses the active session's RAM-only unlocked vault or fails closed with
    /// [`DesktopError::VaultLocked`].
    #[serde(default)]
    pub passphrase: Option<SecretText>,
}

impl fmt::Debug for BrowseWorkspaceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowseWorkspaceRequest")
            .field("workspace_id", &self.workspace_id)
            .field("device_id", &self.device_id)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Request payload for explicitly switching or clearing the active workspace.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SwitchWorkspaceRequest {
    /// Optional opaque target workspace identifier to switch to (`None` clears active workspace).
    #[serde(default)]
    pub target_workspace_id: Option<String>,
}

/// Non-secret summary returned by `switch_workspace` confirming immediate purge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSwitchPurgeDto {
    /// Previously watched opaque workspace identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_workspace_id: Option<String>,
    /// Validated target opaque workspace identifier, if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_workspace_id: Option<String>,
    /// Whether an active sync watcher task was cancelled and cleared.
    pub watcher_stopped: bool,
    /// Number of active decrypted Rust-side document sessions closed and zeroized.
    pub purged_document_sessions: usize,
    /// Number of registered [`veil_crypto::Purgeable`] targets scrubbed.
    pub purged_secret_targets: usize,
}

/// Non-secret locally discovered opaque workspace entry (zero plaintext metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredWorkspaceDto {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    pub workspace_id: String,
    /// Discovery origin (`workspace_state`, `sync_root`, `storage_backend`, or combined).
    pub source: String,
    /// Optional opaque manifest blob identifier recorded locally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_blob_id: Option<String>,
    /// Optional UTC mount timestamp recorded locally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mounted_at: Option<DateTime<Utc>>,
}

/// Non-secret response returned by `discover_workspaces`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredWorkspacesDto {
    /// Deterministically sorted, deduplicated opaque workspace records.
    pub workspaces: Vec<DiscoveredWorkspaceDto>,
}

// ---------------------------------------------------------------------------
// Pure Rust Virtual Tree Builder
// ---------------------------------------------------------------------------

/// Maximum virtual folder nesting depth materialized in [`WorkspaceTreeDto::nodes`].
/// Deeper paths collapse excess segments into the final bounded folder segment to
/// prevent unbounded recursion stack exhaustion in Rust or the `WebView` UI.
pub const MAX_TREE_DEPTH: usize = 64;

/// Maximum total tree nodes (folders + files) permitted in a single [`WorkspaceTreeDto`].
pub const MAX_WORKSPACE_TREE_NODES: usize = 25_000;

/// Maximum cumulative serialized path and name bytes across all nodes in a [`WorkspaceTreeDto`].
pub const MAX_WORKSPACE_TREE_PATH_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
struct TreeExpansionBudget {
    nodes: usize,
    path_bytes: usize,
    max_nodes: usize,
    max_path_bytes: usize,
}

impl TreeExpansionBudget {
    const fn new(max_nodes: usize, max_path_bytes: usize) -> Self {
        Self {
            nodes: 0,
            path_bytes: 0,
            max_nodes,
            max_path_bytes,
        }
    }

    fn try_charge(&mut self, add_nodes: usize, add_bytes: usize) -> Result<(), DesktopError> {
        let next_nodes = self.nodes.saturating_add(add_nodes);
        if next_nodes > self.max_nodes {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "workspace tree node budget exceeded ({next_nodes} > {})",
                self.max_nodes
            )));
        }
        let next_bytes = self.path_bytes.saturating_add(add_bytes);
        if next_bytes > self.max_path_bytes {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "workspace tree path byte budget exceeded ({next_bytes} > {})",
                self.max_path_bytes
            )));
        }
        self.nodes = next_nodes;
        self.path_bytes = next_bytes;
        Ok(())
    }
}

#[derive(Default)]
struct FolderAccumulator {
    subfolders: BTreeMap<String, FolderAccumulator>,
    files: Vec<WorkspaceBrowserEntryDto>,
}

impl FolderAccumulator {
    /// Computes `(missing_nodes, missing_path_bytes)` for `folder_segments` without
    /// mutating `self`, enabling atomic budget charging prior to tree insertion.
    fn missing_folder_cost(&self, folder_segments: &[String]) -> (usize, usize) {
        let mut current_existing: Option<&FolderAccumulator> = Some(self);
        let mut running_path_len = 0_usize;
        let mut needed_nodes = 0_usize;
        let mut needed_bytes = 0_usize;
        for segment in folder_segments {
            running_path_len = running_path_len
                .saturating_add(1)
                .saturating_add(segment.len());
            if let Some(existing) = current_existing.and_then(|node| node.subfolders.get(segment)) {
                current_existing = Some(existing);
            } else {
                current_existing = None;
                needed_nodes = needed_nodes.saturating_add(1);
                // Account for both `Folder::name` and full materialized `Folder::path`.
                let folder_bytes = segment.len().saturating_add(running_path_len);
                needed_bytes = needed_bytes.saturating_add(folder_bytes);
            }
        }
        (needed_nodes, needed_bytes)
    }

    fn try_insert_folder(
        &mut self,
        folder_segments: &[String],
        budget: &mut TreeExpansionBudget,
    ) -> Result<(), DesktopError> {
        let (needed_nodes, needed_bytes) = self.missing_folder_cost(folder_segments);
        if needed_nodes > 0 || needed_bytes > 0 {
            budget.try_charge(needed_nodes, needed_bytes)?;
        }
        let mut current = self;
        for segment in folder_segments {
            current = current.subfolders.entry(segment.clone()).or_default();
        }
        Ok(())
    }

    fn try_insert_file(
        &mut self,
        folder_segments: &[String],
        entry: WorkspaceBrowserEntryDto,
        budget: &mut TreeExpansionBudget,
    ) -> Result<(), DesktopError> {
        let (missing_folder_nodes, missing_folder_bytes) =
            self.missing_folder_cost(folder_segments);
        let file_bytes = entry.name.len().saturating_add(entry.virtual_path.len());
        let total_nodes = missing_folder_nodes.saturating_add(1);
        let total_bytes = missing_folder_bytes.saturating_add(file_bytes);
        budget.try_charge(total_nodes, total_bytes)?;

        let mut current = self;
        for segment in folder_segments {
            current = current.subfolders.entry(segment.clone()).or_default();
        }
        current.files.push(entry);
        Ok(())
    }

    fn into_nodes(self, parent_path: &str) -> (Vec<WorkspaceTreeNodeDto>, usize, usize, usize) {
        let mut folder_entries: Vec<(String, FolderAccumulator)> =
            self.subfolders.into_iter().collect();
        folder_entries.sort_by(|(a, _), (b, _)| cmp_display_name(a, b));

        let mut nodes = Vec::with_capacity(folder_entries.len() + self.files.len());
        let mut total_folders = 0usize;
        let mut total_files = 0usize;
        let mut total_conflicts = 0usize;

        for (folder_name, acc) in folder_entries {
            let folder_path = if parent_path == "/" {
                format!("/{folder_name}")
            } else {
                format!("{parent_path}/{folder_name}")
            };
            let (children, child_folders, child_files, child_conflicts) =
                acc.into_nodes(&folder_path);
            total_folders += 1 + child_folders;
            total_files += child_files;
            total_conflicts += child_conflicts;

            nodes.push(WorkspaceTreeNodeDto::Folder {
                name: folder_name,
                path: folder_path,
                file_count: child_files,
                conflict_count: child_conflicts,
                children,
            });
        }

        let mut files = self.files;
        files.sort_by(|a, b| {
            cmp_display_name(&a.name, &b.name).then_with(|| a.virtual_path.cmp(&b.virtual_path))
        });

        for file in files {
            total_files += 1;
            let has_conflict = file.sync_status == "conflict" || !file.conflict_blobs.is_empty();
            if has_conflict {
                total_conflicts += 1;
            }
            nodes.push(WorkspaceTreeNodeDto::File {
                name: file.name,
                virtual_path: file.virtual_path,
                resource_id: file.resource_id,
                opaque_blob_id: file.opaque_blob_id,
                size_bytes: file.size_bytes,
                mime_hint: file.mime_hint,
                effective_permission: file.effective_permission,
                permission_reason: file.permission_reason,
                hydration: file.hydration,
                sync_status: file.sync_status,
                conflict_blobs: file.conflict_blobs,
            });
        }

        (nodes, total_folders, total_files, total_conflicts)
    }
}

fn cmp_display_name(a: &str, b: &str) -> Ordering {
    a.to_ascii_lowercase()
        .cmp(&b.to_ascii_lowercase())
        .then_with(|| a.cmp(b))
}

fn split_virtual_path(virtual_path: &str) -> (Vec<String>, String) {
    let mut segments: Vec<String> = virtual_path
        .split('/')
        .map(str::trim)
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .map(ToOwned::to_owned)
        .collect();

    let Some(leaf) = segments.pop() else {
        return (Vec::new(), virtual_path.to_owned());
    };
    (segments, leaf)
}

fn split_folder_segments(folder_path: &str) -> Vec<String> {
    if folder_path.contains('\\')
        || crate::document_create::contains_forbidden_control_or_bidi(folder_path)
    {
        return Vec::new();
    }
    folder_path
        .split('/')
        .map(str::trim)
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .map(ToOwned::to_owned)
        .collect()
}

fn bound_folder_segments(mut segments: Vec<String>) -> Vec<String> {
    if segments.len() <= MAX_TREE_DEPTH {
        return segments;
    }
    let tail = segments.split_off(MAX_TREE_DEPTH - 1);
    segments.push(tail.join("/"));
    segments
}

/// Builds a deterministic hierarchical [`WorkspaceTreeDto`] with Rust-derived
/// effective permissions (`Edit` vs `View-Only`) while failing closed if the expanded
/// folder/file tree exceeds `max_nodes` or `max_path_bytes`.
pub fn try_build_workspace_tree_with_limits(
    listing: &WorkspaceEntriesDto,
    mut sync_snapshot: WorkspaceSyncSnapshotDto,
    purged_previous_document_sessions: usize,
    max_nodes: usize,
    max_path_bytes: usize,
) -> Result<WorkspaceTreeDto, DesktopError> {
    if listing.entries.len() > max_nodes {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "workspace listing entry count ({}) exceeds tree node budget ({max_nodes})",
            listing.entries.len()
        )));
    }
    if listing.folders.len() > max_nodes {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "workspace folder list exceeds maximum safe node budget ({} > {max_nodes})",
            listing.folders.len()
        )));
    }

    let mut budget = TreeExpansionBudget::new(max_nodes, max_path_bytes);
    let mut root = FolderAccumulator::default();
    let mut enriched_entries = Vec::with_capacity(listing.entries.len());
    let mut editable_file_count = 0usize;
    let mut view_only_file_count = 0usize;
    let mut conflict_file_count = 0usize;

    for raw in &listing.entries {
        let entry = enrich_entry(raw, listing.access_mode, &mut sync_snapshot);
        let (raw_folder_segments, _) = split_virtual_path(&entry.virtual_path);
        let bounded_segments = bound_folder_segments(raw_folder_segments);
        root.try_insert_file(&bounded_segments, entry.clone(), &mut budget)?;
        match entry.effective_permission {
            EffectivePermission::Edit => editable_file_count += 1,
            EffectivePermission::ViewOnly => view_only_file_count += 1,
        }
        if entry.sync_status == "conflict" || !entry.conflict_blobs.is_empty() {
            conflict_file_count += 1;
        }
        enriched_entries.push(entry);
    }

    for raw_folder in &listing.folders {
        let raw_segments = split_folder_segments(raw_folder);
        if raw_segments.is_empty() {
            continue;
        }
        let bounded_segments = bound_folder_segments(raw_segments);
        root.try_insert_folder(&bounded_segments, &mut budget)?;
    }

    enriched_entries.sort_by(|a, b| {
        cmp_display_name(&a.virtual_path, &b.virtual_path)
            .then_with(|| a.opaque_blob_id.cmp(&b.opaque_blob_id))
    });

    if conflict_file_count > 0 && sync_snapshot.state == SyncStatusKind::Synced {
        sync_snapshot.state = SyncStatusKind::Conflict;
    }

    let (nodes, total_folders, total_files, _) = root.into_nodes("/");
    let wiki_tree = Some(crate::markdown_wiki::build_wiki_tree(
        &listing.workspace_id,
        &listing.display_name,
        listing.access_mode,
        &enriched_entries,
    ));

    Ok(WorkspaceTreeDto {
        workspace_id: listing.workspace_id.clone(),
        display_name: listing.display_name.clone(),
        manifest_revision: listing.manifest_revision,
        manifest_blob_id: listing.manifest_blob_id.clone(),
        access_mode: listing.access_mode,
        total_files,
        total_folders,
        editable_file_count,
        view_only_file_count,
        conflict_file_count,
        nodes,
        entries: enriched_entries,
        unindexed_blobs: listing.unindexed_blobs.clone(),
        sync_snapshot,
        purged_previous_document_sessions,
        wiki_tree,
        wk_version: listing.wk_version,
        wkek_stale: listing.wkek_stale,
        wkek_stale_reason: listing.wkek_stale_reason.clone(),
        wkek_stale_since: listing.wkek_stale_since,
        caller_can_rotate_wkek: listing.caller_can_rotate_wkek,
        authority_seq: listing.authority_seq,
        security_alert_code: listing.security_alert_code.clone(),
    })
}

/// Builds a deterministic hierarchical [`WorkspaceTreeDto`] enforcing
/// [`MAX_WORKSPACE_TREE_NODES`] and [`MAX_WORKSPACE_TREE_PATH_BYTES`] fail-closed.
pub fn try_build_workspace_tree(
    listing: &WorkspaceEntriesDto,
    sync_snapshot: WorkspaceSyncSnapshotDto,
    purged_previous_document_sessions: usize,
) -> Result<WorkspaceTreeDto, DesktopError> {
    try_build_workspace_tree_with_limits(
        listing,
        sync_snapshot,
        purged_previous_document_sessions,
        MAX_WORKSPACE_TREE_NODES,
        MAX_WORKSPACE_TREE_PATH_BYTES,
    )
}

/// Builds a deterministic hierarchical [`WorkspaceTreeDto`] with Rust-derived
/// effective permissions (`Edit` vs `View-Only`), stopping expansion cleanly if
/// [`MAX_WORKSPACE_TREE_NODES`] or [`MAX_WORKSPACE_TREE_PATH_BYTES`] would be exceeded.
#[must_use]
pub fn build_workspace_tree(
    listing: &WorkspaceEntriesDto,
    mut sync_snapshot: WorkspaceSyncSnapshotDto,
    purged_previous_document_sessions: usize,
) -> WorkspaceTreeDto {
    let mut budget =
        TreeExpansionBudget::new(MAX_WORKSPACE_TREE_NODES, MAX_WORKSPACE_TREE_PATH_BYTES);
    let mut root = FolderAccumulator::default();
    let mut enriched_entries =
        Vec::with_capacity(listing.entries.len().min(MAX_WORKSPACE_TREE_NODES));
    let mut editable_file_count = 0usize;
    let mut view_only_file_count = 0usize;
    let mut conflict_file_count = 0usize;

    for raw in &listing.entries {
        let entry = enrich_entry(raw, listing.access_mode, &mut sync_snapshot);
        let (raw_folder_segments, _) = split_virtual_path(&entry.virtual_path);
        let bounded_segments = bound_folder_segments(raw_folder_segments);
        if root
            .try_insert_file(&bounded_segments, entry.clone(), &mut budget)
            .is_err()
        {
            break;
        }
        match entry.effective_permission {
            EffectivePermission::Edit => editable_file_count += 1,
            EffectivePermission::ViewOnly => view_only_file_count += 1,
        }
        if entry.sync_status == "conflict" || !entry.conflict_blobs.is_empty() {
            conflict_file_count += 1;
        }
        enriched_entries.push(entry);
    }

    for raw_folder in listing.folders.iter().take(MAX_WORKSPACE_TREE_NODES) {
        let raw_segments = split_folder_segments(raw_folder);
        if raw_segments.is_empty() {
            continue;
        }
        let bounded_segments = bound_folder_segments(raw_segments);
        if root
            .try_insert_folder(&bounded_segments, &mut budget)
            .is_err()
        {
            break;
        }
    }

    enriched_entries.sort_by(|a, b| {
        cmp_display_name(&a.virtual_path, &b.virtual_path)
            .then_with(|| a.opaque_blob_id.cmp(&b.opaque_blob_id))
    });

    if conflict_file_count > 0 && sync_snapshot.state == SyncStatusKind::Synced {
        sync_snapshot.state = SyncStatusKind::Conflict;
    }

    let (nodes, total_folders, total_files, _) = root.into_nodes("/");
    let wiki_tree = Some(crate::markdown_wiki::build_wiki_tree(
        &listing.workspace_id,
        &listing.display_name,
        listing.access_mode,
        &enriched_entries,
    ));

    WorkspaceTreeDto {
        workspace_id: listing.workspace_id.clone(),
        display_name: listing.display_name.clone(),
        manifest_revision: listing.manifest_revision,
        manifest_blob_id: listing.manifest_blob_id.clone(),
        access_mode: listing.access_mode,
        total_files,
        total_folders,
        editable_file_count,
        view_only_file_count,
        conflict_file_count,
        nodes,
        entries: enriched_entries,
        unindexed_blobs: listing.unindexed_blobs.clone(),
        sync_snapshot,
        purged_previous_document_sessions,
        wiki_tree,
        wk_version: listing.wk_version,
        wkek_stale: listing.wkek_stale,
        wkek_stale_reason: listing.wkek_stale_reason.clone(),
        wkek_stale_since: listing.wkek_stale_since,
        caller_can_rotate_wkek: listing.caller_can_rotate_wkek,
        authority_seq: listing.authority_seq,
        security_alert_code: listing.security_alert_code.clone(),
    }
}

fn enrich_entry(
    raw: &WorkspaceEntryDto,
    access_mode: CapabilityAccessMode,
    sync_snapshot: &mut WorkspaceSyncSnapshotDto,
) -> WorkspaceBrowserEntryDto {
    let (folder_segments, leaf_name) = split_virtual_path(&raw.virtual_path);
    let folder_path = if folder_segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", folder_segments.join("/"))
    };
    let classified = classify_virtual_file(&raw.virtual_path, access_mode);

    if !raw.conflict_blobs.is_empty() {
        sync_snapshot
            .blob_states
            .insert(raw.opaque_blob_id.clone(), SyncStatusKind::Conflict);
        sync_snapshot
            .active_conflicts
            .entry(raw.opaque_blob_id.clone())
            .or_insert_with(|| ConflictDetailDto {
                local_version: None,
                remote_version: None,
                conflicting_blob_id: raw.conflict_blobs.first().cloned(),
            });
    }

    WorkspaceBrowserEntryDto {
        name: leaf_name,
        folder_path,
        virtual_path: raw.virtual_path.clone(),
        resource_id: raw.resource_id.clone(),
        opaque_blob_id: raw.opaque_blob_id.clone(),
        size_bytes: raw.size_bytes,
        mime_hint: classified.mime_hint,
        effective_permission: classified.effective_permission,
        permission_reason: classified.permission_reason,
        hydration: raw.hydration.clone(),
        sync_status: raw.sync_status.clone(),
        conflict_blobs: raw.conflict_blobs.clone(),
    }
}

// ---------------------------------------------------------------------------
// Managed Live StorageBackend::watch_sync_state Coordinator
// ---------------------------------------------------------------------------

struct SyncManagerInner {
    generation: u64,
    active_session_id: Option<Uuid>,
    active_workspace_id: Option<String>,
    state: SyncStatusKind,
    error_message: Option<String>,
    last_sequence: u64,
    last_event_timestamp_ms: Option<u64>,
    blob_states: BTreeMap<String, SyncStatusKind>,
    active_conflicts: BTreeMap<String, ConflictDetailDto>,
    watcher_task: Option<JoinHandle<()>>,
    cancel_tx: Option<oneshot::Sender<()>>,
}

impl SyncManagerInner {
    const fn new() -> Self {
        Self {
            generation: 0,
            active_session_id: None,
            active_workspace_id: None,
            state: SyncStatusKind::Idle,
            error_message: None,
            last_sequence: 0,
            last_event_timestamp_ms: None,
            blob_states: BTreeMap::new(),
            active_conflicts: BTreeMap::new(),
            watcher_task: None,
            cancel_tx: None,
        }
    }

    fn snapshot(&self) -> WorkspaceSyncSnapshotDto {
        WorkspaceSyncSnapshotDto {
            workspace_id: self.active_workspace_id.clone(),
            watching: self.watcher_task.is_some(),
            state: self.state,
            error_message: self.error_message.clone(),
            last_sequence: self.last_sequence,
            last_event_timestamp_ms: self.last_event_timestamp_ms,
            blob_states: self.blob_states.clone(),
            active_conflicts: self.active_conflicts.clone(),
        }
    }

    fn clear_state_and_take_task(
        &mut self,
    ) -> (
        Option<String>,
        Option<oneshot::Sender<()>>,
        Option<JoinHandle<()>>,
    ) {
        self.generation = self.generation.saturating_add(1);
        let prev_workspace = self.active_workspace_id.take();
        self.active_session_id = None;
        self.state = SyncStatusKind::Idle;
        self.error_message = None;
        self.last_sequence = 0;
        self.last_event_timestamp_ms = None;
        self.blob_states.clear();
        self.active_conflicts.clear();
        let cancel_tx = self.cancel_tx.take();
        let watcher_task = self.watcher_task.take();
        (prev_workspace, cancel_tx, watcher_task)
    }

    fn apply_event(&mut self, event: &WorkspaceSyncEventDto) {
        self.last_sequence = self.last_sequence.max(event.sequence);
        self.last_event_timestamp_ms = Some(event.timestamp_ms);

        if let Some(blob_id) = event.blob_id.as_ref() {
            self.blob_states.insert(blob_id.clone(), event.state);
            match event.state {
                SyncStatusKind::Conflict => {
                    let detail = event.conflict.clone().unwrap_or(ConflictDetailDto {
                        local_version: None,
                        remote_version: event.version.clone(),
                        conflicting_blob_id: None,
                    });
                    self.active_conflicts.insert(blob_id.clone(), detail);
                }
                SyncStatusKind::Synced => {
                    self.active_conflicts.remove(blob_id);
                }
                SyncStatusKind::Idle
                | SyncStatusKind::Syncing
                | SyncStatusKind::Offline
                | SyncStatusKind::Error => {}
            }
        }

        match event.state {
            SyncStatusKind::Offline => {
                self.state = SyncStatusKind::Offline;
                self.error_message = None;
            }
            SyncStatusKind::Error => {
                self.state = SyncStatusKind::Error;
                self.error_message.clone_from(&event.error_message);
            }
            SyncStatusKind::Conflict => {
                self.state = SyncStatusKind::Conflict;
                self.error_message = None;
            }
            SyncStatusKind::Syncing => {
                self.state = if self.active_conflicts.is_empty() {
                    SyncStatusKind::Syncing
                } else {
                    SyncStatusKind::Conflict
                };
                self.error_message = None;
            }
            SyncStatusKind::Synced => {
                self.state = if self.active_conflicts.is_empty() {
                    SyncStatusKind::Synced
                } else {
                    SyncStatusKind::Conflict
                };
                self.error_message = None;
            }
            SyncStatusKind::Idle => {
                self.state = SyncStatusKind::Idle;
                self.error_message = None;
            }
        }
    }
}

/// Tauri-managed coordinator driving live [`StorageBackend::watch_sync_state`] streams
/// and enforcing immediate watcher cancellation + cache purge on workspace switch,
/// session lock, logout, window close, and application exit.
pub struct WorkspaceSyncManager {
    backend_override: Mutex<Option<Arc<dyn StorageBackend>>>,
    inner: Mutex<SyncManagerInner>,
}

impl Default for WorkspaceSyncManager {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for WorkspaceSyncManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = lock_unpoisoned(&self.inner);
        f.debug_struct("WorkspaceSyncManager")
            .field("active_workspace_id", &guard.active_workspace_id)
            .field("watching", &guard.watcher_task.is_some())
            .field("state", &guard.state)
            .field("active_conflicts", &guard.active_conflicts.len())
            .finish_non_exhaustive()
    }
}

impl Drop for WorkspaceSyncManager {
    fn drop(&mut self) {
        let _ = self.stop_and_purge();
    }
}

impl WorkspaceSyncManager {
    /// Creates a new idle [`WorkspaceSyncManager`] resolving storage backends from
    /// [`DesktopAppState`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            backend_override: Mutex::new(None),
            inner: Mutex::new(SyncManagerInner::new()),
        }
    }

    /// Creates a [`WorkspaceSyncManager`] bound to an explicit pluggable
    /// [`StorageBackend`] (for example `NextcloudSyncBackend`, `S3StorageBackend`,
    /// `OneDriveStorageBackend`, `GoogleDriveStorageBackend`, or `InMemoryBlobStore`).
    #[must_use]
    pub fn with_storage_backend(backend: Arc<dyn StorageBackend>) -> Self {
        Self {
            backend_override: Mutex::new(Some(backend)),
            inner: Mutex::new(SyncManagerInner::new()),
        }
    }

    /// Replaces or clears the explicit pluggable [`StorageBackend`] override.
    pub fn set_storage_backend(&self, backend: Option<Arc<dyn StorageBackend>>) {
        *lock_unpoisoned(&self.backend_override) = backend;
    }

    /// Registers a weak-referenced teardown callback on `state.session_purge_registry()`
    /// so `lock_session`, `logout`, window close, and application exit immediately cancel
    /// any active sync watcher and purge all cached sync/conflict metadata.
    pub fn attach_purge_hook(self: &Arc<Self>, state: &DesktopAppState) -> u64 {
        let weak = Arc::downgrade(self);
        state
            .session_purge_registry()
            .register_hook(move |_reason| {
                if let Some(manager) = weak.upgrade() {
                    let _ = manager.stop_and_purge();
                }
            })
    }

    /// Returns the currently watched opaque workspace identifier, if any.
    #[must_use]
    pub fn active_workspace_id(&self) -> Option<String> {
        lock_unpoisoned(&self.inner).active_workspace_id.clone()
    }

    /// Returns `true` if a live background `watch_sync_state` task is active.
    #[must_use]
    pub fn is_watching(&self) -> bool {
        lock_unpoisoned(&self.inner).watcher_task.is_some()
    }

    /// Returns a point-in-time non-secret snapshot of the current sync state.
    #[must_use]
    pub fn snapshot(&self) -> WorkspaceSyncSnapshotDto {
        lock_unpoisoned(&self.inner).snapshot()
    }

    /// Returns a point-in-time non-secret snapshot strictly bound to `expected_session_id`.
    ///
    /// If the cached watcher or sync state belongs to a foreign session (or `None`),
    /// any stale foreign watcher is immediately cancelled and cleared, and a clean idle
    /// [`WorkspaceSyncSnapshotDto::default()`] is returned.
    #[must_use]
    pub fn snapshot_for_session(&self, expected_session_id: Uuid) -> WorkspaceSyncSnapshotDto {
        let (snapshot, cancel_tx, watcher_task) = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.active_session_id == Some(expected_session_id) {
                (guard.snapshot(), None, None)
            } else if guard.active_session_id.is_some()
                || guard.watcher_task.is_some()
                || guard.active_workspace_id.is_some()
            {
                let (_, cancel_tx, watcher_task) = guard.clear_state_and_take_task();
                (WorkspaceSyncSnapshotDto::default(), cancel_tx, watcher_task)
            } else {
                (WorkspaceSyncSnapshotDto::default(), None, None)
            }
        };
        let _ = cancel_and_abort_task(cancel_tx, watcher_task);
        snapshot
    }

    /// Immediately cancels any active sync watcher task and purges all cached
    /// workspace sync and conflict metadata. Returns `true` if a watcher was active.
    #[must_use]
    pub fn stop_and_purge(&self) -> bool {
        let (_prev_ws, cancel_tx, watcher_task) =
            lock_unpoisoned(&self.inner).clear_state_and_take_task();
        cancel_and_abort_task(cancel_tx, watcher_task)
    }

    /// Explicitly switches or clears the active workspace, immediately cancelling any
    /// active sync watcher, clearing cached sync/conflict state, and closing/zeroizing
    /// all active Rust-side decrypted document sessions.
    pub fn switch_workspace(
        &self,
        app_state: &DesktopAppState,
        request: SwitchWorkspaceRequest,
    ) -> Result<WorkspaceSwitchPurgeDto, DesktopError> {
        let expected_session_id = app_state.authenticated_session_id()?;
        let (previous_workspace_id, cancel_tx, watcher_task) = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.active_session_id.is_none()
                || guard.active_session_id == Some(expected_session_id)
            {
                guard.clear_state_and_take_task()
            } else {
                (None, None, None)
            }
        };
        let watcher_stopped = cancel_and_abort_task(cancel_tx, watcher_task);
        let purge = app_state.purge_documents_for_workspace_switch_for_session(expected_session_id);

        let target_workspace_id = match request.target_workspace_id {
            Some(raw) if !raw.trim().is_empty() => {
                let parsed = veil_crypto::WorkspaceId::parse(raw.trim())?;
                Some(parsed.as_str().to_owned())
            }
            _ => None,
        };

        tracing::info!(
            previous_workspace = ?previous_workspace_id,
            target_workspace = ?target_workspace_id,
            watcher_stopped = watcher_stopped,
            purged_document_sessions = purge.purged_document_sessions,
            "switched workspace and purged cached sync state and open document sessions"
        );

        Ok(WorkspaceSwitchPurgeDto {
            previous_workspace_id,
            target_workspace_id,
            watcher_stopped,
            purged_document_sessions: purge.purged_document_sessions,
            purged_secret_targets: purge.purged_secret_targets,
        })
    }

    /// Discovers strictly opaque locally configured and mounted workspace identifiers
    /// (requiring an active authenticated session with `expected_session_id` continuity).
    pub async fn discover_workspaces(
        &self,
        app_state: &DesktopAppState,
    ) -> Result<DiscoveredWorkspacesDto, DesktopError> {
        let expected_session_id = app_state.authenticated_session_id()?;
        let mut by_id: BTreeMap<String, DiscoveredWorkspaceDto> = BTreeMap::new();

        for local in app_state.discover_local_workspaces() {
            let Ok(strict_ws) = veil_crypto::WorkspaceId::parse(&local.workspace_id) else {
                continue;
            };
            let id = strict_ws.as_str().to_owned();
            by_id.insert(
                id.clone(),
                DiscoveredWorkspaceDto {
                    workspace_id: id,
                    source: local.source,
                    manifest_blob_id: local.manifest_blob_id,
                    mounted_at: local.mounted_at,
                },
            );
        }

        let backend = self.resolve_optional_backend(app_state);
        if let Some(backend) = backend
            && let Ok(mounted) = backend.mounted_workspaces().await
        {
            for ws_id in mounted {
                let Ok(strict_ws) = veil_crypto::WorkspaceId::parse(ws_id.as_str()) else {
                    continue;
                };
                let id = strict_ws.as_str().to_owned();
                by_id
                    .entry(id.clone())
                    .and_modify(|existing| {
                        if !existing.source.contains("storage_backend") {
                            existing.source = format!("{}+storage_backend", existing.source);
                        }
                    })
                    .or_insert(DiscoveredWorkspaceDto {
                        workspace_id: id,
                        source: "storage_backend".to_owned(),
                        manifest_blob_id: None,
                        mounted_at: None,
                    });
            }
        }

        if !app_state.is_authenticated_session_active(expected_session_id) {
            return Err(DesktopError::SessionLocked(
                "session changed, locked, or logged out while discovering workspaces".to_owned(),
            ));
        }

        Ok(DiscoveredWorkspacesDto {
            workspaces: by_id.into_values().collect(),
        })
    }

    /// Decrypts the encrypted workspace manifest strictly in Rust, constructs the
    /// hierarchical virtual folder/file tree with effective permissions, purges any
    /// prior workspace's active document sessions & sync watcher when switching
    /// workspaces, and starts a live [`StorageBackend::watch_sync_state`] watcher.
    #[allow(clippy::too_many_lines)]
    pub async fn browse_workspace_tree(
        self: &Arc<Self>,
        app_state: &Arc<DesktopAppState>,
        request: BrowseWorkspaceRequest,
        sink: Arc<dyn WorkspaceSyncEventSink>,
    ) -> Result<WorkspaceTreeDto, DesktopError> {
        let initial_display_guard = app_state.current_display_protection_manager_and_epoch()?;
        app_state.ensure_display_capture_protection_for_document_access()?;

        let expected_session_id = app_state.authenticated_session_id()?;
        let parsed_ws = veil_crypto::WorkspaceId::parse(request.workspace_id.trim())?;
        let target_ws_id = parsed_ws.as_str().to_owned();

        // Claim a monotonic generation BEFORE awaiting any network/storage I/O so
        // concurrent `switch_workspace`, newer `browse_workspace_tree`, `lock_session`,
        // `logout`, or account switch deterministically supersede this operation.
        let browse_generation =
            self.claim_generation_for_session(app_state, expected_session_id)?;

        // Purge any currently open document sessions belonging to other workspaces
        // (scoped strictly to `expected_session_id` so a preempted session cannot purge
        // a newly authenticated session's documents).
        let purged_before = app_state
            .purge_documents_not_in_workspace_for_session(expected_session_id, &target_ws_id)
            .purged_document_sessions;

        let listing = match app_state
            .list_workspace_entries(ListWorkspaceEntriesRequest {
                workspace_id: target_ws_id.clone(),
                device_id: request.device_id,
                passphrase: request.passphrase,
            })
            .await
        {
            Ok(listing) => listing,
            Err(err) => {
                self.stop_if_generation(browse_generation);
                return Err(err);
            }
        };

        let (sync_snapshot, degraded_posture) = match self
            .start_watch_for_session(
                app_state,
                expected_session_id,
                browse_generation,
                &listing.workspace_id,
                sink,
            )
            .await
        {
            Ok(snapshot) => (snapshot, None),
            Err(
                err @ (DesktopError::SessionLocked(_)
                | DesktopError::NotAuthenticated(_)
                | DesktopError::TotpRequired(_)
                | DesktopError::SecurityPolicyViolation(_)),
            ) => {
                self.stop_if_generation(browse_generation);
                return Err(err);
            }
            Err(DesktopError::Storage(StorageError::Offline(msg))) => {
                if !app_state.is_authenticated_session_active(expected_session_id)
                    || !self.is_generation_active(browse_generation, expected_session_id)
                {
                    self.stop_if_generation(browse_generation);
                    return Err(DesktopError::SessionLocked(
                        "workspace browse superseded by concurrent switch, lock, or logout"
                            .to_owned(),
                    ));
                }
                tracing::warn!(
                    workspace_id = %listing.workspace_id,
                    detail = %msg,
                    "storage backend reported offline while subscribing to watch_sync_state"
                );
                (
                    WorkspaceSyncSnapshotDto {
                        workspace_id: Some(listing.workspace_id.clone()),
                        watching: false,
                        state: SyncStatusKind::Offline,
                        error_message: None,
                        ..WorkspaceSyncSnapshotDto::default()
                    },
                    Some((SyncStatusKind::Offline, None)),
                )
            }
            Err(err) => {
                if !app_state.is_authenticated_session_active(expected_session_id)
                    || !self.is_generation_active(browse_generation, expected_session_id)
                {
                    self.stop_if_generation(browse_generation);
                    return Err(DesktopError::SessionLocked(
                        "workspace browse superseded by concurrent switch, lock, or logout"
                            .to_owned(),
                    ));
                }
                tracing::warn!(
                    workspace_id = %listing.workspace_id,
                    error = %err,
                    "failed to attach live watch_sync_state stream; returning degraded sync posture"
                );
                let err_msg = err.to_string();
                (
                    WorkspaceSyncSnapshotDto {
                        workspace_id: Some(listing.workspace_id.clone()),
                        watching: false,
                        state: SyncStatusKind::Error,
                        error_message: Some(err_msg.clone()),
                        ..WorkspaceSyncSnapshotDto::default()
                    },
                    Some((SyncStatusKind::Error, Some(err_msg))),
                )
            }
        };

        let verify_display_protection_continuity = || -> Result<(), DesktopError> {
            let degraded = || {
                DesktopError::SecurityPolicyViolation(
                    "display capture protection degraded while browsing workspace tree".to_owned(),
                )
            };
            app_state
                .ensure_display_capture_protection_for_document_access()
                .map_err(|_| degraded())?;
            let current_display_guard = app_state
                .current_display_protection_manager_and_epoch()
                .map_err(|_| degraded())?;
            if let Some((ref initial_mgr, initial_epoch)) = initial_display_guard
                && initial_mgr.failure_epoch() != initial_epoch
            {
                return Err(degraded());
            }
            match (&initial_display_guard, &current_display_guard) {
                (Some((initial_mgr, initial_epoch)), Some((current_mgr, current_epoch))) => {
                    if !Arc::ptr_eq(initial_mgr, current_mgr)
                        || *current_epoch != *initial_epoch
                        || current_mgr.failure_epoch() != *initial_epoch
                    {
                        return Err(degraded());
                    }
                }
                (None, None) => {}
                (Some(_), None) | (None, Some(_)) => {
                    return Err(degraded());
                }
            }
            Ok(())
        };

        // Re-verify display-capture protection & failure_epoch continuity immediately after
        // `start_watch_for_session(...).await` across ALL paths (live watcher AND degraded
        // Offline/Error fallbacks) before mutating sync posture or returning decrypted names.
        if let Err(err) = verify_display_protection_continuity() {
            self.stop_if_generation(browse_generation);
            return Err(err);
        }

        let mut tree = match try_build_workspace_tree(&listing, sync_snapshot, purged_before) {
            Ok(tree) => tree,
            Err(err) => {
                self.stop_if_generation(browse_generation);
                return Err(err);
            }
        };

        if !app_state.is_authenticated_session_active(expected_session_id) {
            self.stop_if_generation(browse_generation);
            return Err(DesktopError::SessionLocked(
                "session changed, locked, or logged out while browsing workspace tree".to_owned(),
            ));
        }

        // Persist manifest-detected conflicts and any degraded Offline/Error posture
        // into `WorkspaceSyncManager` under `browse_generation` so `get_workspace_sync_state()`
        // matches `tree.sync_snapshot` immediately.
        let synced_snapshot = self.sync_tree_posture_if_generation(
            browse_generation,
            expected_session_id,
            &listing.workspace_id,
            degraded_posture,
            &tree.sync_snapshot,
        )?;
        tree.sync_snapshot = synced_snapshot;

        if !app_state.is_authenticated_session_active(expected_session_id)
            || !self.is_generation_active(browse_generation, expected_session_id)
        {
            self.stop_if_generation(browse_generation);
            return Err(DesktopError::SessionLocked(
                "session changed, locked, or logged out while finalizing workspace tree".to_owned(),
            ));
        }

        if let Err(err) = verify_display_protection_continuity() {
            self.stop_if_generation(browse_generation);
            return Err(err);
        }

        // Post-`.await` foreign-workspace document purge: ensures an in-flight
        // `open_document_session(ws_a)` that completed during `browse_workspace_tree(ws_b)`
        // cannot survive in RAM after `ws_b` commits, scoped strictly to `expected_session_id`.
        let post_purge = app_state.purge_documents_not_in_workspace_for_session(
            expected_session_id,
            &listing.workspace_id,
        );
        tree.purged_previous_document_sessions = tree
            .purged_previous_document_sessions
            .saturating_add(post_purge.purged_document_sessions);

        if let Err(err) = verify_display_protection_continuity() {
            self.stop_if_generation(browse_generation);
            return Err(err);
        }

        Ok(tree)
    }

    /// Starts (or restarts) a live [`StorageBackend::watch_sync_state`] subscription for
    /// `workspace_id`, forwarding normalized [`WorkspaceSyncEventDto`]s to `sink`.
    pub async fn start_watch(
        self: &Arc<Self>,
        app_state: &Arc<DesktopAppState>,
        workspace_id: &str,
        sink: Arc<dyn WorkspaceSyncEventSink>,
    ) -> Result<WorkspaceSyncSnapshotDto, DesktopError> {
        let expected_session_id = app_state.authenticated_session_id()?;
        let watch_generation = self.claim_generation_for_session(app_state, expected_session_id)?;
        match self
            .start_watch_for_session(
                app_state,
                expected_session_id,
                watch_generation,
                workspace_id,
                sink,
            )
            .await
        {
            Ok(snapshot) => Ok(snapshot),
            Err(err) => {
                self.stop_if_generation(watch_generation);
                Err(err)
            }
        }
    }

    async fn start_watch_for_session(
        self: &Arc<Self>,
        app_state: &Arc<DesktopAppState>,
        expected_session_id: Uuid,
        expected_generation: u64,
        workspace_id: &str,
        sink: Arc<dyn WorkspaceSyncEventSink>,
    ) -> Result<WorkspaceSyncSnapshotDto, DesktopError> {
        let core_ws_id = WorkspaceId::new(workspace_id)?;
        let storage_ws_id = core_ws_id.to_storage_id()?;

        // Verify session continuity and generation BEFORE performing I/O or mutating state
        // so a stale or superseded request can never tear down a newer watcher.
        if !app_state.is_authenticated_session_active(expected_session_id)
            || !self.is_generation_active(expected_generation, expected_session_id)
        {
            return Err(DesktopError::SessionLocked(
                "workspace watch superseded by concurrent switch, lock, or logout".to_owned(),
            ));
        }

        let backend = self.resolve_mounted_backend(app_state, &core_ws_id).await?;

        if !app_state.is_authenticated_session_active(expected_session_id)
            || !self.is_generation_active(expected_generation, expected_session_id)
        {
            return Err(DesktopError::SessionLocked(
                "workspace watch superseded by concurrent switch, lock, or logout".to_owned(),
            ));
        }

        let stream = backend.watch_sync_state(&storage_ws_id).await?;

        // Re-verify session continuity BEFORE committing the watcher task.
        if !app_state.is_authenticated_session_active(expected_session_id) {
            return Err(DesktopError::SessionLocked(
                "session changed, locked, or logged out while starting sync watcher".to_owned(),
            ));
        }

        // Commit state BEFORE spawning the watcher task so the task can never observe
        // `active_session_id == None` if an event is immediately ready on `stream`.
        let snapshot = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard.generation != expected_generation
                || guard.active_session_id != Some(expected_session_id)
            {
                return Err(DesktopError::SessionLocked(
                    "workspace watch superseded by concurrent switch, lock, or logout".to_owned(),
                ));
            }
            let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
            let manager_for_task = Arc::clone(self);
            let state_for_task = Arc::clone(app_state);
            let ws_id_for_task = core_ws_id.as_str().to_owned();

            guard.active_session_id = Some(expected_session_id);
            guard.active_workspace_id = Some(ws_id_for_task.clone());
            guard.state = SyncStatusKind::Synced;
            guard.error_message = None;
            guard.cancel_tx = Some(cancel_tx);
            guard.watcher_task = Some(tokio::spawn(async move {
                manager_for_task
                    .run_sync_watcher_loop(
                        state_for_task,
                        expected_session_id,
                        expected_generation,
                        ws_id_for_task,
                        stream,
                        cancel_rx,
                        sink,
                    )
                    .await;
            }));
            guard.snapshot()
        };

        // Post-commit continuity re-check closes any TOCTOU window where lock/logout
        // occurred between our pre-commit session check and purge hook execution.
        if !app_state.is_authenticated_session_active(expected_session_id) {
            self.stop_if_generation(expected_generation);
            return Err(DesktopError::SessionLocked(
                "session locked or logged out while attaching sync watcher".to_owned(),
            ));
        }

        tracing::info!(
            workspace_id = %core_ws_id,
            generation = expected_generation,
            "attached live StorageBackend::watch_sync_state stream"
        );
        Ok(snapshot)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_sync_watcher_loop(
        self: Arc<Self>,
        app_state: Arc<DesktopAppState>,
        expected_session_id: Uuid,
        my_generation: u64,
        workspace_id: String,
        mut stream: SyncEventStream,
        mut cancel_rx: oneshot::Receiver<()>,
        sink: Arc<dyn WorkspaceSyncEventSink>,
    ) {
        loop {
            tokio::select! {
                biased;
                _ = &mut cancel_rx => {
                    break;
                }
                maybe_item = stream.next_event() => {
                    let Some(item) = maybe_item else {
                        if !app_state.is_authenticated_session_active(expected_session_id) {
                            self.stop_if_generation(my_generation);
                            break;
                        }
                        if let Some(dto) = self.record_watcher_eof(
                            my_generation,
                            expected_session_id,
                            &workspace_id,
                        ) && app_state.is_authenticated_session_active(expected_session_id)
                        {
                            sink.emit_sync_event(dto);
                        }
                        break;
                    };
                    if !app_state.is_authenticated_session_active(expected_session_id) {
                        self.stop_if_generation(my_generation);
                        break;
                    }
                    let Some((dto, should_break)) = self.record_watcher_item(
                        my_generation,
                        expected_session_id,
                        &workspace_id,
                        item,
                    ) else {
                        break;
                    };
                    if app_state.is_authenticated_session_active(expected_session_id) {
                        sink.emit_sync_event(dto);
                    } else {
                        self.stop_if_generation(my_generation);
                        break;
                    }
                    if should_break {
                        break;
                    }
                }
            }
        }
    }

    fn record_watcher_item(
        &self,
        my_generation: u64,
        expected_session_id: Uuid,
        workspace_id: &str,
        item: Result<SyncEvent, StorageError>,
    ) -> Option<(WorkspaceSyncEventDto, bool)> {
        let mut guard = lock_unpoisoned(&self.inner);
        if guard.generation != my_generation || guard.active_session_id != Some(expected_session_id)
        {
            return None;
        }
        let (dto, should_break) = match item {
            Ok(event) => (WorkspaceSyncEventDto::from_storage_event(&event), false),
            Err(StorageError::WatchLagged { skipped }) => {
                let now_ms = u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0);
                let seq = guard.last_sequence.saturating_add(1);
                (
                    WorkspaceSyncEventDto {
                        workspace_id: workspace_id.to_owned(),
                        blob_id: None,
                        state: SyncStatusKind::Error,
                        watching: true,
                        error_message: Some(format!(
                            "sync event stream lagged by {skipped} event(s); refresh recommended"
                        )),
                        version: None,
                        conflict: None,
                        sequence: seq,
                        timestamp_ms: now_ms,
                    },
                    false,
                )
            }
            Err(err) => {
                let (state, error_message) = match &err {
                    StorageError::Offline(_) => (SyncStatusKind::Offline, None),
                    other => (SyncStatusKind::Error, Some(other.to_string())),
                };
                let now_ms = u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0);
                let seq = guard.last_sequence.saturating_add(1);
                (
                    WorkspaceSyncEventDto {
                        workspace_id: workspace_id.to_owned(),
                        blob_id: None,
                        state,
                        watching: false,
                        error_message,
                        version: None,
                        conflict: None,
                        sequence: seq,
                        timestamp_ms: now_ms,
                    },
                    true,
                )
            }
        };
        guard.apply_event(&dto);
        if should_break {
            guard.watcher_task = None;
            guard.cancel_tx = None;
        }
        Some((dto, should_break))
    }

    fn record_watcher_eof(
        &self,
        my_generation: u64,
        expected_session_id: Uuid,
        workspace_id: &str,
    ) -> Option<WorkspaceSyncEventDto> {
        let mut guard = lock_unpoisoned(&self.inner);
        if guard.generation != my_generation || guard.active_session_id != Some(expected_session_id)
        {
            return None;
        }
        let now_ms = u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0);
        let seq = guard.last_sequence.saturating_add(1);
        let dto = WorkspaceSyncEventDto {
            workspace_id: workspace_id.to_owned(),
            blob_id: None,
            state: guard.state,
            watching: false,
            error_message: guard.error_message.clone(),
            version: None,
            conflict: None,
            sequence: seq,
            timestamp_ms: now_ms,
        };
        guard.apply_event(&dto);
        guard.watcher_task = None;
        guard.cancel_tx = None;
        Some(dto)
    }

    fn claim_generation_for_session(
        &self,
        app_state: &DesktopAppState,
        expected_session_id: Uuid,
    ) -> Result<u64, DesktopError> {
        if !app_state.is_authenticated_session_active(expected_session_id) {
            return Err(DesktopError::SessionLocked(
                "session changed, locked, or logged out before claiming workspace watch".to_owned(),
            ));
        }

        let (generation, cancel_tx, watcher_task) = loop {
            let foreign_session = {
                let mut guard = lock_unpoisoned(&self.inner);
                match guard.active_session_id {
                    None => {
                        let (_, cancel_tx, watcher_task) = guard.clear_state_and_take_task();
                        guard.active_session_id = Some(expected_session_id);
                        let claimed_gen = guard.generation;
                        break (claimed_gen, cancel_tx, watcher_task);
                    }
                    Some(sid) if sid == expected_session_id => {
                        let (_, cancel_tx, watcher_task) = guard.clear_state_and_take_task();
                        guard.active_session_id = Some(expected_session_id);
                        let claimed_gen = guard.generation;
                        break (claimed_gen, cancel_tx, watcher_task);
                    }
                    Some(other) => other,
                }
            };

            if !app_state.is_authenticated_session_active(expected_session_id) {
                return Err(DesktopError::SessionLocked(
                    "session changed, locked, or logged out before claiming workspace watch"
                        .to_owned(),
                ));
            }

            let mut guard = lock_unpoisoned(&self.inner);
            if guard.active_session_id == Some(foreign_session) {
                let (_, cancel_tx, watcher_task) = guard.clear_state_and_take_task();
                guard.active_session_id = Some(expected_session_id);
                let claimed_gen = guard.generation;
                break (claimed_gen, cancel_tx, watcher_task);
            }
        };

        let _ = cancel_and_abort_task(cancel_tx, watcher_task);

        if !app_state.is_authenticated_session_active(expected_session_id) {
            self.stop_if_generation(generation);
            return Err(DesktopError::SessionLocked(
                "session changed, locked, or logged out while claiming workspace watch".to_owned(),
            ));
        }

        Ok(generation)
    }

    fn is_generation_active(&self, expected_generation: u64, expected_session_id: Uuid) -> bool {
        let guard = lock_unpoisoned(&self.inner);
        guard.generation == expected_generation
            && guard.active_session_id == Some(expected_session_id)
    }

    fn sync_tree_posture_if_generation(
        &self,
        expected_generation: u64,
        expected_session_id: Uuid,
        workspace_id: &str,
        degraded: Option<(SyncStatusKind, Option<String>)>,
        tree_snapshot: &WorkspaceSyncSnapshotDto,
    ) -> Result<WorkspaceSyncSnapshotDto, DesktopError> {
        let mut guard = lock_unpoisoned(&self.inner);
        if guard.generation != expected_generation
            || guard.active_session_id != Some(expected_session_id)
        {
            return Err(DesktopError::SessionLocked(
                "workspace browse superseded by concurrent switch, lock, or logout".to_owned(),
            ));
        }
        guard.active_workspace_id = Some(workspace_id.to_owned());
        if let Some((degraded_state, degraded_err)) = degraded {
            guard.state = degraded_state;
            guard.error_message = degraded_err;
            guard.watcher_task = None;
            guard.cancel_tx = None;
        }
        for (blob_id, conflict) in &tree_snapshot.active_conflicts {
            guard
                .blob_states
                .entry(blob_id.clone())
                .or_insert(SyncStatusKind::Conflict);
            guard
                .active_conflicts
                .entry(blob_id.clone())
                .or_insert_with(|| conflict.clone());
        }
        if !guard.active_conflicts.is_empty() && guard.state == SyncStatusKind::Synced {
            guard.state = SyncStatusKind::Conflict;
        }
        Ok(guard.snapshot())
    }

    fn stop_if_generation(&self, target_generation: u64) {
        let mut guard = lock_unpoisoned(&self.inner);
        if guard.generation != target_generation {
            return;
        }
        let (_, cancel_tx, watcher_task) = guard.clear_state_and_take_task();
        drop(guard);
        let _ = cancel_and_abort_task(cancel_tx, watcher_task);
    }

    fn resolve_optional_backend(
        &self,
        app_state: &DesktopAppState,
    ) -> Option<Arc<dyn StorageBackend>> {
        if let Some(explicit) = lock_unpoisoned(&self.backend_override).clone() {
            return Some(explicit);
        }
        app_state.storage_backend()
    }

    async fn resolve_mounted_backend(
        &self,
        app_state: &DesktopAppState,
        workspace_id: &WorkspaceId,
    ) -> Result<Arc<dyn StorageBackend>, DesktopError> {
        let explicit_backend = lock_unpoisoned(&self.backend_override).clone();
        if let Some(explicit) = explicit_backend {
            let storage_ws = workspace_id.to_storage_id()?;
            explicit.mount_workspace(&storage_ws).await?;
            return Ok(explicit);
        }
        app_state
            .resolve_mounted_storage_backend(workspace_id)
            .await
    }
}

fn cancel_and_abort_task(
    cancel_tx: Option<oneshot::Sender<()>>,
    watcher_task: Option<JoinHandle<()>>,
) -> bool {
    let had_task = cancel_tx.is_some() || watcher_task.is_some();
    if let Some(tx) = cancel_tx {
        let _ = tx.send(());
    }
    if let Some(handle) = watcher_task {
        handle.abort();
    }
    had_task
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

// ---------------------------------------------------------------------------
// Tauri v2 IPC Command Handlers (#34)
// ---------------------------------------------------------------------------

/// Discovers strictly opaque locally configured and mounted workspaces for the
/// authenticated user.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn discover_workspaces(
    state: State<'_, Arc<DesktopAppState>>,
    sync_manager: State<'_, Arc<WorkspaceSyncManager>>,
) -> Result<DiscoveredWorkspacesDto, DesktopError> {
    sync_manager.discover_workspaces(state.inner()).await
}

/// Decrypts the workspace manifest strictly in Rust, returns a deterministic virtual
/// folder/file tree with effective permissions (`Edit` vs `View-Only`), purges any
/// prior workspace's open documents on switch, and subscribes to live
/// `StorageBackend::watch_sync_state` events emitted over `veil://workspace-sync`.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn browse_workspace_tree(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    sync_manager: State<'_, Arc<WorkspaceSyncManager>>,
    request: BrowseWorkspaceRequest,
) -> Result<WorkspaceTreeDto, DesktopError> {
    let sink: Arc<dyn WorkspaceSyncEventSink> = Arc::new(TauriSyncEventSink::new(app));
    sync_manager
        .inner()
        .browse_workspace_tree(state.inner(), request, sink)
        .await
}

/// Immediately cancels the active workspace sync watcher, purges cached sync/conflict
/// metadata, and closes/zeroizes all active Rust-side decrypted document sessions.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn switch_workspace(
    state: State<'_, Arc<DesktopAppState>>,
    sync_manager: State<'_, Arc<WorkspaceSyncManager>>,
    request: SwitchWorkspaceRequest,
) -> Result<WorkspaceSwitchPurgeDto, DesktopError> {
    sync_manager.switch_workspace(state.inner(), request)
}

/// Returns the current non-secret live workspace synchronization snapshot strictly
/// bound to the caller's authenticated session.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn get_workspace_sync_state(
    state: State<'_, Arc<DesktopAppState>>,
    sync_manager: State<'_, Arc<WorkspaceSyncManager>>,
) -> Result<WorkspaceSyncSnapshotDto, DesktopError> {
    let session_id = state.authenticated_session_id()?;
    Ok(sync_manager.snapshot_for_session(session_id))
}

/// Stops any active workspace sync watcher and purges cached sync metadata.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn stop_workspace_sync_watch(
    sync_manager: State<'_, Arc<WorkspaceSyncManager>>,
) -> Result<bool, DesktopError> {
    Ok(sync_manager.stop_and_purge())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browse_request_debug_redacts_passphrase() {
        let req = BrowseWorkspaceRequest {
            workspace_id: "ws_test".to_owned(),
            device_id: Some("dev_01".to_owned()),
            passphrase: Some(SecretText::new("TopSecretPassphrase!123")),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("TopSecretPassphrase"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn effective_permission_derivation_respects_capability_and_hlr_formats() {
        let editable_docx =
            classify_virtual_file("/Finance/Q4_Report.docx", CapabilityAccessMode::Editable);
        assert_eq!(
            editable_docx.effective_permission,
            EffectivePermission::Edit
        );
        assert_eq!(
            editable_docx.permission_reason,
            PermissionReason::CapabilityEditable
        );
        assert_eq!(
            editable_docx.mime_hint,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );

        let editable_pdf = classify_virtual_file("/Board/Deck.PDF", CapabilityAccessMode::Editable);
        assert_eq!(
            editable_pdf.effective_permission,
            EffectivePermission::ViewOnly
        );
        assert_eq!(
            editable_pdf.permission_reason,
            PermissionReason::FormatViewOnly
        );
        assert_eq!(editable_pdf.mime_hint, "application/pdf");

        let view_only_docx =
            classify_virtual_file("/Finance/Q4_Report.docx", CapabilityAccessMode::ViewOnly);
        assert_eq!(
            view_only_docx.effective_permission,
            EffectivePermission::ViewOnly
        );
        assert_eq!(
            view_only_docx.permission_reason,
            PermissionReason::CapabilityViewOnly
        );

        let editable_webp =
            classify_virtual_file("/Design/Hero.webp", CapabilityAccessMode::Editable);
        assert_eq!(
            editable_webp.effective_permission,
            EffectivePermission::ViewOnly
        );
        assert_eq!(editable_webp.mime_hint, "image/webp");
    }

    #[test]
    fn build_workspace_tree_creates_sorted_hierarchy_with_counts_and_permissions() {
        let listing = WorkspaceEntriesDto {
            workspace_id: "ws_11111111-1111-4111-8111-111111111111".to_owned(),
            display_name: "Board Vault".to_owned(),
            manifest_revision: 4,
            manifest_blob_id: "blob_manifest_01".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: vec![
                WorkspaceEntryDto {
                    virtual_path: "/Notes.txt".to_owned(),
                    resource_id: Some("res_notes".to_owned()),
                    opaque_blob_id: "blob_notes".to_owned(),
                    size_bytes: 128,
                    hydration: "hydrated".to_owned(),
                    sync_status: "synced".to_owned(),
                    conflict_blobs: Vec::new(),
                },
                WorkspaceEntryDto {
                    virtual_path: "/Finance/Q4/Budget.xlsx".to_owned(),
                    resource_id: Some("res_budget".to_owned()),
                    opaque_blob_id: "blob_budget".to_owned(),
                    size_bytes: 4096,
                    hydration: "hydrated".to_owned(),
                    sync_status: "conflict".to_owned(),
                    conflict_blobs: vec!["blob_budget_conflict-1".to_owned()],
                },
                WorkspaceEntryDto {
                    virtual_path: "/Finance/Q4/Summary.pdf".to_owned(),
                    resource_id: Some("res_summary".to_owned()),
                    opaque_blob_id: "blob_summary".to_owned(),
                    size_bytes: 2048,
                    hydration: "dehydrated_placeholder".to_owned(),
                    sync_status: "synced".to_owned(),
                    conflict_blobs: Vec::new(),
                },
            ],
            folders: Vec::new(),
            unindexed_blobs: Vec::new(),
            wk_version: 1,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            authority_seq: None,
            security_alert_code: None,
        };

        let tree = build_workspace_tree(
            &listing,
            WorkspaceSyncSnapshotDto {
                workspace_id: Some(listing.workspace_id.clone()),
                watching: true,
                state: SyncStatusKind::Synced,
                ..WorkspaceSyncSnapshotDto::default()
            },
            1,
        );

        assert_eq!(tree.total_files, 3);
        assert_eq!(tree.total_folders, 2);
        assert_eq!(tree.editable_file_count, 2);
        assert_eq!(tree.view_only_file_count, 1);
        assert_eq!(tree.conflict_file_count, 1);
        assert_eq!(tree.purged_previous_document_sessions, 1);
        // Manifest-detected conflict upgrades aggregate state to Conflict.
        assert_eq!(tree.sync_snapshot.state, SyncStatusKind::Conflict);
        assert!(
            tree.sync_snapshot
                .active_conflicts
                .contains_key("blob_budget")
        );

        // Folders sorted before files at root level.
        assert_eq!(tree.nodes.len(), 2);
        match &tree.nodes[0] {
            WorkspaceTreeNodeDto::Folder {
                name,
                path,
                file_count,
                conflict_count,
                children,
            } => {
                assert_eq!(name, "Finance");
                assert_eq!(path, "/Finance");
                assert_eq!(*file_count, 2);
                assert_eq!(*conflict_count, 1);
                assert_eq!(children.len(), 1);
            }
            WorkspaceTreeNodeDto::File { .. } => {
                unreachable!("expected Finance folder first");
            }
        }
        match &tree.nodes[1] {
            WorkspaceTreeNodeDto::File {
                name,
                effective_permission,
                ..
            } => {
                assert_eq!(name, "Notes.txt");
                assert_eq!(*effective_permission, EffectivePermission::Edit);
            }
            WorkspaceTreeNodeDto::Folder { .. } => {
                unreachable!("expected Notes.txt file second");
            }
        }
    }

    #[test]
    fn classify_virtual_file_fails_closed_against_path_bypasses_and_non_allowlisted_formats() {
        // Adversarial trailing whitespace and `.` / `..` segments MUST NOT bypass FormatViewOnly.
        let pdf_cases = [
            ("/Board/Report.pdf ", "application/pdf"),
            ("/Board/Report.pdf/..", "application/pdf"),
            ("/Board/Diagram.png/.", "image/png"),
            ("/Board/Photo.jpg/   ", "image/jpeg"),
            ("/Board/Photo.heic", "image/heic"),
            ("/Board/Photo.avif", "image/avif"),
            ("/Board/README", "application/octet-stream"),
            ("/Board/.docx", "application/octet-stream"),
            ("/Board/..docx", "application/octet-stream"),
            ("/Board/...txt", "application/octet-stream"),
            ("/Board/Report.pdf\0.docx", "application/octet-stream"),
            ("/Board/Report.pdf.", "application/octet-stream"),
            ("/../..", "application/octet-stream"),
            ("///", "application/octet-stream"),
            ("", "application/octet-stream"),
        ];
        for (path, expected_mime) in pdf_cases {
            let c = classify_virtual_file(path, CapabilityAccessMode::Editable);
            assert_eq!(
                c.effective_permission,
                EffectivePermission::ViewOnly,
                "path `{path}` must fail closed to ViewOnly"
            );
            assert_eq!(
                c.permission_reason,
                PermissionReason::FormatViewOnly,
                "path `{path}` must report FormatViewOnly"
            );
            assert_eq!(c.mime_hint, expected_mime, "unexpected MIME for `{path}`");
        }

        // Verify all 7 HLR §6 allowlisted editable formats succeed under Editable and fail closed under ViewOnly.
        for ext in ["docx", "xlsx", "pptx", "txt", "md", "csv", "json"] {
            let path = format!("/Docs/Sample.{ext}");
            let edit = classify_virtual_file(&path, CapabilityAccessMode::Editable);
            assert_eq!(edit.effective_permission, EffectivePermission::Edit);
            assert_eq!(edit.permission_reason, PermissionReason::CapabilityEditable);

            let ro = classify_virtual_file(&path, CapabilityAccessMode::ViewOnly);
            assert_eq!(ro.effective_permission, EffectivePermission::ViewOnly);
            assert_eq!(ro.permission_reason, PermissionReason::CapabilityViewOnly);
        }
    }

    #[test]
    fn build_workspace_tree_bounds_adversarial_500_segment_path_depth() {
        fn max_folder_depth(nodes: &[WorkspaceTreeNodeDto]) -> usize {
            let mut deepest = 0usize;
            for node in nodes {
                if let WorkspaceTreeNodeDto::Folder { children, .. } = node {
                    deepest = deepest.max(1 + max_folder_depth(children));
                }
            }
            deepest
        }

        let deep_segments: Vec<String> = (0..500).map(|i| format!("d{i}")).collect();
        let deep_path = format!("/{}/Report.pdf ", deep_segments.join("/"));

        let listing = WorkspaceEntriesDto {
            workspace_id: "ws_11111111-1111-4111-8111-111111111111".to_owned(),
            display_name: "Deep Vault".to_owned(),
            manifest_revision: 1,
            manifest_blob_id: "blob_manifest_deep".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: vec![WorkspaceEntryDto {
                virtual_path: deep_path,
                resource_id: Some("res_deep".to_owned()),
                opaque_blob_id: "blob_deep".to_owned(),
                size_bytes: 512,
                hydration: "hydrated".to_owned(),
                sync_status: "synced".to_owned(),
                conflict_blobs: Vec::new(),
            }],
            folders: Vec::new(),
            unindexed_blobs: Vec::new(),
            wk_version: 1,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            authority_seq: None,
            security_alert_code: None,
        };

        let tree = build_workspace_tree(&listing, WorkspaceSyncSnapshotDto::default(), 0);
        assert_eq!(tree.total_files, 1);
        assert_eq!(tree.total_folders, MAX_TREE_DEPTH);
        assert_eq!(max_folder_depth(&tree.nodes), MAX_TREE_DEPTH);
        assert_eq!(tree.editable_file_count, 0);
        assert_eq!(tree.view_only_file_count, 1);
        assert_eq!(tree.entries[0].name, "Report.pdf");
        assert_eq!(tree.entries[0].mime_hint, "application/pdf");
        assert_eq!(
            tree.entries[0].effective_permission,
            EffectivePermission::ViewOnly
        );
        assert_eq!(
            tree.entries[0].permission_reason,
            PermissionReason::FormatViewOnly
        );

        let tree_json = serde_json::to_value(&tree).unwrap();
        assert_eq!(
            tree_json["sync_snapshot"]["blob_states"],
            serde_json::json!({})
        );
        assert_eq!(
            tree_json["sync_snapshot"]["active_conflicts"],
            serde_json::json!({})
        );
        assert_eq!(tree_json["unindexed_blobs"], serde_json::json!([]));
        assert_eq!(
            tree_json["entries"][0]["conflict_blobs"],
            serde_json::json!([])
        );
    }

    #[test]
    fn empty_workspace_browser_collections_serialize_explicit_json_containers() {
        let listing = WorkspaceEntriesDto {
            workspace_id: "ws_11111111-1111-4111-8111-111111111111".to_owned(),
            display_name: "Healthy Vault".to_owned(),
            manifest_revision: 1,
            manifest_blob_id: "blob_manifest_healthy".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: vec![WorkspaceEntryDto {
                virtual_path: "/Docs/Notes.txt".to_owned(),
                resource_id: Some("res_notes".to_owned()),
                opaque_blob_id: "blob_notes".to_owned(),
                size_bytes: 128,
                hydration: "hydrated".to_owned(),
                sync_status: "synced".to_owned(),
                conflict_blobs: Vec::new(),
            }],
            folders: Vec::new(),
            unindexed_blobs: Vec::new(),
            wk_version: 1,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            authority_seq: None,
            security_alert_code: None,
        };

        let listing_json = serde_json::to_value(&listing).unwrap();
        assert_eq!(listing_json["unindexed_blobs"], serde_json::json!([]));
        assert_eq!(
            listing_json["entries"][0]["conflict_blobs"],
            serde_json::json!([])
        );

        let tree = build_workspace_tree(&listing, WorkspaceSyncSnapshotDto::default(), 0);
        let tree_json = serde_json::to_value(&tree).unwrap();
        assert_eq!(
            tree_json["sync_snapshot"]["blob_states"],
            serde_json::json!({})
        );
        assert_eq!(
            tree_json["sync_snapshot"]["active_conflicts"],
            serde_json::json!({})
        );
        assert_eq!(tree_json["unindexed_blobs"], serde_json::json!([]));
        assert_eq!(
            tree_json["entries"][0]["conflict_blobs"],
            serde_json::json!([])
        );
        assert_eq!(
            tree_json["nodes"][0]["children"][0]["conflict_blobs"],
            serde_json::json!([])
        );
    }

    #[test]
    fn try_build_workspace_tree_rejects_aggregate_node_and_path_byte_expansion_bombs() {
        let make_entry = |vpath: String, idx: usize| WorkspaceEntryDto {
            virtual_path: vpath,
            resource_id: Some(format!("res_{idx}")),
            opaque_blob_id: format!("blob_{idx:08}"),
            size_bytes: 128,
            hydration: "hydrated".to_owned(),
            sync_status: "synced".to_owned(),
            conflict_blobs: Vec::new(),
        };

        // 5 disjoint deep files each creating 10 folders + 1 file = 55 nodes (> max_nodes 25).
        let node_bomb_listing = WorkspaceEntriesDto {
            workspace_id: "ws_tree_bomb".to_owned(),
            display_name: "Bomb".to_owned(),
            manifest_revision: 1,
            manifest_blob_id: "blob_manifest".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: (0..5)
                .map(|i| {
                    let prefix = (0..10)
                        .map(|d| format!("dir_{i}_{d}"))
                        .collect::<Vec<_>>()
                        .join("/");
                    make_entry(format!("/{prefix}/file.txt"), i)
                })
                .collect(),
            folders: Vec::new(),
            unindexed_blobs: Vec::new(),
            wk_version: 1,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            authority_seq: None,
            security_alert_code: None,
        };
        let err = try_build_workspace_tree_with_limits(
            &node_bomb_listing,
            WorkspaceSyncSnapshotDto::default(),
            0,
            25,
            1024 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::SecurityPolicyViolation(ref m) if m.contains("node budget"))
        );

        // Path-byte expansion bomb: small node count (<= 100) but cumulative folder+file path bytes > 1024.
        let err_bytes = try_build_workspace_tree_with_limits(
            &node_bomb_listing,
            WorkspaceSyncSnapshotDto::default(),
            0,
            100,
            1024,
        )
        .unwrap_err();
        assert!(
            matches!(err_bytes, DesktopError::SecurityPolicyViolation(ref m) if m.contains("path byte budget"))
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_tree_materializes_empty_nested_folders_with_sorting_and_dedup() {
        let listing = WorkspaceEntriesDto {
            workspace_id: "ws_11111111-1111-4111-8111-111111111111".to_owned(),
            display_name: "Folders Vault".to_owned(),
            manifest_revision: 3,
            manifest_blob_id: "blob_manifest_folders".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: vec![
                WorkspaceEntryDto {
                    virtual_path: "/Notes.txt".to_owned(),
                    resource_id: Some("res_notes".to_owned()),
                    opaque_blob_id: "blob_notes".to_owned(),
                    size_bytes: 64,
                    hydration: "hydrated".to_owned(),
                    sync_status: "synced".to_owned(),
                    conflict_blobs: Vec::new(),
                },
                WorkspaceEntryDto {
                    virtual_path: "/Finance/2026/Budget.xlsx".to_owned(),
                    resource_id: Some("res_budget".to_owned()),
                    opaque_blob_id: "blob_budget".to_owned(),
                    size_bytes: 512,
                    hydration: "hydrated".to_owned(),
                    sync_status: "synced".to_owned(),
                    conflict_blobs: Vec::new(),
                },
            ],
            folders: vec![
                "/alpha/Nested/Empty".to_owned(),
                "/Finance".to_owned(),
                "/Finance/2026".to_owned(),
                "/Finance/2026/Q4".to_owned(),
                "/Finance/2026/Q4".to_owned(),
                // Invalid/empty/root paths must be ignored gracefully without panicking or empty nodes.
                String::new(),
                "/".to_owned(),
                "///".to_owned(),
                "/./..".to_owned(),
            ],
            unindexed_blobs: Vec::new(),
            wk_version: 1,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            authority_seq: None,
            security_alert_code: None,
        };

        let tree_strict =
            try_build_workspace_tree(&listing, WorkspaceSyncSnapshotDto::default(), 0).unwrap();
        let tree_bounded = build_workspace_tree(&listing, WorkspaceSyncSnapshotDto::default(), 0);
        assert_eq!(tree_strict, tree_bounded);

        assert_eq!(tree_strict.total_files, 2);
        // Folders: /alpha, /alpha/Nested, /alpha/Nested/Empty, /Finance, /Finance/2026, /Finance/2026/Q4 = 6
        assert_eq!(tree_strict.total_folders, 6);
        // Root nodes sorted folders-first case-insensitively: alpha, Finance, Notes.txt
        assert_eq!(tree_strict.nodes.len(), 3);
        match &tree_strict.nodes[0] {
            WorkspaceTreeNodeDto::Folder {
                name,
                path,
                file_count,
                conflict_count,
                children,
            } => {
                assert_eq!(name, "alpha");
                assert_eq!(path, "/alpha");
                assert_eq!(*file_count, 0);
                assert_eq!(*conflict_count, 0);
                assert_eq!(children.len(), 1);
                match &children[0] {
                    WorkspaceTreeNodeDto::Folder {
                        name: sub_name,
                        path: sub_path,
                        file_count: sub_files,
                        conflict_count: sub_conflicts,
                        children: sub_children,
                    } => {
                        assert_eq!(sub_name, "Nested");
                        assert_eq!(sub_path, "/alpha/Nested");
                        assert_eq!(*sub_files, 0);
                        assert_eq!(*sub_conflicts, 0);
                        assert_eq!(sub_children.len(), 1);
                        match &sub_children[0] {
                            WorkspaceTreeNodeDto::Folder {
                                name: leaf_name,
                                path: leaf_path,
                                file_count: leaf_files,
                                conflict_count: leaf_conflicts,
                                children: leaf_children,
                            } => {
                                assert_eq!(leaf_name, "Empty");
                                assert_eq!(leaf_path, "/alpha/Nested/Empty");
                                assert_eq!(*leaf_files, 0);
                                assert_eq!(*leaf_conflicts, 0);
                                assert_eq!(leaf_children.as_slice(), []);
                            }
                            WorkspaceTreeNodeDto::File { .. } => {
                                unreachable!("expected Empty folder");
                            }
                        }
                    }
                    WorkspaceTreeNodeDto::File { .. } => unreachable!("expected Nested folder"),
                }
            }
            WorkspaceTreeNodeDto::File { .. } => unreachable!("expected alpha folder first"),
        }
        match &tree_strict.nodes[1] {
            WorkspaceTreeNodeDto::Folder {
                name,
                path,
                file_count,
                ..
            } => {
                assert_eq!(name, "Finance");
                assert_eq!(path, "/Finance");
                assert_eq!(*file_count, 1);
            }
            WorkspaceTreeNodeDto::File { .. } => unreachable!("expected Finance folder second"),
        }
        match &tree_strict.nodes[2] {
            WorkspaceTreeNodeDto::File { name, .. } => assert_eq!(name, "Notes.txt"),
            WorkspaceTreeNodeDto::Folder { .. } => unreachable!("expected Notes.txt file third"),
        }
    }

    #[test]
    fn workspace_tree_enforces_depth_node_and_path_byte_budgets_for_explicit_folders() {
        fn max_folder_depth(nodes: &[WorkspaceTreeNodeDto]) -> usize {
            let mut deepest = 0usize;
            for node in nodes {
                if let WorkspaceTreeNodeDto::Folder { children, .. } = node {
                    deepest = deepest.max(1 + max_folder_depth(children));
                }
            }
            deepest
        }

        // Depth > MAX_TREE_DEPTH on explicit folder is bounded to MAX_TREE_DEPTH.
        let deep_folder = format!(
            "/{}",
            (0..90)
                .map(|i| format!("lvl{i}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        let deep_listing = WorkspaceEntriesDto {
            workspace_id: "ws_deep_folders".to_owned(),
            display_name: "Deep Folders".to_owned(),
            manifest_revision: 1,
            manifest_blob_id: "blob_manifest_deep".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: Vec::new(),
            folders: vec![deep_folder],
            unindexed_blobs: Vec::new(),
            wk_version: 1,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            authority_seq: None,
            security_alert_code: None,
        };
        let deep_tree =
            try_build_workspace_tree(&deep_listing, WorkspaceSyncSnapshotDto::default(), 0)
                .unwrap();
        assert_eq!(deep_tree.total_files, 0);
        assert_eq!(deep_tree.total_folders, MAX_TREE_DEPTH);
        assert_eq!(max_folder_depth(&deep_tree.nodes), MAX_TREE_DEPTH);

        // Explicit folder node budget bomb (> max_nodes).
        let folder_bomb = WorkspaceEntriesDto {
            workspace_id: "ws_folder_bomb".to_owned(),
            display_name: "Folder Bomb".to_owned(),
            manifest_revision: 1,
            manifest_blob_id: "blob_manifest_bomb".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: Vec::new(),
            folders: (0..6)
                .map(|i| {
                    let chain = (0..10)
                        .map(|d| format!("f_{i}_{d}"))
                        .collect::<Vec<_>>()
                        .join("/");
                    format!("/{chain}")
                })
                .collect(),
            unindexed_blobs: Vec::new(),
            wk_version: 1,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            authority_seq: None,
            security_alert_code: None,
        };
        let err_nodes = try_build_workspace_tree_with_limits(
            &folder_bomb,
            WorkspaceSyncSnapshotDto::default(),
            0,
            25,
            1024 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(err_nodes, DesktopError::SecurityPolicyViolation(ref m) if m.contains("node budget"))
        );

        // Explicit folder path-byte budget bomb (> max_path_bytes).
        let err_bytes = try_build_workspace_tree_with_limits(
            &folder_bomb,
            WorkspaceSyncSnapshotDto::default(),
            0,
            100,
            512,
        )
        .unwrap_err();
        assert!(
            matches!(err_bytes, DesktopError::SecurityPolicyViolation(ref m) if m.contains("path byte budget"))
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_tree_skips_malformed_backslash_control_bidi_folders_and_bounds_dos_and_phantoms() {
        // 1. Malformed explicit folders containing backslashes, control chars, or Bidi chars
        //    must NEVER be materialized into UI folder nodes.
        let malformed_listing = WorkspaceEntriesDto {
            workspace_id: "ws_malformed_folders".to_owned(),
            display_name: "Malformed Folders".to_owned(),
            manifest_revision: 1,
            manifest_blob_id: "blob_manifest_malformed".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: Vec::new(),
            folders: vec![
                "/ValidFolder".to_owned(),
                "/A\\B".to_owned(),
                "/Bad\0Null".to_owned(),
                "/Bad\nControl".to_owned(),
                "/Bad\u{202E}Bidi".to_owned(),
                "/Bad\u{FEFF}Bom".to_owned(),
            ],
            unindexed_blobs: Vec::new(),
            wk_version: 1,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            authority_seq: None,
            security_alert_code: None,
        };
        let clean_tree =
            try_build_workspace_tree(&malformed_listing, WorkspaceSyncSnapshotDto::default(), 0)
                .unwrap();
        let clean_bounded =
            build_workspace_tree(&malformed_listing, WorkspaceSyncSnapshotDto::default(), 0);
        assert_eq!(clean_tree, clean_bounded);
        assert_eq!(clean_tree.total_folders, 1);
        assert_eq!(clean_tree.nodes.len(), 1);
        assert!(matches!(
            &clean_tree.nodes[0],
            WorkspaceTreeNodeDto::Folder { name, path, .. }
                if name == "ValidFolder" && path == "/ValidFolder"
        ));

        // 2. Oversized `listing.folders` (even all duplicates/empty `"/"`) must fast-fail
        //    against `max_nodes` in `try_build_workspace_tree_with_limits`.
        let dup_dos_listing = WorkspaceEntriesDto {
            workspace_id: "ws_dup_dos".to_owned(),
            display_name: "Dup DoS".to_owned(),
            manifest_revision: 1,
            manifest_blob_id: "blob_manifest_dup_dos".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: Vec::new(),
            folders: vec!["/".to_owned(); 101],
            unindexed_blobs: Vec::new(),
            wk_version: 1,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            authority_seq: None,
            security_alert_code: None,
        };
        let dos_err = try_build_workspace_tree_with_limits(
            &dup_dos_listing,
            WorkspaceSyncSnapshotDto::default(),
            0,
            100,
            MAX_WORKSPACE_TREE_PATH_BYTES,
        )
        .unwrap_err();
        assert!(
            matches!(dos_err, DesktopError::SecurityPolicyViolation(ref m) if m.contains("node budget")),
            "expected SecurityPolicyViolation for folders.len() > max_nodes, got: {dos_err:?}"
        );

        // 3. Mid-path budget exhaustion in `build_workspace_tree` must be atomic and leave
        //    ZERO phantom empty folders.
        let mut entries: Vec<WorkspaceEntryDto> = (0..(MAX_WORKSPACE_TREE_NODES - 1))
            .map(|i| WorkspaceEntryDto {
                virtual_path: format!("/f{i}.txt"),
                resource_id: None,
                opaque_blob_id: format!("blob_{i}"),
                size_bytes: 1,
                hydration: "hydrated".to_owned(),
                sync_status: "synced".to_owned(),
                conflict_blobs: Vec::new(),
            })
            .collect();
        // Adding `/Phantom1/Phantom2/leaf.txt` requires 3 nodes (2 folders + 1 file) with only 1
        // node left in budget; atomic pre-charge must reject the entire insertion without leaving
        // an empty `/Phantom1` folder behind.
        entries.push(WorkspaceEntryDto {
            virtual_path: "/Phantom1/Phantom2/leaf.txt".to_owned(),
            resource_id: None,
            opaque_blob_id: "blob_phantom".to_owned(),
            size_bytes: 1,
            hydration: "hydrated".to_owned(),
            sync_status: "synced".to_owned(),
            conflict_blobs: Vec::new(),
        });
        let phantom_listing = WorkspaceEntriesDto {
            workspace_id: "ws_no_phantom".to_owned(),
            display_name: "No Phantom".to_owned(),
            manifest_revision: 1,
            manifest_blob_id: "blob_manifest_no_phantom".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries,
            folders: vec!["/EmptyPhantom1/EmptyPhantom2".to_owned()],
            unindexed_blobs: Vec::new(),
            wk_version: 1,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            authority_seq: None,
            security_alert_code: None,
        };
        let bounded =
            build_workspace_tree(&phantom_listing, WorkspaceSyncSnapshotDto::default(), 0);
        assert_eq!(bounded.total_files, MAX_WORKSPACE_TREE_NODES - 1);
        assert_eq!(
            bounded.total_folders, 0,
            "atomic budget pre-charge must not leave phantom empty folders on truncation"
        );
    }

    #[test]
    fn workspace_tree_propagates_wkek_epoch_posture_and_rotation_eligibility() {
        let stale_since = DateTime::<Utc>::from_timestamp(1_797_169_800, 0).unwrap();
        let stale_listing = WorkspaceEntriesDto {
            workspace_id: "ws_stale_prop".to_owned(),
            display_name: "Stale Workspace".to_owned(),
            manifest_revision: 7,
            manifest_blob_id: "blob_manifest_stale".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: Vec::new(),
            folders: Vec::new(),
            unindexed_blobs: Vec::new(),
            wk_version: 3,
            wkek_stale: true,
            wkek_stale_reason: Some("DEVICE_REVOKED".to_owned()),
            wkek_stale_since: Some(stale_since),
            caller_can_rotate_wkek: true,
            authority_seq: None,
            security_alert_code: None,
        };

        let strict_tree =
            try_build_workspace_tree(&stale_listing, WorkspaceSyncSnapshotDto::default(), 0)
                .unwrap();
        let bounded_tree =
            build_workspace_tree(&stale_listing, WorkspaceSyncSnapshotDto::default(), 0);
        assert_eq!(strict_tree, bounded_tree);
        assert_eq!(strict_tree.wk_version, 3);
        assert!(strict_tree.wkek_stale);
        assert_eq!(
            strict_tree.wkek_stale_reason.as_deref(),
            Some("DEVICE_REVOKED")
        );
        assert_eq!(strict_tree.wkek_stale_since, Some(stale_since));
        assert!(strict_tree.caller_can_rotate_wkek);

        let stale_json = serde_json::to_value(&strict_tree).unwrap();
        assert_eq!(stale_json["wk_version"], serde_json::json!(3));
        assert_eq!(stale_json["wkek_stale"], serde_json::json!(true));
        assert_eq!(
            stale_json["wkek_stale_reason"],
            serde_json::json!("DEVICE_REVOKED")
        );
        assert_eq!(
            stale_json["wkek_stale_since"],
            serde_json::json!(stale_since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        );
        assert_eq!(
            stale_json["caller_can_rotate_wkek"],
            serde_json::json!(true)
        );

        let active_listing = WorkspaceEntriesDto {
            wk_version: 4,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: false,
            ..stale_listing
        };
        let active_tree =
            try_build_workspace_tree(&active_listing, WorkspaceSyncSnapshotDto::default(), 0)
                .unwrap();
        let active_json = serde_json::to_value(&active_tree).unwrap();
        assert_eq!(active_json["wk_version"], serde_json::json!(4));
        assert_eq!(active_json["wkek_stale"], serde_json::json!(false));
        assert_eq!(active_json["wkek_stale_reason"], serde_json::Value::Null);
        assert_eq!(active_json["wkek_stale_since"], serde_json::Value::Null);
        assert_eq!(
            active_json["caller_can_rotate_wkek"],
            serde_json::json!(false)
        );
    }
}
