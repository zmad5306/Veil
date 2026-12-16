//! Zero-knowledge workspace folder & file management IPC commands (Story #181).
//!
//! Provides four typed, non-secret `snake_case` Tauri v2 IPC commands operating strictly
//! inside the client-encrypted [`WorkspaceManifest`] with zero server schema changes:
//! - [`create_workspace_folder`] — creates single or nested relative folder paths cleanly
//!   in `manifest.folders` with ZERO dummy `Readme.md` files.
//! - [`rename_workspace_item`] — atomically renames a file or folder (and all descendant
//!   folders, entries, and `res:` custom attributes) in place, syncing open document
//!   sessions so subsequent saves never write to stale paths.
//! - [`move_workspace_item`] — atomically moves a file or folder subtree under a target
//!   folder (`"/"` or an existing folder), preserving non-root source parent folders,
//!   migrating `res:` custom attributes, and syncing open document sessions.
//! - [`delete_workspace_item`] — atomically deletes a file or empty/recursive folder from
//!   the manifest (failing closed with structured `folder_not_empty` + child counts when
//!   deleting a non-empty folder without `recursive: true`), cleans up `res:`/`shares:`
//!   attributes, scrubs all cryptographic secrets from RAM, and then performs best-effort
//!   post-commit `StorageBackend::delete_blob` ONLY on unreferenced blobs (never the
//!   manifest blob itself).
//!
//! # Security Invariants
//! 1. Authenticated non-expired desktop session (`expected_session_id` verified).
//! 2. Fresh local TOTP step-up assertion (`ensure_fresh_step_up`).
//! 3. RAM-only unlocked local vault (`#[serde(deny_unknown_fields)]` rejects any inline
//!    `passphrase` field).
//! 4. Server-signed Ed25519 `CapabilityAccessMode::Editable` verification on manifest.
//! 5. Session, workspace-switch, display-protection, and step-up continuity checks BEFORE
//!    and AFTER every `.await` (including error paths) and inside every optimistic-concurrency
//!    retry (`WriteCondition::IfNotExists` + `POST .../commitment` CAS, bounded reads via
//!    `into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES)`).
//! 6. All cryptographic material lives inside `SecretBuffer` / `PurgeRegistry` with RAII
//!    [`ScopedPurgeGuard`] scrubbing on every exit path.
//! 7. ZERO decrypted paths, folder names, filenames, or secrets in `tracing::*` logs,
//!    request `fmt::Debug` outputs, or `DesktopError` / `IpcErrorDto` messages.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;
use veil_cli::envelope_codec::{
    WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID, manifest_resource_attr_key,
};
use veil_cli::{
    CallerCommitmentSignerCoords, CapabilityAccessMode, CliError, ERR_COMMITMENT_CONFLICT,
    ERR_MANIFEST_ROLLBACK_DETECTED, EpochVerificationMode, LocalSession, ResourceCommitmentPinV2,
    VeilApiClient, sha256_bytes, verify_commit_resource_blob_response,
    verify_opened_manifest_commitment_sync,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    EncryptedWorkspaceManifest, MAX_FOLDER_PATH_SEGMENTS, MAX_VIRTUAL_PATH_BYTES,
    MAX_VIRTUAL_PATH_SEGMENTS, ManifestItemKind, ManifestMutationError, OpaqueBlobName,
    PurgeRegistry, Purgeable as _, SharedSecretHandle, WorkspaceManifest, validate_folder_path,
    validate_folder_segment,
};
use veil_storage::{BlobAddress, BlobId, BlobStream, StorageBackend, StorageError, WriteCondition};

use crate::display_protection::DisplayProtectionManager;
use crate::document_create::{
    contains_forbidden_control_or_bidi, decode_percent_strict_bounded,
    normalize_target_folder_path, validate_document_filename, validate_single_segment,
};
use crate::editor_io::{
    ScopedPurgeGuard, UnlockedManifestContext, rollback_uncommitted_blob, unlock_manifest_with_mode,
};
use crate::error::DesktopError;
use crate::state::{
    DesktopAppState, MAX_MANIFEST_BLOB_BYTES, ResolvedDeviceKeypair,
    map_dpop_missing_to_vault_locked,
};
use crate::verification_adapter::{
    apply_committed_manifest_to_retrieved, build_manifest_commit_request_sync,
    persist_resource_commitment_pin_blocking, resolve_caller_commitment_signer_coords_desktop,
    verify_fetched_blob_commitment_desktop,
};

/// Maximum optimistic-concurrency CAS retries when committing `EncryptedWorkspaceManifest`.
const MAX_MANIFEST_UPDATE_RETRIES: usize = 4;

fn default_root_folder_path() -> String {
    "/".to_owned()
}

// ---------------------------------------------------------------------------
// Typed Non-Secret IPC DTOs (Contract #2)
// ---------------------------------------------------------------------------

/// Target item kind for workspace rename, move, and delete operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceItemKind {
    /// A workspace folder (explicit in `manifest.folders` or implicit via entries).
    Folder,
    /// A workspace file indexed in `manifest.entries`.
    File,
}

impl From<WorkspaceItemKind> for ManifestItemKind {
    fn from(kind: WorkspaceItemKind) -> Self {
        match kind {
            WorkspaceItemKind::Folder => Self::Folder,
            WorkspaceItemKind::File => Self::File,
        }
    }
}

/// Request payload for `create_workspace_folder`.
///
/// Rejects unknown fields (including any inline `passphrase`) and redacts decrypted folder
/// names/paths in [`fmt::Debug`].
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateWorkspaceFolderRequest {
    /// Opaque workspace identifier (`ws_...`).
    pub workspace_id: String,
    /// Canonical parent folder path (`"/"` by default).
    #[serde(default = "default_root_folder_path")]
    pub parent_folder_path: String,
    /// Single folder name (`"Reports"`) or nested relative path (`"Finance/2026/Q4"`).
    pub folder_name: String,
    /// Optional explicit device identifier matching the unlocked local vault.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional expected desktop session ID for strict continuity checks.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for CreateWorkspaceFolderRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateWorkspaceFolderRequest")
            .field("workspace_id", &self.workspace_id)
            .field("parent_folder_path", &"[REDACTED]")
            .field("folder_name", &"[REDACTED]")
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .finish()
    }
}

/// Non-secret response payload returned by `create_workspace_folder`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedWorkspaceFolderDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Canonical path of the newly created leaf folder.
    pub folder_path: String,
    /// Ordered canonical paths of all newly created folders (including missing ancestors).
    pub created_folders: Vec<String>,
    /// Committed workspace manifest revision.
    pub manifest_revision: u64,
}

/// Request payload for `rename_workspace_item`.
///
/// Rejects unknown fields (including any inline `passphrase`) and redacts decrypted paths
/// and names in [`fmt::Debug`].
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameWorkspaceItemRequest {
    /// Opaque workspace identifier (`ws_...`).
    pub workspace_id: String,
    /// Item kind (`"folder"` or `"file"`).
    pub item_kind: WorkspaceItemKind,
    /// Current canonical path of the file or folder to rename.
    pub current_path: String,
    /// New leaf segment name (no path separators allowed).
    pub new_name: String,
    /// Optional explicit device identifier matching the unlocked local vault.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional expected desktop session ID for strict continuity checks.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for RenameWorkspaceItemRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenameWorkspaceItemRequest")
            .field("workspace_id", &self.workspace_id)
            .field("item_kind", &self.item_kind)
            .field("current_path", &"[REDACTED]")
            .field("new_name", &"[REDACTED]")
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .finish()
    }
}

/// Non-secret response payload returned by `rename_workspace_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenamedWorkspaceItemDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Renamed item kind (`"folder"` or `"file"`).
    pub item_kind: WorkspaceItemKind,
    /// Previous canonical path.
    pub old_path: String,
    /// New canonical path.
    pub new_path: String,
    /// Number of file entries rewritten in the manifest.
    pub updated_file_count: usize,
    /// Number of folder entries rewritten in the manifest.
    pub updated_folder_count: usize,
    /// Committed workspace manifest revision.
    pub manifest_revision: u64,
}

/// Request payload for `move_workspace_item`.
///
/// Rejects unknown fields (including any inline `passphrase`) and redacts decrypted paths
/// in [`fmt::Debug`].
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveWorkspaceItemRequest {
    /// Opaque workspace identifier (`ws_...`).
    pub workspace_id: String,
    /// Item kind (`"folder"` or `"file"`).
    pub item_kind: WorkspaceItemKind,
    /// Current canonical path of the file or folder to move.
    pub source_path: String,
    /// Destination folder path (`"/"` or an existing folder path).
    pub destination_folder_path: String,
    /// Optional explicit device identifier matching the unlocked local vault.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional expected desktop session ID for strict continuity checks.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for MoveWorkspaceItemRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MoveWorkspaceItemRequest")
            .field("workspace_id", &self.workspace_id)
            .field("item_kind", &self.item_kind)
            .field("source_path", &"[REDACTED]")
            .field("destination_folder_path", &"[REDACTED]")
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .finish()
    }
}

/// Non-secret response payload returned by `move_workspace_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovedWorkspaceItemDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Moved item kind (`"folder"` or `"file"`).
    pub item_kind: WorkspaceItemKind,
    /// Previous canonical path.
    pub source_path: String,
    /// New canonical path under the destination folder.
    pub destination_path: String,
    /// Number of file entries relocated in the manifest.
    pub moved_file_count: usize,
    /// Number of folder entries relocated in the manifest.
    pub moved_folder_count: usize,
    /// Committed workspace manifest revision.
    pub manifest_revision: u64,
}

/// Request payload for `delete_workspace_item`.
///
/// Rejects unknown fields (including any inline `passphrase`) and redacts decrypted paths
/// in [`fmt::Debug`].
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteWorkspaceItemRequest {
    /// Opaque workspace identifier (`ws_...`).
    pub workspace_id: String,
    /// Item kind (`"folder"` or `"file"`).
    pub item_kind: WorkspaceItemKind,
    /// Canonical path of the file or folder to delete (root `"/"` is forbidden).
    pub target_path: String,
    /// Must be `true` to delete a non-empty folder and all of its descendants.
    #[serde(default)]
    pub recursive: bool,
    /// Optional explicit device identifier matching the unlocked local vault.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional expected desktop session ID for strict continuity checks.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for DeleteWorkspaceItemRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeleteWorkspaceItemRequest")
            .field("workspace_id", &self.workspace_id)
            .field("item_kind", &self.item_kind)
            .field("target_path", &"[REDACTED]")
            .field("recursive", &self.recursive)
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .finish()
    }
}

/// Non-secret response payload returned by `delete_workspace_item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedWorkspaceItemDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Deleted item kind (`"folder"` or `"file"`).
    pub item_kind: WorkspaceItemKind,
    /// Canonical path of the deleted item.
    pub deleted_path: String,
    /// Number of file entries removed from the manifest.
    pub deleted_file_count: usize,
    /// Number of folder entries removed from the manifest.
    pub deleted_folder_count: usize,
    /// Number of unreferenced encrypted blobs cleaned up on blind storage post-commit.
    pub deleted_blob_count: usize,
    /// Deterministically sorted canonical paths of all deleted files and folders.
    pub deleted_paths: Vec<String>,
    /// Committed workspace manifest revision.
    pub manifest_revision: u64,
}

// ---------------------------------------------------------------------------
// Strict Input Validation Helpers (Zero Decrypted Paths in Error Messages)
// ---------------------------------------------------------------------------

/// Validates a single folder segment strictly (no separators, traversal, leading dots,
/// colons, control/Bidi chars, percent-encoded traversal, Windows reserved names, reserved
/// manifest names, or > 200 UTF-8 bytes).
fn validate_new_folder_segment(raw: &str) -> Result<String, DesktopError> {
    if contains_forbidden_control_or_bidi(raw) {
        return Err(DesktopError::InvalidInput(
            "folder name cannot contain control or bidirectional format characters".to_owned(),
        ));
    }
    if raw.trim().is_empty() {
        return Err(DesktopError::InvalidInput(
            "folder name cannot be empty".to_owned(),
        ));
    }
    if raw != raw.trim() {
        return Err(DesktopError::InvalidInput(
            "folder name cannot have leading or trailing whitespace".to_owned(),
        ));
    }
    let decoded = decode_percent_strict_bounded(raw).map_err(DesktopError::InvalidInput)?;
    validate_single_segment(raw, &decoded)?;
    validate_folder_segment(raw)
        .map_err(|_| DesktopError::InvalidInput("folder name violates naming rules".to_owned()))?;
    Ok(raw.to_owned())
}

/// Validates and composes `parent_folder_path` + `folder_name` (single segment or nested
/// relative path like `"Finance/2026/Q4"`) into a canonical folder path (`"/..."`).
fn compose_new_folder_path(
    parent_folder_path: &str,
    folder_name: &str,
) -> Result<String, DesktopError> {
    let normalized_parent = normalize_target_folder_path(parent_folder_path)?;

    if contains_forbidden_control_or_bidi(folder_name) {
        return Err(DesktopError::InvalidInput(
            "folder name cannot contain control or bidirectional format characters".to_owned(),
        ));
    }
    if folder_name.trim().is_empty() {
        return Err(DesktopError::InvalidInput(
            "folder name cannot be empty".to_owned(),
        ));
    }
    if folder_name != folder_name.trim() {
        return Err(DesktopError::InvalidInput(
            "folder name cannot have leading or trailing whitespace".to_owned(),
        ));
    }
    if folder_name.starts_with('/')
        || folder_name.ends_with('/')
        || folder_name.contains("//")
        || folder_name.contains('\\')
    {
        return Err(DesktopError::InvalidInput(
            "folder name must be a relative name without leading, trailing, or empty slashes"
                .to_owned(),
        ));
    }
    let decoded_full =
        decode_percent_strict_bounded(folder_name).map_err(DesktopError::InvalidInput)?;
    if decoded_full.starts_with('/')
        || decoded_full.ends_with('/')
        || decoded_full.contains("//")
        || decoded_full.contains('\\')
    {
        return Err(DesktopError::InvalidInput(
            "decoded folder name cannot contain leading, trailing, or empty slashes".to_owned(),
        ));
    }

    let mut validated_segments = Vec::new();
    for raw_seg in folder_name.split('/') {
        let decoded_seg =
            decode_percent_strict_bounded(raw_seg).map_err(DesktopError::InvalidInput)?;
        validate_single_segment(raw_seg, &decoded_seg)?;
        validate_folder_segment(raw_seg).map_err(|_| {
            DesktopError::InvalidInput("folder segment violates naming rules".to_owned())
        })?;
        validated_segments.push(raw_seg);
    }

    let canonical = if normalized_parent == "/" {
        format!("/{}", validated_segments.join("/"))
    } else {
        format!("{normalized_parent}/{}", validated_segments.join("/"))
    };

    let depth = canonical[1..].split('/').count();
    if depth > MAX_FOLDER_PATH_SEGMENTS {
        return Err(DesktopError::InvalidInput(format!(
            "folder hierarchy depth must be <= {MAX_FOLDER_PATH_SEGMENTS}"
        )));
    }
    if canonical.len() > MAX_VIRTUAL_PATH_BYTES {
        return Err(DesktopError::InvalidInput(
            "folder path exceeds maximum allowed length".to_owned(),
        ));
    }
    validate_folder_path(&canonical)
        .map_err(|_| DesktopError::InvalidInput("folder path violates naming rules".to_owned()))?;
    Ok(canonical)
}

/// Validates an existing item path (`current_path`, `source_path`, or `target_path`).
///
/// Rejects root `"/"`, empty paths, missing leading `/`, trailing `/`, empty segments (`//`),
/// backslashes, NUL bytes, traversal `.`/`..`, and excessive length/depth while permitting
/// legacy manifest entries (e.g. >200-byte or leading-dot legacy names) to be renamed or
/// deleted safely.
fn validate_existing_item_path(raw: &str) -> Result<String, DesktopError> {
    if raw.is_empty() || raw == "/" {
        return Err(DesktopError::InvalidInput(
            "target path cannot be empty or root `/`".to_owned(),
        ));
    }
    if !raw.starts_with('/') || raw.ends_with('/') || raw.contains('\0') || raw.contains('\\') {
        return Err(DesktopError::InvalidInput(
            "target path must be a canonical non-root path starting with `/`".to_owned(),
        ));
    }
    if raw.len() > MAX_VIRTUAL_PATH_BYTES {
        return Err(DesktopError::InvalidInput(
            "target path exceeds maximum allowed length".to_owned(),
        ));
    }
    let mut segment_count = 0usize;
    for seg in raw[1..].split('/') {
        segment_count = segment_count.saturating_add(1);
        if segment_count > MAX_VIRTUAL_PATH_SEGMENTS {
            return Err(DesktopError::InvalidInput(format!(
                "target path exceeds maximum allowed depth of {MAX_VIRTUAL_PATH_SEGMENTS}"
            )));
        }
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(DesktopError::InvalidInput(
                "target path cannot contain empty or traversal segments".to_owned(),
            ));
        }
    }
    Ok(raw.to_owned())
}

/// Validates `destination_folder_path` for `move_workspace_item` (`"/"` or a canonical
/// non-empty folder path).
fn validate_move_destination_path(raw: &str) -> Result<String, DesktopError> {
    if contains_forbidden_control_or_bidi(raw) {
        return Err(DesktopError::InvalidInput(
            "destination folder path cannot contain control or bidirectional format characters"
                .to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DesktopError::InvalidInput(
            "destination folder path cannot be empty".to_owned(),
        ));
    }
    if trimmed == "/" {
        return Ok("/".to_owned());
    }
    normalize_target_folder_path(trimmed)
}

/// Validates `new_name` for `rename_workspace_item` according to item kind.
fn validate_rename_leaf_name(kind: WorkspaceItemKind, raw: &str) -> Result<String, DesktopError> {
    match kind {
        WorkspaceItemKind::File => {
            if contains_forbidden_control_or_bidi(raw) {
                return Err(DesktopError::InvalidInput(
                    "document filename cannot contain control or bidirectional format characters"
                        .to_owned(),
                ));
            }
            if raw.trim().is_empty() {
                return Err(DesktopError::InvalidInput(
                    "document filename cannot be empty".to_owned(),
                ));
            }
            if raw != raw.trim() {
                return Err(DesktopError::InvalidInput(
                    "document filename cannot have leading or trailing whitespace".to_owned(),
                ));
            }
            let validated = validate_document_filename(raw)?;
            validate_folder_segment(&validated).map_err(|_| {
                DesktopError::InvalidInput("filename violates naming rules".to_owned())
            })?;
            Ok(validated)
        }
        WorkspaceItemKind::Folder => validate_new_folder_segment(raw),
    }
}

fn map_manifest_mutation_error(err: &ManifestMutationError) -> DesktopError {
    match err {
        ManifestMutationError::InvalidPath => {
            DesktopError::InvalidInput("invalid folder or item path".to_owned())
        }
        ManifestMutationError::NotFound => {
            DesktopError::InvalidInput("target item or destination folder not found".to_owned())
        }
        ManifestMutationError::AlreadyExists => {
            DesktopError::Conflict("target folder or item already exists".to_owned())
        }
        ManifestMutationError::Conflict => {
            DesktopError::Conflict("path collides with an existing file or folder".to_owned())
        }
        ManifestMutationError::DepthExceeded => DesktopError::InvalidInput(
            "folder hierarchy depth exceeds maximum allowed depth".to_owned(),
        ),
        ManifestMutationError::FolderCountExceeded => DesktopError::InvalidInput(
            "workspace folder count exceeds maximum allowed limit".to_owned(),
        ),
        ManifestMutationError::InvalidMoveTarget => {
            DesktopError::InvalidInput("invalid move destination".to_owned())
        }
        ManifestMutationError::FolderNotEmpty {
            child_file_count,
            child_folder_count,
            restricted_file_count,
        } => DesktopError::FolderNotEmpty {
            child_file_count: *child_file_count,
            child_folder_count: *child_folder_count,
            restricted_file_count: *restricted_file_count,
        },
        ManifestMutationError::ValidationFailed => {
            DesktopError::InvalidInput("workspace manifest validation failed".to_owned())
        }
    }
}

// ---------------------------------------------------------------------------
// Continuity-Guarded Zero-Knowledge Workspace Mutation Context
// ---------------------------------------------------------------------------

/// Non-secret continuity guard checked before and after every `.await` (including error
/// paths). Holds zero cryptographic secrets so it remains safe to hold across post-commit
/// non-secret blob cleanup after all secret buffers are scrubbed.
struct ContinuityGuard {
    active_session_id: Uuid,
    initial_switch_epoch: u64,
    initial_display_purge_epoch: u64,
    initial_display_guard: Option<(Arc<DisplayProtectionManager>, u64)>,
}

impl ContinuityGuard {
    /// Verifies session continuity, workspace-switch epoch, and display-protection posture
    /// without re-checking TOTP step-up TTL (used during post-commit cleanup after the
    /// manifest mutation has already been durably committed).
    fn verify_session_and_display(&self, state: &DesktopAppState) -> Result<(), DesktopError> {
        state.verify_workspace_mutation_continuity(
            self.active_session_id,
            self.initial_switch_epoch,
            self.initial_display_purge_epoch,
            self.initial_display_guard.as_ref(),
        )
    }

    fn verify(&self, state: &DesktopAppState) -> Result<(), DesktopError> {
        self.verify_session_and_display(state)?;
        state.ensure_fresh_step_up(self.active_session_id)
    }
}

/// Non-secret context returned after [`PreparedWorkspaceMutationSession`] scrubs all RAM secrets,
/// used for post-commit blind-storage and local `.vdraft` cleanup.
struct PostCommitWorkspaceContext {
    user_id: UserId,
    core_ws_id: WorkspaceId,
    workspace_id: String,
    storage_ws_id: veil_storage::WorkspaceId,
    manifest_blob_id: String,
    backend: Arc<dyn StorageBackend>,
    continuity: ContinuityGuard,
}

/// Pre-flighted, RAM-only unlocked workspace mutation context with RAII [`ScopedPurgeGuard`].
struct PreparedWorkspaceMutationSession {
    op_registry: PurgeRegistry,
    purge_guard: ScopedPurgeGuard,
    user_id: UserId,
    device_id: DeviceId,
    core_ws_id: WorkspaceId,
    storage_ws_id: veil_storage::WorkspaceId,
    crypto_ws_id: veil_crypto::WorkspaceId,
    continuity: ContinuityGuard,
    session_handle: SharedSecretHandle<LocalSession>,
    dpop_api: VeilApiClient,
    resolved_keypair: ResolvedDeviceKeypair,
    signer_coords: Option<CallerCommitmentSignerCoords>,
    mctx: UnlockedManifestContext,
    backend: Arc<dyn StorageBackend>,
}

impl PreparedWorkspaceMutationSession {
    #[allow(clippy::too_many_lines)]
    async fn prepare(
        state: &DesktopAppState,
        workspace_id: &str,
        device_id: Option<&str>,
        expected_session_id: Option<Uuid>,
    ) -> Result<Self, DesktopError> {
        let op_registry = PurgeRegistry::new();
        let purge_guard = ScopedPurgeGuard::new(op_registry.clone());

        let core_ws_id = WorkspaceId::new(workspace_id)?;
        let storage_ws_id = core_ws_id.to_storage_id()?;
        let crypto_ws_id = core_ws_id.to_crypto_id()?;

        let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
        let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
            state.clone_non_expired_authenticated_session(expected_session_id, &op_registry)?;
        let user_id = session_handle.with_lock(|sess| UserId::new(&sess.user_id))?;

        let continuity = ContinuityGuard {
            active_session_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
            initial_display_guard,
        };

        // Fail closed on missing/expired TOTP step-up BEFORE touching vault or network.
        continuity.verify(state)?;

        // RAM-only unlocked vault (NEVER accepts inline passphrases).
        let (resolved_device_id, resolved_keypair) = state.resolve_and_unlock_device_keypair(
            &session_handle,
            active_session_id,
            device_id,
            None,
            &op_registry,
        )?;

        continuity.verify(state)?;
        if resolved_keypair.handle().is_purged() {
            session_handle.purge_now();
            return Err(DesktopError::SessionLocked(
                "desktop session locked while preparing workspace mutation".to_owned(),
            ));
        }

        continuity.verify(state)?;
        let backend_res = state.resolve_mounted_storage_backend(&core_ws_id).await;
        // Check continuity AFTER `.await` INCLUDING on error paths.
        if let Err(err) = continuity.verify(state) {
            resolved_keypair.release_if_ephemeral();
            session_handle.purge_now();
            return Err(err);
        }
        let backend = match backend_res {
            Ok(b) => b,
            Err(err) => {
                resolved_keypair.release_if_ephemeral();
                session_handle.purge_now();
                return Err(err);
            }
        };

        let dpop_api = state.api_client_for_keypair(&resolved_device_id, resolved_keypair.handle());

        // Verify server-signed Ed25519 Editable capability + §3.2.3 Path A ActiveWrite gate
        // with `Some(backend.as_ref())` so manifest decrypt runs BEFORE Phase 3 pin persistence.
        let mctx_res = unlock_manifest_with_mode(
            state,
            &op_registry,
            &session_handle,
            &core_ws_id,
            &storage_ws_id,
            &resolved_device_id,
            resolved_keypair.handle(),
            Some(backend.as_ref()),
            Some(CapabilityAccessMode::Editable),
            EpochVerificationMode::ActiveWrite { require_pq: false },
            || continuity.verify(state),
        )
        .await;
        // Check continuity AFTER `.await` INCLUDING on error paths.
        if let Err(err) = continuity.verify(state) {
            resolved_keypair.release_if_ephemeral();
            session_handle.purge_now();
            return Err(err);
        }
        let Some(mctx) = (match mctx_res {
            Ok(opt) => opt,
            Err(err) => {
                resolved_keypair.release_if_ephemeral();
                session_handle.purge_now();
                return Err(err);
            }
        }) else {
            resolved_keypair.release_if_ephemeral();
            session_handle.purge_now();
            return Err(DesktopError::Config(
                "workspace manifest not initialized on server".to_owned(),
            ));
        };

        let signer_coords = if mctx.signed_mode {
            match resolve_caller_commitment_signer_coords_desktop(
                state,
                &dpop_api,
                &session_handle,
                &core_ws_id,
                &resolved_device_id,
                resolved_keypair.handle(),
                mctx.verified_authority.as_ref(),
                false,
                state.now(),
                || continuity.verify(state),
            )
            .await
            {
                Ok((_, coords)) => coords,
                Err(err) => {
                    resolved_keypair.release_if_ephemeral();
                    mctx.purge_now();
                    session_handle.purge_now();
                    return Err(err);
                }
            }
        } else {
            None
        };

        Ok(Self {
            op_registry,
            purge_guard,
            user_id,
            device_id: resolved_device_id,
            core_ws_id,
            storage_ws_id,
            crypto_ws_id,
            continuity,
            session_handle,
            dpop_api,
            resolved_keypair,
            signer_coords,
            mctx,
            backend,
        })
    }

    /// Runs a continuity-guarded crash-safe fresh-blob CAS loop (`WriteCondition::IfNotExists` +
    /// `POST /v1/workspaces/{ws}/resources/res_workspace_manifest/commitment`) up to
    /// [`MAX_MANIFEST_UPDATE_RETRIES`] attempts, verifying fetched & opened manifest commitments
    /// on every attempt and re-verifying session/display-protection/step-up continuity BEFORE
    /// and AFTER every `.await`.
    #[allow(clippy::too_many_lines)]
    async fn update_manifest_with_retry_guarded<T, F>(
        &mut self,
        state: &DesktopAppState,
        mut mutate: F,
    ) -> Result<(u64, T), DesktopError>
    where
        F: FnMut(&mut WorkspaceManifest) -> Result<T, DesktopError>,
    {
        let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
        let mut last_conflict_err: Option<DesktopError> = None;

        for attempt in 0..MAX_MANIFEST_UPDATE_RETRIES {
            if attempt > 0 {
                self.continuity.verify(state)?;
                let refreshed_opt = unlock_manifest_with_mode(
                    state,
                    &self.op_registry,
                    &self.session_handle,
                    &self.core_ws_id,
                    &self.storage_ws_id,
                    &self.device_id,
                    self.resolved_keypair.handle(),
                    Some(self.backend.as_ref()),
                    Some(CapabilityAccessMode::Editable),
                    EpochVerificationMode::ActiveWrite { require_pq: false },
                    || self.continuity.verify(state),
                )
                .await?;
                self.continuity.verify(state)?;
                let prev_wk_version = self.mctx.wk_version;
                let Some(refreshed_mctx) = refreshed_opt else {
                    return Err(DesktopError::Config(
                        "workspace manifest not initialized on server".to_owned(),
                    ));
                };
                if refreshed_mctx.wk_version < prev_wk_version {
                    return Err(DesktopError::security_verification(
                        ERR_MANIFEST_ROLLBACK_DETECTED,
                        format!(
                            "workspace manifest key_version regressed on CAS retry ({} < {prev_wk_version})",
                            refreshed_mctx.wk_version
                        ),
                    ));
                }
                self.mctx = refreshed_mctx;
                if self.mctx.signed_mode {
                    let (_, refreshed_coords) = resolve_caller_commitment_signer_coords_desktop(
                        state,
                        &self.dpop_api,
                        &self.session_handle,
                        &self.core_ws_id,
                        &self.device_id,
                        self.resolved_keypair.handle(),
                        self.mctx.verified_authority.as_ref(),
                        false,
                        state.now(),
                        || self.continuity.verify(state),
                    )
                    .await?;
                    self.signer_coords = refreshed_coords;
                } else {
                    self.signer_coords = None;
                }
            }

            let old_manifest_addr = self.mctx.manifest_addr.clone();
            self.continuity.verify(state)?;
            let blob_res = self.backend.get_blob(&old_manifest_addr).await;
            self.continuity.verify(state)?;
            let blob_obj = blob_res?;

            let bytes_res = blob_obj.into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES).await;
            self.continuity.verify(state)?;
            let (manifest_bytes, manifest_meta) = bytes_res?;

            let (fetched_outcome, local_manifest_pin) = verify_fetched_blob_commitment_desktop(
                state,
                &self.dpop_api,
                &self.session_handle,
                &self.core_ws_id,
                &manifest_res_id,
                &manifest_bytes,
                old_manifest_addr.blob_id.as_str(),
                manifest_meta.id.as_str(),
                &self.mctx.manifest_retrieved,
                self.mctx.verified_authority.as_ref(),
                self.mctx.verified_head_commitment.as_ref(),
                false,
                || self.continuity.verify(state),
            )
            .await?;

            if self.resolved_keypair.handle().is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked before decrypting workspace manifest".to_owned(),
                ));
            }

            let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
            let now = state.now();
            let (new_rev, updated_wire, output, opened_pin) = self.mctx.with_ephemeral_wkek_key(
                self.resolved_keypair.handle(),
                &self.op_registry,
                state.keystore_memory_lock_policy(),
                |key| {
                    let manifest =
                        encrypted.open(&self.crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)?;
                    let manifest_handle = self.op_registry.register_secret(manifest);
                    let seal_res = manifest_handle.with_lock(|m| {
                        let opened_pin = verify_opened_manifest_commitment_sync(
                            &self.core_ws_id,
                            m.revision,
                            fetched_outcome.expected_server_revision,
                            &fetched_outcome.blob_sha256_hex,
                            fetched_outcome.commitment_authority_seq,
                            Some(self.mctx.wk_version),
                            local_manifest_pin.as_ref(),
                        )
                        .map_err(DesktopError::from)?;
                        let output = mutate(m)?;
                        let effective_ts = now.max(m.created_at);
                        m.bump_revision(effective_ts)?;
                        let rev = m.revision;
                        let enc = EncryptedWorkspaceManifest::seal(
                            &self.crypto_ws_id,
                            m,
                            self.mctx.manifest_cipher,
                            key,
                            WORKSPACE_MANIFEST_AAD_CONTEXT,
                        )?;
                        let wire = enc.to_bytes()?;
                        Ok::<(u64, Vec<u8>, T, ResourceCommitmentPinV2), DesktopError>((
                            rev, wire, output, opened_pin,
                        ))
                    });
                    manifest_handle.purge_now();
                    seal_res
                },
            )?;

            // Persist opened manifest pin BEFORE staging/committing (ZERO WKEK/manifest in RAM).
            self.continuity.verify(state)?;
            let persist_opened_res = persist_resource_commitment_pin_blocking(
                state.session_store(),
                &self.core_ws_id,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                opened_pin,
                Some(old_manifest_addr.blob_id.as_str().to_owned()),
                now,
            )
            .await;
            self.continuity.verify(state)?;
            persist_opened_res?;

            let new_blob_name = OpaqueBlobName::random();
            let new_blob_id = BlobId::new(new_blob_name.as_str())?;
            let new_manifest_addr = BlobAddress::new(self.storage_ws_id.clone(), new_blob_id);
            let new_sha256 = sha256_bytes(&updated_wire);

            let (commit_req, signed_commitment) = build_manifest_commit_request_sync(
                &self.mctx.manifest_retrieved,
                self.mctx.signed_mode,
                &self.core_ws_id,
                &manifest_res_id,
                self.mctx.wk_version,
                new_rev,
                new_blob_name.as_str(),
                new_sha256,
                self.user_id.as_str(),
                &self.device_id,
                self.resolved_keypair.handle(),
                self.signer_coords,
            )?;

            self.continuity.verify(state)?;
            let put_res = self
                .backend
                .put_blob_atomic(
                    &new_manifest_addr,
                    BlobStream::from_bytes(updated_wire),
                    WriteCondition::IfNotExists,
                )
                .await;
            let staged_meta = match put_res {
                Ok(meta) => {
                    if let Err(err) = self.continuity.verify(state) {
                        rollback_uncommitted_blob(
                            self.backend.as_ref(),
                            &new_manifest_addr,
                            &meta.version,
                            None,
                        )
                        .await;
                        return Err(err);
                    }
                    meta
                }
                Err(err) => {
                    self.continuity.verify(state)?;
                    if err.is_conflict() && attempt + 1 < MAX_MANIFEST_UPDATE_RETRIES {
                        last_conflict_err = Some(DesktopError::Storage(err));
                        continue;
                    }
                    return Err(DesktopError::Storage(err));
                }
            };

            let commit_outcome = {
                let mut session_snapshot = match self.session_handle.with_lock(|s| {
                    if s.is_purged() || s.access_token.is_empty() {
                        return Err(DesktopError::SessionLocked(
                            "desktop session locked before committing manifest".to_owned(),
                        ));
                    }
                    Ok(s.clone())
                }) {
                    Ok(snap) => snap,
                    Err(err) => {
                        rollback_uncommitted_blob(
                            self.backend.as_ref(),
                            &new_manifest_addr,
                            &staged_meta.version,
                            None,
                        )
                        .await;
                        return Err(err);
                    }
                };
                let res = self
                    .dpop_api
                    .commit_resource_blob(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &self.core_ws_id,
                        &manifest_res_id,
                        &commit_req,
                    )
                    .await;
                session_snapshot.purge();
                res
            };

            match commit_outcome {
                Ok(committed) => {
                    let verified_pin = verify_commit_resource_blob_response(
                        &self.core_ws_id,
                        &manifest_res_id,
                        &committed,
                        new_blob_name.as_str(),
                        self.mctx.wk_version,
                        new_rev,
                        &new_sha256,
                        signed_commitment.as_ref(),
                    )
                    .map_err(DesktopError::from)?;
                    let superseded_addr =
                        std::mem::replace(&mut self.mctx.manifest_addr, new_manifest_addr);
                    apply_committed_manifest_to_retrieved(
                        &mut self.mctx.manifest_retrieved,
                        &committed,
                    );
                    let persist_res = persist_resource_commitment_pin_blocking(
                        state.session_store(),
                        &self.core_ws_id,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        verified_pin,
                        Some(new_blob_name.as_str().to_owned()),
                        now,
                    )
                    .await;
                    if let Err(del_err) = self
                        .backend
                        .delete_blob(&superseded_addr, Some(&manifest_meta.version))
                        .await
                        && !matches!(del_err, StorageError::NotFound { .. })
                    {
                        tracing::warn!(
                            workspace_id = %self.core_ws_id,
                            old_manifest_blob_id = %superseded_addr.blob_id,
                            error = %del_err,
                            "superseded old manifest blob deletion failed after workspace mutation CAS commit"
                        );
                    }
                    persist_res?;
                    self.continuity.verify_session_and_display(state)?;
                    return Ok((new_rev, output));
                }
                Err(cli_err) => {
                    if cli_err.is_definitive_server_rejection() {
                        let _ = self
                            .backend
                            .delete_blob(&new_manifest_addr, Some(&staged_meta.version))
                            .await;
                    } else {
                        tracing::warn!(
                            workspace_id = %self.core_ws_id,
                            staged_manifest_blob_id = %new_manifest_addr.blob_id,
                            "preserving staged manifest blob after ambiguous workspace mutation CAS outcome"
                        );
                    }
                    self.continuity.verify(state)?;
                    if matches!(
                        &cli_err,
                        CliError::Server { status: 409, code, .. }
                            if code == ERR_COMMITMENT_CONFLICT
                    ) && attempt + 1 < MAX_MANIFEST_UPDATE_RETRIES
                    {
                        last_conflict_err = Some(map_dpop_missing_to_vault_locked(cli_err));
                        continue;
                    }
                    return Err(map_dpop_missing_to_vault_locked(cli_err));
                }
            }
        }

        Err(last_conflict_err.unwrap_or_else(|| {
            DesktopError::Conflict(
                "exceeded optimistic-concurrency retries while updating workspace manifest"
                    .to_owned(),
            )
        }))
    }

    /// Explicitly scrubs all secret handles registered in `op_registry` and drops this
    /// session, returning only non-secret handles needed for post-commit blind-storage
    /// and local encrypted draft cleanup.
    fn scrub_and_release_for_post_commit(self) -> PostCommitWorkspaceContext {
        let user_id = self.user_id;
        let core_ws_id = self.core_ws_id;
        let workspace_id = core_ws_id.as_str().to_owned();
        let storage_ws_id = self.storage_ws_id.clone();
        let manifest_blob_id = self.mctx.manifest_addr.blob_id.as_str().to_owned();
        let backend = Arc::clone(&self.backend);
        let continuity = self.continuity;

        self.session_handle.purge_now();
        self.resolved_keypair.release_if_ephemeral();
        self.mctx.purge_now();
        let _ = self.op_registry.on_file_close();
        drop(self.mctx);
        drop(self.resolved_keypair);
        drop(self.session_handle);
        drop(self.purge_guard);
        drop(self.op_registry);

        PostCommitWorkspaceContext {
            user_id,
            core_ws_id,
            workspace_id,
            storage_ws_id,
            manifest_blob_id,
            backend,
            continuity,
        }
    }
}

// ---------------------------------------------------------------------------
// 4 Typed, Non-Secret `snake_case` Tauri IPC Commands + Testable `*_inner`
// ---------------------------------------------------------------------------

/// Tauri v2 IPC command: creates a single folder or nested relative folder hierarchy
/// inside the encrypted `WorkspaceManifest` with ZERO dummy `Readme.md` files.
#[tauri::command]
pub async fn create_workspace_folder(
    state: State<'_, Arc<DesktopAppState>>,
    request: CreateWorkspaceFolderRequest,
) -> Result<CreatedWorkspaceFolderDto, DesktopError> {
    create_workspace_folder_inner(state.inner(), request).await
}

/// Deterministic Rust-only entrypoint for `create_workspace_folder`.
pub async fn create_workspace_folder_inner(
    state: &DesktopAppState,
    request: CreateWorkspaceFolderRequest,
) -> Result<CreatedWorkspaceFolderDto, DesktopError> {
    let canonical_target =
        compose_new_folder_path(&request.parent_folder_path, &request.folder_name)?;

    let mut prepared = PreparedWorkspaceMutationSession::prepare(
        state,
        &request.workspace_id,
        request.device_id.as_deref(),
        request.expected_session_id,
    )
    .await?;

    let (manifest_revision, add_result) = prepared
        .update_manifest_with_retry_guarded(state, |manifest| {
            manifest
                .add_folder(&canonical_target)
                .map_err(|err| map_manifest_mutation_error(&err))
        })
        .await?;

    let post = prepared.scrub_and_release_for_post_commit();

    tracing::info!(
        workspace_id = %post.workspace_id,
        created_folder_count = add_result.created_folders.len(),
        manifest_revision,
        "created encrypted workspace folder(s)"
    );

    Ok(CreatedWorkspaceFolderDto {
        workspace_id: post.workspace_id,
        folder_path: add_result.folder_path.clone(),
        created_folders: add_result.created_folders.clone(),
        manifest_revision,
    })
}

/// Tauri v2 IPC command: atomically renames a file or folder (and its entire descendant
/// subtree) inside the encrypted `WorkspaceManifest`, migrating `res:` custom attributes
/// and syncing open document sessions.
#[tauri::command]
pub async fn rename_workspace_item(
    state: State<'_, Arc<DesktopAppState>>,
    request: RenameWorkspaceItemRequest,
) -> Result<RenamedWorkspaceItemDto, DesktopError> {
    rename_workspace_item_inner(state.inner(), request).await
}

/// Deterministic Rust-only entrypoint for `rename_workspace_item`.
pub async fn rename_workspace_item_inner(
    state: &DesktopAppState,
    request: RenameWorkspaceItemRequest,
) -> Result<RenamedWorkspaceItemDto, DesktopError> {
    let canonical_current = validate_existing_item_path(&request.current_path)?;
    let validated_new_name = validate_rename_leaf_name(request.item_kind, &request.new_name)?;
    let manifest_kind = ManifestItemKind::from(request.item_kind);

    let mut prepared = PreparedWorkspaceMutationSession::prepare(
        state,
        &request.workspace_id,
        request.device_id.as_deref(),
        request.expected_session_id,
    )
    .await?;

    let (manifest_revision, rename_result) = prepared
        .update_manifest_with_retry_guarded(state, |manifest| {
            manifest
                .rename_item(manifest_kind, &canonical_current, &validated_new_name)
                .map_err(|err| map_manifest_mutation_error(&err))
        })
        .await?;

    let synced_open_docs = state.sync_open_document_paths_for_session(
        prepared.continuity.active_session_id,
        prepared.core_ws_id.as_str(),
        &rename_result.renamed_files,
    )?;

    let post = prepared.scrub_and_release_for_post_commit();

    let updated_file_count = rename_result.renamed_files.len();
    let updated_folder_count = rename_result.renamed_folders.len();

    tracing::info!(
        workspace_id = %post.workspace_id,
        item_kind = ?request.item_kind,
        updated_file_count,
        updated_folder_count,
        synced_open_docs,
        manifest_revision,
        "renamed workspace item in encrypted manifest"
    );

    Ok(RenamedWorkspaceItemDto {
        workspace_id: post.workspace_id,
        item_kind: request.item_kind,
        old_path: rename_result.old_path.clone(),
        new_path: rename_result.new_path.clone(),
        updated_file_count,
        updated_folder_count,
        manifest_revision,
    })
}

/// Tauri v2 IPC command: atomically moves a file or folder subtree under
/// `destination_folder_path` inside the encrypted `WorkspaceManifest`, migrating `res:`
/// custom attributes and syncing open document sessions.
#[tauri::command]
pub async fn move_workspace_item(
    state: State<'_, Arc<DesktopAppState>>,
    request: MoveWorkspaceItemRequest,
) -> Result<MovedWorkspaceItemDto, DesktopError> {
    move_workspace_item_inner(state.inner(), request).await
}

/// Deterministic Rust-only entrypoint for `move_workspace_item`.
pub async fn move_workspace_item_inner(
    state: &DesktopAppState,
    request: MoveWorkspaceItemRequest,
) -> Result<MovedWorkspaceItemDto, DesktopError> {
    let canonical_source = validate_existing_item_path(&request.source_path)?;
    let canonical_destination = validate_move_destination_path(&request.destination_folder_path)?;
    let manifest_kind = ManifestItemKind::from(request.item_kind);

    let mut prepared = PreparedWorkspaceMutationSession::prepare(
        state,
        &request.workspace_id,
        request.device_id.as_deref(),
        request.expected_session_id,
    )
    .await?;

    let (manifest_revision, move_result) = prepared
        .update_manifest_with_retry_guarded(state, |manifest| {
            manifest
                .move_item(manifest_kind, &canonical_source, &canonical_destination)
                .map_err(|err| map_manifest_mutation_error(&err))
        })
        .await?;

    let synced_open_docs = state.sync_open_document_paths_for_session(
        prepared.continuity.active_session_id,
        prepared.core_ws_id.as_str(),
        &move_result.moved_files,
    )?;

    let post = prepared.scrub_and_release_for_post_commit();

    let moved_file_count = move_result.moved_files.len();
    let moved_folder_count = move_result.moved_folders.len();

    tracing::info!(
        workspace_id = %post.workspace_id,
        item_kind = ?request.item_kind,
        moved_file_count,
        moved_folder_count,
        synced_open_docs,
        manifest_revision,
        "moved workspace item in encrypted manifest"
    );

    Ok(MovedWorkspaceItemDto {
        workspace_id: post.workspace_id,
        item_kind: request.item_kind,
        source_path: move_result.source_path.clone(),
        destination_path: move_result.destination_path.clone(),
        moved_file_count,
        moved_folder_count,
        manifest_revision,
    })
}

/// Tauri v2 IPC command: atomically deletes a file or folder (failing closed with
/// structured `folder_not_empty` + child counts unless `recursive: true`) from the
/// encrypted `WorkspaceManifest`, purges any affected open Rust document sessions,
/// scrubs all secrets from RAM, and then performs best-effort post-commit cleanup
/// of unreferenced blobs on blind storage and matching local `.vdraft` files.
#[tauri::command]
pub async fn delete_workspace_item(
    state: State<'_, Arc<DesktopAppState>>,
    request: DeleteWorkspaceItemRequest,
) -> Result<DeletedWorkspaceItemDto, DesktopError> {
    delete_workspace_item_inner(state.inner(), request).await
}

fn cleanup_deleted_local_drafts_best_effort(
    state: &DesktopAppState,
    user_id: &UserId,
    core_ws_id: &WorkspaceId,
    deleted_resource_ids: &BTreeSet<String>,
) -> usize {
    let mut deleted_draft_count = 0usize;
    for raw_res_id in deleted_resource_ids {
        if let Ok(res_id) = ResourceId::new(raw_res_id) {
            deleted_draft_count = deleted_draft_count.saturating_add(
                state.delete_local_drafts_for_resource_all_devices_best_effort(
                    user_id, core_ws_id, &res_id,
                ),
            );
        }
    }
    deleted_draft_count
}

/// Deterministic Rust-only entrypoint for `delete_workspace_item`.
#[allow(clippy::too_many_lines)]
pub async fn delete_workspace_item_inner(
    state: &DesktopAppState,
    request: DeleteWorkspaceItemRequest,
) -> Result<DeletedWorkspaceItemDto, DesktopError> {
    let canonical_target = validate_existing_item_path(&request.target_path)?;
    let manifest_kind = ManifestItemKind::from(request.item_kind);

    let mut prepared = PreparedWorkspaceMutationSession::prepare(
        state,
        &request.workspace_id,
        request.device_id.as_deref(),
        request.expected_session_id,
    )
    .await?;

    let target_attr_key = zeroize::Zeroizing::new(manifest_resource_attr_key(&canonical_target));
    let target_descendant_prefix =
        zeroize::Zeroizing::new(format!("{}/", target_attr_key.as_str()));

    let (manifest_revision, (delete_result, mut deleted_resource_ids)) = prepared
        .update_manifest_with_retry_guarded(state, |manifest| {
            // Snapshot ONLY target / descendant `res:<path>` custom attributes in Zeroizing
            // containers BEFORE `delete_item` strips them so unrelated secret paths are never
            // cloned and temporary keys are deterministically scrubbed on drop.
            let pre_delete_res_attrs: Vec<(zeroize::Zeroizing<String>, String)> = manifest
                .custom_attributes
                .iter()
                .filter(|(k, _)| {
                    k.as_str() == target_attr_key.as_str()
                        || (request.recursive
                            && k.as_str().starts_with(target_descendant_prefix.as_str()))
                })
                .map(|(k, v)| (zeroize::Zeroizing::new(k.clone()), v.clone()))
                .collect();

            let result = manifest
                .delete_item(manifest_kind, &canonical_target, request.recursive)
                .map_err(|err| map_manifest_mutation_error(&err))?;

            let mut res_ids = BTreeSet::new();
            for (deleted_path, _) in &result.deleted_files {
                let attr_key = zeroize::Zeroizing::new(manifest_resource_attr_key(deleted_path));
                if let Some((_, res_id)) = pre_delete_res_attrs
                    .iter()
                    .find(|(k, _)| k.as_str() == attr_key.as_str())
                {
                    res_ids.insert(res_id.clone());
                }
            }
            drop(pre_delete_res_attrs);
            Ok((result, res_ids))
        })
        .await?;

    // Immediately scrub ALL cryptographic & session secrets from RAM BEFORE closing open
    // document sessions and performing best-effort blind-storage & local draft cleanup.
    let post = prepared.scrub_and_release_for_post_commit();

    // [H-1] Immediately close and purge all open Rust document sessions (plus EditorRuntime,
    // EditorIo, LokBridge, Viewer, and Watermark hooks) matching deleted virtual paths OR
    // deleted opaque blob IDs before post-commit storage cleanup so no plaintext remains in
    // RAM and no stale tab save can resurrect the deleted file.
    let deleted_file_pairs: Vec<(String, String)> = delete_result
        .deleted_files
        .iter()
        .map(|(path, blob)| (path.clone(), blob.as_str().to_owned()))
        .collect();
    let (closed_open_docs, closed_doc_resources) = state
        .close_document_sessions_for_paths_returning_resources(
            &post.workspace_id,
            &deleted_file_pairs,
        );
    deleted_resource_ids.extend(closed_doc_resources);

    // Best-effort post-commit cleanup of local encrypted `.vdraft` files for every deleted
    // file (single file or all descendants of a recursively deleted folder) across enrolled
    // devices for the user. Never fails an already-committed workspace deletion.
    let deleted_draft_count = cleanup_deleted_local_drafts_best_effort(
        state,
        &post.user_id,
        &post.core_ws_id,
        &deleted_resource_ids,
    );

    let mut deleted_paths_set = BTreeSet::new();
    for (file_path, _) in &delete_result.deleted_files {
        deleted_paths_set.insert(file_path.clone());
    }
    for folder_path in &delete_result.deleted_folders {
        deleted_paths_set.insert(folder_path.clone());
    }
    let deleted_paths: Vec<String> = deleted_paths_set.into_iter().collect();

    let mut deleted_blob_count = 0usize;
    for opaque_blob in &delete_result.unreferenced_blobs {
        // Defense-in-depth: the workspace manifest blob itself can NEVER be deleted.
        if opaque_blob.as_str() == post.manifest_blob_id {
            continue;
        }
        let Ok(blob_id) = BlobId::new(opaque_blob.as_str()) else {
            tracing::warn!(
                workspace_id = %post.workspace_id,
                blob_id = %opaque_blob.as_str(),
                "skipping malformed opaque blob id during post-delete cleanup"
            );
            continue;
        };
        let blob_addr = BlobAddress::new(post.storage_ws_id.clone(), blob_id);
        // [M-1] Verify session & display-protection continuity WITHOUT re-requiring fresh
        // TOTP step-up after the manifest commit has already succeeded.
        post.continuity.verify_session_and_display(state)?;
        let del_res = post.backend.delete_blob(&blob_addr, None).await;
        post.continuity.verify_session_and_display(state)?;
        match del_res {
            Ok(()) => {
                deleted_blob_count += 1;
            }
            Err(StorageError::NotFound { .. }) => {
                // Already absent on blind storage — treat gracefully without error.
            }
            Err(err) => {
                // Best-effort post-commit cleanup: log ONLY opaque identifiers and NEVER
                // fail the already-committed delete.
                tracing::warn!(
                    workspace_id = %post.workspace_id,
                    blob_id = %opaque_blob.as_str(),
                    error = %err,
                    "best-effort post-delete blob cleanup failed after manifest commit"
                );
            }
        }
    }

    // Final session/display-protection continuity check before returning decrypted `deleted_paths`.
    post.continuity.verify_session_and_display(state)?;

    let deleted_file_count = delete_result.deleted_files.len();
    let deleted_folder_count = delete_result.deleted_folders.len();

    tracing::info!(
        workspace_id = %post.workspace_id,
        item_kind = ?request.item_kind,
        deleted_file_count,
        deleted_folder_count,
        deleted_blob_count,
        deleted_draft_count,
        closed_open_docs,
        manifest_revision,
        "deleted workspace item from encrypted manifest"
    );

    Ok(DeletedWorkspaceItemDto {
        workspace_id: post.workspace_id,
        item_kind: request.item_kind,
        deleted_path: delete_result.deleted_path.clone(),
        deleted_file_count,
        deleted_folder_count,
        deleted_blob_count,
        deleted_paths,
        manifest_revision,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn request_dtos_reject_inline_passphrase_and_redact_debug() {
        let create_err = serde_json::from_str::<CreateWorkspaceFolderRequest>(
            r#"{"workspace_id":"ws_1","folder_name":"SecretFolder","passphrase":"leak"}"#,
        )
        .unwrap_err();
        assert!(create_err.to_string().contains("unknown field"));

        let rename_err = serde_json::from_str::<RenameWorkspaceItemRequest>(
            r#"{"workspace_id":"ws_1","item_kind":"folder","current_path":"/A","new_name":"B","passphrase":"leak"}"#,
        )
        .unwrap_err();
        assert!(rename_err.to_string().contains("unknown field"));

        let move_err = serde_json::from_str::<MoveWorkspaceItemRequest>(
            r#"{"workspace_id":"ws_1","item_kind":"file","source_path":"/A.txt","destination_folder_path":"/B","passphrase":"leak"}"#,
        )
        .unwrap_err();
        assert!(move_err.to_string().contains("unknown field"));

        let delete_err = serde_json::from_str::<DeleteWorkspaceItemRequest>(
            r#"{"workspace_id":"ws_1","item_kind":"folder","target_path":"/A","passphrase":"leak"}"#,
        )
        .unwrap_err();
        assert!(delete_err.to_string().contains("unknown field"));

        let create_req: CreateWorkspaceFolderRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_1","parent_folder_path":"/TopSecretParent","folder_name":"TopSecretLeaf"}"#,
        )
        .unwrap();
        let create_dbg = format!("{create_req:?}");
        assert!(!create_dbg.contains("TopSecretParent"));
        assert!(!create_dbg.contains("TopSecretLeaf"));
        assert!(create_dbg.contains("[REDACTED]"));

        let rename_req: RenameWorkspaceItemRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_1","item_kind":"file","current_path":"/Confidential/Plan.docx","new_name":"RenamedPlan.docx"}"#,
        )
        .unwrap();
        let rename_dbg = format!("{rename_req:?}");
        assert!(!rename_dbg.contains("Confidential"));
        assert!(!rename_dbg.contains("RenamedPlan"));
        assert!(rename_dbg.contains("[REDACTED]"));

        let move_req: MoveWorkspaceItemRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_1","item_kind":"folder","source_path":"/MnaDeal","destination_folder_path":"/BoardArchive"}"#,
        )
        .unwrap();
        let move_dbg = format!("{move_req:?}");
        assert!(!move_dbg.contains("MnaDeal"));
        assert!(!move_dbg.contains("BoardArchive"));
        assert!(move_dbg.contains("[REDACTED]"));

        let delete_req: DeleteWorkspaceItemRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_1","item_kind":"folder","target_path":"/Payroll2026","recursive":true}"#,
        )
        .unwrap();
        let delete_dbg = format!("{delete_req:?}");
        assert!(!delete_dbg.contains("Payroll2026"));
        assert!(delete_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn compose_new_folder_path_validates_single_nested_and_rejects_adversarial_inputs() {
        assert_eq!(compose_new_folder_path("/", "Reports").unwrap(), "/Reports");
        assert_eq!(
            compose_new_folder_path("/", "Finance/2026/Q4").unwrap(),
            "/Finance/2026/Q4"
        );
        assert_eq!(
            compose_new_folder_path("/Finance", "2026/Q4").unwrap(),
            "/Finance/2026/Q4"
        );

        let bad_names = [
            "",
            "   ",
            "/Leading",
            "Trailing/",
            "A//B",
            "A\\B",
            ".",
            "..",
            "A/../B",
            ".hidden",
            "CON",
            "NUL.txt",
            "LPT9.tar.gz",
            "res_workspace_manifest",
            "__workspace_manifest__",
            "Bad:Colon",
            "Bad\u{202E}Bidi",
            "Bad\0Nul",
            "Bad\nNewline",
            "Safe/%2e%2e/Escape",
            "Reports.",
            "SpaceDot .",
            "Finance/Reports.",
            "Reports%2e",
            "Reports ",
            " Reports",
            "Reports%20",
            &"a".repeat(201),
        ];
        for bad in bad_names {
            let err = compose_new_folder_path("/", bad).unwrap_err();
            assert!(
                matches!(err, DesktopError::InvalidInput(_)),
                "expected folder_name `{bad}` to be rejected with InvalidInput, got: {err:?}"
            );
            assert!(
                !err.to_string().contains("Reports") && !err.to_string().contains("SpaceDot"),
                "error message must never echo decrypted folder names: {err}"
            );
        }

        // Folder & file rename leaf validation must also reject trailing dots and outer whitespace.
        for bad_leaf in [
            "Alpha2.",
            "SpaceDot .",
            "Reports ",
            " Reports",
            "Reports%2e",
        ] {
            let folder_err =
                validate_rename_leaf_name(WorkspaceItemKind::Folder, bad_leaf).unwrap_err();
            assert!(matches!(folder_err, DesktopError::InvalidInput(_)));
            assert!(
                !folder_err.to_string().contains("Alpha2")
                    && !folder_err.to_string().contains("SpaceDot")
                    && !folder_err.to_string().contains("Reports")
            );
            let file_err =
                validate_rename_leaf_name(WorkspaceItemKind::File, bad_leaf).unwrap_err();
            assert!(matches!(file_err, DesktopError::InvalidInput(_)));
        }

        // Depth 64 allowed, depth 65 rejected.
        let depth_64 = (0..64)
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        assert!(compose_new_folder_path("/", &depth_64).is_ok());
        assert!(compose_new_folder_path("/root", &depth_64).is_err());
    }

    #[test]
    fn folder_not_empty_error_serializes_structured_counts_without_path_leakage() {
        let err = DesktopError::FolderNotEmpty {
            child_file_count: 3,
            child_folder_count: 2,
            restricted_file_count: 1,
        };
        let json = serde_json::to_value(&err).unwrap();
        assert_eq!(json["code"], "folder_not_empty");
        assert_eq!(
            json["message"],
            "Folder is not empty; confirm deletion to remove all items inside."
        );
        assert_eq!(json["child_file_count"], 3);
        assert_eq!(json["child_folder_count"], 2);
        assert_eq!(json["child_count"], 5);
        assert_eq!(json["restricted_file_count"], 1);

        let other = DesktopError::Conflict("collision".to_owned());
        let other_json = serde_json::to_value(&other).unwrap();
        assert_eq!(other_json["code"], "storage_conflict");
        assert!(other_json.get("child_file_count").is_none());
        assert!(other_json.get("child_folder_count").is_none());
        assert!(other_json.get("child_count").is_none());
        assert!(other_json.get("restricted_file_count").is_none());
    }
}
