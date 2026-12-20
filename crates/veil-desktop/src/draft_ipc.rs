//! Typed, non-secret Tauri v2 IPC commands and host-side autosave / fail-closed
//! recovery engine for Veil Encrypted Drafts (Story `#189`; Epic `#187`).
//!
//! # Security & Zero-Knowledge Invariants
//! - **Zero plaintext over IPC for Basic & LOK**: Basic (`EditorRuntimeManager`) and
//!   Rich Office (`LokBridgeManager`) capture dirty plaintext strictly inside host/worker
//!   RAM into swap-pinned [`SecretBuffer`]s registered in per-operation [`PurgeRegistry`]
//!   instances with RAII [`ScopedPurgeGuard`] scrubbing.
//! - **Strict DTO hardening**: All request DTOs derive `Deserialize` only (never `Serialize`),
//!   enforce `#[serde(deny_unknown_fields)]` (rejecting inline passphrases and unknown fields),
//!   and implement manual redacted [`fmt::Debug`]. Zero decrypted filenames, virtual paths, or
//!   plaintext appear in `tracing::*` logs or [`DesktopError`] / `IpcErrorDto` messages.
//! - **No TOTP interruption during background autosave**: `save_document_draft` requires an
//!   authenticated non-expired session, `expected_session_id`, display-protection compliance,
//!   watermark compliance, an active `Editable` document session, and a RAM-unlocked local
//!   device vault (`HybridSigned` v3 / `Hybrid` v2 / `Classical` v1) — NEVER fresh TOTP step-up.
//! - **Fail-closed revocation & deletion gate on restore**: `restore_document_draft` verifies
//!   live server `CapabilityAccessMode::Editable` and workspace/document existence via `DPoP`
//!   STRICTLY BEFORE decrypting the `.vdraft` file. Confirmed revocation, downgrade to
//!   `ViewOnly`, or document deletion immediately wipes `.vdraft` from disk without decrypting
//!   and returns [`DesktopError::DraftAccessRevoked`]. Transient network errors, HTTP `403`
//!   TOTP step-up challenges, `401`, `429`, `5xx`, `VaultLocked`, `SessionLocked`, and
//!   display-protection denials fail closed WITHOUT wiping `.vdraft`.
//! - **Bounded pre-lock flush**: [`lock_session_with_bounded_draft_flush`] performs a strictly
//!   bounded best-effort flush of dirty sessions ONLY while vault keys are live and display
//!   protection is compliant, unconditionally followed by [`DesktopAppState::lock_session`]
//!   scrubbing 100% of RAM while preserving encrypted `.vdraft` files on disk.

use core::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};
use uuid::Uuid;
use veil_cli::envelope_codec::WORKSPACE_MANIFEST_RESOURCE_ID;
use veil_cli::{
    CapabilityAccessMode, CliError, EpochVerificationMode, SecretText, UnlockedDeviceKeypair,
    ephemeral_retrieve_verified,
};
use veil_core::{DeviceId, ResourceId, WorkspaceId, is_workspace_manifest_resource_id};
use veil_crypto::{
    CipherSuite, KeyWrapAlgorithm, MemoryLockPolicy, PurgeRegistry, Purgeable as _, SecretBuffer,
    SharedSecretHandle,
};
use veil_storage::StorageError;
use zeroize::Zeroizing;

use crate::draft_store::{
    DraftEditorKind, DraftMetadata, derive_opaque_draft_id, extract_owned_recipient_public_key,
};
use crate::editor_io::{EditorIoService, ScopedPurgeGuard, parse_optional_cipher_suite};
use crate::editor_runtime::{EditableDocumentFormat, EditorBufferDto, EditorRuntimeManager};
use crate::error::DesktopError;
use crate::ipc::{LockSessionResponseDto, OpenDocumentSessionDto, OpenDocumentSessionRequest};
use crate::lok_bridge::{
    LokBridgeManager, LokEventSink, LokOpenDocumentResponseDto, NoopLokEventSink, TauriLokEventSink,
};
use crate::markdown_wiki::sync_and_capture_wiki_draft;
use crate::state::DesktopAppState;
use crate::watermark::GetDocumentWatermarkSpecRequest;

/// Hard upper bound on best-effort pre-lock encrypted draft flushing prior to
/// [`DesktopAppState::lock_session`], guaranteeing idle-lock RAM scrubbing is never blocked.
pub const IDLE_LOCK_DRAFT_FLUSH_TIMEOUT: Duration = Duration::from_millis(1_500);

// ---------------------------------------------------------------------------
// Request DTOs (Deserialize-only, deny_unknown_fields, redacted Debug)
// ---------------------------------------------------------------------------

/// Request payload for `save_document_draft` (`#189`).
///
/// Contains ZERO inline passphrases. For Basic and Rich Office (LOK) sessions,
/// `markdown_content` MUST be `None` (host-side zero-IPC capture only).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveDocumentDraftRequest {
    /// Active Rust-side `Editable` document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session guard (`expected_session_id`).
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Optional editor kind hint (validated against the active editor session if supplied).
    #[serde(default)]
    pub editor_kind: Option<DraftEditorKind>,
    /// Optional unsynced Markdown Wiki content (strictly rejected on non-Markdown sessions).
    #[serde(default)]
    pub markdown_content: Option<SecretText>,
    /// When `true`, snapshots even if the editor session is not yet marked `dirty`
    /// (duplicate `plaintext_sha256` writes are still skipped when `.vdraft` exists on disk).
    #[serde(default)]
    pub force: bool,
}

impl fmt::Debug for SaveDocumentDraftRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveDocumentDraftRequest")
            .field("document_session_id", &self.document_session_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("editor_kind", &self.editor_kind)
            .field(
                "markdown_content",
                &self.markdown_content.as_ref().map(|_| "[REDACTED]"),
            )
            .field("force", &self.force)
            .finish()
    }
}

/// Request payload for `list_recoverable_drafts` (`#189`).
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListRecoverableDraftsRequest {
    /// Optional workspace filter.
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Optional resource filter.
    #[serde(default)]
    pub resource_id: Option<String>,
    /// Optional explicit enrolled device identifier.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional active desktop session guard (`expected_session_id`).
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for ListRecoverableDraftsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListRecoverableDraftsRequest")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .finish()
    }
}

/// Request payload for `restore_document_draft` (`#189`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreDocumentDraftRequest {
    /// Target workspace identifier owning the document.
    pub workspace_id: String,
    /// Target document resource identifier.
    pub resource_id: String,
    /// Optional already-open `Editable` document session identifier for in-place reload.
    /// When `None`, opens a fresh verified document session (post-crash recovery flow).
    #[serde(default)]
    pub document_session_id: Option<Uuid>,
    /// Optional explicit enrolled device identifier.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional active desktop session guard (`expected_session_id`).
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Optional editor target override (defaults to the draft's recorded `editor_kind`).
    #[serde(default)]
    pub target_editor: Option<DraftEditorKind>,
}

impl fmt::Debug for RestoreDocumentDraftRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreDocumentDraftRequest")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("document_session_id", &self.document_session_id)
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("target_editor", &self.target_editor)
            .finish()
    }
}

/// Request payload for `discard_document_draft` (`#189`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscardDocumentDraftRequest {
    /// Target workspace identifier.
    pub workspace_id: String,
    /// Target document resource identifier.
    pub resource_id: String,
    /// Optional explicit enrolled device identifier.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional active desktop session guard (`expected_session_id`).
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for DiscardDocumentDraftRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscardDocumentDraftRequest")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("device_id", &self.device_id)
            .field("expected_session_id", &self.expected_session_id)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Response DTOs (Zero Secrets / Redacted Debug for Decrypted Metadata)
// ---------------------------------------------------------------------------

/// Non-secret response returned by `save_document_draft`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveDocumentDraftResponseDto {
    /// Deterministic opaque draft identifier (`drf_<64-hex>`).
    pub draft_id: String,
    /// Workspace identifier.
    pub workspace_id: String,
    /// Document resource identifier.
    pub resource_id: String,
    /// Editor kind associated with this draft snapshot.
    pub editor_kind: DraftEditorKind,
    /// UTC timestamp of the persisted draft (or last persisted draft when skipped).
    pub updated_at: DateTime<Utc>,
    /// Ciphertext payload size in bytes (`0` if clean and no draft exists yet).
    pub ciphertext_bytes: u64,
    /// Key-wrapping KEM algorithm used (`X25519MlKem768` for PQ v2/v3, `X25519` for legacy v1).
    pub kem_algorithm: KeyWrapAlgorithm,
    /// `true` iff a fresh encrypted `.vdraft` snapshot was written to disk.
    pub saved: bool,
    /// `true` iff the disk write was skipped because the buffer was clean or unchanged.
    pub skipped_unchanged: bool,
}

/// Summary of a single locally stored encrypted draft returned by `list_recoverable_drafts`.
///
/// When the local device vault is locked (`metadata_locked == true`), ONLY opaque outer
/// header fields are populated (zero filenames or virtual paths). When unlocked, display
/// metadata is decrypted and all plaintext is immediately scrubbed from RAM.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverableDraftSummaryDto {
    /// Deterministic opaque draft identifier (`drf_<64-hex>`).
    pub draft_id: String,
    /// Workspace identifier.
    pub workspace_id: String,
    /// Document resource identifier.
    pub resource_id: String,
    /// Outer header last-updated UTC timestamp.
    pub updated_at: DateTime<Utc>,
    /// Outer header ciphertext size in bytes.
    pub ciphertext_bytes: u64,
    /// Outer header key-wrapping algorithm.
    pub kem_algorithm: KeyWrapAlgorithm,
    /// `true` when the vault was locked (or metadata could not be decrypted); UI should
    /// trigger JIT vault unlock before displaying filenames or restoring.
    pub metadata_locked: bool,
    /// Decrypted display filename (present ONLY when `metadata_locked == false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    /// Decrypted virtual workspace path (present ONLY when `metadata_locked == false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_path: Option<String>,
    /// Recorded editor kind (present ONLY when `metadata_locked == false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor_kind: Option<DraftEditorKind>,
    /// Live opaque blob ID at draft divergence (present ONLY when `metadata_locked == false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_blob_id: Option<String>,
    /// Live document version at draft divergence (present ONLY when `metadata_locked == false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_blob_version: Option<u64>,
    /// Live key version at draft divergence (present ONLY when `metadata_locked == false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_key_version: Option<u32>,
    /// Encrypted inner capture timestamp (present ONLY when `metadata_locked == false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_at: Option<DateTime<Utc>>,
    /// Decrypted plaintext byte count (present ONLY when `metadata_locked == false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext_bytes: Option<u64>,
}

impl fmt::Debug for RecoverableDraftSummaryDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoverableDraftSummaryDto")
            .field("draft_id", &self.draft_id)
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("updated_at", &self.updated_at)
            .field("ciphertext_bytes", &self.ciphertext_bytes)
            .field("kem_algorithm", &self.kem_algorithm)
            .field("metadata_locked", &self.metadata_locked)
            .field(
                "original_filename",
                &self.original_filename.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "virtual_path",
                &self.virtual_path.as_ref().map(|_| "[REDACTED]"),
            )
            .field("editor_kind", &self.editor_kind)
            .field("base_blob_id", &self.base_blob_id)
            .field("base_blob_version", &self.base_blob_version)
            .field("base_key_version", &self.base_key_version)
            .field("saved_at", &self.saved_at)
            .field("plaintext_bytes", &self.plaintext_bytes)
            .finish()
    }
}

/// Non-secret response returned by `list_recoverable_drafts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRecoverableDraftsResponseDto {
    /// Matching non-expired local encrypted drafts sorted newest-first.
    pub drafts: Vec<RecoverableDraftSummaryDto>,
    /// Number of expired drafts pruned for the active `(user_id, device_id)` before listing.
    pub pruned_expired_count: usize,
    /// `true` iff the local device vault was unlocked in RAM during listing.
    pub vault_unlocked: bool,
}

/// Non-secret response returned by `restore_document_draft`.
#[derive(Clone, Serialize, Deserialize)]
pub struct RestoreDocumentDraftResponseDto {
    /// Active Rust-side document session summary bound to the live server document.
    pub document: OpenDocumentSessionDto,
    /// Deterministic opaque draft identifier (`drf_<64-hex>`).
    pub draft_id: String,
    /// Target editor kind that loaded the recovered draft bytes.
    pub editor_kind: DraftEditorKind,
    /// Always `true` — restored drafts require explicit user Save to publish.
    pub dirty: bool,
    /// `true` iff the live document's `(opaque_blob_id, document_version, key_version)`
    /// changed since the draft was captured.
    pub live_version_changed: bool,
    /// Inner UTC timestamp when the recovered draft was captured.
    pub draft_saved_at: DateTime<Utc>,
    /// Draft's recorded base opaque blob ID.
    pub base_blob_id: Option<String>,
    /// Draft's recorded base document version.
    pub base_blob_version: u64,
    /// Draft's recorded base key version.
    pub base_key_version: u32,
    /// Current live opaque blob ID verified against the server.
    pub live_blob_id: String,
    /// Current live document version verified against the server.
    pub live_document_version: u64,
    /// Current live key version verified against the server.
    pub live_key_version: u32,
    /// Populated when restored into Basic or Markdown Wiki (`EditorRuntimeManager`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor_buffer: Option<EditorBufferDto>,
    /// Populated when restored into Rich Office (`LokBridgeManager`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lok_session: Option<LokOpenDocumentResponseDto>,
}

impl fmt::Debug for RestoreDocumentDraftResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RestoreDocumentDraftResponseDto")
            .field("document_session_id", &self.document.document_session_id)
            .field("workspace_id", &self.document.workspace_id)
            .field("resource_id", &self.document.resource_id)
            .field("original_filename", &"[REDACTED]")
            .field("virtual_path", &"[REDACTED]")
            .field("draft_id", &self.draft_id)
            .field("editor_kind", &self.editor_kind)
            .field("dirty", &self.dirty)
            .field("live_version_changed", &self.live_version_changed)
            .field("draft_saved_at", &self.draft_saved_at)
            .field("base_blob_id", &self.base_blob_id)
            .field("base_blob_version", &self.base_blob_version)
            .field("base_key_version", &self.base_key_version)
            .field("live_blob_id", &self.live_blob_id)
            .field("live_document_version", &self.live_document_version)
            .field("live_key_version", &self.live_key_version)
            .field("editor_buffer", &self.editor_buffer)
            .field(
                "lok_session",
                &self.lok_session.as_ref().map(|s| s.channel_id),
            )
            .finish()
    }
}

/// Non-secret response returned by `discard_document_draft`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscardDocumentDraftResponseDto {
    /// Deterministic opaque draft identifier (`drf_<64-hex>`).
    pub draft_id: String,
    /// Workspace identifier.
    pub workspace_id: String,
    /// Document resource identifier.
    pub resource_id: String,
    /// `true` iff a `.vdraft` file existed and was securely wiped from disk.
    pub deleted: bool,
}

// ---------------------------------------------------------------------------
// Internal Guards & Revocation Classification Helpers
// ---------------------------------------------------------------------------

/// RAII guard closing a freshly opened live document session if `restore_document_draft`
/// exits early before committing the restored editor state.
struct FreshDocSessionGuard<'a> {
    state: &'a DesktopAppState,
    doc_id: Uuid,
    armed: bool,
}

impl<'a> FreshDocSessionGuard<'a> {
    fn new(state: &'a DesktopAppState, doc_id: Uuid, armed: bool) -> Self {
        Self {
            state,
            doc_id,
            armed,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for FreshDocSessionGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.state.close_document_session(self.doc_id);
        }
    }
}

/// Classifies a live server/storage error encountered during `restore_document_draft` into
/// an authoritative permanent-wipe sub-reason (`"revoked"`, `"downgraded_view_only"`, or
/// `"deleted"`), or returns `None` when the error is transient, authentication/step-up,
/// vault-lock, session-lock, or display-protection related (preserving `.vdraft` intact!).
///
/// # Critical Security Rule
/// HTTP `403` responses with TOTP step-up/enrollment codes (`TOTP_ENROLLMENT_REQUIRED`,
/// `TOTP_STEP_UP_REQUIRED`, `TOTP_STEP_UP_INVALID`, `TOTP_STEP_UP_EXPIRED`) or
/// `DPOP_DEVICE_MISMATCH` / `DPOP_SESSION_DEVICE_MISMATCH` MUST NEVER wipe the user's draft!
#[must_use]
pub(crate) fn classify_restore_revocation_error(err: &DesktopError) -> Option<&'static str> {
    match err {
        DesktopError::CapabilityDenied(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("view_only")
                || lower.contains("view-only")
                || lower.contains("viewonly")
            {
                Some("downgraded_view_only")
            } else if lower.contains("no active wrapped key envelope")
                || lower.contains("workspace wrapped dek is not active")
            {
                Some("revoked")
            } else {
                // Non-revocation `CapabilityDenied` (claim expiry, clock skew `issued_at is in the future`,
                // Ed25519 signature/nonce/TOFU pin verification failure, concurrent `key_version` /
                // `wk_version` mismatch or `future wk_version`) MUST fail closed WITHOUT wiping `.vdraft`.
                None
            }
        }
        // NOTE (H-3): `StorageError::NotFound` is intentionally NOT blindly classified as
        // `"deleted"` here because a collaborator may have concurrently rotated/replaced the
        // blob. `restore_document_draft_inner` re-probes `veil-server` and the workspace manifest
        // to distinguish concurrent rotation (preserve `.vdraft`) from authoritative deletion.
        DesktopError::Server { status: 404, .. } => Some("deleted"),
        DesktopError::Server {
            status: 403, code, ..
        } => {
            let upper = code.trim().to_ascii_uppercase();
            #[allow(clippy::match_same_arms)]
            match upper.as_str() {
                // Non-revocation 403s: MUST preserve `.vdraft` on disk!
                "TOTP_ENROLLMENT_REQUIRED"
                | "TOTP_STEP_UP_REQUIRED"
                | "TOTP_STEP_UP_INVALID"
                | "TOTP_STEP_UP_EXPIRED"
                | "DPOP_DEVICE_MISMATCH"
                | "DPOP_SESSION_DEVICE_MISMATCH" => None,
                // Authoritative downgrade to ViewOnly:
                "VIEW_ONLY_CONSTRAINT" => Some("downgraded_view_only"),
                // Authoritative revocation / RBAC / ABAC / device / envelope policy denial:
                "FORBIDDEN"
                | "NO_ROLE_ASSIGNMENT"
                | "NO_ACTIVE_ROLE"
                | "ROLE_INSUFFICIENT"
                | "INSUFFICIENT_ROLE_PRIVILEGE"
                | "EXPLICIT_ABAC_DENY"
                | "ABAC_POLICY_NOT_SATISFIED"
                | "WORKSPACE_MEMBERSHIP_REQUIRED"
                | "DEVICE_REVOKED"
                | "DEVICE_KEY_REVOKED"
                | "DEVICE_ACCESS_DENIED"
                | "ENVELOPE_REVOKED_AT_VERSION"
                | "DPOP_DEVICE_REVOKED"
                | "ACCOUNT_INACTIVE"
                | "ACCOUNT_SUSPENDED"
                | "ACCOUNT_REVOKED"
                | "ACCOUNT_PERMANENTLY_REVOKED"
                | "ACCESS_DENIED"
                | "CAPABILITY_DENIED" => Some("revoked"),
                // Unknown 403 subcode: fail closed without destroying the user's draft.
                _ => None,
            }
        }
        // Transient, auth, lock, display-protection, or local errors: fail closed & preserve `.vdraft`.
        _ => None,
    }
}

/// Returns `true` ONLY when an error from `unlock_manifest_with_mode` authoritatively indicates
/// a share-only collaborator lacking workspace manifest access. All transient, auth, TOTP-step-up,
/// vault-lock, session-lock, display-protection, crypto, and storage errors return `false` and
/// MUST propagate fail-closed (preserving `.vdraft` without decrypting).
#[must_use]
pub(crate) fn is_manifest_access_unavailable_error(err: &DesktopError) -> bool {
    match err {
        DesktopError::Server {
            status: 403, code, ..
        } => matches!(
            code.trim().to_ascii_uppercase().as_str(),
            "NO_ROLE_ASSIGNMENT"
                | "NO_ACTIVE_ROLE"
                | "WORKSPACE_MEMBERSHIP_REQUIRED"
                | "FORBIDDEN"
                | "ROLE_INSUFFICIENT"
        ),
        DesktopError::CapabilityDenied(msg) => msg
            .to_ascii_lowercase()
            .contains("no active wrapped key envelope"),
        _ => false,
    }
}

/// Validates fail-closed that `editor_kind` is permitted for `format`.
pub(crate) fn validate_editor_kind_for_format(
    format: EditableDocumentFormat,
    editor_kind: DraftEditorKind,
) -> Result<(), DesktopError> {
    let compatible = match format {
        EditableDocumentFormat::Markdown => editor_kind == DraftEditorKind::MarkdownWiki,
        EditableDocumentFormat::Txt => editor_kind == DraftEditorKind::Basic,
        EditableDocumentFormat::Docx
        | EditableDocumentFormat::Xlsx
        | EditableDocumentFormat::Pptx => {
            matches!(
                editor_kind,
                DraftEditorKind::Basic | DraftEditorKind::RichOffice
            )
        }
    };
    if !compatible {
        return Err(DesktopError::InvalidInput(format!(
            "target_editor `{}` is incompatible with document format `.{}`",
            editor_kind.as_str(),
            format.extension()
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestDocumentPresence {
    Present,
    ConfirmedDeleted,
    Unavailable,
}

/// Checks whether `(resource_id, opaque_blob_id)` is still indexed in the workspace's
/// encrypted `WorkspaceManifest` when the caller holds workspace manifest access.
///
/// Degrades to [`ManifestDocumentPresence::Unavailable`] ONLY when no workspace manifest exists
/// (`Ok(None)` / `404`) or the caller is a share-only collaborator explicitly lacking workspace
/// manifest access ([`is_manifest_access_unavailable_error`]). All transient/auth/TOTP/lock/policy
/// errors propagate fail-closed WITHOUT wiping `.vdraft`.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn verify_document_present_in_manifest_if_accessible(
    state: &DesktopAppState,
    op_registry: &PurgeRegistry,
    active_session_id: Uuid,
    core_ws_id: &WorkspaceId,
    _crypto_ws_id: &veil_crypto::WorkspaceId,
    device_id: &DeviceId,
    vault_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    live_opaque_blob_id: &str,
    resource_id: &str,
) -> Result<ManifestDocumentPresence, DesktopError> {
    let (session_handle, _, _, _) =
        state.clone_non_expired_authenticated_session(Some(active_session_id), op_registry)?;
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let dpop_api = state.api_client_for_keypair(device_id, vault_handle);

    let retrieve_res = {
        let mut session_snapshot = session_handle.with_lock(|s| s.clone());
        let res = ephemeral_retrieve_verified(
            &dpop_api,
            state.session_store(),
            &session_snapshot,
            state.pinned_capability_key_fingerprint(),
            core_ws_id,
            &manifest_res_id,
            device_id,
            None,
            state.now(),
        )
        .await;
        session_snapshot.purge();
        res
    };

    let retrieved = match retrieve_res {
        Ok(resp) => resp,
        Err(CliError::Server { status: 404, .. }) => {
            session_handle.purge_now();
            // H-7: Close manifest-404 stripping attack — fail closed whenever local
            // WorkspaceStateStore already pins any signed authority or WKEK commitment.
            let (local_ws, _) =
                crate::verification_adapter::load_workspace_and_identity_pins_blocking(
                    state.session_store(),
                    core_ws_id,
                )
                .await?;
            if local_ws
                .as_ref()
                .is_some_and(|w| w.security_pin.has_any_signed_pin())
            {
                return Err(DesktopError::security_verification(
                    veil_cli::ERR_WKEK_COMMITMENT_INVALID,
                    format!(
                        "server returned HTTP 404 for workspace manifest `{core_ws_id}`, conflicting with locally pinned signed workspace state"
                    ),
                ));
            }
            return Ok(ManifestDocumentPresence::Unavailable);
        }
        Err(err) => {
            session_handle.purge_now();
            let derr = crate::state::map_dpop_missing_to_vault_locked(err);
            if is_manifest_access_unavailable_error(&derr) {
                return Ok(ManifestDocumentPresence::Unavailable);
            }
            return Err(derr);
        }
    };

    let backend = match state.resolve_mounted_storage_backend(core_ws_id).await {
        Ok(b) => b,
        Err(err) => {
            session_handle.purge_now();
            return Err(err);
        }
    };

    let presence_res = crate::verification_adapter::run_verified_epoch_extract(
        state,
        &dpop_api,
        &session_handle,
        core_ws_id,
        device_id,
        retrieved,
        vault_handle,
        op_registry,
        Some(backend.as_ref()),
        EpochVerificationMode::ReadOnlyUnwrap,
        true,
        || {
            if vault_handle.is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while verifying draft manifest presence".to_owned(),
                ));
            }
            Ok(())
        },
        |unlocked| {
            let Some(ref mh) = unlocked.manifest_handle else {
                return Ok(ManifestDocumentPresence::Unavailable);
            };
            let is_present = mh.with_lock(|m| {
                let blob_present = m
                    .entries
                    .values()
                    .any(|opaque_name| opaque_name.as_str() == live_opaque_blob_id);
                let res_present = m
                    .custom_attributes
                    .iter()
                    .any(|(k, v)| k.starts_with("res:") && v == resource_id);
                blob_present || res_present
            });
            if is_present {
                Ok(ManifestDocumentPresence::Present)
            } else {
                Ok(ManifestDocumentPresence::ConfirmedDeleted)
            }
        },
    )
    .await;
    session_handle.purge_now();

    match presence_res {
        Ok(presence) => Ok(presence),
        Err(err @ DesktopError::Storage(StorageError::NotFound { .. })) => {
            // M-10: Never allow a blind-storage operator returning `NotFound` for the manifest
            // blob to silently downgrade a locally pinned signed workspace to `Unavailable`!
            let (local_ws, _) =
                crate::verification_adapter::load_workspace_and_identity_pins_blocking(
                    state.session_store(),
                    core_ws_id,
                )
                .await?;
            if local_ws
                .as_ref()
                .is_some_and(|w| w.security_pin.has_any_signed_pin())
                || state.require_blob_commitments()
            {
                return Err(err);
            }
            Ok(ManifestDocumentPresence::Unavailable)
        }
        Err(err) if is_manifest_access_unavailable_error(&err) => {
            Ok(ManifestDocumentPresence::Unavailable)
        }
        Err(err) => Err(err),
    }
}

fn verify_display_guard(
    state: &DesktopAppState,
    initial_display_guard: Option<&(
        Arc<crate::display_protection::DisplayProtectionManager>,
        u64,
    )>,
) -> Result<(), DesktopError> {
    state.ensure_display_capture_protection_for_document_access()?;
    state.ensure_sandbox_allowed()?;
    if let Some((mgr, initial_epoch)) = initial_display_guard {
        mgr.ensure_sensitive_document_access_allowed()?;
        if mgr.failure_epoch() != *initial_epoch {
            return Err(DesktopError::SecurityPolicyViolation(
                "display capture protection tripped during draft operation; failing closed"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

fn kem_algorithm_for_keypair(
    kp: &UnlockedDeviceKeypair,
    cipher_suite: CipherSuite,
) -> KeyWrapAlgorithm {
    match (kp, cipher_suite) {
        (
            UnlockedDeviceKeypair::Hybrid(_) | UnlockedDeviceKeypair::HybridSigned(_),
            CipherSuite::Aes256Gcm,
        ) => KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
        (
            UnlockedDeviceKeypair::Hybrid(_) | UnlockedDeviceKeypair::HybridSigned(_),
            CipherSuite::ChaCha20Poly1305,
        ) => KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305,
        (UnlockedDeviceKeypair::Classical(_), CipherSuite::Aes256Gcm) => {
            KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm
        }
        (UnlockedDeviceKeypair::Classical(_), CipherSuite::ChaCha20Poly1305) => {
            KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305
        }
    }
}

// ---------------------------------------------------------------------------
// 4 Typed Non-Secret Tauri IPC Commands + Deterministic `*_inner` Entrypoints
// ---------------------------------------------------------------------------

/// Tauri v2 IPC command: snapshots the active dirty `Editable` document session into
/// local post-quantum encrypted `.vdraft` storage without requiring TOTP step-up.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn save_document_draft(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: SaveDocumentDraftRequest,
) -> Result<SaveDocumentDraftResponseDto, DesktopError> {
    save_document_draft_inner(state.inner(), editor.inner(), lok_bridge.inner(), request).await
}

/// Helper outcome returned from the `spawn_blocking` draft persistence task (`H-2`).
enum DraftPersistOutcome {
    SkippedNoop,
    SkippedDuplicate(crate::draft_store::DraftHeader),
    SkippedSuperseded,
    Written {
        header: crate::draft_store::DraftHeader,
        plaintext_sha256: Zeroizing<[u8; 32]>,
    },
}

/// Sentinel error message used strictly inside `put_draft_guarded`'s `pre_commit_check`
/// to signal that a concurrent Full Save or draft clear superseded this snapshot (`M-1`).
const CONCURRENT_SAVE_SUPERSEDED_SENTINEL: &str = "__draft_superseded_by_concurrent_save__";

async fn read_draft_header_blocking(
    draft_store: Arc<crate::draft_store::EncryptedDraftStore>,
    user_id: veil_core::UserId,
    device_id: DeviceId,
    workspace_id: WorkspaceId,
    resource_id: ResourceId,
) -> Result<Option<crate::draft_store::DraftHeader>, DesktopError> {
    tokio::task::spawn_blocking(move || {
        draft_store.read_draft_header(&user_id, &device_id, &workspace_id, &resource_id)
    })
    .await
    .map_err(|err| DesktopError::Runtime(format!("draft header read task failed: {err}")))?
}

/// Deterministic Rust-only entrypoint for `save_document_draft`.
#[allow(clippy::too_many_lines)]
pub async fn save_document_draft_inner(
    state: &DesktopAppState,
    editor: &EditorRuntimeManager,
    lok_bridge: &LokBridgeManager,
    mut request: SaveDocumentDraftRequest,
) -> Result<SaveDocumentDraftResponseDto, DesktopError> {
    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());

    // Immediately pull any incoming `markdown_content` so we scrub it on every exit path.
    let incoming_markdown = request.markdown_content.take();
    let markdown_guard_handle = incoming_markdown.map(|st| op_registry.register_secret(st));

    state.ensure_display_capture_protection_for_document_access()?;
    state.ensure_sandbox_allowed()?;
    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;

    let doc_id = request.document_session_id;
    if let Some(reason) = state.watermark_state().fail_closed_reason(doc_id) {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "watermark fail-closed tripped for document: {reason}"
        )));
    }

    // Validate auth/session/vault/editable invariants before acquiring per-document draft lock
    // so unauthorized or locked callers preserve exact error codes.
    let _precheck_ctx =
        state.prepare_editable_document_for_draft(doc_id, request.expected_session_id)?;
    let doc_draft_lock = state.draft_save_lock_for_document(doc_id)?;
    let _doc_draft_guard = doc_draft_lock.lock().await;

    // Re-check display protection, watermark fail-closed, and fresh session context under
    // the serialized per-document draft lock (`M-1`).
    verify_display_guard(state, initial_display_guard.as_ref())?;
    if let Some(reason) = state.watermark_state().fail_closed_reason(doc_id) {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "watermark fail-closed tripped for document: {reason}"
        )));
    }

    let ctx = state.prepare_editable_document_for_draft(doc_id, request.expected_session_id)?;
    let core_ws_id = WorkspaceId::new(&ctx.summary.workspace_id)?;
    let resource_id = ResourceId::new(&ctx.summary.resource_id)?;
    if is_workspace_manifest_resource_id(resource_id.as_str()) {
        return Err(DesktopError::InvalidInput(
            "workspace manifests cannot be saved as local drafts".to_owned(),
        ));
    }

    let draft_store = state.draft_store();
    let draft_id = derive_opaque_draft_id(&ctx.user_id, &ctx.device_id, &core_ws_id, &resource_id);
    let cipher_suite = parse_optional_cipher_suite(Some(ctx.summary.cipher_suite.as_str()))
        .ok()
        .flatten()
        .unwrap_or(CipherSuite::Aes256Gcm);

    // Clone ONLY the non-secret recipient public key inside a microsecond `vault_handle` lock
    // while strictly rejecting purged keypairs (`H-1`, `H-2`). Never hold `vault_handle` across
    // editor export, SHA-256 hashing, bulk AEAD encryption, or disk I/O!
    let (owned_recipient, expected_kem) = ctx.vault_handle.with_lock(|kp| {
        let recipient = extract_owned_recipient_public_key(kp)?;
        let kem = kem_algorithm_for_keypair(kp, cipher_suite);
        Ok::<_, DesktopError>((recipient, kem))
    })?;

    let logout_epoch_handle = state.logout_epoch_handle();
    let initial_logout_epoch = logout_epoch_handle.load(Ordering::SeqCst);

    // Host-side capture across all 3 editors (zero plaintext over IPC for Basic & LOK),
    // short-circuiting clean sessions BEFORE LOK export or Basic buffer copy (`M-4`).
    let (plaintext_handle, editor_kind, is_dirty, captured_revision, lok_base_sha256) =
        if lok_bridge.is_document_active(doc_id) {
            if let Some(md_handle) = markdown_guard_handle {
                md_handle.purge_now();
                return Err(DesktopError::InvalidInput(
                    "markdown_content is forbidden for Rich Office (LOK) sessions; LOK drafts are captured strictly host-side"
                        .to_owned(),
                ));
            }
            if let Some(hint) = request.editor_kind
                && hint != DraftEditorKind::RichOffice
            {
                return Err(DesktopError::InvalidInput(
                    "editor_kind does not match active Rich Office (LOK) session".to_owned(),
                ));
            }

            // [M-4] Short-circuit clean LOK sessions strictly BEFORE triggering `SaveDocument`
            // (`saveAs` + up to 24 MiB pipe transfer) when `!request.force`.
            if !request.force
                && matches!(
                    lok_bridge.session_dirty_and_revision(doc_id),
                    Some((false, _))
                )
            {
                lok_bridge.verify_session_for_clean_draft_skip(
                    state,
                    doc_id,
                    Some(ctx.active_session_id),
                )?;
                let existing = read_draft_header_blocking(
                    Arc::clone(&draft_store),
                    ctx.user_id.clone(),
                    ctx.device_id.clone(),
                    core_ws_id.clone(),
                    resource_id.clone(),
                )
                .await?;
                let (updated_at, ciphertext_bytes, kem_algorithm) = existing.map_or_else(
                    || (state.now(), 0u64, expected_kem),
                    |hdr| (hdr.updated_at, hdr.ciphertext_bytes, hdr.kem_algorithm),
                );
                return Ok(SaveDocumentDraftResponseDto {
                    draft_id,
                    workspace_id: core_ws_id.as_str().to_owned(),
                    resource_id: resource_id.as_str().to_owned(),
                    editor_kind: DraftEditorKind::RichOffice,
                    updated_at,
                    ciphertext_bytes,
                    kem_algorithm,
                    saved: false,
                    skipped_unchanged: true,
                });
            }

            let lok_snap = lok_bridge
                .export_draft_secret_buffer(
                    state,
                    doc_id,
                    Some(ctx.active_session_id),
                    &op_registry,
                )
                .await?;
            (
                lok_snap.plaintext_handle,
                DraftEditorKind::RichOffice,
                lok_snap.dirty,
                lok_snap.edit_revision,
                Some(lok_snap.base_plaintext_sha256),
            )
        } else {
            // Validate `request.editor_kind` and `markdown_content` eligibility STRICTLY BEFORE
            // invoking `sync_and_capture_wiki_draft` so a rejected call NEVER mutates the live buffer.
            if let Some(hint) = request.editor_kind {
                if markdown_guard_handle.is_some() && hint != DraftEditorKind::MarkdownWiki {
                    if let Some(md_handle) = markdown_guard_handle {
                        md_handle.purge_now();
                    }
                    return Err(DesktopError::InvalidInput(
                        "markdown_content is only permitted when editor_kind is markdown_wiki"
                            .to_owned(),
                    ));
                }
                if let Some(active_format) = editor.session_format(doc_id) {
                    let expected_kind = match active_format {
                        EditableDocumentFormat::Markdown => DraftEditorKind::MarkdownWiki,
                        EditableDocumentFormat::Txt
                        | EditableDocumentFormat::Docx
                        | EditableDocumentFormat::Xlsx
                        | EditableDocumentFormat::Pptx => DraftEditorKind::Basic,
                    };
                    if hint != expected_kind {
                        if let Some(md_handle) = markdown_guard_handle {
                            md_handle.purge_now();
                        }
                        return Err(DesktopError::InvalidInput(
                            "editor_kind does not match active editor session format".to_owned(),
                        ));
                    }
                }
            }
            if markdown_guard_handle.is_some()
                && editor.session_format(doc_id) != Some(EditableDocumentFormat::Markdown)
            {
                if let Some(md_handle) = markdown_guard_handle {
                    md_handle.purge_now();
                }
                return Err(DesktopError::InvalidInput(
                    "markdown_content is only permitted for active editable Markdown Wiki sessions"
                        .to_owned(),
                ));
            }

            // [M-4] Short-circuit clean Basic / Markdown Wiki sessions strictly BEFORE cloning
            // up to 32 MiB into a `SecretBuffer` when `markdown_content` is `None` and `!force`.
            if markdown_guard_handle.is_none()
                && !request.force
                && let Some((false, _rev, active_format)) =
                    editor.session_dirty_and_revision(doc_id)
            {
                editor.config().validate()?;
                editor.verify_session_owner(doc_id, ctx.active_session_id)?;
                state
                    .verify_authenticated_session_continuity(ctx.active_session_id, Some(doc_id))?;
                state.watermark_state().ensure_document_watermark_verified(
                    state,
                    doc_id,
                    Some(ctx.active_session_id),
                    false,
                )?;
                let clean_kind = match active_format {
                    EditableDocumentFormat::Markdown => DraftEditorKind::MarkdownWiki,
                    EditableDocumentFormat::Txt
                    | EditableDocumentFormat::Docx
                    | EditableDocumentFormat::Xlsx
                    | EditableDocumentFormat::Pptx => DraftEditorKind::Basic,
                };
                let existing = read_draft_header_blocking(
                    Arc::clone(&draft_store),
                    ctx.user_id.clone(),
                    ctx.device_id.clone(),
                    core_ws_id.clone(),
                    resource_id.clone(),
                )
                .await?;
                let (updated_at, ciphertext_bytes, kem_algorithm) = existing.map_or_else(
                    || (state.now(), 0u64, expected_kem),
                    |hdr| (hdr.updated_at, hdr.ciphertext_bytes, hdr.kem_algorithm),
                );
                return Ok(SaveDocumentDraftResponseDto {
                    draft_id,
                    workspace_id: core_ws_id.as_str().to_owned(),
                    resource_id: resource_id.as_str().to_owned(),
                    editor_kind: clean_kind,
                    updated_at,
                    ciphertext_bytes,
                    kem_algorithm,
                    saved: false,
                    skipped_unchanged: true,
                });
            }

            // [Low] Validate `markdown_content` size, NUL absence, and `%PDF-` magic STRICTLY
            // BEFORE cloning out of `markdown_guard_handle` so oversized or spoofed inputs fail fast.
            let max_md_bytes = editor.config().max_document_bytes;
            let md_for_wiki = if let Some(h) = markdown_guard_handle {
                let validated = h.with_lock(|st| {
                let raw = st.expose_secret();
                if raw.len() > max_md_bytes {
                    return Err(DesktopError::InvalidInput(format!(
                        "markdown draft content exceeds maximum editable size of {max_md_bytes} bytes"
                    )));
                }
                if raw.as_bytes().contains(&0) {
                    return Err(DesktopError::InvalidInput(
                        "markdown draft content must not contain NUL bytes".to_owned(),
                    ));
                }
                if raw.as_bytes().starts_with(b"%PDF-") {
                    return Err(DesktopError::InvalidInput(
                        "markdown draft content must not contain disguised PDF bytes".to_owned(),
                    ));
                }
                Ok::<SecretText, DesktopError>(SecretText::new(raw.to_owned()))
            });
                h.purge_now();
                Some(validated?)
            } else {
                None
            };
            let ed_snap = sync_and_capture_wiki_draft(
                state,
                editor,
                doc_id,
                Some(ctx.active_session_id),
                md_for_wiki,
                &op_registry,
            )?;
            if let Some(hint) = request.editor_kind
                && hint != ed_snap.editor_kind
            {
                return Err(DesktopError::InvalidInput(
                    "editor_kind does not match active editor session format".to_owned(),
                ));
            }
            (
                ed_snap.plaintext_handle,
                ed_snap.editor_kind,
                ed_snap.dirty,
                ed_snap.revision,
                None,
            )
        };

    // Re-verify display protection & continuity immediately after capture.
    state.verify_workspace_mutation_continuity(
        ctx.active_session_id,
        ctx.initial_switch_epoch,
        ctx.initial_display_purge_epoch,
        initial_display_guard.as_ref(),
    )?;
    state.verify_authenticated_session_continuity(ctx.active_session_id, Some(doc_id))?;
    if let Some(reason) = state.watermark_state().fail_closed_reason(doc_id) {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "watermark fail-closed tripped for document: {reason}"
        )));
    }

    // [M-1] Re-verify live document version, live `is_dirty`, `save_commit_epoch`, and captured
    // `revision`/`edit_revision` strictly BEFORE persisting `.vdraft` so an in-flight autosave
    // can never resurrect a stale draft after Full Save or overwrite a newer revision.
    let (live_blob_id, live_doc_ver, live_key_ver, live_last_rev, live_save_epoch) =
        state.document_draft_state_snapshot(doc_id)?;
    let (live_dirty, live_editor_rev) = match editor_kind {
        DraftEditorKind::RichOffice => lok_bridge
            .session_dirty_and_revision(doc_id)
            .ok_or(DesktopError::DocumentSessionNotFound(doc_id))?,
        DraftEditorKind::Basic | DraftEditorKind::MarkdownWiki => editor
            .session_dirty_and_revision(doc_id)
            .map(|(d, r, _)| (d, r))
            .ok_or(DesktopError::DocumentSessionNotFound(doc_id))?,
    };
    let superseded_by_save_or_newer_edit = live_blob_id != ctx.summary.opaque_blob_id
        || live_doc_ver != ctx.summary.document_version
        || live_key_ver != ctx.summary.key_version
        || live_save_epoch != ctx.initial_save_commit_epoch
        || live_editor_rev > captured_revision
        || live_last_rev.is_some_and(|prev| prev > captured_revision)
        || ctx
            .last_persisted_editor_revision
            .is_some_and(|prev| prev > captured_revision);

    if ((!is_dirty || !live_dirty) && !request.force) || superseded_by_save_or_newer_edit {
        let existing = read_draft_header_blocking(
            Arc::clone(&draft_store),
            ctx.user_id.clone(),
            ctx.device_id.clone(),
            core_ws_id.clone(),
            resource_id.clone(),
        )
        .await?;
        let (updated_at, ciphertext_bytes, kem_algorithm) = existing.map_or_else(
            || (state.now(), 0u64, expected_kem),
            |hdr| (hdr.updated_at, hdr.ciphertext_bytes, hdr.kem_algorithm),
        );
        return Ok(SaveDocumentDraftResponseDto {
            draft_id,
            workspace_id: core_ws_id.as_str().to_owned(),
            resource_id: resource_id.as_str().to_owned(),
            editor_kind,
            updated_at,
            ciphertext_bytes,
            kem_algorithm,
            saved: false,
            skipped_unchanged: true,
        });
    }

    if ctx.vault_handle.is_purged() {
        return Err(DesktopError::VaultLocked(
            "local vault locked before encrypted draft could be persisted".to_owned(),
        ));
    }

    // [H-2] Execute SHA-256 hashing (`DraftMetadata::for_plaintext`), dedup `read_draft_header`,
    // PQ/AEAD encryption, and atomic `.vdraft` persistence (`sync_all` + `rename`) strictly inside
    // `tokio::task::spawn_blocking` WITHOUT holding `vault_handle`, so `IDLE_LOCK_DRAFT_FLUSH_TIMEOUT`
    // preempts cleanly and emergency `lock_session`/`logout`/`purge_now()` never block on disk I/O.
    let now = state.now();
    let virtual_path_for_task = Zeroizing::new(ctx.summary.virtual_path.clone());
    let filename_for_task = Zeroizing::new(ctx.summary.original_filename.clone());
    let base_blob_id_for_task = ctx.summary.opaque_blob_id.clone();
    let base_doc_ver_for_task = ctx.summary.document_version;
    let base_key_ver_for_task = ctx.summary.key_version;
    let last_sha_for_task = ctx.last_persisted_draft_sha256;
    let force_for_task = request.force;
    let draft_store_for_task = Arc::clone(&draft_store);
    let user_id_for_task = ctx.user_id.clone();
    let device_id_for_task = ctx.device_id.clone();
    let ws_id_for_task = core_ws_id.clone();
    let res_id_for_task = resource_id.clone();
    let op_registry_for_task = op_registry.clone();
    let vault_handle_for_task = ctx.vault_handle.clone();
    let logout_epoch_for_task = Arc::clone(&logout_epoch_handle);
    let save_commit_epoch_for_task = Arc::clone(&ctx.save_commit_epoch);
    let initial_save_commit_epoch = ctx.initial_save_commit_epoch;
    let display_guard_for_task = initial_display_guard.clone();

    let persist_outcome = tokio::task::spawn_blocking(move || {
        let metadata = plaintext_handle.with_lock(|pt_buf| {
            DraftMetadata::for_plaintext(
                virtual_path_for_task.as_str(),
                filename_for_task.as_str(),
                editor_kind,
                Some(base_blob_id_for_task),
                base_doc_ver_for_task,
                base_key_ver_for_task,
                now,
                pt_buf,
            )
            .map_err(DesktopError::from)
        })?;
        drop(virtual_path_for_task);
        drop(filename_for_task);

        let current_sha256 = Zeroizing::new(metadata.plaintext_sha256);
        let metadata_handle = op_registry_for_task.register_secret(metadata);

        // If LOK bytes are byte-for-byte identical to the live opened document and no draft exists
        // yet (and `force == false`), skip creating a redundant no-op `.vdraft`.
        if !force_for_task
            && last_sha_for_task.is_none()
            && lok_base_sha256 == Some(*current_sha256)
        {
            metadata_handle.purge_now();
            return Ok(DraftPersistOutcome::SkippedNoop);
        }

        // Duplicate-content write deduplication: skip disk I/O if digest matches the last
        // persisted draft AND the `.vdraft` file is still present & non-expired on disk.
        if last_sha_for_task == Some(*current_sha256)
            && let Some(existing) = draft_store_for_task.read_draft_header(
                &user_id_for_task,
                &device_id_for_task,
                &ws_id_for_task,
                &res_id_for_task,
            )?
        {
            metadata_handle.purge_now();
            return Ok(DraftPersistOutcome::SkippedDuplicate(existing));
        }

        let put_res = plaintext_handle.with_lock(|pt_buf| {
            metadata_handle.with_lock(|meta| {
                draft_store_for_task.put_draft_guarded(
                    &user_id_for_task,
                    &device_id_for_task,
                    &ws_id_for_task,
                    &res_id_for_task,
                    owned_recipient.as_recipient(),
                    meta,
                    pt_buf,
                    cipher_suite,
                    &op_registry_for_task,
                    || {
                        // Executed strictly WHILE HOLDING `draft_store.io_lock` right before
                        // `write_draft_file_atomic`, closing logout / display-loss / Full-Save
                        // zombie `.vdraft` races (`H-1`, `M-1`).
                        if logout_epoch_for_task.load(Ordering::SeqCst) != initial_logout_epoch {
                            return Err(DesktopError::SessionLocked(
                                "desktop session logged out before encrypted draft commit"
                                    .to_owned(),
                            ));
                        }
                        if vault_handle_for_task.is_purged() {
                            return Err(DesktopError::VaultLocked(
                                "local vault locked before encrypted draft commit".to_owned(),
                            ));
                        }
                        if let Some((ref mgr, initial_epoch)) = display_guard_for_task {
                            mgr.ensure_sensitive_document_access_allowed()?;
                            if mgr.failure_epoch() != initial_epoch {
                                return Err(DesktopError::SecurityPolicyViolation(
                                    "display capture protection tripped before encrypted draft commit"
                                        .to_owned(),
                                ));
                            }
                        }
                        if save_commit_epoch_for_task.load(Ordering::SeqCst)
                            != initial_save_commit_epoch
                        {
                            return Err(DesktopError::Conflict(
                                CONCURRENT_SAVE_SUPERSEDED_SENTINEL.to_owned(),
                            ));
                        }
                        Ok(())
                    },
                )
            })
        });
        metadata_handle.purge_now();

        match put_res {
            Ok(header) => Ok(DraftPersistOutcome::Written {
                header,
                plaintext_sha256: current_sha256,
            }),
            Err(DesktopError::Conflict(ref msg)) if msg == CONCURRENT_SAVE_SUPERSEDED_SENTINEL => {
                Ok(DraftPersistOutcome::SkippedSuperseded)
            }
            Err(err) => Err(err),
        }
    })
    .await
    .map_err(|err| DesktopError::Runtime(format!("draft persistence task failed: {err}")))??;

    let (header, current_sha256) = match persist_outcome {
        DraftPersistOutcome::SkippedNoop => {
            return Ok(SaveDocumentDraftResponseDto {
                draft_id,
                workspace_id: core_ws_id.as_str().to_owned(),
                resource_id: resource_id.as_str().to_owned(),
                editor_kind,
                updated_at: now,
                ciphertext_bytes: 0,
                kem_algorithm: expected_kem,
                saved: false,
                skipped_unchanged: true,
            });
        }
        DraftPersistOutcome::SkippedDuplicate(existing) => {
            return Ok(SaveDocumentDraftResponseDto {
                draft_id: existing.draft_id,
                workspace_id: existing.workspace_id,
                resource_id: existing.resource_id,
                editor_kind,
                updated_at: existing.updated_at,
                ciphertext_bytes: existing.ciphertext_bytes,
                kem_algorithm: existing.kem_algorithm,
                saved: false,
                skipped_unchanged: true,
            });
        }
        DraftPersistOutcome::SkippedSuperseded => {
            return Ok(SaveDocumentDraftResponseDto {
                draft_id,
                workspace_id: core_ws_id.as_str().to_owned(),
                resource_id: resource_id.as_str().to_owned(),
                editor_kind,
                updated_at: state.now(),
                ciphertext_bytes: 0,
                kem_algorithm: expected_kem,
                saved: false,
                skipped_unchanged: true,
            });
        }
        DraftPersistOutcome::Written {
            header,
            plaintext_sha256,
        } => (header, plaintext_sha256),
    };

    // [H-1] Post-write TOCTOU cleanup: re-verify authenticated session, logout_epoch, and
    // display-protection compliance immediately AFTER `put_draft` completes. If logged out
    // (or user switched) mid-write, immediately delete the newly written `.vdraft` so no
    // zombie draft can ever outlive `logout()`.
    let logout_occurred = logout_epoch_handle.load(Ordering::SeqCst) != initial_logout_epoch;
    if logout_occurred || !state.is_authenticated_session(ctx.active_session_id) {
        if logout_occurred || !state.is_session_locked_for_user(&ctx.user_id) {
            let _ = state.delete_local_draft_best_effort(
                &ctx.user_id,
                &ctx.device_id,
                &core_ws_id,
                &resource_id,
            );
        }
        return Err(DesktopError::SessionLocked(
            "desktop session changed, locked, or logged out while persisting draft".to_owned(),
        ));
    }
    verify_display_guard(state, initial_display_guard.as_ref())?;

    // [M-1] Post-write Full-Save race cleanup: if a Full Save committed in the window right
    // after `put_draft_guarded` released `io_lock`, immediately delete the stale `.vdraft` so
    // it cannot resurrect after Full Save.
    let post_save_superseded = ctx.save_commit_epoch.load(Ordering::SeqCst)
        != initial_save_commit_epoch
        || state
            .document_draft_state_snapshot(doc_id)
            .map_or(true, |(b, v, kv, _, ep)| {
                b != ctx.summary.opaque_blob_id
                    || v != ctx.summary.document_version
                    || kv != ctx.summary.key_version
                    || ep != initial_save_commit_epoch
            });
    if post_save_superseded {
        let _ = state.delete_local_draft_best_effort(
            &ctx.user_id,
            &ctx.device_id,
            &core_ws_id,
            &resource_id,
        );
        return Ok(SaveDocumentDraftResponseDto {
            draft_id,
            workspace_id: core_ws_id.as_str().to_owned(),
            resource_id: resource_id.as_str().to_owned(),
            editor_kind,
            updated_at: state.now(),
            ciphertext_bytes: 0,
            kem_algorithm: expected_kem,
            saved: false,
            skipped_unchanged: true,
        });
    }

    state.set_last_persisted_draft_state(doc_id, Some(*current_sha256), Some(captured_revision));

    tracing::info!(
        draft_id = %header.draft_id,
        workspace_id = %header.workspace_id,
        resource_id = %header.resource_id,
        editor_kind = editor_kind.as_str(),
        ciphertext_bytes = header.ciphertext_bytes,
        kem_algorithm = %header.kem_algorithm,
        "persisted encrypted local document draft"
    );

    Ok(SaveDocumentDraftResponseDto {
        draft_id: header.draft_id,
        workspace_id: header.workspace_id,
        resource_id: header.resource_id,
        editor_kind,
        updated_at: header.updated_at,
        ciphertext_bytes: header.ciphertext_bytes,
        kem_algorithm: header.kem_algorithm,
        saved: true,
        skipped_unchanged: false,
    })
}

/// Tauri v2 IPC command: prunes expired local drafts for the active `(user_id, device_id)`
/// and lists recoverable drafts (strictly opaque when the vault is locked; decrypted display
/// metadata with immediate plaintext scrubbing when the vault is unlocked).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn list_recoverable_drafts(
    state: State<'_, Arc<DesktopAppState>>,
    request: ListRecoverableDraftsRequest,
) -> Result<ListRecoverableDraftsResponseDto, DesktopError> {
    list_recoverable_drafts_inner(state.inner(), &request)
}

/// Deterministic Rust-only entrypoint for `list_recoverable_drafts`.
#[allow(clippy::too_many_lines)]
pub fn list_recoverable_drafts_inner(
    state: &DesktopAppState,
    request: &ListRecoverableDraftsRequest,
) -> Result<ListRecoverableDraftsResponseDto, DesktopError> {
    state.ensure_display_capture_protection_for_document_access()?;
    state.ensure_sandbox_allowed()?;
    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;

    let identity = state
        .resolve_active_draft_identity(request.expected_session_id, request.device_id.as_deref())?;

    let filter_ws = request
        .workspace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(WorkspaceId::new)
        .transpose()?;
    let filter_res = request
        .resource_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ResourceId::new)
        .transpose()?;

    let draft_store = state.draft_store();
    let pruned_expired_count =
        draft_store.prune_expired_for_user_device(&identity.user_id, &identity.device_id)?;
    let headers =
        draft_store.list_headers_for_user_device(&identity.user_id, &identity.device_id)?;

    let vault_unlocked = identity
        .unlocked_vault
        .as_ref()
        .is_some_and(|h| !h.is_purged());

    let mut drafts = Vec::new();
    for header in headers {
        if let Some(ref ws) = filter_ws
            && header.workspace_id != ws.as_str()
        {
            continue;
        }
        if let Some(ref res) = filter_res
            && header.resource_id != res.as_str()
        {
            continue;
        }

        if let Some(ref vault_handle) = identity.unlocked_vault
            && !vault_handle.is_purged()
        {
            let Ok(h_ws) = WorkspaceId::new(&header.workspace_id) else {
                continue;
            };
            let Ok(h_res) = ResourceId::new(&header.resource_id) else {
                continue;
            };
            let iter_registry = PurgeRegistry::new();
            let _iter_guard = ScopedPurgeGuard::new(iter_registry.clone());
            // [H-2] Read & parse `.vdraft` BEFORE touching `vault_handle`, holding `vault_handle`
            // ONLY for fast KEM decapsulation and releasing it before bulk AEAD decryption.
            let open_res = draft_store.load_and_open_draft_with_vault_handle(
                &identity.user_id,
                &identity.device_id,
                &h_ws,
                &h_res,
                vault_handle,
                &iter_registry,
            );
            match open_res {
                Ok(Some(mut opened)) => {
                    let summary = RecoverableDraftSummaryDto {
                        draft_id: opened.header.draft_id.clone(),
                        workspace_id: opened.header.workspace_id.clone(),
                        resource_id: opened.header.resource_id.clone(),
                        updated_at: opened.header.updated_at,
                        ciphertext_bytes: opened.header.ciphertext_bytes,
                        kem_algorithm: opened.header.kem_algorithm,
                        metadata_locked: false,
                        original_filename: Some(opened.metadata.original_filename.clone()),
                        virtual_path: Some(opened.metadata.virtual_path.clone()),
                        editor_kind: Some(opened.metadata.editor_kind),
                        base_blob_id: opened.metadata.base_blob_id.clone(),
                        base_blob_version: Some(opened.metadata.base_blob_version),
                        base_key_version: Some(opened.metadata.base_key_version),
                        saved_at: Some(opened.metadata.saved_at),
                        plaintext_bytes: Some(opened.metadata.plaintext_bytes),
                    };
                    // Immediately scrub decrypted plaintext and metadata before next iteration.
                    opened.purge();
                    drop(opened);
                    drafts.push(summary);
                }
                Ok(None) => {
                    // Draft expired or was removed concurrently.
                }
                Err(err) => {
                    tracing::warn!(
                        draft_id = %header.draft_id,
                        error_code = err.ipc_code(),
                        "could not decrypt draft metadata during listing; returning opaque locked entry"
                    );
                    drafts.push(RecoverableDraftSummaryDto {
                        draft_id: header.draft_id,
                        workspace_id: header.workspace_id,
                        resource_id: header.resource_id,
                        updated_at: header.updated_at,
                        ciphertext_bytes: header.ciphertext_bytes,
                        kem_algorithm: header.kem_algorithm,
                        metadata_locked: true,
                        original_filename: None,
                        virtual_path: None,
                        editor_kind: None,
                        base_blob_id: None,
                        base_blob_version: None,
                        base_key_version: None,
                        saved_at: None,
                        plaintext_bytes: None,
                    });
                }
            }
        } else {
            drafts.push(RecoverableDraftSummaryDto {
                draft_id: header.draft_id,
                workspace_id: header.workspace_id,
                resource_id: header.resource_id,
                updated_at: header.updated_at,
                ciphertext_bytes: header.ciphertext_bytes,
                kem_algorithm: header.kem_algorithm,
                metadata_locked: true,
                original_filename: None,
                virtual_path: None,
                editor_kind: None,
                base_blob_id: None,
                base_blob_version: None,
                base_key_version: None,
                saved_at: None,
                plaintext_bytes: None,
            });
        }
    }

    // Re-verify display protection, failure_epoch, and active session continuity BEFORE
    // returning any decrypted filenames/paths across IPC.
    verify_display_guard(state, initial_display_guard.as_ref())?;
    if !state.is_authenticated_session(identity.active_session_id) {
        return Err(DesktopError::SessionLocked(
            "session changed, locked, or logged out while listing recoverable drafts".to_owned(),
        ));
    }

    tracing::info!(
        user_id = %identity.user_id,
        device_id = %identity.device_id,
        draft_count = drafts.len(),
        pruned_expired_count,
        vault_unlocked,
        "listed local recoverable encrypted drafts"
    );

    Ok(ListRecoverableDraftsResponseDto {
        drafts,
        pruned_expired_count,
        vault_unlocked,
    })
}

/// Tauri v2 IPC command: fail-closed recovery of an encrypted local draft into Basic,
/// Rich Office (LOK), or Markdown Wiki marked `dirty = true`.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn restore_document_draft(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    editor_io: State<'_, Arc<EditorIoService>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: RestoreDocumentDraftRequest,
) -> Result<RestoreDocumentDraftResponseDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    restore_document_draft_inner(
        state.inner(),
        editor.inner(),
        editor_io.inner(),
        lok_bridge.inner(),
        &sink,
        request,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
fn wipe_revoked_draft_if_same_session(
    state: &DesktopAppState,
    editor: &EditorRuntimeManager,
    editor_io: &EditorIoService,
    lok_bridge: &LokBridgeManager,
    active_session_id: Uuid,
    user_id: &veil_core::UserId,
    device_id: &DeviceId,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    existing_doc_id: Option<Uuid>,
    reason: &'static str,
) -> DesktopError {
    // [M-2] Only execute the irreversible `.vdraft` revocation wipe when the original
    // authenticated desktop session still owns this restore request.
    if !state.is_authenticated_session(active_session_id) {
        return DesktopError::SessionLocked(
            "desktop session changed, locked, or logged out during draft restore authorization"
                .to_owned(),
        );
    }
    let _ = state.delete_local_draft_best_effort(user_id, device_id, core_ws_id, resource_id);
    if let Some(doc_id) = existing_doc_id {
        let _ = editor.close_session(doc_id);
        let _ = lok_bridge.force_kill_document(doc_id, "draft_access_revoked");
        let _ = editor_io.close_channel(doc_id);
        let _ = state.close_document_session(doc_id);
    }
    tracing::warn!(
        user_id = %user_id,
        device_id = %device_id,
        workspace_id = %core_ws_id,
        resource_id = %resource_id,
        reason,
        "live server/manifest check rejected draft restore; permanently wiped local .vdraft without decrypting"
    );
    DesktopError::DraftAccessRevoked {
        reason: reason.to_owned(),
    }
}

/// Deterministic Rust-only entrypoint for `restore_document_draft`.
///
/// Enforces the **fail-closed revocation & deletion gate** strictly BEFORE decrypting the
/// `.vdraft` file:
/// 1. Validates display protection, sandbox posture, authenticated session, `expected_session_id`,
///    and RAM-unlocked local device vault (`VaultLocked` preserves `.vdraft`).
/// 2. Confirms a non-expired `.vdraft` exists on disk.
/// 3. Verifies live server `CapabilityAccessMode::Editable` + document/manifest existence via
///    `DPoP` (pinned to `identity.active_session_id`) BEFORE decrypting `.vdraft`. Confirmed
///    revocation / `ViewOnly` downgrade / deletion immediately wipes `.vdraft` without decrypting
///    and returns [`DesktopError::DraftAccessRevoked`]. Transient / TOTP-step-up / auth /
///    concurrent blob-rotation (`StorageError::NotFound`) / display errors fail closed while
///    preserving `.vdraft`.
/// 4. Decrypts `.vdraft` into a `SecretBuffer` registered in `PurgeRegistry` (reading & parsing
///    outside `vault_handle`, holding `vault_handle` only for fast KEM decapsulation), computes
///    `live_version_changed` across `(base_blob_id, base_blob_version, base_key_version)`,
///    pre-validates OOXML bytes before LOK teardown/spawn, loads into the target editor marked
///    `dirty = true`, and scrubs all transient secrets.
#[allow(clippy::too_many_lines)]
pub async fn restore_document_draft_inner(
    state: &DesktopAppState,
    editor: &Arc<EditorRuntimeManager>,
    editor_io: &Arc<EditorIoService>,
    lok_bridge: &Arc<LokBridgeManager>,
    sink: &dyn LokEventSink,
    request: RestoreDocumentDraftRequest,
) -> Result<RestoreDocumentDraftResponseDto, DesktopError> {
    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());

    state.ensure_display_capture_protection_for_document_access()?;
    state.ensure_sandbox_allowed()?;
    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;

    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&request.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let resource_id = ResourceId::new(&request.resource_id)?;
    if is_workspace_manifest_resource_id(resource_id.as_str()) {
        return Err(DesktopError::InvalidInput(format!(
            "resource_id `{}` is reserved for workspace manifests",
            resource_id.as_str()
        )));
    }

    let identity = state
        .resolve_active_draft_identity(request.expected_session_id, request.device_id.as_deref())?;
    let Some(vault_handle) = identity.unlocked_vault else {
        return Err(DesktopError::VaultLocked(
            "local vault is locked; unlock Veil before restoring an encrypted draft".to_owned(),
        ));
    };
    if vault_handle.is_purged() {
        return Err(DesktopError::VaultLocked(
            "local vault is locked; unlock Veil before restoring an encrypted draft".to_owned(),
        ));
    }

    // If caller requested an in-place reload of an existing open document session, validate
    // ownership, watermark fail-closed latch, and `(workspace_id, resource_id)` match upfront.
    // NOTE: Do NOT short-circuit `existing_summary.access_mode != Editable` here; always run the
    // live server revocation gate so a downgraded `ViewOnly` user immediately wipes `.vdraft`
    // and receives `DesktopError::DraftAccessRevoked { reason: "downgraded_view_only" }`.
    let existing_session_summary = if let Some(existing_doc_id) = request.document_session_id {
        if let Some(reason) = state.watermark_state().fail_closed_reason(existing_doc_id) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "watermark fail-closed tripped for document: {reason}"
            )));
        }
        state.verify_authenticated_session_continuity(identity.active_session_id, None)?;
        let (existing_owner_sid, existing_summary) =
            state.document_session_summary(existing_doc_id)?;
        if existing_owner_sid != identity.active_session_id {
            return Err(DesktopError::SessionLocked(
                "document_session_id does not belong to the active desktop session".to_owned(),
            ));
        }
        if existing_summary.workspace_id != core_ws_id.as_str()
            || existing_summary.resource_id != resource_id.as_str()
        {
            return Err(DesktopError::InvalidInput(
                "document_session_id does not match requested workspace_id and resource_id"
                    .to_owned(),
            ));
        }
        Some(existing_summary)
    } else {
        None
    };

    // Confirm a non-expired `.vdraft` exists on disk before performing live network checks.
    let draft_store = state.draft_store();
    let has_draft = read_draft_header_blocking(
        Arc::clone(&draft_store),
        identity.user_id.clone(),
        identity.device_id.clone(),
        core_ws_id.clone(),
        resource_id.clone(),
    )
    .await?
    .is_some();
    if !has_draft {
        return Err(DesktopError::InvalidInput(
            "no recoverable local draft found for document".to_owned(),
        ));
    }

    // -----------------------------------------------------------------------
    // FAIL-CLOSED LIVE SERVER REVOCATION & EXISTENCE GATE (BEFORE DECRYPTION!)
    // -----------------------------------------------------------------------
    // [M-2] Pin `open_document_session_with_mode_and_expected_session` to
    // `Some(identity.active_session_id)` so a concurrent session swap fails closed with
    // `SessionLocked` without wiping `.vdraft`.
    let live_open_res = state
        .open_document_session_with_mode_and_expected_session(
            OpenDocumentSessionRequest {
                workspace_id: core_ws_id.as_str().to_owned(),
                resource_id: resource_id.as_str().to_owned(),
                device_id: Some(identity.device_id.as_str().to_owned()),
                passphrase: None,
                read_only: false,
                skip_edit_lease: false,
            },
            Some(CapabilityAccessMode::Editable),
            Some(identity.active_session_id),
        )
        .await;

    let live_doc = match live_open_res {
        Ok(doc) => doc,
        Err(DesktopError::Storage(StorageError::NotFound {
            workspace_id: missing_ws,
            blob_id: missing_blob_id,
        })) => {
            // [H-3] Do NOT blindly wipe `.vdraft` on `StorageError::NotFound` (which can occur
            // during concurrent collaborator blob/key rotation). Re-probe `veil-server` and the
            // workspace manifest to distinguish concurrent rotation (preserve `.vdraft`) from
            // authoritative server revocation/404 or confirmed manifest deletion.
            verify_display_guard(state, initial_display_guard.as_ref())?;
            if !state.is_authenticated_session(identity.active_session_id) {
                return Err(DesktopError::SessionLocked(
                    "desktop session changed, locked, or logged out during draft restore"
                        .to_owned(),
                ));
            }
            let probe_res = state
                .probe_editable_document_blob_id(
                    identity.active_session_id,
                    &core_ws_id,
                    &resource_id,
                    &identity.device_id,
                    &vault_handle,
                    &op_registry,
                )
                .await;
            match probe_res {
                Err(probe_err) => {
                    if !state.is_authenticated_session(identity.active_session_id) {
                        return Err(DesktopError::SessionLocked(
                            "desktop session changed, locked, or logged out during draft restore"
                                .to_owned(),
                        ));
                    }
                    if let Some(reason) = classify_restore_revocation_error(&probe_err) {
                        return Err(wipe_revoked_draft_if_same_session(
                            state,
                            editor,
                            editor_io,
                            lok_bridge,
                            identity.active_session_id,
                            &identity.user_id,
                            &identity.device_id,
                            &core_ws_id,
                            &resource_id,
                            request.document_session_id,
                            reason,
                        ));
                    }
                    return Err(probe_err);
                }
                Ok(reprobed_blob_id) => {
                    if reprobed_blob_id != missing_blob_id {
                        return Err(DesktopError::Conflict(
                            "document blob was concurrently rotated during draft restore; retry restore"
                                .to_owned(),
                        ));
                    }
                    let manifest_presence = verify_document_present_in_manifest_if_accessible(
                        state,
                        &op_registry,
                        identity.active_session_id,
                        &core_ws_id,
                        &crypto_ws_id,
                        &identity.device_id,
                        &vault_handle,
                        &missing_blob_id,
                        resource_id.as_str(),
                    )
                    .await?;
                    if manifest_presence == ManifestDocumentPresence::ConfirmedDeleted {
                        return Err(wipe_revoked_draft_if_same_session(
                            state,
                            editor,
                            editor_io,
                            lok_bridge,
                            identity.active_session_id,
                            &identity.user_id,
                            &identity.device_id,
                            &core_ws_id,
                            &resource_id,
                            request.document_session_id,
                            "deleted",
                        ));
                    }
                    return Err(DesktopError::Storage(StorageError::NotFound {
                        workspace_id: missing_ws,
                        blob_id: missing_blob_id,
                    }));
                }
            }
        }
        Err(err) => {
            if !state.is_authenticated_session(identity.active_session_id) {
                return Err(DesktopError::SessionLocked(
                    "desktop session changed, locked, or logged out during draft restore authorization"
                        .to_owned(),
                ));
            }
            if let Some(reason) = classify_restore_revocation_error(&err) {
                return Err(wipe_revoked_draft_if_same_session(
                    state,
                    editor,
                    editor_io,
                    lok_bridge,
                    identity.active_session_id,
                    &identity.user_id,
                    &identity.device_id,
                    &core_ws_id,
                    &resource_id,
                    request.document_session_id,
                    reason,
                ));
            }
            return Err(err);
        }
    };

    let live_doc_id = live_doc.document_session_id;
    let mut fresh_doc_guard = FreshDocSessionGuard::new(state, live_doc_id, true);

    if live_doc.access_mode != CapabilityAccessMode::Editable {
        return Err(wipe_revoked_draft_if_same_session(
            state,
            editor,
            editor_io,
            lok_bridge,
            identity.active_session_id,
            &identity.user_id,
            &identity.device_id,
            &core_ws_id,
            &resource_id,
            request.document_session_id,
            "downgraded_view_only",
        ));
    }

    // Re-check display protection & session continuity after live server open.
    verify_display_guard(state, initial_display_guard.as_ref())?;
    state.verify_authenticated_session_continuity(identity.active_session_id, Some(live_doc_id))?;
    if vault_handle.is_purged() {
        return Err(DesktopError::VaultLocked(
            "local vault locked during live draft authorization check".to_owned(),
        ));
    }

    // Verify the document has not been deleted from the workspace manifest (when accessible).
    let manifest_presence = verify_document_present_in_manifest_if_accessible(
        state,
        &op_registry,
        identity.active_session_id,
        &core_ws_id,
        &crypto_ws_id,
        &identity.device_id,
        &vault_handle,
        &live_doc.opaque_blob_id,
        resource_id.as_str(),
    )
    .await?;
    if manifest_presence == ManifestDocumentPresence::ConfirmedDeleted {
        return Err(wipe_revoked_draft_if_same_session(
            state,
            editor,
            editor_io,
            lok_bridge,
            identity.active_session_id,
            &identity.user_id,
            &identity.device_id,
            &core_ws_id,
            &resource_id,
            request.document_session_id,
            "deleted",
        ));
    }

    // Validate document format & explicit `target_editor` compatibility BEFORE decrypting.
    let live_format =
        EditableDocumentFormat::detect(&live_doc.original_filename, &live_doc.mime_hint)?;
    if let Some(requested_editor) = request.target_editor {
        validate_editor_kind_for_format(live_format, requested_editor)?;
    }

    // Re-verify display protection, failure_epoch, session, and vault STRICTLY BEFORE decrypting!
    verify_display_guard(state, initial_display_guard.as_ref())?;
    state.verify_authenticated_session_continuity(identity.active_session_id, Some(live_doc_id))?;
    if vault_handle.is_purged() {
        return Err(DesktopError::VaultLocked(
            "local vault locked before decrypting draft".to_owned(),
        ));
    }

    // -----------------------------------------------------------------------
    // AUTHORIZED: Decrypt `.vdraft` strictly into swap-pinned `SecretBuffer`
    // -----------------------------------------------------------------------
    // [H-2] Execute disk read, wire parsing, microsecond KEM decapsulation, and bulk AEAD
    // decryption inside `spawn_blocking` using `load_and_open_draft_with_vault_handle` so
    // `vault_handle` is NEVER held across disk I/O or bulk AEAD decryption.
    let open_store = Arc::clone(&draft_store);
    let open_user_id = identity.user_id.clone();
    let open_device_id = identity.device_id.clone();
    let open_ws = core_ws_id.clone();
    let open_res = resource_id.clone();
    let open_vault = vault_handle.clone();
    let open_registry = op_registry.clone();
    let Some(opened) = tokio::task::spawn_blocking(move || {
        open_store.load_and_open_draft_with_vault_handle(
            &open_user_id,
            &open_device_id,
            &open_ws,
            &open_res,
            &open_vault,
            &open_registry,
        )
    })
    .await
    .map_err(|err| DesktopError::Runtime(format!("draft decryption task failed: {err}")))??
    else {
        return Err(DesktopError::InvalidInput(
            "recoverable local draft expired or was removed".to_owned(),
        ));
    };
    let opened_handle = op_registry.register_secret(opened);

    let (
        draft_id,
        draft_editor_kind,
        draft_saved_at,
        base_blob_id,
        base_blob_version,
        base_key_version,
        draft_plaintext_sha256,
        recovered_buf_handle,
    ) = opened_handle.with_lock(|o| {
        let slice = o.plaintext.try_as_slice().map_err(DesktopError::from)?;
        let sec = SecretBuffer::with_policy(slice, MemoryLockPolicy::BestEffort)
            .map_err(DesktopError::from)?;
        let handle = op_registry.register_secret(sec);
        Ok::<_, DesktopError>((
            o.header.draft_id.clone(),
            o.metadata.editor_kind,
            o.metadata.saved_at,
            o.metadata.base_blob_id.clone(),
            o.metadata.base_blob_version,
            o.metadata.base_key_version,
            Zeroizing::new(o.metadata.plaintext_sha256),
            handle,
        ))
    })?;
    opened_handle.purge_now();

    let live_version_changed = base_blob_id.as_deref() != Some(live_doc.opaque_blob_id.as_str())
        || base_blob_version != live_doc.document_version
        || base_key_version != live_doc.key_version;

    let effective_editor = request.target_editor.unwrap_or(draft_editor_kind);
    validate_editor_kind_for_format(live_format, effective_editor)?;

    // On in-place restore, strictly reject cross-editor switching while the opposing editor
    // manager already owns `existing_doc_id` (preventing dual-editor split-brain).
    if let Some(existing_doc_id) = request.document_session_id {
        match effective_editor {
            DraftEditorKind::RichOffice => {
                if editor.is_session_open(existing_doc_id) {
                    return Err(DesktopError::InvalidInput(
                        "cannot restore in-place into Rich Office while document_session_id is active in the Basic/Markdown editor"
                            .to_owned(),
                    ));
                }
            }
            DraftEditorKind::Basic | DraftEditorKind::MarkdownWiki => {
                if lok_bridge.is_document_active(existing_doc_id) {
                    return Err(DesktopError::InvalidInput(
                        "cannot restore in-place into Basic/Markdown editor while document_session_id is active in Rich Office (LOK)"
                            .to_owned(),
                    ));
                }
            }
        }
    }

    // If an in-place session diverged from the live server document (e.g. concurrent remote edit
    // or stale `ViewOnly` session), transition cleanly onto the verified `live_doc_id` so the
    // returned session matches `live_doc` and subsequent explicit Save succeeds via commitment CAS.
    let in_place_diverged = existing_session_summary.as_ref().is_some_and(|existing| {
        existing.access_mode != CapabilityAccessMode::Editable
            || existing.opaque_blob_id != live_doc.opaque_blob_id
            || existing.document_version != live_doc.document_version
            || existing.key_version != live_doc.key_version
    });
    let reuse_existing_session = request.document_session_id.is_some() && !in_place_diverged;
    let target_doc_id = if reuse_existing_session {
        request.document_session_id.unwrap_or(live_doc_id)
    } else {
        live_doc_id
    };

    let (editor_buffer, lok_session) = match effective_editor {
        DraftEditorKind::Basic | DraftEditorKind::MarkdownWiki => {
            // Ensure `#44` mandatory watermark is verified for `target_doc_id` before loading.
            let _watermark_spec = state
                .watermark_state()
                .build_document_watermark_spec(
                    state,
                    GetDocumentWatermarkSpecRequest {
                        document_session_id: target_doc_id,
                        force_refresh: false,
                    },
                )
                .await?;
            let buffer = recovered_buf_handle.with_lock(|buf| {
                editor.load_recovered_draft_buffer(
                    state,
                    target_doc_id,
                    Some(identity.active_session_id),
                    buf,
                )
            })?;
            (Some(buffer), None)
        }
        DraftEditorKind::RichOffice => {
            // [H-4] Host-side LOK OOXML pre-validation (`1..=MAX_DOCUMENT_BYTES` + strict OOXML
            // archive validation under `RealSandboxedBinary`) strictly BEFORE tearing down any
            // existing LOK worker or spawning a new one so corrupted/empty/oversized drafts fail
            // closed while preserving the user's open session.
            let _validated_lok_format = recovered_buf_handle.with_lock(|buf| {
                lok_bridge.validate_recovered_draft_bytes_for_format(live_format, buf)
            })?;

            if reuse_existing_session && lok_bridge.is_document_active(target_doc_id) {
                // Refresh `#44` mandatory watermark STRICTLY BEFORE `reload_recovered_draft_bytes`
                // so a stale 30s watermark cache TTL refreshes cleanly instead of killing the worker.
                let watermark_spec = state
                    .watermark_state()
                    .build_document_watermark_spec(
                        state,
                        GetDocumentWatermarkSpecRequest {
                            document_session_id: target_doc_id,
                            force_refresh: false,
                        },
                    )
                    .await?;
                let (_sid, target_summary) = state.document_session_summary(target_doc_id)?;
                let (metadata, format, sandbox_tier, initial_events) = {
                    let recovered_for_reload = recovered_buf_handle.with_lock(|buf| {
                        let slice = buf.try_as_slice().map_err(DesktopError::from)?;
                        SecretBuffer::with_policy(slice, MemoryLockPolicy::BestEffort)
                            .map_err(DesktopError::from)
                    })?;
                    let res = lok_bridge
                        .reload_recovered_draft_bytes(
                            state,
                            sink,
                            target_doc_id,
                            Some(identity.active_session_id),
                            &recovered_for_reload,
                        )
                        .await;
                    drop(recovered_for_reload);
                    match res {
                        Ok(ok) => ok,
                        Err(err) => {
                            if matches!(
                                err,
                                DesktopError::SecurityPolicyViolation(_)
                                    | DesktopError::SessionLocked(_)
                            ) {
                                let _ = editor.close_session(target_doc_id);
                                let _ = lok_bridge
                                    .force_kill_document(target_doc_id, "draft_restore_aborted");
                                let _ = editor_io.close_channel(target_doc_id);
                                let _ = state.close_document_session(target_doc_id);
                            }
                            return Err(err);
                        }
                    }
                };
                let channel_id = editor_io
                    .channel_metrics(target_doc_id)
                    .map_or_else(Uuid::new_v4, |m| m.channel_id);
                (
                    None,
                    Some(LokOpenDocumentResponseDto {
                        document: target_summary,
                        metadata,
                        format,
                        channel_id,
                        watermark_spec,
                        sandbox_tier,
                        purged_previous_sessions: 0,
                        initial_events,
                    }),
                )
            } else {
                // When transitioning a diverged in-place LOK session onto `live_doc_id`,
                // verify watermark first and release the stale worker before spawning the new one
                // so `MAX_CONCURRENT_LOK_SESSIONS` is never exceeded.
                let mut closed_diverged_existing_worker = false;
                if in_place_diverged
                    && let Some(existing_doc_id) = request.document_session_id
                    && lok_bridge.is_document_active(existing_doc_id)
                {
                    let _watermark_spec = state
                        .watermark_state()
                        .build_document_watermark_spec(
                            state,
                            GetDocumentWatermarkSpecRequest {
                                document_session_id: target_doc_id,
                                force_refresh: false,
                            },
                        )
                        .await?;
                    let _ =
                        lok_bridge.force_kill_document(existing_doc_id, "draft_restore_superseded");
                    let _ = editor_io.close_channel(existing_doc_id);
                    closed_diverged_existing_worker = true;
                }
                let recovered_for_open = recovered_buf_handle.with_lock(|buf| {
                    let slice = buf.try_as_slice().map_err(DesktopError::from)?;
                    SecretBuffer::with_policy(slice, MemoryLockPolicy::BestEffort)
                        .map_err(DesktopError::from)
                })?;
                let lok_resp = lok_bridge
                    .open_document_with_recovered_bytes(
                        state,
                        editor_io,
                        sink,
                        target_doc_id,
                        Some(identity.active_session_id),
                        &recovered_for_open,
                    )
                    .await;
                drop(recovered_for_open);
                match lok_resp {
                    Ok(resp) => (None, Some(resp)),
                    Err(err) => {
                        if closed_diverged_existing_worker
                            && let Some(existing_doc_id) = request.document_session_id
                        {
                            let _ = state.close_document_session(existing_doc_id);
                        }
                        return Err(err);
                    }
                }
            }
        }
    };

    recovered_buf_handle.purge_now();

    // Final display-protection, failure_epoch, and session continuity gate before committing!
    // Unconditionally purge editor, LOK worker, and document session on failure (including
    // in-place restores) so ZERO freshly decrypted draft plaintext remains live in RAM/worker.
    if let Err(err) = verify_display_guard(state, initial_display_guard.as_ref()).and_then(|()| {
        state.verify_authenticated_session_continuity(
            identity.active_session_id,
            Some(target_doc_id),
        )
    }) {
        let _ = editor.close_session(target_doc_id);
        let _ = lok_bridge.force_kill_document(target_doc_id, "draft_restore_aborted");
        let _ = editor_io.close_channel(target_doc_id);
        let _ = state.close_document_session(target_doc_id);
        if let Some(existing_doc_id) = request.document_session_id
            && existing_doc_id != target_doc_id
        {
            let _ = editor.close_session(existing_doc_id);
            let _ = lok_bridge.force_kill_document(existing_doc_id, "draft_restore_aborted");
            let _ = editor_io.close_channel(existing_doc_id);
            let _ = state.close_document_session(existing_doc_id);
        }
        return Err(err);
    }

    let response_document = if reuse_existing_session {
        // Leave `fresh_doc_guard` armed so the temporary verification `live_doc` is closed & purged.
        match state.document_session_summary(target_doc_id) {
            Ok((_sid, summary)) => summary,
            Err(err) => {
                let _ = editor.close_session(target_doc_id);
                let _ = lok_bridge.force_kill_document(target_doc_id, "draft_restore_aborted");
                let _ = editor_io.close_channel(target_doc_id);
                let _ = state.close_document_session(target_doc_id);
                return Err(err);
            }
        }
    } else {
        fresh_doc_guard.disarm();
        if let Some(existing_doc_id) = request.document_session_id
            && existing_doc_id != target_doc_id
        {
            let _ = editor.close_session(existing_doc_id);
            let _ = lok_bridge.force_kill_document(existing_doc_id, "draft_restore_superseded");
            let _ = editor_io.close_channel(existing_doc_id);
            let _ = state.close_document_session(existing_doc_id);
        }
        live_doc.clone()
    };

    let restored_revision = editor_buffer.as_ref().map(|buf| buf.revision).or_else(|| {
        lok_bridge
            .session_dirty_and_revision(target_doc_id)
            .map(|(_, rev)| rev)
    });
    state.set_last_persisted_draft_state(
        target_doc_id,
        Some(*draft_plaintext_sha256),
        restored_revision,
    );

    tracing::info!(
        draft_id = %draft_id,
        workspace_id = %core_ws_id,
        resource_id = %resource_id,
        document_session_id = %target_doc_id,
        editor_kind = effective_editor.as_str(),
        live_version_changed,
        in_place = reuse_existing_session,
        transitioned_to_live_session = in_place_diverged,
        "restored encrypted local draft into active editor session (dirty=true)"
    );

    Ok(RestoreDocumentDraftResponseDto {
        document: response_document,
        draft_id,
        editor_kind: effective_editor,
        dirty: true,
        live_version_changed,
        draft_saved_at,
        base_blob_id,
        base_blob_version,
        base_key_version,
        live_blob_id: live_doc.opaque_blob_id,
        live_document_version: live_doc.document_version,
        live_key_version: live_doc.key_version,
        editor_buffer,
        lok_session,
    })
}

/// Tauri v2 IPC command: securely deletes the local encrypted `.vdraft` file for
/// `(workspace_id, resource_id)` belonging to the active `(user_id, device_id)`.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn discard_document_draft(
    state: State<'_, Arc<DesktopAppState>>,
    request: DiscardDocumentDraftRequest,
) -> Result<DiscardDocumentDraftResponseDto, DesktopError> {
    discard_document_draft_inner(state.inner(), &request)
}

/// Deterministic Rust-only entrypoint for `discard_document_draft`.
pub fn discard_document_draft_inner(
    state: &DesktopAppState,
    request: &DiscardDocumentDraftRequest,
) -> Result<DiscardDocumentDraftResponseDto, DesktopError> {
    state.ensure_display_capture_protection_for_document_access()?;
    state.ensure_sandbox_allowed()?;

    let core_ws_id = WorkspaceId::new(&request.workspace_id)?;
    let resource_id = ResourceId::new(&request.resource_id)?;
    if is_workspace_manifest_resource_id(resource_id.as_str()) {
        return Err(DesktopError::InvalidInput(format!(
            "resource_id `{}` is reserved for workspace manifests",
            resource_id.as_str()
        )));
    }

    let identity = state
        .resolve_active_draft_identity(request.expected_session_id, request.device_id.as_deref())?;

    let draft_id = derive_opaque_draft_id(
        &identity.user_id,
        &identity.device_id,
        &core_ws_id,
        &resource_id,
    );
    let deleted = state.draft_store().delete_draft(
        &identity.user_id,
        &identity.device_id,
        &core_ws_id,
        &resource_id,
    )?;
    state.clear_last_persisted_draft_sha256_for_resource(core_ws_id.as_str(), resource_id.as_str());

    tracing::info!(
        draft_id = %draft_id,
        workspace_id = %core_ws_id,
        resource_id = %resource_id,
        deleted,
        "discarded local encrypted document draft"
    );

    Ok(DiscardDocumentDraftResponseDto {
        draft_id,
        workspace_id: core_ws_id.as_str().to_owned(),
        resource_id: resource_id.as_str().to_owned(),
        deleted,
    })
}

// ---------------------------------------------------------------------------
// Idle Lock / Timeout Bounded Pre-Scrub Draft Flush
// ---------------------------------------------------------------------------

async fn flush_dirty_sessions_best_effort(
    state: &DesktopAppState,
    editor: &EditorRuntimeManager,
    lok_bridge: &LokBridgeManager,
    deadline: tokio::time::Instant,
) {
    let Ok(active_session_id) = state.active_authenticated_session_id() else {
        return;
    };
    let doc_ids = state.open_editable_document_session_ids();

    // [M-5] Flush fast in-RAM Basic / Markdown Wiki dirty sessions STRICTLY BEFORE slower
    // LibreOfficeKit worker sessions so a slow/wedged LOK worker can never starve fast drafts.
    let mut fast_dirty_docs = Vec::new();
    let mut lok_dirty_docs = Vec::new();
    for doc_id in doc_ids {
        if let Some(lok_dirty) = lok_bridge.is_document_dirty(doc_id) {
            if lok_dirty {
                lok_dirty_docs.push(doc_id);
            }
        } else if editor.is_session_dirty(doc_id) {
            fast_dirty_docs.push(doc_id);
        }
    }

    let ordered_docs: Vec<Uuid> = fast_dirty_docs.into_iter().chain(lok_dirty_docs).collect();
    let total_docs = ordered_docs.len();

    for (idx, doc_id) in ordered_docs.into_iter().enumerate() {
        // [H-2] Check remaining global deadline strictly before each document.
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        // Immediately abort pre-lock flush if display protection or sandbox posture degrades.
        if state
            .ensure_display_capture_protection_for_document_access()
            .is_err()
            || state.ensure_sandbox_allowed().is_err()
            || !state.is_authenticated_session(active_session_id)
        {
            break;
        }

        // [M-5] Fair per-session sub-timeout so a single slow session cannot consume the entire
        // remaining budget and starve subsequent dirty sessions.
        let remaining_docs = u32::try_from(total_docs.saturating_sub(idx))
            .unwrap_or(1)
            .max(1);
        let fair_share = remaining / remaining_docs;
        let sub_timeout = fair_share.max(Duration::from_millis(200)).min(remaining);

        let timed_res = tokio::time::timeout(
            sub_timeout,
            save_document_draft_inner(
                state,
                editor,
                lok_bridge,
                SaveDocumentDraftRequest {
                    document_session_id: doc_id,
                    expected_session_id: Some(active_session_id),
                    editor_kind: None,
                    markdown_content: None,
                    force: false,
                },
            ),
        )
        .await;

        match timed_res {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                tracing::debug!(
                    document_session_id = %doc_id,
                    error_code = err.ipc_code(),
                    "best-effort pre-lock draft flush skipped or failed; proceeding with RAM scrub"
                );
                if matches!(
                    err,
                    DesktopError::VaultLocked(_)
                        | DesktopError::SessionLocked(_)
                        | DesktopError::NotAuthenticated(_)
                        | DesktopError::SecurityPolicyViolation(_)
                ) {
                    break;
                }
            }
            Err(_) => {
                tracing::debug!(
                    document_session_id = %doc_id,
                    sub_timeout_ms = sub_timeout.as_millis(),
                    "best-effort pre-lock draft flush hit per-session sub-timeout; continuing"
                );
            }
        }
    }
}

/// Performs a strictly bounded (max [`IDLE_LOCK_DRAFT_FLUSH_TIMEOUT`]) best-effort
/// encrypted draft flush for dirty open sessions ONLY when vault keys are still live and
/// display protection is compliant, and UNCONDITIONALLY invokes [`DesktopAppState::lock_session`]
/// to scrub 100% of plaintext, tokens, and device keys from RAM while keeping encrypted
/// `.vdraft` files intact on disk.
pub async fn lock_session_with_bounded_draft_flush(
    state: &DesktopAppState,
    editor: &EditorRuntimeManager,
    lok_bridge: &LokBridgeManager,
) -> LockSessionResponseDto {
    let flush_drafts = state
        .ensure_display_capture_protection_for_document_access()
        .is_ok()
        && state.ensure_sandbox_allowed().is_ok();
    if flush_drafts {
        let deadline = tokio::time::Instant::now() + IDLE_LOCK_DRAFT_FLUSH_TIMEOUT;
        let _ = tokio::time::timeout(IDLE_LOCK_DRAFT_FLUSH_TIMEOUT, async {
            tokio::join!(
                flush_dirty_sessions_best_effort(state, editor, lok_bridge, deadline),
                state.release_active_edit_leases_best_effort(deadline),
            );
        })
        .await;
    }

    // Unconditionally purge 100% of RAM regardless of flush/release outcome or timeout.
    state.lock_session()
}

/// Helper alias used by tests to confirm no-op LOK event sink compatibility.
#[allow(dead_code)]
pub(crate) fn noop_lok_sink() -> NoopLokEventSink {
    NoopLokEventSink
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn request_dtos_deny_unknown_fields_and_inline_passphrases() {
        let save_err = serde_json::from_str::<SaveDocumentDraftRequest>(
            r#"{"document_session_id":"00000000-0000-0000-0000-000000000001","passphrase":"secret"}"#,
        )
        .unwrap_err();
        assert!(save_err.to_string().contains("unknown field"));

        let list_err =
            serde_json::from_str::<ListRecoverableDraftsRequest>(r#"{"passphrase":"secret"}"#)
                .unwrap_err();
        assert!(list_err.to_string().contains("unknown field"));

        let restore_err = serde_json::from_str::<RestoreDocumentDraftRequest>(
            r#"{"workspace_id":"ws_1","resource_id":"doc_1","passphrase":"secret"}"#,
        )
        .unwrap_err();
        assert!(restore_err.to_string().contains("unknown field"));

        let discard_err = serde_json::from_str::<DiscardDocumentDraftRequest>(
            r#"{"workspace_id":"ws_1","resource_id":"doc_1","totp_code":"123456"}"#,
        )
        .unwrap_err();
        assert!(discard_err.to_string().contains("unknown field"));
    }

    #[test]
    fn request_and_summary_debug_redacts_sensitive_fields() {
        let save_req = SaveDocumentDraftRequest {
            document_session_id: Uuid::nil(),
            expected_session_id: None,
            editor_kind: Some(DraftEditorKind::MarkdownWiki),
            markdown_content: Some(SecretText::new("TOP_SECRET_MARKDOWN_BODY".to_owned())),
            force: false,
        };
        let save_dbg = format!("{save_req:?}");
        assert!(!save_dbg.contains("TOP_SECRET_MARKDOWN_BODY"));
        assert!(save_dbg.contains("[REDACTED]"));

        let summary = RecoverableDraftSummaryDto {
            draft_id: "drf_0000000000000000000000000000000000000000000000000000000000000000"
                .to_owned(),
            workspace_id: "ws_1".to_owned(),
            resource_id: "doc_1".to_owned(),
            updated_at: Utc::now(),
            ciphertext_bytes: 512,
            kem_algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            metadata_locked: false,
            original_filename: Some("TopSecretMergerPlan.docx".to_owned()),
            virtual_path: Some("/Confidential/TopSecretMergerPlan.docx".to_owned()),
            editor_kind: Some(DraftEditorKind::RichOffice),
            base_blob_id: Some("blob_1".to_owned()),
            base_blob_version: Some(3),
            base_key_version: Some(2),
            saved_at: Some(Utc::now()),
            plaintext_bytes: Some(256),
        };
        let summary_dbg = format!("{summary:?}");
        assert!(!summary_dbg.contains("TopSecretMergerPlan"));
        assert!(!summary_dbg.contains("/Confidential/"));
        assert!(summary_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn classify_restore_revocation_error_wipes_on_confirmed_revocation_and_deletion() {
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::CapabilityDenied(
                "verified capability access_mode `view_only` does not satisfy required `editable` mode"
                    .to_owned()
            )),
            Some("downgraded_view_only")
        );
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::Server {
                status: 403,
                code: "VIEW_ONLY_CONSTRAINT".to_owned(),
                message: "view only".to_owned(),
                retry_after_seconds: None,
            }),
            Some("downgraded_view_only")
        );
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::CapabilityDenied(
                "no active wrapped key envelope for device `dev_01`".to_owned()
            )),
            Some("revoked")
        );
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::CapabilityDenied(
                "workspace wrapped DEK is not active".to_owned()
            )),
            Some("revoked")
        );
        for code in [
            "FORBIDDEN",
            "NO_ROLE_ASSIGNMENT",
            "NO_ACTIVE_ROLE",
            "ROLE_INSUFFICIENT",
            "INSUFFICIENT_ROLE_PRIVILEGE",
            "EXPLICIT_ABAC_DENY",
            "ABAC_POLICY_NOT_SATISFIED",
            "WORKSPACE_MEMBERSHIP_REQUIRED",
            "DEVICE_REVOKED",
            "DEVICE_KEY_REVOKED",
            "DEVICE_ACCESS_DENIED",
            "ENVELOPE_REVOKED_AT_VERSION",
            "DPOP_DEVICE_REVOKED",
            "ACCOUNT_INACTIVE",
            "ACCOUNT_SUSPENDED",
            "ACCOUNT_REVOKED",
            "ACCOUNT_PERMANENTLY_REVOKED",
        ] {
            assert_eq!(
                classify_restore_revocation_error(&DesktopError::Server {
                    status: 403,
                    code: code.to_owned(),
                    message: "denied".to_owned(),
                    retry_after_seconds: None,
                }),
                Some("revoked"),
                "expected {code} to classify as revoked"
            );
        }
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::Server {
                status: 404,
                code: "NOT_FOUND".to_owned(),
                message: "not found".to_owned(),
                retry_after_seconds: None,
            }),
            Some("deleted")
        );
        // [H-3] Blanket `StorageError::NotFound` MUST NOT blindly trigger `.vdraft` wipe
        // (disambiguated via live server + manifest re-probe in `restore_document_draft_inner`).
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::Storage(StorageError::NotFound {
                workspace_id: "ws_1".to_owned(),
                blob_id: "blob_1".to_owned(),
            })),
            None
        );
    }

    #[test]
    fn classify_restore_revocation_error_preserves_draft_on_totp_and_transient_errors() {
        // CRITICAL: TOTP step-up 403s, DPoP mismatch 403s, 401, 429, 5xx, transport, lock, display,
        // and non-revocation CapabilityDenied -> NEVER wipe!
        for msg in [
            "document capability claim expired before commit; buffers purged",
            "capability claim has expired",
            "capability claim issued_at is in the future",
            "Ed25519 capability claim signature verification failed",
            "retrieval_nonce does not match expected nonce",
            "server capability verifying key does not match pinned TOFU key",
            "document wrapped under future wk_version 2 exceeding caller's active wk_version 1",
            "key_version mismatch between envelope and capability claim",
        ] {
            assert_eq!(
                classify_restore_revocation_error(&DesktopError::CapabilityDenied(msg.to_owned())),
                None,
                "non-revocation CapabilityDenied `{msg}` MUST NOT wipe local draft"
            );
        }
        for code in [
            "TOTP_ENROLLMENT_REQUIRED",
            "TOTP_STEP_UP_REQUIRED",
            "TOTP_STEP_UP_INVALID",
            "TOTP_STEP_UP_EXPIRED",
            "DPOP_DEVICE_MISMATCH",
            "DPOP_SESSION_DEVICE_MISMATCH",
        ] {
            assert_eq!(
                classify_restore_revocation_error(&DesktopError::Server {
                    status: 403,
                    code: code.to_owned(),
                    message: "step up".to_owned(),
                    retry_after_seconds: None,
                }),
                None,
                "403 {code} MUST NOT wipe local draft"
            );
        }
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::Server {
                status: 401,
                code: "UNAUTHORIZED".to_owned(),
                message: "expired".to_owned(),
                retry_after_seconds: None,
            }),
            None
        );
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::Server {
                status: 429,
                code: "RATE_LIMITED".to_owned(),
                message: "slow down".to_owned(),
                retry_after_seconds: Some(30),
            }),
            None
        );
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::Server {
                status: 503,
                code: "SERVICE_UNAVAILABLE".to_owned(),
                message: "down".to_owned(),
                retry_after_seconds: None,
            }),
            None
        );
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::Transport("timeout".to_owned())),
            None
        );
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::VaultLocked("locked".to_owned())),
            None
        );
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::SessionLocked("locked".to_owned())),
            None
        );
        assert_eq!(
            classify_restore_revocation_error(&DesktopError::SecurityPolicyViolation(
                "display protection lost".to_owned()
            )),
            None
        );
    }

    #[test]
    fn manifest_access_unavailable_error_fails_closed_on_transient_and_security_errors() {
        for code in [
            "NO_ROLE_ASSIGNMENT",
            "NO_ACTIVE_ROLE",
            "WORKSPACE_MEMBERSHIP_REQUIRED",
            "FORBIDDEN",
            "ROLE_INSUFFICIENT",
        ] {
            assert!(
                is_manifest_access_unavailable_error(&DesktopError::Server {
                    status: 403,
                    code: code.to_owned(),
                    message: "no manifest access".to_owned(),
                    retry_after_seconds: None,
                }),
                "share-only manifest 403 {code} should degrade to Unavailable"
            );
        }
        assert!(is_manifest_access_unavailable_error(
            &DesktopError::CapabilityDenied(
                "no active wrapped key envelope for workspace manifest".to_owned()
            )
        ));

        // Transient, auth, TOTP, lock, and security errors MUST NOT degrade to Unavailable.
        for err in [
            DesktopError::Server {
                status: 503,
                code: "SERVICE_UNAVAILABLE".to_owned(),
                message: "outage".to_owned(),
                retry_after_seconds: None,
            },
            DesktopError::Server {
                status: 429,
                code: "RATE_LIMITED".to_owned(),
                message: "slow down".to_owned(),
                retry_after_seconds: Some(5),
            },
            DesktopError::Server {
                status: 401,
                code: "UNAUTHORIZED".to_owned(),
                message: "expired".to_owned(),
                retry_after_seconds: None,
            },
            DesktopError::Server {
                status: 403,
                code: "TOTP_STEP_UP_REQUIRED".to_owned(),
                message: "totp".to_owned(),
                retry_after_seconds: None,
            },
            DesktopError::Transport("connection reset".to_owned()),
            DesktopError::VaultLocked("locked".to_owned()),
            DesktopError::SessionLocked("locked".to_owned()),
            DesktopError::SecurityPolicyViolation("display capture lost".to_owned()),
            DesktopError::CapabilityDenied("capability claim has expired".to_owned()),
        ] {
            assert!(
                !is_manifest_access_unavailable_error(&err),
                "error {err:?} must fail closed instead of degrading manifest gate to Unavailable"
            );
        }
    }

    #[test]
    fn validate_editor_kind_for_format_enforces_strict_compatibility() {
        assert!(
            validate_editor_kind_for_format(
                EditableDocumentFormat::Markdown,
                DraftEditorKind::MarkdownWiki
            )
            .is_ok()
        );
        assert!(
            validate_editor_kind_for_format(
                EditableDocumentFormat::Markdown,
                DraftEditorKind::Basic
            )
            .is_err()
        );
        assert!(
            validate_editor_kind_for_format(
                EditableDocumentFormat::Markdown,
                DraftEditorKind::RichOffice
            )
            .is_err()
        );

        assert!(
            validate_editor_kind_for_format(EditableDocumentFormat::Txt, DraftEditorKind::Basic)
                .is_ok()
        );
        assert!(
            validate_editor_kind_for_format(
                EditableDocumentFormat::Txt,
                DraftEditorKind::MarkdownWiki
            )
            .is_err()
        );
        assert!(
            validate_editor_kind_for_format(
                EditableDocumentFormat::Txt,
                DraftEditorKind::RichOffice
            )
            .is_err()
        );

        for ooxml in [
            EditableDocumentFormat::Docx,
            EditableDocumentFormat::Xlsx,
            EditableDocumentFormat::Pptx,
        ] {
            assert!(validate_editor_kind_for_format(ooxml, DraftEditorKind::Basic).is_ok());
            assert!(validate_editor_kind_for_format(ooxml, DraftEditorKind::RichOffice).is_ok());
            assert!(validate_editor_kind_for_format(ooxml, DraftEditorKind::MarkdownWiki).is_err());
        }
    }

    #[test]
    fn restore_response_debug_redacts_filename_and_virtual_path() {
        let now = Utc::now();
        let doc = OpenDocumentSessionDto {
            document_session_id: Uuid::nil(),
            workspace_id: "ws_1".to_owned(),
            resource_id: "doc_1".to_owned(),
            opaque_blob_id: "blob_1".to_owned(),
            key_version: 2,
            cipher_suite: "aes_256_gcm".to_owned(),
            claim_id: Uuid::nil(),
            server_key_id: "sk_1".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            watermark_required: false,
            watermark_label: None,
            original_filename: "SecretBoardAcquisition.docx".to_owned(),
            virtual_path: "/Executive/Confidential/SecretBoardAcquisition.docx".to_owned(),
            mime_hint: "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                .to_owned(),
            document_version: 3,
            plaintext_bytes: 128,
            plaintext_sha256: "00".repeat(32),
            created_at: now,
            modified_at: now,
            opened_at: now,
            claim_expires_at: now,
            key_wrapping_mode: None,
            wk_version: None,
            edit_lease: None,
        };
        let resp = RestoreDocumentDraftResponseDto {
            document: doc,
            draft_id: "drf_0000000000000000000000000000000000000000000000000000000000000000"
                .to_owned(),
            editor_kind: DraftEditorKind::Basic,
            dirty: true,
            live_version_changed: false,
            draft_saved_at: now,
            base_blob_id: Some("blob_1".to_owned()),
            base_blob_version: 3,
            base_key_version: 2,
            live_blob_id: "blob_1".to_owned(),
            live_document_version: 3,
            live_key_version: 2,
            editor_buffer: None,
            lok_session: None,
        };
        let dbg = format!("{resp:?}");
        assert!(!dbg.contains("SecretBoardAcquisition"));
        assert!(!dbg.contains("/Executive/Confidential/"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn story4_errors_fail_closed_in_manifest_unavailable_and_draft_revocation_classifiers() {
        use veil_cli::{
            ERR_AUDIT_ANCHORING_UNAVAILABLE, ERR_BLOB_ROLLBACK_DETECTED, ERR_COMMITMENT_CONFLICT,
            ERR_MANIFEST_ROLLBACK_DETECTED,
        };

        let cases = [
            DesktopError::security_verification(ERR_BLOB_ROLLBACK_DETECTED, "blob rollback"),
            DesktopError::security_verification(
                ERR_MANIFEST_ROLLBACK_DETECTED,
                "manifest rollback",
            ),
            DesktopError::Server {
                status: 409,
                code: ERR_COMMITMENT_CONFLICT.to_owned(),
                message: "commitment conflict".to_owned(),
                retry_after_seconds: None,
            },
            DesktopError::Server {
                status: 503,
                code: ERR_AUDIT_ANCHORING_UNAVAILABLE.to_owned(),
                message: "audit anchoring unavailable".to_owned(),
                retry_after_seconds: None,
            },
        ];

        for err in &cases {
            assert!(
                !is_manifest_access_unavailable_error(err),
                "Story 4 error `{}` must NEVER be degraded as manifest unavailable",
                err.ipc_code()
            );
            assert_eq!(
                classify_restore_revocation_error(err),
                None,
                "Story 4 error `{}` must NEVER be misclassified as draft revocation (would wipe user draft!)",
                err.ipc_code()
            );
        }
    }
}
