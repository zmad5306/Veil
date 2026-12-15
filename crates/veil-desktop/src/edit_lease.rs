//! Zero-knowledge desktop advisory edit-lease IPC commands and background
//! renewal heartbeat manager (GitHub Issue #194).
//!
//! # Security & Zero-Knowledge Invariants
//! - All request DTOs derive [`Deserialize`] ONLY (never [`Serialize`]), enforce
//!   `#[serde(deny_unknown_fields)]`, contain ZERO inline `passphrase` fields,
//!   and implement redacted [`fmt::Debug`].
//! - All response DTOs expose strictly opaque metadata (`workspace_id`,
//!   `resource_id`, `holder_user_id`, `is_self`, `acquired_at`, `expires_at`).
//!   `lease_token` is NEVER exposed to `WebView` IPC payloads or logs, and ZERO
//!   filenames, virtual paths, or document titles ever touch `veil-server`.
//! - Every `.await` in IPC commands is bracketed BEFORE and AFTER (on both `Ok`
//!   and `Err` paths) by [`ContinuityGuard`], enforcing `expected_session_id`,
//!   workspace-switch epoch, OS display-capture protection, and (for
//!   `force == true`) fresh TOTP step-up verification.
//! - [`EditLeaseManager`] strictly obeys leaf-mutex discipline: its internal
//!   mutex is NEVER acquired while holding `DesktopAppState::session` or
//!   `DesktopAppState::active_documents`, is NEVER held across `.await`, and
//!   NEVER calls back into [`DesktopAppState`] while held.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tauri::State;
use tokio::sync::oneshot;
use uuid::Uuid;
use veil_cli::{
    CliClock, CliError, DocumentEditLeaseResponseDto, EditLeaseEntryDto, LocalSession,
    ReleaseEditLeaseResponseDto, UnlockedDeviceKeypair, VeilApiClient,
    WorkspaceEditLeasesResponseDto,
};
use veil_core::crypto::sha256_digest;
use veil_core::{
    MAX_EDIT_LEASE_TTL_SECS, MIN_EDIT_LEASE_TTL_SECS, ResourceId, WorkspaceId,
    is_workspace_manifest_resource_id,
};
use veil_crypto::{CryptoError, PurgeRegistry, Purgeable as _, SharedSecretHandle};

use crate::display_protection::DisplayProtectionManager;
use crate::error::DesktopError;
use crate::state::{DesktopAppState, map_dpop_missing_to_vault_locked};
use crate::workspace_keys::{ContinuityGuard, snapshot_session};

/// Default quiet background lease-renewal heartbeat interval (~45s against the 120s server TTL).
pub const DEFAULT_EDIT_LEASE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(45);

/// Minimum allowed heartbeat interval (used by deterministic integration tests).
pub const MIN_EDIT_LEASE_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(10);

/// Maximum allowed heartbeat interval.
pub const MAX_EDIT_LEASE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(300);

/// Upper bound on best-effort open-time `POST .../edit-lease` so a degraded or slow
/// lease endpoint never blocks document open indefinitely.
pub const OPEN_EDIT_LEASE_TIMEOUT: Duration = Duration::from_secs(3);

/// Upper bound on a single background lease-renewal HTTP call.
pub const LEASE_HEARTBEAT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on detached best-effort `DELETE .../edit-lease` calls on live-session close
/// or display-protection loss.
pub const LEASE_RELEASE_TIMEOUT: Duration = Duration::from_millis(1_500);

/// Upper bound on pre-purge best-effort `DELETE .../edit-lease` during `approve_window_close`.
pub const WINDOW_CLOSE_LEASE_RELEASE_TIMEOUT: Duration = Duration::from_millis(750);

/// Maximum accepted `limit` for `list_workspace_edit_leases`, matching `veil-server`.
pub const MAX_WORKSPACE_EDIT_LEASES_LIMIT: u32 = 500;

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct ScopedPurgeGuard {
    registry: PurgeRegistry,
}

impl ScopedPurgeGuard {
    fn new(registry: PurgeRegistry) -> Self {
        Self { registry }
    }
}

impl Drop for ScopedPurgeGuard {
    fn drop(&mut self) {
        let _ = self.registry.on_file_close();
    }
}

// ---------------------------------------------------------------------------
// Strict IPC Request DTOs (`Deserialize` ONLY, `deny_unknown_fields`, Redacted Debug)
// ---------------------------------------------------------------------------

/// Request payload for `acquire_document_edit_lease` (`Deserialize` ONLY — NEVER `Serialize`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcquireDocumentEditLeaseRequest {
    /// Opaque workspace identifier owning the document.
    pub workspace_id: String,
    /// Opaque non-manifest document resource identifier.
    pub resource_id: String,
    /// Optional requested lease TTL in seconds (`30..=300`; defaults to `120` on server).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    /// Optional active desktop session identifier pin to guard against mid-flight session swaps.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for AcquireDocumentEditLeaseRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcquireDocumentEditLeaseRequest")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("ttl_secs", &self.ttl_secs)
            .field("expected_session_id", &self.expected_session_id)
            .finish()
    }
}

/// Request payload for `release_document_edit_lease` (`Deserialize` ONLY — NEVER `Serialize`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseDocumentEditLeaseRequest {
    /// Opaque workspace identifier owning the document.
    pub workspace_id: String,
    /// Opaque non-manifest document resource identifier.
    pub resource_id: String,
    /// When `true`, requests administrative force-release of another user's active lease
    /// (requires Workspace `Owner` or `Admin` and fresh TOTP step-up verification).
    #[serde(default)]
    pub force: bool,
    /// Optional active desktop session identifier pin to guard against mid-flight session swaps.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for ReleaseDocumentEditLeaseRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReleaseDocumentEditLeaseRequest")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("force", &self.force)
            .field("expected_session_id", &self.expected_session_id)
            .finish()
    }
}

/// Request payload for `list_workspace_edit_leases` (`Deserialize` ONLY — NEVER `Serialize`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListWorkspaceEditLeasesRequest {
    /// Opaque workspace identifier to query active presence badges for.
    pub workspace_id: String,
    /// Optional bounded page size (`1..=500`; defaults to `200` on server).
    #[serde(default)]
    pub limit: Option<u32>,
    /// Optional active desktop session identifier pin to guard against mid-flight session swaps.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for ListWorkspaceEditLeasesRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListWorkspaceEditLeasesRequest")
            .field("workspace_id", &self.workspace_id)
            .field("limit", &self.limit)
            .field("expected_session_id", &self.expected_session_id)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Strictly Non-Secret IPC Response DTOs (ZERO `lease_token`, ZERO filenames)
// ---------------------------------------------------------------------------

/// Strictly non-secret advisory edit-lease summary exposed to the `WebView`.
///
/// Structurally omits `lease_token` and `holder_device_id` so server tokens and
/// device internals can never cross the IPC boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentEditLeaseDto {
    /// `true` if this desktop device acquired or renewed the advisory edit lease;
    /// `false` if another active user/device currently holds it.
    pub acquired: bool,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque non-manifest resource identifier.
    pub resource_id: String,
    /// Opaque user identifier of the active lease holder.
    pub holder_user_id: String,
    /// `true` iff the active lease is held by this caller's own `(user_id, device_id)`.
    pub is_self: bool,
    /// UTC timestamp when the active lease was initially acquired.
    pub acquired_at: DateTime<Utc>,
    /// UTC timestamp when the active lease expires unless renewed.
    pub expires_at: DateTime<Utc>,
}

impl From<DocumentEditLeaseResponseDto> for DocumentEditLeaseDto {
    fn from(resp: DocumentEditLeaseResponseDto) -> Self {
        // Explicitly drop `resp.lease_token` (`SecretText` zeroizes on drop) — NEVER sent to WebView.
        Self {
            acquired: resp.acquired,
            workspace_id: resp.workspace_id,
            resource_id: resp.resource_id,
            holder_user_id: resp.holder_user_id,
            is_self: resp.is_self,
            acquired_at: resp.acquired_at,
            expires_at: resp.expires_at,
        }
    }
}

/// Strictly opaque active edit-lease entry for Workspace Hub presence badges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEditLeaseEntryDto {
    /// Opaque non-manifest resource identifier matched client-side against decrypted manifest entries.
    pub resource_id: String,
    /// Opaque user identifier of the active lease holder.
    pub holder_user_id: String,
    /// `true` iff held by the caller's own `(user_id, device_id)`.
    pub is_self: bool,
    /// UTC timestamp when the active lease was initially acquired.
    pub acquired_at: DateTime<Utc>,
    /// UTC timestamp when the active lease expires unless renewed.
    pub expires_at: DateTime<Utc>,
}

impl From<EditLeaseEntryDto> for WorkspaceEditLeaseEntryDto {
    fn from(entry: EditLeaseEntryDto) -> Self {
        Self {
            resource_id: entry.resource_id,
            holder_user_id: entry.holder_user_id,
            is_self: entry.is_self,
            acquired_at: entry.acquired_at,
            expires_at: entry.expires_at,
        }
    }
}

/// Strictly opaque active edit-lease listing for a workspace (`list_workspace_edit_leases`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEditLeasesDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Active non-expired edit leases ordered by `resource_id ASC`.
    pub leases: Vec<WorkspaceEditLeaseEntryDto>,
    /// `true` if more active leases exist beyond the requested `limit`.
    pub truncated: bool,
}

impl From<WorkspaceEditLeasesResponseDto> for WorkspaceEditLeasesDto {
    fn from(resp: WorkspaceEditLeasesResponseDto) -> Self {
        Self {
            workspace_id: resp.workspace_id,
            leases: resp
                .leases
                .into_iter()
                .map(WorkspaceEditLeaseEntryDto::from)
                .collect(),
            truncated: resp.truncated,
        }
    }
}

/// Response returned by `release_document_edit_lease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseDocumentEditLeaseResponseDto {
    /// `true` if an active lease was removed on `veil-server`.
    pub released: bool,
    /// Echoes whether administrative `force=true` release was performed.
    pub forced: bool,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque non-manifest resource identifier.
    pub resource_id: String,
    /// Opaque user identifier of the previous active lease holder when `released == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_holder_user_id: Option<String>,
}

impl From<ReleaseEditLeaseResponseDto> for ReleaseDocumentEditLeaseResponseDto {
    fn from(resp: ReleaseEditLeaseResponseDto) -> Self {
        Self {
            released: resp.released,
            forced: resp.forced,
            workspace_id: resp.workspace_id,
            resource_id: resp.resource_id,
            previous_holder_user_id: resp.previous_holder_user_id,
        }
    }
}

// ---------------------------------------------------------------------------
// Background Lease Heartbeat & Teardown Manager
// ---------------------------------------------------------------------------

struct ActiveLeaseEntry {
    session_id: Uuid,
    workspace_id: WorkspaceId,
    resource_id: ResourceId,
    generation: u64,
    cancel_tx: Option<oneshot::Sender<()>>,
    task_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ActiveLeaseEntry {
    fn cancel_and_abort(mut self) {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task_handle.take() {
            handle.abort();
        }
    }

    fn cancel_and_take_handle(mut self) -> Option<tokio::task::JoinHandle<()>> {
        if let Some(tx) = self.cancel_tx.take() {
            let _ = tx.send(());
        }
        let handle = self.task_handle.take();
        if let Some(ref h) = handle {
            h.abort();
        }
        handle
    }
}

/// Weak state-update callback invoked by a background heartbeat (with ZERO
/// [`EditLeaseManager`] locks held) whenever `summary.edit_lease` changes due to
/// renewal, takeover/conflict, or terminal `401`/`403`/`404` lease loss (`M-6`).
pub(crate) type EditLeaseUpdateCallback =
    Arc<dyn Fn(Uuid, Uuid, Option<DocumentEditLeaseDto>) + Send + Sync>;

#[derive(Default)]
struct EditLeaseManagerInner {
    next_generation: u64,
    /// Monotonic counter incremented inside [`EditLeaseManager::cancel_all_and_abort_pending_releases`]
    /// to close the track-after-spawn TOCTOU window (`H-2`).
    purge_epoch: u64,
    active_by_doc: BTreeMap<Uuid, ActiveLeaseEntry>,
    pending_release_handles: Vec<tokio::task::AbortHandle>,
}

/// Parameters required to start a quiet background lease-renewal heartbeat bound
/// strictly to `(session_id, document_session_id, generation)`.
pub(crate) struct StartEditLeaseHeartbeatParams {
    pub(crate) session_id: Uuid,
    pub(crate) document_session_id: Uuid,
    pub(crate) workspace_id: WorkspaceId,
    pub(crate) resource_id: ResourceId,
    pub(crate) session_handle: SharedSecretHandle<LocalSession>,
    pub(crate) dpop_api: VeilApiClient,
    pub(crate) vault_handle: SharedSecretHandle<UnlockedDeviceKeypair>,
    pub(crate) clock: CliClock,
    pub(crate) display_protection: Option<Arc<DisplayProtectionManager>>,
    pub(crate) on_lease_updated: Option<EditLeaseUpdateCallback>,
}

/// Leaf-mutex manager owned directly by [`DesktopAppState`] that drives quiet
/// background lease-renewal heartbeats and deterministic cancellation/refcounting
/// across all document-close and session-purge teardown paths.
pub(crate) struct EditLeaseManager {
    heartbeat_interval: Duration,
    inner: Mutex<EditLeaseManagerInner>,
}

impl fmt::Debug for EditLeaseManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = lock_unpoisoned(&self.inner).active_by_doc.len();
        f.debug_struct("EditLeaseManager")
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("active_heartbeats", &count)
            .finish()
    }
}

impl EditLeaseManager {
    /// Creates a new manager with `heartbeat_interval` clamped to
    /// `[MIN_EDIT_LEASE_HEARTBEAT_INTERVAL, MAX_EDIT_LEASE_HEARTBEAT_INTERVAL]`.
    #[must_use]
    pub(crate) fn new(heartbeat_interval: Duration) -> Self {
        let clamped = heartbeat_interval.clamp(
            MIN_EDIT_LEASE_HEARTBEAT_INTERVAL,
            MAX_EDIT_LEASE_HEARTBEAT_INTERVAL,
        );
        Self {
            heartbeat_interval: clamped,
            inner: Mutex::new(EditLeaseManagerInner::default()),
        }
    }

    /// Returns the number of currently tracked leased document heartbeats.
    #[must_use]
    pub(crate) fn active_heartbeat_count(&self) -> usize {
        lock_unpoisoned(&self.inner).active_by_doc.len()
    }

    /// Snapshots the current monotonic emergency-purge epoch strictly BEFORE
    /// spawning a detached best-effort release task (`H-2`).
    #[must_use]
    pub(crate) fn current_purge_epoch(&self) -> u64 {
        lock_unpoisoned(&self.inner).purge_epoch
    }

    /// Starts (or replaces) a quiet background lease-renewal heartbeat for
    /// `(session_id, document_session_id)` and returns its monotonic generation.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn start_heartbeat(self: &Arc<Self>, params: StartEditLeaseHeartbeatParams) -> u64 {
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let doc_id = params.document_session_id;
        let expected_session_id = params.session_id;
        let workspace_id = params.workspace_id;
        let resource_id = params.resource_id;
        let heartbeat_interval = self.heartbeat_interval;

        let (my_generation, replaced_entry) = {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.next_generation = guard.next_generation.wrapping_add(1).max(1);
            let generation = guard.next_generation;
            let replaced = guard.active_by_doc.insert(
                doc_id,
                ActiveLeaseEntry {
                    session_id: expected_session_id,
                    workspace_id: workspace_id.clone(),
                    resource_id: resource_id.clone(),
                    generation,
                    cancel_tx: Some(cancel_tx),
                    task_handle: None,
                },
            );
            (generation, replaced)
        };

        if let Some(prev) = replaced_entry {
            prev.cancel_and_abort();
        }

        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let weak_mgr: Weak<Self> = Arc::downgrade(self);
            let session_handle = params.session_handle;
            let dpop_api = params.dpop_api;
            let vault_handle = params.vault_handle;
            let clock = params.clock;
            let display_protection = params.display_protection;
            let on_lease_updated = params.on_lease_updated;

            let join_handle = rt.spawn(async move {
                let mut immediate_retry = false;
                let mut consecutive_immediate_retries: u8 = 0;
                loop {
                    if immediate_retry {
                        immediate_retry = false;
                        if cancel_rx.try_recv().is_ok() {
                            break;
                        }
                    } else {
                        consecutive_immediate_retries = 0;
                        tokio::select! {
                            biased;
                            _ = &mut cancel_rx => break,
                            () = tokio::time::sleep(heartbeat_interval) => {}
                        }
                    }

                    let Some(mgr) = weak_mgr.upgrade() else {
                        break;
                    };
                    if !mgr.is_generation_current(doc_id, expected_session_id, my_generation) {
                        break;
                    }
                    if display_protection.as_ref().is_some_and(|dp| {
                        dp.ensure_sensitive_document_access_allowed().is_err()
                    }) {
                        mgr.clear_if_generation(doc_id, my_generation);
                        if let Some(ref cb) = on_lease_updated {
                            cb(expected_session_id, doc_id, None);
                        }
                        break;
                    }
                    if vault_handle.is_purged() {
                        mgr.clear_if_generation(doc_id, my_generation);
                        if let Some(ref cb) = on_lease_updated {
                            cb(expected_session_id, doc_id, None);
                        }
                        break;
                    }

                    // M-5: Build and DPoP-sign the HTTP request synchronously inside
                    // `session_handle.with_lock` so ZERO bare `SecretText` bearer token
                    // copies exist across `.await` and no unhooked `PurgeRegistry` is created.
                    let prepared_attempt = session_handle.with_lock(|sess| {
                        if sess.is_purged()
                            || sess.access_token.is_empty()
                            || (clock)() >= sess.access_expires_at
                        {
                            None
                        } else {
                            let token_digest =
                                sha256_digest(sess.access_token.expose_secret().as_bytes());
                            let prepared = dpop_api.prepare_acquire_document_edit_lease(
                                &sess.access_token,
                                &workspace_id,
                                &resource_id,
                                None,
                            );
                            Some((token_digest, prepared))
                        }
                    });
                    let Some((sent_token_digest, prepared_res)) = prepared_attempt else {
                        mgr.clear_if_generation(doc_id, my_generation);
                        if let Some(ref cb) = on_lease_updated {
                            cb(expected_session_id, doc_id, None);
                        }
                        break;
                    };
                    let prepared = match prepared_res {
                        Ok(req) => req,
                        Err(CliError::Crypto(CryptoError::SecretPurged)) => {
                            mgr.clear_if_generation(doc_id, my_generation);
                            if let Some(ref cb) = on_lease_updated {
                                cb(expected_session_id, doc_id, None);
                            }
                            break;
                        }
                        Err(_) => {
                            tracing::debug!(
                                document_session_id = %doc_id,
                                workspace_id = %workspace_id,
                                resource_id = %resource_id,
                                "transient error preparing edit lease heartbeat; will retry next tick"
                            );
                            continue;
                        }
                    };

                    let res = tokio::time::timeout(
                        LEASE_HEARTBEAT_REQUEST_TIMEOUT,
                        dpop_api.execute_prepared_acquire_document_edit_lease(prepared),
                    )
                    .await;

                    if !mgr.is_generation_current(doc_id, expected_session_id, my_generation) {
                        break;
                    }
                    if display_protection.as_ref().is_some_and(|dp| {
                        dp.ensure_sensitive_document_access_allowed().is_err()
                    }) || vault_handle.is_purged()
                        || session_handle.is_purged()
                    {
                        mgr.clear_if_generation(doc_id, my_generation);
                        if let Some(ref cb) = on_lease_updated {
                            cb(expected_session_id, doc_id, None);
                        }
                        break;
                    }

                    match res {
                        Ok(Ok(dto)) if dto.acquired && dto.is_self => {
                            if let Some(ref cb) = on_lease_updated {
                                cb(
                                    expected_session_id,
                                    doc_id,
                                    Some(DocumentEditLeaseDto::from(dto)),
                                );
                            }
                            tracing::debug!(
                                document_session_id = %doc_id,
                                workspace_id = %workspace_id,
                                resource_id = %resource_id,
                                "renewed advisory document edit lease"
                            );
                        }
                        Ok(Ok(conflict)) => {
                            // Lease lost (e.g., force-released by admin and acquired by
                            // another collaborator): update local summary and stop cleanly.
                            if let Some(ref cb) = on_lease_updated {
                                cb(
                                    expected_session_id,
                                    doc_id,
                                    Some(DocumentEditLeaseDto::from(conflict)),
                                );
                            }
                            mgr.clear_if_generation(doc_id, my_generation);
                            break;
                        }
                        Ok(Err(CliError::Server {
                            status: 401,
                            ref code,
                            ..
                        })) if code.eq_ignore_ascii_case("DPOP_CLOCK_SKEW_EXCEEDED") => {
                            // `execute_prepared_acquire_document_edit_lease` calibrated clock
                            // offset from server metadata; retry on next tick or once now.
                            if consecutive_immediate_retries < 1 {
                                consecutive_immediate_retries =
                                    consecutive_immediate_retries.saturating_add(1);
                                immediate_retry = true;
                            }
                        }
                        Ok(Err(CliError::Server {
                            status: 401,
                            ref code,
                            ..
                        })) if code.eq_ignore_ascii_case("SESSION_INVALID")
                            || code.eq_ignore_ascii_case("SESSION_EXPIRED") =>
                        {
                            // M-7: Distinguish benign concurrent `refresh_session()` token
                            // rotation from genuine server-side session revocation/expiry.
                            let token_rotated = |handle: &SharedSecretHandle<LocalSession>| -> bool {
                                handle.with_lock(|sess| {
                                    !sess.is_purged()
                                        && !sess.access_token.is_empty()
                                        && (clock)() < sess.access_expires_at
                                        && sha256_digest(sess.access_token.expose_secret().as_bytes())
                                            != sent_token_digest
                                })
                            };
                            let mut rotated = token_rotated(&session_handle);
                            if !rotated
                                && session_handle.with_lock(|sess| {
                                    !sess.is_purged()
                                        && !sess.access_token.is_empty()
                                        && (clock)() < sess.access_expires_at
                                })
                            {
                                // Allow an in-flight `refresh_session()` commit to land before
                                // declaring the 401 terminal.
                                tokio::select! {
                                    biased;
                                    _ = &mut cancel_rx => break,
                                    () = tokio::time::sleep(Duration::from_millis(50)) => {}
                                }
                                if !mgr.is_generation_current(
                                    doc_id,
                                    expected_session_id,
                                    my_generation,
                                ) {
                                    break;
                                }
                                rotated = token_rotated(&session_handle);
                            }
                            if rotated {
                                tracing::debug!(
                                    document_session_id = %doc_id,
                                    workspace_id = %workspace_id,
                                    resource_id = %resource_id,
                                    "edit lease heartbeat raced session token rotation; retrying with fresh access token"
                                );
                                if consecutive_immediate_retries < 2 {
                                    consecutive_immediate_retries =
                                        consecutive_immediate_retries.saturating_add(1);
                                    immediate_retry = true;
                                }
                                continue;
                            }
                            if let Some(ref cb) = on_lease_updated {
                                cb(expected_session_id, doc_id, None);
                            }
                            mgr.clear_if_generation(doc_id, my_generation);
                            break;
                        }
                        Ok(Err(
                            CliError::Server {
                                status: 401 | 403 | 404,
                                ..
                            }
                            | CliError::Crypto(CryptoError::SecretPurged),
                        )) => {
                            if let Some(ref cb) = on_lease_updated {
                                cb(expected_session_id, doc_id, None);
                            }
                            mgr.clear_if_generation(doc_id, my_generation);
                            break;
                        }
                        Ok(Err(_)) | Err(_) => {
                            tracing::debug!(
                                document_session_id = %doc_id,
                                workspace_id = %workspace_id,
                                resource_id = %resource_id,
                                "transient error renewing edit lease; will retry next tick"
                            );
                        }
                    }
                }
            });

            let abort_immediately = {
                let mut guard = lock_unpoisoned(&self.inner);
                if let Some(entry) = guard.active_by_doc.get_mut(&doc_id)
                    && entry.generation == my_generation
                {
                    entry.task_handle = Some(join_handle);
                    None
                } else {
                    Some(join_handle)
                }
            };
            if let Some(stale_handle) = abort_immediately {
                stale_handle.abort();
            }
        }

        my_generation
    }

    /// Returns `true` iff `doc_id` is still tracked for `(session_id, generation)`.
    #[must_use]
    pub(crate) fn is_generation_current(
        &self,
        doc_id: Uuid,
        session_id: Uuid,
        generation: u64,
    ) -> bool {
        lock_unpoisoned(&self.inner)
            .active_by_doc
            .get(&doc_id)
            .is_some_and(|e| e.session_id == session_id && e.generation == generation)
    }

    /// Removes `doc_id` ONLY if its current generation matches `generation` (called
    /// from inside the terminating heartbeat task itself).
    fn clear_if_generation(&self, doc_id: Uuid, generation: u64) {
        let mut guard = lock_unpoisoned(&self.inner);
        if guard
            .active_by_doc
            .get(&doc_id)
            .is_some_and(|e| e.generation == generation)
        {
            let _ = guard.active_by_doc.remove(&doc_id);
        }
    }

    /// Synchronously cancels and removes `doc_id` ONLY if its generation matches `generation`.
    pub(crate) fn cancel_document_if_generation(&self, doc_id: Uuid, generation: u64) {
        let removed = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard
                .active_by_doc
                .get(&doc_id)
                .is_some_and(|e| e.generation == generation)
            {
                guard.active_by_doc.remove(&doc_id)
            } else {
                None
            }
        };
        if let Some(entry) = removed {
            entry.cancel_and_abort();
        }
    }

    /// Synchronously removes and cancels the heartbeat for `doc_id`.
    ///
    /// Returns `Some((session_id, workspace_id, resource_id))` ONLY when `doc_id` held
    /// an active lease AND no remaining open tab in `active_by_doc` shares the same
    /// `(session_id, workspace_id, resource_id)`.
    pub(crate) fn on_document_closed(
        &self,
        doc_id: Uuid,
    ) -> Option<(Uuid, WorkspaceId, ResourceId)> {
        let (removed, has_sibling_holder) = {
            let mut guard = lock_unpoisoned(&self.inner);
            let entry = guard.active_by_doc.remove(&doc_id)?;
            let sibling = guard.active_by_doc.values().any(|other| {
                other.session_id == entry.session_id
                    && other.workspace_id == entry.workspace_id
                    && other.resource_id == entry.resource_id
            });
            (entry, sibling)
        };
        let release_target = (!has_sibling_holder).then(|| {
            (
                removed.session_id,
                removed.workspace_id.clone(),
                removed.resource_id.clone(),
            )
        });
        removed.cancel_and_abort();
        release_target
    }

    /// Cancels all active heartbeats matching `(session_id, workspace_id, resource_id)`
    /// synchronously (returning the aborted task handles so async callers can drain any
    /// mid-poll tick strictly before issuing `DELETE .../edit-lease`).
    pub(crate) fn cancel_resource_for_session_returning_handles(
        &self,
        session_id: Uuid,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let removed: Vec<ActiveLeaseEntry> = {
            let mut guard = lock_unpoisoned(&self.inner);
            let matching_ids: Vec<Uuid> = guard
                .active_by_doc
                .iter()
                .filter_map(|(doc_id, entry)| {
                    (entry.session_id == session_id
                        && entry.workspace_id == *workspace_id
                        && entry.resource_id == *resource_id)
                        .then_some(*doc_id)
                })
                .collect();
            matching_ids
                .into_iter()
                .filter_map(|doc_id| guard.active_by_doc.remove(&doc_id))
                .collect()
        };
        removed
            .into_iter()
            .filter_map(ActiveLeaseEntry::cancel_and_take_handle)
            .collect()
    }

    /// Cancels all active heartbeats matching `(session_id, workspace_id, resource_id)`
    /// synchronously so no background tick can re-acquire the lease.
    pub(crate) fn cancel_resource_for_session(
        &self,
        session_id: Uuid,
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
    ) {
        let _ = self.cancel_resource_for_session_returning_handles(
            session_id,
            workspace_id,
            resource_id,
        );
    }

    /// Cancels ALL active heartbeats synchronously and returns deduplicated
    /// `(session_id, workspace_id, resource_id)` tuples for bounded best-effort release.
    pub(crate) fn cancel_all_and_take_unique_resources(
        &self,
    ) -> Vec<(Uuid, WorkspaceId, ResourceId)> {
        let drained: Vec<ActiveLeaseEntry> = {
            let mut guard = lock_unpoisoned(&self.inner);
            let entries = std::mem::take(&mut guard.active_by_doc);
            entries.into_values().collect()
        };
        let mut seen: BTreeSet<(Uuid, String, String)> = BTreeSet::new();
        let mut unique = Vec::new();
        for entry in drained {
            let key = (
                entry.session_id,
                entry.workspace_id.as_str().to_owned(),
                entry.resource_id.as_str().to_owned(),
            );
            if seen.insert(key) {
                unique.push((
                    entry.session_id,
                    entry.workspace_id.clone(),
                    entry.resource_id.clone(),
                ));
            }
            entry.cancel_and_abort();
        }
        unique
    }

    /// Synchronously cancels ALL active heartbeats, increments `purge_epoch` (`H-2`),
    /// AND aborts ALL in-flight detached release tasks (used during immediate session
    /// purge / emergency RAM scrub).
    pub(crate) fn cancel_all_and_abort_pending_releases(&self) {
        let (drained_entries, pending_handles) = {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.purge_epoch = guard.purge_epoch.saturating_add(1);
            let entries = std::mem::take(&mut guard.active_by_doc);
            let handles = std::mem::take(&mut guard.pending_release_handles);
            (entries, handles)
        };
        for entry in drained_entries.into_values() {
            entry.cancel_and_abort();
        }
        for handle in pending_handles {
            handle.abort();
        }
    }

    /// Tracks an in-flight detached release task's [`tokio::task::AbortHandle`] ONLY IF
    /// `purge_epoch` still equals `expected_epoch` AND `token_purged == false` (`H-2`).
    ///
    /// Otherwise immediately aborts `abort_handle` without storing it so a concurrent
    /// emergency RAM purge between `rt.spawn` and tracking can never leak a detached task.
    pub(crate) fn track_pending_release_if_epoch(
        &self,
        abort_handle: tokio::task::AbortHandle,
        expected_epoch: u64,
        token_purged: bool,
    ) -> bool {
        let mut guard = lock_unpoisoned(&self.inner);
        if token_purged || guard.purge_epoch != expected_epoch {
            drop(guard);
            abort_handle.abort();
            return false;
        }
        guard.pending_release_handles.retain(|h| !h.is_finished());
        guard.pending_release_handles.push(abort_handle);
        true
    }
}

impl Drop for EditLeaseManager {
    fn drop(&mut self) {
        self.cancel_all_and_abort_pending_releases();
    }
}

// ---------------------------------------------------------------------------
// Pre-Flight Validation Helpers
// ---------------------------------------------------------------------------

fn validate_non_manifest_target(
    raw_workspace_id: &str,
    raw_resource_id: &str,
) -> Result<(WorkspaceId, ResourceId), DesktopError> {
    let ws_id = WorkspaceId::new(raw_workspace_id.trim())?;
    let res_id = ResourceId::new(raw_resource_id.trim())?;
    if is_workspace_manifest_resource_id(res_id.as_str()) {
        return Err(DesktopError::InvalidInput(format!(
            "resource_id `{}` is reserved for workspace manifests and cannot hold edit leases",
            res_id.as_str()
        )));
    }
    Ok((ws_id, res_id))
}

// ---------------------------------------------------------------------------
// Typed Tauri IPC Commands & Testable `*_inner` Implementations
// ---------------------------------------------------------------------------

/// Testable implementation of [`acquire_document_edit_lease`].
///
/// Enforces pre-flight validation, `expected_session_id`, OS display-capture protection,
/// workspace-switch/display-purge epochs, RAM-only `DPoP` vault transport (`VaultLocked`
/// when locked), and [`ContinuityGuard::verify_session_and_display`] strictly BEFORE and
/// AFTER every `.await` (on both `Ok` and `Err` paths).
pub async fn acquire_document_edit_lease_inner(
    state: &DesktopAppState,
    request: AcquireDocumentEditLeaseRequest,
) -> Result<DocumentEditLeaseDto, DesktopError> {
    let (core_ws_id, resource_id) =
        validate_non_manifest_target(&request.workspace_id, &request.resource_id)?;
    if let Some(ttl) = request.ttl_secs
        && !(MIN_EDIT_LEASE_TTL_SECS..=MAX_EDIT_LEASE_TTL_SECS).contains(&ttl)
    {
        return Err(DesktopError::InvalidInput(format!(
            "ttl_secs must be between {MIN_EDIT_LEASE_TTL_SECS} and {MAX_EDIT_LEASE_TTL_SECS}"
        )));
    }

    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());
    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;
    let guard = ContinuityGuard {
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    };

    guard.verify_session_and_display(state)?;
    let api_res = state
        .require_dpop_or_legacy_api_client(guard.active_session_id)
        .await;
    guard.verify_session_and_display(state)?;
    let dpop_api = api_res?;

    guard.verify_session_and_display(state)?;
    let mut session_snapshot = snapshot_session(&session_handle)?;
    let resp_res = dpop_api
        .acquire_document_edit_lease(
            &session_snapshot.access_token,
            &core_ws_id,
            &resource_id,
            request.ttl_secs,
        )
        .await;
    session_snapshot.purge();
    guard.verify_session_and_display(state)?;

    let resp = resp_res.map_err(map_dpop_missing_to_vault_locked)?;
    let dto = DocumentEditLeaseDto::from(resp);
    state.sync_edit_lease_for_open_documents(
        guard.active_session_id,
        &core_ws_id,
        &resource_id,
        &dto,
    );
    Ok(dto)
}

/// Testable implementation of [`release_document_edit_lease`].
///
/// - When `request.force == false`: enforces [`ContinuityGuard::verify_session_and_display`]
///   before and after every `.await`, cancels any active background heartbeat(s) for
///   `(active_session_id, workspace_id, resource_id)` strictly BEFORE dispatching `DELETE`,
///   and unconditionally clears local heartbeat and `summary.edit_lease` state on completion
///   (even if the server returns `released == false`) so no stale heartbeat can re-acquire it.
/// - When `request.force == true`: enforces fresh TOTP step-up verification via
///   [`ContinuityGuard::verify`] before every `.await` (failing closed with
///   [`DesktopError::TotpRequired`] if missing), forwards `X-Veil-Step-Up`, re-verifies
///   [`ContinuityGuard::verify_session_and_display`] post-commit after `DELETE` returns, and
///   clears matching local state when `resp.released == true`.
pub async fn release_document_edit_lease_inner(
    state: &DesktopAppState,
    request: ReleaseDocumentEditLeaseRequest,
) -> Result<ReleaseDocumentEditLeaseResponseDto, DesktopError> {
    let (core_ws_id, resource_id) =
        validate_non_manifest_target(&request.workspace_id, &request.resource_id)?;

    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());
    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;
    let guard = ContinuityGuard {
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    };

    let verify_continuity = |app_state: &DesktopAppState| -> Result<(), DesktopError> {
        if request.force {
            guard.verify(app_state)
        } else {
            guard.verify_session_and_display(app_state)
        }
    };

    verify_continuity(state)?;
    let api_res = state
        .require_dpop_or_legacy_api_client(guard.active_session_id)
        .await;
    verify_continuity(state)?;
    let dpop_api = api_res?;

    verify_continuity(state)?;
    if request.force {
        let has_step_up = session_handle.with_lock(|s| s.step_up_token.is_some());
        if !has_step_up {
            return Err(DesktopError::TotpRequired(
                "fresh TOTP step-up verification is required to release another user's edit lock"
                    .to_owned(),
            ));
        }
    }

    // Cancel and drain any local renewal heartbeat strictly BEFORE dispatching `DELETE`
    // (on both `force == false` and `force == true` when this device also holds a matching
    // local heartbeat) so no background tick can race in-flight response latency and
    // silently re-acquire the lease on `veil-server`.
    let aborted_handles = state.cancel_edit_lease_heartbeats_for_resource(
        guard.active_session_id,
        &core_ws_id,
        &resource_id,
    );
    let canceled_local_heartbeat = !aborted_handles.is_empty();
    if canceled_local_heartbeat {
        let _ = tokio::time::timeout(Duration::from_millis(50), async {
            for handle in aborted_handles {
                let _ = handle.await;
            }
        })
        .await;
        // Reconcile local `summary.edit_lease` immediately once the local heartbeat has been
        // stopped so `session_state()` never claims a live self-lease if `DELETE` fails.
        state.clear_edit_lease_for_open_documents(
            guard.active_session_id,
            &core_ws_id,
            &resource_id,
        );
        verify_continuity(state)?;
    }

    let mut session_snapshot = snapshot_session(&session_handle)?;
    let step_up_opt = if request.force {
        let Some(step_up) = session_snapshot.step_up_token.as_ref() else {
            session_snapshot.purge();
            return Err(DesktopError::TotpRequired(
                "fresh TOTP step-up verification is required to release another user's edit lock"
                    .to_owned(),
            ));
        };
        Some(step_up)
    } else {
        None
    };

    let resp_res = dpop_api
        .release_document_edit_lease(
            &session_snapshot.access_token,
            step_up_opt,
            &core_ws_id,
            &resource_id,
            request.force,
        )
        .await;
    session_snapshot.purge();
    // Post-commit continuity check: enforce session, workspace-switch epoch, and display
    // protection on BOTH `Ok` and `Err` paths without re-checking the 300s step-up TTL
    // after `veil-server` may have already committed a `force=true` release.
    guard.verify_session_and_display(state)?;

    let resp = resp_res.map_err(map_dpop_missing_to_vault_locked)?;
    if resp.released || !request.force || canceled_local_heartbeat {
        state.clear_edit_lease_for_open_documents(
            guard.active_session_id,
            &core_ws_id,
            &resource_id,
        );
    }
    Ok(ReleaseDocumentEditLeaseResponseDto::from(resp))
}

/// Testable implementation of [`list_workspace_edit_leases`].
///
/// Returns strictly opaque `(resource_id, holder_user_id, is_self, acquired_at, expires_at)`
/// presence records matched client-side in the Workspace Hub (ZERO filenames or `lease_token`).
pub async fn list_workspace_edit_leases_inner(
    state: &DesktopAppState,
    request: ListWorkspaceEditLeasesRequest,
) -> Result<WorkspaceEditLeasesDto, DesktopError> {
    let core_ws_id = WorkspaceId::new(request.workspace_id.trim())?;
    if let Some(limit) = request.limit
        && !(1..=MAX_WORKSPACE_EDIT_LEASES_LIMIT).contains(&limit)
    {
        return Err(DesktopError::InvalidInput(format!(
            "limit must be between 1 and {MAX_WORKSPACE_EDIT_LEASES_LIMIT}"
        )));
    }

    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());
    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;
    let guard = ContinuityGuard {
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    };

    guard.verify_session_and_display(state)?;
    let api_res = state
        .require_dpop_or_legacy_api_client(guard.active_session_id)
        .await;
    guard.verify_session_and_display(state)?;
    let dpop_api = api_res?;

    guard.verify_session_and_display(state)?;
    let mut session_snapshot = snapshot_session(&session_handle)?;
    let resp_res = dpop_api
        .list_workspace_edit_leases(&session_snapshot.access_token, &core_ws_id, request.limit)
        .await;
    session_snapshot.purge();
    guard.verify_session_and_display(state)?;

    let resp = resp_res.map_err(map_dpop_missing_to_vault_locked)?;
    Ok(WorkspaceEditLeasesDto::from(resp))
}

/// Acquires or renews an advisory zero-knowledge edit lease for a non-manifest document.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn acquire_document_edit_lease(
    state: State<'_, Arc<DesktopAppState>>,
    request: AcquireDocumentEditLeaseRequest,
) -> Result<DocumentEditLeaseDto, DesktopError> {
    acquire_document_edit_lease_inner(state.as_ref(), request).await
}

/// Releases the caller's own active edit lease (`force == false`) or administratively
/// force-releases another user's active lease (`force == true`, requiring Workspace
/// `Owner`/`Admin` and fresh TOTP step-up verification).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn release_document_edit_lease(
    state: State<'_, Arc<DesktopAppState>>,
    request: ReleaseDocumentEditLeaseRequest,
) -> Result<ReleaseDocumentEditLeaseResponseDto, DesktopError> {
    release_document_edit_lease_inner(state.as_ref(), request).await
}

/// Lists active non-expired zero-knowledge edit leases in a workspace for Hub presence badges.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn list_workspace_edit_leases(
    state: State<'_, Arc<DesktopAppState>>,
    request: ListWorkspaceEditLeasesRequest,
) -> Result<WorkspaceEditLeasesDto, DesktopError> {
    list_workspace_edit_leases_inner(state.as_ref(), request).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn track_pending_release_if_epoch_aborts_task_when_purge_races_spawn_h2() {
        let mgr = EditLeaseManager::new(Duration::from_secs(45));
        let start_epoch = mgr.current_purge_epoch();

        // Spawn a detached release task that would stay alive across emergency purge if leaked.
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let join = tokio::spawn(async move {
            let _ = started_tx.send(());
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let _ = started_rx.await;

        // Simulate emergency RAM purge racing BETWEEN `rt.spawn` and `track_pending_release_if_epoch`.
        mgr.cancel_all_and_abort_pending_releases();
        assert_eq!(mgr.current_purge_epoch(), start_epoch + 1);

        // Tracking with the stale `start_epoch` MUST reject and immediately abort the spawned task!
        let tracked = mgr.track_pending_release_if_epoch(join.abort_handle(), start_epoch, false);
        assert!(
            !tracked,
            "stale purge_epoch must NOT store detached release task"
        );
        let err = join
            .await
            .expect_err("stale-epoch detached release task must be aborted immediately");
        assert!(err.is_cancelled());

        // Also verify `token_purged == true` immediately aborts even when epoch matches.
        let current_epoch = mgr.current_purge_epoch();
        let join2 = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let tracked2 =
            mgr.track_pending_release_if_epoch(join2.abort_handle(), current_epoch, true);
        assert!(
            !tracked2,
            "purged token must NOT store detached release task"
        );
        let err2 = join2
            .await
            .expect_err("purged-token detached release task must be aborted immediately");
        assert!(err2.is_cancelled());

        // Matching epoch + unpurged token stores and is aborted on subsequent emergency purge.
        let join3 = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let tracked3 =
            mgr.track_pending_release_if_epoch(join3.abort_handle(), current_epoch, false);
        assert!(
            tracked3,
            "current epoch + live token must track pending release"
        );
        mgr.cancel_all_and_abort_pending_releases();
        let err3 = join3
            .await
            .expect_err("tracked detached release task must be aborted on emergency purge");
        assert!(err3.is_cancelled());
    }
}
