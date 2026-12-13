//! Zero-knowledge desktop IPC commands for stale-WKEK rotation (`rotate_workspace_wkek`)
//! and enrolled account device management (`list_account_devices`, `revoke_account_device`)
//! (GitHub Story #183 / ADR-005 Story 2).
//!
//! # Security Invariants
//! - All request payloads derive [`Deserialize`] ONLY (never [`Serialize`]), enforce
//!   `#[serde(deny_unknown_fields)]`, contain ZERO inline `passphrase` fields, and implement
//!   redacted [`fmt::Debug`].
//! - All response DTOs expose strictly non-secret metadata (ZERO raw public/private keys,
//!   WKEKs, DEKs, tokens, or local filesystem paths).
//! - Sensitive operations (`rotate_workspace_wkek`, `revoke_account_device`) borrow ONLY
//!   the RAM-cached `unlocked_vault` `DPoP` transport (`VaultLocked` when locked), enforce
//!   fresh TOTP step-up (`TotpRequired`), and bracket EVERY `.await` (including error paths)
//!   with session, workspace-switch, and OS display-capture protection continuity checks.
//! - `rotate_workspace_wkek` stores old and new WKEKs strictly inside swap-pinned
//!   [`veil_crypto::SecretBuffer`] / [`PayloadKey`] containers registered in an RAII
//!   [`ScopedPurgeGuard`]-backed [`PurgeRegistry`] and calls [`scrub_stack_frame`] after
//!   each unwrap, seal, wrap, and commit step.
//! - On self-device revocation (`revoked_current_device == true`), all RAM secrets,
//!   unlocked vault handles, active documents, watermark caches, and subsystem purge hooks
//!   are deterministically scrubbed and the local session transitions to `Unauthenticated`
//!   BEFORE returning `Ok(RevokeAccountDeviceResponseDto)`.

use core::fmt;
use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};
use uuid::Uuid;
use veil_cli::envelope_codec::{
    RecipientDevicePublicKey, WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID,
    collect_verified_caller_active_devices, find_active_device_envelope,
    unwrap_workspace_key_from_server, wrap_workspace_key_for_server,
};
use veil_cli::{
    CapabilityAccessMode, CliError, DeviceKeyDto, LocalSession, LocalWorkspaceState,
    MAX_DEVICE_KEY_PAGES, WORKSPACE_STATE_VERSION, WorkspaceStateStore,
    ephemeral_retrieve_verified,
};
use veil_core::{DeviceId, DeviceKeyAlgorithm, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    EncryptedWorkspaceManifest, OpaqueBlobName, PayloadKey, PurgeRegistry, Purgeable as _,
    SharedSecretHandle, WrappedWorkspaceKeyLink, generate_symmetric_key, scrub_stack_frame,
};
use veil_storage::{BlobAddress, BlobId, BlobStream, StorageError, WriteCondition};

use crate::display_protection::DisplayProtectionManager;
use crate::editor_io::ScopedPurgeGuard;
use crate::error::DesktopError;
use crate::ipc::exit_main_window_fullscreen_best_effort;
use crate::state::{DesktopAppState, MAX_MANIFEST_BLOB_BYTES, map_dpop_missing_to_vault_locked};

/// Server error code emitted when strict post-quantum rotation is blocked by an active
/// classical (`x25519`) device belonging to any active workspace member.
pub(crate) const CODE_CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION: &str =
    "CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION";

// ---------------------------------------------------------------------------
// IPC Request Payloads (Deserialize ONLY — NEVER Serialize, ZERO passphrase)
// ---------------------------------------------------------------------------

/// Request payload for `rotate_workspace_wkek` (`Deserialize` ONLY — NEVER `Serialize`,
/// ZERO inline `passphrase`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateWorkspaceWkekRequest {
    /// Opaque workspace identifier (`ws_...`).
    pub workspace_id: String,
    /// When `true`, requires strict post-quantum hybrid wrapping across all active workspace
    /// member devices and forwards `require_pq: true` to `veil-server`.
    #[serde(default)]
    pub require_pq: bool,
    /// Optional explicit enrolled device identifier matching the RAM-only unlocked vault.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional expected desktop session identifier for strict session-continuity enforcement.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for RotateWorkspaceWkekRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateWorkspaceWkekRequest")
            .field("workspace_id", &self.workspace_id)
            .field("require_pq", &self.require_pq)
            .field("has_device_id", &self.device_id.is_some())
            .field(
                "has_expected_session_id",
                &self.expected_session_id.is_some(),
            )
            .finish()
    }
}

/// Request payload for `list_account_devices` (`Deserialize` ONLY — NEVER `Serialize`).
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListAccountDevicesRequest {
    /// Optional expected desktop session identifier for strict session-continuity enforcement.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for ListAccountDevicesRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListAccountDevicesRequest")
            .field(
                "has_expected_session_id",
                &self.expected_session_id.is_some(),
            )
            .finish()
    }
}

/// Request payload for `revoke_account_device` (`Deserialize` ONLY — NEVER `Serialize`,
/// ZERO inline `passphrase`).
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeAccountDeviceRequest {
    /// Opaque target enrolled device identifier to revoke (`dev_...`).
    pub device_id: String,
    /// Optional expected desktop session identifier for strict session-continuity enforcement.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for RevokeAccountDeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokeAccountDeviceRequest")
            .field("device_id", &self.device_id)
            .field(
                "has_expected_session_id",
                &self.expected_session_id.is_some(),
            )
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Non-Secret IPC Response Payloads
// ---------------------------------------------------------------------------

/// Non-secret response payload returned by `rotate_workspace_wkek`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateWorkspaceWkekResponseDto {
    /// Opaque workspace identifier (`ws_...`).
    pub workspace_id: String,
    /// Previous workspace key (WKEK) version before rotation.
    pub previous_wk_version: u32,
    /// New workspace key (WKEK) version committed by `veil-server`.
    pub new_wk_version: u32,
    /// Total number of active member devices that received wrapped envelopes.
    pub wrapped_device_count: usize,
    /// Total number of distinct workspace member accounts covered by wrapped envelopes.
    pub recipient_user_count: usize,
    /// `true` when every wrapped active member device used Post-Quantum Hybrid wrapping.
    pub all_pq_hybrid: bool,
    /// Workspace stale-WKEK posture after commit (`false` upon atomic commit).
    pub wkek_stale: bool,
    /// Set to `true` when post-commit conditional delete of the superseded manifest blob
    /// encountered a storage version conflict (retaining the old blob for reconciliation).
    #[serde(default, skip_serializing_if = "is_false")]
    pub superseded_manifest_conflict: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// Strictly non-secret enrolled device summary returned inside [`AccountDevicesDto`].
/// Intentionally excludes all raw public/private key material and local keystore paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDeviceSummaryDto {
    /// Opaque enrolled device identifier (`dev_...`).
    pub device_id: String,
    /// Optional human-readable device label, serialized explicitly as `null` when absent.
    #[serde(default)]
    pub label: Option<String>,
    /// Canonical server device key algorithm identifier (e.g., `"x25519-mlkem768"`, `"x25519"`).
    pub algorithm: String,
    /// `true` iff the device uses a Post-Quantum Hybrid KEM algorithm.
    pub is_post_quantum: bool,
    /// Current enrollment status (`"active"` or `"revoked"`).
    pub status: String,
    /// `true` iff this device matches the currently active/unlocked desktop device.
    pub is_current_device: bool,
    /// UTC timestamp when the device was enrolled (RFC 3339).
    pub enrolled_at: DateTime<Utc>,
    /// Optional UTC timestamp when the device was revoked (RFC 3339), serialized explicitly as
    /// `null` when active.
    #[serde(default)]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Non-secret account device directory returned by `list_account_devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDevicesDto {
    /// Currently active/unlocked desktop device identifier, serialized explicitly as `null`
    /// when unknown.
    #[serde(default)]
    pub current_device_id: Option<String>,
    /// Enrolled active and revoked devices belonging to the authenticated account.
    pub devices: Vec<AccountDeviceSummaryDto>,
}

/// Non-secret response payload returned by `revoke_account_device`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeAccountDeviceResponseDto {
    /// Opaque identifier of the revoked device (`dev_...`).
    pub device_id: String,
    /// Resulting server status (`"revoked"`).
    pub status: String,
    /// Server-authoritative UTC revocation timestamp (RFC 3339).
    pub revoked_at: DateTime<Utc>,
    /// Number of wrapped key envelopes atomically revoked on the server.
    pub revoked_envelopes: u64,
    /// Sorted deduplicated workspace IDs marked stale by this device revocation.
    #[serde(default)]
    pub affected_stale_workspace_ids: Vec<String>,
    /// `true` iff the revoked device was the current desktop session's active/unlocked device
    /// (in which case all local RAM secrets and active documents have already been purged).
    pub revoked_current_device: bool,
}

// ---------------------------------------------------------------------------
// Internal Continuity, Pagination & Mapping Helpers
// ---------------------------------------------------------------------------

/// Non-secret continuity guard checked before and after every `.await` (including error
/// paths). Holds zero cryptographic secrets so it remains safe across post-commit cleanup.
struct ContinuityGuard {
    active_session_id: Uuid,
    initial_switch_epoch: u64,
    initial_display_purge_epoch: u64,
    initial_display_guard: Option<(Arc<DisplayProtectionManager>, u64)>,
}

impl ContinuityGuard {
    /// Verifies session continuity, workspace-switch epoch, and OS display-capture protection
    /// without re-checking TOTP step-up TTL (used for read-only `list_account_devices` and
    /// post-commit cleanup after durable server commit).
    fn verify_session_and_display(&self, state: &DesktopAppState) -> Result<(), DesktopError> {
        state.verify_workspace_mutation_continuity(
            self.active_session_id,
            self.initial_switch_epoch,
            self.initial_display_purge_epoch,
            self.initial_display_guard.as_ref(),
        )
    }

    /// Verifies session continuity, workspace-switch epoch, OS display-capture protection,
    /// AND fresh TOTP step-up assertion TTL.
    fn verify(&self, state: &DesktopAppState) -> Result<(), DesktopError> {
        self.verify_session_and_display(state)?;
        state.ensure_fresh_step_up(self.active_session_id)
    }
}

fn snapshot_session(
    session_handle: &SharedSecretHandle<LocalSession>,
) -> Result<LocalSession, DesktopError> {
    session_handle.with_lock(|session| {
        if session.is_purged() || session.access_token.is_empty() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while performing workspace key operation".to_owned(),
            ));
        }
        Ok(session.clone())
    })
}

/// Validates paginated directory responses fail-closed:
/// - Rejects `truncated == Some(true)` without `next_offset`.
/// - Rejects cyclic or non-advancing `next_offset <= current_offset`.
/// - Rejects pagination exceeding `max_pages`.
pub(crate) fn next_pagination_offset(
    truncated: Option<bool>,
    next_offset: Option<u64>,
    current_offset: u64,
    page_idx: usize,
    max_pages: usize,
    subject_label: &str,
) -> Result<Option<u64>, DesktopError> {
    let is_truncated = truncated == Some(true);
    match (is_truncated, next_offset) {
        (false, None) => Ok(None),
        (true, None) => Err(DesktopError::SecurityPolicyViolation(format!(
            "device directory truncated results for `{subject_label}` without providing next_offset"
        ))),
        (_, Some(next)) => {
            if next <= current_offset {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "device directory returned non-advancing pagination offset `{next}` (current `{current_offset}`) for `{subject_label}`"
                )));
            }
            if page_idx + 1 >= max_pages {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "device directory for `{subject_label}` exceeded bounded pagination limit ({max_pages} pages)"
                )));
            }
            Ok(Some(next))
        }
    }
}

/// Maps a server [`DeviceKeyDto`] into a strictly non-secret [`AccountDeviceSummaryDto`],
/// stripping all raw public keys (`X25519`, `ML-KEM-768`, `Ed25519`).
#[must_use]
pub(crate) fn map_device_key_to_summary(
    dev: &DeviceKeyDto,
    current_device_id: Option<&str>,
) -> AccountDeviceSummaryDto {
    let is_post_quantum = DeviceKeyAlgorithm::parse(&dev.algorithm)
        .is_ok_and(DeviceKeyAlgorithm::is_post_quantum_hybrid);
    let is_current_device = current_device_id == Some(dev.device_id.as_str());
    AccountDeviceSummaryDto {
        device_id: dev.device_id.clone(),
        label: dev.label.clone(),
        algorithm: dev.algorithm.clone(),
        is_post_quantum,
        status: dev.status.clone(),
        is_current_device,
        enrolled_at: dev.enrolled_at,
        revoked_at: dev.revoked_at,
    }
}

/// Sanitizes caller local keystore verification errors so no local filesystem path can ever
/// cross the IPC error boundary.
fn sanitize_caller_device_verification_error(err: CliError) -> DesktopError {
    match err {
        CliError::CapabilityDenied(msg) if msg.contains("while verifying server key directory") => {
            DesktopError::SecurityPolicyViolation(
                "failed to verify caller device keystore against server key directory".to_owned(),
            )
        }
        CliError::CapabilityDenied(msg) => DesktopError::SecurityPolicyViolation(msg),
        CliError::Io(_) | CliError::Config(_) => DesktopError::SecurityPolicyViolation(
            "failed to verify caller device keystore against server key directory".to_owned(),
        ),
        other => DesktopError::from(other),
    }
}

async fn best_effort_update_workspace_state(
    state: &DesktopAppState,
    core_ws_id: &WorkspaceId,
    new_manifest_blob_id: &str,
    now: DateTime<Utc>,
) {
    let session_store = state.session_store().clone();
    let ws_id = core_ws_id.clone();
    let new_blob_id = new_manifest_blob_id.to_owned();
    let _ = tokio::task::spawn_blocking(move || {
        let ws_store = WorkspaceStateStore::from_session_store(&session_store);
        let updated_state = match ws_store.load_optional(&ws_id) {
            Ok(Some(mut st)) => {
                st.manifest_blob_id = Some(new_blob_id);
                st
            }
            Ok(None) => LocalWorkspaceState {
                version: WORKSPACE_STATE_VERSION,
                workspace_id: ws_id.as_str().to_owned(),
                manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
                manifest_blob_id: Some(new_blob_id),
                mounted_at: now,
                pending_wkek_envelopes: Vec::new(),
            },
            Err(_) => {
                tracing::warn!(
                    workspace_id = %ws_id,
                    "best-effort local workspace state load failed after WKEK rotation commit"
                );
                return;
            }
        };
        if ws_store.save(&ws_id, &updated_state).is_err() {
            tracing::warn!(
                workspace_id = %ws_id,
                "best-effort local workspace state save failed after WKEK rotation commit"
            );
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// F14: rotate_workspace_wkek
// ---------------------------------------------------------------------------

/// Deterministic Rust-only implementation of `rotate_workspace_wkek` (F14).
#[allow(clippy::too_many_lines)]
pub async fn rotate_workspace_wkek_inner(
    state: &DesktopAppState,
    request: RotateWorkspaceWkekRequest,
) -> Result<RotateWorkspaceWkekResponseDto, DesktopError> {
    // Validate opaque identifiers up front before touching session/vault/network.
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&request.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let normalized_device_id = request
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(DeviceId::new)
        .transpose()?;

    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());

    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;
    let continuity = ContinuityGuard {
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    };

    // Enforce display protection, session continuity, and fresh TOTP step-up up front.
    continuity.verify(state)?;

    // Borrow ONLY the RAM-cached unlocked vault (ZERO inline passphrases).
    let (device_id, resolved_keypair) = state.resolve_and_unlock_device_keypair(
        &session_handle,
        active_session_id,
        normalized_device_id.as_ref().map(DeviceId::as_str),
        None,
        &op_registry,
    )?;
    continuity.verify(state)?;
    if resolved_keypair.handle().is_purged() {
        return Err(DesktopError::SessionLocked(
            "desktop session locked while preparing workspace key rotation".to_owned(),
        ));
    }

    let (caller_user_id, _, _) = state.authenticated_session_device_snapshot(active_session_id)?;
    let dpop_api = state.api_client_for_keypair(&device_id, resolved_keypair.handle());
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let lock_policy = state.keystore_memory_lock_policy();

    // .await #1: Retrieve current manifest envelope & verify Editable + rotation eligibility.
    continuity.verify(state)?;
    let retrieve_res = {
        let mut session_snapshot = snapshot_session(&session_handle)?;
        let res = ephemeral_retrieve_verified(
            &dpop_api,
            state.session_store(),
            &session_snapshot,
            state.pinned_capability_key_fingerprint(),
            &core_ws_id,
            &manifest_res_id,
            &device_id,
            Some(CapabilityAccessMode::Editable),
            state.now(),
        )
        .await;
        session_snapshot.purge();
        res
    };
    continuity.verify(state)?;
    let retrieved = retrieve_res.map_err(map_dpop_missing_to_vault_locked)?;

    if retrieved.capability_claim.claims.access_mode != CapabilityAccessMode::Editable
        || !retrieved.caller_can_rotate_wkek()
    {
        return Err(DesktopError::CapabilityDenied(
            "only workspace owners and admins can rotate workspace encryption keys".to_owned(),
        ));
    }

    let previous_wk_version = retrieved.current_key_version;
    let new_wk_version = previous_wk_version.checked_add(1).ok_or_else(|| {
        DesktopError::InvalidInput("workspace key version overflow during rotation".to_owned())
    })?;

    // .await #2: Fetch active workspace-level role roster (M-3: strictly BEFORE downloading
    // or decrypting the manifest and BEFORE generating plaintext `new_wkek` so ZERO network
    // `.await` points occur while plaintext WKEK material is live in RAM).
    continuity.verify(state)?;
    let roles_res = {
        let mut session_snapshot = snapshot_session(&session_handle)?;
        let res = dpop_api
            .list_workspace_roles(
                &session_snapshot.access_token,
                session_snapshot.step_up_token.as_ref(),
                &core_ws_id,
                false,
            )
            .await;
        session_snapshot.purge();
        res
    };
    continuity.verify(state)?;
    let roles_resp = roles_res.map_err(map_dpop_missing_to_vault_locked)?;

    let mut member_user_ids = BTreeSet::new();
    for assignment in &roles_resp.roles {
        if assignment.resource_id.is_none() && assignment.revoked_at.is_none() {
            member_user_ids.insert(assignment.user_id.clone());
        }
    }
    member_user_ids.insert(caller_user_id.clone());

    let mut seen_devices = BTreeSet::new();
    let mut target_devices: Vec<(String, String, RecipientDevicePublicKey)> = Vec::new();

    // .await #3 (loop): Paginate caller's own enrolled devices & verify against local keystores.
    let mut aggregated_own_devices = Vec::new();
    let mut own_offset = 0u64;
    for page_idx in 0..MAX_DEVICE_KEY_PAGES {
        continuity.verify(state)?;
        let page_offset = (page_idx > 0).then_some(own_offset);
        let page_res = {
            let mut session_snapshot = snapshot_session(&session_handle)?;
            let res = dpop_api
                .list_devices_page(&session_snapshot.access_token, None, page_offset)
                .await;
            session_snapshot.purge();
            res
        };
        continuity.verify(state)?;
        let page = page_res.map_err(map_dpop_missing_to_vault_locked)?;
        aggregated_own_devices.extend(page.devices);

        match next_pagination_offset(
            page.truncated,
            page.next_offset,
            own_offset,
            page_idx,
            MAX_DEVICE_KEY_PAGES,
            &caller_user_id,
        )? {
            Some(next) => own_offset = next,
            None => break,
        }
    }

    // Pass `require_pq = false` here so we enforce full local keystore pinning while emitting
    // the exact `409 CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION` code in our preflight check.
    // Offload local keystore file I/O to `spawn_blocking` (Low polish).
    continuity.verify(state)?;
    let verified_caller_devices = {
        let store_for_task = state.session_store().clone();
        let uid_for_task = caller_user_id.clone();
        let dev_for_task = device_id.clone();
        let own_for_task = aggregated_own_devices;
        tokio::task::spawn_blocking(move || {
            collect_verified_caller_active_devices(
                &store_for_task,
                &uid_for_task,
                &dev_for_task,
                &own_for_task,
                false,
            )
        })
        .await
        .map_err(|_| {
            DesktopError::SecurityPolicyViolation(
                "failed to verify caller device keystore against server key directory".to_owned(),
            )
        })?
        .map_err(sanitize_caller_device_verification_error)?
    };
    continuity.verify(state)?;

    for (uid, dev_id, pk) in verified_caller_devices {
        if seen_devices.insert(dev_id.clone()) {
            target_devices.push((uid, dev_id, pk));
        }
    }

    // .await #4 (loop): Paginate each other active workspace member's device public keys.
    for member_uid_str in &member_user_ids {
        if member_uid_str == &caller_user_id {
            continue;
        }
        let member_uid = UserId::new(member_uid_str)?;
        let mut aggregated_member_devices = Vec::new();
        let mut member_offset = 0u64;
        let mut member_missing = false;

        for page_idx in 0..MAX_DEVICE_KEY_PAGES {
            continuity.verify(state)?;
            let page_offset = (page_idx > 0).then_some(member_offset);
            let page_res = {
                let mut session_snapshot = snapshot_session(&session_handle)?;
                let res = dpop_api
                    .get_user_device_public_keys_page(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &member_uid,
                        &core_ws_id,
                        Some(&manifest_res_id),
                        &device_id,
                        None,
                        page_offset,
                    )
                    .await;
                session_snapshot.purge();
                res
            };
            continuity.verify(state)?;
            let page = match page_res {
                Ok(p) => p,
                Err(CliError::Server { status: 404, .. }) => {
                    member_missing = true;
                    break;
                }
                Err(err) => return Err(map_dpop_missing_to_vault_locked(err)),
            };
            if page.user_id != member_uid.as_str() {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "device key directory returned keys for unexpected user `{}` (expected `{member_uid}`)",
                    page.user_id
                )));
            }
            aggregated_member_devices.extend(page.devices);

            match next_pagination_offset(
                page.truncated,
                page.next_offset,
                member_offset,
                page_idx,
                MAX_DEVICE_KEY_PAGES,
                member_uid.as_str(),
            )? {
                Some(next) => member_offset = next,
                None => break,
            }
        }

        if member_missing {
            continue;
        }

        for dev in &aggregated_member_devices {
            if dev.status != "active" {
                continue;
            }
            if dev.user_id != member_uid.as_str() {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "device key directory entry `{}` belonged to unexpected user `{}` (expected `{member_uid}`)",
                    dev.device_id, dev.user_id
                )));
            }
            let _ = DeviceId::new(&dev.device_id)?;
            if seen_devices.insert(dev.device_id.clone()) {
                let pk = RecipientDevicePublicKey::from_user_device_dto(dev)?;
                target_devices.push((dev.user_id.clone(), dev.device_id.clone(), pk));
            }
        }
    }

    if target_devices.is_empty() {
        return Err(DesktopError::Config(
            "no active enrolled devices available to wrap rotated workspace key".to_owned(),
        ));
    }

    // Strict-PQ preflight: reject any active classical device BEFORE downloading/decrypting the
    // manifest, generating `new_wkek`, or staging any manifest blob.
    if request.require_pq {
        let blocking_ids: Vec<String> = target_devices
            .iter()
            .filter(|(_, _, pk)| !pk.is_hybrid())
            .map(|(uid, dev_id, _)| format!("{uid}:{dev_id}"))
            .collect();
        if !blocking_ids.is_empty() {
            return Err(DesktopError::Server {
                status: 409,
                code: CODE_CLASSICAL_DEVICE_BLOCKS_STRICT_PQ_ROTATION.to_owned(),
                message: format!(
                    "strict post-quantum rotation blocked by legacy device(s): {}",
                    blocking_ids.join(", ")
                ),
                retry_after_seconds: None,
            });
        }
    }

    let wrapped_device_count = target_devices.len();
    let recipient_user_count = target_devices
        .iter()
        .map(|(uid, _, _)| uid.as_str())
        .collect::<BTreeSet<&str>>()
        .len();
    let all_pq_hybrid = target_devices.iter().all(|(_, _, pk)| pk.is_hybrid());

    // .await #5a/5b/5c: Mount blind storage & download current encrypted manifest blob BEFORE
    // unwrapping `old_wkek` or generating `new_wkek`.
    continuity.verify(state)?;
    let backend_res = state.resolve_mounted_storage_backend(&core_ws_id).await;
    continuity.verify(state)?;
    let backend = backend_res?;

    let old_manifest_blob_id = BlobId::new(&retrieved.current_blob_id)?;
    let old_manifest_addr = BlobAddress::new(storage_ws_id.clone(), old_manifest_blob_id);

    continuity.verify(state)?;
    let blob_res = backend.get_blob(&old_manifest_addr).await;
    continuity.verify(state)?;
    let blob_obj = blob_res?;

    continuity.verify(state)?;
    let bytes_res = blob_obj.into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES).await;
    continuity.verify(state)?;
    let (old_manifest_bytes, old_manifest_meta) = bytes_res?;

    // Synchronous zero-await crypto critical section (M-3):
    // Unwrap old WKEK -> decrypt manifest -> generate swap-pinned new WKEK -> wrap chain link ->
    // seal manifest -> wrap new WKEK for every preflighted device -> purge all plaintext WKEK RAM.
    let caller_env = find_active_device_envelope(
        &retrieved.envelopes,
        device_id.as_str(),
        previous_wk_version,
    )?;
    let (old_wkek_buf, manifest_cipher) = resolved_keypair.handle().with_lock(|kp| {
        if kp.is_purged() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while unwrapping workspace key".to_owned(),
            ));
        }
        unwrap_workspace_key_from_server(
            caller_env,
            kp,
            core_ws_id.as_str(),
            device_id.as_str(),
            previous_wk_version,
            lock_policy,
        )
        .map_err(DesktopError::from)
    })?;
    scrub_stack_frame();

    let old_wkek_key = PayloadKey::from_secret_buffer(old_wkek_buf.try_clone()?)?;
    let old_wkek_buf_handle = op_registry.register_secret(old_wkek_buf);
    let old_wkek_key_handle = op_registry.register_secret(old_wkek_key);

    let old_encrypted_manifest = EncryptedWorkspaceManifest::from_bytes(&old_manifest_bytes)?;
    let manifest = old_wkek_key_handle.with_lock(|key| {
        old_encrypted_manifest.open(&crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)
    })?;
    old_wkek_key_handle.purge_now();
    let manifest_handle = op_registry.register_secret(manifest);

    let new_wkek_buf = generate_symmetric_key(lock_policy)?;
    let new_wkek_key = PayloadKey::from_secret_buffer(new_wkek_buf.try_clone()?)?;
    let new_wkek_buf_handle = op_registry.register_secret(new_wkek_buf);
    let new_wkek_key_handle = op_registry.register_secret(new_wkek_key);

    let chain_link = old_wkek_buf_handle.with_lock(|old_wkek| {
        new_wkek_buf_handle.with_lock(|new_wkek| {
            WrappedWorkspaceKeyLink::wrap(
                old_wkek,
                new_wkek,
                core_ws_id.as_str(),
                previous_wk_version,
                new_wk_version,
                manifest_cipher,
            )
        })
    })?;
    old_wkek_buf_handle.purge_now();
    scrub_stack_frame();

    let now = state.now();
    let new_manifest_wire = manifest_handle.with_lock(|m| {
        m.record_wkek_link(chain_link)?;
        let effective_ts = now.max(m.created_at);
        m.bump_revision(effective_ts)?;
        let wire = new_wkek_key_handle.with_lock(|key| {
            EncryptedWorkspaceManifest::seal(
                &crypto_ws_id,
                m,
                manifest_cipher,
                key,
                WORKSPACE_MANIFEST_AAD_CONTEXT,
            )?
            .to_bytes()
        })?;
        Ok::<Vec<u8>, DesktopError>(wire)
    })?;
    manifest_handle.purge_now();
    new_wkek_key_handle.purge_now();
    scrub_stack_frame();

    let mut new_envelopes = Vec::with_capacity(wrapped_device_count);
    for (rec_user_id, rec_dev_id, rec_pk) in &target_devices {
        let wrapped = new_wkek_buf_handle.with_lock(|new_wkek| {
            wrap_workspace_key_for_server(
                new_wkek,
                core_ws_id.as_str(),
                rec_user_id,
                rec_dev_id,
                manifest_cipher,
                new_wk_version,
                rec_pk,
                request.require_pq,
            )
        });
        match wrapped {
            Ok(env) => new_envelopes.push(env),
            Err(err) => {
                new_wkek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(DesktopError::from(err));
            }
        }
    }
    new_wkek_buf_handle.purge_now();
    scrub_stack_frame();

    // .await #6: Stage new encrypted manifest blob under a fresh opaque blob ID (`IfNotExists`).
    let new_manifest_blob_name = OpaqueBlobName::random();
    let new_manifest_blob_id = BlobId::new(new_manifest_blob_name.as_str())?;
    let new_manifest_addr = BlobAddress::new(storage_ws_id.clone(), new_manifest_blob_id);

    continuity.verify(state)?;
    let put_res = backend
        .put_blob_atomic(
            &new_manifest_addr,
            BlobStream::from_bytes(new_manifest_wire),
            WriteCondition::IfNotExists,
        )
        .await;
    let new_manifest_meta = match put_res {
        Ok(meta) => {
            if let Err(cont_err) = continuity.verify(state) {
                let _ = backend
                    .delete_blob(&new_manifest_addr, Some(&meta.version))
                    .await;
                return Err(cont_err);
            }
            meta
        }
        Err(err) => {
            continuity.verify(state)?;
            return Err(DesktopError::from(err));
        }
    };

    // .await #7: Verify old manifest blob VersionToken is unchanged right before committing.
    if let Err(cont_err) = continuity.verify(state) {
        let _ = backend
            .delete_blob(&new_manifest_addr, Some(&new_manifest_meta.version))
            .await;
        return Err(cont_err);
    }
    let list_res = backend.list_blobs(&storage_ws_id).await;
    if let Err(cont_err) = continuity.verify(state) {
        let _ = backend
            .delete_blob(&new_manifest_addr, Some(&new_manifest_meta.version))
            .await;
        return Err(cont_err);
    }
    let current_blobs = match list_res {
        Ok(blobs) => blobs,
        Err(err) => {
            let _ = backend
                .delete_blob(&new_manifest_addr, Some(&new_manifest_meta.version))
                .await;
            return Err(DesktopError::from(err));
        }
    };
    let observed_old_version = current_blobs
        .iter()
        .find(|meta| meta.id.as_str() == retrieved.current_blob_id)
        .map(|meta| &meta.version);
    if observed_old_version != Some(&old_manifest_meta.version) {
        let _ = backend
            .delete_blob(&new_manifest_addr, Some(&new_manifest_meta.version))
            .await;
        return Err(DesktopError::Conflict(
            "workspace manifest changed concurrently while rotating keys".to_owned(),
        ));
    }

    // .await #8: Atomic server rotation commit (`POST /v1/keys/rotate`).
    if let Err(cont_err) = continuity.verify(state) {
        let _ = backend
            .delete_blob(&new_manifest_addr, Some(&new_manifest_meta.version))
            .await;
        return Err(cont_err);
    }
    let mut session_snapshot = match snapshot_session(&session_handle) {
        Ok(snapshot) => snapshot,
        Err(err) => {
            let _ = backend
                .delete_blob(&new_manifest_addr, Some(&new_manifest_meta.version))
                .await;
            return Err(err);
        }
    };
    let rotate_res = {
        let res = dpop_api
            .rotate_keys_checked_with_options(
                &session_snapshot.access_token,
                session_snapshot.step_up_token.as_ref(),
                &core_ws_id,
                &manifest_res_id,
                new_manifest_blob_name.as_str(),
                new_wk_version,
                Some(previous_wk_version),
                &device_id,
                &new_envelopes,
                request.require_pq,
            )
            .await;
        session_snapshot.purge();
        res
    };

    let rotate_resp = match rotate_res {
        Ok(resp) => resp,
        Err(err) => {
            if err.is_definitive_server_rejection() {
                let _ = backend
                    .delete_blob(&new_manifest_addr, Some(&new_manifest_meta.version))
                    .await;
            } else {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    opaque_blob_id = %new_manifest_blob_name,
                    "retaining staged rotated manifest blob because server rotation outcome was ambiguous"
                );
            }
            continuity.verify(state)?;
            return Err(map_dpop_missing_to_vault_locked(err));
        }
    };

    // Immediately scrub all remaining secret handles after server commit.
    resolved_keypair.release_if_ephemeral();
    session_handle.purge_now();
    let _ = op_registry.on_file_close();
    scrub_stack_frame();

    // Verify session & display continuity (step-up TTL is no longer needed post-commit).
    continuity.verify_session_and_display(state)?;

    // Best-effort post-commit local state update (offloaded to spawn_blocking; never fails commit).
    best_effort_update_workspace_state(state, &core_ws_id, &rotate_resp.current_blob_id, now).await;

    // .await #9: Best-effort deletion of superseded old manifest blob (never fails commit),
    // explicitly distinguishing `StorageError::Conflict` from transient offline errors (M-4).
    continuity.verify_session_and_display(state)?;
    let del_res = backend
        .delete_blob(&old_manifest_addr, Some(&old_manifest_meta.version))
        .await;
    continuity.verify_session_and_display(state)?;
    let superseded_manifest_conflict = match del_res {
        Ok(()) | Err(StorageError::NotFound { .. }) => false,
        Err(StorageError::Conflict { .. }) => {
            tracing::error!(
                workspace_id = %core_ws_id,
                opaque_blob_id = %retrieved.current_blob_id,
                new_manifest_blob_id = %rotate_resp.current_blob_id,
                "superseded manifest blob changed concurrently after WKEK rotation commit; retaining old blob (decryptable via key_chain) for reconciliation"
            );
            true
        }
        Err(_) => {
            tracing::warn!(
                workspace_id = %core_ws_id,
                opaque_blob_id = %retrieved.current_blob_id,
                "best-effort cleanup of superseded manifest blob failed after WKEK rotation commit"
            );
            false
        }
    };

    let response = RotateWorkspaceWkekResponseDto {
        workspace_id: core_ws_id.as_str().to_owned(),
        previous_wk_version,
        new_wk_version: rotate_resp.current_key_version,
        wrapped_device_count,
        recipient_user_count,
        all_pq_hybrid,
        wkek_stale: false,
        superseded_manifest_conflict,
    };

    tracing::info!(
        workspace_id = %response.workspace_id,
        previous_wk_version = response.previous_wk_version,
        new_wk_version = response.new_wk_version,
        wrapped_device_count = response.wrapped_device_count,
        recipient_user_count = response.recipient_user_count,
        all_pq_hybrid = response.all_pq_hybrid,
        "rotated workspace WKEK from desktop client"
    );

    Ok(response)
}

// ---------------------------------------------------------------------------
// F15: list_account_devices
// ---------------------------------------------------------------------------

/// Deterministic Rust-only implementation of `list_account_devices` (F15).
pub async fn list_account_devices_inner(
    state: &DesktopAppState,
    request: ListAccountDevicesRequest,
) -> Result<AccountDevicesDto, DesktopError> {
    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());

    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;
    let continuity = ContinuityGuard {
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    };

    // Read-only `GET /v1/devices` requires session + display protection (NO TOTP, NO VaultLocked).
    continuity.verify_session_and_display(state)?;

    let (caller_user_id, active_device_id, unlocked_vault_device_id) =
        state.authenticated_session_device_snapshot(active_session_id)?;
    let current_device_id = unlocked_vault_device_id
        .map(|d| d.as_str().to_owned())
        .or(active_device_id);

    let api = state.optional_dpop_or_bearer_api_client(active_session_id)?;

    let mut seen_device_ids = BTreeSet::new();
    let mut devices = Vec::new();
    let mut current_offset = 0u64;

    for page_idx in 0..MAX_DEVICE_KEY_PAGES {
        continuity.verify_session_and_display(state)?;
        let page_offset = (page_idx > 0).then_some(current_offset);
        let page_res = {
            let mut session_snapshot = snapshot_session(&session_handle)?;
            let res = api
                .list_devices_page(&session_snapshot.access_token, None, page_offset)
                .await;
            session_snapshot.purge();
            res
        };
        continuity.verify_session_and_display(state)?;
        let page = page_res.map_err(map_dpop_missing_to_vault_locked)?;

        for dev in &page.devices {
            if dev.user_id != caller_user_id {
                return Err(DesktopError::SecurityPolicyViolation(
                    "device directory response contained an entry belonging to a different account"
                        .to_owned(),
                ));
            }
            if seen_device_ids.insert(dev.device_id.clone()) {
                devices.push(map_device_key_to_summary(dev, current_device_id.as_deref()));
            }
        }

        match next_pagination_offset(
            page.truncated,
            page.next_offset,
            current_offset,
            page_idx,
            MAX_DEVICE_KEY_PAGES,
            &caller_user_id,
        )? {
            Some(next) => current_offset = next,
            None => break,
        }
    }

    session_handle.purge_now();
    let _ = op_registry.on_file_close();
    continuity.verify_session_and_display(state)?;

    tracing::info!(
        device_count = devices.len(),
        has_current_device = current_device_id.is_some(),
        "listed account devices for desktop settings"
    );

    Ok(AccountDevicesDto {
        current_device_id,
        devices,
    })
}

// ---------------------------------------------------------------------------
// F16: revoke_account_device
// ---------------------------------------------------------------------------

/// Deterministic Rust-only implementation of `revoke_account_device` (F16).
pub async fn revoke_account_device_inner(
    state: &DesktopAppState,
    request: RevokeAccountDeviceRequest,
) -> Result<RevokeAccountDeviceResponseDto, DesktopError> {
    let target_device_id = DeviceId::new(request.device_id.trim())?;

    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());

    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;
    let continuity = ContinuityGuard {
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    };

    // Enforce display protection, session continuity, AND fresh TOTP step-up up front.
    continuity.verify(state)?;

    // Require RAM-unlocked DPoP transport (returns `VaultLocked` when v3 vault is locked).
    let dpop_api = state
        .require_dpop_or_legacy_api_client(active_session_id)
        .await?;
    continuity.verify(state)?;

    // Detect self-revocation pre-`.await` against BOTH active_device_id AND unlocked_vault
    // device_id; post-`.await` re-checks atomically under `self.session` to close any
    // mid-flight `unlock_vault(target)` or `lock_session()` / expiry TOCTOU races.
    let (caller_user_id, active_device_id, unlocked_vault_device_id) =
        state.authenticated_session_device_snapshot(active_session_id)?;
    let pre_revoked_current_device = active_device_id.as_deref() == Some(target_device_id.as_str())
        || unlocked_vault_device_id
            .as_ref()
            .is_some_and(|dev_id| dev_id == &target_device_id);

    // .await: Call `POST /v1/devices/{device_id}/revoke`.
    continuity.verify(state)?;
    let revoke_res = {
        let mut session_snapshot = snapshot_session(&session_handle)?;
        let res = dpop_api
            .revoke_device(
                &session_snapshot.access_token,
                session_snapshot.step_up_token.as_ref(),
                &target_device_id,
            )
            .await;
        session_snapshot.purge();
        res
    };
    session_handle.purge_now();

    match revoke_res {
        Ok(server_resp) => {
            let post_continuity = continuity.verify_session_and_display(state);
            // CRITICAL: Once the server has revoked `target_device_id`, ALWAYS atomically check
            // the live session slot (covering `Authenticated`, `Locked`, and `PendingTotp`) and
            // purge local RAM credentials, unlocked vault, active documents, watermark caches,
            // logout_epoch, and user drafts whenever either pre-await or post-await state matches
            // `target_device_id`, even if `unlock_vault(target)`, access-token expiry,
            // `lock_session()`, or display-protection failure raced mid-flight.
            let (post_purged, _purge_summary) = state.purge_session_for_revoked_device_if_matching(
                active_session_id,
                &target_device_id,
                pre_revoked_current_device,
            );
            let revoked_current_device = pre_revoked_current_device || post_purged;
            // H-3: Even when revoking a non-current local device, best-effort scrub any local
            // `.vdraft` files belonging to `(caller_user_id, target_device_id)` on disk.
            if !revoked_current_device {
                state
                    .wipe_user_device_drafts_best_effort(&caller_user_id, &target_device_id)
                    .await;
            }
            let _ = op_registry.on_file_close();
            scrub_stack_frame();
            post_continuity?;

            let response = RevokeAccountDeviceResponseDto {
                device_id: server_resp.device_id,
                status: server_resp.status,
                revoked_at: server_resp.revoked_at,
                revoked_envelopes: server_resp.revoked_envelopes,
                affected_stale_workspace_ids: server_resp.affected_stale_workspace_ids,
                revoked_current_device,
            };

            tracing::info!(
                device_id = %response.device_id,
                revoked_envelopes = response.revoked_envelopes,
                affected_stale_workspace_count = response.affected_stale_workspace_ids.len(),
                revoked_current_device = response.revoked_current_device,
                "revoked enrolled account device from desktop client"
            );

            Ok(response)
        }
        Err(err) => {
            let _ = op_registry.on_file_close();
            scrub_stack_frame();
            continuity.verify(state)?;
            Err(map_dpop_missing_to_vault_locked(err))
        }
    }
}

// ---------------------------------------------------------------------------
// Tauri v2 IPC Command Wrappers
// ---------------------------------------------------------------------------

/// Rotates a workspace's encryption key (WKEK), appending the historical key-chain link
/// and atomically committing all active member device envelopes on `veil-server`.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn rotate_workspace_wkek(
    state: State<'_, Arc<DesktopAppState>>,
    request: RotateWorkspaceWkekRequest,
) -> Result<RotateWorkspaceWkekResponseDto, DesktopError> {
    rotate_workspace_wkek_inner(state.inner(), request).await
}

/// Lists enrolled active and revoked devices for the authenticated account without
/// exposing any raw public or private key material.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn list_account_devices(
    state: State<'_, Arc<DesktopAppState>>,
    request: Option<ListAccountDevicesRequest>,
) -> Result<AccountDevicesDto, DesktopError> {
    list_account_devices_inner(state.inner(), request.unwrap_or_default()).await
}

/// Revokes an enrolled account device via RAM-unlocked `DPoP` + fresh TOTP step-up.
///
/// When revoking the currently active device (`revoked_current_device == true`), all local
/// RAM secrets, unlocked vault handles, and open documents have already been synchronously
/// purged and the local session transitioned to `Unauthenticated` before returning `Ok(resp)`.
///
/// # Why `EVENT_SESSION_LOCKED` / `EVENT_SESSION_PURGED` Is Intentionally NOT Emitted Here
/// Emitting either Tauri event while `invoke("revoke_account_device")` is resolving causes
/// `main.ts`'s event listener to tear down `DevicesSettingsPanelController` (incrementing
/// `panelGeneration`), which races `devicesSettingsPanel.ts:437`'s `isCurrentGeneration(...)`
/// check and aborts `handleSelfDeviceRevoked(...)` — dropping or overwriting the dedicated
/// self-revocation guidance banner. Rust state is already synchronously purged and
/// `SessionSlot::Unauthenticated` before `Ok(resp)` resolves; exiting fullscreen best-effort
/// and letting `handleSelfDeviceRevoked` perform UI teardown + `refreshSnapshot()` avoids
/// the race cleanly.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn revoke_account_device(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    request: RevokeAccountDeviceRequest,
) -> Result<RevokeAccountDeviceResponseDto, DesktopError> {
    let resp = revoke_account_device_inner(state.inner(), request).await?;
    if resp.revoked_current_device {
        exit_main_window_fullscreen_best_effort(&app);
    }
    Ok(resp)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use veil_crypto::{MemoryLockPolicy, SecretBuffer, WorkspaceManifest};

    #[test]
    fn is_post_quantum_classification_and_device_summary_mapping() {
        let enrolled_at = DateTime::<Utc>::from_timestamp(1_797_000_000, 0).unwrap();
        let revoked_at = DateTime::<Utc>::from_timestamp(1_797_050_000, 0).unwrap();

        let pq_dev = DeviceKeyDto {
            device_id: "dev_pq_01".to_owned(),
            user_id: "usr_alice".to_owned(),
            label: Some("Alice Laptop".to_owned()),
            algorithm: "x25519-mlkem768".to_owned(),
            public_key_b64: "RAW_X25519_PUB_KEY_SECRET_CHECK".to_owned(),
            public_key_mlkem768_b64: Some("RAW_MLKEM_PUB_KEY_SECRET_CHECK".to_owned()),
            public_key_ed25519_b64: Some("RAW_ED25519_PUB_KEY_SECRET_CHECK".to_owned()),
            status: "active".to_owned(),
            enrolled_at,
            revoked_at: None,
            hardware_isolation_posture: String::new(),
            trust_posture: String::new(),
        };
        let classical_dev = DeviceKeyDto {
            device_id: "dev_legacy_02".to_owned(),
            user_id: "usr_alice".to_owned(),
            label: None,
            algorithm: "x25519".to_owned(),
            public_key_b64: "RAW_LEGACY_PUB_KEY".to_owned(),
            public_key_mlkem768_b64: None,
            public_key_ed25519_b64: None,
            status: "revoked".to_owned(),
            enrolled_at,
            revoked_at: Some(revoked_at),
            hardware_isolation_posture: String::new(),
            trust_posture: String::new(),
        };
        let unknown_alg_dev = DeviceKeyDto {
            device_id: "dev_unknown_03".to_owned(),
            algorithm: "unknown-alg".to_owned(),
            ..classical_dev.clone()
        };

        let pq_summary = map_device_key_to_summary(&pq_dev, Some("dev_pq_01"));
        assert!(pq_summary.is_post_quantum);
        assert!(pq_summary.is_current_device);
        assert_eq!(pq_summary.label.as_deref(), Some("Alice Laptop"));
        assert_eq!(pq_summary.revoked_at, None);

        let classical_summary = map_device_key_to_summary(&classical_dev, Some("dev_pq_01"));
        assert!(!classical_summary.is_post_quantum);
        assert!(!classical_summary.is_current_device);
        assert_eq!(classical_summary.label, None);
        assert_eq!(classical_summary.revoked_at, Some(revoked_at));

        let unknown_summary = map_device_key_to_summary(&unknown_alg_dev, None);
        assert!(!unknown_summary.is_post_quantum);
        assert!(!unknown_summary.is_current_device);

        // Strictly non-secret JSON check: zero raw key material fields or values.
        let pq_json = serde_json::to_string(&pq_summary).unwrap();
        assert!(!pq_json.contains("RAW_X25519_PUB_KEY_SECRET_CHECK"));
        assert!(!pq_json.contains("RAW_MLKEM_PUB_KEY_SECRET_CHECK"));
        assert!(!pq_json.contains("RAW_ED25519_PUB_KEY_SECRET_CHECK"));
        assert!(!pq_json.contains("public_key"));

        let pq_val = serde_json::to_value(&pq_summary).unwrap();
        assert_eq!(pq_val["revoked_at"], serde_json::Value::Null);

        let classical_val = serde_json::to_value(&classical_summary).unwrap();
        assert_eq!(classical_val["label"], serde_json::Value::Null);
    }

    #[test]
    fn pagination_guard_rejects_truncated_cyclic_and_page_cap_responses() {
        // Done cleanly on final page.
        assert_eq!(
            next_pagination_offset(Some(false), None, 0, 0, MAX_DEVICE_KEY_PAGES, "usr_a").unwrap(),
            None
        );
        assert_eq!(
            next_pagination_offset(None, None, 0, 0, MAX_DEVICE_KEY_PAGES, "usr_a").unwrap(),
            None
        );

        // Advancing cleanly to next page.
        assert_eq!(
            next_pagination_offset(Some(true), Some(100), 0, 0, MAX_DEVICE_KEY_PAGES, "usr_a")
                .unwrap(),
            Some(100)
        );

        // Truncated without next_offset fails closed.
        let err_trunc =
            next_pagination_offset(Some(true), None, 0, 0, MAX_DEVICE_KEY_PAGES, "usr_a")
                .unwrap_err();
        assert!(matches!(
            err_trunc,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("truncated")
        ));

        // Cyclic / non-advancing next_offset fails closed.
        let err_eq =
            next_pagination_offset(Some(true), Some(100), 100, 1, MAX_DEVICE_KEY_PAGES, "usr_a")
                .unwrap_err();
        assert!(matches!(
            err_eq,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("non-advancing")
        ));
        let err_back =
            next_pagination_offset(Some(true), Some(50), 100, 1, MAX_DEVICE_KEY_PAGES, "usr_a")
                .unwrap_err();
        assert!(matches!(
            err_back,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("non-advancing")
        ));

        // Exceeding MAX_DEVICE_KEY_PAGES fails closed.
        let err_cap = next_pagination_offset(
            Some(true),
            Some(1600),
            1500,
            MAX_DEVICE_KEY_PAGES - 1,
            MAX_DEVICE_KEY_PAGES,
            "usr_a",
        )
        .unwrap_err();
        assert!(matches!(
            err_cap,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("pagination limit")
        ));
    }

    #[test]
    fn scoped_purge_guard_zeroizes_wkek_and_manifest_on_ok_and_error_paths() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let now = DateTime::<Utc>::from_timestamp(1_797_000_000, 0).unwrap();
        let hook_fires = Arc::new(AtomicUsize::new(0));

        // Ok path: ScopedPurgeGuard drops and scrubs all registered secrets.
        let (wkek_handle_ok, manifest_handle_ok) = {
            let registry = PurgeRegistry::new();
            let fires_clone = Arc::clone(&hook_fires);
            let _hook_id = registry.register_hook(move |_| {
                fires_clone.fetch_add(1, Ordering::SeqCst);
            });
            let _guard = ScopedPurgeGuard::new(registry.clone());
            let wkek = SecretBuffer::with_policy([0xAB; 32], MemoryLockPolicy::BestEffort).unwrap();
            let manifest = WorkspaceManifest::new(
                veil_crypto::WorkspaceId::random(),
                "Secret Workspace",
                1,
                now,
                now,
            )
            .unwrap();
            let h_wkek = registry.register_secret(wkek);
            let h_manifest = registry.register_secret(manifest);
            assert!(!h_wkek.is_purged());
            assert!(!h_manifest.is_purged());
            (h_wkek, h_manifest)
        };
        assert!(wkek_handle_ok.is_purged());
        assert!(manifest_handle_ok.is_purged());
        assert_eq!(hook_fires.load(Ordering::SeqCst), 1);

        // Error early-return path: ScopedPurgeGuard still scrubs all registered secrets.
        let mut captured_wkek: Option<SharedSecretHandle<SecretBuffer>> = None;
        let mut err_run = || -> Result<(), DesktopError> {
            let registry = PurgeRegistry::new();
            let _guard = ScopedPurgeGuard::new(registry.clone());
            let wkek = SecretBuffer::with_policy([0xCD; 32], MemoryLockPolicy::BestEffort).unwrap();
            let handle = registry.register_secret(wkek);
            captured_wkek = Some(handle);
            Err(DesktopError::CapabilityDenied(
                "simulated early fail".to_owned(),
            ))
        };
        assert!(err_run().is_err());
        assert!(captured_wkek.expect("captured handle").is_purged());
    }

    #[test]
    fn request_debug_is_redacted_and_sanitized() {
        let session_id = Uuid::new_v4();
        let rotate_req = RotateWorkspaceWkekRequest {
            workspace_id: "ws_11111111-1111-4111-8111-111111111111".to_owned(),
            require_pq: true,
            device_id: Some("dev_secret_id".to_owned()),
            expected_session_id: Some(session_id),
        };
        let rotate_dbg = format!("{rotate_req:?}");
        assert!(rotate_dbg.contains("RotateWorkspaceWkekRequest"));
        assert!(rotate_dbg.contains("has_device_id: true"));
        assert!(rotate_dbg.contains("has_expected_session_id: true"));
        assert!(!rotate_dbg.contains(&session_id.to_string()));
        assert!(!rotate_dbg.contains("dev_secret_id"));

        let list_req = ListAccountDevicesRequest {
            expected_session_id: Some(session_id),
        };
        let list_dbg = format!("{list_req:?}");
        assert!(list_dbg.contains("ListAccountDevicesRequest"));
        assert!(list_dbg.contains("has_expected_session_id: true"));
        assert!(!list_dbg.contains(&session_id.to_string()));

        let revoke_req = RevokeAccountDeviceRequest {
            device_id: "dev_target_01".to_owned(),
            expected_session_id: Some(session_id),
        };
        let revoke_dbg = format!("{revoke_req:?}");
        assert!(revoke_dbg.contains("RevokeAccountDeviceRequest"));
        assert!(revoke_dbg.contains("dev_target_01"));
        assert!(revoke_dbg.contains("has_expected_session_id: true"));
        assert!(!revoke_dbg.contains(&session_id.to_string()));
    }

    #[test]
    fn sanitize_caller_device_verification_error_strips_local_paths() {
        let leaky = CliError::CapabilityDenied(
            "failed to load local AEAD-authenticated keystore for active device `dev_1` while verifying server key directory: I/O error: /home/secret-user/.veil/devices/dev_1.keystore.json not found".to_owned(),
        );
        let sanitized = sanitize_caller_device_verification_error(leaky);
        let text = sanitized.to_string();
        assert!(!text.contains("/home/secret-user"));
        assert!(!text.contains(".keystore.json"));
        assert!(matches!(
            sanitized,
            DesktopError::SecurityPolicyViolation(_)
        ));
    }
}
