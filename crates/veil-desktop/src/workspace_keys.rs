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
    wrap_workspace_key_for_server,
};
use veil_cli::{
    BlobFreshnessCommitmentInputDto, CallerCommitmentSignerCoords, CapabilityAccessMode, CliError,
    DeviceKeyDto, DeviceRosterStatementInputDto, DirectoryDeviceView, ERR_DEVICE_ROSTER_UNVERIFIED,
    ERR_MANIFEST_ROLLBACK_DETECTED, ERR_PQ_HYBRID_KEM_REQUIRED, ERR_SIGNED_AUTHORITY_REQUIRED,
    ERR_WORKSPACE_AUTHORITY_INVALID, EpochVerificationMode, IdentityPinStore, LocalSession,
    MAX_DEVICE_KEY_PAGES, ResourceCommitmentPinV2, RootKeystore, SecretText,
    VerifiedRecipientDevice, VerifiedWorkspaceAuthorityChain, WkekEpochCommitmentInputDto,
    WorkspaceStateStore, build_signed_blob_commitment, ephemeral_retrieve_verified,
    persist_resource_commitment_pin, prefetch_and_verify_workspace_epoch_metadata, sha256_bytes,
    update_authority_pin_fields, update_wkek_pin_fields, verify_and_unwrap_prefetched_epoch,
    verify_directory_devices_against_roster, verify_recipient_devices_against_roster,
};
use veil_core::{DeviceId, DeviceKeyAlgorithm, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    EncryptedWorkspaceManifest, OpaqueBlobName, PayloadKey, PurgeRegistry, Purgeable as _,
    RosterDeviceStatus, RosterKemAlgorithm, SharedSecretHandle, UnsignedDeviceRosterStatement,
    UnsignedWkekEpochCommitment, WkekEpochCommitment, WkekRecipientDevice, WkekWrapPosture,
    WorkspaceAuthorityRole, WrappedWorkspaceKeyLink, compute_recipient_devices_hash,
    compute_wkek_key_commitment, generate_symmetric_key, hash_wkek_epoch_commitment,
    scrub_stack_frame, sign_device_roster_statement, validate_recipient_devices_for_posture,
    verify_device_roster_transition,
};
use veil_storage::{BlobAddress, BlobId, BlobStream, StorageError, WriteCondition};

use crate::display_protection::DisplayProtectionManager;
use crate::editor_io::ScopedPurgeGuard;
use crate::error::DesktopError;
use crate::ipc::exit_main_window_fullscreen_best_effort;
use crate::state::{DesktopAppState, map_dpop_missing_to_vault_locked};
use crate::verification_adapter::{
    load_identity_pins_and_local_rpk_blocking, load_workspace_and_identity_pins_blocking,
    persist_verified_epoch_pins_blocking, sanitize_local_store_error, save_identity_pins_blocking,
};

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
    /// Explicit operator confirmation to recover and rotate a stale workspace epoch whose
    /// previous `WkekEpochCommitment` was signed by a now-revoked device (ADR-005 §3.2.3 Path B).
    #[serde(default)]
    pub confirm_revoked_signer: Option<bool>,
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
            .field("confirm_revoked_signer", &self.confirm_revoked_signer)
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
/// redacted [`fmt::Debug`]).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeAccountDeviceRequest {
    /// Opaque target enrolled device identifier to revoke (`dev_...`).
    pub device_id: String,
    /// Optional account identity passphrase required when the account has a signed
    /// `DeviceRosterStatement` (`RPK_u`) so revocation commits a signed `Revoked` tombstone via
    /// `POST /v1/identity/roster`. Omitted on legacy unbootstrapped accounts.
    #[serde(default)]
    pub root_passphrase: Option<SecretText>,
    /// Optional expected desktop session identifier for strict session-continuity enforcement.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for RevokeAccountDeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokeAccountDeviceRequest")
            .field("device_id", &self.device_id)
            .field("has_root_passphrase", &self.root_passphrase.is_some())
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
    /// Current enrollment status (`"pending_approval"`, `"active"`, or `"revoked"`).
    pub status: String,
    /// `true` iff this device matches the currently active/unlocked desktop device.
    pub is_current_device: bool,
    /// UTC timestamp when the device was enrolled (RFC 3339).
    pub enrolled_at: DateTime<Utc>,
    /// Optional UTC timestamp when the device was revoked (RFC 3339), serialized explicitly as
    /// `null` when active.
    #[serde(default)]
    pub revoked_at: Option<DateTime<Utc>>,
    /// `true` strictly iff this device is `"active"` and its identity and key material were
    /// verified as `RosterDeviceStatus::Active` against the account's signed
    /// `DeviceRosterStatement` chain pinned in `IdentityPinStore`.
    /// Always `false` for `"pending_approval"` devices, `"revoked"` devices, and unbootstrapped
    /// accounts without `RPK_u`.
    pub roster_verified: bool,
}

/// Non-secret account device directory returned by `list_account_devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDevicesDto {
    /// Currently active/unlocked desktop device identifier, serialized explicitly as `null`
    /// when unknown.
    #[serde(default)]
    pub current_device_id: Option<String>,
    /// Enrolled active, pending, and revoked devices belonging to the authenticated account.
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
pub(crate) struct ContinuityGuard {
    pub(crate) active_session_id: Uuid,
    pub(crate) initial_switch_epoch: u64,
    pub(crate) initial_display_purge_epoch: u64,
    pub(crate) initial_display_guard: Option<(Arc<DisplayProtectionManager>, u64)>,
}

impl ContinuityGuard {
    /// Verifies session continuity, workspace-switch epoch, and OS display-capture protection
    /// without re-checking TOTP step-up TTL (used for read-only `list_account_devices` and
    /// post-commit cleanup after durable server commit).
    pub(crate) fn verify_session_and_display(
        &self,
        state: &DesktopAppState,
    ) -> Result<(), DesktopError> {
        state.verify_workspace_mutation_continuity(
            self.active_session_id,
            self.initial_switch_epoch,
            self.initial_display_purge_epoch,
            self.initial_display_guard.as_ref(),
        )
    }

    /// Verifies session continuity, workspace-switch epoch, OS display-capture protection,
    /// AND fresh TOTP step-up assertion TTL.
    pub(crate) fn verify(&self, state: &DesktopAppState) -> Result<(), DesktopError> {
        self.verify_session_and_display(state)?;
        state.ensure_fresh_step_up(self.active_session_id)
    }
}

pub(crate) fn snapshot_session(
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
    roster_verified: bool,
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
        roster_verified,
    }
}

/// Sanitizes caller local keystore verification errors so no local filesystem path can ever
/// cross the IPC error boundary, while preserving ALL canonical Story 3 security error codes.
pub(crate) fn sanitize_caller_device_verification_error(err: CliError) -> DesktopError {
    if let CliError::CapabilityDenied(ref msg) = err
        && crate::error::extract_story3_security_code(msg).is_some()
    {
        return DesktopError::from(err);
    }
    match err {
        CliError::CapabilityDenied(msg) if msg.contains("while verifying server key directory") => {
            DesktopError::SecurityPolicyViolation(
                "failed to verify caller device keystore against server key directory".to_owned(),
            )
        }
        CliError::CapabilityDenied(msg) if msg.contains("is missing or not active") => {
            DesktopError::SecurityPolicyViolation(
                "active caller device was omitted or not active in server key directory".to_owned(),
            )
        }
        CliError::CapabilityDenied(msg) => DesktopError::SecurityPolicyViolation(msg),
        CliError::Io(_) | CliError::Config(_) => DesktopError::SecurityPolicyViolation(
            "failed to verify caller device keystore against server key directory".to_owned(),
        ),
        other => DesktopError::from(other),
    }
}

fn build_sorted_wkek_recipient_devices(
    devices: &[VerifiedRecipientDevice],
) -> Result<Vec<WkekRecipientDevice>, DesktopError> {
    let mut out = Vec::with_capacity(devices.len());
    for dev in devices {
        let dpk = dev.device_signing_pk.ok_or_else(|| {
            DesktopError::Config(format!(
                "recipient device `{}:{}` missing verified Ed25519 signing key for WkekEpochCommitment",
                dev.user_id, dev.device_id
            ))
        })?;
        let (kem_algorithm, public_key_x25519, public_key_mlkem768) = match &dev.pubkey {
            RecipientDevicePublicKey::Classical(x) => {
                (RosterKemAlgorithm::X25519, *x.as_bytes(), Vec::new())
            }
            RecipientDevicePublicKey::Hybrid(h) => (
                RosterKemAlgorithm::X25519MlKem768,
                *h.x25519.as_bytes(),
                h.ml_kem_768.as_bytes().to_vec(),
            ),
        };
        out.push(WkekRecipientDevice {
            user_id: dev.user_id.clone(),
            device_id: dev.device_id.clone(),
            kem_algorithm,
            public_key_x25519,
            public_key_mlkem768,
            device_signing_pk: dpk,
        });
    }
    out.sort_by(|a, b| {
        a.user_id
            .as_bytes()
            .cmp(b.user_id.as_bytes())
            .then_with(|| a.device_id.as_bytes().cmp(b.device_id.as_bytes()))
    });
    Ok(out)
}

async fn best_effort_update_workspace_state_v2(
    state: &DesktopAppState,
    core_ws_id: &WorkspaceId,
    new_manifest_blob_id: &str,
    verified_authority_opt: Option<VerifiedWorkspaceAuthorityChain>,
    signed_new_commitment: Option<(WkekEpochCommitment, [u8; 32])>,
    new_manifest_commitment_pin: Option<ResourceCommitmentPinV2>,
    now: DateTime<Utc>,
) {
    let session_store = state.session_store().clone();
    let ws_id = core_ws_id.clone();
    let new_blob_id = new_manifest_blob_id.to_owned();
    let _ = tokio::task::spawn_blocking(move || {
        let ws_store = WorkspaceStateStore::from_session_store(&session_store);
        let res = ws_store.update_security_pin(&ws_id, Some(&new_blob_id), now, |pin| {
            if let Some(ref auth) = verified_authority_opt
                && !auth.statements.is_empty()
            {
                update_authority_pin_fields(pin, auth);
            }
            if let Some((ref comm, ref comm_hash)) = signed_new_commitment {
                update_wkek_pin_fields(pin, comm, comm_hash);
            }
            Ok(())
        });
        if res.is_err() {
            tracing::warn!(
                workspace_id = %ws_id,
                "best-effort local workspace v2 state save failed after WKEK rotation commit"
            );
        }
        if let Some(ref mpin) = new_manifest_commitment_pin
            && persist_resource_commitment_pin(
                &ws_store,
                &ws_id,
                WORKSPACE_MANIFEST_RESOURCE_ID,
                mpin,
                Some(&new_blob_id),
                now,
            )
            .is_err()
        {
            tracing::warn!(
                workspace_id = %ws_id,
                "best-effort local manifest commitment pin save failed after WKEK rotation commit"
            );
        }
    })
    .await;
}

// ---------------------------------------------------------------------------
// F14 + F21/F23: rotate_workspace_wkek
// ---------------------------------------------------------------------------

/// Deterministic Rust-only implementation of `rotate_workspace_wkek` (F14 + ADR-005 §3.2.3 Path B).
#[allow(clippy::too_many_lines)]
pub async fn rotate_workspace_wkek_inner(
    state: &DesktopAppState,
    request: RotateWorkspaceWkekRequest,
) -> Result<RotateWorkspaceWkekResponseDto, DesktopError> {
    // Validate opaque identifiers up front before touching session/vault/network.
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&request.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let confirm_revoked_signer = request.confirm_revoked_signer.unwrap_or(false);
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
    let caller_uid = UserId::new(&caller_user_id)?;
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

    // .await #2: Phase 0 (`spawn_blocking`): load local v2 workspace state & identity pins.
    continuity.verify(state)?;
    let load_pins_res =
        load_workspace_and_identity_pins_blocking(state.session_store(), &core_ws_id).await;
    continuity.verify(state)?;
    let (local_ws, initial_identity_pins) = load_pins_res?;

    // .await #3: Mount blind storage BEFORE Phase 1 so Phase 1 downloads the encrypted manifest
    // blob + `manifest_version_token` strictly BEFORE any plaintext WKEK is unwrapped.
    continuity.verify(state)?;
    let backend_res = state.resolve_mounted_storage_backend(&core_ws_id).await;
    continuity.verify(state)?;
    let backend = backend_res?;

    // .await #4: Phase 1 (Async, ZERO plaintext WKEK in RAM — single authoritative GET /authority).
    let now = state.now();
    continuity.verify(state)?;
    let prefetched_res = {
        let mut session_snapshot = snapshot_session(&session_handle)?;
        let res = prefetch_and_verify_workspace_epoch_metadata(
            &dpop_api,
            &session_snapshot,
            &core_ws_id,
            retrieved,
            local_ws.as_ref(),
            initial_identity_pins,
            Some(backend.as_ref()),
            EpochVerificationMode::RotateWkekRecovery {
                confirm_revoked_signer,
            },
            now,
        )
        .await;
        session_snapshot.purge();
        res
    };
    continuity.verify(state)?;
    let prefetched = prefetched_res.map_err(|err| match err {
        veil_cli::VerificationGateError::Cli(cli_err) => map_dpop_missing_to_vault_locked(cli_err),
        other => DesktopError::from(other),
    })?;

    // Early synchronous Phase 2 preflight when stale revoked-signer is unconfirmed:
    // proves HKDF + `key_chain` back to `local_highest_wk_version` BEFORE prompting confirmation
    // (a forged `key_chain` fails closed with `WKEK_COMMITMENT_INVALID` rather than prompting!)
    // and returns `WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED` with 0 member/storage mutations.
    if prefetched.stale_revoked_signer_warning.is_some() && !confirm_revoked_signer {
        if resolved_keypair.handle().is_purged() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while verifying stale workspace epoch".to_owned(),
            ));
        }
        match verify_and_unwrap_prefetched_epoch(
            prefetched.clone(),
            &device_id,
            resolved_keypair.handle(),
            &op_registry,
            lock_policy,
        ) {
            Ok(unlocked) => {
                unlocked.purge_secrets();
            }
            Err(err) => {
                scrub_stack_frame();
                return Err(DesktopError::from(err));
            }
        }
    }

    let signed_authority_active =
        prefetched.signed_mode && !prefetched.verified_authority_chain.is_empty();
    let verified_authority = VerifiedWorkspaceAuthorityChain {
        statements: prefetched.verified_authority_chain.clone(),
        hashes: prefetched.verified_authority_hashes.clone(),
        genesis_wk_version: prefetched.genesis_wk_version,
    };
    let prev_commitment_strict_pq = prefetched
        .head_commitment
        .as_ref()
        .is_some_and(|c| c.wrap_posture.is_strict_pq_hybrid());
    let effective_require_pq = request.require_pq || prev_commitment_strict_pq;
    let prev_commitment_hash_for_next = prefetched.head_commitment_hash.unwrap_or([0u8; 32]);
    let genesis_wk_version_opt = prefetched.genesis_wk_version;
    let old_manifest_blob_id_str = prefetched.retrieved.current_blob_id.clone();
    let old_manifest_version = prefetched
        .manifest_version_token
        .clone()
        .ok_or_else(|| DesktopError::Config("manifest blob version token missing".to_owned()))?;

    // Target member enumeration: signed authority members in signed mode; unsigned roles fallback
    // strictly for legacy unsigned workspaces (rolling compatibility).
    let mut member_user_ids = BTreeSet::new();
    if signed_authority_active {
        let latest_auth = verified_authority.latest().ok_or_else(|| {
            DesktopError::security_verification(
                ERR_WORKSPACE_AUTHORITY_INVALID,
                "verified authority chain missing latest statement".to_owned(),
            )
        })?;
        let caller_member = latest_auth
            .members
            .iter()
            .find(|m| m.user_id == caller_user_id)
            .ok_or_else(|| {
                DesktopError::security_verification(
                    ERR_WORKSPACE_AUTHORITY_INVALID,
                    format!(
                        "caller `{caller_user_id}` is not an active member in signed workspace authority"
                    ),
                )
            })?;
        if !matches!(
            caller_member.role,
            WorkspaceAuthorityRole::Owner | WorkspaceAuthorityRole::Admin
        ) {
            return Err(DesktopError::CapabilityDenied(
                "only workspace owners and admins in signed authority can rotate workspace encryption keys".to_owned(),
            ));
        }
        for member in &latest_auth.members {
            member_user_ids.insert(member.user_id.clone());
        }
    } else {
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
        for assignment in &roles_resp.roles {
            if assignment.resource_id.is_none() && assignment.revoked_at.is_none() {
                member_user_ids.insert(assignment.user_id.clone());
            }
        }
        member_user_ids.insert(caller_user_id.clone());
    }

    let mut identity_pins = prefetched.staged_identity_pins.clone();
    let caller_auth_rpk = verified_authority.member_root_pk(caller_uid.as_str())?;
    let mut seen_devices = BTreeSet::new();
    let mut target_devices: Vec<VerifiedRecipientDevice> = Vec::new();

    // .await #5 (loop): Paginate caller's own enrolled devices + signed roster.
    let mut aggregated_own_devices = Vec::new();
    let mut own_root_identity = None;
    let mut own_roster_statement = None;
    let mut own_roster_statements = Vec::new();
    let mut own_offset = 0u64;
    let own_since_seq = identity_pins
        .get_pin(dpop_api.base_url(), &caller_uid)
        .map_err(|err| sanitize_local_store_error(err, "identity pin store"))?
        .and_then(|p| (p.last_verified_roster_seq > 0).then_some(p.last_verified_roster_seq));

    for page_idx in 0..MAX_DEVICE_KEY_PAGES {
        continuity.verify(state)?;
        let page_offset = (page_idx > 0).then_some(own_offset);
        let page_since = (page_idx == 0).then_some(own_since_seq).flatten();
        let page_res = {
            let mut session_snapshot = snapshot_session(&session_handle)?;
            let res = dpop_api
                .list_devices_page_since(
                    &session_snapshot.access_token,
                    None,
                    page_offset,
                    page_since,
                )
                .await;
            session_snapshot.purge();
            res
        };
        continuity.verify(state)?;
        let page = page_res.map_err(map_dpop_missing_to_vault_locked)?;
        if page_idx == 0 {
            own_root_identity = page.root_identity;
            own_roster_statement = page.roster_statement;
            own_roster_statements = page.roster_statements;
        }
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

    // Offload caller local keystore + signed roster verification to `spawn_blocking`.
    // Pass `require_pq = false` here so strict-PQ preflight below emits canonical error codes
    // while `identity_pins` still enforces `device_kem_floors` anti-downgrade.
    continuity.verify(state)?;
    let (verified_caller_devices, caller_roster_head, updated_pins_after_caller) = {
        let store_for_task = state.session_store().clone();
        let server_url = dpop_api.base_url().to_owned();
        let uid_for_task = caller_uid.clone();
        let dev_for_task = device_id.clone();
        let own_for_task = aggregated_own_devices;
        let mut pins_for_task = identity_pins;
        let verify_res = tokio::task::spawn_blocking(move || {
            let views: Vec<DirectoryDeviceView<'_>> =
                own_for_task.iter().map(DirectoryDeviceView::from).collect();
            let (devices, roster_head) = verify_recipient_devices_against_roster(
                &server_url,
                &uid_for_task,
                &views,
                own_root_identity.as_ref(),
                own_roster_statement.as_ref(),
                &own_roster_statements,
                caller_auth_rpk.as_ref(),
                &mut pins_for_task,
                Some((&store_for_task, &dev_for_task)),
                false,
                now,
            )
            .map_err(sanitize_caller_device_verification_error)?;
            Ok::<_, DesktopError>((devices, roster_head, pins_for_task))
        })
        .await;
        continuity.verify(state)?;
        verify_res.map_err(|_| {
            DesktopError::SecurityPolicyViolation(
                "failed to verify caller device keystore against server key directory".to_owned(),
            )
        })??
    };
    identity_pins = updated_pins_after_caller;
    let caller_roster_coords = caller_roster_head.map(|h| (h.root_generation, h.roster_seq));

    for dev in verified_caller_devices {
        if seen_devices.insert(dev.device_id.clone()) {
            target_devices.push(dev);
        }
    }

    // .await #6 (loop): Paginate & verify each other active workspace member's device roster.
    for member_uid_str in &member_user_ids {
        if member_uid_str == &caller_user_id {
            continue;
        }
        let member_uid = UserId::new(member_uid_str)?;
        let member_auth_rpk = verified_authority.member_root_pk(member_uid.as_str())?;
        let member_since_seq = identity_pins
            .get_pin(dpop_api.base_url(), &member_uid)
            .map_err(|err| sanitize_local_store_error(err, "identity pin store"))?
            .and_then(|p| (p.last_verified_roster_seq > 0).then_some(p.last_verified_roster_seq));

        let mut aggregated_member_devices = Vec::new();
        let mut member_root_identity = None;
        let mut member_roster_statement = None;
        let mut member_roster_statements = Vec::new();
        let mut member_offset = 0u64;
        let mut member_missing = false;

        for page_idx in 0..MAX_DEVICE_KEY_PAGES {
            continuity.verify(state)?;
            let page_offset = (page_idx > 0).then_some(member_offset);
            let page_since = (page_idx == 0).then_some(member_since_seq).flatten();
            let page_res = {
                let mut session_snapshot = snapshot_session(&session_handle)?;
                let res = dpop_api
                    .get_user_device_public_keys_with_roster_page(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &member_uid,
                        Some(&core_ws_id),
                        Some(&manifest_res_id),
                        Some(&device_id),
                        None,
                        page_offset,
                        page_since,
                    )
                    .await;
                session_snapshot.purge();
                res
            };
            continuity.verify(state)?;
            let page = match page_res {
                Ok(p) => p,
                Err(CliError::Server { status: 404, .. }) if !signed_authority_active => {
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
            if page_idx == 0 {
                member_root_identity = page.root_identity;
                member_roster_statement = page.roster_statement;
                member_roster_statements = page.roster_statements;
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

        let member_views: Vec<DirectoryDeviceView<'_>> = aggregated_member_devices
            .iter()
            .map(DirectoryDeviceView::from)
            .collect();
        let (verified_member_devices, _) = verify_recipient_devices_against_roster(
            dpop_api.base_url(),
            &member_uid,
            &member_views,
            member_root_identity.as_ref(),
            member_roster_statement.as_ref(),
            &member_roster_statements,
            member_auth_rpk.as_ref(),
            &mut identity_pins,
            None,
            false,
            now,
        )?;
        for dev in verified_member_devices {
            if seen_devices.insert(dev.device_id.clone()) {
                target_devices.push(dev);
            }
        }
    }

    if target_devices.is_empty() {
        return Err(DesktopError::Config(
            "no active enrolled devices available to wrap rotated workspace key".to_owned(),
        ));
    }

    // Strict-PQ preflight: reject any active classical device BEFORE entering Phase 2 or staging!
    if effective_require_pq {
        let blocking_ids: Vec<String> = target_devices
            .iter()
            .filter(|dev| !dev.pubkey.is_hybrid())
            .map(|dev| format!("{}:{}", dev.user_id, dev.device_id))
            .collect();
        if !blocking_ids.is_empty() {
            if request.require_pq {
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
            return Err(DesktopError::security_verification(
                ERR_PQ_HYBRID_KEM_REQUIRED,
                format!(
                    "workspace requires strict post-quantum hybrid keys; classical device(s) block rotation: {}",
                    blocking_ids.join(", ")
                ),
            ));
        }
    }

    let wrapped_device_count = target_devices.len();
    let recipient_user_count = target_devices
        .iter()
        .map(|dev| dev.user_id.as_str())
        .collect::<BTreeSet<&str>>()
        .len();
    let all_pq_hybrid = target_devices.iter().all(|dev| dev.pubkey.is_hybrid());

    // Phase 2 — 100% Synchronous, ZERO-`.await` Crypto Critical Section:
    // Verify & unwrap old WKEK + manifest (+ Path B key_chain proof) -> generate new WKEK ->
    // wrap chain link -> seal new manifest -> wrap envelopes -> sign WkekEpochCommitment ->
    // UNCONDITIONALLY purge all plaintext WKEK & manifest handles before ANY `.await`!
    if resolved_keypair.handle().is_purged() {
        return Err(DesktopError::SessionLocked(
            "desktop session locked while unwrapping workspace key".to_owned(),
        ));
    }
    let old_manifest_expected_revision: Option<u64> = prefetched.retrieved.current_revision;
    let old_manifest_prev_sha256: [u8; 32] = if old_manifest_expected_revision.is_some() {
        prefetched
            .manifest_bytes
            .as_deref()
            .map_or([0u8; 32], sha256_bytes)
    } else {
        [0u8; 32]
    };
    let unlocked = verify_and_unwrap_prefetched_epoch(
        prefetched,
        &device_id,
        resolved_keypair.handle(),
        &op_registry,
        lock_policy,
    )
    .map_err(DesktopError::from)?;

    let manifest_cipher = unlocked.manifest_cipher;
    let mut pin_updates = unlocked.pin_updates.clone();
    pin_updates.staged_identity_pins = identity_pins;

    let old_wkek_buf_handle = unlocked.wkek_buf_handle.clone();
    unlocked.wkek_key_handle.purge_now();
    let Some(manifest_handle) = unlocked.manifest_handle.clone() else {
        unlocked.purge_secrets();
        return Err(DesktopError::Config(
            "decrypted workspace manifest unavailable for key rotation".to_owned(),
        ));
    };

    let new_wkek_buf = match generate_symmetric_key(lock_policy) {
        Ok(buf) => buf,
        Err(err) => {
            unlocked.purge_secrets();
            return Err(DesktopError::from(err));
        }
    };
    let new_wkek_key = match new_wkek_buf
        .try_clone()
        .and_then(PayloadKey::from_secret_buffer)
    {
        Ok(key) => key,
        Err(err) => {
            drop(new_wkek_buf);
            unlocked.purge_secrets();
            return Err(DesktopError::from(err));
        }
    };
    let new_wkek_buf_handle = op_registry.register_secret(new_wkek_buf);
    let new_wkek_key_handle = op_registry.register_secret(new_wkek_key);

    let chain_link_res = old_wkek_buf_handle.with_lock(|old_wkek| {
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
    });
    old_wkek_buf_handle.purge_now();
    scrub_stack_frame();
    let chain_link = match chain_link_res {
        Ok(link) => link,
        Err(err) => {
            manifest_handle.purge_now();
            new_wkek_key_handle.purge_now();
            new_wkek_buf_handle.purge_now();
            scrub_stack_frame();
            return Err(DesktopError::from(err));
        }
    };

    let new_manifest_wire_res = manifest_handle.with_lock(|m| {
        m.record_wkek_link(chain_link)?;
        let effective_ts = now.max(m.created_at);
        m.bump_revision(effective_ts)?;
        let rev = m.revision;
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
        Ok::<(u64, Vec<u8>), DesktopError>((rev, wire))
    });
    manifest_handle.purge_now();
    new_wkek_key_handle.purge_now();
    scrub_stack_frame();
    let (new_manifest_revision, new_manifest_wire) = match new_manifest_wire_res {
        Ok(pair) => pair,
        Err(err) => {
            new_wkek_buf_handle.purge_now();
            scrub_stack_frame();
            return Err(err);
        }
    };

    let new_manifest_blob_name = OpaqueBlobName::random();
    let new_manifest_sha256 = sha256_bytes(&new_manifest_wire);

    let mut new_envelopes = Vec::with_capacity(wrapped_device_count);
    for dev in &target_devices {
        let wrapped = new_wkek_buf_handle.with_lock(|new_wkek| {
            wrap_workspace_key_for_server(
                new_wkek,
                core_ws_id.as_str(),
                &dev.user_id,
                &dev.device_id,
                manifest_cipher,
                new_wk_version,
                &dev.pubkey,
                effective_require_pq,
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

    // Sign WkekEpochCommitment[new_wk_version] inside the zero-`.await` critical section!
    let signed_new_commitment: Option<(WkekEpochCommitment, [u8; 32])> = if signed_authority_active
        && genesis_wk_version_opt.is_some_and(|g| new_wk_version >= g)
    {
        let comm_res: Result<(WkekEpochCommitment, [u8; 32]), DesktopError> = (|| {
            let latest_auth = verified_authority.latest().ok_or_else(|| {
                DesktopError::security_verification(
                    ERR_WORKSPACE_AUTHORITY_INVALID,
                    "verified authority chain missing latest statement".to_owned(),
                )
            })?;
            let latest_auth_hash = verified_authority.latest_hash().ok_or_else(|| {
                DesktopError::security_verification(
                    ERR_WORKSPACE_AUTHORITY_INVALID,
                    "verified authority hash missing".to_owned(),
                )
            })?;
            let (signer_root_gen, signer_roster_seq) = caller_roster_coords.ok_or_else(|| {
                DesktopError::Config(
                    "caller signed device roster required to sign rotated WkekEpochCommitment"
                        .to_owned(),
                )
            })?;
            let wrap_posture = if effective_require_pq {
                WkekWrapPosture::StrictPqHybrid
            } else {
                WkekWrapPosture::MixedClassical
            };
            let recipient_devices = build_sorted_wkek_recipient_devices(&target_devices)?;
            validate_recipient_devices_for_posture(wrap_posture, &recipient_devices)?;
            let recipient_devices_hash = compute_recipient_devices_hash(&recipient_devices)?;
            let wkek_key_commitment = new_wkek_buf_handle.with_lock(|new_wkek| {
                compute_wkek_key_commitment(
                    new_wkek,
                    core_ws_id.as_str(),
                    new_wk_version,
                    &prev_commitment_hash_for_next,
                    latest_auth.authority_seq,
                    &latest_auth_hash,
                    wrap_posture,
                    manifest_cipher,
                    &recipient_devices_hash,
                )
            })?;
            let unsigned_comm = UnsignedWkekEpochCommitment {
                workspace_id: core_ws_id.as_str().to_owned(),
                wk_version: new_wk_version,
                prev_commitment_hash: prev_commitment_hash_for_next,
                authority_seq: latest_auth.authority_seq,
                authority_statement_hash: latest_auth_hash,
                wrap_posture,
                payload_cipher_suite: manifest_cipher,
                recipient_devices_hash,
                wkek_key_commitment,
                issued_at: now.timestamp(),
                signer_user_id: caller_user_id.clone(),
                signer_root_generation: signer_root_gen,
                signer_roster_seq,
                signer_device_id: Some(device_id.as_str().to_owned()),
            };
            let signed = resolved_keypair
                .handle()
                .with_lock(|kp| kp.sign_wkek_epoch_commitment(unsigned_comm))?;
            let hash = hash_wkek_epoch_commitment(&signed)?;
            Ok((signed, hash))
        })();
        match comm_res {
            Ok(pair) => Some(pair),
            Err(err) => {
                new_wkek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(err);
            }
        }
    } else {
        None
    };

    // MANDATORY: purge ALL plaintext WKEK handles + scrub stack BEFORE ANY `.await`!
    new_wkek_buf_handle.purge_now();
    scrub_stack_frame();

    // Sign ADR-005 §3.5.1 BlobFreshnessCommitment for the rotated manifest blob (Owner/Admin).
    let (blob_commitment_input_opt, signed_blob_comm_auth_seq): (
        Option<BlobFreshnessCommitmentInputDto>,
        Option<u64>,
    ) = if signed_authority_active {
        let latest_auth = verified_authority.latest().ok_or_else(|| {
            DesktopError::security_verification(
                ERR_WORKSPACE_AUTHORITY_INVALID,
                "verified authority chain missing latest statement".to_owned(),
            )
        })?;
        let (signer_root_gen, signer_roster_seq) = caller_roster_coords.ok_or_else(|| {
            DesktopError::Config(
                "caller signed device roster required to sign rotated manifest BlobFreshnessCommitment"
                    .to_owned(),
            )
        })?;
        let signed_blob_comm = build_signed_blob_commitment(
            resolved_keypair.handle(),
            &core_ws_id,
            &manifest_res_id,
            new_wk_version,
            new_manifest_revision,
            new_manifest_blob_name.as_str(),
            new_manifest_sha256,
            old_manifest_prev_sha256,
            &caller_user_id,
            &device_id,
            CallerCommitmentSignerCoords {
                authority_seq: latest_auth.authority_seq,
                signer_root_generation: signer_root_gen,
                signer_roster_seq,
            },
        )
        .map_err(DesktopError::from)?;
        scrub_stack_frame();
        (
            Some(BlobFreshnessCommitmentInputDto::from_signed(
                &signed_blob_comm,
                old_manifest_expected_revision,
            )),
            Some(signed_blob_comm.authority_seq),
        )
    } else {
        (None, None)
    };

    // Phase 3a (`spawn_blocking`, pre-commit, `persist_wkek_pin = false`):
    // Persist verified member identity pins & authority pins without advancing `highest_wk_version`.
    continuity.verify(state)?;
    let pre_persist_res = persist_verified_epoch_pins_blocking(
        state.session_store(),
        &core_ws_id,
        pin_updates,
        false,
        now,
    )
    .await;
    continuity.verify(state)?;
    pre_persist_res?;

    // .await #7: Stage new encrypted manifest blob under a fresh opaque blob ID (`IfNotExists`).
    let old_manifest_blob_id = BlobId::new(&old_manifest_blob_id_str)?;
    let old_manifest_addr = BlobAddress::new(storage_ws_id.clone(), old_manifest_blob_id);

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

    // .await #8: Verify old manifest blob VersionToken is unchanged right before committing.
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
        .find(|meta| meta.id.as_str() == old_manifest_blob_id_str)
        .map(|meta| &meta.version);
    if observed_old_version != Some(&old_manifest_version) {
        let _ = backend
            .delete_blob(&new_manifest_addr, Some(&new_manifest_meta.version))
            .await;
        return Err(DesktopError::Conflict(
            "workspace manifest changed concurrently while rotating keys".to_owned(),
        ));
    }

    // .await #9: Atomic server rotation commit (`POST /v1/keys/rotate`) with signed WKEK & blob commitments.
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
    let commitment_input_opt = signed_new_commitment
        .as_ref()
        .map(|(comm, _)| WkekEpochCommitmentInputDto::from_commitment(comm));
    let rotate_res = {
        let res = dpop_api
            .rotate_keys_checked_with_blob_commitment(
                &session_snapshot.access_token,
                session_snapshot.step_up_token.as_ref(),
                &core_ws_id,
                &manifest_res_id,
                new_manifest_blob_name.as_str(),
                new_wk_version,
                Some(previous_wk_version),
                &device_id,
                &new_envelopes,
                effective_require_pq,
                commitment_input_opt.as_ref(),
                blob_commitment_input_opt.as_ref(),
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

    if rotate_resp.current_blob_id != new_manifest_blob_name.as_str()
        || rotate_resp.current_key_version != new_wk_version
    {
        return Err(DesktopError::security_verification(
            ERR_MANIFEST_ROLLBACK_DETECTED,
            format!(
                "server WKEK rotation response mismatch for `{core_ws_id}` (expected blob `{}` wk_v{new_wk_version}, got `{}` wk_v{})",
                new_manifest_blob_name.as_str(),
                rotate_resp.current_blob_id,
                rotate_resp.current_key_version,
            ),
        ));
    }

    let new_manifest_commitment_pin = Some(ResourceCommitmentPinV2 {
        highest_revision: new_manifest_revision,
        last_blob_sha256_hex: hex::encode(new_manifest_sha256),
        last_commitment_authority_seq: signed_blob_comm_auth_seq,
        last_key_version: Some(rotate_resp.current_key_version),
    });

    // Phase 3b (`spawn_blocking`): Post-commit local v2 pin persistence (authority + WKEK + manifest commitment).
    best_effort_update_workspace_state_v2(
        state,
        &core_ws_id,
        &rotate_resp.current_blob_id,
        signed_authority_active.then_some(verified_authority),
        signed_new_commitment,
        new_manifest_commitment_pin,
        now,
    )
    .await;

    // .await #10: Best-effort deletion of superseded old manifest blob (never fails commit),
    // explicitly distinguishing `StorageError::Conflict` from transient offline errors (M-4).
    continuity.verify_session_and_display(state)?;
    let del_res = backend
        .delete_blob(&old_manifest_addr, Some(&old_manifest_version))
        .await;
    continuity.verify_session_and_display(state)?;
    let superseded_manifest_conflict = match del_res {
        Ok(()) | Err(StorageError::NotFound { .. }) => false,
        Err(StorageError::Conflict { .. }) => {
            tracing::error!(
                workspace_id = %core_ws_id,
                opaque_blob_id = %old_manifest_blob_id_str,
                new_manifest_blob_id = %rotate_resp.current_blob_id,
                "superseded manifest blob changed concurrently after WKEK rotation commit; retaining old blob (decryptable via key_chain) for reconciliation"
            );
            true
        }
        Err(_) => {
            tracing::warn!(
                workspace_id = %core_ws_id,
                opaque_blob_id = %old_manifest_blob_id_str,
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
// F15 + F23: list_account_devices
// ---------------------------------------------------------------------------

/// Deterministic Rust-only implementation of `list_account_devices` (F15 + Story 3 roster verification).
#[allow(clippy::too_many_lines)]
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
    let caller_uid = UserId::new(&caller_user_id)?;
    let current_device_id = unlocked_vault_device_id
        .map(|d| d.as_str().to_owned())
        .or(active_device_id);

    let api = state.optional_dpop_or_bearer_api_client(active_session_id)?;

    // Step 1 (`spawn_blocking`): Load IdentityPinsSnapshot AND local RootKeystore public RPK_u
    // off Tokio async threads (zero passphrase required) so first-contact MITM `RPK_evil` fails
    // closed with `IDENTITY_KEY_MISMATCH` without poisoning `IdentityPinStore`.
    continuity.verify_session_and_display(state)?;
    let pins_res =
        load_identity_pins_and_local_rpk_blocking(state.session_store(), &caller_uid).await;
    continuity.verify_session_and_display(state)?;
    let (mut identity_pins, local_rpk) = pins_res?;
    let since_roster_seq = identity_pins
        .get_pin(api.base_url(), &caller_uid)
        .map_err(|err| sanitize_local_store_error(err, "identity pin store"))?
        .and_then(|p| (p.last_verified_roster_seq > 0).then_some(p.last_verified_roster_seq));

    // Step 2: Aggregate ALL pages BEFORE cross-checking the signed device roster.
    let mut seen_device_ids = BTreeSet::new();
    let mut raw_devices: Vec<DeviceKeyDto> = Vec::new();
    let mut root_identity = None;
    let mut roster_statement = None;
    let mut roster_statements = Vec::new();
    let mut current_offset = 0u64;

    for page_idx in 0..MAX_DEVICE_KEY_PAGES {
        continuity.verify_session_and_display(state)?;
        let page_offset = (page_idx > 0).then_some(current_offset);
        let page_since = (page_idx == 0).then_some(since_roster_seq).flatten();
        let page_res = {
            let mut session_snapshot = snapshot_session(&session_handle)?;
            let res = api
                .list_devices_page_since(
                    &session_snapshot.access_token,
                    None,
                    page_offset,
                    page_since,
                )
                .await;
            session_snapshot.purge();
            res
        };
        continuity.verify_session_and_display(state)?;
        let page = page_res.map_err(map_dpop_missing_to_vault_locked)?;

        if page_idx == 0 {
            root_identity = page.root_identity;
            roster_statement = page.roster_statement;
            roster_statements = page.roster_statements;
        }

        for dev in page.devices {
            if dev.user_id != caller_user_id {
                return Err(DesktopError::SecurityPolicyViolation(
                    "device directory response contained an entry belonging to a different account"
                        .to_owned(),
                ));
            }
            if seen_device_ids.insert(dev.device_id.clone()) {
                raw_devices.push(dev);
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

    // Step 3: Verify signed DeviceRosterStatement chain anchored to local `RootKeystore` RPK_u
    // & cross-check all aggregated devices.
    let verified_outcome = identity_pins.verify_server_roster_response(
        api.base_url(),
        &caller_uid,
        root_identity.as_ref(),
        roster_statement.as_ref(),
        &roster_statements,
        local_rpk.as_ref(),
        state.now(),
    )?;
    let verified_head = if let Some(outcome) = verified_outcome {
        let views: Vec<DirectoryDeviceView<'_>> =
            raw_devices.iter().map(DirectoryDeviceView::from).collect();
        verify_directory_devices_against_roster(&caller_uid, &views, &outcome.head)?;
        Some(outcome.head)
    } else {
        None
    };

    // Step 4 (`spawn_blocking`): Persist dirty IdentityPinStore snapshot off Tokio threads.
    if identity_pins.is_dirty() {
        continuity.verify_session_and_display(state)?;
        let save_res = save_identity_pins_blocking(state.session_store(), identity_pins).await;
        continuity.verify_session_and_display(state)?;
        save_res?;
    }

    // Step 5: Map strictly non-secret summaries with verified roster flag strictly for Active devices.
    let mut devices = Vec::with_capacity(raw_devices.len());
    for dev in &raw_devices {
        let roster_verified = verified_head.as_ref().is_some_and(|head| {
            dev.status == "active"
                && head.entries.iter().any(|entry| {
                    entry.device_id == dev.device_id && entry.status == RosterDeviceStatus::Active
                })
        });
        devices.push(map_device_key_to_summary(
            dev,
            current_device_id.as_deref(),
            roster_verified,
        ));
    }

    session_handle.purge_now();
    let _ = op_registry.on_file_close();
    continuity.verify_session_and_display(state)?;

    tracing::info!(
        device_count = devices.len(),
        has_current_device = current_device_id.is_some(),
        roster_verified_chain = verified_head.is_some(),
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

/// Deterministic Rust-only implementation of `revoke_account_device` (F16 + Story #184 signed
/// roster revocation).
#[allow(clippy::too_many_lines)]
pub async fn revoke_account_device_inner(
    state: &DesktopAppState,
    request: RevokeAccountDeviceRequest,
) -> Result<RevokeAccountDeviceResponseDto, DesktopError> {
    let target_device_id = DeviceId::new(request.device_id.trim())?;

    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());
    let root_pw_handle = request
        .root_passphrase
        .map(|pw| op_registry.register_secret(pw));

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

    // Require RAM-unlocked DPoP transport (returns `VaultLocked` when v3 vault is locked),
    // enforcing post-`.await` continuity on BOTH Ok and Err paths.
    let dpop_api_res = state
        .require_dpop_or_legacy_api_client(active_session_id)
        .await;
    continuity.verify(state)?;
    let dpop_api = dpop_api_res?;

    // Detect self-revocation pre-`.await` against BOTH active_device_id AND unlocked_vault
    // device_id; post-`.await` re-checks atomically under `self.session` to close any
    // mid-flight `unlock_vault(target)` or `lock_session()` / expiry TOCTOU races.
    let (caller_user_id, active_device_id, unlocked_vault_device_id) =
        state.authenticated_session_device_snapshot(active_session_id)?;
    let caller_uid = UserId::new(&caller_user_id)?;
    let pre_revoked_current_device = active_device_id.as_deref() == Some(target_device_id.as_str())
        || unlocked_vault_device_id
            .as_ref()
            .is_some_and(|dev_id| dev_id == &target_device_id);

    // Inspect whether this account uses a signed DeviceRosterStatement (`RPK_u`) BEFORE choosing
    // signed `POST /v1/identity/roster` vs legacy unbootstrapped `POST /v1/devices/{id}/revoke`.
    continuity.verify(state)?;
    let pins_res =
        load_identity_pins_and_local_rpk_blocking(state.session_store(), &caller_uid).await;
    continuity.verify(state)?;
    let (identity_pins_pre, local_rpk_pre) = pins_res?;
    let existing_pin_pre = identity_pins_pre
        .get_pin(dpop_api.base_url(), &caller_uid)
        .map_err(|err| sanitize_local_store_error(err, "identity pin store"))?;
    let has_local_pin = existing_pin_pre.is_some();
    let since_roster_seq = existing_pin_pre
        .and_then(|p| (p.last_verified_roster_seq > 0).then_some(p.last_verified_roster_seq));

    let mut seen_device_ids = BTreeSet::new();
    let mut raw_devices: Vec<DeviceKeyDto> = Vec::new();
    let mut root_identity = None;
    let mut roster_statement = None;
    let mut roster_statements = Vec::new();
    let mut current_offset = 0u64;

    for page_idx in 0..MAX_DEVICE_KEY_PAGES {
        continuity.verify(state)?;
        let page_offset = (page_idx > 0).then_some(current_offset);
        let page_since = (page_idx == 0).then_some(since_roster_seq).flatten();
        let page_res = {
            let mut session_snapshot = snapshot_session(&session_handle)?;
            let res = dpop_api
                .list_devices_page_since(
                    &session_snapshot.access_token,
                    None,
                    page_offset,
                    page_since,
                )
                .await;
            session_snapshot.purge();
            res
        };
        continuity.verify(state)?;
        let page = page_res.map_err(map_dpop_missing_to_vault_locked)?;

        if page_idx == 0 {
            root_identity = page.root_identity;
            roster_statement = page.roster_statement;
            roster_statements = page.roster_statements;
        }

        for dev in page.devices {
            if dev.user_id != caller_user_id {
                return Err(DesktopError::SecurityPolicyViolation(
                    "device directory response contained an entry belonging to a different account"
                        .to_owned(),
                ));
            }
            if seen_device_ids.insert(dev.device_id.clone()) {
                raw_devices.push(dev);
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

    let has_signed_roster = root_identity.is_some()
        || roster_statement.is_some()
        || !roster_statements.is_empty()
        || local_rpk_pre.is_some()
        || has_local_pin;

    if has_signed_roster {
        // Signed-roster account: NEVER call unsigned `/v1/devices/{id}/revoke` (which would
        // desynchronize directory vs signed roster and self-DoS `list_account_devices`).
        let Some(pw_handle) = root_pw_handle else {
            session_handle.purge_now();
            let _ = op_registry.on_file_close();
            scrub_stack_frame();
            return Err(DesktopError::security_verification(
                ERR_SIGNED_AUTHORITY_REQUIRED,
                "signed-roster device revocation requires your account identity passphrase"
                    .to_owned(),
            ));
        };

        let now = state.now();
        let lock_policy = state.keystore_memory_lock_policy();
        continuity.verify(state)?;
        let sign_task_res = {
            let session_store = state.session_store().clone();
            let server_url = dpop_api.base_url().to_owned();
            let uid_for_task = caller_uid.clone();
            let target_dev_str = target_device_id.as_str().to_owned();
            let pw_for_task = pw_handle.clone();
            tokio::task::spawn_blocking(move || {
                let root_ks_opt =
                    RootKeystore::load_optional(&session_store.root_keystore_path(&uid_for_task))
                        .map_err(|err| {
                            pw_for_task.purge_now();
                            sanitize_local_store_error(err, "account root identity keystore")
                        })?;
                let Some(root_ks) = root_ks_opt else {
                    pw_for_task.purge_now();
                    return Err(DesktopError::Config(
                        "local account root identity keystore not found on this device".to_owned(),
                    ));
                };
                let local_rpk = root_ks.root_verifying_key().map_err(|err| {
                    pw_for_task.purge_now();
                    DesktopError::from(err)
                })?;

                let mut identity_pins = IdentityPinStore::from_session_store(&session_store)
                    .load_snapshot()
                    .map_err(|err| {
                        pw_for_task.purge_now();
                        sanitize_local_store_error(err, "identity pin store")
                    })?;

                let verified_opt = identity_pins
                    .verify_server_roster_response(
                        &server_url,
                        &uid_for_task,
                        root_identity.as_ref(),
                        roster_statement.as_ref(),
                        &roster_statements,
                        Some(&local_rpk),
                        now,
                    )
                    .map_err(|err| {
                        pw_for_task.purge_now();
                        DesktopError::from(err)
                    })?;
                let Some(verified) = verified_opt else {
                    pw_for_task.purge_now();
                    return Err(DesktopError::security_verification(
                        ERR_DEVICE_ROSTER_UNVERIFIED,
                        "server did not return a verified signed device roster for this account"
                            .to_owned(),
                    ));
                };

                let views: Vec<DirectoryDeviceView<'_>> =
                    raw_devices.iter().map(DirectoryDeviceView::from).collect();
                verify_directory_devices_against_roster(&uid_for_task, &views, &verified.head)
                    .map_err(|err| {
                        pw_for_task.purge_now();
                        DesktopError::from(err)
                    })?;

                let mut next_entries = verified.head.entries.clone();
                let mut found_target = false;
                for entry in &mut next_entries {
                    if entry.device_id == target_dev_str {
                        if entry.status == RosterDeviceStatus::Revoked {
                            pw_for_task.purge_now();
                            return Err(DesktopError::Conflict(format!(
                                "device `{target_dev_str}` is already revoked in the signed device roster"
                            )));
                        }
                        entry.status = RosterDeviceStatus::Revoked;
                        entry.revoked_at = Some(now.timestamp());
                        found_target = true;
                        break;
                    }
                }
                if !found_target {
                    pw_for_task.purge_now();
                    return Err(DesktopError::InvalidInput(format!(
                        "device `{target_dev_str}` is not present in the signed device roster"
                    )));
                }

                let next_roster_seq = verified.head.roster_seq.checked_add(1).ok_or_else(|| {
                    pw_for_task.purge_now();
                    DesktopError::InvalidInput("device roster sequence overflow".to_owned())
                })?;

                let unsigned = UnsignedDeviceRosterStatement {
                    user_id: uid_for_task.as_str().to_owned(),
                    root_generation: verified.head.root_generation,
                    roster_seq: next_roster_seq,
                    prev_hash: verified.head_hash,
                    issued_at: now.timestamp(),
                    entries: next_entries,
                };

                let signing_registry = PurgeRegistry::new();
                let _signing_guard = ScopedPurgeGuard::new(signing_registry.clone());

                let sign_res = pw_for_task.with_lock(|pw| {
                    if pw.is_purged() {
                        return Err(DesktopError::SessionLocked(
                            "desktop session locked before signing device roster revocation"
                                .to_owned(),
                        ));
                    }
                    root_ks
                        .with_unlocked_signing_key(pw, lock_policy, &signing_registry, |rsk| {
                            Ok(sign_device_roster_statement(unsigned, rsk)?)
                        })
                        .map_err(DesktopError::from)
                });
                pw_for_task.purge_now();
                let _ = signing_registry.on_file_close();
                scrub_stack_frame();

                let next_stmt = sign_res?;
                verify_device_roster_transition(Some(&verified.head), &next_stmt)
                    .map_err(DesktopError::from)?;
                Ok::<_, DesktopError>((next_stmt, local_rpk, identity_pins))
            })
            .await
        };
        pw_handle.purge_now();
        continuity.verify(state)?;
        let (next_stmt, local_rpk, mut identity_pins) = sign_task_res.map_err(|_| {
            DesktopError::Runtime("device roster revocation signing task failed".to_owned())
        })??;

        let stmt_input = DeviceRosterStatementInputDto::from_statement(&next_stmt);
        continuity.verify(state)?;
        let append_res = {
            let mut session_snapshot = snapshot_session(&session_handle)?;
            let res = dpop_api
                .append_device_roster(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &stmt_input,
                )
                .await;
            session_snapshot.purge();
            res
        };
        session_handle.purge_now();

        match append_res {
            Ok(append_resp) => {
                let post_continuity = continuity.verify_session_and_display(state);
                let pin_persist_res = {
                    let session_store = state.session_store().clone();
                    let server_url = dpop_api.base_url().to_owned();
                    let uid_for_task = caller_uid.clone();
                    let committed_stmt = next_stmt.clone();
                    tokio::task::spawn_blocking(move || {
                        identity_pins
                            .verify_and_update_roster_chain(
                                &server_url,
                                &uid_for_task,
                                &[committed_stmt],
                                Some(&local_rpk),
                                now,
                            )
                            .map_err(DesktopError::from)?;
                        let pin_store = IdentityPinStore::from_session_store(&session_store);
                        pin_store
                            .save_snapshot(&identity_pins)
                            .map_err(|err| sanitize_local_store_error(err, "identity pin store"))?;
                        Ok::<(), DesktopError>(())
                    })
                    .await
                };

                let (post_purged, _purge_summary) = state
                    .purge_session_for_revoked_device_if_matching(
                        active_session_id,
                        &target_device_id,
                        pre_revoked_current_device,
                    );
                let revoked_current_device = pre_revoked_current_device || post_purged;
                if !revoked_current_device {
                    state
                        .wipe_user_device_drafts_best_effort(&caller_user_id, &target_device_id)
                        .await;
                }
                let _ = op_registry.on_file_close();
                scrub_stack_frame();
                post_continuity?;
                pin_persist_res.map_err(|_| {
                    DesktopError::Runtime("identity pin persistence task failed".to_owned())
                })??;

                let revoked_at = DateTime::<Utc>::from_timestamp(now.timestamp(), 0).unwrap_or(now);
                let response = RevokeAccountDeviceResponseDto {
                    device_id: target_device_id.as_str().to_owned(),
                    status: "revoked".to_owned(),
                    revoked_at,
                    revoked_envelopes: append_resp.revoked_envelopes,
                    affected_stale_workspace_ids: append_resp.affected_stale_workspace_ids,
                    revoked_current_device,
                };

                tracing::info!(
                    device_id = %response.device_id,
                    revoked_envelopes = response.revoked_envelopes,
                    affected_stale_workspace_count = response.affected_stale_workspace_ids.len(),
                    revoked_current_device = response.revoked_current_device,
                    signed_roster_seq = next_stmt.roster_seq,
                    "revoked enrolled account device via signed DeviceRosterStatement"
                );

                return Ok(response);
            }
            Err(err) => {
                let _ = op_registry.on_file_close();
                scrub_stack_frame();
                continuity.verify(state)?;
                return Err(map_dpop_missing_to_vault_locked(err));
            }
        }
    }

    // Legacy unbootstrapped account (no signed root identity): run existing unsigned `/revoke`.
    if let Some(pw_handle) = root_pw_handle {
        pw_handle.purge_now();
    }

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

        let pq_summary = map_device_key_to_summary(&pq_dev, Some("dev_pq_01"), true);
        assert!(pq_summary.is_post_quantum);
        assert!(pq_summary.is_current_device);
        assert!(pq_summary.roster_verified);
        assert_eq!(pq_summary.label.as_deref(), Some("Alice Laptop"));
        assert_eq!(pq_summary.revoked_at, None);

        let classical_summary = map_device_key_to_summary(&classical_dev, Some("dev_pq_01"), false);
        assert!(!classical_summary.is_post_quantum);
        assert!(!classical_summary.is_current_device);
        assert!(!classical_summary.roster_verified);
        assert_eq!(classical_summary.label, None);
        assert_eq!(classical_summary.revoked_at, Some(revoked_at));

        let unknown_summary = map_device_key_to_summary(&unknown_alg_dev, None, false);
        assert!(!unknown_summary.is_post_quantum);
        assert!(!unknown_summary.is_current_device);
        assert!(!unknown_summary.roster_verified);

        // Strictly non-secret JSON check: zero raw key material fields or values.
        let pq_json = serde_json::to_string(&pq_summary).unwrap();
        assert!(!pq_json.contains("RAW_X25519_PUB_KEY_SECRET_CHECK"));
        assert!(!pq_json.contains("RAW_MLKEM_PUB_KEY_SECRET_CHECK"));
        assert!(!pq_json.contains("RAW_ED25519_PUB_KEY_SECRET_CHECK"));
        assert!(!pq_json.contains("public_key"));

        let pq_val = serde_json::to_value(&pq_summary).unwrap();
        assert_eq!(pq_val["revoked_at"], serde_json::Value::Null);
        assert_eq!(pq_val["roster_verified"], serde_json::json!(true));

        let classical_val = serde_json::to_value(&classical_summary).unwrap();
        assert_eq!(classical_val["label"], serde_json::Value::Null);
        assert_eq!(classical_val["roster_verified"], serde_json::json!(false));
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
            confirm_revoked_signer: Some(true),
            device_id: Some("dev_secret_id".to_owned()),
            expected_session_id: Some(session_id),
        };
        let rotate_dbg = format!("{rotate_req:?}");
        assert!(rotate_dbg.contains("RotateWorkspaceWkekRequest"));
        assert!(rotate_dbg.contains("confirm_revoked_signer: Some(true)"));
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
            root_passphrase: Some(SecretText::new("CANARY_ROOT_PW_REVOKE".to_owned())),
            expected_session_id: Some(session_id),
        };
        let revoke_dbg = format!("{revoke_req:?}");
        assert!(revoke_dbg.contains("RevokeAccountDeviceRequest"));
        assert!(revoke_dbg.contains("dev_target_01"));
        assert!(revoke_dbg.contains("has_root_passphrase: true"));
        assert!(revoke_dbg.contains("has_expected_session_id: true"));
        assert!(!revoke_dbg.contains("CANARY_ROOT_PW_REVOKE"));
        assert!(!revoke_dbg.contains(&session_id.to_string()));
    }

    #[test]
    fn sanitize_caller_device_verification_error_strips_local_paths_and_preserves_story3_codes() {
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

        let story3 = CliError::security_code(
            veil_cli::ERR_IDENTITY_KEY_MISMATCH,
            "root key mismatch against pinned identity",
        );
        let preserved = sanitize_caller_device_verification_error(story3);
        assert_eq!(preserved.ipc_code(), veil_cli::ERR_IDENTITY_KEY_MISMATCH);
    }
}
