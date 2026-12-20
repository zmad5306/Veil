//! Desktop-safe 3-phase ADR-005 §3.2.3 verification gate adapter (`spawn_blocking` I/O +
//! zero-`.await` plaintext `WKEK` hygiene + strict continuity bracketing).
//!
//! All local disk I/O (`WorkspaceStateStore`, `IdentityPinStore`, `persist_verified_epoch_pins`)
//! executes strictly inside [`tokio::task::spawn_blocking`] with secret- and path-sanitized errors.
//! Plaintext `WKEK` and decrypted `WorkspaceManifest` handles are ALWAYS purged via
//! [`VerifiedUnlockedWorkspaceEpoch::purge_secrets`] before ANY subsequent `.await`.

use chrono::{DateTime, Utc};
use veil_cli::envelope_codec::{
    DekWrappingMode, UnwrappedDocumentDek, WORKSPACE_MANIFEST_AAD_CONTEXT,
    WORKSPACE_MANIFEST_RESOURCE_ID, find_active_device_envelope, manifest_resource_attr_key,
    unwrap_dek_with_workspace_key_from_server, unwrap_file_dek_from_server,
};
use veil_cli::{
    CallerCommitmentSignerCoords, CliError, CommitResourceBlobRequestDto,
    CommitResourceBlobResponseDto, DirectoryDeviceView, ERR_BLOB_ROLLBACK_DETECTED,
    ERR_DEVICE_ROSTER_UNVERIFIED, ERR_IDENTITY_KEY_MISMATCH, ERR_WKEK_COMMITMENT_INVALID,
    ERR_WORKSPACE_AUTHORITY_INVALID, EpochVerificationMode, IdentityPinStore, IdentityPinsSnapshot,
    KeyEnvelopeAccessResponseDto, LocalSession, LocalWorkspaceStateV2,
    PrefetchedBlobVerificationInputs, ResourceCommitmentPinV2, RootKeystore, SessionStore,
    UnlockedDeviceKeypair, VeilApiClient, VerificationGateError, VerifiedBlobCommitmentOutcome,
    VerifiedEpochPinUpdates, VerifiedUnlockedWorkspaceEpoch, VerifiedWorkspaceAuthorityChain,
    WorkspaceStateStore, build_signed_blob_commitment, ephemeral_retrieve_verified,
    extract_and_cross_check_blob_commitment, fetch_and_verify_workspace_authority,
    persist_resource_commitment_pin, persist_verified_epoch_pins,
    prefetch_and_verify_workspace_epoch_metadata, prefetch_commitment_verification_inputs,
    update_authority_pin_fields, verify_and_unwrap_prefetched_epoch,
    verify_fetched_blob_commitment_sync, verify_opened_manifest_commitment_sync,
    verify_recipient_devices_against_roster,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    DeviceRosterStatement, Ed25519VerifyingKey, EncryptedWorkspaceManifest, MemoryLockPolicy,
    PurgeRegistry, Purgeable as _, RosterDeviceStatus, SharedSecretHandle,
    SignedBlobFreshnessCommitment, SigningAlgorithm, WkekEpochCommitment, WorkspaceAuthorityRole,
    WorkspaceManifest, constant_time_eq_digest, resolve_workspace_key_version, scrub_stack_frame,
    verify_device_roster_chain, verify_wkek_epoch_commitment,
};
use veil_storage::{BlobAddress, StorageBackend};

use crate::error::DesktopError;
use crate::state::{
    DesktopAppState, MAX_DOCUMENT_BLOB_BYTES, MAX_MANIFEST_BLOB_BYTES,
    map_dpop_missing_to_vault_locked,
};

/// Sanitizes local pin/keystore persistence `CliError`s so no local filesystem path crosses IPC,
/// while preserving ALL canonical Story 3 security error codes verbatim.
pub(crate) fn sanitize_local_store_error(err: CliError, context: &str) -> DesktopError {
    if let CliError::CapabilityDenied(ref msg) = err
        && crate::error::extract_story3_security_code(msg).is_some()
    {
        return DesktopError::from(err);
    }
    match err {
        CliError::Io(_) | CliError::Config(_) | CliError::Serialization(_) => {
            DesktopError::Config(format!("failed to access local {context}"))
        }
        other => DesktopError::from(other),
    }
}

/// **Phase 0 (`spawn_blocking`):** Loads both `LocalWorkspaceStateV2` (auto-migrating v1 -> v2)
/// and `IdentityPinsSnapshot` strictly off Tokio async worker threads.
pub(crate) async fn load_workspace_and_identity_pins_blocking(
    session_store: &SessionStore,
    workspace_id: &WorkspaceId,
) -> Result<(Option<LocalWorkspaceStateV2>, IdentityPinsSnapshot), DesktopError> {
    let store = session_store.clone();
    let ws_id = workspace_id.clone();
    tokio::task::spawn_blocking(move || {
        let ws_store = WorkspaceStateStore::from_session_store(&store);
        let local_ws = ws_store
            .load_optional_v2(&ws_id)
            .map_err(|err| sanitize_local_store_error(err, "workspace security state"))?;
        let pin_store = IdentityPinStore::from_session_store(&store);
        let identity_pins = pin_store
            .load_snapshot()
            .map_err(|err| sanitize_local_store_error(err, "identity pin store"))?;
        Ok((local_ws, identity_pins))
    })
    .await
    .map_err(|_| DesktopError::Runtime("failed to load local security pin stores".to_owned()))?
}

/// Loads `IdentityPinsSnapshot` strictly off Tokio async worker threads.
pub(crate) async fn load_identity_pins_blocking(
    session_store: &SessionStore,
) -> Result<IdentityPinsSnapshot, DesktopError> {
    let store = session_store.clone();
    tokio::task::spawn_blocking(move || {
        let pin_store = IdentityPinStore::from_session_store(&store);
        pin_store
            .load_snapshot()
            .map_err(|err| sanitize_local_store_error(err, "identity pin store"))
    })
    .await
    .map_err(|_| DesktopError::Runtime("failed to load local identity pin store".to_owned()))?
}

/// Loads `IdentityPinsSnapshot` AND the authenticated user's local `RootKeystore` public
/// verifying key (`RPK_u`, zero passphrase required) strictly off Tokio async worker threads.
///
/// Anchoring `GET /v1/devices` roster verification to `local_rpk` prevents first-contact
/// `RPK_evil` substitution & `IdentityPinStore` poisoning when `identity_pins.json` is empty.
pub(crate) async fn load_identity_pins_and_local_rpk_blocking(
    session_store: &SessionStore,
    user_id: &UserId,
) -> Result<(IdentityPinsSnapshot, Option<Ed25519VerifyingKey>), DesktopError> {
    let store = session_store.clone();
    let uid = user_id.clone();
    tokio::task::spawn_blocking(move || {
        let pin_store = IdentityPinStore::from_session_store(&store);
        let identity_pins = pin_store
            .load_snapshot()
            .map_err(|err| sanitize_local_store_error(err, "identity pin store"))?;
        let local_rpk = RootKeystore::load_optional(&store.root_keystore_path(&uid))
            .map_err(|err| sanitize_local_store_error(err, "account root identity keystore"))?
            .map(|ks| ks.root_verifying_key())
            .transpose()
            .map_err(DesktopError::from)?;
        Ok((identity_pins, local_rpk))
    })
    .await
    .map_err(|_| {
        DesktopError::Runtime("failed to load local identity pin and root keystore".to_owned())
    })?
}

fn decode_hex_32_commitment_pin(hex_str: &str, label: &str) -> Result<[u8; 32], DesktopError> {
    let bytes = hex::decode(hex_str).map_err(|_| {
        DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!("invalid hex encoding in {label}"),
        )
    })?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!("invalid 32-byte digest length in {label}"),
        )
    })
}

/// Fetches and cryptographically verifies the signed workspace `WkekEpochCommitment` before
/// trusting `wrap_posture` (e.g., server-independent `StrictPqHybrid` enforcement in
/// `share_document_with_user`).
///
/// Fails closed with `WKEK_COMMITMENT_INVALID` on HTTP `404`, workspace-ID mismatch,
/// `wk_version` rollback/equivocation against local pins, `authority_statement_hash` mismatch,
/// non-Owner/Admin signer, revoked/superseded signer device or root key, or Ed25519 signature
/// verification failure.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn verify_workspace_wkek_commitment_for_share<C>(
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    auth_chain: &VerifiedWorkspaceAuthorityChain,
    local_ws: Option<&LocalWorkspaceStateV2>,
    identity_pins: &mut IdentityPinsSnapshot,
    now: DateTime<Utc>,
    mut check_continuity: C,
) -> Result<WkekEpochCommitment, DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    let genesis_wk_version = auth_chain.genesis_wk_version.ok_or_else(|| {
        DesktopError::security_verification(
            ERR_WORKSPACE_AUTHORITY_INVALID,
            "verified workspace authority chain is missing genesis_wk_version".to_owned(),
        )
    })?;

    // Pin all current authority members' RPK_u (WorkspaceAuthority takes precedence over TOFU).
    if let Some(latest_auth) = auth_chain.latest() {
        for member in &latest_auth.members {
            let member_uid = UserId::new(&member.user_id).map_err(|err| {
                DesktopError::security_verification(
                    ERR_WORKSPACE_AUTHORITY_INVALID,
                    format!("authority member user_id invalid: {err}"),
                )
            })?;
            let member_vk = member.verifying_key().map_err(|err| {
                DesktopError::security_verification(
                    ERR_WORKSPACE_AUTHORITY_INVALID,
                    format!("authority member root_pk invalid: {err}"),
                )
            })?;
            identity_pins
                .pin_from_workspace_authority(
                    dpop_api.base_url(),
                    &member_uid,
                    SigningAlgorithm::Ed25519,
                    &member_vk,
                    now,
                )
                .map_err(DesktopError::from)?;
        }
    }

    check_continuity()?;
    let comm_res = {
        let mut session_snapshot = session_handle.with_lock(|s| {
            if s.is_purged() || s.access_token.is_empty() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while verifying workspace commitment".to_owned(),
                ));
            }
            Ok(s.clone())
        })?;
        let res = dpop_api
            .get_wkek_commitment(&session_snapshot.access_token, core_ws_id, None)
            .await;
        session_snapshot.purge();
        res
    };
    check_continuity()?;

    let dto = match comm_res {
        Ok(dto) => dto,
        Err(CliError::Server { status: 404, .. }) => {
            return Err(DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                format!(
                    "missing mandatory signed WkekEpochCommitment for signed workspace `{core_ws_id}`"
                ),
            ));
        }
        Err(err) => return Err(map_dpop_missing_to_vault_locked(err)),
    };

    let commitment = dto.to_commitment().map_err(|err| {
        let mapped = DesktopError::from(err);
        if mapped.is_security_verification() {
            mapped
        } else {
            DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                format!("malformed WkekEpochCommitment: {mapped}"),
            )
        }
    })?;

    if commitment.workspace_id != core_ws_id.as_str() {
        return Err(DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!(
                "WkekEpochCommitment workspace_id `{}` does not match `{core_ws_id}`",
                commitment.workspace_id
            ),
        ));
    }
    if commitment.wk_version < genesis_wk_version {
        return Err(DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!(
                "WkekEpochCommitment wk_version {} precedes genesis_wk_version {genesis_wk_version}",
                commitment.wk_version
            ),
        ));
    }

    let prev_is_zero = constant_time_eq_digest(&commitment.prev_commitment_hash, &[0u8; 32]);
    if commitment.wk_version == genesis_wk_version && !prev_is_zero {
        return Err(DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!(
                "genesis WkekEpochCommitment v{genesis_wk_version} must carry all-zero prev_commitment_hash"
            ),
        ));
    }
    if commitment.wk_version > genesis_wk_version && prev_is_zero {
        return Err(DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!(
                "non-genesis WkekEpochCommitment v{} must carry non-zero prev_commitment_hash",
                commitment.wk_version
            ),
        ));
    }

    let comm_hash = commitment.commitment_hash().map_err(|err| {
        DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!("failed to hash WkekEpochCommitment: {err}"),
        )
    })?;

    if let Some(pin) = local_ws.map(|w| &w.security_pin) {
        if let Some(pin_wk) = pin.highest_wk_version {
            if commitment.wk_version < pin_wk {
                return Err(DesktopError::security_verification(
                    ERR_WKEK_COMMITMENT_INVALID,
                    format!(
                        "workspace `{core_ws_id}` WKEK commitment rollback detected: pinned v{pin_wk}, server returned v{}",
                        commitment.wk_version
                    ),
                ));
            }
            if commitment.wk_version == pin_wk
                && let Some(ref pin_hash_hex) = pin.last_wkek_commitment_hash_hex
            {
                let pin_hash = decode_hex_32_commitment_pin(
                    pin_hash_hex,
                    "local last_wkek_commitment_hash_hex",
                )?;
                if !constant_time_eq_digest(&comm_hash, &pin_hash) {
                    return Err(DesktopError::security_verification(
                        ERR_WKEK_COMMITMENT_INVALID,
                        format!(
                            "workspace `{core_ws_id}` WKEK commitment equivocation detected at wk_version {pin_wk}"
                        ),
                    ));
                }
            }
            if commitment.wk_version > pin_wk {
                if let Some(pin_auth_seq) = pin.last_wkek_authority_seq
                    && commitment.authority_seq < pin_auth_seq
                {
                    return Err(DesktopError::security_verification(
                        ERR_WKEK_COMMITMENT_INVALID,
                        format!(
                            "workspace `{core_ws_id}` WKEK commitment authority_seq regressed from {pin_auth_seq} to {}",
                            commitment.authority_seq
                        ),
                    ));
                }
                // M-7: Verify cryptographic hash-chain continuity (`prev_commitment_hash`) back to
                // the locally pinned `last_wkek_commitment_hash_hex` across both single-step and
                // multi-version jumps so an unlinked forked commitment cannot be accepted.
                if let Some(ref pin_hash_hex) = pin.last_wkek_commitment_hash_hex {
                    let pin_hash = decode_hex_32_commitment_pin(
                        pin_hash_hex,
                        "local last_wkek_commitment_hash_hex",
                    )?;
                    let version_delta = commitment.wk_version.saturating_sub(pin_wk);
                    if version_delta == 1 {
                        if !constant_time_eq_digest(&commitment.prev_commitment_hash, &pin_hash) {
                            return Err(DesktopError::security_verification(
                                ERR_WKEK_COMMITMENT_INVALID,
                                format!(
                                    "workspace `{core_ws_id}` WKEK commitment v{} prev_commitment_hash does not link to locally pinned v{pin_wk}",
                                    commitment.wk_version
                                ),
                            ));
                        }
                    } else {
                        const MAX_SHARE_CHAIN_WALK: u32 = 64;
                        if version_delta > MAX_SHARE_CHAIN_WALK {
                            return Err(DesktopError::security_verification(
                                ERR_WKEK_COMMITMENT_INVALID,
                                format!(
                                    "workspace `{core_ws_id}` WKEK commitment jump from v{pin_wk} to v{} exceeds bounded chain verification limit ({MAX_SHARE_CHAIN_WALK})",
                                    commitment.wk_version
                                ),
                            ));
                        }
                        let mut expected_prev_hash = pin_hash;
                        let mut prev_auth_seq = pin.last_wkek_authority_seq.unwrap_or(1);
                        for intermediate_ver in (pin_wk + 1)..commitment.wk_version {
                            check_continuity()?;
                            let inter_res = {
                                let mut session_snapshot = session_handle.with_lock(|s| {
                                    if s.is_purged() || s.access_token.is_empty() {
                                        return Err(DesktopError::SessionLocked(
                                            "desktop session locked while verifying intermediate WKEK commitment"
                                                .to_owned(),
                                        ));
                                    }
                                    Ok(s.clone())
                                })?;
                                let res = dpop_api
                                    .get_wkek_commitment(
                                        &session_snapshot.access_token,
                                        core_ws_id,
                                        Some(intermediate_ver),
                                    )
                                    .await;
                                session_snapshot.purge();
                                res
                            };
                            check_continuity()?;
                            let inter_dto = match inter_res {
                                Ok(dto) => dto,
                                Err(CliError::Server { status: 404, .. }) => {
                                    return Err(DesktopError::security_verification(
                                        ERR_WKEK_COMMITMENT_INVALID,
                                        format!(
                                            "missing intermediate WkekEpochCommitment v{intermediate_ver} linking pinned v{pin_wk} to v{} for workspace `{core_ws_id}`",
                                            commitment.wk_version
                                        ),
                                    ));
                                }
                                Err(err) => return Err(map_dpop_missing_to_vault_locked(err)),
                            };
                            let inter = inter_dto.to_commitment().map_err(|err| {
                                DesktopError::security_verification(
                                    ERR_WKEK_COMMITMENT_INVALID,
                                    format!(
                                        "malformed intermediate WkekEpochCommitment v{intermediate_ver}: {err}"
                                    ),
                                )
                            })?;
                            if inter.workspace_id != core_ws_id.as_str()
                                || inter.wk_version != intermediate_ver
                            {
                                return Err(DesktopError::security_verification(
                                    ERR_WKEK_COMMITMENT_INVALID,
                                    format!(
                                        "intermediate WkekEpochCommitment v{intermediate_ver} workspace/version mismatch"
                                    ),
                                ));
                            }
                            if !constant_time_eq_digest(
                                &inter.prev_commitment_hash,
                                &expected_prev_hash,
                            ) {
                                return Err(DesktopError::security_verification(
                                    ERR_WKEK_COMMITMENT_INVALID,
                                    format!(
                                        "workspace `{core_ws_id}` WKEK commitment chain broken at v{intermediate_ver}: prev_commitment_hash mismatch"
                                    ),
                                ));
                            }
                            if inter.authority_seq < prev_auth_seq {
                                return Err(DesktopError::security_verification(
                                    ERR_WKEK_COMMITMENT_INVALID,
                                    format!(
                                        "workspace `{core_ws_id}` intermediate WKEK commitment v{intermediate_ver} authority_seq regressed from {prev_auth_seq} to {}",
                                        inter.authority_seq
                                    ),
                                ));
                            }
                            verify_single_wkek_commitment_for_share(
                                dpop_api,
                                session_handle,
                                core_ws_id,
                                auth_chain,
                                &inter,
                                identity_pins,
                                now,
                                false,
                                &mut check_continuity,
                            )
                            .await?;
                            expected_prev_hash = inter.commitment_hash().map_err(|err| {
                                DesktopError::security_verification(
                                    ERR_WKEK_COMMITMENT_INVALID,
                                    format!(
                                        "failed to hash intermediate WkekEpochCommitment v{intermediate_ver}: {err}"
                                    ),
                                )
                            })?;
                            prev_auth_seq = inter.authority_seq;
                        }
                        if commitment.authority_seq < prev_auth_seq {
                            return Err(DesktopError::security_verification(
                                ERR_WKEK_COMMITMENT_INVALID,
                                format!(
                                    "workspace `{core_ws_id}` WKEK commitment v{} authority_seq regressed from {prev_auth_seq} to {}",
                                    commitment.wk_version, commitment.authority_seq
                                ),
                            ));
                        }
                        if !constant_time_eq_digest(
                            &commitment.prev_commitment_hash,
                            &expected_prev_hash,
                        ) {
                            return Err(DesktopError::security_verification(
                                ERR_WKEK_COMMITMENT_INVALID,
                                format!(
                                    "workspace `{core_ws_id}` WKEK commitment v{} prev_commitment_hash does not link to verified v{}",
                                    commitment.wk_version,
                                    commitment.wk_version - 1
                                ),
                            ));
                        }
                    }
                }
            }
        }
        if commitment.wk_version == genesis_wk_version
            && let Some(ref pin_gen_hex) = pin.genesis_commitment_hash_hex
        {
            let pin_gen =
                decode_hex_32_commitment_pin(pin_gen_hex, "local genesis_commitment_hash_hex")?;
            if !constant_time_eq_digest(&comm_hash, &pin_gen) {
                return Err(DesktopError::security_verification(
                    ERR_WKEK_COMMITMENT_INVALID,
                    format!(
                        "workspace `{core_ws_id}` genesis WKEK commitment hash conflicts with local pin"
                    ),
                ));
            }
        }
    }

    verify_single_wkek_commitment_for_share(
        dpop_api,
        session_handle,
        core_ws_id,
        auth_chain,
        &commitment,
        identity_pins,
        now,
        true,
        &mut check_continuity,
    )
    .await?;

    Ok(commitment)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn verify_single_wkek_commitment_for_share<F>(
    dpop_api: &veil_cli::VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    auth_chain: &VerifiedWorkspaceAuthorityChain,
    commitment: &WkekEpochCommitment,
    identity_pins: &mut IdentityPinsSnapshot,
    now: DateTime<Utc>,
    require_active_head_signer: bool,
    check_continuity: &mut F,
) -> Result<(), DesktopError>
where
    F: FnMut() -> Result<(), DesktopError>,
{
    if commitment.authority_seq == 0
        || commitment.authority_seq > auth_chain.statements.len() as u64
    {
        return Err(DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!(
                "WKEK commitment v{} references out-of-range authority_seq {} (latest={})",
                commitment.wk_version,
                commitment.authority_seq,
                auth_chain.statements.len()
            ),
        ));
    }
    let auth_idx = usize::try_from(commitment.authority_seq - 1).map_err(|_| {
        DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            "authority_seq index overflow".to_owned(),
        )
    })?;
    let auth_stmt = &auth_chain.statements[auth_idx];
    let auth_hash = &auth_chain.hashes[auth_idx];
    if !constant_time_eq_digest(&commitment.authority_statement_hash, auth_hash) {
        return Err(DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!(
                "WKEK commitment v{} authority_statement_hash does not match verified WorkspaceAuthorityStatement[{}]",
                commitment.wk_version, commitment.authority_seq
            ),
        ));
    }

    let signer_member = auth_stmt
        .members
        .iter()
        .find(|m| m.user_id == commitment.signer_user_id)
        .ok_or_else(|| {
            DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                format!(
                    "WKEK commitment v{} signer `{}` is not a member in WorkspaceAuthorityStatement[{}]",
                    commitment.wk_version, commitment.signer_user_id, commitment.authority_seq
                ),
            )
        })?;
    if !matches!(
        signer_member.role,
        WorkspaceAuthorityRole::Owner | WorkspaceAuthorityRole::Admin
    ) {
        return Err(DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!(
                "WKEK commitment v{} signer `{}` held non-authoritative role `{}`",
                commitment.wk_version, commitment.signer_user_id, signer_member.role
            ),
        ));
    }
    let authority_pinned_rpk = signer_member.verifying_key().map_err(|err| {
        DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!("invalid signer member_root_pk: {err}"),
        )
    })?;
    let signer_uid = UserId::new(&commitment.signer_user_id).map_err(|err| {
        DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!("invalid commitment signer_user_id: {err}"),
        )
    })?;
    let latest_auth_rpk = auth_chain
        .member_root_pk(&commitment.signer_user_id)
        .map_err(DesktopError::from)?;
    let superseded_by_authority = match latest_auth_rpk.as_ref() {
        Some(latest_vk) => {
            !constant_time_eq_digest(authority_pinned_rpk.as_bytes(), latest_vk.as_bytes())
        }
        None => true,
    };
    let superseded_by_pin = match identity_pins
        .get_pin(dpop_api.base_url(), &signer_uid)
        .map_err(|err| sanitize_local_store_error(err, "identity pin store"))?
    {
        Some(pin) => {
            let pin_vk = pin.verifying_key().map_err(DesktopError::from)?;
            (pin.root_generation > 0 && pin.root_generation > commitment.signer_root_generation)
                || !constant_time_eq_digest(pin_vk.as_bytes(), authority_pinned_rpk.as_bytes())
        }
        None => false,
    };

    let signer_vk = if commitment.signer_roster_seq == 0 && commitment.signer_device_id.is_none() {
        if require_active_head_signer && (superseded_by_authority || superseded_by_pin) {
            return Err(DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                format!(
                    "WKEK commitment v{} was signed by superseded or removed root key of `{}`",
                    commitment.wk_version, commitment.signer_user_id
                ),
            ));
        }
        authority_pinned_rpk
    } else if commitment.signer_roster_seq >= 1
        && let Some(ref signer_dev_id) = commitment.signer_device_id
    {
        check_continuity()?;
        let hist_res = {
            let mut session_snapshot = session_handle.with_lock(|s| {
                if s.is_purged() || s.access_token.is_empty() {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked while verifying commitment signer roster"
                            .to_owned(),
                    ));
                }
                Ok(s.clone())
            })?;
            let res = dpop_api
                .get_historical_signer_roster(
                    &session_snapshot.access_token,
                    core_ws_id,
                    &signer_uid,
                    None,
                    None,
                )
                .await;
            session_snapshot.purge();
            res
        };
        check_continuity()?;
        let hist_resp = hist_res.map_err(|err| {
            DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                format!("failed to fetch historical signer roster for `{signer_uid}`: {err}"),
            )
        })?;

        if hist_resp.workspace_id != core_ws_id.as_str() || hist_resp.user_id != signer_uid.as_str()
        {
            return Err(DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                format!("historical signer roster response identity mismatch for `{signer_uid}`"),
            ));
        }

        let mut all_signer_stmts = Vec::with_capacity(hist_resp.statements.len());
        for stmt_dto in &hist_resp.statements {
            all_signer_stmts.push(stmt_dto.to_statement().map_err(DesktopError::from)?);
        }
        let gen_stmts: Vec<DeviceRosterStatement> = all_signer_stmts
            .iter()
            .filter(|s| s.root_generation == commitment.signer_root_generation)
            .cloned()
            .collect();
        if gen_stmts.is_empty() {
            return Err(DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                format!(
                    "historical signer `{}` has no roster statements for root_generation {}",
                    commitment.signer_user_id, commitment.signer_root_generation
                ),
            ));
        }
        verify_device_roster_chain(&gen_stmts).map_err(|err| {
            DesktopError::security_verification(
                ERR_DEVICE_ROSTER_UNVERIFIED,
                format!(
                    "historical signer `{}` device roster chain invalid: {err}",
                    commitment.signer_user_id
                ),
            )
        })?;
        let gen_rpk =
            Ed25519VerifyingKey::try_from_slice(&gen_stmts[0].root_pk).map_err(|err| {
                DesktopError::security_verification(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    format!("invalid signer roster root_pk: {err}"),
                )
            })?;
        if !constant_time_eq_digest(gen_rpk.as_bytes(), authority_pinned_rpk.as_bytes()) {
            return Err(DesktopError::security_verification(
                ERR_IDENTITY_KEY_MISMATCH,
                format!(
                    "signer `{}` roster root_pk conflicts with WorkspaceAuthorityStatement[{}].member_root_pk",
                    commitment.signer_user_id, commitment.authority_seq
                ),
            ));
        }

        let max_gen = all_signer_stmts
            .iter()
            .map(|s| s.root_generation)
            .max()
            .unwrap_or(commitment.signer_root_generation);
        let higher_gen_exists = max_gen > commitment.signer_root_generation;

        if !higher_gen_exists && !superseded_by_authority && !superseded_by_pin {
            let anchor_for_pin = latest_auth_rpk.as_ref().unwrap_or(&authority_pinned_rpk);
            if constant_time_eq_digest(gen_rpk.as_bytes(), anchor_for_pin.as_bytes()) {
                identity_pins
                    .verify_and_update_roster_chain(
                        dpop_api.base_url(),
                        &signer_uid,
                        &gen_stmts,
                        Some(anchor_for_pin),
                        now,
                    )
                    .map_err(DesktopError::from)?;
            }
        }

        if commitment.signer_roster_seq > gen_stmts.len() as u64 {
            return Err(DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                format!(
                    "WKEK commitment v{} references signer_roster_seq {} exceeding verified chain len {}",
                    commitment.wk_version,
                    commitment.signer_roster_seq,
                    gen_stmts.len()
                ),
            ));
        }
        let signing_stmt_idx = usize::try_from(commitment.signer_roster_seq - 1).map_err(|_| {
            DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                "signer_roster_seq index overflow".to_owned(),
            )
        })?;
        let stmt_at_signing = &gen_stmts[signing_stmt_idx];
        let entry_at_signing = stmt_at_signing
            .entries
            .iter()
            .find(|e| e.device_id == *signer_dev_id)
            .ok_or_else(|| {
                DesktopError::security_verification(
                    ERR_WKEK_COMMITMENT_INVALID,
                    format!(
                        "WKEK commitment v{} signer device `{signer_dev_id}` not found in roster seq {}",
                        commitment.wk_version, commitment.signer_roster_seq
                    ),
                )
            })?;
        if entry_at_signing.status != RosterDeviceStatus::Active {
            return Err(DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                format!(
                    "WKEK commitment v{} signer device `{signer_dev_id}` was not Active at signer_roster_seq {}",
                    commitment.wk_version, commitment.signer_roster_seq
                ),
            ));
        }

        if require_active_head_signer {
            let latest_stmt_in_gen = &gen_stmts[gen_stmts.len() - 1];
            let latest_entry = latest_stmt_in_gen
                .entries
                .iter()
                .find(|e| e.device_id == *signer_dev_id);
            let is_revoked_now = higher_gen_exists
                || superseded_by_authority
                || superseded_by_pin
                || latest_entry.is_none_or(|e| e.status != RosterDeviceStatus::Active);
            if is_revoked_now {
                return Err(DesktopError::security_verification(
                    ERR_WKEK_COMMITMENT_INVALID,
                    format!(
                        "WKEK commitment v{} was signed by revoked or superseded device `{signer_dev_id}` of `{}`",
                        commitment.wk_version, commitment.signer_user_id
                    ),
                ));
            }
        }

        entry_at_signing.device_verifying_key().map_err(|err| {
            DesktopError::security_verification(
                ERR_WKEK_COMMITMENT_INVALID,
                format!("invalid signer device DPK_d: {err}"),
            )
        })?
    } else {
        return Err(DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!(
                "WKEK commitment v{} has inconsistent signer_roster_seq / signer_device_id",
                commitment.wk_version
            ),
        ));
    };

    verify_wkek_epoch_commitment(commitment, &signer_vk).map_err(|err| {
        DesktopError::security_verification(
            ERR_WKEK_COMMITMENT_INVALID,
            format!(
                "WKEK epoch commitment v{} signature verification failed: {err}",
                commitment.wk_version
            ),
        )
    })?;

    Ok(())
}

/// Atomically saves a dirty `IdentityPinsSnapshot` strictly off Tokio async worker threads.
pub(crate) async fn save_identity_pins_blocking(
    session_store: &SessionStore,
    snapshot: IdentityPinsSnapshot,
) -> Result<(), DesktopError> {
    if !snapshot.is_dirty() {
        return Ok(());
    }
    let store = session_store.clone();
    tokio::task::spawn_blocking(move || {
        let pin_store = IdentityPinStore::from_session_store(&store);
        pin_store
            .save_snapshot(&snapshot)
            .map_err(|err| sanitize_local_store_error(err, "identity pin store"))
    })
    .await
    .map_err(|_| DesktopError::Runtime("failed to persist local identity pin store".to_owned()))?
}

/// **Phase 3 (`spawn_blocking`):** Atomically persists verified `IdentityPinStore` and
/// `WorkspaceStateStore` v2 pins strictly off Tokio async worker threads.
///
/// Caller MUST have already purged all plaintext `WKEK` / `WorkspaceManifest` handles BEFORE
/// awaiting this helper.
pub(crate) async fn persist_verified_epoch_pins_blocking(
    session_store: &SessionStore,
    workspace_id: &WorkspaceId,
    updates: VerifiedEpochPinUpdates,
    persist_wkek_pin: bool,
    now: DateTime<Utc>,
) -> Result<(), DesktopError> {
    let store = session_store.clone();
    let ws_id = workspace_id.clone();
    tokio::task::spawn_blocking(move || {
        persist_verified_epoch_pins(&store, &ws_id, &updates, persist_wkek_pin, now)
            .map_err(|err| sanitize_local_store_error(err, "verified workspace pins"))
    })
    .await
    .map_err(|_| DesktopError::Runtime("failed to persist verified workspace pins".to_owned()))?
}

/// Executes the full 3-phase §3.2.3 Pre-Publish Verification Gate with:
/// - **Phase 0 (`spawn_blocking`):** Load local v2 workspace state & identity pins.
/// - **Phase 1 (Async, ZERO plaintext WKEK in RAM):** Verify authority chain, commitment chain,
///   signer roster, Path A/B signer liveness, PQ posture, and download encrypted manifest bytes.
/// - **Phase 2 (100% Sync, ZERO `.await`, ZERO disk I/O):** Unwrap WKEK, verify HKDF commitment,
///   decrypt manifest, run `extract_sync`, and UNCONDITIONALLY call `unlocked.purge_secrets()`.
/// - **Phase 3 (`spawn_blocking`, ZERO plaintext WKEK in RAM):** Persist verified pins.
///
/// Brackets EVERY `.await` (including error paths) with `check_continuity()`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_verified_epoch_extract<T, C, F>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    device_id: &DeviceId,
    retrieved: KeyEnvelopeAccessResponseDto,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    op_registry: &PurgeRegistry,
    backend: Option<&dyn StorageBackend>,
    mode: EpochVerificationMode,
    persist_wkek_pin: bool,
    mut check_continuity: C,
    extract_sync: F,
) -> Result<T, DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
    F: FnOnce(&VerifiedUnlockedWorkspaceEpoch) -> Result<T, DesktopError>,
{
    check_continuity()?;
    let load_res =
        load_workspace_and_identity_pins_blocking(state.session_store(), core_ws_id).await;
    check_continuity()?;
    let (local_ws, identity_pins) = load_res?;

    let now = state.now();
    check_continuity()?;
    let prefetched_res = {
        let mut session_snapshot = session_handle.with_lock(|s| {
            if s.is_purged() || s.access_token.is_empty() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while verifying workspace epoch".to_owned(),
                ));
            }
            Ok(s.clone())
        })?;
        let res = Box::pin(prefetch_and_verify_workspace_epoch_metadata(
            dpop_api,
            &session_snapshot,
            core_ws_id,
            retrieved,
            local_ws.as_ref(),
            identity_pins,
            backend,
            mode,
            now,
        ))
        .await;
        session_snapshot.purge();
        res
    };
    check_continuity()?;
    let prefetched = prefetched_res
        .map_err(|err| match err {
            veil_cli::VerificationGateError::Cli(cli_err) => {
                map_dpop_missing_to_vault_locked(cli_err)
            }
            other => DesktopError::from(other),
        })?
        .with_require_blob_commitments(state.require_blob_commitments());

    if keypair_handle.is_purged() {
        return Err(DesktopError::SessionLocked(
            "desktop session locked while unwrapping verified workspace epoch".to_owned(),
        ));
    }

    // Phase 2: 100% Synchronous, ZERO `.await`, ZERO disk I/O.
    let unlocked = verify_and_unwrap_prefetched_epoch(
        prefetched,
        device_id,
        keypair_handle,
        op_registry,
        state.keystore_memory_lock_policy(),
    )
    .map_err(DesktopError::from)?;

    let extracted_res = extract_sync(&unlocked);
    let pin_updates = unlocked.pin_updates.clone();
    // UNCONDITIONALLY purge WKEK & decrypted manifest BEFORE Phase 3 `.await`!
    unlocked.purge_secrets();
    let extracted = extracted_res?;

    // Phase 3: `spawn_blocking` atomic pin persistence (ZERO plaintext WKEK in RAM).
    check_continuity()?;
    let persist_res = persist_verified_epoch_pins_blocking(
        state.session_store(),
        core_ws_id,
        pin_updates,
        persist_wkek_pin,
        now,
    )
    .await;
    check_continuity()?;
    persist_res?;

    Ok(extracted)
}

/// Pre-extracted non-secret manifest path candidates for `(blob_id, resource_id)` collected
/// synchronously during Phase 2 of [`unwrap_document_dek_desktop`] so `open_document_session`
/// can reconcile zero-copy renames/moves without a redundant second manifest download.
pub(crate) struct ManifestPathCandidates {
    verified: Vec<String>,
    resource_id_recovery: Vec<String>,
    legacy_unattributed: Vec<String>,
}

impl ManifestPathCandidates {
    fn from_manifest(
        manifest: &veil_crypto::WorkspaceManifest,
        expected_blob_id: &str,
        resource_id: &str,
    ) -> Self {
        let mut verified = Vec::new();
        let mut resource_id_recovery = Vec::new();
        let mut legacy_unattributed = Vec::new();
        for (path, blob) in &manifest.entries {
            let res_key = manifest_resource_attr_key(path);
            let blob_matches = blob.as_str() == expected_blob_id;
            match manifest.custom_attributes.get(&res_key) {
                Some(mapped_res) if mapped_res == resource_id => {
                    if blob_matches {
                        verified.push(path.clone());
                    } else {
                        resource_id_recovery.push(path.clone());
                    }
                }
                None if blob_matches => {
                    legacy_unattributed.push(path.clone());
                }
                Some(_) | None => {}
            }
        }
        Self {
            verified,
            resource_id_recovery,
            legacy_unattributed,
        }
    }

    pub(crate) fn resolve(&self, hint_path: Option<&str>) -> Option<(String, String)> {
        for candidates in [
            &self.verified,
            &self.resource_id_recovery,
            &self.legacy_unattributed,
        ] {
            if let Some(hint) = hint_path
                && candidates.iter().any(|c| c == hint)
            {
                let leaf = hint
                    .rsplit('/')
                    .next()
                    .filter(|seg| !seg.is_empty())
                    .unwrap_or(hint);
                return Some((hint.to_owned(), leaf.to_owned()));
            }
            if let Some(first) = candidates.first() {
                let leaf = first
                    .rsplit('/')
                    .next()
                    .filter(|seg| !seg.is_empty())
                    .unwrap_or(first.as_str());
                return Some((first.clone(), leaf.to_owned()));
            }
        }
        None
    }
}

/// Output of [`unwrap_document_dek_desktop`] carrying the unwrapped DEK plus deferred pin updates
/// so the caller can purge the DEK before awaiting Phase 3 `spawn_blocking` pin persistence.
pub(crate) struct DesktopUnwrappedDocumentDek {
    /// Unwrapped dual-mode document DEK (workspace-wrapped or per-device envelope).
    pub(crate) unwrapped: UnwrappedDocumentDek,
    /// Deferred Phase 3 pin updates (present iff team-pool `workspace_wrapped_dek` path ran).
    pub(crate) deferred_pin_updates: Option<(VerifiedEpochPinUpdates, DateTime<Utc>)>,
    /// Pre-extracted manifest path reconciliation candidates (present iff manifest was decrypted
    /// in Phase 2 during team-pool unwrap).
    pub(crate) manifest_path_candidates: Option<ManifestPathCandidates>,
}

/// Desktop-safe dual-mode document DEK unwrapper replacing direct calls to
/// `veil_cli::unwrap_document_dek_dual_mode(..., None, ...)`:
/// - Eliminates blocking `std::fs` on Tokio async threads (offloads Phase 0 & Phase 3 to
///   `spawn_blocking`).
/// - Enforces caller-selected [`EpochVerificationMode`] (`ActiveWrite` on `save_document`,
///   `ReadOnlyUnwrap` on `open_document_session`).
/// - Purges plaintext `WKEK` and `WorkspaceManifest` synchronously before returning so ZERO
///   plaintext `WKEK` crosses any `.await`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn unwrap_document_dek_desktop<C>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    backend: &dyn StorageBackend,
    op_registry: &PurgeRegistry,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    device_id: &DeviceId,
    retrieved: &KeyEnvelopeAccessResponseDto,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    mode: EpochVerificationMode,
    policy: MemoryLockPolicy,
    mut check_continuity: C,
) -> Result<DesktopUnwrappedDocumentDek, DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    if let Some(wwd) = &retrieved.workspace_wrapped_dek {
        if wwd.status != "active" {
            return Err(DesktopError::CapabilityDenied(format!(
                "workspace wrapped DEK is not active (status `{}`)",
                wwd.status
            )));
        }
        if wwd.key_version != retrieved.current_key_version {
            return Err(DesktopError::CapabilityDenied(format!(
                "workspace wrapped DEK key_version mismatch: expected {}, got {}",
                retrieved.current_key_version, wwd.key_version
            )));
        }

        // Retrieve `res_workspace_manifest` envelope via ephemeral capability verification.
        let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
        let now = state.now();
        check_continuity()?;
        let manifest_retrieved_res = {
            let mut session_snapshot = session_handle.with_lock(|s| {
                if s.is_purged() || s.access_token.is_empty() {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked while retrieving workspace manifest key".to_owned(),
                    ));
                }
                Ok(s.clone())
            })?;
            let res = ephemeral_retrieve_verified(
                dpop_api,
                state.session_store(),
                &session_snapshot,
                state.pinned_capability_key_fingerprint(),
                core_ws_id,
                &manifest_res_id,
                device_id,
                None,
                now,
            )
            .await;
            session_snapshot.purge();
            res
        };
        check_continuity()?;
        let manifest_retrieved =
            manifest_retrieved_res.map_err(map_dpop_missing_to_vault_locked)?;

        // Phase 0 (`spawn_blocking`): Load local workspace state v2 & identity pins.
        check_continuity()?;
        let load_res =
            load_workspace_and_identity_pins_blocking(state.session_store(), core_ws_id).await;
        check_continuity()?;
        let (local_ws, identity_pins) = load_res?;

        // Phase 1 (Async, ZERO plaintext WKEK in RAM): Full §3.2.3 metadata & manifest download.
        check_continuity()?;
        let prefetched_res = {
            let mut session_snapshot = session_handle.with_lock(|s| {
                if s.is_purged() || s.access_token.is_empty() {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked while verifying workspace epoch".to_owned(),
                    ));
                }
                Ok(s.clone())
            })?;
            let res = Box::pin(prefetch_and_verify_workspace_epoch_metadata(
                dpop_api,
                &session_snapshot,
                core_ws_id,
                manifest_retrieved,
                local_ws.as_ref(),
                identity_pins,
                Some(backend),
                mode,
                now,
            ))
            .await;
            session_snapshot.purge();
            res
        };
        check_continuity()?;
        let prefetched = prefetched_res
            .map_err(|err| match err {
                veil_cli::VerificationGateError::Cli(cli_err) => {
                    map_dpop_missing_to_vault_locked(cli_err)
                }
                other => DesktopError::from(other),
            })?
            .with_require_blob_commitments(state.require_blob_commitments());

        if keypair_handle.is_purged() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while unwrapping document key".to_owned(),
            ));
        }

        // Phase 2 (100% Synchronous, ZERO `.await`, ZERO disk I/O).
        let unlocked = verify_and_unwrap_prefetched_epoch(
            prefetched,
            device_id,
            keypair_handle,
            op_registry,
            policy,
        )
        .map_err(DesktopError::from)?;

        let unwrap_res: Result<UnwrappedDocumentDek, DesktopError> = (|| {
            if wwd.wk_version > unlocked.wk_version {
                return Err(DesktopError::CapabilityDenied(format!(
                    "document workspace_wrapped_dek references future wk_version {} (current verified wk_version {})",
                    wwd.wk_version, unlocked.wk_version
                )));
            }

            let (dek, cipher_suite) = if wwd.wk_version == unlocked.wk_version {
                unlocked.wkek_buf_handle.with_lock(|wkek| {
                    unwrap_dek_with_workspace_key_from_server(
                        wwd,
                        wkek,
                        core_ws_id.as_str(),
                        resource_id.as_str(),
                        retrieved.current_key_version,
                        wwd.wk_version,
                        policy,
                    )
                    .map_err(DesktopError::from)
                })?
            } else {
                let manifest_handle = unlocked.manifest_handle.as_ref().ok_or_else(|| {
                    DesktopError::Config(
                        "decrypted workspace manifest unavailable for historical WKEK resolution"
                            .to_owned(),
                    )
                })?;
                let historical_wkek = manifest_handle.with_lock(|manifest| {
                    unlocked.wkek_buf_handle.with_lock(|curr_wkek| {
                        resolve_workspace_key_version(
                            curr_wkek,
                            unlocked.wk_version,
                            wwd.wk_version,
                            core_ws_id.as_str(),
                            &manifest.key_chain,
                            policy,
                        )
                    })
                })?;
                let hist_handle = op_registry.register_secret(historical_wkek);
                let inner = hist_handle.with_lock(|wkek| {
                    unwrap_dek_with_workspace_key_from_server(
                        wwd,
                        wkek,
                        core_ws_id.as_str(),
                        resource_id.as_str(),
                        retrieved.current_key_version,
                        wwd.wk_version,
                        policy,
                    )
                    .map_err(DesktopError::from)
                });
                hist_handle.purge_now();
                scrub_stack_frame();
                inner?
            };

            Ok(UnwrappedDocumentDek {
                dek,
                cipher_suite,
                mode: DekWrappingMode::WorkspaceWrapped {
                    wk_version: wwd.wk_version,
                },
                current_wk_version: Some(unlocked.wk_version),
            })
        })();

        let manifest_path_candidates = unlocked.manifest_handle.as_ref().map(|mh| {
            mh.with_lock(|m| {
                ManifestPathCandidates::from_manifest(
                    m,
                    &retrieved.current_blob_id,
                    resource_id.as_str(),
                )
            })
        });
        let pin_updates = unlocked.pin_updates.clone();
        // UNCONDITIONALLY purge WKEK & manifest BEFORE returning to caller!
        unlocked.purge_secrets();

        let unwrapped = unwrap_res?;
        return Ok(DesktopUnwrappedDocumentDek {
            unwrapped,
            deferred_pin_updates: Some((pin_updates, now)),
            manifest_path_candidates,
        });
    }

    // Per-device restricted envelope (100% synchronous, zero disk I/O, zero WKEK).
    let active_env = find_active_device_envelope(
        &retrieved.envelopes,
        device_id.as_str(),
        retrieved.current_key_version,
    )?;
    let (dek, cipher_suite) = keypair_handle.with_lock(|kp| {
        if kp.is_purged() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while unwrapping document key".to_owned(),
            ));
        }
        unwrap_file_dek_from_server(
            active_env,
            kp,
            core_ws_id.as_str(),
            resource_id.as_str(),
            device_id.as_str(),
            retrieved.current_key_version,
            policy,
        )
        .map_err(DesktopError::from)
    })?;
    scrub_stack_frame();

    Ok(DesktopUnwrappedDocumentDek {
        unwrapped: UnwrappedDocumentDek {
            dek,
            cipher_suite,
            mode: DekWrappingMode::PerDeviceEnvelope,
            current_wk_version: retrieved.current_wk_version,
        },
        deferred_pin_updates: None,
        manifest_path_candidates: None,
    })
}

/// Atomically persists a verified monotonic [`ResourceCommitmentPinV2`] strictly off Tokio async
/// worker threads (`tokio::task::spawn_blocking`).
///
/// Caller MUST have already purged all plaintext WKEK/DEK/manifest handles before awaiting.
pub(crate) async fn persist_resource_commitment_pin_blocking(
    session_store: &SessionStore,
    workspace_id: &WorkspaceId,
    resource_id: &str,
    pin: ResourceCommitmentPinV2,
    manifest_blob_id: Option<String>,
    now: DateTime<Utc>,
) -> Result<(), DesktopError> {
    let store = session_store.clone();
    let ws_id = workspace_id.clone();
    let res_id = resource_id.to_owned();
    tokio::task::spawn_blocking(move || {
        let ws_store = WorkspaceStateStore::from_session_store(&store);
        persist_resource_commitment_pin(
            &ws_store,
            &ws_id,
            &res_id,
            &pin,
            manifest_blob_id.as_deref(),
            now,
        )
        .map_err(|err| sanitize_local_store_error(err, "resource commitment pin"))
    })
    .await
    .map_err(|_| DesktopError::Runtime("failed to persist resource commitment pin".to_owned()))?
}

/// Desktop-safe async prefetcher for [`verify_fetched_blob_commitment_sync`]:
/// loads `LocalWorkspaceStateV2` via `spawn_blocking` and fetches verified authority +
/// historical signer roster using a short-lived immediately-purged session snapshot,
/// bracketing every `.await` with `check_continuity`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prefetch_blob_verification_inputs_desktop<C>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    retrieved: &KeyEnvelopeAccessResponseDto,
    existing_authority: Option<&VerifiedWorkspaceAuthorityChain>,
    mut check_continuity: C,
) -> Result<
    (
        Option<LocalWorkspaceStateV2>,
        PrefetchedBlobVerificationInputs,
    ),
    DesktopError,
>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    check_continuity()?;
    let load_res =
        load_workspace_and_identity_pins_blocking(state.session_store(), core_ws_id).await;
    check_continuity()?;
    let (local_ws, _) = load_res?;

    check_continuity()?;
    let prefetch_res = {
        let mut session_snapshot = session_handle.with_lock(|s| {
            if s.is_purged() || s.access_token.is_empty() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while verifying blob commitment".to_owned(),
                ));
            }
            Ok(s.clone())
        })?;
        let res = prefetch_commitment_verification_inputs(
            dpop_api,
            &session_snapshot,
            core_ws_id,
            retrieved,
            local_ws.as_ref(),
            existing_authority,
        )
        .await;
        session_snapshot.purge();
        res
    };
    check_continuity()?;
    let prefetched = prefetch_res.map_err(map_dpop_missing_to_vault_locked)?;
    Ok((local_ws, prefetched))
}

/// Desktop-safe composition of [`prefetch_blob_verification_inputs_desktop`] and
/// [`verify_fetched_blob_commitment_sync`], executing strictly BEFORE any decryption (`SealedBlob::open`
/// or `EncryptedWorkspaceManifest::from_bytes`).
///
/// Returns `(outcome, local_pin)` so manifest callers can immediately invoke
/// [`verify_opened_manifest_commitment_sync`] without a second disk read.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_fetched_blob_commitment_desktop<C>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    fetched_bytes: &[u8],
    expected_blob_id: &str,
    actual_blob_id: &str,
    retrieved: &KeyEnvelopeAccessResponseDto,
    existing_authority: Option<&VerifiedWorkspaceAuthorityChain>,
    verified_wkek_commitment: Option<&WkekEpochCommitment>,
    require_owner_or_admin_for_manifest_kv_bump: bool,
    mut check_continuity: C,
) -> Result<
    (
        VerifiedBlobCommitmentOutcome,
        Option<ResourceCommitmentPinV2>,
    ),
    DesktopError,
>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    let (local_ws, prefetched) = prefetch_blob_verification_inputs_desktop(
        state,
        dpop_api,
        session_handle,
        core_ws_id,
        retrieved,
        existing_authority,
        &mut check_continuity,
    )
    .await?;

    let local_pin = local_ws
        .as_ref()
        .and_then(|w| w.security_pin.resource_commitment_pin(resource_id.as_str()));
    let local_highest_wk_version = local_ws
        .as_ref()
        .and_then(|w| w.security_pin.highest_wk_version);

    let outcome = verify_fetched_blob_commitment_sync(
        core_ws_id,
        resource_id,
        fetched_bytes,
        expected_blob_id,
        actual_blob_id,
        retrieved,
        local_pin,
        local_highest_wk_version,
        prefetched.authority_chain.as_ref(),
        prefetched.signer_roster_statements.as_deref(),
        verified_wkek_commitment,
        require_owner_or_admin_for_manifest_kv_bump,
        state.require_blob_commitments(),
    )
    .map_err(DesktopError::from)?;

    // M-5: Atomically persist verified workspace authority pins so future reads on this device
    // detect genesis/authority downgrade or split-view attacks even if no manifest open ran yet.
    if let Some(chain) = prefetched.authority_chain
        && !chain.statements.is_empty()
    {
        check_continuity()?;
        let store = state.session_store().clone();
        let ws_id = core_ws_id.clone();
        let now = state.now();
        let persist_res = tokio::task::spawn_blocking(move || {
            let ws_store = WorkspaceStateStore::from_session_store(&store);
            ws_store
                .update_security_pin(&ws_id, None, now, |sec| {
                    update_authority_pin_fields(sec, &chain);
                    Ok(())
                })
                .map_err(|err| sanitize_local_store_error(err, "workspace security pin"))
        })
        .await
        .map_err(|_| {
            DesktopError::Runtime("failed to persist workspace authority pin".to_owned())
        })?;
        check_continuity()?;
        persist_res?;
    }

    Ok((outcome, local_pin.cloned()))
}

/// Desktop-safe resolver for the authenticated caller's verified
/// `(authority_seq, signer_root_generation, signer_roster_seq)` commitment signing coordinates.
///
/// All `WorkspaceStateStore` / `IdentityPinStore` / device keystore disk I/O runs strictly inside
/// `tokio::task::spawn_blocking`. When `allow_share_only_unsigned_fallback` is `true` AND the
/// workspace has no local signed security pin, HTTP `403` from `GET /v1/workspaces/{ws}/authority`
/// (share-only non-member collaborator on an unsigned/uncommitted workspace) degrades to `Ok(None)`;
/// signed workspaces and committed resources ALWAYS fail closed.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn resolve_caller_commitment_signer_coords_desktop<C>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    verified_authority: Option<&VerifiedWorkspaceAuthorityChain>,
    allow_share_only_unsigned_fallback: bool,
    now: DateTime<Utc>,
    mut check_continuity: C,
) -> Result<
    (
        Option<LocalWorkspaceStateV2>,
        Option<CallerCommitmentSignerCoords>,
    ),
    DesktopError,
>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    check_continuity()?;
    let load_res =
        load_workspace_and_identity_pins_blocking(state.session_store(), core_ws_id).await;
    check_continuity()?;
    let (local_ws, mut identity_pins) = load_res?;

    let local_has_signed_pin = local_ws
        .as_ref()
        .is_some_and(|w| w.security_pin.has_any_signed_pin());

    let authority_chain = match verified_authority {
        Some(existing) if !existing.statements.is_empty() => existing.clone(),
        _ => {
            check_continuity()?;
            let auth_res = {
                let mut session_snapshot = session_handle.with_lock(|s| {
                    if s.is_purged() || s.access_token.is_empty() {
                        return Err(DesktopError::SessionLocked(
                            "desktop session locked while verifying workspace authority".to_owned(),
                        ));
                    }
                    Ok(s.clone())
                })?;
                let res = fetch_and_verify_workspace_authority(
                    dpop_api,
                    &session_snapshot,
                    core_ws_id,
                    local_ws.as_ref(),
                )
                .await;
                session_snapshot.purge();
                res
            };
            check_continuity()?;
            match auth_res {
                Ok(chain) => chain,
                Err(VerificationGateError::Cli(CliError::Server { status: 403, .. }))
                    if allow_share_only_unsigned_fallback && !local_has_signed_pin =>
                {
                    return Ok((local_ws, None));
                }
                Err(VerificationGateError::Cli(cli_err)) => {
                    return Err(map_dpop_missing_to_vault_locked(cli_err));
                }
                Err(other) => return Err(DesktopError::from(other)),
            }
        }
    };

    let Some(latest_auth) = authority_chain.latest() else {
        // Legacy unsigned workspace (0 WorkspaceAuthorityStatement rows).
        return Ok((local_ws, None));
    };

    let has_signing_key = keypair_handle.with_lock(|kp| {
        if kp.is_purged() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while preparing blob commitment signature".to_owned(),
            ));
        }
        Ok(kp.has_signing_key())
    })?;
    if !has_signing_key {
        return Err(DesktopError::Config(
            "signed workspace requires a v3 Ed25519 device signing key to commit encrypted updates"
                .to_owned(),
        ));
    }

    let caller_uid_str = session_handle.with_lock(|s| {
        if s.is_purged() || s.user_id.is_empty() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while preparing blob commitment signature".to_owned(),
            ));
        }
        Ok(s.user_id.clone())
    })?;
    let caller_uid = UserId::new(&caller_uid_str)?;
    let Some(caller_auth_rpk) = authority_chain
        .member_root_pk(caller_uid.as_str())
        .map_err(DesktopError::from)?
    else {
        return Err(DesktopError::security_verification(
            ERR_WORKSPACE_AUTHORITY_INVALID,
            format!(
                "authenticated user `{}` is not a member of verified WorkspaceAuthorityStatement[{}] for workspace `{}`",
                caller_uid.as_str(),
                latest_auth.authority_seq,
                core_ws_id.as_str()
            ),
        ));
    };

    check_continuity()?;
    let own_devices_res = {
        let mut session_snapshot = session_handle.with_lock(|s| {
            if s.is_purged() || s.access_token.is_empty() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while verifying caller device roster".to_owned(),
                ));
            }
            Ok(s.clone())
        })?;
        let res = dpop_api
            .list_all_devices(&session_snapshot.access_token)
            .await;
        session_snapshot.purge();
        res
    };
    check_continuity()?;
    let own_devices = own_devices_res.map_err(map_dpop_missing_to_vault_locked)?;

    let store = state.session_store().clone();
    let base_url = dpop_api.base_url().to_owned();
    let dev_id = device_id.clone();
    let ws_id_for_pin = core_ws_id.clone();
    let auth_chain_for_pin = authority_chain.clone();
    check_continuity()?;
    let roster_res = tokio::task::spawn_blocking(move || {
        let own_views: Vec<DirectoryDeviceView<'_>> = own_devices
            .devices
            .iter()
            .map(DirectoryDeviceView::from)
            .collect();
        let (_, caller_roster_head) = verify_recipient_devices_against_roster(
            &base_url,
            &caller_uid,
            &own_views,
            own_devices.root_identity.as_ref(),
            own_devices.roster_statement.as_ref(),
            &own_devices.roster_statements,
            Some(&caller_auth_rpk),
            &mut identity_pins,
            Some((&store, &dev_id)),
            false,
            now,
        )
        .map_err(|err| sanitize_local_store_error(err, "caller device roster"))?;
        if identity_pins.is_dirty() {
            let pin_store = IdentityPinStore::from_session_store(&store);
            pin_store
                .save_snapshot(&identity_pins)
                .map_err(|err| sanitize_local_store_error(err, "identity pin store"))?;
        }
        let ws_store = WorkspaceStateStore::from_session_store(&store);
        ws_store
            .update_security_pin(&ws_id_for_pin, None, now, |sec| {
                update_authority_pin_fields(sec, &auth_chain_for_pin);
                Ok(())
            })
            .map_err(|err| sanitize_local_store_error(err, "workspace security pin"))?;
        Ok::<_, DesktopError>(caller_roster_head)
    })
    .await
    .map_err(|_| DesktopError::Runtime("failed to verify caller device roster".to_owned()))?;
    check_continuity()?;
    let caller_roster_head = roster_res?;

    let Some(roster_head) = caller_roster_head else {
        return Err(DesktopError::security_verification(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            "signed workspace requires an active signed caller device roster to commit blob updates"
                .to_owned(),
        ));
    };

    Ok((
        local_ws,
        Some(CallerCommitmentSignerCoords {
            authority_seq: latest_auth.authority_seq,
            signer_root_generation: roster_head.root_generation,
            signer_roster_seq: roster_head.roster_seq,
        }),
    ))
}

/// Pre-commit transition baseline `(expected_blob_sha256_hex, expected_revision, new_revision, prev_blob_sha256)`.
pub(crate) type CommitBaseline = (Option<String>, Option<u64>, u64, [u8; 32]);

/// Computes `(expected_blob_sha256_hex, expected_revision, new_revision, prev_blob_sha256)` for
/// a document `POST .../commitment` or `POST /v1/keys/rotate` transition.
pub(crate) fn compute_next_doc_commitment_transition(
    retrieved: &KeyEnvelopeAccessResponseDto,
    target_key_version: u32,
) -> Result<CommitBaseline, DesktopError> {
    if let (Some(old_sha_hex), Some(old_rev)) = (
        retrieved.current_blob_sha256_hex.as_deref(),
        retrieved.current_revision,
    ) {
        let prev_bytes = hex::decode(old_sha_hex).map_err(|_| {
            DesktopError::security_verification(
                ERR_BLOB_ROLLBACK_DETECTED,
                "invalid hex encoding in server current_blob_sha256_hex".to_owned(),
            )
        })?;
        let prev_sha: [u8; 32] = prev_bytes.try_into().map_err(|_| {
            DesktopError::security_verification(
                ERR_BLOB_ROLLBACK_DETECTED,
                "server current_blob_sha256_hex must decode to 32 bytes".to_owned(),
            )
        })?;
        let next_rev = old_rev.checked_add(1).ok_or_else(|| {
            DesktopError::Config("document commitment revision overflow".to_owned())
        })?;
        Ok((
            Some(old_sha_hex.to_owned()),
            Some(old_rev),
            next_rev,
            prev_sha,
        ))
    } else {
        // Fail closed on half-populated commitment fields.
        let _ = extract_and_cross_check_blob_commitment(retrieved).map_err(DesktopError::from)?;
        // One-time legacy backfill: prev_blob_sha256 = [0u8; 32].
        Ok((None, None, u64::from(target_key_version.max(1)), [0u8; 32]))
    }
}

/// Enforces anti-stripping, key-version/revision/authority non-regression, single-step fork
/// detection, and the immutable-blob invariant for document writes that verify against an already
/// opened `old_blob_id` (`retrieved.current_blob_id == save_ctx.summary.opaque_blob_id`).
#[allow(clippy::too_many_lines)]
pub(crate) fn check_doc_write_anti_stripping_and_non_regression(
    resource_id: &ResourceId,
    retrieved: &KeyEnvelopeAccessResponseDto,
    local_pin: Option<&ResourceCommitmentPinV2>,
) -> Result<(), DesktopError> {
    let extracted =
        extract_and_cross_check_blob_commitment(retrieved).map_err(DesktopError::from)?;
    let Some(pin) = local_pin else {
        return Ok(());
    };
    if let Some(pin_kv) = pin.last_key_version
        && retrieved.current_key_version < pin_kv
    {
        return Err(DesktopError::security_verification(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "server key_version {} regressed below locally pinned {} for `{resource_id}`",
                retrieved.current_key_version, pin_kv
            ),
        ));
    }
    if pin.last_commitment_authority_seq.is_some() && extracted.is_none() {
        return Err(DesktopError::security_verification(
            ERR_BLOB_ROLLBACK_DETECTED,
            format!(
                "server stripped blob freshness commitment for previously committed resource `{resource_id}`"
            ),
        ));
    }
    if let Some(comm) = extracted {
        if comm.current_revision < pin.highest_revision {
            return Err(DesktopError::security_verification(
                ERR_BLOB_ROLLBACK_DETECTED,
                format!(
                    "server revision {} regressed below locally pinned revision {} for `{resource_id}`",
                    comm.current_revision, pin.highest_revision
                ),
            ));
        }
        if let Some(pinned_auth_seq) = pin.last_commitment_authority_seq
            && comm.authority_seq < pinned_auth_seq
        {
            return Err(DesktopError::security_verification(
                ERR_BLOB_ROLLBACK_DETECTED,
                format!(
                    "server commitment authority_seq {} regressed below locally pinned {} for `{resource_id}`",
                    comm.authority_seq, pinned_auth_seq
                ),
            ));
        }
        let server_sha = decode_hex_32_commitment_pin(
            &comm.current_blob_sha256_hex,
            "server blob sha256",
        )
        .map_err(|_| {
            DesktopError::security_verification(
                ERR_BLOB_ROLLBACK_DETECTED,
                format!(
                    "malformed server current_blob_sha256_hex for `{resource_id}` at revision {}",
                    comm.current_revision
                ),
            )
        })?;
        let pinned_sha = decode_hex_32_commitment_pin(
            &pin.last_blob_sha256_hex,
            "pinned blob sha256",
        )
        .map_err(|_| {
            DesktopError::security_verification(
                ERR_BLOB_ROLLBACK_DETECTED,
                format!(
                    "malformed locally pinned blob sha256 for `{resource_id}` at revision {}",
                    comm.current_revision
                ),
            )
        })?;
        let prev_is_zero = constant_time_eq_digest(&comm.prev_blob_sha256, &[0u8; 32]);
        if pin.last_commitment_authority_seq.is_some() {
            if (comm.current_revision > 1 || comm.current_revision != pin.highest_revision)
                && prev_is_zero
            {
                return Err(DesktopError::security_verification(
                    ERR_BLOB_ROLLBACK_DETECTED,
                    format!(
                        "server commitment at revision {} used all-zero prev_blob_sha256 for already-committed resource `{resource_id}` (pinned revision {})",
                        comm.current_revision, pin.highest_revision
                    ),
                ));
            }
            if comm.current_revision == pin.highest_revision.saturating_add(1)
                && !constant_time_eq_digest(&comm.prev_blob_sha256, &pinned_sha)
            {
                return Err(DesktopError::security_verification(
                    ERR_BLOB_ROLLBACK_DETECTED,
                    format!(
                        "single-step fork detected on document write for `{resource_id}` advancing {} -> {} (prev_blob_sha256 does not chain from pinned digest)",
                        pin.highest_revision, comm.current_revision
                    ),
                ));
            }
            // Immutable-blob invariant: `save_plaintext_bytes` guarantees
            // `retrieved.current_blob_id == save_ctx.summary.opaque_blob_id`, so an already-pinned
            // immutable blob at `pin.highest_revision` can NEVER legitimately advance to a higher
            // revision under the exact same `blob_id`.
            if comm.current_revision != pin.highest_revision {
                return Err(DesktopError::security_verification(
                    ERR_BLOB_ROLLBACK_DETECTED,
                    format!(
                        "server commitment revision {} changed for unchanged immutable blob `{}` on already-pinned resource `{resource_id}` (pinned revision {})",
                        comm.current_revision, retrieved.current_blob_id, pin.highest_revision
                    ),
                ));
            }
            if !constant_time_eq_digest(&server_sha, &pinned_sha) {
                return Err(DesktopError::security_verification(
                    ERR_BLOB_ROLLBACK_DETECTED,
                    format!(
                        "same-revision ciphertext digest equivocation detected for `{resource_id}` at revision {}",
                        comm.current_revision
                    ),
                ));
            }
        } else if comm.current_revision == pin.highest_revision {
            if !constant_time_eq_digest(&server_sha, &pinned_sha) {
                return Err(DesktopError::security_verification(
                    ERR_BLOB_ROLLBACK_DETECTED,
                    format!(
                        "same-revision ciphertext digest equivocation detected for `{resource_id}` at revision {}",
                        comm.current_revision
                    ),
                ));
            }
        } else if comm.current_revision == pin.highest_revision.saturating_add(1)
            && !prev_is_zero
            && !constant_time_eq_digest(&comm.prev_blob_sha256, &pinned_sha)
        {
            return Err(DesktopError::security_verification(
                ERR_BLOB_ROLLBACK_DETECTED,
                format!(
                    "single-step fork detected on document write for `{resource_id}` advancing {} -> {}",
                    pin.highest_revision, comm.current_revision
                ),
            ));
        }
    }
    Ok(())
}

/// Full pre-commit document commitment verification before chaining `prev_blob_sha256` on
/// `save_plaintext_bytes` (Branch A & Branch B).
///
/// 1. Always runs [`check_doc_write_anti_stripping_and_non_regression`] against the local pin.
/// 2. If `retrieved` carries a `BlobFreshnessCommitment` AND we do NOT already have a locally
///    verified committed pin (`local_pin.is_none_or(|p| p.last_commitment_authority_seq.is_none())`),
///    downloads `old_blob_addr` and runs full cryptographic [`verify_fetched_blob_commitment_desktop`]
///    (ciphertext SHA-256, workspace authority chain, non-`Viewer` writer role, `/historical-signers`
///    roster, and Ed25519 `verify_strict`) BEFORE allowing the writer to sign a new commitment
///    chaining off `retrieved.current_blob_sha256_hex`.
///
/// Caller MUST have already purged all plaintext DEK/WKEK handles before calling this async fn.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_doc_write_precommit_commitment_desktop<C>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    backend: &dyn StorageBackend,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    old_blob_addr: &BlobAddress,
    retrieved: &KeyEnvelopeAccessResponseDto,
    local_pin: Option<&ResourceCommitmentPinV2>,
    existing_authority: Option<&VerifiedWorkspaceAuthorityChain>,
    mut check_continuity: C,
) -> Result<(), DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    check_doc_write_anti_stripping_and_non_regression(resource_id, retrieved, local_pin)?;

    let extracted =
        extract_and_cross_check_blob_commitment(retrieved).map_err(DesktopError::from)?;
    if extracted.is_some() && local_pin.is_none_or(|p| p.last_commitment_authority_seq.is_none()) {
        check_continuity()?;
        let blob_obj = backend.get_blob(old_blob_addr).await?;
        check_continuity()?;
        let (old_bytes, old_meta) = blob_obj.into_bytes_bounded(MAX_DOCUMENT_BLOB_BYTES).await?;
        check_continuity()?;
        let _ = verify_fetched_blob_commitment_desktop(
            state,
            dpop_api,
            session_handle,
            core_ws_id,
            resource_id,
            &old_bytes,
            old_blob_addr.blob_id.as_str(),
            old_meta.id.as_str(),
            retrieved,
            existing_authority,
            None,
            false,
            &mut check_continuity,
        )
        .await?;
    }

    Ok(())
}

/// Builds a `CommitResourceBlobRequestDto` for a workspace manifest update (signed commitment
/// in signed workspaces, or Option 1 legacy unsigned CAS on pre-Story-3 unsigned workspaces).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_manifest_commit_request_sync(
    manifest_retrieved: &KeyEnvelopeAccessResponseDto,
    signed_mode: bool,
    core_ws_id: &WorkspaceId,
    manifest_res_id: &ResourceId,
    wk_version: u32,
    new_revision: u64,
    new_blob_id: &str,
    new_sha256: [u8; 32],
    signer_user_id: &str,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    caller_coords: Option<CallerCommitmentSignerCoords>,
) -> Result<
    (
        CommitResourceBlobRequestDto,
        Option<SignedBlobFreshnessCommitment>,
    ),
    DesktopError,
> {
    if signed_mode {
        let coords = caller_coords.ok_or_else(|| {
            DesktopError::Config(
                "signed workspace manifest update requires verified caller device roster coordinates and v3 Ed25519 device key".to_owned(),
            )
        })?;
        let (expected_sha_hex, expected_rev, prev_sha) = if let (Some(old_sha_hex), Some(old_rev)) = (
            manifest_retrieved.current_blob_sha256_hex.as_deref(),
            manifest_retrieved.current_revision,
        ) {
            let prev_bytes = hex::decode(old_sha_hex).map_err(|_| {
                DesktopError::Config("invalid hex in manifest current_blob_sha256_hex".to_owned())
            })?;
            let prev_arr: [u8; 32] = prev_bytes.try_into().map_err(|_| {
                DesktopError::Config("manifest current_blob_sha256_hex must be 32 bytes".to_owned())
            })?;
            (Some(old_sha_hex.to_owned()), Some(old_rev), prev_arr)
        } else {
            // One-time legacy backfill: prev_blob_sha256 = [0u8; 32], adopting manifest.revision.
            (None, None, [0u8; 32])
        };
        let signed = build_signed_blob_commitment(
            keypair_handle,
            core_ws_id,
            manifest_res_id,
            wk_version,
            new_revision,
            new_blob_id,
            new_sha256,
            prev_sha,
            signer_user_id,
            device_id,
            coords,
        )
        .map_err(DesktopError::from)?;
        let req = CommitResourceBlobRequestDto::signed(
            &manifest_retrieved.current_blob_id,
            wk_version,
            expected_sha_hex,
            expected_rev,
            &signed,
        );
        Ok((req, Some(signed)))
    } else {
        if manifest_retrieved.has_any_blob_commitment_field() {
            return Err(DesktopError::security_verification(
                veil_cli::ERR_MANIFEST_ROLLBACK_DETECTED,
                "cannot commit unsigned manifest update to an already-committed manifest"
                    .to_owned(),
            ));
        }
        Ok((
            CommitResourceBlobRequestDto::legacy_unsigned_cas(
                &manifest_retrieved.current_blob_id,
                wk_version,
                new_blob_id,
            ),
            None,
        ))
    }
}

/// Applies a verified [`CommitResourceBlobResponseDto`] onto the cached manifest
/// [`KeyEnvelopeAccessResponseDto`] so in-memory metadata reflects the newly committed blob.
pub(crate) fn apply_committed_manifest_to_retrieved(
    retrieved: &mut KeyEnvelopeAccessResponseDto,
    committed: &CommitResourceBlobResponseDto,
) {
    retrieved
        .current_blob_id
        .clone_from(&committed.current_blob_id);
    retrieved.current_key_version = committed.current_key_version;
    retrieved.current_revision = committed.current_revision;
    retrieved
        .current_blob_sha256_hex
        .clone_from(&committed.current_blob_sha256_hex);
    retrieved
        .prev_blob_sha256_hex
        .clone_from(&committed.prev_blob_sha256_hex);
    retrieved
        .commitment_signature_algorithm
        .clone_from(&committed.commitment_signature_algorithm);
    retrieved.commitment_authority_seq = committed.commitment_authority_seq;
    retrieved
        .commitment_signer_user_id
        .clone_from(&committed.commitment_signer_user_id);
    retrieved.commitment_signer_root_generation = committed.commitment_signer_root_generation;
    retrieved.commitment_signer_roster_seq = committed.commitment_signer_roster_seq;
    retrieved
        .commitment_signer_device_id
        .clone_from(&committed.commitment_signer_device_id);
    retrieved
        .commitment_signature_b64
        .clone_from(&committed.commitment_signature_b64);
    retrieved
        .commitment_pq_signature_b64
        .clone_from(&committed.commitment_pq_signature_b64);
    retrieved.capability_claim.claims.current_blob_id = Some(committed.current_blob_id.clone());
    retrieved
        .capability_claim
        .claims
        .current_blob_sha256_hex
        .clone_from(&committed.current_blob_sha256_hex);
    retrieved.capability_claim.claims.current_revision = committed.current_revision;
}

/// Shared Desktop-safe verified manifest reader & synchronous extractor replacing unverified
/// direct reads in `document_create.rs` and `markdown_wiki.rs`.
///
/// Enforces:
/// 1. Pre-decryption `BlobFreshnessCommitment` verification BEFORE
///    `EncryptedWorkspaceManifest::from_bytes`.
/// 2. `verify_opened_manifest_commitment_sync` IMMEDIATELY AFTER `encrypted.open`.
/// 3. Strictly synchronous extraction via `extract_sync` while the decrypted `WorkspaceManifest`
///    is registered in `op_registry`, followed by unconditional `manifest_handle.purge_now()` +
///    `scrub_stack_frame()` strictly BEFORE `persist_resource_commitment_pin_blocking(...).await`
///    (ZERO plaintext WKEK or decrypted `WorkspaceManifest` across any `.await`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn read_verified_decrypted_manifest_snapshot_desktop<C, F, T>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    backend: &dyn StorageBackend,
    op_registry: &PurgeRegistry,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    mctx: &crate::editor_io::UnlockedManifestContext,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    mut check_continuity: C,
    extract_sync: F,
) -> Result<T, DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
    F: FnOnce(&WorkspaceManifest) -> Result<T, DesktopError>,
{
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    check_continuity()?;
    let blob_obj = backend.get_blob(&mctx.manifest_addr).await?;
    check_continuity()?;
    let (manifest_bytes, manifest_meta) =
        blob_obj.into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES).await?;
    check_continuity()?;

    let (fetched_outcome, local_manifest_pin) = verify_fetched_blob_commitment_desktop(
        state,
        dpop_api,
        session_handle,
        &mctx.core_ws_id,
        &manifest_res_id,
        &manifest_bytes,
        mctx.manifest_addr.blob_id.as_str(),
        manifest_meta.id.as_str(),
        &mctx.manifest_retrieved,
        mctx.verified_authority.as_ref(),
        mctx.verified_head_commitment.as_ref(),
        false,
        &mut check_continuity,
    )
    .await?;

    let lock_policy = state.keystore_memory_lock_policy();
    let (extract_res, opened_pin) =
        mctx.with_ephemeral_wkek_key(keypair_handle, op_registry, lock_policy, |key| {
            let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
            let manifest = encrypted.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)?;
            let manifest_handle = op_registry.register_secret(manifest);
            let res = manifest_handle.with_lock(|m| {
                let opened_pin = verify_opened_manifest_commitment_sync(
                    &mctx.core_ws_id,
                    m.revision,
                    fetched_outcome.expected_server_revision,
                    &fetched_outcome.blob_sha256_hex,
                    fetched_outcome.commitment_authority_seq,
                    Some(mctx.wk_version),
                    local_manifest_pin.as_ref(),
                )
                .map_err(DesktopError::from)?;
                let extracted = extract_sync(m);
                Ok::<_, DesktopError>((extracted, opened_pin))
            });
            manifest_handle.purge_now();
            scrub_stack_frame();
            res
        })?;

    check_continuity()?;
    let persist_res = persist_resource_commitment_pin_blocking(
        state.session_store(),
        &mctx.core_ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        opened_pin,
        Some(mctx.manifest_addr.blob_id.as_str().to_owned()),
        state.now(),
    )
    .await;
    check_continuity()?;
    persist_res?;

    extract_res
}
