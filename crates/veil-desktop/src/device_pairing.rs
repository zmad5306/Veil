//! Zero-knowledge desktop IPC command for Epic `#124` out-of-band device pairing approval
//! (`approve_paired_device`, ADR-005 §3.1.5 & §3.4.3 / Story #184 Feature F23).
//!
//! # Security Invariants
//! - [`ApprovePairedDeviceRequest`] derives [`Deserialize`] ONLY (never [`Serialize`], never
//!   [`Clone`]), enforces `#[serde(deny_unknown_fields)]`, wraps `root_passphrase` in zeroizing
//!   [`SecretText`], and implements redacted [`fmt::Debug`].
//! - Out-of-band `#124` pairing SAS / 64-hex digest verification runs in constant time BEFORE
//!   loading `RootKeystore`, running Argon2id, or unlocking `RSK_u` (fail-closed
//!   `DEVICE_PAIRING_SAS_MISMATCH` with zero root keystore access and zero `POST /v1/identity/roster`).
//! - `RSK_u` is NEVER cached in `DesktopAppState.unlocked_vault`. It is unlocked strictly inside
//!   [`tokio::task::spawn_blocking`] via [`RootKeystore::with_unlocked_signing_key`], purged via
//!   scoped [`PurgeRegistry`] + [`scrub_stack_frame`], and dropped before any `.await`.
//! - Optional `workspace_ids_to_grant` runs the full 3-phase ADR-005 §3.2.3 Path A verification
//!   gate (`ActiveWrite`), verifies caller membership & `RPK_u` in signed authority, enforces
//!   server-independent `StrictPqHybrid`, wraps `WKEK` from the newly signed roster entry, and
//!   purges `WKEK` synchronously BEFORE any subsequent `.await`.
//! - Every `.await` (including error paths) is bracketed with [`ContinuityGuard`] (display-capture
//!   protection + session continuity + workspace-switch epoch + fresh TOTP step-up).

use core::fmt;
use std::collections::BTreeSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;
use veil_cli::envelope_codec::{WORKSPACE_MANIFEST_RESOURCE_ID, wrap_workspace_key_for_server};
use veil_cli::{
    CliError, DeviceKeyDto, DeviceRosterEntryDto, DeviceRosterStatementInputDto,
    DirectoryDeviceView, ERR_DEVICE_PAIRING_SAS_MISMATCH, ERR_DEVICE_ROSTER_UNVERIFIED,
    ERR_IDENTITY_KEY_MISMATCH, ERR_PQ_HYBRID_KEM_REQUIRED, ERR_WORKSPACE_AUTHORITY_INVALID,
    EpochVerificationMode, IdentityPinStore, MAX_DEVICE_KEY_PAGES, RootKeystore, SecretText,
    ephemeral_retrieve_verified, prefetch_and_verify_workspace_epoch_metadata,
    recipient_pubkey_from_roster_entry, verify_and_unwrap_prefetched_epoch,
    verify_directory_devices_against_roster,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    PurgeRegistry, Purgeable as _, UnsignedDeviceRosterStatement, compute_device_pairing_digest,
    constant_time_eq_digest, format_device_pairing_sas_from_digest, scrub_stack_frame,
    sign_device_roster_statement, verify_device_pairing_digest, verify_device_pairing_sas,
    verify_device_roster_transition,
};

use crate::editor_io::ScopedPurgeGuard;
use crate::error::DesktopError;
use crate::state::{DesktopAppState, map_dpop_missing_to_vault_locked};
use crate::verification_adapter::{
    load_identity_pins_blocking, load_workspace_and_identity_pins_blocking,
    persist_verified_epoch_pins_blocking, sanitize_local_store_error,
};
use crate::workspace_keys::{ContinuityGuard, next_pagination_offset, snapshot_session};

// ---------------------------------------------------------------------------
// IPC Request & Response DTOs
// ---------------------------------------------------------------------------

/// Request payload for `approve_paired_device` (`Deserialize` ONLY — NEVER `Serialize`,
/// NEVER `Clone`, redacted [`fmt::Debug`], strict `#[serde(deny_unknown_fields)]`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovePairedDeviceRequest {
    /// Opaque target `pending_approval` device identifier (`dev_...`).
    pub device_id: String,
    /// Out-of-band Epic `#124` verification code read from the new device:
    /// accepts either an 8x4 Base32 SAS (case/hyphen/space insensitive via
    /// `verify_device_pairing_sas`) OR a 64-char hex 32-byte pairing digest (via
    /// `verify_device_pairing_digest`).
    #[serde(alias = "expected_sas", alias = "sas_code")]
    pub expected_sas_digest: String,
    /// Ephemeral account root keystore passphrase wrapped in zeroizing [`SecretText`].
    /// Immediately purged after signing or on any error path.
    pub root_passphrase: SecretText,
    /// Optional list of opaque workspace IDs (`ws_...`) to grant verified current `WKEK`
    /// access to the newly activated device after roster commit.
    #[serde(default)]
    pub workspace_ids_to_grant: Vec<String>,
    /// Optional explicit caller enrolled device identifier matching the RAM-unlocked v3 vault.
    #[serde(default)]
    pub caller_device_id: Option<String>,
    /// Optional expected desktop session identifier for strict session-continuity enforcement.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

impl fmt::Debug for ApprovePairedDeviceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovePairedDeviceRequest")
            .field("device_id", &self.device_id)
            .field("expected_sas_digest", &"[REDACTED]")
            .field("root_passphrase", &"[REDACTED]")
            .field("workspace_grant_count", &self.workspace_ids_to_grant.len())
            .field("has_caller_device_id", &self.caller_device_id.is_some())
            .field(
                "has_expected_session_id",
                &self.expected_session_id.is_some(),
            )
            .finish()
    }
}

/// Strictly non-secret response payload returned by `approve_paired_device`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovePairedDeviceResponseDto {
    /// Newly approved device identifier transitioned to `"active"`.
    pub device_id: String,
    /// Resulting server lifecycle status (`"active"`).
    pub status: String,
    /// Account root key generation (`>= 1`).
    pub root_generation: u64,
    /// Newly committed monotonic `roster_seq`.
    pub roster_seq: u64,
    /// 64-char lowercase hex canonical hash of the committed `DeviceRosterStatement`.
    pub roster_hash_hex: String,
    /// Devices activated by `veil-server` on this roster append.
    pub activated_device_ids: Vec<String>,
    /// Canonical formatted 8x4 Base32 pairing SAS confirmed in constant time.
    pub pairing_sas: String,
    /// Opaque workspace IDs where the newly approved device was granted current `WKEK` access.
    #[serde(default)]
    pub granted_workspace_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
// Core Handler Implementation
// ---------------------------------------------------------------------------

/// Deterministic Rust-only implementation of `approve_paired_device` (F23).
#[allow(clippy::too_many_lines)]
pub async fn approve_paired_device_inner(
    state: &DesktopAppState,
    request: ApprovePairedDeviceRequest,
) -> Result<ApprovePairedDeviceResponseDto, DesktopError> {
    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());

    // Register root_passphrase immediately so EVERY early return / error path purges it.
    let root_pw_handle = op_registry.register_secret(request.root_passphrase);

    // Upfront input validation (zero I/O, zero unlock).
    let root_pw_non_empty = root_pw_handle.with_lock(|pw| !pw.is_empty());
    if !root_pw_non_empty {
        root_pw_handle.purge_now();
        return Err(DesktopError::InvalidInput(
            "account root passphrase must not be empty".to_owned(),
        ));
    }

    let target_device_id = DeviceId::new(request.device_id.trim())?;
    let expected_sas_input = request.expected_sas_digest.trim().to_owned();
    if expected_sas_input.is_empty() {
        root_pw_handle.purge_now();
        return Err(DesktopError::InvalidInput(
            "pairing verification code must not be empty".to_owned(),
        ));
    }

    let normalized_caller_dev_id = request
        .caller_device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(DeviceId::new)
        .transpose()?;

    let mut validated_workspace_ids: Vec<WorkspaceId> =
        Vec::with_capacity(request.workspace_ids_to_grant.len());
    let mut seen_ws_ids = BTreeSet::new();
    for raw_ws in &request.workspace_ids_to_grant {
        let crypto_ws = veil_crypto::WorkspaceId::parse(raw_ws.trim())?;
        let core_ws = WorkspaceId::new(crypto_ws.as_str())?;
        if seen_ws_ids.insert(core_ws.as_str().to_owned()) {
            validated_workspace_ids.push(core_ws);
        }
    }

    // Session, display protection, TOTP step-up & RAM-only vault resolution.
    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;
    let continuity = ContinuityGuard {
        active_session_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    };

    continuity.verify(state)?;

    let (caller_device_id, resolved_keypair) = state.resolve_and_unlock_device_keypair(
        &session_handle,
        active_session_id,
        normalized_caller_dev_id.as_ref().map(DeviceId::as_str),
        None,
        &op_registry,
    )?;
    continuity.verify(state)?;
    if resolved_keypair.handle().is_purged() {
        root_pw_handle.purge_now();
        return Err(DesktopError::SessionLocked(
            "desktop session locked while preparing device approval".to_owned(),
        ));
    }

    let (caller_user_id, _, _) = state.authenticated_session_device_snapshot(active_session_id)?;
    let caller_uid = UserId::new(&caller_user_id)?;
    let dpop_api = state.api_client_for_keypair(&caller_device_id, resolved_keypair.handle());
    let lock_policy = state.keystore_memory_lock_policy();

    // Step 1 (`spawn_blocking`): Load IdentityPinsSnapshot (NO RootKeystore load or unlock yet!).
    continuity.verify(state)?;
    let pins_res = load_identity_pins_blocking(state.session_store()).await;
    continuity.verify(state)?;
    let initial_pins = pins_res?;
    let since_roster_seq = initial_pins
        .get_pin(dpop_api.base_url(), &caller_uid)
        .map_err(|err| sanitize_local_store_error(err, "identity pin store"))?
        .and_then(|pin| (pin.last_verified_roster_seq > 0).then_some(pin.last_verified_roster_seq));

    // Step 2: Paginate `GET /v1/devices` via `list_devices_page_since`.
    let mut aggregated_devices: Vec<DeviceKeyDto> = Vec::new();
    let mut seen_device_ids = BTreeSet::new();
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
                root_pw_handle.purge_now();
                return Err(DesktopError::SecurityPolicyViolation(
                    "device directory response contained an entry belonging to a different account"
                        .to_owned(),
                ));
            }
            if seen_device_ids.insert(dev.device_id.clone()) {
                aggregated_devices.push(dev);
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

    // Locate target device and verify it is `pending_approval`.
    let target_dev = aggregated_devices
        .iter()
        .find(|d| d.device_id == target_device_id.as_str())
        .ok_or_else(|| {
            root_pw_handle.purge_now();
            DesktopError::InvalidInput(format!("device `{target_device_id}` not found on server"))
        })?;
    if target_dev.status != "pending_approval" {
        root_pw_handle.purge_now();
        return Err(DesktopError::InvalidInput(format!(
            "device `{target_device_id}` has status `{}` (expected `pending_approval`)",
            target_dev.status
        )));
    }

    let device_signing_pk_b64 = target_dev.public_key_ed25519_b64.clone().ok_or_else(|| {
        root_pw_handle.purge_now();
        DesktopError::security_verification(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            format!(
                "pending device `{target_device_id}` is missing required Ed25519 signing public key"
            ),
        )
    })?;

    // Build domain DeviceRosterEntry via veil_cli::DeviceRosterEntryDto::to_entry (zero base64 dep).
    let candidate_entry_dto = DeviceRosterEntryDto {
        device_id: target_dev.device_id.clone(),
        status: "active".to_owned(),
        kem_algorithm: target_dev.algorithm.clone(),
        public_key_x25519_b64: target_dev.public_key_b64.clone(),
        public_key_mlkem768_b64: target_dev.public_key_mlkem768_b64.clone(),
        device_signing_pk_b64,
        enrolled_at: target_dev.enrolled_at.timestamp(),
        revoked_at: None,
    };
    let new_entry = candidate_entry_dto.to_entry().map_err(|err| {
        root_pw_handle.purge_now();
        DesktopError::from(err)
    })?;

    // Step 3: MANDATORY Constant-Time `#124` Pairing SAS / Digest Verification BEFORE
    // loading or unlocking `RootKeystore` (`RSK_u`)!
    let target_dpk = new_entry.device_verifying_key().map_err(|err| {
        root_pw_handle.purge_now();
        DesktopError::security_verification(
            ERR_DEVICE_ROSTER_UNVERIFIED,
            format!("invalid Ed25519 signing key for pending device `{target_device_id}`: {err}"),
        )
    })?;
    let actual_digest = compute_device_pairing_digest(
        caller_uid.as_str(),
        &new_entry.device_id,
        new_entry.kem_algorithm,
        &new_entry.public_key_x25519,
        &new_entry.public_key_mlkem,
        &target_dpk,
    )?;
    let verified_sas = format_device_pairing_sas_from_digest(&actual_digest);

    let sas_matches = if expected_sas_input.len() == 64
        && expected_sas_input.bytes().all(|b| b.is_ascii_hexdigit())
    {
        hex::decode(&expected_sas_input)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
            .is_some_and(|expected_bytes| {
                verify_device_pairing_digest(&expected_bytes, &actual_digest)
            })
    } else {
        verify_device_pairing_sas(&expected_sas_input, &actual_digest)
    };

    if !sas_matches {
        root_pw_handle.purge_now();
        scrub_stack_frame();
        return Err(DesktopError::security_verification(
            ERR_DEVICE_PAIRING_SAS_MISMATCH,
            format!("pairing verification code mismatch for device `{target_device_id}`"),
        ));
    }

    // Step 4 (`spawn_blocking`): Load RootKeystore, verify existing roster chain anchored to
    // local `RPK_u`, ephemerally unlock `RSK_u` via `with_unlocked_signing_key`, sign next
    // `DeviceRosterStatement`, and immediately purge `RSK_u` + `root_passphrase` + stack frame.
    let now = state.now();
    continuity.verify(state)?;
    let sign_task_res = {
        let session_store = state.session_store().clone();
        let server_url = dpop_api.base_url().to_owned();
        let uid_for_task = caller_uid.clone();
        let target_dev_str = target_device_id.as_str().to_owned();
        let entry_for_task = new_entry.clone();
        let pw_for_task = root_pw_handle.clone();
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

            let views: Vec<DirectoryDeviceView<'_>> = aggregated_devices
                .iter()
                .map(DirectoryDeviceView::from)
                .collect();
            verify_directory_devices_against_roster(&uid_for_task, &views, &verified.head)
                .map_err(|err| {
                    pw_for_task.purge_now();
                    DesktopError::from(err)
                })?;

            if verified
                .head
                .entries
                .iter()
                .any(|e| e.device_id == target_dev_str)
            {
                pw_for_task.purge_now();
                return Err(DesktopError::InvalidInput(format!(
                    "device `{target_dev_str}` is already committed in the signed device roster"
                )));
            }

            let mut next_entries = verified.head.entries.clone();
            next_entries.push(entry_for_task);
            next_entries.sort_by(|a, b| a.device_id.as_bytes().cmp(b.device_id.as_bytes()));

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
                        "desktop session locked before signing device roster".to_owned(),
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
    root_pw_handle.purge_now();
    // ALWAYS check continuity after `spawn_blocking.await` (including error paths) before network!
    continuity.verify(state)?;
    let (next_stmt, local_rpk, mut identity_pins) = sign_task_res
        .map_err(|_| DesktopError::Runtime("device roster signing task failed".to_owned()))??;

    // Step 5: Submit `POST /v1/identity/roster` (`append_device_roster`).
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
    let append_resp = match append_res {
        Ok(resp) => {
            continuity.verify_session_and_display(state)?;
            resp
        }
        Err(err) => {
            continuity.verify(state)?;
            return Err(map_dpop_missing_to_vault_locked(err));
        }
    };

    // Step 6 (`spawn_blocking`): Persist updated IdentityPinStore pin for committed `next_stmt`.
    continuity.verify_session_and_display(state)?;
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
    continuity.verify_session_and_display(state)?;
    pin_persist_res
        .map_err(|_| DesktopError::Runtime("identity pin persistence task failed".to_owned()))??;

    // Step 7: Optional `workspace_ids_to_grant` loop (3-Phase Path A Verification Gate,
    // ZERO `.await` while plaintext `WKEK` is live in RAM).
    let mut granted_workspace_ids = Vec::with_capacity(validated_workspace_ids.len());
    if !validated_workspace_ids.is_empty() {
        let approved_entry = next_stmt
            .entries
            .iter()
            .find(|e| e.device_id == target_device_id.as_str())
            .ok_or_else(|| {
                DesktopError::security_verification(
                    ERR_DEVICE_ROSTER_UNVERIFIED,
                    "newly approved device missing from signed device roster".to_owned(),
                )
            })?;
        let approved_pubkey = recipient_pubkey_from_roster_entry(approved_entry)?;
        let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;

        for ws_id in &validated_workspace_ids {
            continuity.verify(state)?;

            // Phase 0 (`spawn_blocking`): Load local v2 workspace state & identity pins.
            let load_res =
                load_workspace_and_identity_pins_blocking(state.session_store(), ws_id).await;
            continuity.verify(state)?;
            let (local_ws, ws_pins) = load_res?;

            // Phase 1a: Ephemeral retrieve manifest envelope.
            let grant_now = state.now();
            continuity.verify(state)?;
            let retrieved_res = {
                let mut session_snapshot = snapshot_session(&session_handle)?;
                let res = ephemeral_retrieve_verified(
                    &dpop_api,
                    state.session_store(),
                    &session_snapshot,
                    state.pinned_capability_key_fingerprint(),
                    ws_id,
                    &manifest_res_id,
                    &caller_device_id,
                    None,
                    grant_now,
                )
                .await;
                session_snapshot.purge();
                res
            };
            continuity.verify(state)?;
            let retrieved = retrieved_res.map_err(map_dpop_missing_to_vault_locked)?;

            // Phase 1b: Optional storage backend resolution for manifest verification.
            continuity.verify(state)?;
            let backend_opt = match state.resolve_mounted_storage_backend(ws_id).await {
                Ok(b) => Some(b),
                Err(DesktopError::Config(_)) => None,
                Err(err) => {
                    continuity.verify(state)?;
                    return Err(err);
                }
            };
            continuity.verify(state)?;

            // Phase 1c: Async §3.2.3 Path A metadata & commitment verification (ZERO WKEK in RAM).
            continuity.verify(state)?;
            let prefetched_res = {
                let mut session_snapshot = snapshot_session(&session_handle)?;
                let res = prefetch_and_verify_workspace_epoch_metadata(
                    &dpop_api,
                    &session_snapshot,
                    ws_id,
                    retrieved,
                    local_ws.as_ref(),
                    ws_pins,
                    backend_opt.as_deref(),
                    EpochVerificationMode::ActiveManifestShare { require_pq: false },
                    grant_now,
                )
                .await;
                session_snapshot.purge();
                res
            };
            continuity.verify(state)?;
            let prefetched = prefetched_res
                .map_err(|err| match err {
                    veil_cli::VerificationGateError::Cli(cli_err) => {
                        map_dpop_missing_to_vault_locked(cli_err)
                    }
                    other => DesktopError::from(other),
                })?
                .with_require_blob_commitments(state.require_blob_commitments());

            // Signed Authority Self-Membership & `RPK_u` Binding Check.
            if prefetched.signed_mode {
                let latest_auth = prefetched.verified_authority_chain.last().ok_or_else(|| {
                    DesktopError::security_verification(
                        ERR_WORKSPACE_AUTHORITY_INVALID,
                        format!("verified authority chain empty for workspace `{ws_id}`"),
                    )
                })?;
                let caller_member = latest_auth
                    .members
                    .iter()
                    .find(|m| m.user_id == caller_uid.as_str())
                    .ok_or_else(|| {
                        DesktopError::security_verification(
                            ERR_WORKSPACE_AUTHORITY_INVALID,
                            format!(
                                "caller `{caller_uid}` is not an active member in signed authority for workspace `{ws_id}`"
                            ),
                        )
                    })?;
                let member_vk = caller_member.verifying_key().map_err(|err| {
                    DesktopError::security_verification(
                        ERR_WORKSPACE_AUTHORITY_INVALID,
                        format!("invalid caller member_root_pk in signed authority: {err}"),
                    )
                })?;
                if !constant_time_eq_digest(member_vk.as_bytes(), local_rpk.as_bytes()) {
                    return Err(DesktopError::security_verification(
                        ERR_IDENTITY_KEY_MISMATCH,
                        format!(
                            "signed authority root public key for `{caller_uid}` conflicts with local root keystore"
                        ),
                    ));
                }
            }

            // Server-independent Strict-PQ Gate.
            let effective_require_pq = prefetched
                .head_commitment
                .as_ref()
                .is_some_and(|c| c.wrap_posture.is_strict_pq_hybrid());
            if effective_require_pq && !approved_pubkey.is_hybrid() {
                return Err(DesktopError::security_verification(
                    ERR_PQ_HYBRID_KEM_REQUIRED,
                    format!(
                        "workspace `{ws_id}` requires post-quantum hybrid device keys; classical device `{target_device_id}` cannot be granted access"
                    ),
                ));
            }

            if resolved_keypair.handle().is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while granting workspace access".to_owned(),
                ));
            }

            // Phase 2 (100% Synchronous, ZERO `.await`, ZERO disk I/O):
            // Unwrap WKEK -> verify HKDF -> wrap for newly approved device -> UNCONDITIONALLY purge WKEK!
            let unlocked = verify_and_unwrap_prefetched_epoch(
                prefetched,
                &caller_device_id,
                resolved_keypair.handle(),
                &op_registry,
                lock_policy,
            )
            .map_err(DesktopError::from)?;

            let wrap_res = unlocked.wkek_buf_handle.with_lock(|wkek| {
                wrap_workspace_key_for_server(
                    wkek,
                    ws_id.as_str(),
                    caller_uid.as_str(),
                    target_device_id.as_str(),
                    unlocked.manifest_cipher,
                    unlocked.wk_version,
                    &approved_pubkey,
                    effective_require_pq,
                )
                .map_err(DesktopError::from)
            });
            let pin_updates = unlocked.pin_updates.clone();
            unlocked.purge_secrets();
            let wrapped_envelope = wrap_res?;

            // Phase 3 (`spawn_blocking`, ZERO plaintext WKEK in RAM): Persist verified pins.
            continuity.verify(state)?;
            let ws_persist_res = persist_verified_epoch_pins_blocking(
                state.session_store(),
                ws_id,
                pin_updates,
                true,
                grant_now,
            )
            .await;
            continuity.verify(state)?;
            ws_persist_res?;

            // Share wrapped WKEK envelope via `POST /v1/workspaces/{ws}/resources/res_workspace_manifest/share`.
            continuity.verify(state)?;
            let share_res = {
                let mut session_snapshot = snapshot_session(&session_handle)?;
                let res = dpop_api
                    .share_resource_envelopes(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        ws_id,
                        &manifest_res_id,
                        &caller_device_id,
                        &[wrapped_envelope],
                    )
                    .await;
                session_snapshot.purge();
                res
            };
            continuity.verify(state)?;

            match share_res {
                Ok(_) => granted_workspace_ids.push(ws_id.as_str().to_owned()),
                Err(CliError::Server {
                    status: 409,
                    ref code,
                    ..
                }) if code == "ENVELOPE_VERSION_CONFLICT" => {
                    granted_workspace_ids.push(ws_id.as_str().to_owned());
                }
                Err(err) => return Err(map_dpop_missing_to_vault_locked(err)),
            }
        }
    }

    // Final cleanup & continuity verification.
    resolved_keypair.release_if_ephemeral();
    session_handle.purge_now();
    let _ = op_registry.on_file_close();
    scrub_stack_frame();
    continuity.verify_session_and_display(state)?;

    let response = ApprovePairedDeviceResponseDto {
        device_id: target_device_id.as_str().to_owned(),
        status: "active".to_owned(),
        root_generation: append_resp.roster_statement.root_generation,
        roster_seq: append_resp.roster_statement.roster_seq,
        roster_hash_hex: append_resp.roster_statement.statement_hash_hex,
        activated_device_ids: append_resp.activated_device_ids,
        pairing_sas: verified_sas,
        granted_workspace_ids,
    };

    tracing::info!(
        device_id = %response.device_id,
        root_generation = response.root_generation,
        roster_seq = response.roster_seq,
        granted_workspace_count = response.granted_workspace_ids.len(),
        "approved paired device into signed device roster from desktop client"
    );

    Ok(response)
}

/// Tauri v2 IPC wrapper for `approve_paired_device`.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn approve_paired_device(
    state: State<'_, Arc<DesktopAppState>>,
    request: ApprovePairedDeviceRequest,
) -> Result<ApprovePairedDeviceResponseDto, DesktopError> {
    approve_paired_device_inner(state.inner(), request).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn approve_paired_device_request_enforces_deny_unknown_fields_aliases_and_redacted_debug() {
        // Canonical field name (`expected_sas_digest`)
        let session_id = Uuid::new_v4();
        let raw_json = serde_json::json!({
            "device_id": "dev_new_02",
            "expected_sas_digest": "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789",
            "root_passphrase": "super-secret-root-passphrase",
            "workspace_ids_to_grant": ["ws_11111111-1111-4111-8111-111111111111"],
            "caller_device_id": "dev_caller_01",
            "expected_session_id": session_id.to_string(),
        });
        let req: ApprovePairedDeviceRequest =
            serde_json::from_value(raw_json).expect("deserialize canonical request");
        let dbg = format!("{req:?}");
        assert!(dbg.contains("ApprovePairedDeviceRequest"));
        assert!(dbg.contains("dev_new_02"));
        assert!(dbg.contains("workspace_grant_count: 1"));
        assert!(dbg.contains("has_caller_device_id: true"));
        assert!(dbg.contains("has_expected_session_id: true"));
        assert!(!dbg.contains("super-secret-root-passphrase"));
        assert!(!dbg.contains("ABCD-EFGH"));
        assert!(!dbg.contains("dev_caller_01"));
        assert!(!dbg.contains(&session_id.to_string()));

        // Aliases (`expected_sas` and `sas_code`)
        let alias1: ApprovePairedDeviceRequest = serde_json::from_str(
            r#"{"device_id":"dev_2","expected_sas":"ABCD-EFGH","root_passphrase":"pw"}"#,
        )
        .expect("deserialize expected_sas alias");
        assert_eq!(alias1.device_id, "dev_2");
        let alias2: ApprovePairedDeviceRequest = serde_json::from_str(
            r#"{"device_id":"dev_3","sas_code":"ABCD-EFGH","root_passphrase":"pw"}"#,
        )
        .expect("deserialize sas_code alias");
        assert_eq!(alias2.device_id, "dev_3");

        // Unknown fields fail closed
        let unknown = serde_json::from_str::<ApprovePairedDeviceRequest>(
            r#"{"device_id":"dev_2","expected_sas_digest":"ABCD","root_passphrase":"pw","rogue":true}"#,
        );
        assert!(unknown.is_err());
    }

    #[test]
    fn approve_paired_device_response_dto_contains_exact_non_secret_fields() {
        let resp = ApprovePairedDeviceResponseDto {
            device_id: "dev_new_02".to_owned(),
            status: "active".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            roster_hash_hex: "ab".repeat(32),
            activated_device_ids: vec!["dev_new_02".to_owned()],
            pairing_sas: "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ-2345-6789".to_owned(),
            granted_workspace_ids: vec!["ws_11111111-1111-4111-8111-111111111111".to_owned()],
        };
        let val = serde_json::to_value(&resp).expect("serialize response");
        assert_eq!(val["device_id"], "dev_new_02");
        assert_eq!(val["status"], "active");
        assert_eq!(val["root_generation"], 1);
        assert_eq!(val["roster_seq"], 2);
        assert_eq!(val["activated_device_ids"][0], "dev_new_02");
        assert_eq!(
            val["granted_workspace_ids"][0],
            "ws_11111111-1111-4111-8111-111111111111"
        );
        let json_str = serde_json::to_string(&resp).expect("to_string");
        assert!(!json_str.contains("public_key"));
        assert!(!json_str.contains("private_key"));
    }
}
