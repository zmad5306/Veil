//! Workspace creation, Nextcloud blind-storage mount, `O(1)` team onboarding
//! (`add-member`, `add-device`), WKEK rotation / member revocation (`rotate-wkek`),
//! and eager team-pool document rotation (`rotate-all`).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use serde::Serialize;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, DEFAULT_CHUNK_SIZE, Ed25519VerifyingKey, EncryptedWorkspaceManifest,
    MemoryLockPolicy, OpaqueBlobName, PayloadKey, PurgeRegistry, RosterKemAlgorithm, SealedBlob,
    UnsignedWkekEpochCommitment, UnsignedWorkspaceAuthorityStatement, WkekRecipientDevice,
    WkekWrapPosture, WorkspaceAuthorityMember, WorkspaceAuthorityRole, WorkspaceManifest,
    WrappedWorkspaceKeyLink, compute_recipient_devices_hash, compute_wkek_key_commitment,
    constant_time_eq_digest, generate_symmetric_key, hash_wkek_epoch_commitment,
    hash_workspace_authority_statement, scrub_stack_frame, seal_blob_stream,
    sign_workspace_authority_statement, validate_recipient_devices_for_posture,
};
use veil_storage::{BlobAddress, BlobId, BlobStream, StorageBackend, WriteCondition};

use crate::CliStorageConfig;
use crate::capability::CapabilityAccessMode;
use crate::client::{
    BlobFreshnessCommitmentInputDto, WKEK_EPOCH_STATUS_ACTIVE, WKEK_EPOCH_STATUS_STALE,
    WkekEpochCommitmentInputDto, WorkspaceAuthorityStatementInputDto, WrappedEnvelopeInputDto,
};
use crate::commands::documents::{
    UnlockedManifestContext, compute_next_doc_commitment_transition,
    ensure_workspace_members_pq_only, maybe_build_doc_blob_commitment,
    update_workspace_manifest_with_retry,
};
use crate::commands::{
    CommandContext, MAX_DOCUMENT_BLOB_BYTES, MAX_MANIFEST_BLOB_BYTES, ensure_step_up,
    ephemeral_retrieve_best_available, ephemeral_retrieve_verified,
    is_safe_copy_paste_workspace_id, load_device_keystore, open_mounted_storage,
    read_blob_bounded_read_only, read_root_passphrase, resolve_device_id, sanitize_terminal_text,
    sync_pending_workspace_manifest_envelope, unlock_device_keypair, unlock_device_keypair_if_v3,
};
use crate::commitment::{
    CallerCommitmentSignerCoords, build_signed_blob_commitment, persist_resource_commitment_pin,
    sha256_bytes, verify_create_resource_envelopes_response, verify_fetched_blob_commitment,
    verify_key_rotate_response,
};
use crate::envelope_codec::{
    RecipientDevicePublicKey, WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID,
    manifest_resource_attr_key, unwrap_document_dek_dual_mode,
    wrap_dek_with_workspace_key_for_server, wrap_workspace_key_for_server,
};
use crate::error::{CliError, ERR_IDENTITY_KEY_MISMATCH, ERR_WORKSPACE_AUTHORITY_INVALID};
use crate::identity_pins::{DirectoryDeviceView, IdentityPinStore};
use crate::root_keystore::EncryptedAccountRootKeystore;
use crate::verification_gate::{
    EpochVerificationMode, VerifiedRecipientDevice, VerifiedWorkspaceAuthorityChain,
    fetch_and_verify_workspace_authority, persist_verified_epoch_pins,
    prefetch_and_verify_workspace_epoch_metadata, reconcile_verified_authority_with_prefetched,
    update_authority_pin_fields, update_wkek_pin_fields, verify_and_unlock_workspace_epoch,
    verify_and_unwrap_prefetched_epoch, verify_recipient_devices_against_roster,
};
use crate::workspace_state::{
    LocalWorkspaceState, LocalWorkspaceStateV2, WORKSPACE_STATE_VERSION, WorkspaceSecurityPinV2,
    WorkspaceStateStore,
};
use crate::{
    WorkspaceAddDeviceArgs, WorkspaceAddMemberArgs, WorkspaceCreateArgs, WorkspaceMountArgs,
    WorkspaceRotateAllArgs, WorkspaceRotateWkekArgs, WorkspaceStatusArgs,
};

/// Non-secret summary emitted by `veil workspace create`.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceCreateOutput {
    /// Generated or validated opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    pub workspace_id: String,
    /// Canonical opaque resource identifier for the workspace manifest envelope.
    pub manifest_resource_id: String,
    /// Opaque blob identifier storing the encrypted workspace manifest in blind storage.
    pub manifest_blob_id: String,
    /// Payload AEAD cipher suite used to seal the workspace manifest.
    pub cipher_suite: String,
    /// Local Nextcloud workspace folder path mounted for this workspace.
    pub workspace_dir: String,
    /// Initial workspace key version (`1`).
    pub key_version: u32,
    /// Number of active device envelopes wrapped for the workspace key (WKEK).
    pub wrapped_devices: usize,
    /// Whether the wrapped WKEK envelope was immediately published to `veil-server`.
    pub server_synced: bool,
}

/// Non-secret summary emitted by `veil workspace mount`.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceMountOutput {
    /// Mounted opaque workspace identifier.
    pub workspace_id: String,
    /// Canonical opaque resource identifier for the workspace manifest envelope.
    pub manifest_resource_id: String,
    /// Local Nextcloud workspace folder path mounted for this workspace.
    pub workspace_dir: String,
    /// Whether any pending wrapped WKEK envelope was synced to `veil-server`.
    pub pending_envelope_synced: bool,
}

/// Executes `veil workspace create --name <DISPLAY_NAME>`.
///
/// Generates (or validates) an opaque [`veil_crypto::WorkspaceId`], generates a fresh
/// 256-bit WKEK inside swap-pinned [`veil_crypto::SecretBuffer`] memory, wraps WKEK for
/// the user's active enrolled device key(s) (automatically using Hybrid `X25519 + ML-KEM-768`
/// for PQ-hybrid devices), initializes and seals the encrypted [`WorkspaceManifest`] into
/// `NextcloudSyncBackend`, publishes the wrapped WKEK envelope to `veil-server` when
/// authorized, and purges all plaintext/key buffers before exit.
pub async fn create(
    ctx: &mut CommandContext<'_>,
    args: &WorkspaceCreateArgs,
) -> Result<WorkspaceCreateOutput, CliError> {
    if args.name.trim().is_empty() || args.name.contains('\0') {
        return Err(CliError::InvalidInput(
            "workspace --name must be non-empty and must not contain NUL bytes".to_owned(),
        ));
    }

    let crypto_ws_id = match args.workspace_id.as_deref() {
        Some(raw) => veil_crypto::WorkspaceId::parse(raw)?,
        None => veil_crypto::WorkspaceId::random(),
    };
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let cipher_suite: CipherSuite = args.cipher.into();

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = create_inner(
        ctx,
        &mut session,
        args,
        &crypto_ws_id,
        &core_ws_id,
        cipher_suite,
    )
    .await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn create_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &WorkspaceCreateArgs,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
    cipher_suite: CipherSuite,
) -> Result<WorkspaceCreateOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keystore = load_device_keystore(ctx, session, &device_id)?;
    let _local_pubkey = RecipientDevicePublicKey::from_keystore(&keystore)?;
    let caller_uid = UserId::new(&session.user_id)?;

    ensure_step_up(ctx, session, args.totp_stdin).await?;
    let dpop_handle = unlock_device_keypair_if_v3(ctx, session, &device_id, args.passphrase_stdin)?;

    // Collect & verify all active enrolled devices for the authenticated user (verifying signed
    // device roster when account root identity exists, plus local AEAD keystore pinning).
    let device_list = ctx.api.list_all_devices(&session.access_token).await?;
    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let mut identity_pins = pin_store.load_snapshot()?;
    let now = ctx.now();
    let own_views: Vec<DirectoryDeviceView<'_>> = device_list
        .devices
        .iter()
        .map(DirectoryDeviceView::from)
        .collect();
    let (verified_own_devices, verified_caller_roster) = verify_recipient_devices_against_roster(
        ctx.api.base_url(),
        &caller_uid,
        &own_views,
        device_list.root_identity.as_ref(),
        device_list.roster_statement.as_ref(),
        &device_list.roster_statements,
        None,
        &mut identity_pins,
        Some((&ctx.store, &device_id)),
        args.require_pq,
        now,
    )?;
    if identity_pins.is_dirty() {
        pin_store.save_snapshot(&identity_pins)?;
    }

    // Check whether signed authority & WKEK commitment mode is active for this creator.
    let root_ks_path = ctx.store.root_keystore_path(&caller_uid);
    let local_root_ks = EncryptedAccountRootKeystore::load_optional(&root_ks_path)?;
    let signed_authority_ctx = match (local_root_ks, verified_caller_roster) {
        (Some(root_ks), Some(caller_roster_head)) => {
            let rpk = root_ks.root_verifying_key()?;
            let mut root_passphrase = read_root_passphrase(ctx, args.root_passphrase_stdin)?;
            let unsigned_auth = UnsignedWorkspaceAuthorityStatement {
                workspace_id: core_ws_id.as_str().to_owned(),
                authority_seq: 1,
                genesis_wk_version: 1,
                prev_hash: [0u8; 32],
                signer_user_id: caller_uid.as_str().to_owned(),
                issued_at: now.timestamp(),
                members: vec![WorkspaceAuthorityMember {
                    user_id: caller_uid.as_str().to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: rpk.as_bytes().to_vec(),
                }],
            };
            // Synchronous zero-.await RSK_u signing: purged + stack scrubbed BEFORE `.await`!
            let auth_sign_res = root_ks.with_unlocked_signing_key(
                &root_passphrase,
                MemoryLockPolicy::BestEffort,
                &ctx.registry,
                |rsk| Ok(sign_workspace_authority_statement(unsigned_auth, rsk)?),
            );
            root_passphrase.purge();
            scrub_stack_frame();
            let genesis_auth_stmt = auth_sign_res?;
            let genesis_auth_hash = hash_workspace_authority_statement(&genesis_auth_stmt)?;
            let auth_input =
                WorkspaceAuthorityStatementInputDto::from_statement(&genesis_auth_stmt);
            let _ = ctx
                .api
                .append_workspace_authority(
                    &session.access_token,
                    session.step_up_token.as_ref(),
                    core_ws_id,
                    &auth_input,
                )
                .await?;
            Some((
                genesis_auth_stmt,
                genesis_auth_hash,
                caller_roster_head.root_generation,
                caller_roster_head.roster_seq,
            ))
        }
        (None, Some(_)) => {
            return Err(CliError::Config(format!(
                "account `{caller_uid}` has a signed device roster on the server, but local root keystore `{}` is missing; run `veil identity recover` before creating a workspace",
                root_ks_path.display()
            )));
        }
        (_, None) => None,
    };

    // Mount ONLY this workspace in blind storage BEFORE generating/unsealing plaintext WKEK so
    // ZERO `.await` points occur while plaintext WKEK is live in RAM.
    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let backend = mounted.as_dyn();
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let workspace_dir = mounted.workspace_location(&storage_ws_id)?;

    // Synchronous ZERO-.await crypto critical section: generate WKEK -> wrap envelopes ->
    // seal manifest -> compute & sign WkekEpochCommitment[1] -> purge ALL secrets before `.await`!
    let (wrapped_envelopes, manifest_wire, signed_commitment_and_hash) = {
        let wkek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
        let wkek_for_manifest = PayloadKey::from_secret_buffer(wkek_buf.try_clone()?)?;
        let wkek_handle = ctx.registry.register_secret(wkek_buf);
        let manifest_key_handle = ctx.registry.register_secret(wkek_for_manifest);

        let mut wrapped_envelopes = Vec::with_capacity(verified_own_devices.len());
        for dev in &verified_own_devices {
            let wrapped = wkek_handle.with_lock(|wkek| {
                wrap_workspace_key_for_server(
                    wkek,
                    core_ws_id.as_str(),
                    &session.user_id,
                    &dev.device_id,
                    cipher_suite,
                    1,
                    &dev.pubkey,
                    args.require_pq,
                )
            });
            match wrapped {
                Ok(env) => wrapped_envelopes.push(env),
                Err(err) => {
                    manifest_key_handle.purge_now();
                    wkek_handle.purge_now();
                    scrub_stack_frame();
                    return Err(err);
                }
            }
        }

        let manifest = WorkspaceManifest::new(crypto_ws_id.clone(), &args.name, 1, now, now)?;
        let manifest_handle = ctx.registry.register_secret(manifest);
        let manifest_wire_res = manifest_handle.with_lock(|m| {
            manifest_key_handle.with_lock(|key| {
                let encrypted = EncryptedWorkspaceManifest::seal(
                    crypto_ws_id,
                    m,
                    cipher_suite,
                    key,
                    WORKSPACE_MANIFEST_AAD_CONTEXT,
                )?;
                encrypted.to_bytes()
            })
        });
        manifest_handle.purge_now();
        manifest_key_handle.purge_now();
        let manifest_wire = match manifest_wire_res {
            Ok(w) => w,
            Err(err) => {
                wkek_handle.purge_now();
                scrub_stack_frame();
                return Err(err.into());
            }
        };

        let commitment_res: Result<Option<(veil_crypto::WkekEpochCommitment, [u8; 32])>, CliError> =
            if let Some((_, auth_hash, signer_root_gen, signer_roster_seq)) =
                signed_authority_ctx.as_ref()
            {
                let wrap_posture = if args.require_pq {
                    WkekWrapPosture::StrictPqHybrid
                } else {
                    WkekWrapPosture::MixedClassical
                };
                let recipient_devices = build_sorted_wkek_recipient_devices(&verified_own_devices)?;
                validate_recipient_devices_for_posture(wrap_posture, &recipient_devices)?;
                let recipient_devices_hash = compute_recipient_devices_hash(&recipient_devices)?;
                let wkek_key_commitment = wkek_handle.with_lock(|wkek| {
                    compute_wkek_key_commitment(
                        wkek,
                        core_ws_id.as_str(),
                        1,
                        &[0u8; 32],
                        1,
                        auth_hash,
                        wrap_posture,
                        cipher_suite,
                        &recipient_devices_hash,
                    )
                })?;
                let unsigned_comm = UnsignedWkekEpochCommitment {
                    workspace_id: core_ws_id.as_str().to_owned(),
                    wk_version: 1,
                    prev_commitment_hash: [0u8; 32],
                    authority_seq: 1,
                    authority_statement_hash: *auth_hash,
                    wrap_posture,
                    payload_cipher_suite: cipher_suite,
                    recipient_devices_hash,
                    wkek_key_commitment,
                    issued_at: now.timestamp(),
                    signer_user_id: caller_uid.as_str().to_owned(),
                    signer_root_generation: *signer_root_gen,
                    signer_roster_seq: *signer_roster_seq,
                    signer_device_id: Some(device_id.as_str().to_owned()),
                };
                let dpop = dpop_handle.as_ref().ok_or_else(|| {
                    CliError::Config(
                        "v3 device signing keypair required to sign genesis WkekEpochCommitment"
                            .to_owned(),
                    )
                })?;
                let signed_comm =
                    dpop.with_lock(|kp| kp.sign_wkek_epoch_commitment(unsigned_comm))?;
                let comm_hash = hash_wkek_epoch_commitment(&signed_comm)?;
                Ok(Some((signed_comm, comm_hash)))
            } else {
                Ok(None)
            };

        // Immediately scrub WKEK from RAM BEFORE any `.await`!
        wkek_handle.purge_now();
        scrub_stack_frame();
        (wrapped_envelopes, manifest_wire, commitment_res?)
    };

    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let manifest_blob_name = OpaqueBlobName::random();
    let manifest_blob_id = BlobId::new(manifest_blob_name.as_str())?;
    let manifest_addr = BlobAddress::new(storage_ws_id.clone(), manifest_blob_id.clone());
    let manifest_sha256 = sha256_bytes(&manifest_wire);
    let manifest_sha256_hex = hex::encode(manifest_sha256);

    let signed_blob_commitment = if let (Some((auth_stmt, _, root_gen, roster_seq)), Some(dpop)) =
        (&signed_authority_ctx, &dpop_handle)
    {
        let signed = build_signed_blob_commitment(
            dpop,
            core_ws_id,
            &manifest_res_id,
            1,
            1,
            manifest_blob_name.as_str(),
            manifest_sha256,
            [0u8; 32],
            &session.user_id,
            &device_id,
            CallerCommitmentSignerCoords {
                authority_seq: auth_stmt.authority_seq,
                signer_root_generation: *root_gen,
                signer_roster_seq: *roster_seq,
            },
        )?;
        Some(signed)
    } else {
        None
    };

    backend
        .put_blob_atomic(
            &manifest_addr,
            BlobStream::from_bytes(manifest_wire),
            WriteCondition::IfNotExists,
        )
        .await?;

    // In legacy unsigned mode, if the caller is a server admin, assign themselves Owner.
    if signed_authority_ctx.is_none() && session.role == "admin" {
        let assign_res = ctx
            .api
            .assign_workspace_role(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                &caller_uid,
                "owner",
            )
            .await;
        if let Err(err) = assign_res
            && err.http_status() != Some(409)
        {
            let _ = backend.delete_blob(&manifest_addr, None).await;
            return Err(err);
        }
    }

    let commitment_input_opt = signed_commitment_and_hash
        .as_ref()
        .map(|(c, _)| WkekEpochCommitmentInputDto::from_commitment(c));
    let blob_commitment_input_opt = signed_blob_commitment
        .as_ref()
        .map(|c| BlobFreshnessCommitmentInputDto::from_signed(c, None));

    let publish_res = ctx
        .api
        .create_resource_envelopes_with_blob_commitment(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            &manifest_res_id,
            manifest_blob_name.as_str(),
            1,
            &[],
            &device_id,
            &wrapped_envelopes,
            commitment_input_opt.as_ref(),
            blob_commitment_input_opt.as_ref(),
        )
        .await;

    let wrapped_devices = wrapped_envelopes.len();
    let (server_synced, pending_envelopes) = match publish_res {
        Ok(created) => {
            verify_create_resource_envelopes_response(
                core_ws_id,
                &manifest_res_id,
                &created,
                manifest_blob_name.as_str(),
                1,
                1,
                &manifest_sha256,
                signed_blob_commitment.as_ref(),
            )?;
            (true, Vec::new())
        }
        Err(CliError::Server {
            status: 403,
            ref code,
            ..
        }) if code == "NO_ROLE_ASSIGNMENT" => (false, wrapped_envelopes),
        Err(err) => {
            if err.is_definitive_server_rejection() {
                let _ = backend.delete_blob(&manifest_addr, None).await;
            } else {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    opaque_blob_id = %manifest_blob_name,
                    "retaining staged manifest blob because server create outcome was ambiguous"
                );
            }
            return Err(err);
        }
    };

    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let mut security_pin = WorkspaceSecurityPinV2::default();
    if let Some((ref auth_stmt, ref auth_hash, _, _)) = signed_authority_ctx {
        security_pin.authority_genesis_hash_hex = Some(hex::encode(auth_hash));
        security_pin.genesis_wk_version = Some(auth_stmt.genesis_wk_version);
        security_pin.last_authority_seq = Some(auth_stmt.authority_seq);
        security_pin.last_authority_statement_hash_hex = Some(hex::encode(auth_hash));
    }
    if server_synced && let Some((ref comm, ref comm_hash)) = signed_commitment_and_hash {
        update_wkek_pin_fields(&mut security_pin, comm, comm_hash);
    }
    if server_synced {
        let comm_auth_seq = signed_blob_commitment.as_ref().map(|c| c.authority_seq);
        security_pin.record_opened_manifest_pin(1, &manifest_sha256_hex, comm_auth_seq, Some(1))?;
    }
    let local_state_v2 = LocalWorkspaceStateV2 {
        version: WORKSPACE_STATE_VERSION,
        workspace_id: core_ws_id.as_str().to_owned(),
        manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
        manifest_blob_id: Some(manifest_blob_name.as_str().to_owned()),
        mounted_at: now,
        pending_wkek_envelopes: pending_envelopes,
        security_pin,
    };
    ws_store.save_v2(core_ws_id, &local_state_v2)?;

    let output = WorkspaceCreateOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
        manifest_blob_id: manifest_blob_name.as_str().to_owned(),
        cipher_suite: cipher_suite.as_str().to_owned(),
        workspace_dir,
        key_version: 1,
        wrapped_devices,
        server_synced,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        manifest_blob_id = %output.manifest_blob_id,
        server_synced = output.server_synced,
        "initialized opaque workspace and encrypted workspace manifest"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Created opaque workspace:")?;
        writeln!(
            ctx.stdout,
            "  workspace_id:         {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  manifest_resource_id: {}",
            sanitize_terminal_text(&output.manifest_resource_id)
        )?;
        writeln!(
            ctx.stdout,
            "  manifest_blob_id:     {}",
            sanitize_terminal_text(&output.manifest_blob_id)
        )?;
        writeln!(
            ctx.stdout,
            "  cipher_suite:         {}",
            sanitize_terminal_text(&output.cipher_suite)
        )?;
        writeln!(
            ctx.stdout,
            "  workspace_dir:        {}",
            sanitize_terminal_text(&output.workspace_dir)
        )?;
        writeln!(
            ctx.stdout,
            "  wrapped_devices:      {}",
            output.wrapped_devices
        )?;
        writeln!(
            ctx.stdout,
            "  server_synced:        {}",
            output.server_synced
        )?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

/// Executes `veil workspace mount --workspace-id <WS_ID>`.
///
/// Mounts ONLY the specified authorized workspace folder in [`veil_storage::NextcloudSyncBackend`],
/// publishes any pending locally-wrapped WKEK envelope if authorized, and persists the
/// opaque local mount record.
pub async fn mount(
    ctx: &mut CommandContext<'_>,
    args: &WorkspaceMountArgs,
) -> Result<WorkspaceMountOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = mount_inner(ctx, &mut session, args, &core_ws_id).await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

async fn mount_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &WorkspaceMountArgs,
    core_ws_id: &WorkspaceId,
) -> Result<WorkspaceMountOutput, CliError> {
    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let workspace_dir = mounted.workspace_location(&storage_ws_id)?;

    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let existing = ws_store.load_optional(core_ws_id)?;
    let mut pending_synced = false;

    if existing
        .as_ref()
        .is_some_and(|st| !st.pending_wkek_envelopes.is_empty())
    {
        let device_id: DeviceId = resolve_device_id(session, args.device_id.as_deref())?;
        ensure_step_up(ctx, session, args.totp_stdin).await?;
        let _dpop_handle =
            unlock_device_keypair_if_v3(ctx, session, &device_id, args.passphrase_stdin)?;
        pending_synced =
            sync_pending_workspace_manifest_envelope(ctx, session, core_ws_id, &device_id).await?;
    }

    let updated = match ws_store.load_optional(core_ws_id)? {
        Some(mut st) => {
            st.mounted_at = ctx.now();
            st
        }
        None => LocalWorkspaceState {
            version: WORKSPACE_STATE_VERSION,
            workspace_id: core_ws_id.as_str().to_owned(),
            manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            manifest_blob_id: None,
            mounted_at: ctx.now(),
            pending_wkek_envelopes: Vec::new(),
        },
    };
    ws_store.save(core_ws_id, &updated)?;

    let output = WorkspaceMountOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
        workspace_dir,
        pending_envelope_synced: pending_synced,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        pending_envelope_synced = output.pending_envelope_synced,
        "mounted opaque workspace in Nextcloud sync backend"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Mounted workspace:")?;
        writeln!(
            ctx.stdout,
            "  workspace_id:         {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  workspace_dir:        {}",
            sanitize_terminal_text(&output.workspace_dir)
        )?;
        writeln!(
            ctx.stdout,
            "  manifest_resource_id: {}",
            sanitize_terminal_text(&output.manifest_resource_id)
        )?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

/// Non-secret summary emitted by `veil workspace add-member`.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceAddMemberOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Onboarded member user identifier.
    pub user_id: String,
    /// Optional workspace role assigned during onboarding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assigned_role: Option<String>,
    /// Active workspace key (`WKEK`) version wrapped for the new member.
    pub wk_version: u32,
    /// Target active device IDs that were wrapped (`O(1)` per device).
    pub wrapped_device_ids: Vec<String>,
    /// Count of newly stored `WKEK` envelopes on `veil-server`.
    pub shared_envelopes: u64,
}

/// Non-secret summary emitted by `veil workspace add-device`.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceAddDeviceOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Owning user identifier whose active device(s) were wrapped.
    pub user_id: String,
    /// Active workspace key (`WKEK`) version wrapped.
    pub wk_version: u32,
    /// Active device IDs that received a newly persisted `WKEK` envelope.
    pub wrapped_device_ids: Vec<String>,
    /// Active device IDs that already held an active `WKEK` envelope at `wk_version`.
    pub already_wrapped_device_ids: Vec<String>,
    /// Count of newly stored `WKEK` envelopes on `veil-server`.
    pub shared_envelopes: u64,
}

/// Non-secret workspace key-epoch posture summary emitted by `veil workspace status`.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceStatusOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Canonical opaque resource identifier for the workspace manifest (`res_workspace_manifest`).
    pub manifest_resource_id: String,
    /// Current opaque encrypted manifest blob identifier reported by `veil-server`.
    pub manifest_blob_id: String,
    /// Current active workspace key (`WKEK`) version (`current_key_version`).
    pub wk_version: u32,
    /// Server-reported WKEK epoch status (`"active"` or `"stale"`).
    pub wkek_epoch_status: String,
    /// Earliest revocation reason that marked the workspace WKEK epoch stale, if stale.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wkek_stale_reason: Option<String>,
    /// UTC timestamp when the workspace WKEK epoch first became stale, if stale.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wkek_stale_since: Option<DateTime<Utc>>,
    /// Whether every active WKEK envelope at `wk_version` uses Post-Quantum Hybrid wrapping.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all_active_envelopes_pq_hybrid: Option<bool>,
    /// Verified capability access mode granted by `veil-server` (`editable` or `view_only`).
    pub access_mode: CapabilityAccessMode,
    /// Decrypted monotonic `WorkspaceManifest.revision` when blind storage is configured
    /// and the manifest blob is available; omitted otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_revision: Option<u64>,
    /// Verified latest `WorkspaceAuthorityStatement.authority_seq` (present on signed workspaces).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_seq: Option<u64>,
    /// 64-char lowercase hex hash of verified `WorkspaceAuthorityStatement[authority_seq]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_statement_hash_hex: Option<String>,
    /// Verified immutable `genesis_wk_version` (present on signed workspaces).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub genesis_wk_version: Option<u32>,
    /// `true` when `WkekEpochCommitment[wk_version]` passed full signature & HKDF verification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wkek_commitment_verified: Option<bool>,
    /// 64-char lowercase hex hash of verified `WkekEpochCommitment[wk_version]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wkek_commitment_hash_hex: Option<String>,
    /// Verified `WkekEpochCommitment.wrap_posture` (`"mixed_classical"` or `"strict_pq_hybrid"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wkek_wrap_posture: Option<String>,
}

/// Executes `veil workspace status --workspace-id <WS_ID>`.
///
/// Inspects the workspace's active/stale WKEK epoch posture via read-only manifest envelope
/// retrieval (supporting Owners, Admins, Editors, and Viewers even while stale). When blind
/// storage is configured, also fetches and opens ONLY the encrypted workspace manifest blob to
/// report its monotonic `revision`, deterministically purging all key and manifest handles on
/// every exit path.
pub async fn status(
    ctx: &mut CommandContext<'_>,
    args: &WorkspaceStatusArgs,
) -> Result<WorkspaceStatusOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = status_inner(ctx, &mut session, args, &crypto_ws_id, &core_ws_id).await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn status_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &WorkspaceStatusArgs,
    _crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
) -> Result<WorkspaceStatusOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let storage_configured = !matches!(ctx.storage, CliStorageConfig::Unconfigured);

    let keypair_handle = if storage_configured {
        Some(unlock_device_keypair(
            ctx,
            session,
            &device_id,
            args.passphrase_stdin,
        )?)
    } else {
        unlock_device_keypair_if_v3(ctx, session, &device_id, args.passphrase_stdin)?
    };

    if let Err(err) = ensure_step_up(ctx, session, args.totp_stdin).await {
        if let Some(handle) = keypair_handle {
            handle.purge_now();
        }
        return Err(err);
    }

    let manifest_res_id = match ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID) {
        Ok(id) => id,
        Err(err) => {
            if let Some(handle) = keypair_handle {
                handle.purge_now();
            }
            return Err(err.into());
        }
    };

    let retrieved = match ephemeral_retrieve_best_available(
        ctx,
        session,
        core_ws_id,
        &manifest_res_id,
        &device_id,
    )
    .await
    {
        Ok(resp) => resp,
        Err(err) => {
            if let Some(handle) = keypair_handle {
                handle.purge_now();
            }
            return Err(err);
        }
    };

    let caller_can_rotate = retrieved.caller_can_rotate_wkek();
    let manifest_resource_id_str = retrieved.resource_id.clone();
    let manifest_blob_id_str = retrieved.current_blob_id.clone();
    let wk_version = retrieved.current_key_version;
    let wkek_epoch_status = retrieved
        .wkek_epoch_status
        .clone()
        .unwrap_or_else(|| WKEK_EPOCH_STATUS_ACTIVE.to_owned());
    let wkek_stale_reason = retrieved.wkek_stale_reason.clone();
    let wkek_stale_since = retrieved.wkek_stale_since;
    let all_active_envelopes_pq_hybrid = retrieved.all_active_envelopes_pq_hybrid;
    let access_mode = retrieved.capability_claim.claims.access_mode;

    // Run ADR-005 §3.2.3 Path B ReadOnlyUnwrap verification gate (strictly read-only storage
    // read via `read_blob_bounded_read_only` so 0o500 local roots & zero-MKCOL WebDAV stay intact!).
    let now = ctx.now();
    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let local_ws = ws_store.load_optional_v2(core_ws_id)?;
    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let identity_pins = pin_store.load_snapshot()?;

    let mut prefetched = match prefetch_and_verify_workspace_epoch_metadata(
        &ctx.api,
        session,
        core_ws_id,
        retrieved,
        local_ws.as_ref(),
        identity_pins,
        None,
        EpochVerificationMode::ReadOnlyUnwrap,
        now,
    )
    .await
    {
        Ok(p) => p.with_require_blob_commitments(ctx.require_blob_commitments),
        Err(err) => {
            if let Some(handle) = keypair_handle {
                handle.purge_now();
            }
            return Err(err.into_cli_error());
        }
    };

    if storage_configured {
        let blob_id = match BlobId::new(&manifest_blob_id_str) {
            Ok(id) => id,
            Err(err) => {
                if let Some(handle) = keypair_handle {
                    handle.purge_now();
                }
                return Err(err.into());
            }
        };
        match read_blob_bounded_read_only(ctx, core_ws_id, &blob_id, MAX_MANIFEST_BLOB_BYTES).await
        {
            Ok(Some((bytes, actual_blob_id))) => {
                prefetched.manifest_bytes = Some(bytes);
                prefetched.manifest_actual_blob_id = Some(actual_blob_id);
            }
            Ok(None) => {
                prefetched.manifest_bytes = None;
                prefetched.manifest_actual_blob_id = None;
            }
            Err(err) => {
                if let Some(handle) = keypair_handle {
                    handle.purge_now();
                }
                return Err(err);
            }
        }
    }

    let authority_seq = prefetched
        .verified_authority_chain
        .last()
        .map(|s| s.authority_seq);
    let authority_statement_hash_hex = prefetched.verified_authority_hashes.last().map(hex::encode);
    let genesis_wk_version = prefetched.genesis_wk_version;
    let wkek_commitment_hash_hex = prefetched.head_commitment_hash.map(hex::encode);
    let wkek_wrap_posture = prefetched
        .head_commitment
        .as_ref()
        .map(|c| c.wrap_posture.as_str().to_owned());

    let (manifest_revision, wkek_commitment_verified) = if let Some(handle) = keypair_handle {
        let unwrap_res = verify_and_unwrap_prefetched_epoch(
            prefetched,
            &device_id,
            &handle,
            &ctx.registry,
            MemoryLockPolicy::BestEffort,
        );
        handle.purge_now();
        let unlocked = unwrap_res.map_err(CliError::from)?;
        let rev = unlocked
            .manifest_handle
            .as_ref()
            .map(|mh| mh.with_lock(|m| m.revision));
        let comm_ok = unlocked.head_commitment.as_ref().map(|_| true);
        let pin_updates = unlocked.pin_updates.clone();
        unlocked.purge_secrets();
        persist_verified_epoch_pins(&ctx.store, core_ws_id, &pin_updates, true, now)?;
        (rev, comm_ok)
    } else {
        // Legacy v1/v2 device with unconfigured storage: persist verified authority pins if any.
        let comm_ok = prefetched.head_commitment.as_ref().map(|_| false);
        let pin_updates = crate::verification_gate::VerifiedEpochPinUpdates {
            staged_identity_pins: prefetched.staged_identity_pins,
            workspace_pin_update: prefetched.workspace_pin_update,
            manifest_blob_id: manifest_blob_id_str.clone(),
        };
        persist_verified_epoch_pins(&ctx.store, core_ws_id, &pin_updates, false, now)?;
        (None, comm_ok)
    };

    let output = WorkspaceStatusOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        manifest_resource_id: manifest_resource_id_str,
        manifest_blob_id: manifest_blob_id_str,
        wk_version,
        wkek_epoch_status,
        wkek_stale_reason,
        wkek_stale_since,
        all_active_envelopes_pq_hybrid,
        access_mode,
        manifest_revision,
        authority_seq,
        authority_statement_hash_hex,
        genesis_wk_version,
        wkek_commitment_verified,
        wkek_commitment_hash_hex,
        wkek_wrap_posture,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        wk_version = output.wk_version,
        wkek_epoch_status = %output.wkek_epoch_status,
        authority_seq = ?output.authority_seq,
        manifest_revision = ?output.manifest_revision,
        "inspected workspace WKEK epoch status"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        let rendered = format_workspace_status_text(&output, caller_can_rotate);
        write!(ctx.stdout, "{rendered}")?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

fn format_workspace_status_text(output: &WorkspaceStatusOutput, caller_can_rotate: bool) -> String {
    let mut buf = String::new();
    let access_mode_label = match output.access_mode {
        CapabilityAccessMode::Editable => "editable",
        CapabilityAccessMode::ViewOnly => "view_only",
    };

    let _ = writeln!(buf, "Workspace status:");
    let _ = writeln!(
        buf,
        "  workspace_id:       {}",
        sanitize_terminal_text(&output.workspace_id)
    );
    let _ = writeln!(buf, "  wk_version:         {}", output.wk_version);
    let _ = writeln!(
        buf,
        "  wkek_epoch_status:  {}",
        sanitize_terminal_text(&output.wkek_epoch_status)
    );
    if let Some(reason) = output.wkek_stale_reason.as_deref() {
        let _ = writeln!(
            buf,
            "  wkek_stale_reason:  {}",
            sanitize_terminal_text(reason)
        );
    }
    if let Some(since) = output.wkek_stale_since {
        let _ = writeln!(buf, "  wkek_stale_since:   {}", since.to_rfc3339());
    }
    if let Some(all_pq) = output.all_active_envelopes_pq_hybrid {
        let _ = writeln!(buf, "  all_pq_hybrid:      {all_pq}");
    }
    let _ = writeln!(buf, "  access_mode:        {access_mode_label}");
    let _ = writeln!(
        buf,
        "  manifest_blob_id:   {}",
        sanitize_terminal_text(&output.manifest_blob_id)
    );
    if let Some(rev) = output.manifest_revision {
        let _ = writeln!(buf, "  manifest_revision:  {rev}");
    }
    if let Some(seq) = output.authority_seq {
        let _ = writeln!(buf, "  authority_seq:      {seq}");
    }
    if output.wkek_commitment_verified == Some(true) {
        let posture = output.wkek_wrap_posture.as_deref().unwrap_or("verified");
        let _ = writeln!(
            buf,
            "  wkek_commitment:    verified ({})",
            sanitize_terminal_text(posture)
        );
    }
    if output.wkek_epoch_status == WKEK_EPOCH_STATUS_STALE {
        if is_safe_copy_paste_workspace_id(&output.workspace_id) {
            let safe_ws = sanitize_terminal_text(&output.workspace_id);
            if caller_can_rotate {
                let _ = writeln!(
                    buf,
                    "  action_required:    Run `veil workspace rotate-wkek --workspace-id {safe_ws}` to restore team-pool writes and manifest sharing."
                );
            } else {
                let _ = writeln!(
                    buf,
                    "  action_required:    New team-pool writes and manifest shares are paused until an Owner or Admin runs `veil workspace rotate-wkek --workspace-id {safe_ws}` (existing documents remain readable)."
                );
            }
        } else {
            let _ = writeln!(
                buf,
                "  action_required:    Workspace WKEK is stale; rotate WKEK as an Owner or Admin to restore writes."
            );
        }
    }
    buf
}

/// Non-secret summary emitted by `veil workspace rotate-wkek` (alias `remove-member`).
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceRotateWkekOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Superseded `WKEK` version prior to rotation.
    pub previous_wk_version: u32,
    /// New active `WKEK` version after rotation (`previous_wk_version + 1`).
    pub new_wk_version: u32,
    /// Post-rotation WKEK epoch status (`"active"`).
    pub wkek_epoch_status: String,
    /// Superseded encrypted manifest opaque blob identifier.
    pub previous_manifest_blob_id: String,
    /// New encrypted manifest opaque blob identifier containing the updated `key_chain`.
    pub new_manifest_blob_id: String,
    /// Updated manifest revision counter.
    pub manifest_revision: u64,
    /// User IDs revoked prior to `WKEK` rotation.
    pub removed_members: Vec<String>,
    /// Count of remaining active member devices that received `WKEK(new_wk_version)`.
    pub wrapped_devices: usize,
    /// Number of superseded `WKEK` envelopes atomically revoked on `veil-server`.
    pub revoked_previous_envelopes: u64,
    /// Number of newly stored `WKEK` envelopes on `veil-server`.
    pub stored_new_envelopes: u64,
    /// Set to `true` when conditional deletion of the superseded manifest blob observed a
    /// storage version conflict (concurrent in-place manifest edit raced with rotation).
    #[serde(default, skip_serializing_if = "is_false")]
    pub superseded_manifest_conflict: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// Non-secret summary emitted by `veil workspace rotate-all`.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceRotateAllOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Current active `WKEK` version under which rotated DEKs are wrapped.
    pub wk_version: u32,
    /// Count of team-pool documents eagerly rotated to fresh 256-bit DEKs + blobs.
    pub rotated_documents: usize,
    /// Count of team-pool documents already at `wk_version` skipped (unless `--force`).
    pub skipped_already_current: usize,
    /// Count of `--restricted` / per-device documents skipped cleanly without altering ACLs.
    pub skipped_restricted: usize,
    /// Count of documents skipped because policy denied editable access (`403` / `view_only`).
    pub skipped_forbidden: usize,
    /// Latest workspace manifest revision after rotation.
    pub manifest_revision: u64,
}

fn revoked_envelope_readd_error(
    core_ws_id: &WorkspaceId,
    target_user_id: &UserId,
    wk_version: u32,
) -> CliError {
    CliError::InvalidInput(format!(
        "cannot re-wrap WKEK v{wk_version} for `{target_user_id}` because an envelope at this version was previously revoked; run `veil workspace rotate-wkek --workspace-id {core_ws_id}` before re-adding this member or device"
    ))
}

fn is_per_document_forbidden_code(code: &str) -> bool {
    matches!(
        code,
        "EXPLICIT_ABAC_DENY"
            | "ABAC_POLICY_NOT_SATISFIED"
            | "VIEW_ONLY_CONSTRAINT"
            | "ROLE_INSUFFICIENT"
    )
}

async fn verify_blob_version_unchanged_before_rotate(
    backend: &dyn StorageBackend,
    storage_ws_id: &veil_storage::WorkspaceId,
    old_blob_id: &str,
    expected_old_version: &veil_storage::VersionToken,
    new_blob_addr: &BlobAddress,
    new_blob_version: &veil_storage::VersionToken,
) -> Result<(), CliError> {
    let pre_rotate_blobs = match backend.list_blobs(storage_ws_id).await {
        Ok(blobs) => blobs,
        Err(err) => {
            let _ = backend
                .delete_blob(new_blob_addr, Some(new_blob_version))
                .await;
            return Err(CliError::Storage(err));
        }
    };
    let pre_rotate_remote_version = pre_rotate_blobs
        .iter()
        .find(|m| m.id.as_str() == old_blob_id)
        .map(|m| m.version.clone());
    if pre_rotate_remote_version.as_ref() != Some(expected_old_version) {
        let _ = backend
            .delete_blob(new_blob_addr, Some(new_blob_version))
            .await;
        return Err(CliError::Storage(veil_storage::StorageError::Conflict {
            workspace_id: storage_ws_id.as_str().to_owned(),
            blob_id: old_blob_id.to_owned(),
            expected: Some(expected_old_version.as_str().to_owned()),
            actual: pre_rotate_remote_version.map(|v| v.as_str().to_owned()),
        }));
    }
    Ok(())
}

/// Executes `veil workspace add-member --workspace-id <WS_ID> --user-id <USER_ID> [--role <ROLE>]`.
///
/// Unwraps current `WKEK` strictly in swap-pinned RAM, wraps `WKEK` ONCE per active X25519
/// device of `user_id` (`O(1)` regardless of workspace document count), scrubs RAM, and
/// publishes via `POST /v1/workspaces/{ws}/resources/res_workspace_manifest/share`.
pub async fn add_member(
    ctx: &mut CommandContext<'_>,
    args: &WorkspaceAddMemberArgs,
) -> Result<WorkspaceAddMemberOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let target_user_id = UserId::new(&args.user_id)?;
    let normalized_role = match args.role.as_deref() {
        Some(raw) => {
            let lower = raw.trim().to_ascii_lowercase();
            match lower.as_str() {
                "viewer" | "editor" | "admin" | "owner" => Some(lower),
                _ => {
                    return Err(CliError::InvalidInput(format!(
                        "invalid workspace role `{raw}`; expected viewer, editor, admin, or owner"
                    )));
                }
            }
        }
        None => None,
    };

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = add_member_inner(
        ctx,
        &mut session,
        args,
        &core_ws_id,
        &target_user_id,
        normalized_role,
    )
    .await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn add_member_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &WorkspaceAddMemberArgs,
    core_ws_id: &WorkspaceId,
    target_user_id: &UserId,
    normalized_role: Option<String>,
) -> Result<WorkspaceAddMemberOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    if let Err(err) = ensure_step_up(ctx, session, args.totp_stdin).await {
        keypair_handle.purge_now();
        return Err(err);
    }

    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let local_ws = ws_store.load_optional_v2(core_ws_id)?;
    let mut verified_authority = match fetch_and_verify_workspace_authority(
        &ctx.api,
        session,
        core_ws_id,
        local_ws.as_ref(),
    )
    .await
    {
        Ok(auth) => auth,
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err.into_cli_error());
        }
    };
    let signed_authority_active = !verified_authority.statements.is_empty();
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;

    if signed_authority_active {
        // Signed-authority workspace (3-Phase Gate — ZERO `.await` while plaintext WKEK is live,
        // keeping peak swap-pinned RAM `<= 3` OS pages even during `RSK_u` Argon2id unlock!):
        // 1) Phase 1 (Async, ZERO WKEK in RAM): fetch & verify authority, commitment chain,
        //    Path A active signer, server-independent PQ posture, and manifest ciphertext.
        let retrieved = match ephemeral_retrieve_verified(
            ctx,
            session,
            core_ws_id,
            &manifest_res_id,
            &device_id,
            None,
        )
        .await
        {
            Ok(r) => r,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        let mounted_opt = match super::open_mounted_storage_optional(ctx, core_ws_id).await {
            Ok(m) => m,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        let backend_opt = mounted_opt.as_ref().map(super::MountedCliStorage::as_dyn);
        let pin_store = IdentityPinStore::from_session_store(&ctx.store);
        let initial_identity_pins = pin_store.load_snapshot()?;
        let now = ctx.now();
        let prefetched = match prefetch_and_verify_workspace_epoch_metadata(
            &ctx.api,
            session,
            core_ws_id,
            retrieved,
            local_ws.as_ref(),
            initial_identity_pins,
            backend_opt,
            EpochVerificationMode::ActiveManifestShare {
                require_pq: args.require_pq,
            },
            now,
        )
        .await
        {
            Ok(p) => p.with_require_blob_commitments(ctx.require_blob_commitments),
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err.into_cli_error());
            }
        };
        verified_authority =
            match reconcile_verified_authority_with_prefetched(&verified_authority, &prefetched) {
                Ok(auth) => auth,
                Err(err) => {
                    keypair_handle.purge_now();
                    return Err(err);
                }
            };
        let wk_version = prefetched.retrieved.current_key_version;
        let effective_require_pq = args.require_pq
            || prefetched
                .head_commitment
                .as_ref()
                .is_some_and(|c| c.wrap_posture.is_strict_pq_hybrid());

        // 1b) Synchronous Phase 2 pre-flight verification STRICTLY BEFORE any authority mutation
        //     or `RSK_u` prompt: rejects forged WKEK / broken manifest, persists verified baseline
        //     pins, and IMMEDIATELY purges WKEK & manifest before any `.await`!
        let preflight_pin_updates = {
            let preflight = match verify_and_unwrap_prefetched_epoch(
                prefetched.clone(),
                &device_id,
                &keypair_handle,
                &ctx.registry,
                MemoryLockPolicy::BestEffort,
            ) {
                Ok(u) => u,
                Err(err) => {
                    keypair_handle.purge_now();
                    scrub_stack_frame();
                    return Err(err.into_cli_error());
                }
            };
            let updates = preflight.pin_updates.clone();
            preflight.purge_secrets();
            scrub_stack_frame();
            updates
        };
        persist_verified_epoch_pins(&ctx.store, core_ws_id, &preflight_pin_updates, true, now)?;

        // 2) Async network phase with ZERO plaintext WKEK in RAM:
        //    Resolve target member's RPK_u in strict priority order:
        //    --member-root-pk -> existing authority member -> IdentityPinStore -> GlobalAdmin lookup.
        let mut identity_pins = preflight_pin_updates.staged_identity_pins;
        let target_rpk = match resolve_member_root_pk_for_add_member(
            ctx,
            session,
            core_ws_id,
            target_user_id,
            args.member_root_pk.as_deref(),
            &verified_authority,
            &identity_pins,
            &device_id,
        )
        .await
        {
            Ok(vk) => vk,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };

        // 3) Append signed WorkspaceAuthorityStatement[seq+1] if target is new or role changed
        //    (ZERO WKEK in RAM during blocking root passphrase prompt & RSK_u unlock!).
        let latest_auth = verified_authority.latest().ok_or_else(|| {
            CliError::Config("verified authority chain unexpectedly empty".to_owned())
        })?;
        let latest_auth_hash = verified_authority.latest_hash().ok_or_else(|| {
            CliError::Config("verified authority hash unexpectedly empty".to_owned())
        })?;
        let existing_member = latest_auth
            .members
            .iter()
            .find(|m| m.user_id == target_user_id.as_str());
        let desired_role = match normalized_role.as_deref() {
            Some(r) => Some(WorkspaceAuthorityRole::from_str_name(r)?),
            None => None,
        };
        let needs_authority_append = match (existing_member, desired_role) {
            (None, Some(_)) => true,
            (Some(m), Some(r)) => {
                m.role != r
                    || !constant_time_eq_digest(
                        m.verifying_key()?.as_bytes(),
                        target_rpk.as_bytes(),
                    )
            }
            (None, None) => {
                keypair_handle.purge_now();
                return Err(CliError::InvalidInput(format!(
                    "target user `{target_user_id}` is not yet a member of signed workspace `{core_ws_id}`; pass `--role <viewer|editor|admin|owner>` to add them via signed WorkspaceAuthorityStatement"
                )));
            }
            (Some(_), None) => false,
        };

        if needs_authority_append {
            let role_to_set = desired_role.ok_or_else(|| {
                CliError::InvalidInput("role is required to update workspace authority".to_owned())
            })?;
            let caller_uid = UserId::new(&session.user_id)?;
            let root_ks =
                EncryptedAccountRootKeystore::load(&ctx.store.root_keystore_path(&caller_uid))?;
            let mut next_members: Vec<WorkspaceAuthorityMember> = latest_auth
                .members
                .iter()
                .filter(|m| m.user_id != target_user_id.as_str())
                .cloned()
                .collect();
            next_members.push(WorkspaceAuthorityMember {
                user_id: target_user_id.as_str().to_owned(),
                role: role_to_set,
                member_root_pk: target_rpk.as_bytes().to_vec(),
            });
            next_members.sort_by(|a, b| a.user_id.as_bytes().cmp(b.user_id.as_bytes()));

            let mut root_passphrase = match read_root_passphrase(ctx, args.root_passphrase_stdin) {
                Ok(pw) => pw,
                Err(err) => {
                    keypair_handle.purge_now();
                    return Err(err);
                }
            };
            let unsigned_auth = UnsignedWorkspaceAuthorityStatement {
                workspace_id: core_ws_id.as_str().to_owned(),
                authority_seq: latest_auth.authority_seq + 1,
                genesis_wk_version: latest_auth.genesis_wk_version,
                prev_hash: latest_auth_hash,
                signer_user_id: caller_uid.as_str().to_owned(),
                issued_at: ctx.now().timestamp(),
                members: next_members,
            };
            let sign_res = root_ks.with_unlocked_signing_key(
                &root_passphrase,
                MemoryLockPolicy::BestEffort,
                &ctx.registry,
                |rsk| Ok(sign_workspace_authority_statement(unsigned_auth, rsk)?),
            );
            root_passphrase.purge();
            scrub_stack_frame();
            let next_auth_stmt = match sign_res {
                Ok(s) => s,
                Err(err) => {
                    keypair_handle.purge_now();
                    return Err(err);
                }
            };
            let next_auth_hash = hash_workspace_authority_statement(&next_auth_stmt)?;
            let auth_input = WorkspaceAuthorityStatementInputDto::from_statement(&next_auth_stmt);
            if let Err(err) = ctx
                .api
                .append_workspace_authority(
                    &session.access_token,
                    session.step_up_token.as_ref(),
                    core_ws_id,
                    &auth_input,
                )
                .await
            {
                keypair_handle.purge_now();
                return Err(err);
            }
            if let Err(err) = ws_store.update_security_pin(core_ws_id, None, ctx.now(), |pin| {
                pin.last_authority_seq = Some(next_auth_stmt.authority_seq);
                pin.last_authority_statement_hash_hex = Some(hex::encode(next_auth_hash));
                Ok(())
            }) {
                keypair_handle.purge_now();
                return Err(err);
            }
        }

        // 4) Fetch & verify target user's signed DeviceRosterStatement anchored in `target_rpk`
        //    with ZERO plaintext WKEK in RAM!
        let recipient_keys_resp = match ctx
            .api
            .get_all_user_device_public_keys_with_roster(
                &session.access_token,
                session.step_up_token.as_ref(),
                target_user_id,
                Some(core_ws_id),
                Some(&manifest_res_id),
                Some(&device_id),
                None,
            )
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        let dir_views: Vec<DirectoryDeviceView<'_>> = recipient_keys_resp
            .devices
            .iter()
            .map(DirectoryDeviceView::from)
            .collect();
        let (verified_devs, _) = match verify_recipient_devices_against_roster(
            ctx.api.base_url(),
            target_user_id,
            &dir_views,
            recipient_keys_resp.root_identity.as_ref(),
            recipient_keys_resp.roster_statement.as_ref(),
            &recipient_keys_resp.roster_statements,
            Some(&target_rpk),
            &mut identity_pins,
            None,
            effective_require_pq,
            ctx.now(),
        ) {
            Ok(v) => v,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        if identity_pins.is_dirty() {
            pin_store.save_snapshot(&identity_pins)?;
        }
        if verified_devs.is_empty() {
            keypair_handle.purge_now();
            return Err(CliError::InvalidInput(format!(
                "target user `{target_user_id}` has no active enrolled devices"
            )));
        }

        // 5) Synchronous ZERO-`.await` Phase 2: unwrap WKEK(v), wrap strictly for verified
        //    roster devices, and IMMEDIATELY purge WKEK + scrub stack before sharing!
        let wrapped_envelopes = {
            let unlocked = match verify_and_unwrap_prefetched_epoch(
                prefetched,
                &device_id,
                &keypair_handle,
                &ctx.registry,
                MemoryLockPolicy::BestEffort,
            ) {
                Ok(u) => u,
                Err(err) => {
                    keypair_handle.purge_now();
                    scrub_stack_frame();
                    return Err(err.into_cli_error());
                }
            };
            if let Some(ref mh) = unlocked.manifest_handle {
                mh.purge_now();
            }
            unlocked.wkek_key_handle.purge_now();
            let cipher_suite = unlocked.manifest_cipher;
            let mut envelopes: Vec<WrappedEnvelopeInputDto> =
                Vec::with_capacity(verified_devs.len());
            for dev in &verified_devs {
                let wrapped = unlocked.wkek_buf_handle.with_lock(|wkek| {
                    wrap_workspace_key_for_server(
                        wkek,
                        core_ws_id.as_str(),
                        target_user_id.as_str(),
                        &dev.device_id,
                        cipher_suite,
                        wk_version,
                        &dev.pubkey,
                        effective_require_pq,
                    )
                });
                match wrapped {
                    Ok(env) => envelopes.push(env),
                    Err(err) => {
                        unlocked.purge_secrets();
                        keypair_handle.purge_now();
                        scrub_stack_frame();
                        return Err(err);
                    }
                }
            }
            unlocked.purge_secrets();
            scrub_stack_frame();
            envelopes
        };

        let shared_envelopes = share_wkek_envelopes_idempotent(
            ctx,
            session,
            core_ws_id,
            &manifest_res_id,
            &device_id,
            target_user_id,
            wk_version,
            &wrapped_envelopes,
        )
        .await;
        keypair_handle.purge_now();
        let shared_envelopes = shared_envelopes?;
        let wrapped_device_ids: Vec<String> =
            verified_devs.into_iter().map(|d| d.device_id).collect();

        let output = WorkspaceAddMemberOutput {
            workspace_id: core_ws_id.as_str().to_owned(),
            user_id: target_user_id.as_str().to_owned(),
            assigned_role: normalized_role,
            wk_version,
            wrapped_device_ids,
            shared_envelopes,
        };
        render_add_member_output(ctx, &output)?;
        return Ok(output);
    }

    // Legacy unsigned workspace path (100% rolling-compatible, zero extra prompts).
    let mut role_newly_granted = false;
    let mut prior_workspace_role: Option<String> = None;
    if let Some(ref role) = normalized_role {
        let existing_roles = match ctx
            .api
            .list_workspace_roles(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                false,
            )
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        prior_workspace_role = existing_roles
            .roles
            .iter()
            .find(|r| {
                r.resource_id.is_none()
                    && r.revoked_at.is_none()
                    && r.user_id == target_user_id.as_str()
            })
            .map(|r| r.role.clone());

        if prior_workspace_role.is_none() {
            let assign_res = ctx
                .api
                .assign_workspace_role(
                    &session.access_token,
                    session.step_up_token.as_ref(),
                    core_ws_id,
                    target_user_id,
                    role,
                )
                .await;
            match assign_res {
                Ok(()) => {
                    role_newly_granted = true;
                }
                Err(CliError::Server {
                    status: 409,
                    ref code,
                    ..
                }) if code != "SIGNED_AUTHORITY_REQUIRED" => {}
                Err(err) => {
                    keypair_handle.purge_now();
                    return Err(err);
                }
            }
        }
    }

    let wrap_and_share_res: Result<(u32, Vec<String>, u64), CliError> = async {
        let recipient_keys_resp = ctx
            .api
            .get_all_user_device_public_keys_with_roster(
                &session.access_token,
                session.step_up_token.as_ref(),
                target_user_id,
                Some(core_ws_id),
                Some(&manifest_res_id),
                Some(&device_id),
                None,
            )
            .await?;

        let pin_store = IdentityPinStore::from_session_store(&ctx.store);
        let mut identity_pins = pin_store.load_snapshot()?;
        let dir_views: Vec<DirectoryDeviceView<'_>> = recipient_keys_resp
            .devices
            .iter()
            .map(DirectoryDeviceView::from)
            .collect();
        let (verified_devs, _) = verify_recipient_devices_against_roster(
            ctx.api.base_url(),
            target_user_id,
            &dir_views,
            recipient_keys_resp.root_identity.as_ref(),
            recipient_keys_resp.roster_statement.as_ref(),
            &recipient_keys_resp.roster_statements,
            None,
            &mut identity_pins,
            None,
            args.require_pq,
            ctx.now(),
        )?;
        if identity_pins.is_dirty() {
            pin_store.save_snapshot(&identity_pins)?;
        }
        if verified_devs.is_empty() {
            return Err(CliError::InvalidInput(format!(
                "target user `{target_user_id}` has no active enrolled devices"
            )));
        }

        let retrieved = ephemeral_retrieve_verified(
            ctx,
            session,
            core_ws_id,
            &manifest_res_id,
            &device_id,
            None,
        )
        .await?;
        let unlocked = verify_and_unlock_workspace_epoch(
            &ctx.api,
            &ctx.store,
            session,
            core_ws_id,
            &device_id,
            retrieved,
            &keypair_handle,
            &ctx.registry,
            None,
            EpochVerificationMode::ActiveWrite {
                require_pq: args.require_pq,
            },
            true,
            ctx.require_blob_commitments,
            ctx.now(),
            MemoryLockPolicy::BestEffort,
        )
        .await
        .map_err(CliError::from)?;
        if unlocked.signed_mode {
            unlocked.purge_secrets();
            return Err(CliError::security_code(
                ERR_WORKSPACE_AUTHORITY_INVALID,
                "workspace authority activated between fetches; retry add-member",
            ));
        }
        if let Some(mh) = unlocked.manifest_handle {
            mh.purge_now();
        }
        unlocked.wkek_key_handle.purge_now();
        let wk_version = unlocked.wk_version;
        let cipher_suite = unlocked.manifest_cipher;
        let wkek_handle = unlocked.wkek_buf_handle;

        let mut wrapped_envelopes: Vec<WrappedEnvelopeInputDto> =
            Vec::with_capacity(verified_devs.len());
        for dev in &verified_devs {
            let wrapped = wkek_handle.with_lock(|wkek| {
                wrap_workspace_key_for_server(
                    wkek,
                    core_ws_id.as_str(),
                    target_user_id.as_str(),
                    &dev.device_id,
                    cipher_suite,
                    wk_version,
                    &dev.pubkey,
                    args.require_pq,
                )
            });
            match wrapped {
                Ok(env) => wrapped_envelopes.push(env),
                Err(err) => {
                    wkek_handle.purge_now();
                    return Err(err);
                }
            }
        }
        wkek_handle.purge_now();

        let shared_envelopes = share_wkek_envelopes_idempotent(
            ctx,
            session,
            core_ws_id,
            &manifest_res_id,
            &device_id,
            target_user_id,
            wk_version,
            &wrapped_envelopes,
        )
        .await?;

        let wrapped_device_ids: Vec<String> =
            verified_devs.into_iter().map(|d| d.device_id).collect();
        Ok((wk_version, wrapped_device_ids, shared_envelopes))
    }
    .await;

    let (wk_version, wrapped_device_ids, shared_envelopes) = match wrap_and_share_res {
        Ok(res) => res,
        Err(err) => {
            if role_newly_granted
                && let Err(rollback_err) = ctx
                    .api
                    .revoke_workspace_level_role_only(
                        &session.access_token,
                        session.step_up_token.as_ref(),
                        core_ws_id,
                        target_user_id,
                    )
                    .await
            {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    user_id = %target_user_id,
                    error = %rollback_err,
                    "failed to roll back newly granted workspace role after add-member error"
                );
                let rendered_rollback = rollback_err.to_string();
                eprintln!(
                    "warning: failed to roll back newly granted workspace role for `{}` in workspace `{}`: {}",
                    sanitize_terminal_text(target_user_id.as_str()),
                    sanitize_terminal_text(core_ws_id.as_str()),
                    sanitize_terminal_text(&rendered_rollback),
                );
            }
            keypair_handle.purge_now();
            return Err(err);
        }
    };
    if let Some(ref role) = normalized_role
        && prior_workspace_role.is_some()
        && prior_workspace_role.as_deref() != Some(role.as_str())
    {
        let upgrade_res = ctx
            .api
            .assign_workspace_role(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                target_user_id,
                role,
            )
            .await;
        keypair_handle.purge_now();
        upgrade_res?;
    } else {
        keypair_handle.purge_now();
    }
    let output = WorkspaceAddMemberOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        user_id: target_user_id.as_str().to_owned(),
        assigned_role: normalized_role,
        wk_version,
        wrapped_device_ids,
        shared_envelopes,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        user_id = %output.user_id,
        wk_version = output.wk_version,
        shared_envelopes = output.shared_envelopes,
        "onboarded workspace member with O(1) WKEK wrap"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Onboarded workspace member (O(1) WKEK wrap):")?;
        writeln!(
            ctx.stdout,
            "  workspace_id:     {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  user_id:          {}",
            sanitize_terminal_text(&output.user_id)
        )?;
        if let Some(ref role) = output.assigned_role {
            writeln!(
                ctx.stdout,
                "  assigned_role:    {}",
                sanitize_terminal_text(role)
            )?;
        }
        writeln!(ctx.stdout, "  wk_version:       {}", output.wk_version)?;
        writeln!(
            ctx.stdout,
            "  shared_envelopes: {}",
            output.shared_envelopes
        )?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

/// Executes `veil workspace add-device --workspace-id <WS_ID> [--user-id <UID>] [--target-device-id <DID>]`.
///
/// Wraps current `WKEK` (`O(1)`) for newly enrolled active X25519 device(s) of the caller
/// (or specified `--user-id`), idempotently skipping devices that already hold `WKEK(wk_version)`.
pub async fn add_device(
    ctx: &mut CommandContext<'_>,
    args: &WorkspaceAddDeviceArgs,
) -> Result<WorkspaceAddDeviceOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let explicit_user = args.user_id.as_deref().map(UserId::new).transpose()?;
    let explicit_target_dev = args
        .target_device_id
        .as_deref()
        .map(DeviceId::new)
        .transpose()?;

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = add_device_inner(
        ctx,
        &mut session,
        args,
        &core_ws_id,
        explicit_user.as_ref(),
        explicit_target_dev.as_ref(),
    )
    .await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn add_device_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &WorkspaceAddDeviceArgs,
    core_ws_id: &WorkspaceId,
    explicit_user: Option<&UserId>,
    explicit_target_dev: Option<&DeviceId>,
) -> Result<WorkspaceAddDeviceOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    let target_user_id = match explicit_user {
        Some(uid) => uid.clone(),
        None => UserId::new(&session.user_id)?,
    };
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;

    // Phase 1 (Async, ZERO plaintext WKEK in RAM): verify authority, commitment chain,
    // Path A active signer, server-independent PQ posture, and download manifest ciphertext.
    let retrieved = match ephemeral_retrieve_verified(
        ctx,
        session,
        core_ws_id,
        &manifest_res_id,
        &device_id,
        None,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err);
        }
    };
    let mounted_opt = match super::open_mounted_storage_optional(ctx, core_ws_id).await {
        Ok(m) => m,
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err);
        }
    };
    let backend_opt = mounted_opt.as_ref().map(super::MountedCliStorage::as_dyn);
    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let local_ws = ws_store.load_optional_v2(core_ws_id)?;
    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let initial_identity_pins = pin_store.load_snapshot()?;
    let now = ctx.now();
    let prefetched = match prefetch_and_verify_workspace_epoch_metadata(
        &ctx.api,
        session,
        core_ws_id,
        retrieved,
        local_ws.as_ref(),
        initial_identity_pins,
        backend_opt,
        EpochVerificationMode::ActiveManifestShare {
            require_pq: args.require_pq,
        },
        now,
    )
    .await
    {
        Ok(p) => p.with_require_blob_commitments(ctx.require_blob_commitments),
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err.into_cli_error());
        }
    };
    let wk_version = prefetched.retrieved.current_key_version;
    let effective_require_pq = args.require_pq
        || prefetched
            .head_commitment
            .as_ref()
            .is_some_and(|c| c.wrap_posture.is_strict_pq_hybrid());
    let target_auth_rpk = match prefetched
        .verified_authority_chain
        .last()
        .and_then(|stmt| {
            stmt.members
                .iter()
                .find(|m| m.user_id == target_user_id.as_str())
        })
        .map(|member| member.verifying_key().map_err(CliError::from))
        .transpose()
    {
        Ok(rpk) => rpk,
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err);
        }
    };
    if prefetched.signed_mode && target_auth_rpk.is_none() {
        keypair_handle.purge_now();
        return Err(CliError::security_code(
            ERR_WORKSPACE_AUTHORITY_INVALID,
            format!(
                "target user `{target_user_id}` is not an active member in verified WorkspaceAuthorityStatement for `{core_ws_id}`"
            ),
        ));
    }

    // Async device-directory fetch & signed-roster verification with ZERO plaintext WKEK in RAM!
    let mut identity_pins = prefetched.staged_identity_pins.clone();
    let (verified_candidates, _) = if target_user_id.as_str() == session.user_id.as_str() {
        let own_devices = match ctx.api.list_all_devices(&session.access_token).await {
            Ok(d) => d,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        let own_views: Vec<DirectoryDeviceView<'_>> = own_devices
            .devices
            .iter()
            .map(DirectoryDeviceView::from)
            .collect();
        match verify_recipient_devices_against_roster(
            ctx.api.base_url(),
            &target_user_id,
            &own_views,
            own_devices.root_identity.as_ref(),
            own_devices.roster_statement.as_ref(),
            &own_devices.roster_statements,
            target_auth_rpk.as_ref(),
            &mut identity_pins,
            Some((&ctx.store, &device_id)),
            effective_require_pq,
            now,
        ) {
            Ok(v) => v,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        }
    } else {
        let user_devices = match ctx
            .api
            .get_all_user_device_public_keys_with_roster(
                &session.access_token,
                session.step_up_token.as_ref(),
                &target_user_id,
                Some(core_ws_id),
                Some(&manifest_res_id),
                Some(&device_id),
                None,
            )
            .await
        {
            Ok(d) => d,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        let views: Vec<DirectoryDeviceView<'_>> = user_devices
            .devices
            .iter()
            .map(DirectoryDeviceView::from)
            .collect();
        match verify_recipient_devices_against_roster(
            ctx.api.base_url(),
            &target_user_id,
            &views,
            user_devices.root_identity.as_ref(),
            user_devices.roster_statement.as_ref(),
            &user_devices.roster_statements,
            target_auth_rpk.as_ref(),
            &mut identity_pins,
            None,
            effective_require_pq,
            now,
        ) {
            Ok(v) => v,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        }
    };

    let mut candidate_devices: Vec<(String, RecipientDevicePublicKey)> = verified_candidates
        .into_iter()
        .map(|d| (d.device_id, d.pubkey))
        .collect();

    if let Some(filter_dev) = explicit_target_dev {
        candidate_devices.retain(|(id, _)| id == filter_dev.as_str());
        if candidate_devices.is_empty() {
            keypair_handle.purge_now();
            return Err(CliError::InvalidInput(format!(
                "active enrolled device `{filter_dev}` not found for user `{target_user_id}`"
            )));
        }
    } else if candidate_devices.is_empty() {
        keypair_handle.purge_now();
        return Err(CliError::InvalidInput(format!(
            "user `{target_user_id}` has no active enrolled devices"
        )));
    }

    // Phase 2 (100% Synchronous, ZERO `.await`): verify HKDF commitment & manifest, wrap WKEK(v)
    // for all verified recipient devices, and IMMEDIATELY purge WKEK + scrub stack!
    let (prepared, pin_updates) = {
        let unlocked = match verify_and_unwrap_prefetched_epoch(
            prefetched,
            &device_id,
            &keypair_handle,
            &ctx.registry,
            MemoryLockPolicy::BestEffort,
        ) {
            Ok(u) => u,
            Err(err) => {
                keypair_handle.purge_now();
                scrub_stack_frame();
                return Err(err.into_cli_error());
            }
        };
        if let Some(ref mh) = unlocked.manifest_handle {
            mh.purge_now();
        }
        unlocked.wkek_key_handle.purge_now();
        let cipher_suite = unlocked.manifest_cipher;
        let mut envelopes: Vec<(String, WrappedEnvelopeInputDto)> =
            Vec::with_capacity(candidate_devices.len());
        for (rec_dev_id, rec_pk) in &candidate_devices {
            let wrapped = unlocked.wkek_buf_handle.with_lock(|wkek| {
                wrap_workspace_key_for_server(
                    wkek,
                    core_ws_id.as_str(),
                    target_user_id.as_str(),
                    rec_dev_id,
                    cipher_suite,
                    wk_version,
                    rec_pk,
                    effective_require_pq,
                )
            });
            match wrapped {
                Ok(env) => envelopes.push((rec_dev_id.clone(), env)),
                Err(err) => {
                    unlocked.purge_secrets();
                    keypair_handle.purge_now();
                    scrub_stack_frame();
                    return Err(err);
                }
            }
        }
        let updates = unlocked.pin_updates.clone();
        unlocked.purge_secrets();
        scrub_stack_frame();
        (envelopes, updates)
    };

    // Phase 3: Atomically persist verified epoch & recipient roster pins before sharing.
    persist_verified_epoch_pins(&ctx.store, core_ws_id, &pin_updates, true, now)?;
    if identity_pins.is_dirty() {
        pin_store.save_snapshot(&identity_pins)?;
    }

    let mut wrapped_device_ids = Vec::new();
    let mut already_wrapped_device_ids = Vec::new();
    let mut shared_envelopes = 0u64;

    for (rec_dev_id, env) in prepared {
        match ctx
            .api
            .share_resource_envelopes(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                &manifest_res_id,
                &device_id,
                std::slice::from_ref(&env),
            )
            .await
        {
            Ok(resp) => {
                shared_envelopes = shared_envelopes.saturating_add(resp.shared_envelopes);
                wrapped_device_ids.push(rec_dev_id);
            }
            Err(CliError::Server {
                status: 409,
                ref code,
                ..
            }) if code == "ENVELOPE_VERSION_CONFLICT" => {
                already_wrapped_device_ids.push(rec_dev_id);
            }
            Err(CliError::Server {
                status: 409,
                ref code,
                ..
            }) if code == "ENVELOPE_REVOKED_AT_VERSION" => {
                keypair_handle.purge_now();
                return Err(revoked_envelope_readd_error(
                    core_ws_id,
                    &target_user_id,
                    wk_version,
                ));
            }
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        }
    }
    keypair_handle.purge_now();

    let output = WorkspaceAddDeviceOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        user_id: target_user_id.as_str().to_owned(),
        wk_version,
        wrapped_device_ids,
        already_wrapped_device_ids,
        shared_envelopes,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        user_id = %output.user_id,
        wk_version = output.wk_version,
        shared_envelopes = output.shared_envelopes,
        "wrapped workspace WKEK for enrolled device(s)"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Wrapped workspace WKEK for device(s):")?;
        writeln!(
            ctx.stdout,
            "  workspace_id:     {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  user_id:          {}",
            sanitize_terminal_text(&output.user_id)
        )?;
        writeln!(ctx.stdout, "  wk_version:       {}", output.wk_version)?;
        writeln!(
            ctx.stdout,
            "  shared_envelopes: {}",
            output.shared_envelopes
        )?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

/// Executes `veil workspace rotate-wkek --workspace-id <WS_ID> [--remove-member <USER_ID>...]`.
///
/// Crash-safe `WKEK(v -> v+1)` rotation & member removal workflow:
/// 1. Pre-flights remaining active members' device keys (excluding `--remove-member`), pinning
///    all locally present caller device keystores and enforcing `--require-pq` BEFORE revoking
///    any workspace member.
/// 2. Revokes every `--remove-member` workspace RBAC role & old WKEK envelopes on `veil-server`.
/// 3. Unwraps `old_wkek` (`wk_version`), opens current `WorkspaceManifest`.
/// 4. Generates fresh 256-bit `new_wkek` (`wk_version + 1`), wraps `old_wkek` into the
///    manifest's encrypted `key_chain` (`record_wkek_link`) preserving all prior links.
/// 5. Seals updated `WorkspaceManifest` under `new_wkek` into a fresh `OpaqueBlobName::random()`
///    (`IfNotExists`).
/// 6. Wraps `new_wkek` ONCE per active device of remaining active workspace members (strictly
///    excluding removed members; always including caller's active devices), scrubs keys.
/// 7. Commits atomically via `POST /v1/keys/rotate` on `res_workspace_manifest` with
///    `expected_current_key_version` (deleting the staged manifest blob ONLY on definitive 4xx
///    server rejection!).
/// 8. Updates local `WorkspaceStateStore` and deletes the superseded manifest blob only after
///    server commit succeeds.
pub async fn rotate_wkek(
    ctx: &mut CommandContext<'_>,
    args: &WorkspaceRotateWkekArgs,
) -> Result<WorkspaceRotateWkekOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let mut removed_user_ids: Vec<UserId> = Vec::with_capacity(args.remove_member.len());
    let mut removed_seen = BTreeSet::new();
    for raw in &args.remove_member {
        let uid = UserId::new(raw)?;
        if removed_seen.insert(uid.as_str().to_owned()) {
            removed_user_ids.push(uid);
        }
    }

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = rotate_wkek_inner(
        ctx,
        &mut session,
        args,
        &crypto_ws_id,
        &core_ws_id,
        &removed_user_ids,
        &removed_seen,
    )
    .await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn collect_rotate_wkek_target_devices(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    core_ws_id: &WorkspaceId,
    manifest_res_id: &ResourceId,
    caller_device_id: &DeviceId,
    removed_set: &BTreeSet<String>,
    verified_authority: Option<&crate::verification_gate::VerifiedWorkspaceAuthorityChain>,
    require_pq: bool,
) -> Result<(Vec<VerifiedRecipientDevice>, Option<(u64, u64)>), CliError> {
    let mut remaining_member_ids = BTreeSet::new();
    if let Some(auth) = verified_authority
        && let Some(latest) = auth.latest()
    {
        // Derive remaining members strictly from verified signed WorkspaceAuthorityStatement!
        for member in &latest.members {
            if !removed_set.contains(&member.user_id) {
                remaining_member_ids.insert(member.user_id.clone());
            }
        }
    } else {
        let roles_resp = ctx
            .api
            .list_workspace_roles(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                false,
            )
            .await?;
        for assignment in &roles_resp.roles {
            if assignment.resource_id.is_none()
                && assignment.revoked_at.is_none()
                && !removed_set.contains(&assignment.user_id)
            {
                remaining_member_ids.insert(assignment.user_id.clone());
            }
        }
    }
    remaining_member_ids.insert(session.user_id.clone());

    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let mut identity_pins = pin_store.load_snapshot()?;
    let now = ctx.now();

    let mut seen_devices = BTreeSet::new();
    let mut target_devices: Vec<VerifiedRecipientDevice> = Vec::new();

    // Always include all active devices of the authenticated caller, verifying signed roster +
    // local AEAD device keystores fail-closed.
    let caller_uid = UserId::new(&session.user_id)?;
    let caller_auth_rpk = verified_authority
        .map(|a| a.member_root_pk(caller_uid.as_str()))
        .transpose()?
        .flatten();
    let own_devices = ctx.api.list_all_devices(&session.access_token).await?;
    let own_views: Vec<DirectoryDeviceView<'_>> = own_devices
        .devices
        .iter()
        .map(DirectoryDeviceView::from)
        .collect();
    let (verified_own, caller_roster_head) = verify_recipient_devices_against_roster(
        ctx.api.base_url(),
        &caller_uid,
        &own_views,
        own_devices.root_identity.as_ref(),
        own_devices.roster_statement.as_ref(),
        &own_devices.roster_statements,
        caller_auth_rpk.as_ref(),
        &mut identity_pins,
        Some((&ctx.store, caller_device_id)),
        require_pq,
        now,
    )?;
    let caller_roster_coords = caller_roster_head.map(|h| (h.root_generation, h.roster_seq));
    for dev in verified_own {
        if seen_devices.insert(dev.device_id.clone()) {
            target_devices.push(dev);
        }
    }

    for member_uid_str in &remaining_member_ids {
        if member_uid_str == &session.user_id {
            continue;
        }
        let member_uid = UserId::new(member_uid_str)?;
        let member_auth_rpk = verified_authority
            .map(|a| a.member_root_pk(member_uid.as_str()))
            .transpose()?
            .flatten();
        match ctx
            .api
            .get_all_user_device_public_keys_with_roster(
                &session.access_token,
                session.step_up_token.as_ref(),
                &member_uid,
                Some(core_ws_id),
                Some(manifest_res_id),
                Some(caller_device_id),
                None,
            )
            .await
        {
            Ok(resp) => {
                let views: Vec<DirectoryDeviceView<'_>> =
                    resp.devices.iter().map(DirectoryDeviceView::from).collect();
                let (verified_devs, _) = verify_recipient_devices_against_roster(
                    ctx.api.base_url(),
                    &member_uid,
                    &views,
                    resp.root_identity.as_ref(),
                    resp.roster_statement.as_ref(),
                    &resp.roster_statements,
                    member_auth_rpk.as_ref(),
                    &mut identity_pins,
                    None,
                    require_pq,
                    now,
                )?;
                for dev in verified_devs {
                    if seen_devices.insert(dev.device_id.clone()) {
                        target_devices.push(dev);
                    }
                }
            }
            Err(CliError::Server { status: 404, .. }) => {
                // Member no longer in workspace; do not wrap new WKEK for them.
            }
            Err(err) => return Err(err),
        }
    }

    if identity_pins.is_dirty() {
        pin_store.save_snapshot(&identity_pins)?;
    }

    if target_devices.is_empty() {
        return Err(CliError::Config(
            "no active enrolled devices available to wrap rotated WKEK".to_owned(),
        ));
    }

    Ok((target_devices, caller_roster_coords))
}

#[allow(clippy::too_many_lines)]
async fn rotate_wkek_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &WorkspaceRotateWkekArgs,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
    removed_user_ids: &[UserId],
    removed_set: &BTreeSet<String>,
) -> Result<WorkspaceRotateWkekOutput, CliError> {
    if removed_set.contains(&session.user_id) {
        return Err(CliError::InvalidInput(
            "cannot remove the currently authenticated caller during `veil workspace rotate-wkek`"
                .to_owned(),
        ));
    }

    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let local_ws = ws_store.load_optional_v2(core_ws_id)?;
    let mut verified_authority = match fetch_and_verify_workspace_authority(
        &ctx.api,
        session,
        core_ws_id,
        local_ws.as_ref(),
    )
    .await
    {
        Ok(auth) => auth,
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err.into_cli_error());
        }
    };
    let mut signed_authority_active = !verified_authority.statements.is_empty();
    let auth_opt = signed_authority_active.then_some(&verified_authority);

    // Step 1 (Pre-flight): Validate remaining members' active device keys (including signed
    // rosters & `--require-pq`) BEFORE mutating any workspace role/authority!
    if !removed_user_ids.is_empty()
        && let Err(err) = collect_rotate_wkek_target_devices(
            ctx,
            session,
            core_ws_id,
            &manifest_res_id,
            &device_id,
            removed_set,
            auth_opt,
            args.require_pq,
        )
        .await
    {
        keypair_handle.purge_now();
        return Err(err);
    }

    // Step 2: Retrieve current manifest envelope & mount blind storage BEFORE mutating authority
    // or unwrapping WKEK so Path B stale revoked-signer confirmation / `key_chain` checks fail
    // closed BEFORE any authority mutation or `POST /v1/keys/rotate`!
    let retrieved = ephemeral_retrieve_verified(
        ctx,
        session,
        core_ws_id,
        &manifest_res_id,
        &device_id,
        Some(CapabilityAccessMode::Editable),
    )
    .await?;
    if retrieved.capability_claim.claims.access_mode != CapabilityAccessMode::Editable {
        keypair_handle.purge_now();
        return Err(CliError::CapabilityDenied(
            "workspace capability claim is view_only; WKEK rotation is forbidden".to_owned(),
        ));
    }

    let previous_wk_version = retrieved.current_key_version;
    let new_wk_version = previous_wk_version.checked_add(1).ok_or_else(|| {
        CliError::InvalidInput("workspace wk_version overflow during WKEK rotation".to_owned())
    })?;
    let old_blob_id_str = retrieved.current_blob_id.clone();

    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let backend = mounted.as_dyn();
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let old_manifest_blob_id = BlobId::new(&old_blob_id_str)?;
    let old_manifest_addr = BlobAddress::new(storage_ws_id.clone(), old_manifest_blob_id);

    // Phase 1 (Async, ZERO WKEK in RAM): verify authority + commitment chain + historical signer
    // + download encrypted manifest blob!
    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let identity_pins = pin_store.load_snapshot()?;
    let now = ctx.now();
    let prefetched = match prefetch_and_verify_workspace_epoch_metadata(
        &ctx.api,
        session,
        core_ws_id,
        retrieved,
        local_ws.as_ref(),
        identity_pins,
        Some(backend),
        EpochVerificationMode::RotateWkekRecovery {
            confirm_revoked_signer: args.confirm_revoked_signer,
        },
        now,
    )
    .await
    {
        Ok(p) => p.with_require_blob_commitments(ctx.require_blob_commitments),
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err.into_cli_error());
        }
    };
    verified_authority =
        match reconcile_verified_authority_with_prefetched(&verified_authority, &prefetched) {
            Ok(auth) => auth,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
    signed_authority_active = !verified_authority.statements.is_empty();

    // Pre-flight Phase 2 verification STRICTLY BEFORE Step 3 (`read_root_passphrase` /
    // `append_workspace_authority` / `revoke_workspace_role`) whenever removing members OR when
    // an unconfirmed stale revoked signer is present: rejects forged WKEK, broken manifest,
    // fabricated `key_chain` (even with `--confirm-revoked-signer`), or unconfirmed stale signer
    // with ZERO `POST .../authority` and ZERO `POST /v1/keys/rotate`, then immediately purges all
    // plaintext WKEK/manifest handles before any `.await` or `RSK_u` unlock!
    if !removed_user_ids.is_empty()
        || (prefetched.stale_revoked_signer_warning.is_some() && !args.confirm_revoked_signer)
    {
        let preflight = match verify_and_unwrap_prefetched_epoch(
            prefetched.clone(),
            &device_id,
            &keypair_handle,
            &ctx.registry,
            MemoryLockPolicy::BestEffort,
        ) {
            Ok(u) => u,
            Err(err) => {
                keypair_handle.purge_now();
                scrub_stack_frame();
                return Err(err.into_cli_error());
            }
        };
        preflight.purge_secrets();
        scrub_stack_frame();
    }

    let prev_commitment_strict_pq = prefetched
        .head_commitment
        .as_ref()
        .is_some_and(|c| c.wrap_posture.is_strict_pq_hybrid());
    let effective_require_pq = args.require_pq || prev_commitment_strict_pq;
    let prev_commitment_hash_for_next = prefetched.head_commitment_hash.unwrap_or([0u8; 32]);
    let genesis_wk_version_opt = prefetched.genesis_wk_version;
    let old_manifest_version = prefetched
        .manifest_version_token
        .clone()
        .ok_or_else(|| CliError::Config("manifest blob version token missing".to_owned()))?;

    // Step 3: Revoke each removed member (via signed `POST /v1/workspaces/{ws}/authority` when
    // signed authority is active, else legacy `revoke_workspace_role`).
    if !removed_user_ids.is_empty() {
        if signed_authority_active {
            let latest_auth = verified_authority.latest().ok_or_else(|| {
                CliError::Config("verified authority chain unexpectedly empty".to_owned())
            })?;
            let latest_auth_hash = verified_authority.latest_hash().ok_or_else(|| {
                CliError::Config("verified authority hash unexpectedly empty".to_owned())
            })?;
            let next_members: Vec<WorkspaceAuthorityMember> = latest_auth
                .members
                .iter()
                .filter(|m| !removed_set.contains(&m.user_id))
                .cloned()
                .collect();
            let caller_uid = UserId::new(&session.user_id)?;
            let root_ks =
                EncryptedAccountRootKeystore::load(&ctx.store.root_keystore_path(&caller_uid))?;
            let mut root_passphrase = read_root_passphrase(ctx, args.root_passphrase_stdin)?;
            let unsigned_auth = UnsignedWorkspaceAuthorityStatement {
                workspace_id: core_ws_id.as_str().to_owned(),
                authority_seq: latest_auth.authority_seq + 1,
                genesis_wk_version: latest_auth.genesis_wk_version,
                prev_hash: latest_auth_hash,
                signer_user_id: caller_uid.as_str().to_owned(),
                issued_at: ctx.now().timestamp(),
                members: next_members,
            };
            let sign_res = root_ks.with_unlocked_signing_key(
                &root_passphrase,
                MemoryLockPolicy::BestEffort,
                &ctx.registry,
                |rsk| Ok(sign_workspace_authority_statement(unsigned_auth, rsk)?),
            );
            root_passphrase.purge();
            scrub_stack_frame();
            let next_auth_stmt = sign_res?;
            let next_auth_hash = hash_workspace_authority_statement(&next_auth_stmt)?;
            let auth_input = WorkspaceAuthorityStatementInputDto::from_statement(&next_auth_stmt);
            let _ = ctx
                .api
                .append_workspace_authority(
                    &session.access_token,
                    session.step_up_token.as_ref(),
                    core_ws_id,
                    &auth_input,
                )
                .await?;
            verified_authority.statements.push(next_auth_stmt);
            verified_authority.hashes.push(next_auth_hash);
        } else {
            for removed_uid in removed_user_ids {
                let _ = ctx
                    .api
                    .revoke_workspace_role(
                        &session.access_token,
                        session.step_up_token.as_ref(),
                        core_ws_id,
                        removed_uid,
                        None,
                    )
                    .await?;
            }
        }
    }

    // Step 4: Refresh remaining active workspace members' verified devices strictly BEFORE
    // entering the synchronous zero-.await WKEK unwrap/rotation critical section!
    let refreshed_auth_opt = signed_authority_active.then_some(&verified_authority);
    let (target_devices, caller_roster_coords) = collect_rotate_wkek_target_devices(
        ctx,
        session,
        core_ws_id,
        &manifest_res_id,
        &device_id,
        removed_set,
        refreshed_auth_opt,
        effective_require_pq,
    )
    .await?;

    // Snapshot prior manifest commitment state BEFORE consuming `prefetched` in Phase 2.
    let prior_manifest_sha_hex = prefetched.retrieved.current_blob_sha256_hex.clone();
    let prior_manifest_rev = prefetched.retrieved.current_revision;

    // Step 5 (Synchronous zero-.await crypto critical section — M-3):
    // Phase 2 gate verify & unwrap old_wkek + manifest + key_chain proof -> generate new_wkek ->
    // wrap chain link -> seal manifest -> wrap new_wkek for every verified device ->
    // compute & sign WkekEpochCommitment[new_wk_version] -> purge ALL plaintext WKEK material!
    let unlocked = match verify_and_unwrap_prefetched_epoch(
        prefetched,
        &device_id,
        &keypair_handle,
        &ctx.registry,
        MemoryLockPolicy::BestEffort,
    ) {
        Ok(u) => u,
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err.into_cli_error());
        }
    };

    let existing_manifest_cipher = unlocked.manifest_cipher;
    let new_manifest_cipher: CipherSuite = args.cipher.map_or(existing_manifest_cipher, Into::into);
    let old_wkek_buf_handle = unlocked.wkek_buf_handle;
    unlocked.wkek_key_handle.purge_now();
    let Some(manifest_handle) = unlocked.manifest_handle else {
        old_wkek_buf_handle.purge_now();
        keypair_handle.purge_now();
        return Err(CliError::Config(
            "verified workspace manifest handle missing during rotate-wkek".to_owned(),
        ));
    };

    let new_wkek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
    let new_wkek_key = PayloadKey::from_secret_buffer(new_wkek_buf.try_clone()?)?;
    let new_wkek_buf_handle = ctx.registry.register_secret(new_wkek_buf);
    let new_wkek_key_handle = ctx.registry.register_secret(new_wkek_key);

    let chain_link = old_wkek_buf_handle.with_lock(|old_wkek| {
        new_wkek_buf_handle.with_lock(|new_wkek| {
            WrappedWorkspaceKeyLink::wrap(
                old_wkek,
                new_wkek,
                core_ws_id.as_str(),
                previous_wk_version,
                new_wk_version,
                new_manifest_cipher,
            )
        })
    })?;
    old_wkek_buf_handle.purge_now();

    let (new_manifest_revision, new_manifest_wire) = manifest_handle.with_lock(|m| {
        m.record_wkek_link(chain_link)?;
        let effective_ts = now.max(m.created_at);
        m.bump_revision(effective_ts)?;
        let rev = m.revision;
        let wire = new_wkek_key_handle.with_lock(|key| {
            EncryptedWorkspaceManifest::seal(
                crypto_ws_id,
                m,
                new_manifest_cipher,
                key,
                WORKSPACE_MANIFEST_AAD_CONTEXT,
            )?
            .to_bytes()
        })?;
        Ok::<(u64, Vec<u8>), CliError>((rev, wire))
    })?;
    manifest_handle.purge_now();
    new_wkek_key_handle.purge_now();

    let mut new_envelopes = Vec::with_capacity(target_devices.len());
    for dev in &target_devices {
        let wrapped = new_wkek_buf_handle.with_lock(|new_wkek| {
            wrap_workspace_key_for_server(
                new_wkek,
                core_ws_id.as_str(),
                &dev.user_id,
                &dev.device_id,
                new_manifest_cipher,
                new_wk_version,
                &dev.pubkey,
                effective_require_pq,
            )
        });
        match wrapped {
            Ok(env) => new_envelopes.push(env),
            Err(err) => {
                new_wkek_buf_handle.purge_now();
                keypair_handle.purge_now();
                scrub_stack_frame();
                return Err(err);
            }
        }
    }

    // Sign WkekEpochCommitment[new_wk_version] inside the zero-.await critical section!
    let signed_new_commitment: Option<(veil_crypto::WkekEpochCommitment, [u8; 32])> =
        if signed_authority_active && genesis_wk_version_opt.is_some_and(|g| new_wk_version >= g) {
            let comm_res: Result<(veil_crypto::WkekEpochCommitment, [u8; 32]), CliError> = (|| {
                let latest_auth = verified_authority.latest().ok_or_else(|| {
                    CliError::Config("verified authority chain missing latest statement".to_owned())
                })?;
                let latest_auth_hash = verified_authority.latest_hash().ok_or_else(|| {
                    CliError::Config("verified authority hash missing".to_owned())
                })?;
                let (signer_root_gen, signer_roster_seq) =
                    caller_roster_coords.ok_or_else(|| {
                        CliError::Config(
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
                        new_manifest_cipher,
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
                    payload_cipher_suite: new_manifest_cipher,
                    recipient_devices_hash,
                    wkek_key_commitment,
                    issued_at: now.timestamp(),
                    signer_user_id: session.user_id.clone(),
                    signer_root_generation: signer_root_gen,
                    signer_roster_seq,
                    signer_device_id: Some(device_id.as_str().to_owned()),
                };
                let signed =
                    keypair_handle.with_lock(|kp| kp.sign_wkek_epoch_commitment(unsigned_comm))?;
                let hash = hash_wkek_epoch_commitment(&signed)?;
                Ok((signed, hash))
            })(
            );
            match comm_res {
                Ok(pair) => Some(pair),
                Err(err) => {
                    new_wkek_buf_handle.purge_now();
                    keypair_handle.purge_now();
                    scrub_stack_frame();
                    return Err(err);
                }
            }
        } else {
            None
        };

    // MANDATORY: purge ALL plaintext WKEK handles + scrub stack BEFORE any `.await`!
    new_wkek_buf_handle.purge_now();
    scrub_stack_frame();

    // Emit explicit sanitized warning banner to stderr strictly AFTER Step 5 verified
    // `key_chain` continuity and purged all plaintext WKEK handles.
    if let Some(ref warn) = unlocked.stale_revoked_signer_warning
        && args.confirm_revoked_signer
    {
        let _ = writeln!(
            ctx.stderr,
            "warning: recovering stale WKEK epoch v{} in workspace `{}` signed by now-revoked device `{}` of `{}` (key_chain continuity verified before rotating)",
            warn.wk_version,
            sanitize_terminal_text(&warn.workspace_id),
            sanitize_terminal_text(&warn.signer_device_id),
            sanitize_terminal_text(&warn.signer_user_id),
        );
        let _ = ctx.stderr.flush();
    }

    // Persist verified signer identity & authority pins before commit (keeping WKEK pin untouched until commit!).
    persist_verified_epoch_pins(&ctx.store, core_ws_id, &unlocked.pin_updates, false, now)?;

    // Step 6: Write updated manifest blob under a fresh opaque blob ID (`IfNotExists`),
    // signing `BlobFreshnessCommitment` for the rotated manifest when signed authority is active.
    let new_manifest_blob_name = OpaqueBlobName::random();
    let new_manifest_blob_id = BlobId::new(new_manifest_blob_name.as_str())?;
    let new_manifest_addr = BlobAddress::new(storage_ws_id.clone(), new_manifest_blob_id);
    let new_manifest_sha256 = sha256_bytes(&new_manifest_wire);
    let new_manifest_sha256_hex = hex::encode(new_manifest_sha256);

    let signed_manifest_blob_commitment = if signed_authority_active
        && let (Some(latest_auth), Some((root_gen, roster_seq))) =
            (verified_authority.latest(), caller_roster_coords)
        && keypair_handle.with_lock(|kp| kp.has_signing_key())
    {
        let (expected_rev, prev_sha) = if let (Some(old_sha_hex), Some(old_rev)) =
            (prior_manifest_sha_hex.as_deref(), prior_manifest_rev)
        {
            let prev_bytes = hex::decode(old_sha_hex).map_err(|_| {
                CliError::Config("invalid hex in prior manifest current_blob_sha256_hex".to_owned())
            })?;
            let prev_arr: [u8; 32] = prev_bytes.try_into().map_err(|_| {
                CliError::Config(
                    "prior manifest current_blob_sha256_hex must be 32 bytes".to_owned(),
                )
            })?;
            (Some(old_rev), prev_arr)
        } else {
            // One-time legacy backfill: prev_blob_sha256 = [0u8; 32], adopting bumped manifest.revision.
            (None, [0u8; 32])
        };
        let signed = build_signed_blob_commitment(
            &keypair_handle,
            core_ws_id,
            &manifest_res_id,
            new_wk_version,
            new_manifest_revision,
            new_manifest_blob_name.as_str(),
            new_manifest_sha256,
            prev_sha,
            &session.user_id,
            &device_id,
            CallerCommitmentSignerCoords {
                authority_seq: latest_auth.authority_seq,
                signer_root_generation: root_gen,
                signer_roster_seq: roster_seq,
            },
        )?;
        Some((
            BlobFreshnessCommitmentInputDto::from_signed(&signed, expected_rev),
            signed,
        ))
    } else {
        None
    };

    let new_manifest_meta = backend
        .put_blob_atomic(
            &new_manifest_addr,
            BlobStream::from_bytes(new_manifest_wire),
            WriteCondition::IfNotExists,
        )
        .await?;

    // Re-verify `old_manifest_addr`'s VersionToken right before calling `POST /v1/keys/rotate`.
    verify_blob_version_unchanged_before_rotate(
        backend,
        &storage_ws_id,
        &old_blob_id_str,
        &old_manifest_version,
        &new_manifest_addr,
        &new_manifest_meta.version,
    )
    .await?;

    // Step 7: Commit atomically via `POST /v1/keys/rotate` with inline `wkek_commitment`
    // and `BlobFreshnessCommitment`.
    let commitment_input_opt = signed_new_commitment
        .as_ref()
        .map(|(c, _)| WkekEpochCommitmentInputDto::from_commitment(c));
    let blob_commitment_input_opt = signed_manifest_blob_commitment.as_ref().map(|(dto, _)| dto);
    let rotate_resp = match ctx
        .api
        .rotate_keys_checked_with_blob_commitment(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            &manifest_res_id,
            new_manifest_blob_name.as_str(),
            new_wk_version,
            Some(previous_wk_version),
            &device_id,
            &new_envelopes,
            effective_require_pq,
            commitment_input_opt.as_ref(),
            blob_commitment_input_opt,
        )
        .await
    {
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
            return Err(err);
        }
    };
    keypair_handle.purge_now();

    // Verify all echoed commitment fields strictly BEFORE persisting pins or deleting old manifest!
    let _verified_manifest_pin = verify_key_rotate_response(
        core_ws_id,
        &manifest_res_id,
        &rotate_resp,
        new_manifest_blob_name.as_str(),
        new_wk_version,
        new_manifest_revision,
        &new_manifest_sha256,
        signed_manifest_blob_commitment
            .as_ref()
            .map(|(_, signed)| signed),
    )?;

    // Step 8: Update local WorkspaceStateStore v2 pins ONLY AFTER server commit & response verification succeed!
    let committed_manifest_auth_seq = signed_manifest_blob_commitment
        .as_ref()
        .map(|(_, signed)| signed.authority_seq);
    ws_store.update_security_pin(
        core_ws_id,
        Some(new_manifest_blob_name.as_str()),
        now,
        |pin| {
            if signed_authority_active {
                update_authority_pin_fields(pin, &verified_authority);
            }
            if let Some((ref comm, ref comm_hash)) = signed_new_commitment {
                update_wkek_pin_fields(pin, comm, comm_hash);
            }
            pin.record_opened_manifest_pin(
                new_manifest_revision,
                &new_manifest_sha256_hex,
                committed_manifest_auth_seq,
                Some(new_wk_version),
            )?;
            Ok(())
        },
    )?;

    let superseded_manifest_conflict = match backend
        .delete_blob(&old_manifest_addr, Some(&old_manifest_version))
        .await
    {
        Ok(()) | Err(veil_storage::StorageError::NotFound { .. }) => false,
        Err(veil_storage::StorageError::Conflict { .. }) => {
            tracing::error!(
                workspace_id = %core_ws_id,
                opaque_blob_id = %old_blob_id_str,
                new_manifest_blob_id = %rotate_resp.current_blob_id,
                "superseded manifest blob changed concurrently after WKEK rotation commit; retaining old blob (decryptable via key_chain) for reconciliation"
            );
            true
        }
        Err(_) => {
            tracing::warn!(
                workspace_id = %core_ws_id,
                opaque_blob_id = %old_blob_id_str,
                "best-effort cleanup of superseded manifest blob failed after WKEK rotation commit"
            );
            false
        }
    };

    let output = WorkspaceRotateWkekOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        previous_wk_version,
        new_wk_version: rotate_resp.current_key_version,
        wkek_epoch_status: WKEK_EPOCH_STATUS_ACTIVE.to_owned(),
        previous_manifest_blob_id: old_blob_id_str,
        new_manifest_blob_id: rotate_resp.current_blob_id,
        manifest_revision: new_manifest_revision,
        removed_members: removed_user_ids
            .iter()
            .map(|u| u.as_str().to_owned())
            .collect(),
        wrapped_devices: target_devices.len(),
        revoked_previous_envelopes: rotate_resp.revoked_previous_envelopes,
        stored_new_envelopes: rotate_resp.stored_new_envelopes,
        superseded_manifest_conflict,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        previous_wk_version = output.previous_wk_version,
        new_wk_version = output.new_wk_version,
        wkek_epoch_status = %output.wkek_epoch_status,
        removed_members_count = output.removed_members.len(),
        wrapped_devices = output.wrapped_devices,
        "rotated workspace WKEK and updated encrypted historical key chain"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Rotated workspace WKEK:")?;
        writeln!(
            ctx.stdout,
            "  workspace_id:    {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  wk_version:      {} -> {}",
            output.previous_wk_version, output.new_wk_version
        )?;
        writeln!(
            ctx.stdout,
            "  wkek_epoch_status: {}",
            sanitize_terminal_text(&output.wkek_epoch_status)
        )?;
        writeln!(
            ctx.stdout,
            "  manifest_blob:   {} -> {}",
            sanitize_terminal_text(&output.previous_manifest_blob_id),
            sanitize_terminal_text(&output.new_manifest_blob_id)
        )?;
        if output.superseded_manifest_conflict {
            writeln!(
                ctx.stdout,
                "  warning:         superseded manifest blob changed concurrently during rotation; old blob retained (decryptable via key_chain) for reconciliation"
            )?;
        }
        writeln!(
            ctx.stdout,
            "  removed_members: {}",
            output.removed_members.len()
        )?;
        writeln!(ctx.stdout, "  wrapped_devices: {}", output.wrapped_devices)?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

/// Executes `veil workspace rotate-all --workspace-id <WS_ID> [--force] [--require-pq]`.
///
/// Eagerly rotates every team-pool document DEK whose `wk_version < current_wk_version`
/// (or ALL team-pool documents when `--force` is set) to a fresh 256-bit DEK + fresh opaque
/// blob wrapped ONCE (`O(1)`) under the workspace's latest `WKEK`, skipping `--restricted`
/// per-device documents and scrubbing all per-document RAM handles between iterations.
pub async fn rotate_all(
    ctx: &mut CommandContext<'_>,
    args: &WorkspaceRotateAllArgs,
) -> Result<WorkspaceRotateAllOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = Box::pin(rotate_all_inner(
        ctx,
        &mut session,
        args,
        &crypto_ws_id,
        &core_ws_id,
    ))
    .await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn rotate_all_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &WorkspaceRotateAllArgs,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
) -> Result<WorkspaceRotateAllOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let manifest_retrieved = ephemeral_retrieve_verified(
        ctx,
        session,
        core_ws_id,
        &manifest_res_id,
        &device_id,
        Some(CapabilityAccessMode::Editable),
    )
    .await?;
    if manifest_retrieved.capability_claim.claims.access_mode != CapabilityAccessMode::Editable {
        keypair_handle.purge_now();
        return Err(CliError::CapabilityDenied(
            "workspace capability claim is view_only; eager rotation is forbidden".to_owned(),
        ));
    }

    let active_recipient_user_ids = manifest_retrieved.active_recipient_user_ids.clone();
    let all_active_envelopes_pq_hybrid = manifest_retrieved.all_active_envelopes_pq_hybrid;
    let manifest_retrieved_for_ctx = manifest_retrieved.clone();

    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let backend = mounted.as_dyn();
    let storage_ws_id = core_ws_id.to_storage_id()?;

    let unlocked = match verify_and_unlock_workspace_epoch(
        &ctx.api,
        &ctx.store,
        session,
        core_ws_id,
        &device_id,
        manifest_retrieved,
        &keypair_handle,
        &ctx.registry,
        Some(backend),
        EpochVerificationMode::ActiveWrite {
            require_pq: args.require_pq,
        },
        true,
        ctx.require_blob_commitments,
        ctx.now(),
        MemoryLockPolicy::BestEffort,
    )
    .await
    {
        Ok(u) => u,
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err.into_cli_error());
        }
    };

    // Legacy unsigned workspace fallback for `--require-pq` member fleet check.
    if !unlocked.signed_mode && args.require_pq {
        if let Err(err) = ensure_workspace_members_pq_only(
            ctx,
            session,
            core_ws_id,
            &device_id,
            &active_recipient_user_ids,
            all_active_envelopes_pq_hybrid,
        )
        .await
        {
            unlocked.purge_secrets();
            keypair_handle.purge_now();
            return Err(err);
        }
    }

    let verified_authority = if unlocked.verified_authority_chain.is_empty() {
        None
    } else {
        let genesis_wk = unlocked
            .verified_authority_chain
            .first()
            .map(|s| s.genesis_wk_version);
        Some(VerifiedWorkspaceAuthorityChain {
            statements: unlocked.verified_authority_chain,
            hashes: unlocked.verified_authority_hashes,
            genesis_wk_version: genesis_wk,
        })
    };

    let current_wk_version = unlocked.wk_version;
    let manifest_blob_id = BlobId::new(&unlocked.manifest_blob_id)?;
    let manifest_addr = BlobAddress::new(storage_ws_id.clone(), manifest_blob_id);

    let mut mctx = UnlockedManifestContext {
        wkek_handle: unlocked.wkek_key_handle,
        wkek_buf_handle: unlocked.wkek_buf_handle,
        wk_version: current_wk_version,
        manifest_addr,
        manifest_cipher: unlocked.manifest_cipher,
        manifest_retrieved: manifest_retrieved_for_ctx,
        verified_authority,
        verified_head_commitment: unlocked.head_commitment,
        signed_mode: unlocked.signed_mode,
    };

    // Snapshot candidate (virtual_path, resource_id) entries from the verified decrypted manifest
    // and immediately purge the decrypted manifest handle.
    let manifest_handle = unlocked.manifest_handle.ok_or_else(|| {
        mctx.purge_now();
        keypair_handle.purge_now();
        CliError::Config("verified workspace manifest handle unavailable for rotate-all".to_owned())
    })?;
    let (mut last_manifest_revision, candidates) = manifest_handle.with_lock(|m| {
        let mut items = Vec::with_capacity(m.entries.len());
        for vpath in m.entries.keys() {
            if let Some(res_id) = m.custom_attributes.get(&manifest_resource_attr_key(vpath)) {
                items.push((vpath.clone(), res_id.clone()));
            }
        }
        (m.revision, items)
    });
    manifest_handle.purge_now();

    let mut rotated_documents = 0usize;
    let mut skipped_already_current = 0usize;
    let mut skipped_restricted = 0usize;
    let mut skipped_forbidden = 0usize;

    for (vpath, raw_res_id) in candidates {
        let pre_unlocked = mctx.pre_unlocked_wkek();
        let doc_res_id = ResourceId::new(&raw_res_id)?;
        let doc_retrieved = match ephemeral_retrieve_verified(
            ctx,
            session,
            core_ws_id,
            &doc_res_id,
            &device_id,
            Some(CapabilityAccessMode::Editable),
        )
        .await
        {
            Ok(r) => r,
            Err(CliError::Server { status: 404, .. }) => continue,
            Err(CliError::Server {
                status: 403,
                ref code,
                ..
            }) if is_per_document_forbidden_code(code) => {
                skipped_forbidden += 1;
                continue;
            }
            Err(err @ CliError::CapabilityDenied(_)) if err.error_code().is_none() => {
                skipped_forbidden += 1;
                continue;
            }
            Err(err) => {
                mctx.purge_now();
                keypair_handle.purge_now();
                return Err(err);
            }
        };

        if doc_retrieved.capability_claim.claims.access_mode != CapabilityAccessMode::Editable {
            skipped_forbidden += 1;
            continue;
        }

        let Some(ref wwd) = doc_retrieved.workspace_wrapped_dek else {
            skipped_restricted += 1;
            continue;
        };

        if wwd.wk_version == current_wk_version && !args.force {
            skipped_already_current += 1;
            continue;
        }

        let doc_registry = PurgeRegistry::new();
        let rotate_doc_res: Result<u64, CliError> = async {
            let current_key_version = doc_retrieved.current_key_version;
            let new_key_version = current_key_version.checked_add(1).ok_or_else(|| {
                CliError::InvalidInput("document key_version overflow during rotate-all".to_owned())
            })?;

            let old_blob_name = OpaqueBlobName::parse(&doc_retrieved.current_blob_id)?;
            let old_blob_addr =
                BlobAddress::new(storage_ws_id.clone(), BlobId::new(old_blob_name.as_str())?);
            let (old_blob_bytes, old_blob_meta) = backend
                .get_blob(&old_blob_addr)
                .await?
                .into_bytes_bounded(MAX_DOCUMENT_BLOB_BYTES)
                .await?;
            // ADR-005 §3.5.3 + zero-`.await`-while-DEK-live: verify fetched document commitment
            // STRICTLY BEFORE unwrapping the old DEK into RAM!
            verify_fetched_blob_commitment(
                &ctx.api,
                &ctx.store,
                session,
                core_ws_id,
                &doc_res_id,
                &old_blob_bytes,
                &doc_retrieved.current_blob_id,
                old_blob_meta.id.as_str(),
                &doc_retrieved,
                mctx.verified_authority.as_ref(),
                None,
                false,
                ctx.require_blob_commitments,
                ctx.now(),
            )
            .await?;

            let unwrapped = unwrap_document_dek_dual_mode(
                &ctx.api,
                &ctx.store,
                session,
                ctx.pinned_capability_key_fingerprint.as_deref(),
                backend,
                &doc_registry,
                core_ws_id,
                &doc_res_id,
                &device_id,
                &doc_retrieved,
                &keypair_handle,
                Some(&pre_unlocked),
                ctx.require_blob_commitments,
                ctx.now(),
                MemoryLockPolicy::BestEffort,
            )
            .await?;

            let existing_cipher = unwrapped.cipher_suite;
            let new_cipher: CipherSuite = args.cipher.map_or(existing_cipher, Into::into);
            let old_dek_key = PayloadKey::from_secret_buffer(unwrapped.dek)?;
            let old_dek_handle = doc_registry.register_secret(old_dek_key);

            let sealed_old = SealedBlob {
                workspace_id: crypto_ws_id.clone(),
                blob_name: old_blob_name.clone(),
                bytes: old_blob_bytes,
            };
            let open_res = old_dek_handle
                .with_lock(|key| sealed_old.open(key, doc_res_id.as_str().as_bytes()));
            old_dek_handle.purge_now();
            let (mut doc_meta, plaintext) = open_res?;

            let plaintext_handle = doc_registry.register_secret(plaintext);
            let pt_len = plaintext_handle.with_lock(|pt| {
                pt.try_as_slice()
                    .map(|s| u64::try_from(s.len()).unwrap_or(u64::MAX))
                    .map_err(CliError::from)
            })?;
            let now = ctx.now();
            doc_meta.record_revision(now.max(doc_meta.created_at), Some(pt_len))?;
            let doc_meta_handle = doc_registry.register_secret(doc_meta);

            let new_dek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
            let new_dek_key = PayloadKey::from_secret_buffer(new_dek_buf.try_clone()?)?;
            let new_dek_buf_handle = doc_registry.register_secret(new_dek_buf);
            let new_dek_key_handle = doc_registry.register_secret(new_dek_key);

            let new_blob_name = OpaqueBlobName::random();
            let new_blob_addr =
                BlobAddress::new(storage_ws_id.clone(), BlobId::new(new_blob_name.as_str())?);

            let mut new_ciphertext = Vec::new();
            doc_meta_handle.with_lock(|meta| {
                new_dek_key_handle.with_lock(|key| {
                    plaintext_handle.with_lock(|pt| {
                        let slice = pt.try_as_slice()?;
                        seal_blob_stream(
                            crypto_ws_id,
                            &new_blob_name,
                            meta,
                            new_cipher,
                            key,
                            doc_res_id.as_str().as_bytes(),
                            DEFAULT_CHUNK_SIZE,
                            Cursor::new(slice),
                            &mut new_ciphertext,
                        )
                    })
                })
            })?;
            plaintext_handle.purge_now();
            doc_meta_handle.purge_now();
            new_dek_key_handle.purge_now();

            let wrapped_dek = new_dek_buf_handle.with_lock(|dek| {
                mctx.wkek_buf_handle.with_lock(|wkek| {
                    wrap_dek_with_workspace_key_for_server(
                        dek,
                        wkek,
                        core_ws_id.as_str(),
                        doc_res_id.as_str(),
                        mctx.manifest_cipher,
                        new_cipher,
                        current_wk_version,
                        new_key_version,
                    )
                })
            })?;
            new_dek_buf_handle.purge_now();

            let (expected_doc_rev, new_doc_rev, prev_doc_sha) =
                compute_next_doc_commitment_transition(&doc_retrieved, new_key_version)?;
            let doc_blob_commitment = maybe_build_doc_blob_commitment(
                ctx,
                session,
                core_ws_id,
                &doc_res_id,
                &device_id,
                &keypair_handle,
                new_key_version,
                expected_doc_rev,
                new_doc_rev,
                new_blob_name.as_str(),
                &new_ciphertext,
                prev_doc_sha,
                mctx.verified_authority.as_ref(),
                now,
            )
            .await?;

            let new_ciphertext_sha = sha256_bytes(&new_ciphertext);
            let new_blob_meta = backend
                .put_blob_atomic(
                    &new_blob_addr,
                    BlobStream::from_bytes(new_ciphertext),
                    WriteCondition::IfNotExists,
                )
                .await?;

            // Re-verify `old_blob_addr`'s VersionToken right before `POST /v1/keys/rotate`
            // so a concurrent same-DEK edit landing mid-rotation triggers rollback + Conflict
            // instead of silent lost-update clobber.
            verify_blob_version_unchanged_before_rotate(
                backend,
                &storage_ws_id,
                old_blob_name.as_str(),
                &old_blob_meta.version,
                &new_blob_addr,
                &new_blob_meta.version,
            )
            .await?;

            let blob_comm_input = doc_blob_commitment.as_ref().map(|(dto, _, _)| dto);
            let rotate_resp = match ctx
                .api
                .rotate_workspace_wrapped_dek_with_blob_commitment(
                    &session.access_token,
                    session.step_up_token.as_ref(),
                    core_ws_id,
                    &doc_res_id,
                    new_blob_name.as_str(),
                    new_key_version,
                    Some(current_key_version),
                    &device_id,
                    &wrapped_dek,
                    blob_comm_input,
                )
                .await
            {
                Ok(resp) => resp,
                Err(err) => {
                    if err.is_definitive_server_rejection() {
                        let _ = backend
                            .delete_blob(&new_blob_addr, Some(&new_blob_meta.version))
                            .await;
                    } else {
                        tracing::warn!(
                            workspace_id = %core_ws_id,
                            resource_id = %doc_res_id,
                            opaque_blob_id = %new_blob_name,
                            "retaining staged rotated document blob because server rotation outcome was ambiguous"
                        );
                    }
                    return Err(err);
                }
            };

            verify_key_rotate_response(
                core_ws_id,
                &doc_res_id,
                &rotate_resp,
                new_blob_name.as_str(),
                new_key_version,
                new_doc_rev,
                &new_ciphertext_sha,
                doc_blob_commitment.as_ref().map(|(_, signed, _)| signed),
            )?;

            if let Some((_, _, ref doc_pin)) = doc_blob_commitment {
                let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
                persist_resource_commitment_pin(
                    &ws_store,
                    core_ws_id,
                    doc_res_id.as_str(),
                    doc_pin,
                    None,
                    now,
                )?;
            }

            let new_rev = update_workspace_manifest_with_retry(
                ctx,
                session,
                backend,
                core_ws_id,
                crypto_ws_id,
                &device_id,
                &keypair_handle,
                &mut mctx,
                now,
                |manifest| {
                    manifest.record_entry(&vpath, new_blob_name.clone())?;
                    manifest.custom_attributes.insert(
                        manifest_resource_attr_key(&vpath),
                        doc_res_id.as_str().to_owned(),
                    );
                    Ok(())
                },
            )
            .await?;

            let _ = backend
                .delete_blob(&old_blob_addr, Some(&old_blob_meta.version))
                .await;

            Ok(new_rev)
        }
        .await;

        let _ = doc_registry.on_file_close();
        match rotate_doc_res {
            Ok(rev) => {
                rotated_documents += 1;
                last_manifest_revision = rev;
            }
            Err(CliError::Server {
                status: 403,
                ref code,
                ..
            }) if is_per_document_forbidden_code(code) => {
                skipped_forbidden += 1;
            }
            Err(err) => {
                mctx.purge_now();
                keypair_handle.purge_now();
                return Err(err);
            }
        }
    }

    mctx.purge_now();
    keypair_handle.purge_now();

    let output = WorkspaceRotateAllOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        wk_version: current_wk_version,
        rotated_documents,
        skipped_already_current,
        skipped_restricted,
        skipped_forbidden,
        manifest_revision: last_manifest_revision,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        wk_version = output.wk_version,
        rotated_documents = output.rotated_documents,
        skipped_already_current = output.skipped_already_current,
        skipped_restricted = output.skipped_restricted,
        skipped_forbidden = output.skipped_forbidden,
        "completed eager workspace rotate-all"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Rotated team-pool workspace documents:")?;
        writeln!(
            ctx.stdout,
            "  workspace_id:            {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  wk_version:              {}",
            output.wk_version
        )?;
        writeln!(
            ctx.stdout,
            "  rotated_documents:       {}",
            output.rotated_documents
        )?;
        writeln!(
            ctx.stdout,
            "  skipped_already_current: {}",
            output.skipped_already_current
        )?;
        writeln!(
            ctx.stdout,
            "  skipped_restricted:      {}",
            output.skipped_restricted
        )?;
        writeln!(
            ctx.stdout,
            "  skipped_forbidden:       {}",
            output.skipped_forbidden
        )?;
        writeln!(
            ctx.stdout,
            "  manifest_revision:       {}",
            output.manifest_revision
        )?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

fn build_sorted_wkek_recipient_devices(
    devices: &[VerifiedRecipientDevice],
) -> Result<Vec<WkekRecipientDevice>, CliError> {
    let mut out = Vec::with_capacity(devices.len());
    for dev in devices {
        let dpk = dev.device_signing_pk.ok_or_else(|| {
            CliError::Config(format!(
                "recipient device `{}`/`{}` lacks Ed25519 DPK_d required for WkekEpochCommitment",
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

#[allow(clippy::too_many_arguments, clippy::unused_async)]
async fn resolve_member_root_pk_for_add_member(
    ctx: &CommandContext<'_>,
    _session: &crate::session::LocalSession,
    core_ws_id: &WorkspaceId,
    target_user_id: &UserId,
    explicit_member_root_pk_b64: Option<&str>,
    verified_authority: &crate::verification_gate::VerifiedWorkspaceAuthorityChain,
    identity_pins: &crate::identity_pins::IdentityPinsSnapshot,
    _caller_device_id: &DeviceId,
) -> Result<Ed25519VerifyingKey, CliError> {
    if let Some(raw_b64) = explicit_member_root_pk_b64 {
        let decoded = BASE64_STANDARD.decode(raw_b64.trim()).map_err(|_| {
            CliError::InvalidInput("--member-root-pk is not valid standard Base64".to_owned())
        })?;
        let vk = Ed25519VerifyingKey::try_from_slice(&decoded)?;
        if let Some(pin) = identity_pins.get_pin(ctx.api.base_url(), target_user_id)? {
            let pinned_vk = pin.verifying_key()?;
            if !constant_time_eq_digest(vk.as_bytes(), pinned_vk.as_bytes()) {
                return Err(CliError::security_code(
                    ERR_IDENTITY_KEY_MISMATCH,
                    format!(
                        "--member-root-pk for `{target_user_id}` conflicts with locally pinned identity key"
                    ),
                ));
            }
        }
        return Ok(vk);
    }

    if let Some(existing_vk) = verified_authority.member_root_pk(target_user_id.as_str())? {
        return Ok(existing_vk);
    }

    if let Some(pin) = identity_pins.get_pin(ctx.api.base_url(), target_user_id)? {
        return pin.verifying_key();
    }

    Err(CliError::InvalidInput(format!(
        "cannot add `{target_user_id}` to signed workspace `{core_ws_id}` without a verified root public key; pin them out-of-band first via `veil identity pin --user-id {target_user_id} --root-fingerprint <HEX> --root-public-key-b64 <B64>` or pass `--member-root-pk <B64>`"
    )))
}

#[allow(clippy::too_many_arguments)]
async fn share_wkek_envelopes_idempotent(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    core_ws_id: &WorkspaceId,
    manifest_res_id: &ResourceId,
    device_id: &DeviceId,
    target_user_id: &UserId,
    wk_version: u32,
    wrapped_envelopes: &[WrappedEnvelopeInputDto],
) -> Result<u64, CliError> {
    match ctx
        .api
        .share_resource_envelopes(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            manifest_res_id,
            device_id,
            wrapped_envelopes,
        )
        .await
    {
        Ok(resp) => Ok(resp.shared_envelopes),
        Err(CliError::Server {
            status: 409,
            ref code,
            ..
        }) if code == "ENVELOPE_REVOKED_AT_VERSION" => Err(revoked_envelope_readd_error(
            core_ws_id,
            target_user_id,
            wk_version,
        )),
        Err(CliError::Server {
            status: 409,
            ref code,
            ..
        }) if code == "ENVELOPE_VERSION_CONFLICT" => {
            let mut total = 0u64;
            for env in wrapped_envelopes {
                match ctx
                    .api
                    .share_resource_envelopes(
                        &session.access_token,
                        session.step_up_token.as_ref(),
                        core_ws_id,
                        manifest_res_id,
                        device_id,
                        std::slice::from_ref(env),
                    )
                    .await
                {
                    Ok(resp) => total = total.saturating_add(resp.shared_envelopes),
                    Err(CliError::Server {
                        status: 409,
                        ref code,
                        ..
                    }) if code == "ENVELOPE_VERSION_CONFLICT" => {}
                    Err(CliError::Server {
                        status: 409,
                        ref code,
                        ..
                    }) if code == "ENVELOPE_REVOKED_AT_VERSION" => {
                        return Err(revoked_envelope_readd_error(
                            core_ws_id,
                            target_user_id,
                            wk_version,
                        ));
                    }
                    Err(err) => return Err(err),
                }
            }
            Ok(total)
        }
        Err(err) => Err(err),
    }
}

fn render_add_member_output(
    ctx: &mut CommandContext<'_>,
    output: &WorkspaceAddMemberOutput,
) -> Result<(), CliError> {
    tracing::info!(
        workspace_id = %output.workspace_id,
        user_id = %output.user_id,
        wk_version = output.wk_version,
        shared_envelopes = output.shared_envelopes,
        "onboarded workspace member with O(1) WKEK wrap"
    );

    if ctx.json {
        ctx.write_json(output)?;
    } else {
        writeln!(ctx.stdout, "Onboarded workspace member (O(1) WKEK wrap):")?;
        writeln!(
            ctx.stdout,
            "  workspace_id:     {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  user_id:          {}",
            sanitize_terminal_text(&output.user_id)
        )?;
        if let Some(ref role) = output.assigned_role {
            writeln!(
                ctx.stdout,
                "  assigned_role:    {}",
                sanitize_terminal_text(role)
            )?;
        }
        writeln!(ctx.stdout, "  wk_version:       {}", output.wk_version)?;
        writeln!(
            ctx.stdout,
            "  shared_envelopes: {}",
            output.shared_envelopes
        )?;
        ctx.stdout.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use veil_storage::{NextcloudSyncBackend, NextcloudSyncConfig, StorageError};

    #[tokio::test]
    async fn verify_blob_version_unchanged_before_rotate_rolls_back_on_concurrent_write() {
        let dir = tempfile::tempdir().unwrap();
        let ws_id = veil_storage::WorkspaceId::new("ws_cli_cas_unit").unwrap();
        let backend = NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(
            dir.path().to_path_buf(),
        ))
        .unwrap();
        backend.mount_workspace(&ws_id).await.unwrap();

        let old_addr = BlobAddress::new(ws_id.clone(), BlobId::new("blob_old_v1").unwrap());
        let old_meta = backend
            .put_blob_atomic(
                &old_addr,
                BlobStream::from_bytes(b"initial-ciphertext".to_vec()),
                WriteCondition::IfNotExists,
            )
            .await
            .unwrap();

        let new_addr = BlobAddress::new(ws_id.clone(), BlobId::new("blob_new_v2").unwrap());
        let new_meta = backend
            .put_blob_atomic(
                &new_addr,
                BlobStream::from_bytes(b"uncommitted-rotated-ciphertext".to_vec()),
                WriteCondition::IfNotExists,
            )
            .await
            .unwrap();

        // Happy path: unchanged old blob version passes cleanly and keeps new_addr intact.
        verify_blob_version_unchanged_before_rotate(
            &backend,
            &ws_id,
            "blob_old_v1",
            &old_meta.version,
            &new_addr,
            &new_meta.version,
        )
        .await
        .unwrap();

        // Simulate a concurrent in-place write modifying `old_addr` before POST /v1/keys/rotate.
        backend
            .put_blob_atomic(
                &old_addr,
                BlobStream::from_bytes(b"concurrent-edit-ciphertext-longer".to_vec()),
                WriteCondition::IfMatch(old_meta.version.clone()),
            )
            .await
            .unwrap();

        let err = verify_blob_version_unchanged_before_rotate(
            &backend,
            &ws_id,
            "blob_old_v1",
            &old_meta.version,
            &new_addr,
            &new_meta.version,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, CliError::Storage(StorageError::Conflict { .. })),
            "expected StorageError::Conflict, got {err:?}"
        );

        // Uncommitted new blob MUST have been rolled back (deleted).
        let remaining = backend.list_blobs(&ws_id).await.unwrap();
        assert!(
            !remaining.iter().any(|b| b.id.as_str() == "blob_new_v2"),
            "uncommitted new blob must be deleted on VersionToken conflict"
        );
    }

    #[test]
    fn format_workspace_status_text_renders_active_stale_and_sanitizes_control_chars() {
        let active = WorkspaceStatusOutput {
            workspace_id: "ws_alpha_1".to_owned(),
            manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            manifest_blob_id: "blob_m1".to_owned(),
            wk_version: 2,
            wkek_epoch_status: WKEK_EPOCH_STATUS_ACTIVE.to_owned(),
            wkek_stale_reason: None,
            wkek_stale_since: None,
            all_active_envelopes_pq_hybrid: Some(true),
            access_mode: CapabilityAccessMode::Editable,
            manifest_revision: Some(4),
            authority_seq: None,
            authority_statement_hash_hex: None,
            genesis_wk_version: None,
            wkek_commitment_verified: None,
            wkek_commitment_hash_hex: None,
            wkek_wrap_posture: None,
        };
        let active_text = format_workspace_status_text(&active, true);
        assert!(active_text.contains("wk_version:         2"));
        assert!(active_text.contains("wkek_epoch_status:  active"));
        assert!(active_text.contains("manifest_revision:  4"));
        assert!(!active_text.contains("action_required"));

        let since = DateTime::parse_from_rfc3339("2026-12-13T13:50:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let stale_owner = WorkspaceStatusOutput {
            wkek_epoch_status: WKEK_EPOCH_STATUS_STALE.to_owned(),
            wkek_stale_reason: Some("DEVICE_REVOKED\x1b[31m\u{202e}spoof".to_owned()),
            wkek_stale_since: Some(since),
            manifest_revision: None,
            ..active.clone()
        };
        let stale_owner_text = format_workspace_status_text(&stale_owner, true);
        assert!(stale_owner_text.contains("wkek_epoch_status:  stale"));
        assert!(!stale_owner_text.contains('\x1b'));
        assert!(!stale_owner_text.contains('\u{202e}'));
        assert!(stale_owner_text.contains("\\x1b[31m\\u{202e}spoof"));
        assert!(stale_owner_text.contains("2026-12-13T13:50:00+00:00"));
        assert!(
            stale_owner_text.contains("Run `veil workspace rotate-wkek --workspace-id ws_alpha_1`")
        );
        assert!(!stale_owner_text.contains("manifest_revision"));

        let stale_viewer = WorkspaceStatusOutput {
            access_mode: CapabilityAccessMode::ViewOnly,
            ..stale_owner.clone()
        };
        let stale_viewer_text = format_workspace_status_text(&stale_viewer, false);
        assert!(stale_viewer_text.contains("access_mode:        view_only"));
        assert!(stale_viewer_text.contains(
            "Owner or Admin runs `veil workspace rotate-wkek --workspace-id ws_alpha_1`"
        ));

        // Invalid, leading-hyphen, or non-`ws_` workspace IDs must never be interpolated into a
        // copy-pasteable shell command.
        for hostile_id in [
            "ws_bad; rm -rf /",
            "--remove-member",
            "-h",
            "-x",
            "plain_id",
        ] {
            let hostile_ws = WorkspaceStatusOutput {
                workspace_id: hostile_id.to_owned(),
                ..stale_owner.clone()
            };
            let hostile_text = format_workspace_status_text(&hostile_ws, true);
            assert!(
                !hostile_text.contains("veil workspace rotate-wkek --workspace-id"),
                "hostile workspace_id `{hostile_id}` must not appear in rotate-wkek command: {hostile_text}"
            );
        }
    }
}
