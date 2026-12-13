//! Workspace creation, Nextcloud blind-storage mount, `O(1)` team onboarding
//! (`add-member`, `add-device`), WKEK rotation / member revocation (`rotate-wkek`),
//! and eager team-pool document rotation (`rotate-all`).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Cursor;

use chrono::{DateTime, Utc};
use serde::Serialize;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, DEFAULT_CHUNK_SIZE, EncryptedWorkspaceManifest, MemoryLockPolicy, OpaqueBlobName,
    PayloadKey, PurgeRegistry, SealedBlob, WorkspaceManifest, WrappedWorkspaceKeyLink,
    generate_symmetric_key, seal_blob_stream,
};
use veil_storage::{BlobAddress, BlobId, BlobStream, StorageBackend, WriteCondition};

use crate::CliStorageConfig;
use crate::capability::CapabilityAccessMode;
use crate::client::{WKEK_EPOCH_STATUS_ACTIVE, WKEK_EPOCH_STATUS_STALE, WrappedEnvelopeInputDto};
use crate::commands::documents::{
    UnlockedManifestContext, ensure_workspace_members_pq_only, update_workspace_manifest_with_retry,
};
use crate::commands::{
    CommandContext, MAX_DOCUMENT_BLOB_BYTES, MAX_MANIFEST_BLOB_BYTES, ensure_step_up,
    ephemeral_retrieve_best_available, ephemeral_retrieve_verified,
    is_safe_copy_paste_workspace_id, load_device_keystore, open_mounted_storage,
    read_blob_bounded_read_only, resolve_device_id, sanitize_terminal_text,
    sync_pending_workspace_manifest_envelope, unlock_device_keypair, unlock_device_keypair_if_v3,
};
use crate::envelope_codec::{
    RecipientDevicePublicKey, WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID,
    collect_verified_caller_active_devices, envelope_is_pq_hybrid, find_active_device_envelope,
    manifest_resource_attr_key, unwrap_document_dek_dual_mode, unwrap_workspace_key_from_server,
    wrap_dek_with_workspace_key_for_server, wrap_workspace_key_for_server,
};
use crate::error::CliError;
use crate::workspace_state::{LocalWorkspaceState, WORKSPACE_STATE_VERSION, WorkspaceStateStore};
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

    ensure_step_up(ctx, session, args.totp_stdin).await?;
    let _dpop_handle =
        unlock_device_keypair_if_v3(ctx, session, &device_id, args.passphrase_stdin)?;

    // Collect all active enrolled devices for the authenticated user so every active device
    // receives a wrapped WKEK envelope (hybrid PQ devices always receive hybrid envelopes),
    // pinning every locally present device keystore fail-closed and asserting `device_id` is
    // present and active in GET /v1/devices.
    let device_list = ctx.api.list_all_devices(&session.access_token).await?;
    let target_devices: Vec<(String, RecipientDevicePublicKey)> =
        collect_verified_caller_active_devices(
            &ctx.store,
            &session.user_id,
            &device_id,
            &device_list.devices,
            args.require_pq,
        )?
        .into_iter()
        .map(|(_, dev_id, pk)| (dev_id, pk))
        .collect();

    // Generate 256-bit WKEK inside swap-pinned SecretBuffer and register with PurgeRegistry.
    let wkek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
    let wkek_for_manifest = PayloadKey::from_secret_buffer(wkek_buf.try_clone()?)?;
    let wkek_handle = ctx.registry.register_secret(wkek_buf);
    let manifest_key_handle = ctx.registry.register_secret(wkek_for_manifest);

    // Wrap WKEK for each active device (auto-hybrid for PQ devices; fail-closed if --require-pq).
    let mut wrapped_envelopes = Vec::with_capacity(target_devices.len());
    for (target_dev_id, target_pk) in &target_devices {
        let wrapped = wkek_handle.with_lock(|wkek| {
            wrap_workspace_key_for_server(
                wkek,
                core_ws_id.as_str(),
                &session.user_id,
                target_dev_id,
                cipher_suite,
                1,
                target_pk,
                args.require_pq,
            )
        })?;
        wrapped_envelopes.push(wrapped);
    }

    // Mount ONLY this workspace in blind storage and initialize the encrypted manifest.
    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let backend = mounted.as_dyn();
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let workspace_dir = mounted.workspace_location(&storage_ws_id)?;

    let now = ctx.now();
    let manifest = WorkspaceManifest::new(crypto_ws_id.clone(), &args.name, 1, now, now)?;
    let manifest_handle = ctx.registry.register_secret(manifest);
    let manifest_wire = manifest_handle.with_lock(|m| {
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
    })?;

    // Immediately scrub WKEK and plaintext WorkspaceManifest from RAM.
    manifest_handle.purge_now();
    manifest_key_handle.purge_now();
    wkek_handle.purge_now();

    let manifest_blob_name = OpaqueBlobName::random();
    let manifest_blob_id = BlobId::new(manifest_blob_name.as_str())?;
    let manifest_addr = BlobAddress::new(storage_ws_id.clone(), manifest_blob_id.clone());
    backend
        .put_blob_atomic(
            &manifest_addr,
            BlobStream::from_bytes(manifest_wire),
            WriteCondition::IfNotExists,
        )
        .await?;

    // If the authenticated caller is a server admin, assign themselves Owner on the new workspace.
    if session.role == "admin" {
        let user_id = UserId::new(&session.user_id)?;
        let assign_res = ctx
            .api
            .assign_workspace_role(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                &user_id,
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

    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let publish_res = ctx
        .api
        .create_resource_envelopes(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            &manifest_res_id,
            manifest_blob_name.as_str(),
            1,
            &[],
            &device_id,
            &wrapped_envelopes,
        )
        .await;

    let wrapped_devices = wrapped_envelopes.len();
    let (server_synced, pending_envelopes) = match publish_res {
        Ok(_) => (true, Vec::new()),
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
    let local_state = LocalWorkspaceState {
        version: WORKSPACE_STATE_VERSION,
        workspace_id: core_ws_id.as_str().to_owned(),
        manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
        manifest_blob_id: Some(manifest_blob_name.as_str().to_owned()),
        mounted_at: now,
        pending_wkek_envelopes: pending_envelopes,
    };
    ws_store.save(core_ws_id, &local_state)?;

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
    crypto_ws_id: &veil_crypto::WorkspaceId,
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

    let manifest_revision = if storage_configured {
        let Some(handle) = keypair_handle else {
            return Err(CliError::Config(
                "local device keypair handle unavailable for manifest inspection".to_owned(),
            ));
        };

        let unwrap_res = (|| {
            let manifest_env = find_active_device_envelope(
                &retrieved.envelopes,
                device_id.as_str(),
                retrieved.current_key_version,
            )?;
            handle.with_lock(|kp| {
                unwrap_workspace_key_from_server(
                    manifest_env,
                    kp,
                    core_ws_id.as_str(),
                    device_id.as_str(),
                    retrieved.current_key_version,
                    MemoryLockPolicy::BestEffort,
                )
            })
        })();
        handle.purge_now();
        let (wkek_buf, _manifest_cipher) = unwrap_res?;

        let wkek_key = PayloadKey::from_secret_buffer(wkek_buf)?;
        let wkek_handle = ctx.registry.register_secret(wkek_key);

        let rev_res: Result<Option<u64>, CliError> = async {
            let manifest_blob_id = BlobId::new(&retrieved.current_blob_id)?;
            let Some(manifest_bytes) = read_blob_bounded_read_only(
                ctx,
                core_ws_id,
                &manifest_blob_id,
                MAX_MANIFEST_BLOB_BYTES,
            )
            .await?
            else {
                return Ok(None);
            };
            let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
            let manifest = wkek_handle.with_lock(|key| {
                encrypted.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)
            })?;
            let manifest_handle = ctx.registry.register_secret(manifest);
            let rev = manifest_handle.with_lock(|m| m.revision);
            manifest_handle.purge_now();
            Ok(Some(rev))
        }
        .await;
        wkek_handle.purge_now();
        rev_res?
    } else {
        if let Some(handle) = keypair_handle {
            handle.purge_now();
        }
        None
    };

    let caller_can_rotate = retrieved.caller_can_rotate_wkek();
    let output = WorkspaceStatusOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        manifest_resource_id: retrieved.resource_id,
        manifest_blob_id: retrieved.current_blob_id,
        wk_version: retrieved.current_key_version,
        wkek_epoch_status: retrieved
            .wkek_epoch_status
            .unwrap_or_else(|| WKEK_EPOCH_STATUS_ACTIVE.to_owned()),
        wkek_stale_reason: retrieved.wkek_stale_reason,
        wkek_stale_since: retrieved.wkek_stale_since,
        all_active_envelopes_pq_hybrid: retrieved.all_active_envelopes_pq_hybrid,
        access_mode: retrieved.capability_claim.claims.access_mode,
        manifest_revision,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        wk_version = output.wk_version,
        wkek_epoch_status = %output.wkek_epoch_status,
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

        // Only assign the workspace-level role up front when the target user does not already hold
        // an active workspace role (required so device-key lookup and manifest share succeed).
        // For users who already hold an active workspace role (e.g., upgrading `viewer` -> `editor`),
        // defer the role update until after wrap+share succeeds so a downstream failure never leaves
        // their pre-existing role modified or revoked.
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
                Err(err) if err.http_status() == Some(409) => {}
                Err(err) => {
                    keypair_handle.purge_now();
                    return Err(err);
                }
            }
        }
    }

    let wrap_and_share_res: Result<(u32, Vec<String>, u64), CliError> = async {
        let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
        let recipient_keys_resp = ctx
            .api
            .get_all_user_device_public_keys(
                &session.access_token,
                session.step_up_token.as_ref(),
                target_user_id,
                core_ws_id,
                Some(&manifest_res_id),
                &device_id,
            )
            .await?;

        let mut target_devices: Vec<(String, RecipientDevicePublicKey)> = Vec::new();
        for dev in &recipient_keys_resp.devices {
            if dev.status == "active" {
                let pk = RecipientDevicePublicKey::from_user_device_dto(dev)?;
                target_devices.push((dev.device_id.clone(), pk));
            }
        }
        if target_devices.is_empty() {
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
        let wk_version = retrieved.current_key_version;
        let caller_env =
            find_active_device_envelope(&retrieved.envelopes, device_id.as_str(), wk_version)?;

        let (wkek_buf, cipher_suite) = keypair_handle.with_lock(|kp| {
            unwrap_workspace_key_from_server(
                caller_env,
                kp,
                core_ws_id.as_str(),
                device_id.as_str(),
                wk_version,
                MemoryLockPolicy::BestEffort,
            )
        })?;

        let wkek_handle = ctx.registry.register_secret(wkek_buf);

        // O(1) wrapping: wrap WKEK ONCE per active device of the new member.
        let mut wrapped_envelopes: Vec<WrappedEnvelopeInputDto> =
            Vec::with_capacity(target_devices.len());
        for (rec_dev_id, rec_pk) in &target_devices {
            let wrapped = wkek_handle.with_lock(|wkek| {
                wrap_workspace_key_for_server(
                    wkek,
                    core_ws_id.as_str(),
                    target_user_id.as_str(),
                    rec_dev_id,
                    cipher_suite,
                    wk_version,
                    rec_pk,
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

        let shared_envelopes = match ctx
            .api
            .share_resource_envelopes(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                &manifest_res_id,
                &device_id,
                &wrapped_envelopes,
            )
            .await
        {
            Ok(resp) => resp.shared_envelopes,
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
            Err(CliError::Server {
                status: 409,
                ref code,
                ..
            }) if code == "ENVELOPE_VERSION_CONFLICT" => {
                // Idempotent fallback when a subset of target devices already holds an active WKEK at wk_version.
                let mut total = 0u64;
                for env in &wrapped_envelopes {
                    match ctx
                        .api
                        .share_resource_envelopes(
                            &session.access_token,
                            session.step_up_token.as_ref(),
                            core_ws_id,
                            &manifest_res_id,
                            &device_id,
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
                total
            }
            Err(err) => return Err(err),
        };

        let wrapped_device_ids: Vec<String> =
            target_devices.into_iter().map(|(id, _)| id).collect();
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

    let mut candidate_devices: Vec<(String, RecipientDevicePublicKey)> = Vec::new();
    if target_user_id.as_str() == session.user_id.as_str() {
        let own_devices = ctx.api.list_all_devices(&session.access_token).await?;
        for (_, dev_id, pk) in collect_verified_caller_active_devices(
            &ctx.store,
            &session.user_id,
            &device_id,
            &own_devices.devices,
            false,
        )? {
            candidate_devices.push((dev_id, pk));
        }
    } else {
        let user_devices = ctx
            .api
            .get_all_user_device_public_keys(
                &session.access_token,
                session.step_up_token.as_ref(),
                &target_user_id,
                core_ws_id,
                Some(&manifest_res_id),
                &device_id,
            )
            .await?;
        for dev in &user_devices.devices {
            if dev.status == "active" {
                let pk = RecipientDevicePublicKey::from_user_device_dto(dev)?;
                candidate_devices.push((dev.device_id.clone(), pk));
            }
        }
    }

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

    let retrieved =
        ephemeral_retrieve_verified(ctx, session, core_ws_id, &manifest_res_id, &device_id, None)
            .await?;
    let wk_version = retrieved.current_key_version;
    let caller_env =
        find_active_device_envelope(&retrieved.envelopes, device_id.as_str(), wk_version)?;

    let (wkek_buf, cipher_suite) = keypair_handle.with_lock(|kp| {
        unwrap_workspace_key_from_server(
            caller_env,
            kp,
            core_ws_id.as_str(),
            device_id.as_str(),
            wk_version,
            MemoryLockPolicy::BestEffort,
        )
    })?;

    let wkek_handle = ctx.registry.register_secret(wkek_buf);

    let mut prepared: Vec<(String, WrappedEnvelopeInputDto)> =
        Vec::with_capacity(candidate_devices.len());
    for (rec_dev_id, rec_pk) in &candidate_devices {
        let wrapped = wkek_handle.with_lock(|wkek| {
            wrap_workspace_key_for_server(
                wkek,
                core_ws_id.as_str(),
                target_user_id.as_str(),
                rec_dev_id,
                cipher_suite,
                wk_version,
                rec_pk,
                args.require_pq,
            )
        })?;
        prepared.push((rec_dev_id.clone(), wrapped));
    }
    wkek_handle.purge_now();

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

async fn collect_rotate_wkek_target_devices(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    core_ws_id: &WorkspaceId,
    manifest_res_id: &ResourceId,
    caller_device_id: &DeviceId,
    removed_set: &BTreeSet<String>,
    require_pq: bool,
) -> Result<Vec<(String, String, RecipientDevicePublicKey)>, CliError> {
    let roles_resp = ctx
        .api
        .list_workspace_roles(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            false,
        )
        .await?;

    let mut remaining_member_ids = BTreeSet::new();
    for assignment in &roles_resp.roles {
        if assignment.resource_id.is_none()
            && assignment.revoked_at.is_none()
            && !removed_set.contains(&assignment.user_id)
        {
            remaining_member_ids.insert(assignment.user_id.clone());
        }
    }
    remaining_member_ids.insert(session.user_id.clone());

    let mut seen_devices = BTreeSet::new();
    let mut target_devices: Vec<(String, String, RecipientDevicePublicKey)> = Vec::new();

    // Always include all active devices of the authenticated caller, verifying any locally
    // present device keystore fail-closed and asserting `caller_device_id` is active.
    let own_devices = ctx.api.list_all_devices(&session.access_token).await?;
    for (uid, dev_id, pk) in collect_verified_caller_active_devices(
        &ctx.store,
        &session.user_id,
        caller_device_id,
        &own_devices.devices,
        require_pq,
    )? {
        seen_devices.insert(dev_id.clone());
        target_devices.push((uid, dev_id, pk));
    }

    for member_uid_str in &remaining_member_ids {
        if member_uid_str == &session.user_id {
            continue;
        }
        let member_uid = UserId::new(member_uid_str)?;
        match ctx
            .api
            .get_all_user_device_public_keys(
                &session.access_token,
                session.step_up_token.as_ref(),
                &member_uid,
                core_ws_id,
                Some(manifest_res_id),
                caller_device_id,
            )
            .await
        {
            Ok(resp) => {
                for dev in &resp.devices {
                    if dev.status == "active" {
                        let _ = DeviceId::new(&dev.device_id)?;
                        if seen_devices.insert(dev.device_id.clone()) {
                            let pk = RecipientDevicePublicKey::from_user_device_dto(dev)?;
                            pk.ensure_pq_if_required(&dev.device_id, require_pq)?;
                            target_devices.push((dev.user_id.clone(), dev.device_id.clone(), pk));
                        }
                    }
                }
            }
            Err(CliError::Server { status: 404, .. }) => {
                // Member no longer in workspace; do not wrap new WKEK for them.
            }
            Err(err) => return Err(err),
        }
    }

    if target_devices.is_empty() {
        return Err(CliError::Config(
            "no active enrolled devices available to wrap rotated WKEK".to_owned(),
        ));
    }

    Ok(target_devices)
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

    // Step 1 (Pre-flight): When revoking workspace members (`--remove-member`), validate
    // remaining workspace members' active device keys (and local keystore pins + `--require-pq`)
    // BEFORE calling `revoke_workspace_role` so a `--require-pq` or key-verification failure
    // NEVER leaves members partially revoked.
    if !removed_user_ids.is_empty()
        && let Err(err) = collect_rotate_wkek_target_devices(
            ctx,
            session,
            core_ws_id,
            &manifest_res_id,
            &device_id,
            removed_set,
            args.require_pq,
        )
        .await
    {
        keypair_handle.purge_now();
        return Err(err);
    }

    // Step 2: Revoke each removed member's workspace role & WKEK envelopes.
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

    // Step 3: Retrieve current manifest envelope & unwrap old WKEK.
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

    // Step 3b (M-3): Refresh remaining active workspace members' active devices (strictly
    // excluding removed members, with local keystore pinning and `--require-pq` re-verified)
    // STRICTLY BEFORE unwrapping `old_wkek`, downloading/decrypting the manifest, or generating
    // `new_wkek` so ZERO network `.await` points occur while plaintext WKEK material is live.
    let target_devices = collect_rotate_wkek_target_devices(
        ctx,
        session,
        core_ws_id,
        &manifest_res_id,
        &device_id,
        removed_set,
        args.require_pq,
    )
    .await?;

    // Step 4: Mount blind storage & download current encrypted WorkspaceManifest blob BEFORE
    // unwrapping `old_wkek` or generating `new_wkek`.
    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let backend = mounted.as_dyn();
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let old_manifest_blob_id = BlobId::new(&retrieved.current_blob_id)?;
    let old_manifest_addr = BlobAddress::new(storage_ws_id.clone(), old_manifest_blob_id);

    let (old_manifest_bytes, old_manifest_meta) = backend
        .get_blob(&old_manifest_addr)
        .await?
        .into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES)
        .await?;

    // Step 5 (Synchronous zero-await crypto critical section — M-3):
    // Unwrap old_wkek -> decrypt manifest -> generate new_wkek -> wrap chain link -> seal
    // manifest -> wrap new_wkek for every preflighted device -> purge all plaintext WKEK material.
    let caller_env = find_active_device_envelope(
        &retrieved.envelopes,
        device_id.as_str(),
        previous_wk_version,
    )?;
    let (old_wkek_buf, existing_manifest_cipher) = keypair_handle.with_lock(|kp| {
        unwrap_workspace_key_from_server(
            caller_env,
            kp,
            core_ws_id.as_str(),
            device_id.as_str(),
            previous_wk_version,
            MemoryLockPolicy::BestEffort,
        )
    })?;

    let new_manifest_cipher: CipherSuite = args.cipher.map_or(existing_manifest_cipher, Into::into);

    let old_wkek_key = PayloadKey::from_secret_buffer(old_wkek_buf.try_clone()?)?;
    let old_wkek_buf_handle = ctx.registry.register_secret(old_wkek_buf);
    let old_wkek_key_handle = ctx.registry.register_secret(old_wkek_key);

    let old_encrypted_manifest = EncryptedWorkspaceManifest::from_bytes(&old_manifest_bytes)?;
    let manifest = old_wkek_key_handle.with_lock(|key| {
        old_encrypted_manifest.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)
    })?;
    old_wkek_key_handle.purge_now();
    let manifest_handle = ctx.registry.register_secret(manifest);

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

    let now = ctx.now();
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
    for (rec_user_id, rec_dev_id, rec_pk) in &target_devices {
        let wrapped = new_wkek_buf_handle.with_lock(|new_wkek| {
            wrap_workspace_key_for_server(
                new_wkek,
                core_ws_id.as_str(),
                rec_user_id,
                rec_dev_id,
                new_manifest_cipher,
                new_wk_version,
                rec_pk,
                args.require_pq,
            )
        });
        match wrapped {
            Ok(env) => new_envelopes.push(env),
            Err(err) => {
                new_wkek_buf_handle.purge_now();
                return Err(err);
            }
        }
    }
    new_wkek_buf_handle.purge_now();

    // Step 6: Write updated manifest blob under a fresh opaque blob ID (`IfNotExists`).
    let new_manifest_blob_name = OpaqueBlobName::random();
    let new_manifest_blob_id = BlobId::new(new_manifest_blob_name.as_str())?;
    let new_manifest_addr = BlobAddress::new(storage_ws_id.clone(), new_manifest_blob_id);

    let new_manifest_meta = backend
        .put_blob_atomic(
            &new_manifest_addr,
            BlobStream::from_bytes(new_manifest_wire),
            WriteCondition::IfNotExists,
        )
        .await?;

    // Re-verify `old_manifest_addr`'s VersionToken right before calling `POST /v1/keys/rotate`
    // so any concurrent manifest update landing mid-rotation fails closed instead of silently
    // clobbering newly added/updated workspace entries.
    verify_blob_version_unchanged_before_rotate(
        backend,
        &storage_ws_id,
        &retrieved.current_blob_id,
        &old_manifest_meta.version,
        &new_manifest_addr,
        &new_manifest_meta.version,
    )
    .await?;

    // Step 7: Commit atomically via `POST /v1/keys/rotate` on `res_workspace_manifest`;
    // delete new uncommitted manifest blob ONLY on definitive server rejection!
    let rotate_resp = match ctx
        .api
        .rotate_keys_checked_with_options(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            &manifest_res_id,
            new_manifest_blob_name.as_str(),
            new_wk_version,
            Some(previous_wk_version),
            &device_id,
            &new_envelopes,
            args.require_pq,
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

    // Step 8: Update local WorkspaceStateStore and delete superseded manifest blob only AFTER commit.
    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let updated_state = match ws_store.load_optional(core_ws_id)? {
        Some(mut st) => {
            st.manifest_blob_id = Some(new_manifest_blob_name.as_str().to_owned());
            st
        }
        None => LocalWorkspaceState {
            version: WORKSPACE_STATE_VERSION,
            workspace_id: core_ws_id.as_str().to_owned(),
            manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
            manifest_blob_id: Some(new_manifest_blob_name.as_str().to_owned()),
            mounted_at: now,
            pending_wkek_envelopes: Vec::new(),
        },
    };
    let _ = ws_store.save(core_ws_id, &updated_state);
    let superseded_manifest_conflict = match backend
        .delete_blob(&old_manifest_addr, Some(&old_manifest_meta.version))
        .await
    {
        Ok(()) | Err(veil_storage::StorageError::NotFound { .. }) => false,
        Err(veil_storage::StorageError::Conflict { .. }) => {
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

    let output = WorkspaceRotateWkekOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        previous_wk_version,
        new_wk_version: rotate_resp.current_key_version,
        wkek_epoch_status: WKEK_EPOCH_STATUS_ACTIVE.to_owned(),
        previous_manifest_blob_id: retrieved.current_blob_id,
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
    let res = rotate_all_inner(ctx, &mut session, args, &crypto_ws_id, &core_ws_id).await;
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

    let current_wk_version = manifest_retrieved.current_key_version;
    let manifest_env = find_active_device_envelope(
        &manifest_retrieved.envelopes,
        device_id.as_str(),
        current_wk_version,
    )?;
    if args.require_pq {
        if !envelope_is_pq_hybrid(manifest_env)? {
            keypair_handle.purge_now();
            return Err(CliError::CapabilityDenied(format!(
                "workspace `{core_ws_id}` active WKEK envelope uses classical `{}` which is rejected under `--require-pq`; run `veil workspace rotate-wkek --workspace-id {core_ws_id} --require-pq` first",
                manifest_env.wrap_algorithm
            )));
        }
        if let Err(err) = ensure_workspace_members_pq_only(
            ctx,
            session,
            core_ws_id,
            &device_id,
            &manifest_retrieved.active_recipient_user_ids,
            manifest_retrieved.all_active_envelopes_pq_hybrid,
        )
        .await
        {
            keypair_handle.purge_now();
            return Err(err);
        }
    }
    let (wkek_buf, manifest_cipher) = keypair_handle.with_lock(|kp| {
        unwrap_workspace_key_from_server(
            manifest_env,
            kp,
            core_ws_id.as_str(),
            device_id.as_str(),
            current_wk_version,
            MemoryLockPolicy::BestEffort,
        )
    })?;

    let wkek_key = PayloadKey::from_secret_buffer(wkek_buf.try_clone()?)?;
    let wkek_handle = ctx.registry.register_secret(wkek_key);
    let wkek_buf_handle = ctx.registry.register_secret(wkek_buf);

    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let backend = mounted.as_dyn();
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let manifest_blob_id = BlobId::new(&manifest_retrieved.current_blob_id)?;
    let manifest_addr = BlobAddress::new(storage_ws_id.clone(), manifest_blob_id);

    let mctx = UnlockedManifestContext {
        wkek_handle,
        wkek_buf_handle,
        wk_version: current_wk_version,
        manifest_addr,
        manifest_cipher,
    };

    // Snapshot candidate (virtual_path, resource_id) entries and immediately purge decrypted manifest.
    let (manifest_bytes, _) = backend
        .get_blob(&mctx.manifest_addr)
        .await?
        .into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES)
        .await?;
    let encrypted_manifest = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
    let opened_manifest = mctx.wkek_handle.with_lock(|key| {
        encrypted_manifest.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)
    })?;
    let manifest_handle = ctx.registry.register_secret(opened_manifest);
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

    let pre_unlocked = mctx.pre_unlocked_wkek();
    let mut rotated_documents = 0usize;
    let mut skipped_already_current = 0usize;
    let mut skipped_restricted = 0usize;
    let mut skipped_forbidden = 0usize;

    for (vpath, raw_res_id) in candidates {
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
            Err(CliError::CapabilityDenied(_)) => {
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
                ctx.now(),
                MemoryLockPolicy::BestEffort,
            )
            .await?;

            let existing_cipher = unwrapped.cipher_suite;
            let new_cipher: CipherSuite = args.cipher.map_or(existing_cipher, Into::into);
            let old_dek_key = PayloadKey::from_secret_buffer(unwrapped.dek)?;
            let old_dek_handle = doc_registry.register_secret(old_dek_key);

            let old_blob_name = OpaqueBlobName::parse(&doc_retrieved.current_blob_id)?;
            let old_blob_addr =
                BlobAddress::new(storage_ws_id.clone(), BlobId::new(old_blob_name.as_str())?);
            let (old_blob_bytes, old_blob_meta) = backend
                .get_blob(&old_blob_addr)
                .await?
                .into_bytes_bounded(MAX_DOCUMENT_BLOB_BYTES)
                .await?;
            let sealed_old = SealedBlob {
                workspace_id: crypto_ws_id.clone(),
                blob_name: old_blob_name.clone(),
                bytes: old_blob_bytes,
            };
            let (mut doc_meta, plaintext) = old_dek_handle
                .with_lock(|key| sealed_old.open(key, doc_res_id.as_str().as_bytes()))?;
            old_dek_handle.purge_now();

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

            if let Err(err) = ctx
                .api
                .rotate_workspace_wrapped_dek(
                    &session.access_token,
                    session.step_up_token.as_ref(),
                    core_ws_id,
                    &doc_res_id,
                    new_blob_name.as_str(),
                    new_key_version,
                    Some(current_key_version),
                    &device_id,
                    &wrapped_dek,
                )
                .await
            {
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

            let new_rev = update_workspace_manifest_with_retry(
                backend,
                &doc_registry,
                crypto_ws_id,
                &mctx,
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
