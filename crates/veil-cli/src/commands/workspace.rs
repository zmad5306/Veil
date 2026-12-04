//! Workspace creation and Nextcloud blind-storage mount subcommands
//! (`veil workspace create`, `veil workspace mount`).

use serde::Serialize;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, EncryptedWorkspaceManifest, MemoryLockPolicy, OpaqueBlobName, PayloadKey,
    WorkspaceManifest, generate_symmetric_key,
};
use veil_storage::{BlobAddress, BlobId, BlobStream, StorageBackend as _, WriteCondition};

use crate::commands::{
    CommandContext, ensure_step_up, load_device_keystore, open_mounted_nextcloud,
    resolve_device_id, sync_pending_workspace_manifest_envelope,
};
use crate::envelope_codec::{
    WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID, decode_x25519_public_key_b64,
    wrap_algorithm_for_cipher, wrap_workspace_key_for_server,
};
use crate::error::CliError;
use crate::workspace_state::{LocalWorkspaceState, WORKSPACE_STATE_VERSION, WorkspaceStateStore};
use crate::{WorkspaceCreateArgs, WorkspaceMountArgs};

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
/// the user's active enrolled X25519 device key(s), initializes and seals the encrypted
/// [`WorkspaceManifest`] into `NextcloudSyncBackend`, publishes the wrapped WKEK envelope
/// to `veil-server` when authorized, and purges all plaintext/key buffers before exit.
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
    let wrap_alg = wrap_algorithm_for_cipher(cipher_suite);

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = create_inner(
        ctx,
        &mut session,
        args,
        &crypto_ws_id,
        &core_ws_id,
        cipher_suite,
        wrap_alg,
    )
    .await;
    session.purge();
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
    wrap_alg: veil_crypto::KeyWrapAlgorithm,
) -> Result<WorkspaceCreateOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keystore = load_device_keystore(ctx, session, &device_id)?;
    let local_pubkey = keystore.public_key()?;

    ensure_step_up(ctx, session, args.totp_stdin).await?;

    // Collect all active enrolled devices for the authenticated user so every active device
    // receives a wrapped WKEK envelope.
    let device_list = ctx.api.list_devices(&session.access_token).await?;
    let mut target_devices: Vec<(String, veil_crypto::X25519PublicKey)> = Vec::new();
    for dev in &device_list.devices {
        if dev.status == "active" {
            let pk = decode_x25519_public_key_b64(&dev.public_key_b64)?;
            target_devices.push((dev.device_id.clone(), pk));
        }
    }
    if !target_devices
        .iter()
        .any(|(id, _)| id == device_id.as_str())
    {
        target_devices.push((device_id.as_str().to_owned(), local_pubkey));
    }

    // Generate 256-bit WKEK inside swap-pinned SecretBuffer and register with PurgeRegistry.
    let wkek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
    let wkek_for_manifest = PayloadKey::from_secret_buffer(wkek_buf.try_clone()?)?;
    let wkek_handle = ctx.registry.register_secret(wkek_buf);
    let manifest_key_handle = ctx.registry.register_secret(wkek_for_manifest);

    // Wrap WKEK for each active device using WorkspaceKeyEnvelope::wrap.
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
                wrap_alg,
                target_pk,
            )
        })?;
        wrapped_envelopes.push(wrapped);
    }
    let caller_wrapped_env = wrapped_envelopes
        .iter()
        .find(|env| env.recipient_device_id == device_id.as_str())
        .cloned()
        .ok_or_else(|| {
            CliError::Config("active device was missing from wrapped WKEK batch".to_owned())
        })?;

    // Mount ONLY this workspace in NextcloudSyncBackend and initialize the encrypted manifest.
    let backend = open_mounted_nextcloud(ctx, core_ws_id).await?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let workspace_dir = backend.workspace_dir(&storage_ws_id).ok_or_else(|| {
        CliError::Config("mounted workspace directory could not be resolved".to_owned())
    })?;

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

    let (server_synced, pending_env) = match publish_res {
        Ok(_) => (true, None),
        Err(CliError::Server {
            status: 403,
            ref code,
            ..
        }) if code == "NO_ROLE_ASSIGNMENT" => (false, Some(caller_wrapped_env)),
        Err(err) => {
            let _ = backend.delete_blob(&manifest_addr, None).await;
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
        pending_wkek_envelope: pending_env,
    };
    ws_store.save(core_ws_id, &local_state)?;

    let output = WorkspaceCreateOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
        manifest_blob_id: manifest_blob_name.as_str().to_owned(),
        cipher_suite: cipher_suite.as_str().to_owned(),
        workspace_dir: workspace_dir.display().to_string(),
        key_version: 1,
        wrapped_devices: wrapped_envelopes.len(),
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
            output.workspace_id
        )?;
        writeln!(
            ctx.stdout,
            "  manifest_resource_id: {}",
            output.manifest_resource_id
        )?;
        writeln!(
            ctx.stdout,
            "  manifest_blob_id:     {}",
            output.manifest_blob_id
        )?;
        writeln!(
            ctx.stdout,
            "  cipher_suite:         {}",
            output.cipher_suite
        )?;
        writeln!(
            ctx.stdout,
            "  workspace_dir:        {}",
            output.workspace_dir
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
    let _ = ctx.registry.on_file_close();
    res
}

async fn mount_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &WorkspaceMountArgs,
    core_ws_id: &WorkspaceId,
) -> Result<WorkspaceMountOutput, CliError> {
    let backend = open_mounted_nextcloud(ctx, core_ws_id).await?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let workspace_dir = backend.workspace_dir(&storage_ws_id).ok_or_else(|| {
        CliError::Config("mounted workspace directory could not be resolved".to_owned())
    })?;

    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let existing = ws_store.load_optional(core_ws_id)?;
    let mut pending_synced = false;

    if existing
        .as_ref()
        .is_some_and(|st| st.pending_wkek_envelope.is_some())
    {
        let device_id: DeviceId = resolve_device_id(session, args.device_id.as_deref())?;
        ensure_step_up(ctx, session, args.totp_stdin).await?;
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
            pending_wkek_envelope: None,
        },
    };
    ws_store.save(core_ws_id, &updated)?;

    let output = WorkspaceMountOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        manifest_resource_id: WORKSPACE_MANIFEST_RESOURCE_ID.to_owned(),
        workspace_dir: workspace_dir.display().to_string(),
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
            output.workspace_id
        )?;
        writeln!(
            ctx.stdout,
            "  workspace_dir:        {}",
            output.workspace_dir
        )?;
        writeln!(
            ctx.stdout,
            "  manifest_resource_id: {}",
            output.manifest_resource_id
        )?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}
