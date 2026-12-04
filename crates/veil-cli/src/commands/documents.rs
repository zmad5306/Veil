//! End-to-end zero-knowledge document workflow subcommands:
//! `veil encrypt`, `veil list`, `veil open`, `veil update`, and `veil share`.
//!
//! # Zero-Knowledge & Memory Hygiene Guarantees
//! - Every command runs under a scoped [`veil_crypto::PurgeRegistry`] and calls
//!   `on_file_close()` on both success and error paths so unwrapped DEKs, WKEKs,
//!   X25519 private keys, `DocumentMetadata`, `WorkspaceManifest`, and
//!   `ZeroizingPlaintext` buffers are deterministically scrubbed before exit.
//! - Plaintext temporary files are NEVER created inside the Nextcloud sync
//!   directory or OS temp directory.
//! - Every `open`, `update`, `list`, `encrypt`, and `share` retrieval offline-verifies
//!   the server's RFC 8032 Ed25519 `SignedCapabilityClaim` signature, expiry,
//!   and single-use anti-replay nonce before using any key material.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, DEFAULT_CHUNK_SIZE, DocumentMetadata, EncryptedWorkspaceManifest,
    MemoryLockPolicy, OpaqueBlobName, PayloadKey, SealedBlob, WorkspaceManifest,
    decrypt_sealed_blob_metadata, generate_symmetric_key, seal_blob_stream,
};
use veil_storage::{
    BlobAddress, BlobHydrationState, BlobId, BlobMetadata, BlobStream, StorageBackend as _,
    WriteCondition,
};

use crate::capability::CapabilityAccessMode;
use crate::client::{WrappedEnvelopeInputDto, WrappedKeyEnvelopeDto};
use crate::commands::{
    CommandContext, ensure_step_up, ephemeral_retrieve_verified, open_mounted_nextcloud,
    resolve_device_id, sync_pending_workspace_manifest_envelope, unlock_device_keypair,
};
use crate::envelope_codec::{
    WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID, decode_x25519_public_key_b64,
    unwrap_file_dek_from_server, unwrap_workspace_key_from_server, wrap_algorithm_for_cipher,
    wrap_file_dek_for_server, wrap_workspace_key_for_server,
};
use crate::error::CliError;
use crate::session::write_secure_file_atomic;
use crate::{EncryptArgs, ListArgs, OpenArgs, ShareArgs, UpdateArgs};

/// Non-secret summary emitted by `veil encrypt`.
#[derive(Debug, Clone, Serialize)]
pub struct EncryptOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier registered on `veil-server`.
    pub resource_id: String,
    /// Opaque encrypted blob identifier stored in `NextcloudSyncBackend`.
    pub opaque_blob_id: String,
    /// Payload AEAD cipher suite.
    pub cipher_suite: String,
    /// Initial monotonic resource key version (`1`).
    pub key_version: u32,
    /// Ciphertext byte length written to blind storage.
    pub ciphertext_bytes: u64,
    /// Number of active device wrapped envelopes published to `veil-server`.
    pub stored_envelopes: u64,
    /// Updated encrypted workspace manifest revision (`None` if workspace has no manifest).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_revision: Option<u64>,
}

/// Entry displayed by `veil list` combining decrypted workspace manifest paths with
/// VFS-safe blind storage metadata.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceListEntry {
    /// Decrypted client-side virtual document path.
    pub virtual_path: String,
    /// Associated opaque resource identifier (if tracked in the workspace manifest).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Opaque encrypted blob identifier in blind storage.
    pub opaque_blob_id: String,
    /// Ciphertext size in bytes reported by blind storage metadata (0 if missing).
    pub size_bytes: u64,
    /// VFS local materialization posture (`hydrated`, `dehydrated_placeholder`, or `missing`).
    pub hydration: String,
    /// Normalized sync/conflict status (`synced`, `conflict`, or `missing_on_storage`).
    pub sync_status: String,
    /// Opaque conflict sibling blob IDs observed on disk, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_blobs: Vec<String>,
}

/// Summary emitted by `veil list`.
#[derive(Debug, Clone, Serialize)]
pub struct ListOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Decrypted client-side workspace display name.
    pub display_name: String,
    /// Monotonic workspace manifest revision.
    pub manifest_revision: u64,
    /// Opaque blob identifier storing the encrypted workspace manifest.
    pub manifest_blob_id: String,
    /// Verified capability access mode granted by `veil-server` for the manifest.
    pub access_mode: CapabilityAccessMode,
    /// Decrypted virtual document entries correlated with VFS-safe blind storage metadata.
    pub entries: Vec<WorkspaceListEntry>,
    /// Any opaque blobs on storage not indexed in the workspace manifest (excluding the manifest itself).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unindexed_blobs: Vec<String>,
}

/// Inspection summary emitted by `veil open`.
#[derive(Debug, Clone, Serialize)]
pub struct OpenOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Opaque blob identifier fetched from blind storage.
    pub opaque_blob_id: String,
    /// Monotonic key version authenticated by the server capability claim.
    pub key_version: u32,
    /// Payload AEAD cipher suite used for the blob.
    pub cipher_suite: String,
    /// Verified Ed25519 capability claim identifier.
    pub claim_id: Uuid,
    /// Verified server Ed25519 key identifier.
    pub server_key_id: String,
    /// Enforced client access mode from the verified capability claim.
    pub access_mode: CapabilityAccessMode,
    /// Whether watermarking is mandated by policy.
    pub watermark_required: bool,
    /// Optional non-secret watermark label mandated by policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watermark_label: Option<String>,
    /// Decrypted original filename from `DocumentMetadata`.
    pub original_filename: String,
    /// Decrypted virtual path from `DocumentMetadata`.
    pub virtual_path: String,
    /// Decrypted MIME rendering hint from `DocumentMetadata`.
    pub mime_hint: String,
    /// Decrypted document revision counter.
    pub document_version: u64,
    /// Exact decrypted plaintext length in bytes.
    pub plaintext_bytes: u64,
    /// Lowercase hex SHA-256 digest of the decrypted plaintext (computed in memory).
    pub plaintext_sha256: String,
    /// Document creation timestamp from `DocumentMetadata`.
    pub created_at: DateTime<Utc>,
    /// Document last-modification timestamp from `DocumentMetadata`.
    pub modified_at: DateTime<Utc>,
    /// Optional local output path if `--output` was requested and permitted by capability.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written_output_path: Option<String>,
}

/// Non-secret summary emitted by `veil update`.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Opaque blob identifier atomically replaced in blind storage.
    pub opaque_blob_id: String,
    /// Previous monotonic key version before rotation.
    pub previous_key_version: u32,
    /// New advanced monotonic key version after rotation.
    pub new_key_version: u32,
    /// Payload AEAD cipher suite used for the rotated blob.
    pub cipher_suite: String,
    /// New ciphertext byte length written atomically to blind storage.
    pub ciphertext_bytes: u64,
    /// Number of superseded wrapped envelopes revoked on `veil-server`.
    pub revoked_previous_envelopes: u64,
    /// Number of newly wrapped envelopes published to `veil-server`.
    pub stored_new_envelopes: u64,
}

/// Non-secret summary emitted by `veil share`.
#[derive(Debug, Clone, Serialize)]
pub struct ShareOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier shared.
    pub resource_id: String,
    /// Target recipient user identifier.
    pub recipient_user_id: String,
    /// Resource key version shared.
    pub key_version: u32,
    /// Recipient active device IDs that received newly wrapped envelopes.
    pub recipient_device_ids: Vec<String>,
    /// Count of newly persisted wrapped envelopes for `resource_id`.
    pub shared_envelopes: u64,
    /// Whether the workspace manifest WKEK envelope was also shared with the recipient.
    pub manifest_shared: bool,
}

// ---------------------------------------------------------------------------
// `veil encrypt`
// ---------------------------------------------------------------------------

/// Executes `veil encrypt --workspace-id <WS_ID> --input <LOCAL_FILE> --virtual-path <VPATH>`.
pub async fn encrypt(
    ctx: &mut CommandContext<'_>,
    args: &EncryptArgs,
) -> Result<EncryptOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let resource_id = match args.resource_id.as_deref() {
        Some(raw) => ResourceId::new(raw)?,
        None => ResourceId::new(format!("res_{}", Uuid::new_v4()))?,
    };
    if resource_id.as_str() == WORKSPACE_MANIFEST_RESOURCE_ID {
        return Err(CliError::InvalidInput(format!(
            "resource_id `{WORKSPACE_MANIFEST_RESOURCE_ID}` is reserved for workspace manifests"
        )));
    }

    let input_meta = fs::metadata(&args.input)?;
    if !input_meta.is_file() {
        return Err(CliError::InvalidInput(format!(
            "input path `{}` must be a regular file",
            args.input.display()
        )));
    }
    let plaintext_len = input_meta.len();
    let mime_hint = args
        .mime_type
        .clone()
        .unwrap_or_else(|| guess_mime_hint(&args.virtual_path, &args.input));

    // Validate DocumentMetadata eagerly before touching keys or network.
    let doc_meta =
        DocumentMetadata::from_virtual_path(&args.virtual_path, mime_hint, Some(plaintext_len))?;
    let doc_meta_handle = ctx.registry.register_secret(doc_meta);

    let cipher_suite: CipherSuite = args.cipher.into();
    let wrap_alg = wrap_algorithm_for_cipher(cipher_suite);

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = encrypt_inner(
        ctx,
        &mut session,
        args,
        &crypto_ws_id,
        &core_ws_id,
        &resource_id,
        cipher_suite,
        wrap_alg,
        &doc_meta_handle,
    )
    .await;
    session.purge();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn encrypt_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &EncryptArgs,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    cipher_suite: CipherSuite,
    wrap_alg: veil_crypto::KeyWrapAlgorithm,
    doc_meta_handle: &veil_crypto::SharedSecretHandle<DocumentMetadata>,
) -> Result<EncryptOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    let backend = open_mounted_nextcloud(ctx, core_ws_id).await?;
    let storage_ws_id = core_ws_id.to_storage_id()?;

    // If this workspace was initialized before an admin assigned a role, publish its pending
    // wrapped WKEK envelope now (enforcing KeyWrapCreate on veil-server).
    let _ = sync_pending_workspace_manifest_envelope(ctx, session, core_ws_id, &device_id).await?;

    // Check editable manifest access BEFORE writing any blob to blind storage so ViewOnly
    // principals are rejected cleanly by veil-server without touching storage.
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let manifest_ctx = match ephemeral_retrieve_verified(
        ctx,
        session,
        core_ws_id,
        &manifest_res_id,
        &device_id,
        Some(CapabilityAccessMode::Editable),
    )
    .await
    {
        Ok(resp) => {
            if resp.capability_claim.claims.access_mode != CapabilityAccessMode::Editable {
                return Err(CliError::CapabilityDenied(
                    "workspace capability claim is view_only; encryption/upload is not permitted"
                        .to_owned(),
                ));
            }
            let manifest_env = find_active_device_envelope(
                &resp.envelopes,
                device_id.as_str(),
                resp.current_key_version,
            )?;
            let (wkek_buf, manifest_cipher) = keypair_handle.with_lock(|kp| {
                unwrap_workspace_key_from_server(
                    manifest_env,
                    kp.secret_key(),
                    core_ws_id.as_str(),
                    device_id.as_str(),
                    MemoryLockPolicy::BestEffort,
                )
            })?;
            let wkek_key = PayloadKey::from_secret_buffer(wkek_buf)?;
            let wkek_handle = ctx.registry.register_secret(wkek_key);

            let manifest_blob_id = BlobId::new(&resp.current_blob_id)?;
            let manifest_addr = BlobAddress::new(storage_ws_id.clone(), manifest_blob_id);
            let (manifest_bytes, manifest_meta) =
                backend.get_blob(&manifest_addr).await?.into_bytes().await?;
            let encrypted_manifest = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
            let manifest = wkek_handle.with_lock(|key| {
                encrypted_manifest.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)
            })?;
            let manifest_handle = ctx.registry.register_secret(manifest);
            Some((
                wkek_handle,
                manifest_handle,
                manifest_addr,
                manifest_meta.version,
                manifest_cipher,
            ))
        }
        Err(CliError::Server { status: 404, .. }) => None,
        Err(err) => return Err(err),
    };

    // Resolve recipient device public keys: all active devices of the caller plus any
    // explicitly requested --recipient-user devices.
    let target_recipients = collect_target_device_pubkeys(
        ctx,
        session,
        core_ws_id,
        None,
        &device_id,
        &args.recipient_user,
    )
    .await?;

    // Generate a fresh 256-bit DEK directly inside swap-pinned SecretBuffer memory.
    let dek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
    let dek_key = PayloadKey::from_secret_buffer(dek_buf.try_clone()?)?;
    let dek_buf_handle = ctx.registry.register_secret(dek_buf);
    let dek_key_handle = ctx.registry.register_secret(dek_key);

    let blob_name = OpaqueBlobName::random();
    let blob_id = BlobId::new(blob_name.as_str())?;
    let blob_addr = BlobAddress::new(storage_ws_id, blob_id);

    // Stream plaintext directly from the input file into AEAD ciphertext (zero temp plaintext files).
    let input_file = File::open(&args.input)?;
    let mut ciphertext = Vec::new();
    doc_meta_handle.with_lock(|meta| {
        dek_key_handle.with_lock(|key| {
            seal_blob_stream(
                crypto_ws_id,
                &blob_name,
                meta,
                cipher_suite,
                key,
                resource_id.as_str().as_bytes(),
                DEFAULT_CHUNK_SIZE,
                input_file,
                &mut ciphertext,
            )
        })
    })?;
    let ciphertext_bytes = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);

    // Wrap DEK for every authorized target device using FileKeyEnvelope::wrap.
    let mut wrapped_envelopes = Vec::with_capacity(target_recipients.len());
    for (recipient_user, recipient_dev, recipient_pk) in &target_recipients {
        let wrapped = dek_buf_handle.with_lock(|dek| {
            wrap_file_dek_for_server(
                dek,
                core_ws_id.as_str(),
                resource_id.as_str(),
                recipient_user,
                recipient_dev,
                cipher_suite,
                1,
                wrap_alg,
                recipient_pk,
            )
        })?;
        wrapped_envelopes.push(wrapped);
    }

    // Scrub DEK buffers immediately after sealing and wrapping.
    dek_key_handle.purge_now();
    dek_buf_handle.purge_now();
    doc_meta_handle.purge_now();

    // Atomically write encrypted blob to NextcloudSyncBackend.
    backend
        .put_blob_atomic(
            &blob_addr,
            BlobStream::from_bytes(ciphertext),
            WriteCondition::IfNotExists,
        )
        .await?;

    // Publish wrapped DEK envelopes to veil-server; roll back blob on failure.
    let created = match ctx
        .api
        .create_resource_envelopes(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            resource_id,
            blob_name.as_str(),
            1,
            &args.tags,
            &device_id,
            &wrapped_envelopes,
        )
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            let _ = backend.delete_blob(&blob_addr, None).await;
            return Err(err);
        }
    };

    // Update the encrypted WorkspaceManifest atomically with optimistic concurrency.
    let manifest_revision = if let Some((
        wkek_handle,
        manifest_handle,
        manifest_addr,
        manifest_version,
        manifest_cipher,
    )) = manifest_ctx
    {
        let now = ctx.now();
        let (new_rev, updated_wire) = manifest_handle.with_lock(|manifest| {
            manifest.record_entry(&args.virtual_path, blob_name.clone())?;
            manifest.custom_attributes.insert(
                manifest_resource_attr_key(&args.virtual_path),
                resource_id.as_str().to_owned(),
            );
            manifest.bump_revision(now)?;
            let rev = manifest.revision;
            let wire = wkek_handle.with_lock(|key| {
                let enc = EncryptedWorkspaceManifest::seal(
                    crypto_ws_id,
                    manifest,
                    manifest_cipher,
                    key,
                    WORKSPACE_MANIFEST_AAD_CONTEXT,
                )?;
                enc.to_bytes()
            })?;
            Ok::<(u64, Vec<u8>), CliError>((rev, wire))
        })?;

        manifest_handle.purge_now();
        wkek_handle.purge_now();

        backend
            .put_blob_atomic(
                &manifest_addr,
                BlobStream::from_bytes(updated_wire),
                WriteCondition::IfMatch(manifest_version),
            )
            .await?;
        Some(new_rev)
    } else {
        None
    };

    keypair_handle.purge_now();

    let output = EncryptOutput {
        workspace_id: created.workspace_id,
        resource_id: created.resource_id,
        opaque_blob_id: created.current_blob_id,
        cipher_suite: cipher_suite.as_str().to_owned(),
        key_version: created.current_key_version,
        ciphertext_bytes,
        stored_envelopes: created.stored_envelopes,
        manifest_revision,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        resource_id = %output.resource_id,
        opaque_blob_id = %output.opaque_blob_id,
        key_version = output.key_version,
        "encrypted document and published wrapped key envelopes"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Encrypted document:")?;
        writeln!(ctx.stdout, "  workspace_id:     {}", output.workspace_id)?;
        writeln!(ctx.stdout, "  resource_id:      {}", output.resource_id)?;
        writeln!(ctx.stdout, "  opaque_blob_id:   {}", output.opaque_blob_id)?;
        writeln!(ctx.stdout, "  cipher_suite:     {}", output.cipher_suite)?;
        writeln!(ctx.stdout, "  key_version:      {}", output.key_version)?;
        writeln!(
            ctx.stdout,
            "  ciphertext_bytes: {}",
            output.ciphertext_bytes
        )?;
        writeln!(
            ctx.stdout,
            "  stored_envelopes: {}",
            output.stored_envelopes
        )?;
        if let Some(rev) = output.manifest_revision {
            writeln!(ctx.stdout, "  manifest_rev:     {rev}")?;
        }
        ctx.stdout.flush()?;
    }

    Ok(output)
}

// ---------------------------------------------------------------------------
// `veil list`
// ---------------------------------------------------------------------------

/// Executes `veil list --workspace-id <WS_ID>`.
///
/// Performs VFS-safe [`veil_storage::NextcloudSyncBackend::list_blobs`] without hydrating
/// placeholders, retrieves and verifies the policy-gated manifest key envelope from
/// `veil-server`, fetches and decrypts ONLY the workspace manifest blob, and displays
/// virtual paths, opaque IDs, sizes, hydration states, and sync/conflict status.
pub async fn list(ctx: &mut CommandContext<'_>, args: &ListArgs) -> Result<ListOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = list_inner(ctx, &mut session, args, &crypto_ws_id, &core_ws_id).await;
    session.purge();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn list_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &ListArgs,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
) -> Result<ListOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    // Policy-checked ephemeral retrieval + Ed25519 signature & expiry verification for manifest.
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let retrieved =
        ephemeral_retrieve_verified(ctx, session, core_ws_id, &manifest_res_id, &device_id, None)
            .await?;

    let access_mode = retrieved.capability_claim.claims.access_mode;
    let manifest_env = find_active_device_envelope(
        &retrieved.envelopes,
        device_id.as_str(),
        retrieved.current_key_version,
    )?;

    let (wkek_buf, _) = keypair_handle.with_lock(|kp| {
        unwrap_workspace_key_from_server(
            manifest_env,
            kp.secret_key(),
            core_ws_id.as_str(),
            device_id.as_str(),
            MemoryLockPolicy::BestEffort,
        )
    })?;
    keypair_handle.purge_now();

    let wkek_key = PayloadKey::from_secret_buffer(wkek_buf)?;
    let wkek_handle = ctx.registry.register_secret(wkek_key);

    // Mount ONLY this authorized workspace and perform VFS-safe listing (never hydrating placeholders).
    let backend = open_mounted_nextcloud(ctx, core_ws_id).await?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let blobs = backend.list_blobs(&storage_ws_id).await?;
    let conflicts = backend.list_conflicts(&storage_ws_id)?;

    let blob_map: BTreeMap<String, BlobMetadata> = blobs
        .into_iter()
        .map(|meta| (meta.id.as_str().to_owned(), meta))
        .collect();
    let mut conflict_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut conflict_blob_ids: BTreeSet<String> = BTreeSet::new();
    for (orig_id, conflict_meta) in conflicts {
        let conflict_id = conflict_meta.id.as_str().to_owned();
        conflict_blob_ids.insert(conflict_id.clone());
        conflict_map
            .entry(orig_id.as_str().to_owned())
            .or_default()
            .push(conflict_id);
    }

    // Fetch & decrypt ONLY the workspace manifest blob — NEVER any document blob!
    let manifest_blob_id = BlobId::new(&retrieved.current_blob_id)?;
    let manifest_addr = BlobAddress::new(storage_ws_id, manifest_blob_id);
    let (manifest_bytes, _) = backend.get_blob(&manifest_addr).await?.into_bytes().await?;
    let encrypted_manifest = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
    let manifest = wkek_handle.with_lock(|key| {
        encrypted_manifest.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)
    })?;
    wkek_handle.purge_now();

    let manifest_handle = ctx.registry.register_secret(manifest);
    let output = manifest_handle.with_lock(|m: &mut WorkspaceManifest| {
        let mut indexed_blobs = BTreeSet::new();
        indexed_blobs.insert(retrieved.current_blob_id.clone());

        let mut entries = Vec::with_capacity(m.entries.len());
        for (vpath, opaque_name) in &m.entries {
            let blob_str = opaque_name.as_str().to_owned();
            indexed_blobs.insert(blob_str.clone());
            let resource_id = m
                .custom_attributes
                .get(&manifest_resource_attr_key(vpath))
                .cloned();
            let conflict_blobs = conflict_map.get(&blob_str).cloned().unwrap_or_default();

            let (size_bytes, hydration, sync_status) = match blob_map.get(&blob_str) {
                Some(meta) => {
                    let hydration_label = match meta.hydration {
                        BlobHydrationState::Hydrated => "hydrated",
                        BlobHydrationState::DehydratedPlaceholder => "dehydrated_placeholder",
                    };
                    let sync_label = if conflict_blobs.is_empty() {
                        "synced"
                    } else {
                        "conflict"
                    };
                    (
                        meta.size_bytes,
                        hydration_label.to_owned(),
                        sync_label.to_owned(),
                    )
                }
                None => (0, "missing".to_owned(), "missing_on_storage".to_owned()),
            };

            entries.push(WorkspaceListEntry {
                virtual_path: vpath.clone(),
                resource_id,
                opaque_blob_id: blob_str,
                size_bytes,
                hydration,
                sync_status,
                conflict_blobs,
            });
        }

        let unindexed_blobs: Vec<String> = blob_map
            .keys()
            .filter(|id| !indexed_blobs.contains(*id) && !conflict_blob_ids.contains(*id))
            .cloned()
            .collect();

        ListOutput {
            workspace_id: core_ws_id.as_str().to_owned(),
            display_name: m.display_name.clone(),
            manifest_revision: m.revision,
            manifest_blob_id: retrieved.current_blob_id.clone(),
            access_mode,
            entries,
            unindexed_blobs,
        }
    });
    manifest_handle.purge_now();

    tracing::info!(
        workspace_id = %output.workspace_id,
        entry_count = output.entries.len(),
        "listed workspace entries using VFS-safe metadata and decrypted manifest"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(
            ctx.stdout,
            "Workspace `{}` ({}, rev {}, mode: {}):",
            output.display_name, output.workspace_id, output.manifest_revision, output.access_mode
        )?;
        if output.entries.is_empty() {
            writeln!(ctx.stdout, "  (empty)")?;
        } else {
            for entry in &output.entries {
                let res_label = entry.resource_id.as_deref().unwrap_or("-");
                writeln!(
                    ctx.stdout,
                    "  - {} | res={} | blob={} | {}B | {} | {}",
                    entry.virtual_path,
                    res_label,
                    entry.opaque_blob_id,
                    entry.size_bytes,
                    entry.hydration,
                    entry.sync_status,
                )?;
            }
        }
        ctx.stdout.flush()?;
    }

    Ok(output)
}

// ---------------------------------------------------------------------------
// `veil open`
// ---------------------------------------------------------------------------

/// Executes `veil open --workspace-id <WS_ID> --resource-id <RES_ID> [--inspect-only | --output <PATH>]`.
///
/// Obtains fresh TOTP step-up assertion, executes ephemeral key retrieval from `veil-server`,
/// offline-verifies the Ed25519 `SignedCapabilityClaim` signature & expiry, enforces
/// `view_only` restrictions (blocking `--output`), unwraps DEK into swap-pinned `PayloadKey`,
/// decrypts ciphertext from `NextcloudSyncBackend::get_blob` strictly in memory
/// (`ZeroizingPlaintext`), emits inspection metadata (or writes output only if explicitly
/// requested and permitted), and immediately calls `PurgeRegistry::on_file_close()` before exit.
pub async fn open(ctx: &mut CommandContext<'_>, args: &OpenArgs) -> Result<OpenOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let resource_id = ResourceId::new(&args.resource_id)?;

    if let Some(output_path) = &args.output {
        let sync_root = ctx.require_sync_root()?;
        ensure_path_outside_sync_root(output_path, &sync_root)?;
    }

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = open_inner(
        ctx,
        &mut session,
        args,
        &crypto_ws_id,
        &core_ws_id,
        &resource_id,
    )
    .await;
    session.purge();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn open_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &OpenArgs,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
) -> Result<OpenOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    // Ephemeral retrieval + strict offline Ed25519 SignedCapabilityClaim verification.
    let retrieved =
        ephemeral_retrieve_verified(ctx, session, core_ws_id, resource_id, &device_id, None)
            .await?;

    let claim = &retrieved.capability_claim.claims;
    if args.output.is_some() && claim.access_mode == CapabilityAccessMode::ViewOnly {
        keypair_handle.purge_now();
        return Err(CliError::CapabilityDenied(
            "server capability claim is view_only; exporting decrypted plaintext via --output is forbidden"
                .to_owned(),
        ));
    }

    let envelope_dto = find_active_device_envelope(
        &retrieved.envelopes,
        device_id.as_str(),
        retrieved.current_key_version,
    )?;
    let (dek_buf, cipher_suite) = keypair_handle.with_lock(|kp| {
        unwrap_file_dek_from_server(
            envelope_dto,
            kp.secret_key(),
            core_ws_id.as_str(),
            resource_id.as_str(),
            device_id.as_str(),
            MemoryLockPolicy::BestEffort,
        )
    })?;
    keypair_handle.purge_now();

    let dek_key = PayloadKey::from_secret_buffer(dek_buf)?;
    let dek_handle = ctx.registry.register_secret(dek_key);

    let backend = open_mounted_nextcloud(ctx, core_ws_id).await?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let blob_name = OpaqueBlobName::parse(&retrieved.current_blob_id)?;
    let blob_id = BlobId::new(blob_name.as_str())?;
    let blob_addr = BlobAddress::new(storage_ws_id, blob_id);

    let (ciphertext_bytes, _) = backend.get_blob(&blob_addr).await?.into_bytes().await?;
    let sealed = SealedBlob {
        workspace_id: crypto_ws_id.clone(),
        blob_name,
        bytes: ciphertext_bytes,
    };

    // Decrypt strictly in memory into page-isolated ZeroizingPlaintext (SecretBuffer).
    let (doc_meta, plaintext) =
        dek_handle.with_lock(|key| sealed.open(key, resource_id.as_str().as_bytes()))?;
    dek_handle.purge_now();

    let doc_meta_handle = ctx.registry.register_secret(doc_meta);
    let plaintext_handle = ctx.registry.register_secret(plaintext);

    let (plaintext_bytes, plaintext_sha256, written_output_path) =
        plaintext_handle.with_lock(|pt| {
            let slice = pt.try_as_slice()?;
            let digest = hex::encode(Sha256::digest(slice));
            let len = u64::try_from(slice.len()).unwrap_or(u64::MAX);
            let written = if let Some(out_path) = &args.output {
                write_secure_file_atomic(out_path, slice)?;
                Some(out_path.display().to_string())
            } else {
                None
            };
            Ok::<(u64, String, Option<String>), CliError>((len, digest, written))
        })?;

    // Immediately scrub plaintext buffer before formatting output.
    plaintext_handle.purge_now();

    let output = doc_meta_handle.with_lock(|meta| OpenOutput {
        workspace_id: core_ws_id.as_str().to_owned(),
        resource_id: resource_id.as_str().to_owned(),
        opaque_blob_id: retrieved.current_blob_id.clone(),
        key_version: claim.key_version,
        cipher_suite: cipher_suite.as_str().to_owned(),
        claim_id: claim.claim_id,
        server_key_id: claim.server_key_id.clone(),
        access_mode: claim.access_mode,
        watermark_required: claim.watermark_required,
        watermark_label: claim.watermark_label.clone(),
        original_filename: meta.original_filename.clone(),
        virtual_path: meta.virtual_path.clone(),
        mime_hint: meta.mime_hint.clone(),
        document_version: meta.version,
        plaintext_bytes,
        plaintext_sha256,
        created_at: meta.created_at,
        modified_at: meta.modified_at,
        written_output_path,
    });
    doc_meta_handle.purge_now();

    // Explicit file-close purge before emitting output and exiting.
    let _ = ctx.registry.on_file_close();

    tracing::info!(
        workspace_id = %output.workspace_id,
        resource_id = %output.resource_id,
        key_version = output.key_version,
        access_mode = %output.access_mode,
        "verified Ed25519 capability claim and decrypted document in memory"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Opened document (in-memory verified):")?;
        writeln!(ctx.stdout, "  workspace_id:       {}", output.workspace_id)?;
        writeln!(ctx.stdout, "  resource_id:        {}", output.resource_id)?;
        writeln!(
            ctx.stdout,
            "  opaque_blob_id:     {}",
            output.opaque_blob_id
        )?;
        writeln!(ctx.stdout, "  virtual_path:       {}", output.virtual_path)?;
        writeln!(
            ctx.stdout,
            "  original_filename:  {}",
            output.original_filename
        )?;
        writeln!(ctx.stdout, "  mime_hint:          {}", output.mime_hint)?;
        writeln!(
            ctx.stdout,
            "  document_version:   {}",
            output.document_version
        )?;
        writeln!(ctx.stdout, "  key_version:        {}", output.key_version)?;
        writeln!(ctx.stdout, "  cipher_suite:       {}", output.cipher_suite)?;
        writeln!(ctx.stdout, "  access_mode:        {}", output.access_mode)?;
        writeln!(
            ctx.stdout,
            "  watermark_required: {}",
            output.watermark_required
        )?;
        writeln!(
            ctx.stdout,
            "  plaintext_bytes:    {}",
            output.plaintext_bytes
        )?;
        writeln!(
            ctx.stdout,
            "  plaintext_sha256:   {}",
            output.plaintext_sha256
        )?;
        if let Some(out) = &output.written_output_path {
            writeln!(ctx.stdout, "  written_output:     {out}")?;
        }
        ctx.stdout.flush()?;
    }

    Ok(output)
}

// ---------------------------------------------------------------------------
// `veil update`
// ---------------------------------------------------------------------------

/// Executes `veil update --workspace-id <WS_ID> --resource-id <RES_ID> --input <LOCAL_FILE>`.
///
/// Verifies `Editable` capability claim from `veil-server` (rejecting both server-side and
/// locally if `ViewOnly`), rotates DEK + fresh CSPRNG nonce (`key_version + 1`), atomically
/// replaces the opaque blob via `put_blob_atomic` with `WriteCondition::IfMatch`, publishes
/// rotated wrapped envelopes to `POST /v1/keys/rotate`, and purges all keys/plaintext before exit.
pub async fn update(
    ctx: &mut CommandContext<'_>,
    args: &UpdateArgs,
) -> Result<UpdateOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let resource_id = ResourceId::new(&args.resource_id)?;
    if resource_id.as_str() == WORKSPACE_MANIFEST_RESOURCE_ID {
        return Err(CliError::InvalidInput(format!(
            "cannot update reserved manifest resource `{WORKSPACE_MANIFEST_RESOURCE_ID}` via `veil update`"
        )));
    }

    let input_meta = fs::metadata(&args.input)?;
    if !input_meta.is_file() {
        return Err(CliError::InvalidInput(format!(
            "input path `{}` must be a regular file",
            args.input.display()
        )));
    }
    let new_plaintext_len = input_meta.len();

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = update_inner(
        ctx,
        &mut session,
        args,
        &crypto_ws_id,
        &core_ws_id,
        &resource_id,
        new_plaintext_len,
    )
    .await;
    session.purge();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn update_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &UpdateArgs,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    new_plaintext_len: u64,
) -> Result<UpdateOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    // Request Editable access mode so veil-server denies ViewOnly/Viewer principals with 403
    // before releasing any wrapped envelope, and offline-verify the signed claim.
    let retrieved = ephemeral_retrieve_verified(
        ctx,
        session,
        core_ws_id,
        resource_id,
        &device_id,
        Some(CapabilityAccessMode::Editable),
    )
    .await?;

    // Defense-in-depth local capability check.
    if retrieved.capability_claim.claims.access_mode != CapabilityAccessMode::Editable {
        keypair_handle.purge_now();
        return Err(CliError::CapabilityDenied(
            "server capability claim is view_only; update/re-encryption is forbidden".to_owned(),
        ));
    }

    let current_key_version = retrieved.current_key_version;
    let new_key_version = current_key_version.checked_add(1).ok_or_else(|| {
        CliError::InvalidInput("resource key_version overflow during rotation".to_owned())
    })?;

    let current_env = find_active_device_envelope(
        &retrieved.envelopes,
        device_id.as_str(),
        current_key_version,
    )?;
    let (old_dek_buf, existing_cipher) = keypair_handle.with_lock(|kp| {
        unwrap_file_dek_from_server(
            current_env,
            kp.secret_key(),
            core_ws_id.as_str(),
            resource_id.as_str(),
            device_id.as_str(),
            MemoryLockPolicy::BestEffort,
        )
    })?;
    keypair_handle.purge_now();

    let old_dek_key = PayloadKey::from_secret_buffer(old_dek_buf)?;
    let old_dek_handle = ctx.registry.register_secret(old_dek_key);

    let new_cipher: CipherSuite = args.cipher.map_or(existing_cipher, Into::into);
    let wrap_alg = wrap_algorithm_for_cipher(new_cipher);

    let backend = open_mounted_nextcloud(ctx, core_ws_id).await?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let blob_name = OpaqueBlobName::parse(&retrieved.current_blob_id)?;
    let blob_id = BlobId::new(blob_name.as_str())?;
    let blob_addr = BlobAddress::new(storage_ws_id, blob_id);

    // Fetch existing blob to capture its optimistic-concurrency VersionToken and
    // decrypt ONLY its DocumentMetadata header for revision tracking.
    let (previous_blob_bytes, previous_blob_meta) =
        backend.get_blob(&blob_addr).await?.into_bytes().await?;
    let mut doc_meta = old_dek_handle.with_lock(|old_key| {
        decrypt_sealed_blob_metadata(
            crypto_ws_id,
            &blob_name,
            old_key,
            resource_id.as_str().as_bytes(),
            Cursor::new(&previous_blob_bytes),
        )
    })?;
    old_dek_handle.purge_now();

    doc_meta.record_revision(ctx.now(), Some(new_plaintext_len))?;
    let doc_meta_handle = ctx.registry.register_secret(doc_meta);

    // Collect target device public keys for the rotated wrapped envelopes.
    let target_recipients = collect_target_device_pubkeys(
        ctx,
        session,
        core_ws_id,
        Some(resource_id),
        &device_id,
        &args.recipient_user,
    )
    .await?;

    // Generate a fresh rotated 256-bit DEK inside swap-pinned SecretBuffer memory.
    let new_dek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
    let new_dek_key = PayloadKey::from_secret_buffer(new_dek_buf.try_clone()?)?;
    let new_dek_buf_handle = ctx.registry.register_secret(new_dek_buf);
    let new_dek_key_handle = ctx.registry.register_secret(new_dek_key);

    // Seal updated DocumentMetadata + new plaintext stream with rotated DEK & fresh CSPRNG nonces.
    let input_file = File::open(&args.input)?;
    let mut rotated_ciphertext = Vec::new();
    doc_meta_handle.with_lock(|meta| {
        new_dek_key_handle.with_lock(|key| {
            seal_blob_stream(
                crypto_ws_id,
                &blob_name,
                meta,
                new_cipher,
                key,
                resource_id.as_str().as_bytes(),
                DEFAULT_CHUNK_SIZE,
                input_file,
                &mut rotated_ciphertext,
            )
        })
    })?;
    let ciphertext_bytes = u64::try_from(rotated_ciphertext.len()).unwrap_or(u64::MAX);

    let mut rotated_envelopes = Vec::with_capacity(target_recipients.len());
    for (recipient_user, recipient_dev, recipient_pk) in &target_recipients {
        let wrapped = new_dek_buf_handle.with_lock(|dek| {
            wrap_file_dek_for_server(
                dek,
                core_ws_id.as_str(),
                resource_id.as_str(),
                recipient_user,
                recipient_dev,
                new_cipher,
                new_key_version,
                wrap_alg,
                recipient_pk,
            )
        })?;
        rotated_envelopes.push(wrapped);
    }

    // Scrub rotated DEK and decrypted metadata immediately.
    new_dek_key_handle.purge_now();
    new_dek_buf_handle.purge_now();
    doc_meta_handle.purge_now();

    // Atomically replace opaque blob on disk guarded by optimistic concurrency (IfMatch).
    let replaced_meta = backend
        .put_blob_atomic(
            &blob_addr,
            BlobStream::from_bytes(rotated_ciphertext),
            WriteCondition::IfMatch(previous_blob_meta.version),
        )
        .await?;

    // Publish rotated wrapped envelopes to POST /v1/keys/rotate; roll back blob on failure.
    let rotate_resp = match ctx
        .api
        .rotate_keys(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            resource_id,
            blob_name.as_str(),
            new_key_version,
            &device_id,
            &rotated_envelopes,
        )
        .await
    {
        Ok(resp) => resp,
        Err(err) => {
            let _ = backend
                .put_blob_atomic(
                    &blob_addr,
                    BlobStream::from_bytes(previous_blob_bytes),
                    WriteCondition::IfMatch(replaced_meta.version),
                )
                .await;
            return Err(err);
        }
    };

    let output = UpdateOutput {
        workspace_id: rotate_resp.workspace_id,
        resource_id: rotate_resp.resource_id,
        opaque_blob_id: rotate_resp.current_blob_id,
        previous_key_version: current_key_version,
        new_key_version: rotate_resp.current_key_version,
        cipher_suite: new_cipher.as_str().to_owned(),
        ciphertext_bytes,
        revoked_previous_envelopes: rotate_resp.revoked_previous_envelopes,
        stored_new_envelopes: rotate_resp.stored_new_envelopes,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        resource_id = %output.resource_id,
        previous_key_version = output.previous_key_version,
        new_key_version = output.new_key_version,
        "rotated DEK and atomically replaced encrypted blob"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Updated document with key/nonce rotation:")?;
        writeln!(ctx.stdout, "  workspace_id:    {}", output.workspace_id)?;
        writeln!(ctx.stdout, "  resource_id:     {}", output.resource_id)?;
        writeln!(ctx.stdout, "  opaque_blob_id:  {}", output.opaque_blob_id)?;
        writeln!(
            ctx.stdout,
            "  key_version:     {} -> {}",
            output.previous_key_version, output.new_key_version
        )?;
        writeln!(ctx.stdout, "  cipher_suite:    {}", output.cipher_suite)?;
        writeln!(
            ctx.stdout,
            "  ciphertext_size: {}B",
            output.ciphertext_bytes
        )?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

// ---------------------------------------------------------------------------
// `veil share`
// ---------------------------------------------------------------------------

/// Executes `veil share --workspace-id <WS_ID> --resource-id <RES_ID> --recipient-user <USER_ID>`.
///
/// Fetches recipient's active registered X25519 device public key(s) from `veil-server`,
/// unwraps the current DEK (or WKEK) in memory on the client, re-wraps it client-side for
/// each active recipient device via [`veil_crypto::FileKeyEnvelope::wrap`] /
/// [`veil_crypto::WorkspaceKeyEnvelope::wrap`], publishes the wrapped envelopes to
/// `veil-server`, and purges all unwrapped key material before exit.
pub async fn share(
    ctx: &mut CommandContext<'_>,
    args: &ShareArgs,
) -> Result<ShareOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let resource_id = ResourceId::new(&args.resource_id)?;
    let recipient_user_id = UserId::new(&args.recipient_user)?;

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = share_inner(
        ctx,
        &mut session,
        args,
        &core_ws_id,
        &resource_id,
        &recipient_user_id,
    )
    .await;
    session.purge();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn share_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &ShareArgs,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    recipient_user_id: &UserId,
) -> Result<ShareOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    // Fetch recipient's active X25519 device public keys from veil-server.
    let recipient_keys_resp = ctx
        .api
        .get_user_device_public_keys(
            &session.access_token,
            session.step_up_token.as_ref(),
            recipient_user_id,
            core_ws_id,
            Some(resource_id),
            &device_id,
        )
        .await?;

    let mut recipient_devices: Vec<(String, veil_crypto::X25519PublicKey)> = Vec::new();
    for dev in &recipient_keys_resp.devices {
        if dev.status == "active" {
            let pk = decode_x25519_public_key_b64(&dev.public_key_b64)?;
            recipient_devices.push((dev.device_id.clone(), pk));
        }
    }
    if recipient_devices.is_empty() {
        keypair_handle.purge_now();
        return Err(CliError::InvalidInput(format!(
            "recipient user `{recipient_user_id}` has no active enrolled X25519 devices"
        )));
    }

    // Retrieve caller's current wrapped envelope and verify Ed25519 capability claim.
    let retrieved =
        ephemeral_retrieve_verified(ctx, session, core_ws_id, resource_id, &device_id, None)
            .await?;

    let is_manifest = resource_id.as_str() == WORKSPACE_MANIFEST_RESOURCE_ID;
    let current_key_version = retrieved.current_key_version;
    let caller_env = find_active_device_envelope(
        &retrieved.envelopes,
        device_id.as_str(),
        current_key_version,
    )?;

    let (unwrapped_key, payload_cipher) = keypair_handle.with_lock(|kp| {
        if is_manifest {
            unwrap_workspace_key_from_server(
                caller_env,
                kp.secret_key(),
                core_ws_id.as_str(),
                device_id.as_str(),
                MemoryLockPolicy::BestEffort,
            )
        } else {
            unwrap_file_dek_from_server(
                caller_env,
                kp.secret_key(),
                core_ws_id.as_str(),
                resource_id.as_str(),
                device_id.as_str(),
                MemoryLockPolicy::BestEffort,
            )
        }
    })?;
    let unwrapped_key_handle = ctx.registry.register_secret(unwrapped_key);
    let wrap_alg = wrap_algorithm_for_cipher(payload_cipher);

    // Re-wrap key client-side for every active recipient device.
    let mut new_envelopes: Vec<WrappedEnvelopeInputDto> =
        Vec::with_capacity(recipient_devices.len());
    for (rec_dev_id, rec_pk) in &recipient_devices {
        let wrapped = unwrapped_key_handle.with_lock(|key| {
            if is_manifest {
                wrap_workspace_key_for_server(
                    key,
                    core_ws_id.as_str(),
                    recipient_user_id.as_str(),
                    rec_dev_id,
                    payload_cipher,
                    current_key_version,
                    wrap_alg,
                    rec_pk,
                )
            } else {
                wrap_file_dek_for_server(
                    key,
                    core_ws_id.as_str(),
                    resource_id.as_str(),
                    recipient_user_id.as_str(),
                    rec_dev_id,
                    payload_cipher,
                    current_key_version,
                    wrap_alg,
                    rec_pk,
                )
            }
        })?;
        new_envelopes.push(wrapped);
    }

    // Immediately scrub unwrapped DEK before publishing.
    unwrapped_key_handle.purge_now();

    let share_resp = ctx
        .api
        .share_resource_envelopes(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            resource_id,
            &device_id,
            &new_envelopes,
        )
        .await?;

    // When sharing a document resource, also share the workspace manifest WKEK envelope so the
    // recipient can run `veil list --workspace-id <WS_ID>` (ignoring 409 if already shared).
    let manifest_shared = if is_manifest {
        true
    } else {
        share_workspace_manifest_best_effort(
            ctx,
            session,
            core_ws_id,
            &device_id,
            recipient_user_id,
            &recipient_devices,
            &keypair_handle,
        )
        .await
    };

    keypair_handle.purge_now();

    let recipient_device_ids: Vec<String> =
        recipient_devices.into_iter().map(|(id, _)| id).collect();

    let output = ShareOutput {
        workspace_id: share_resp.workspace_id,
        resource_id: share_resp.resource_id,
        recipient_user_id: recipient_user_id.as_str().to_owned(),
        key_version: share_resp.key_version,
        recipient_device_ids,
        shared_envelopes: share_resp.shared_envelopes,
        manifest_shared,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        resource_id = %output.resource_id,
        recipient_user_id = %output.recipient_user_id,
        shared_envelopes = output.shared_envelopes,
        "client-side re-wrapped and shared resource key envelopes"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Shared resource key envelopes:")?;
        writeln!(ctx.stdout, "  workspace_id:     {}", output.workspace_id)?;
        writeln!(ctx.stdout, "  resource_id:      {}", output.resource_id)?;
        writeln!(
            ctx.stdout,
            "  recipient_user:   {}",
            output.recipient_user_id
        )?;
        writeln!(ctx.stdout, "  key_version:      {}", output.key_version)?;
        writeln!(
            ctx.stdout,
            "  shared_envelopes: {}",
            output.shared_envelopes
        )?;
        writeln!(ctx.stdout, "  manifest_shared:  {}", output.manifest_shared)?;
        ctx.stdout.flush()?;
    }

    Ok(output)
}

async fn share_workspace_manifest_best_effort(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    core_ws_id: &WorkspaceId,
    caller_device_id: &DeviceId,
    recipient_user_id: &UserId,
    recipient_devices: &[(String, veil_crypto::X25519PublicKey)],
    keypair_handle: &veil_crypto::SharedSecretHandle<veil_crypto::ClientKeyPair>,
) -> bool {
    let Ok(manifest_res_id) = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID) else {
        return false;
    };
    let Ok(retrieved) = ephemeral_retrieve_verified(
        ctx,
        session,
        core_ws_id,
        &manifest_res_id,
        caller_device_id,
        None,
    )
    .await
    else {
        return false;
    };

    let Ok(caller_env) = find_active_device_envelope(
        &retrieved.envelopes,
        caller_device_id.as_str(),
        retrieved.current_key_version,
    ) else {
        return false;
    };

    let Ok((wkek, cipher_suite)) = keypair_handle.with_lock(|kp| {
        unwrap_workspace_key_from_server(
            caller_env,
            kp.secret_key(),
            core_ws_id.as_str(),
            caller_device_id.as_str(),
            MemoryLockPolicy::BestEffort,
        )
    }) else {
        return false;
    };
    let wkek_handle = ctx.registry.register_secret(wkek);
    let wrap_alg = wrap_algorithm_for_cipher(cipher_suite);

    let mut wrapped_batch = Vec::with_capacity(recipient_devices.len());
    for (rec_dev_id, rec_pk) in recipient_devices {
        let Ok(wrapped) = wkek_handle.with_lock(|key| {
            wrap_workspace_key_for_server(
                key,
                core_ws_id.as_str(),
                recipient_user_id.as_str(),
                rec_dev_id,
                cipher_suite,
                retrieved.current_key_version,
                wrap_alg,
                rec_pk,
            )
        }) else {
            wkek_handle.purge_now();
            return false;
        };
        wrapped_batch.push(wrapped);
    }
    wkek_handle.purge_now();

    match ctx
        .api
        .share_resource_envelopes(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            &manifest_res_id,
            caller_device_id,
            &wrapped_batch,
        )
        .await
    {
        Ok(_) | Err(CliError::Server { status: 409, .. }) => true,
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

fn manifest_resource_attr_key(virtual_path: &str) -> String {
    format!("res:{virtual_path}")
}

fn find_active_device_envelope<'a>(
    envelopes: &'a [WrappedKeyEnvelopeDto],
    device_id: &str,
    expected_key_version: u32,
) -> Result<&'a WrappedKeyEnvelopeDto, CliError> {
    envelopes
        .iter()
        .find(|env| {
            env.recipient_device_id == device_id
                && env.status == "active"
                && env.key_version == expected_key_version
        })
        .or_else(|| {
            envelopes
                .iter()
                .find(|env| env.recipient_device_id == device_id && env.status == "active")
        })
        .ok_or_else(|| {
            CliError::CapabilityDenied(format!(
                "no active wrapped key envelope found for device `{device_id}`"
            ))
        })
}

async fn collect_target_device_pubkeys(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    core_ws_id: &WorkspaceId,
    resource_id: Option<&ResourceId>,
    caller_device_id: &DeviceId,
    extra_recipient_users: &[String],
) -> Result<Vec<(String, String, veil_crypto::X25519PublicKey)>, CliError> {
    let mut seen_devices = BTreeSet::new();
    let mut recipients = Vec::new();

    // Always include all active devices of the authenticated caller.
    let own_devices = ctx.api.list_devices(&session.access_token).await?;
    for dev in &own_devices.devices {
        if dev.status == "active" && seen_devices.insert(dev.device_id.clone()) {
            let pk = decode_x25519_public_key_b64(&dev.public_key_b64)?;
            recipients.push((dev.user_id.clone(), dev.device_id.clone(), pk));
        }
    }

    for raw_user_id in extra_recipient_users {
        let user_id = UserId::new(raw_user_id)?;
        let resp = ctx
            .api
            .get_user_device_public_keys(
                &session.access_token,
                session.step_up_token.as_ref(),
                &user_id,
                core_ws_id,
                resource_id,
                caller_device_id,
            )
            .await?;
        for dev in &resp.devices {
            if dev.status == "active" && seen_devices.insert(dev.device_id.clone()) {
                let pk = decode_x25519_public_key_b64(&dev.public_key_b64)?;
                recipients.push((dev.user_id.clone(), dev.device_id.clone(), pk));
            }
        }
    }

    if recipients.is_empty() {
        return Err(CliError::Config(
            "no active enrolled devices available to wrap key envelopes".to_owned(),
        ));
    }

    Ok(recipients)
}

fn ensure_path_outside_sync_root(output_path: &Path, sync_root: &Path) -> Result<(), CliError> {
    let norm_out = normalize_lexical(output_path);
    let norm_sync = normalize_lexical(sync_root);
    if norm_out == norm_sync || norm_out.starts_with(&norm_sync) {
        return Err(CliError::InvalidInput(
            "refusing to write plaintext --output inside the Nextcloud sync directory".to_owned(),
        ));
    }
    if let Ok(canon_sync) = fs::canonicalize(sync_root)
        && let Some(parent) = output_path.parent()
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && (canon_parent == canon_sync || canon_parent.starts_with(&canon_sync))
    {
        return Err(CliError::InvalidInput(
            "refusing to write plaintext --output inside the Nextcloud sync directory".to_owned(),
        ));
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn guess_mime_hint(virtual_path: &str, input_path: &Path) -> String {
    let ext = Path::new(virtual_path)
        .extension()
        .or_else(|| input_path.extension())
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    match ext.as_deref() {
        Some("txt") => "text/plain",
        Some("md" | "markdown") => "text/markdown",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("pdf") => "application/pdf",
        Some("docx") => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        Some("xlsx") => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        Some("pptx") => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        _ => "application/octet-stream",
    }
    .to_owned()
}
