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
//!   the server's pinned RFC 8032 Ed25519 `SignedCapabilityClaim` signature, key ID,
//!   expiry, and single-use anti-replay nonce before using any key material.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Cursor, Write as _};
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId, is_workspace_manifest_resource_id};
use veil_crypto::{
    CipherSuite, DEFAULT_CHUNK_SIZE, DocumentMetadata, Ed25519VerifyingKey,
    EncryptedWorkspaceManifest, MemoryLockPolicy, OpaqueBlobName, PayloadKey, SealedBlob,
    SecretBuffer, SharedSecretHandle, SignedBlobFreshnessCommitment, WkekEpochCommitment,
    WorkspaceManifest, constant_time_eq_digest, decrypt_sealed_blob_metadata,
    generate_symmetric_key, scrub_stack_frame, seal_blob_stream,
};
use veil_storage::{
    BlobAddress, BlobHydrationState, BlobId, BlobMetadata, BlobStream, StorageBackend,
    WriteCondition,
};

use crate::capability::{CapabilityAccessMode, is_editable_probe_fallback_code};
use crate::client::{
    BlobFreshnessCommitmentInputDto, CommitResourceBlobRequestDto, CommitResourceBlobResponseDto,
    KeyEnvelopeAccessResponseDto, WrappedEnvelopeInputDto,
};
use crate::commands::{
    CommandContext, MAX_DOCUMENT_BLOB_BYTES, MAX_MANIFEST_BLOB_BYTES, ensure_step_up,
    ephemeral_retrieve_best_available, ephemeral_retrieve_verified, open_mounted_storage,
    resolve_device_id, sanitize_terminal_text, sync_pending_workspace_manifest_envelope,
    unlock_device_keypair,
};
use crate::commitment::{
    CallerCommitmentSignerCoords, build_signed_blob_commitment, persist_resource_commitment_pin,
    resolve_caller_commitment_signer_coords, sha256_bytes, verify_commit_resource_blob_response,
    verify_create_resource_envelopes_response, verify_fetched_blob_commitment,
    verify_key_rotate_response, verify_opened_manifest_commitment,
};
use crate::envelope_codec::{
    PreUnlockedWorkspaceKey, RecipientDevicePublicKey, WORKSPACE_MANIFEST_AAD_CONTEXT,
    WORKSPACE_MANIFEST_RESOURCE_ID, find_active_device_envelope, manifest_resource_attr_key,
    unwrap_document_dek_dual_mode, unwrap_file_dek_from_server,
    wrap_dek_with_workspace_key_for_server, wrap_file_dek_for_server,
    wrap_workspace_key_for_server,
};
use crate::error::{
    CliError, ERR_COMMITMENT_CONFLICT, ERR_MANIFEST_ROLLBACK_DETECTED,
    ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED, ERR_WORKSPACE_AUTHORITY_INVALID,
};
use crate::identity_pins::{DirectoryDeviceView, IdentityPinStore};
use crate::keystore::UnlockedDeviceKeypair;
use crate::session::{
    is_symlink_or_reparse, open_dir_nofollow, secure_remove_file, validate_normal_file_name,
    verify_dir_identity,
};
use crate::verification_gate::{
    EpochVerificationMode, VerifiedEpochPinUpdates, VerifiedWorkspaceAuthorityChain,
    fetch_and_verify_workspace_authority, persist_verified_epoch_pins,
    prefetch_and_verify_workspace_epoch_metadata, reconcile_verified_authority_with_prefetched,
    verify_and_unlock_workspace_epoch, verify_and_unwrap_prefetched_epoch,
    verify_recipient_devices_against_roster,
};
use crate::workspace_state::{ResourceCommitmentPinV2, WorkspaceStateStore};
use crate::{EncryptArgs, ListArgs, OpenArgs, ShareArgs, UpdateArgs};

#[cfg(windows)]
const WIN_GENERIC_WRITE: u32 = 0x4000_0000;
#[cfg(windows)]
const WIN_READ_CONTROL: u32 = 0x0002_0000;
#[cfg(windows)]
const WIN_WRITE_DAC: u32 = 0x0004_0000;
#[cfg(windows)]
const WIN_FILE_READ_ATTRIBUTES: u32 = 0x0080;
#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Maximum optimistic-concurrency retry attempts for read-modify-write updates
/// against the encrypted workspace manifest blob.
const MAX_MANIFEST_UPDATE_RETRIES: usize = 5;

/// Maximum symlink indirection depth followed when checking `--output` safety.
const MAX_SYMLINK_HOPS: usize = 16;

/// Non-secret summary emitted by `veil encrypt` (`veil upload`).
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
    /// Number of active per-device wrapped envelopes published (`0` for team-pool WKEK->DEK).
    pub stored_envelopes: u64,
    /// Wrapping mode (`"workspace_wrapped"` or `"restricted_device_envelopes"`).
    pub wrapping_mode: String,
    /// Workspace key (`WKEK`) version used to wrap the DEK (present for `"workspace_wrapped"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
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
    /// Key wrapping mode (`"workspace_wrapped"` or `"restricted_device_envelopes"`).
    pub wrapping_mode: String,
    /// Workspace key (`WKEK`) version under which the document DEK is wrapped (when team-pool).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
}

/// Non-secret summary emitted by `veil update`.
#[derive(Debug, Clone, Serialize)]
pub struct UpdateOutput {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Superseded opaque blob identifier replaced after server rotation committed.
    pub previous_opaque_blob_id: String,
    /// New opaque blob identifier committed for the rotated revision.
    pub opaque_blob_id: String,
    /// Previous monotonic key version before rotation.
    pub previous_key_version: u32,
    /// New advanced monotonic key version after rotation.
    pub new_key_version: u32,
    /// Payload AEAD cipher suite used for the rotated blob.
    pub cipher_suite: String,
    /// New ciphertext byte length written atomically to blind storage.
    pub ciphertext_bytes: u64,
    /// Number of superseded per-device wrapped envelopes revoked on `veil-server`.
    pub revoked_previous_envelopes: u64,
    /// Number of newly wrapped per-device envelopes published to `veil-server`.
    pub stored_new_envelopes: u64,
    /// Key wrapping mode (`"workspace_wrapped"` or `"restricted_device_envelopes"`).
    pub wrapping_mode: String,
    /// Workspace key (`WKEK`) version bound to the rotated DEK (when team-pool).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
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

/// Unlocked manifest update context holding the pinned WKEK, manifest storage address,
/// `wk_version`, and payload cipher suite for optimistic-concurrency read-modify-write retries
/// and `O(1)` team-pool DEK wrapping.
pub(crate) struct UnlockedManifestContext {
    pub(crate) wkek_handle: SharedSecretHandle<PayloadKey>,
    pub(crate) wkek_buf_handle: SharedSecretHandle<SecretBuffer>,
    pub(crate) wk_version: u32,
    pub(crate) manifest_addr: BlobAddress,
    pub(crate) manifest_cipher: CipherSuite,
    pub(crate) manifest_retrieved: KeyEnvelopeAccessResponseDto,
    pub(crate) verified_authority: Option<VerifiedWorkspaceAuthorityChain>,
    pub(crate) verified_head_commitment: Option<WkekEpochCommitment>,
    pub(crate) signed_mode: bool,
}

impl UnlockedManifestContext {
    pub(crate) fn purge_now(&self) {
        self.wkek_handle.purge_now();
        self.wkek_buf_handle.purge_now();
    }

    pub(crate) fn pre_unlocked_wkek(&self) -> PreUnlockedWorkspaceKey {
        PreUnlockedWorkspaceKey {
            wkek_handle: self.wkek_buf_handle.clone(),
            wk_version: self.wk_version,
            manifest_blob_id: self.manifest_addr.blob_id.as_str().to_owned(),
            manifest_retrieved: Some(self.manifest_retrieved.clone()),
            verified_authority: self.verified_authority.clone(),
            verified_head_commitment: self.verified_head_commitment.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// `veil encrypt` (alias `veil upload`)
// ---------------------------------------------------------------------------

/// Executes `veil encrypt --workspace-id <WS_ID> --input <LOCAL_FILE> --virtual-path <VPATH>`.
pub async fn encrypt(
    ctx: &mut CommandContext<'_>,
    args: &EncryptArgs,
) -> Result<EncryptOutput, CliError> {
    if !args.recipient_user.is_empty() && !args.restricted {
        return Err(CliError::InvalidInput(
            "`--recipient-user` is only valid with `--restricted`; team-pool documents inherit workspace membership via WKEK"
                .to_owned(),
        ));
    }

    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let resource_id = match args.resource_id.as_deref() {
        Some(raw) => ResourceId::new(raw)?,
        None => ResourceId::new(format!("res_{}", Uuid::new_v4()))?,
    };
    if is_workspace_manifest_resource_id(resource_id.as_str()) {
        return Err(CliError::InvalidInput(format!(
            "resource_id `{}` is reserved for workspace manifests",
            resource_id.as_str()
        )));
    }

    let (input_file, plaintext_len) = open_regular_input_file_nofollow(&args.input)?;
    let mime_hint = args
        .mime_type
        .clone()
        .unwrap_or_else(|| guess_mime_hint(&args.virtual_path, &args.input));

    // Validate DocumentMetadata eagerly before touching keys or network.
    let doc_meta =
        DocumentMetadata::from_virtual_path(&args.virtual_path, mime_hint, Some(plaintext_len))?;
    let doc_meta_handle = ctx.registry.register_secret(doc_meta);

    let cipher_suite: CipherSuite = args.cipher.into();

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = encrypt_inner(
        ctx,
        &mut session,
        args,
        input_file,
        plaintext_len,
        &crypto_ws_id,
        &core_ws_id,
        &resource_id,
        cipher_suite,
        &doc_meta_handle,
    )
    .await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn encrypt_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &EncryptArgs,
    input_file: File,
    plaintext_len: u64,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    cipher_suite: CipherSuite,
    doc_meta_handle: &SharedSecretHandle<DocumentMetadata>,
) -> Result<EncryptOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let backend = mounted.as_dyn();
    let storage_ws_id = core_ws_id.to_storage_id()?;

    // If this workspace was initialized before an admin assigned a role, publish its pending
    // wrapped WKEK envelopes now (enforcing KeyWrapCreate on veil-server).
    let _ = sync_pending_workspace_manifest_envelope(ctx, session, core_ws_id, &device_id).await?;

    // Check editable manifest access BEFORE writing any blob to blind storage so ViewOnly
    // principals are rejected cleanly by veil-server without touching storage.
    // For non-restricted uploads with `--require-pq`, also enforce that the workspace WKEK
    // envelope itself is wrapped with Post-Quantum Hybrid `X25519 + ML-KEM-768`.
    let manifest_epoch_mode = if args.restricted {
        EpochVerificationMode::ReadOnlyUnwrap
    } else {
        EpochVerificationMode::ActiveWrite {
            require_pq: args.require_pq,
        }
    };
    let manifest_ctx = unlock_manifest_for_mutation(
        ctx,
        session,
        backend,
        core_ws_id,
        &storage_ws_id,
        &device_id,
        &keypair_handle,
        true,
        manifest_epoch_mode,
    )
    .await?;

    if !args.restricted && manifest_ctx.is_none() {
        keypair_handle.purge_now();
        return Err(CliError::Config(
            "workspace manifest is not initialized on veil-server; run `veil workspace create`/`veil workspace mount` first or pass `--restricted`"
                .to_owned(),
        ));
    }

    // Resolve recipient device public keys ONLY for `--restricted` per-device wrapping.
    // Default team-pool uploads wrap the DEK ONCE under WKEK (O(1), zero device fan-out).
    let (target_recipients, active_collaborators) = if args.restricted {
        collect_target_device_pubkeys(
            ctx,
            session,
            core_ws_id,
            None,
            &device_id,
            &args.recipient_user,
            &BTreeSet::new(),
            args.require_pq,
        )
        .await?
    } else {
        (Vec::new(), BTreeSet::new())
    };

    // Generate a fresh 256-bit DEK directly inside swap-pinned SecretBuffer memory.
    let dek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
    let dek_key = PayloadKey::from_secret_buffer(dek_buf.try_clone()?)?;
    let dek_buf_handle = ctx.registry.register_secret(dek_buf);
    let dek_key_handle = ctx.registry.register_secret(dek_key);

    let blob_name = OpaqueBlobName::random();
    let blob_id = BlobId::new(blob_name.as_str())?;
    let blob_addr = BlobAddress::new(storage_ws_id, blob_id);

    // Stream plaintext directly from the already-opened validated handle into AEAD ciphertext
    // (zero re-open TOCTOU, zero symlink follow, zero temp plaintext files).
    let exact_reader = ExactLengthReader::new(input_file, plaintext_len);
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
                exact_reader,
                &mut ciphertext,
            )
        })
    })?;
    let ciphertext_bytes = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);

    let (wrapped_envelopes, workspace_wrapped_dek, wrapping_mode, wrapped_wk_version) =
        if args.restricted {
            let mut envelopes = Vec::with_capacity(target_recipients.len());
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
                        recipient_pk,
                        args.require_pq,
                    )
                })?;
                envelopes.push(wrapped);
            }
            (
                envelopes,
                None,
                "restricted_device_envelopes".to_owned(),
                None,
            )
        } else {
            let mctx = manifest_ctx.as_ref().ok_or_else(|| {
                CliError::Config(
                    "workspace manifest is required for non-restricted team-pool upload".to_owned(),
                )
            })?;
            let wwd = dek_buf_handle.with_lock(|dek| {
                mctx.wkek_buf_handle.with_lock(|wkek| {
                    wrap_dek_with_workspace_key_for_server(
                        dek,
                        wkek,
                        core_ws_id.as_str(),
                        resource_id.as_str(),
                        mctx.manifest_cipher,
                        cipher_suite,
                        mctx.wk_version,
                        1,
                    )
                })
            })?;
            (
                Vec::new(),
                Some(wwd),
                "workspace_wrapped".to_owned(),
                Some(mctx.wk_version),
            )
        };

    // Scrub DEK buffers immediately after sealing and wrapping.
    dek_key_handle.purge_now();
    dek_buf_handle.purge_now();
    doc_meta_handle.purge_now();

    // Sign BlobFreshnessCommitment (revision = 1, prev = [0u8; 32]) on signed workspaces.
    let doc_blob_commitment = maybe_build_doc_blob_commitment(
        ctx,
        session,
        core_ws_id,
        resource_id,
        &device_id,
        &keypair_handle,
        1,
        None,
        1,
        blob_name.as_str(),
        &ciphertext,
        [0u8; 32],
        manifest_ctx
            .as_ref()
            .and_then(|m| m.verified_authority.as_ref()),
        ctx.now(),
    )
    .await?;

    let ciphertext_sha = sha256_bytes(&ciphertext);

    // Atomically write encrypted blob to blind storage.
    let new_blob_meta = backend
        .put_blob_atomic(
            &blob_addr,
            BlobStream::from_bytes(ciphertext),
            WriteCondition::IfNotExists,
        )
        .await?;

    // Publish wrapped DEK (O(1) WKEK-wrapped or restricted per-device) to veil-server;
    // delete staged blob ONLY on definitive server rejection.
    let blob_comm_input = doc_blob_commitment.as_ref().map(|(dto, _, _)| dto);
    let create_res = if let Some(ref wwd) = workspace_wrapped_dek {
        ctx.api
            .create_workspace_wrapped_resource_with_blob_commitment(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                resource_id,
                blob_name.as_str(),
                1,
                &args.tags,
                &device_id,
                wwd,
                blob_comm_input,
            )
            .await
    } else {
        ctx.api
            .create_resource_envelopes_with_blob_commitment(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                resource_id,
                blob_name.as_str(),
                1,
                &args.tags,
                &device_id,
                &wrapped_envelopes,
                None,
                blob_comm_input,
            )
            .await
    };

    let created = match create_res {
        Ok(resp) => resp,
        Err(err) => {
            if let Some(mctx) = manifest_ctx {
                mctx.purge_now();
            }
            if err.is_definitive_server_rejection() {
                let _ = backend
                    .delete_blob(&blob_addr, Some(&new_blob_meta.version))
                    .await;
            } else {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    resource_id = %resource_id,
                    opaque_blob_id = %blob_name,
                    "retaining staged ciphertext blob because server create outcome was ambiguous"
                );
            }
            return Err(err);
        }
    };

    if let Err(err) = verify_create_resource_envelopes_response(
        core_ws_id,
        resource_id,
        &created,
        blob_name.as_str(),
        1,
        1,
        &ciphertext_sha,
        doc_blob_commitment.as_ref().map(|(_, signed, _)| signed),
    ) {
        if let Some(mctx) = manifest_ctx {
            mctx.purge_now();
        }
        keypair_handle.purge_now();
        return Err(err);
    }

    if let Some((_, _, ref doc_pin)) = doc_blob_commitment {
        let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
        persist_resource_commitment_pin(
            &ws_store,
            core_ws_id,
            resource_id.as_str(),
            doc_pin,
            None,
            ctx.now(),
        )?;
    }

    // Update the encrypted WorkspaceManifest atomically via fresh-blob IfNotExists +
    // POST .../commitment CAS with bounded retry on 409 COMMITMENT_CONFLICT.
    let manifest_revision = if let Some(mut mctx) = manifest_ctx {
        let now = ctx.now();
        let rev_res = update_workspace_manifest_with_retry(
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
                manifest.record_entry(&args.virtual_path, blob_name.clone())?;
                manifest.custom_attributes.insert(
                    manifest_resource_attr_key(&args.virtual_path),
                    resource_id.as_str().to_owned(),
                );
                if args.restricted && !active_collaborators.is_empty() {
                    set_manifest_shares(manifest, resource_id.as_str(), &active_collaborators);
                }
                Ok(())
            },
        )
        .await;
        mctx.purge_now();
        Some(rev_res?)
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
        wrapping_mode,
        wk_version: created.wk_version.or(wrapped_wk_version),
        manifest_revision,
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        resource_id = %output.resource_id,
        opaque_blob_id = %output.opaque_blob_id,
        key_version = output.key_version,
        wrapping_mode = %output.wrapping_mode,
        wk_version = ?output.wk_version,
        "encrypted document and published wrapped key"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Encrypted document:")?;
        writeln!(
            ctx.stdout,
            "  workspace_id:     {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  resource_id:      {}",
            sanitize_terminal_text(&output.resource_id)
        )?;
        writeln!(
            ctx.stdout,
            "  opaque_blob_id:   {}",
            sanitize_terminal_text(&output.opaque_blob_id)
        )?;
        writeln!(
            ctx.stdout,
            "  cipher_suite:     {}",
            sanitize_terminal_text(&output.cipher_suite)
        )?;
        writeln!(ctx.stdout, "  key_version:      {}", output.key_version)?;
        writeln!(
            ctx.stdout,
            "  wrapping_mode:    {}",
            sanitize_terminal_text(&output.wrapping_mode)
        )?;
        if let Some(wk_ver) = output.wk_version {
            writeln!(ctx.stdout, "  wk_version:       {wk_ver}")?;
        }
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
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn list_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &ListArgs,
    _crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
) -> Result<ListOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    // Policy-checked ephemeral retrieval + pinned Ed25519 signature & expiry verification.
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let retrieved =
        ephemeral_retrieve_best_available(ctx, session, core_ws_id, &manifest_res_id, &device_id)
            .await?;

    let access_mode = retrieved.capability_claim.claims.access_mode;
    let manifest_blob_id_str = retrieved.current_blob_id.clone();

    // Mount ONLY this authorized workspace and perform VFS-safe listing (never hydrating placeholders).
    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let backend = mounted.as_dyn();
    let storage_ws_id = core_ws_id.to_storage_id()?;

    // Run ADR-005 §3.2.3 Path B ReadOnlyUnwrap verification gate (verifies authority chain,
    // commitment chain, HKDF key confirmation, manifest decrypt, and Path B key_chain continuity).
    let unlocked_epoch = verify_and_unlock_workspace_epoch(
        &ctx.api,
        &ctx.store,
        session,
        core_ws_id,
        &device_id,
        retrieved,
        &keypair_handle,
        &ctx.registry,
        Some(backend),
        EpochVerificationMode::ReadOnlyUnwrap,
        true,
        ctx.require_blob_commitments,
        ctx.now(),
        MemoryLockPolicy::BestEffort,
    )
    .await
    .map_err(CliError::from)?;
    keypair_handle.purge_now();
    unlocked_epoch.wkek_key_handle.purge_now();
    unlocked_epoch.wkek_buf_handle.purge_now();

    let blobs = backend.list_blobs(&storage_ws_id).await?;
    let conflicts = mounted.list_conflicts(&storage_ws_id).await?;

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

    let manifest_handle = unlocked_epoch.manifest_handle.ok_or_else(|| {
        CliError::Config("verified workspace manifest handle unavailable for listing".to_owned())
    })?;
    let output = manifest_handle.with_lock(|m: &mut WorkspaceManifest| {
        let mut indexed_blobs = BTreeSet::new();
        indexed_blobs.insert(manifest_blob_id_str.clone());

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
            manifest_blob_id: manifest_blob_id_str.clone(),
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
            sanitize_terminal_text(&output.display_name),
            sanitize_terminal_text(&output.workspace_id),
            output.manifest_revision,
            output.access_mode
        )?;
        if output.entries.is_empty() {
            writeln!(ctx.stdout, "  (empty)")?;
        } else {
            for entry in &output.entries {
                let res_label = entry.resource_id.as_deref().unwrap_or("-");
                writeln!(
                    ctx.stdout,
                    "  - {} | res={} | blob={} | {}B | {} | {}",
                    sanitize_terminal_text(&entry.virtual_path),
                    sanitize_terminal_text(res_label),
                    sanitize_terminal_text(&entry.opaque_blob_id),
                    entry.size_bytes,
                    sanitize_terminal_text(&entry.hydration),
                    sanitize_terminal_text(&entry.sync_status),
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
/// offline-verifies the pinned Ed25519 `SignedCapabilityClaim` signature & expiry, enforces
/// `view_only` restrictions (blocking `--output`), unwraps DEK into swap-pinned `PayloadKey`,
/// decrypts ciphertext from `NextcloudSyncBackend::get_blob` strictly in memory
/// (`ZeroizingPlaintext`), emits inspection metadata (or writes output only if explicitly
/// requested and permitted), and immediately calls `PurgeRegistry::on_file_close()` before exit.
pub async fn open(ctx: &mut CommandContext<'_>, args: &OpenArgs) -> Result<OpenOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let resource_id = ResourceId::new(&args.resource_id)?;

    if let Some(output_path) = &args.output {
        let _ = validate_normal_file_name(output_path)?;
        if let Ok(meta) = fs::symlink_metadata(output_path)
            && (is_symlink_or_reparse(&meta) || !meta.file_type().is_file())
        {
            return Err(CliError::InvalidInput(format!(
                "refusing to write plaintext --output to symbolic link or non-regular file `{}`",
                output_path.display()
            )));
        }
        if let Some(sync_root) = ctx.effective_local_sync_root() {
            ensure_path_outside_sync_root(output_path, sync_root)?;
        }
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
    ctx.api.clear_dpop_signer();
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

    // Ephemeral retrieval + strict pinned Ed25519 SignedCapabilityClaim verification.
    // Exporting plaintext via `--output` strictly requires `Editable` authorization
    // (zero fallback, zero envelopes released on edit denial).
    let retrieved = if args.output.is_some() {
        match ephemeral_retrieve_verified(
            ctx,
            session,
            core_ws_id,
            resource_id,
            &device_id,
            Some(CapabilityAccessMode::Editable),
        )
        .await
        {
            Ok(resp) => resp,
            Err(CliError::Server {
                status: 403,
                ref code,
                ..
            }) if is_editable_probe_fallback_code(code) => {
                keypair_handle.purge_now();
                return Err(CliError::CapabilityDenied(format!(
                    "server denied editable capability ({code}); exporting decrypted plaintext via --output is forbidden"
                )));
            }
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        }
    } else {
        ephemeral_retrieve_best_available(ctx, session, core_ws_id, resource_id, &device_id).await?
    };

    let claim = &retrieved.capability_claim.claims;
    if args.output.is_some() && claim.access_mode == CapabilityAccessMode::ViewOnly {
        keypair_handle.purge_now();
        return Err(CliError::CapabilityDenied(
            "server capability claim is view_only; exporting decrypted plaintext via --output is forbidden"
                .to_owned(),
        ));
    }

    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let backend = mounted.as_dyn();
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let blob_name = OpaqueBlobName::parse(&retrieved.current_blob_id)?;
    let blob_id = BlobId::new(blob_name.as_str())?;
    let blob_addr = BlobAddress::new(storage_ws_id, blob_id);

    // ADR-005 §3.5.3 + zero-`.await`-while-DEK-live: fetch ciphertext and verify its signed
    // BlobFreshnessCommitment STRICTLY BEFORE unwrapping any DEK/WKEK into RAM!
    let (ciphertext_bytes, blob_meta) = match backend.get_blob(&blob_addr).await {
        Ok(stream) => match stream.into_bytes_bounded(MAX_DOCUMENT_BLOB_BYTES).await {
            Ok(pair) => pair,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err.into());
            }
        },
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err.into());
        }
    };
    if let Err(err) = verify_fetched_blob_commitment(
        &ctx.api,
        &ctx.store,
        session,
        core_ws_id,
        resource_id,
        &ciphertext_bytes,
        &retrieved.current_blob_id,
        blob_meta.id.as_str(),
        &retrieved,
        None,
        None,
        false,
        ctx.require_blob_commitments,
        ctx.now(),
    )
    .await
    {
        keypair_handle.purge_now();
        return Err(err);
    }

    let unwrapped = match unwrap_document_dek_dual_mode(
        &ctx.api,
        &ctx.store,
        session,
        ctx.pinned_capability_key_fingerprint.as_deref(),
        backend,
        &ctx.registry,
        core_ws_id,
        resource_id,
        &device_id,
        &retrieved,
        &keypair_handle,
        None,
        ctx.require_blob_commitments,
        ctx.now(),
        MemoryLockPolicy::BestEffort,
    )
    .await
    {
        Ok(u) => {
            keypair_handle.purge_now();
            u
        }
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err);
        }
    };

    let cipher_suite = unwrapped.cipher_suite;
    let wrapping_mode = unwrapped.mode.as_str().to_owned();
    let wrapped_wk_version = unwrapped.mode.wk_version();

    let dek_key = PayloadKey::from_secret_buffer(unwrapped.dek)?;
    let dek_handle = ctx.registry.register_secret(dek_key);

    let sealed = SealedBlob {
        workspace_id: crypto_ws_id.clone(),
        blob_name,
        bytes: ciphertext_bytes,
    };

    // Decrypt strictly in memory into page-isolated ZeroizingPlaintext (SecretBuffer) with ZERO `.await`.
    let open_res = dek_handle.with_lock(|key| sealed.open(key, resource_id.as_str().as_bytes()));
    dek_handle.purge_now();
    let (doc_meta, plaintext) = open_res?;

    let doc_meta_handle = ctx.registry.register_secret(doc_meta);
    let plaintext_handle = ctx.registry.register_secret(plaintext);
    let sync_root_opt = ctx.effective_local_sync_root().map(Path::to_path_buf);

    let (plaintext_bytes, plaintext_sha256, written_output_path) =
        plaintext_handle.with_lock(|pt| {
            let slice = pt.try_as_slice()?;
            let digest = hex::encode(Sha256::digest(slice));
            let len = u64::try_from(slice.len()).unwrap_or(u64::MAX);
            let written = if let Some(out_path) = &args.output {
                write_plaintext_export_anchored(out_path, sync_root_opt.as_deref(), slice)?;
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
        wrapping_mode,
        wk_version: wrapped_wk_version,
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
        writeln!(
            ctx.stdout,
            "  workspace_id:       {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  resource_id:        {}",
            sanitize_terminal_text(&output.resource_id)
        )?;
        writeln!(
            ctx.stdout,
            "  opaque_blob_id:     {}",
            sanitize_terminal_text(&output.opaque_blob_id)
        )?;
        writeln!(
            ctx.stdout,
            "  virtual_path:       {}",
            sanitize_terminal_text(&output.virtual_path)
        )?;
        writeln!(
            ctx.stdout,
            "  original_filename:  {}",
            sanitize_terminal_text(&output.original_filename)
        )?;
        writeln!(
            ctx.stdout,
            "  mime_hint:          {}",
            sanitize_terminal_text(&output.mime_hint)
        )?;
        writeln!(
            ctx.stdout,
            "  document_version:   {}",
            output.document_version
        )?;
        writeln!(ctx.stdout, "  key_version:        {}", output.key_version)?;
        writeln!(
            ctx.stdout,
            "  cipher_suite:       {}",
            sanitize_terminal_text(&output.cipher_suite)
        )?;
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
            writeln!(
                ctx.stdout,
                "  written_output:     {}",
                sanitize_terminal_text(out)
            )?;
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
/// Crash-safe rotation workflow:
/// 1. Verifies `Editable` capability claim from `veil-server` (rejecting both server-side
///    and locally if `ViewOnly`).
/// 2. Preserves existing authorized collaborators tracked in `WorkspaceManifest` (pruning
///    any revoked collaborators automatically) alongside any explicit `--recipient-user` flags.
/// 3. Rotates DEK + fresh CSPRNG nonces (`key_version + 1`) and writes a brand-new opaque
///    blob via `put_blob_atomic(..., WriteCondition::IfNotExists)` without mutating the live
///    superseded blob.
/// 4. Commits rotation atomically on `veil-server` via `POST /v1/keys/rotate` with `new_blob_id`.
/// 5. Updates `WorkspaceManifest` via fresh-blob `IfNotExists` + atomic `POST .../commitment`
///    CAS with bounded retry on `409 COMMITMENT_CONFLICT`, and only then deletes the superseded
///    blob via `delete_blob(..., Some(&prev_version))`.
pub async fn update(
    ctx: &mut CommandContext<'_>,
    args: &UpdateArgs,
) -> Result<UpdateOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let resource_id = ResourceId::new(&args.resource_id)?;
    if is_workspace_manifest_resource_id(resource_id.as_str()) {
        return Err(CliError::InvalidInput(format!(
            "cannot update reserved manifest resource `{}` via `veil update`; use `veil workspace rotate-wkek`",
            resource_id.as_str()
        )));
    }

    let (input_file, new_plaintext_len) = open_regular_input_file_nofollow(&args.input)?;

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = Box::pin(update_inner(
        ctx,
        &mut session,
        args,
        input_file,
        &crypto_ws_id,
        &core_ws_id,
        &resource_id,
        new_plaintext_len,
    ))
    .await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn update_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &UpdateArgs,
    input_file: File,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    new_plaintext_len: u64,
) -> Result<UpdateOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    ensure_step_up(ctx, session, args.totp_stdin).await?;

    // Request Editable access mode so veil-server denies ViewOnly/Viewer principals with 403
    // before releasing any wrapped envelope, and offline-verify the pinned signed claim.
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

    let is_team_pool = retrieved.workspace_wrapped_dek.is_some();
    if is_team_pool && !args.recipient_user.is_empty() {
        keypair_handle.purge_now();
        return Err(CliError::InvalidInput(
            "`--recipient-user` is not valid for team-pool `WKEK`-wrapped documents; manage workspace access via `veil workspace add-member`"
                .to_owned(),
        ));
    }

    let mounted = open_mounted_storage(ctx, core_ws_id).await?;
    let backend = mounted.as_dyn();
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let old_blob_name = OpaqueBlobName::parse(&retrieved.current_blob_id)?;
    let old_blob_id = BlobId::new(old_blob_name.as_str())?;
    let old_blob_addr = BlobAddress::new(storage_ws_id.clone(), old_blob_id);

    // Unlock workspace manifest context so we can unwrap/rewrap team-pool DEKs under latest WKEK
    // and update the manifest's opaque blob reference after commit.
    let manifest_epoch_mode = if is_team_pool {
        EpochVerificationMode::ActiveWrite {
            require_pq: args.require_pq,
        }
    } else {
        EpochVerificationMode::ReadOnlyUnwrap
    };
    let manifest_ctx = unlock_manifest_for_mutation(
        ctx,
        session,
        backend,
        core_ws_id,
        &storage_ws_id,
        &device_id,
        &keypair_handle,
        false,
        manifest_epoch_mode,
    )
    .await?;

    if is_team_pool && manifest_ctx.is_none() {
        keypair_handle.purge_now();
        return Err(CliError::Config(
            "workspace manifest is required to rotate a team-pool WKEK-wrapped document".to_owned(),
        ));
    }

    // Fetch existing blob and verify ADR-005 §3.5.3 commitment STRICTLY BEFORE unwrapping the
    // old DEK so ZERO `.await` occurs while `old_dek_handle` is live in RAM.
    let (previous_blob_bytes, previous_blob_meta) = backend
        .get_blob(&old_blob_addr)
        .await?
        .into_bytes_bounded(MAX_DOCUMENT_BLOB_BYTES)
        .await?;
    verify_fetched_blob_commitment(
        &ctx.api,
        &ctx.store,
        session,
        core_ws_id,
        resource_id,
        &previous_blob_bytes,
        &retrieved.current_blob_id,
        previous_blob_meta.id.as_str(),
        &retrieved,
        manifest_ctx
            .as_ref()
            .and_then(|m| m.verified_authority.as_ref()),
        None,
        false,
        ctx.require_blob_commitments,
        ctx.now(),
    )
    .await?;

    let pre_unlocked = manifest_ctx
        .as_ref()
        .map(UnlockedManifestContext::pre_unlocked_wkek);
    let unwrapped = unwrap_document_dek_dual_mode(
        &ctx.api,
        &ctx.store,
        session,
        ctx.pinned_capability_key_fingerprint.as_deref(),
        backend,
        &ctx.registry,
        core_ws_id,
        resource_id,
        &device_id,
        &retrieved,
        &keypair_handle,
        pre_unlocked.as_ref(),
        ctx.require_blob_commitments,
        ctx.now(),
        MemoryLockPolicy::BestEffort,
    )
    .await?;

    let existing_cipher = unwrapped.cipher_suite;
    let old_dek_key = PayloadKey::from_secret_buffer(unwrapped.dek)?;
    let old_dek_handle = ctx.registry.register_secret(old_dek_key);

    let new_cipher: CipherSuite = args.cipher.map_or(existing_cipher, Into::into);

    let meta_res = old_dek_handle.with_lock(|old_key| {
        decrypt_sealed_blob_metadata(
            crypto_ws_id,
            &old_blob_name,
            old_key,
            resource_id.as_str().as_bytes(),
            Cursor::new(&previous_blob_bytes),
        )
    });
    old_dek_handle.purge_now();
    let mut doc_meta = meta_res?;

    doc_meta.record_revision(ctx.now(), Some(new_plaintext_len))?;
    let doc_virtual_path = doc_meta.virtual_path.clone();
    let doc_meta_handle = ctx.registry.register_secret(doc_meta);

    // For restricted/legacy per-device docs ONLY: honor server-authoritative
    // `active_recipient_user_ids` when present (falling back to manifest shares otherwise).
    // Team-pool docs wrap ONCE under latest WKEK with zero per-device fan-out.
    let (target_recipients, surviving_collaborators) = if is_team_pool {
        (Vec::new(), BTreeSet::new())
    } else {
        let tracked_collaborators = if !retrieved.active_recipient_user_ids.is_empty() {
            retrieved
                .active_recipient_user_ids
                .iter()
                .cloned()
                .collect()
        } else if let Some(mctx) = &manifest_ctx {
            read_tracked_collaborators(
                ctx,
                session,
                backend,
                core_ws_id,
                crypto_ws_id,
                mctx,
                resource_id.as_str(),
            )
            .await?
        } else {
            BTreeSet::new()
        };
        collect_target_device_pubkeys(
            ctx,
            session,
            core_ws_id,
            Some(resource_id),
            &device_id,
            &args.recipient_user,
            &tracked_collaborators,
            args.require_pq,
        )
        .await?
    };

    // Generate a fresh rotated 256-bit DEK and a brand-new opaque blob ID so the live blob
    // is never overwritten in place prior to server commit (crash-safe rotation).
    let new_dek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
    let new_dek_key = PayloadKey::from_secret_buffer(new_dek_buf.try_clone()?)?;
    let new_dek_buf_handle = ctx.registry.register_secret(new_dek_buf);
    let new_dek_key_handle = ctx.registry.register_secret(new_dek_key);

    let new_blob_name = OpaqueBlobName::random();
    let new_blob_id = BlobId::new(new_blob_name.as_str())?;
    let new_blob_addr = BlobAddress::new(storage_ws_id, new_blob_id);

    // Seal updated DocumentMetadata + new plaintext stream directly from the already-opened
    // validated handle (zero re-open TOCTOU, zero symlink follow).
    let exact_reader = ExactLengthReader::new(input_file, new_plaintext_len);
    let mut rotated_ciphertext = Vec::new();
    doc_meta_handle.with_lock(|meta| {
        new_dek_key_handle.with_lock(|key| {
            seal_blob_stream(
                crypto_ws_id,
                &new_blob_name,
                meta,
                new_cipher,
                key,
                resource_id.as_str().as_bytes(),
                DEFAULT_CHUNK_SIZE,
                exact_reader,
                &mut rotated_ciphertext,
            )
        })
    })?;
    let ciphertext_bytes = u64::try_from(rotated_ciphertext.len()).unwrap_or(u64::MAX);

    let (rotated_envelopes, rotated_workspace_dek, wrapping_mode, rotated_wk_version) =
        if is_team_pool {
            let mctx = manifest_ctx.as_ref().ok_or_else(|| {
                CliError::Config(
                    "workspace manifest is required to rotate a team-pool WKEK-wrapped document"
                        .to_owned(),
                )
            })?;
            let wwd = new_dek_buf_handle.with_lock(|dek| {
                mctx.wkek_buf_handle.with_lock(|wkek| {
                    wrap_dek_with_workspace_key_for_server(
                        dek,
                        wkek,
                        core_ws_id.as_str(),
                        resource_id.as_str(),
                        mctx.manifest_cipher,
                        new_cipher,
                        mctx.wk_version,
                        new_key_version,
                    )
                })
            })?;
            (
                Vec::new(),
                Some(wwd),
                "workspace_wrapped".to_owned(),
                Some(mctx.wk_version),
            )
        } else {
            let mut envelopes = Vec::with_capacity(target_recipients.len());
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
                        recipient_pk,
                        args.require_pq,
                    )
                })?;
                envelopes.push(wrapped);
            }
            (
                envelopes,
                None,
                "restricted_device_envelopes".to_owned(),
                None,
            )
        };

    // Scrub rotated DEK and decrypted metadata immediately.
    new_dek_key_handle.purge_now();
    new_dek_buf_handle.purge_now();
    doc_meta_handle.purge_now();

    // Sign BlobFreshnessCommitment for the rotated document (normal committed vs one-time legacy backfill).
    let (expected_doc_rev, new_doc_rev, prev_doc_sha) =
        compute_next_doc_commitment_transition(&retrieved, new_key_version)?;
    let doc_blob_commitment = maybe_build_doc_blob_commitment(
        ctx,
        session,
        core_ws_id,
        resource_id,
        &device_id,
        &keypair_handle,
        new_key_version,
        expected_doc_rev,
        new_doc_rev,
        new_blob_name.as_str(),
        &rotated_ciphertext,
        prev_doc_sha,
        manifest_ctx
            .as_ref()
            .and_then(|m| m.verified_authority.as_ref()),
        ctx.now(),
    )
    .await?;

    let rotated_sha = sha256_bytes(&rotated_ciphertext);

    // Step 1: Write new ciphertext blob atomically under fresh opaque ID (old blob untouched).
    let new_blob_meta = backend
        .put_blob_atomic(
            &new_blob_addr,
            BlobStream::from_bytes(rotated_ciphertext),
            WriteCondition::IfNotExists,
        )
        .await?;

    // Step 2: Commit rotation + new_blob_id on veil-server; delete staged blob ONLY on
    // definitive server rejection so an ambiguous network/5xx/408/429 error can never
    // destroy ciphertext that veil-server already committed.
    let blob_comm_input = doc_blob_commitment.as_ref().map(|(dto, _, _)| dto);
    let rotate_res = if let Some(ref wwd) = rotated_workspace_dek {
        ctx.api
            .rotate_workspace_wrapped_dek_with_blob_commitment(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                resource_id,
                new_blob_name.as_str(),
                new_key_version,
                Some(current_key_version),
                &device_id,
                wwd,
                blob_comm_input,
            )
            .await
    } else {
        ctx.api
            .rotate_keys_checked_with_blob_commitment(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                resource_id,
                new_blob_name.as_str(),
                new_key_version,
                Some(current_key_version),
                &device_id,
                &rotated_envelopes,
                args.require_pq,
                None,
                blob_comm_input,
            )
            .await
    };

    let rotate_resp = match rotate_res {
        Ok(resp) => resp,
        Err(err) => {
            if let Some(mctx) = manifest_ctx {
                mctx.purge_now();
            }
            if err.is_definitive_server_rejection() {
                let _ = backend
                    .delete_blob(&new_blob_addr, Some(&new_blob_meta.version))
                    .await;
            } else {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    resource_id = %resource_id,
                    opaque_blob_id = %new_blob_name,
                    "retaining staged ciphertext blob because server rotation outcome was ambiguous"
                );
            }
            return Err(err);
        }
    };

    if let Err(err) = verify_key_rotate_response(
        core_ws_id,
        resource_id,
        &rotate_resp,
        new_blob_name.as_str(),
        new_key_version,
        new_doc_rev,
        &rotated_sha,
        doc_blob_commitment.as_ref().map(|(_, signed, _)| signed),
    ) {
        if let Some(mctx) = manifest_ctx {
            mctx.purge_now();
        }
        keypair_handle.purge_now();
        return Err(err);
    }

    if let Some((_, _, ref doc_pin)) = doc_blob_commitment {
        let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
        persist_resource_commitment_pin(
            &ws_store,
            core_ws_id,
            resource_id.as_str(),
            doc_pin,
            None,
            ctx.now(),
        )?;
    }

    // Step 3: Update WorkspaceManifest via fresh-blob IfNotExists + POST .../commitment CAS
    // (keeping keypair_handle alive so DPoP and BlobFreshnessCommitment signing succeed!).
    if let Some(mut mctx) = manifest_ctx {
        let now = ctx.now();
        let upd_res = update_workspace_manifest_with_retry(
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
                manifest.record_entry(&doc_virtual_path, new_blob_name.clone())?;
                manifest.custom_attributes.insert(
                    manifest_resource_attr_key(&doc_virtual_path),
                    resource_id.as_str().to_owned(),
                );
                if !is_team_pool {
                    set_manifest_shares(manifest, resource_id.as_str(), &surviving_collaborators);
                }
                Ok(())
            },
        )
        .await;
        mctx.purge_now();
        keypair_handle.purge_now();
        let _ = upd_res?;
    } else {
        keypair_handle.purge_now();
    }

    // Step 4: Only AFTER server commit + manifest update succeed, delete the superseded old blob.
    let _ = backend
        .delete_blob(&old_blob_addr, Some(&previous_blob_meta.version))
        .await;

    let output = UpdateOutput {
        workspace_id: rotate_resp.workspace_id,
        resource_id: rotate_resp.resource_id,
        previous_opaque_blob_id: old_blob_name.as_str().to_owned(),
        opaque_blob_id: rotate_resp.current_blob_id,
        previous_key_version: current_key_version,
        new_key_version: rotate_resp.current_key_version,
        cipher_suite: new_cipher.as_str().to_owned(),
        ciphertext_bytes,
        revoked_previous_envelopes: rotate_resp.revoked_previous_envelopes,
        stored_new_envelopes: rotate_resp.stored_new_envelopes,
        wrapping_mode,
        wk_version: rotate_resp.wk_version.or(rotated_wk_version),
    };

    tracing::info!(
        workspace_id = %output.workspace_id,
        resource_id = %output.resource_id,
        previous_key_version = output.previous_key_version,
        new_key_version = output.new_key_version,
        wrapping_mode = %output.wrapping_mode,
        wk_version = ?output.wk_version,
        "rotated DEK and committed crash-safe new opaque blob"
    );

    if ctx.json {
        ctx.write_json(&output)?;
    } else {
        writeln!(ctx.stdout, "Updated document with key/nonce rotation:")?;
        writeln!(
            ctx.stdout,
            "  workspace_id:    {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  resource_id:     {}",
            sanitize_terminal_text(&output.resource_id)
        )?;
        writeln!(
            ctx.stdout,
            "  opaque_blob_id:  {} -> {}",
            sanitize_terminal_text(&output.previous_opaque_blob_id),
            sanitize_terminal_text(&output.opaque_blob_id)
        )?;
        writeln!(
            ctx.stdout,
            "  key_version:     {} -> {}",
            output.previous_key_version, output.new_key_version
        )?;
        writeln!(
            ctx.stdout,
            "  cipher_suite:    {}",
            sanitize_terminal_text(&output.cipher_suite)
        )?;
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
/// `veil-server`, records the collaborator in `WorkspaceManifest` so future key rotations
/// preserve their access, and purges all unwrapped key material before exit.
pub async fn share(
    ctx: &mut CommandContext<'_>,
    args: &ShareArgs,
) -> Result<ShareOutput, CliError> {
    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&args.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let resource_id = ResourceId::new(&args.resource_id)?;
    let recipient_user_id = UserId::new(&args.recipient_user)?;

    let mut session = ctx.store.load_for_server(ctx.api.base_url())?;
    let res = Box::pin(share_inner(
        ctx,
        &mut session,
        args,
        &crypto_ws_id,
        &core_ws_id,
        &resource_id,
        &recipient_user_id,
    ))
    .await;
    session.purge();
    ctx.api.clear_dpop_signer();
    let _ = ctx.registry.on_file_close();
    res
}

#[allow(clippy::too_many_lines)]
async fn share_inner(
    ctx: &mut CommandContext<'_>,
    session: &mut crate::session::LocalSession,
    args: &ShareArgs,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    recipient_user_id: &UserId,
) -> Result<ShareOutput, CliError> {
    let device_id = resolve_device_id(session, args.device_id.as_deref())?;
    let keypair_handle = unlock_device_keypair(ctx, session, &device_id, args.passphrase_stdin)?;
    if let Err(err) = ensure_step_up(ctx, session, args.totp_stdin).await {
        keypair_handle.purge_now();
        return Err(err);
    }

    let is_manifest = is_workspace_manifest_resource_id(resource_id.as_str());
    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let local_ws = match ws_store.load_optional_v2(core_ws_id) {
        Ok(ws) => ws,
        Err(err) => {
            keypair_handle.purge_now();
            return Err(err);
        }
    };
    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let now = ctx.now();

    let (share_resp, recipient_device_ids, manifest_shared) = if is_manifest {
        // Single-fetch 3-phase flow for manifest WKEK sharing (ZERO duplicate GET /authority,
        // ZERO 403 swallowing, ZERO plaintext WKEK across `.await`).
        let retrieved = match ephemeral_retrieve_verified(
            ctx,
            session,
            core_ws_id,
            resource_id,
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
        let current_key_version = retrieved.current_key_version;
        let mounted_opt = match super::open_mounted_storage_optional(ctx, core_ws_id).await {
            Ok(m) => m,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        let backend_opt = mounted_opt.as_ref().map(super::MountedCliStorage::as_dyn);
        let initial_identity_pins = match pin_store.load_snapshot() {
            Ok(p) => p,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };

        // Phase 1 (Async, ZERO plaintext WKEK in RAM): single GET /authority + commitment chain.
        let mut prefetched = match prefetch_and_verify_workspace_epoch_metadata(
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
        let effective_require_pq = args.require_pq
            || prefetched
                .head_commitment
                .as_ref()
                .is_some_and(|c| c.wrap_posture.is_strict_pq_hybrid());
        let recipient_auth_rpk = match prefetched
            .verified_authority_chain
            .last()
            .and_then(|stmt| {
                stmt.members
                    .iter()
                    .find(|m| m.user_id == recipient_user_id.as_str())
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
        if prefetched.signed_mode && recipient_auth_rpk.is_none() {
            keypair_handle.purge_now();
            return Err(CliError::security_code(
                ERR_WORKSPACE_AUTHORITY_INVALID,
                format!(
                    "recipient user `{recipient_user_id}` is not an active member in verified WorkspaceAuthorityStatement for `{core_ws_id}`"
                ),
            ));
        }

        // Fetch & verify recipient devices anchored in recipient_auth_rpk (staging pin updates
        // in `prefetched.staged_identity_pins` without persisting before Phase 2 succeeds).
        let recipient_keys_resp = match ctx
            .api
            .get_all_user_device_public_keys_with_roster(
                &session.access_token,
                session.step_up_token.as_ref(),
                recipient_user_id,
                Some(core_ws_id),
                Some(resource_id),
                Some(&device_id),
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
        let dir_views: Vec<DirectoryDeviceView<'_>> = recipient_keys_resp
            .devices
            .iter()
            .map(DirectoryDeviceView::from)
            .collect();
        let (verified_recipient_devices, _) = match verify_recipient_devices_against_roster(
            ctx.api.base_url(),
            recipient_user_id,
            &dir_views,
            recipient_keys_resp.root_identity.as_ref(),
            recipient_keys_resp.roster_statement.as_ref(),
            &recipient_keys_resp.roster_statements,
            recipient_auth_rpk.as_ref(),
            &mut prefetched.staged_identity_pins,
            None,
            effective_require_pq,
            now,
        ) {
            Ok(v) => v,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        let recipient_devices: Vec<(String, RecipientDevicePublicKey)> = verified_recipient_devices
            .into_iter()
            .map(|d| (d.device_id, d.pubkey))
            .collect();
        if recipient_devices.is_empty() {
            keypair_handle.purge_now();
            return Err(CliError::InvalidInput(format!(
                "recipient user `{recipient_user_id}` has no active enrolled devices"
            )));
        }

        // Phase 2 (100% Synchronous, ZERO `.await`): verify HKDF commitment & manifest,
        // wrap WKEK for verified recipient devices, and immediately purge all WKEK handles.
        let (new_envelopes, pin_updates) = {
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
            let payload_cipher = unlocked.manifest_cipher;
            let mut envelopes: Vec<WrappedEnvelopeInputDto> =
                Vec::with_capacity(recipient_devices.len());
            for (rec_dev_id, rec_pk) in &recipient_devices {
                let wrapped = unlocked.wkek_buf_handle.with_lock(|key| {
                    wrap_workspace_key_for_server(
                        key,
                        core_ws_id.as_str(),
                        recipient_user_id.as_str(),
                        rec_dev_id,
                        payload_cipher,
                        current_key_version,
                        rec_pk,
                        effective_require_pq,
                    )
                });
                match wrapped {
                    Ok(env) => envelopes.push(env),
                    Err(err) => {
                        unlocked.purge_secrets();
                        keypair_handle.purge_now();
                        return Err(err);
                    }
                }
            }
            let updates = unlocked.pin_updates.clone();
            unlocked.purge_secrets();
            (envelopes, updates)
        };

        // Phase 3: Atomically persist verified epoch & recipient roster pins before sharing.
        if let Err(err) =
            persist_verified_epoch_pins(&ctx.store, core_ws_id, &pin_updates, true, now)
        {
            keypair_handle.purge_now();
            return Err(err);
        }

        let share_resp = match ctx
            .api
            .share_resource_envelopes(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                resource_id,
                &device_id,
                &new_envelopes,
            )
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };

        let recipient_device_ids: Vec<String> =
            recipient_devices.into_iter().map(|(id, _)| id).collect();
        (share_resp, recipient_device_ids, true)
    } else {
        // Non-manifest resource sharing: verify signed workspace authority (never swallowing 403
        // when the workspace already has a local signed authority pin!) so recipient RPK_u is
        // anchored in WorkspaceAuthorityStatement over blind TOFU.
        let local_has_authority_pin = local_ws
            .as_ref()
            .is_some_and(|w| w.security_pin.has_any_signed_pin());
        let verified_authority = match fetch_and_verify_workspace_authority(
            &ctx.api,
            session,
            core_ws_id,
            local_ws.as_ref(),
        )
        .await
        {
            Ok(auth) => Some(auth),
            Err(crate::verification_gate::VerificationGateError::Cli(CliError::Server {
                status: 403,
                ..
            })) if !local_has_authority_pin => None,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err.into_cli_error());
            }
        };
        let recipient_auth_rpk = match verified_authority
            .as_ref()
            .map(|a| a.member_root_pk(recipient_user_id.as_str()))
            .transpose()
        {
            Ok(opt) => opt.flatten(),
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };

        let mut identity_pins = match pin_store.load_snapshot() {
            Ok(p) => p,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };

        // Fetch recipient's active device public keys PLUS signed DeviceRosterStatement and verify!
        let recipient_keys_resp = match ctx
            .api
            .get_all_user_device_public_keys_with_roster(
                &session.access_token,
                session.step_up_token.as_ref(),
                recipient_user_id,
                Some(core_ws_id),
                Some(resource_id),
                Some(&device_id),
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

        let dir_views: Vec<DirectoryDeviceView<'_>> = recipient_keys_resp
            .devices
            .iter()
            .map(DirectoryDeviceView::from)
            .collect();
        let (verified_recipient_devices, _) = match verify_recipient_devices_against_roster(
            ctx.api.base_url(),
            recipient_user_id,
            &dir_views,
            recipient_keys_resp.root_identity.as_ref(),
            recipient_keys_resp.roster_statement.as_ref(),
            &recipient_keys_resp.roster_statements,
            recipient_auth_rpk.as_ref(),
            &mut identity_pins,
            None,
            args.require_pq,
            now,
        ) {
            Ok(v) => v,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        if identity_pins.is_dirty()
            && let Err(err) = pin_store.save_snapshot(&identity_pins)
        {
            keypair_handle.purge_now();
            return Err(err);
        }

        let recipient_devices: Vec<(String, RecipientDevicePublicKey)> = verified_recipient_devices
            .into_iter()
            .map(|d| (d.device_id, d.pubkey))
            .collect();
        if recipient_devices.is_empty() {
            keypair_handle.purge_now();
            return Err(CliError::InvalidInput(format!(
                "recipient user `{recipient_user_id}` has no active enrolled devices"
            )));
        }

        // Retrieve caller's current wrapped envelope and verify pinned Ed25519 capability claim.
        let retrieved = match ephemeral_retrieve_verified(
            ctx,
            session,
            core_ws_id,
            resource_id,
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

        if retrieved.workspace_wrapped_dek.is_some() {
            keypair_handle.purge_now();
            return Err(CliError::InvalidInput(format!(
                "resource `{resource_id}` is a team-pool WKEK-wrapped document; grant access via `veil workspace add-member --workspace-id {core_ws_id} --user-id {recipient_user_id}` instead of per-file `veil share`"
            )));
        }
        let current_key_version = retrieved.current_key_version;

        let caller_env = match find_active_device_envelope(
            &retrieved.envelopes,
            device_id.as_str(),
            current_key_version,
        ) {
            Ok(env) => env,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };
        let (unwrapped_key, payload_cipher) = match keypair_handle.with_lock(|kp| {
            unwrap_file_dek_from_server(
                caller_env,
                kp,
                core_ws_id.as_str(),
                resource_id.as_str(),
                device_id.as_str(),
                current_key_version,
                MemoryLockPolicy::BestEffort,
            )
        }) {
            Ok(res) => res,
            Err(err) => {
                keypair_handle.purge_now();
                scrub_stack_frame();
                return Err(err);
            }
        };
        let unwrapped_key_handle = ctx.registry.register_secret(unwrapped_key);

        // Re-wrap file DEK client-side for every verified active recipient device.
        let mut new_envelopes: Vec<WrappedEnvelopeInputDto> =
            Vec::with_capacity(recipient_devices.len());
        for (rec_dev_id, rec_pk) in &recipient_devices {
            let wrapped = unwrapped_key_handle.with_lock(|key| {
                wrap_file_dek_for_server(
                    key,
                    core_ws_id.as_str(),
                    resource_id.as_str(),
                    recipient_user_id.as_str(),
                    rec_dev_id,
                    payload_cipher,
                    current_key_version,
                    rec_pk,
                    args.require_pq,
                )
            });
            match wrapped {
                Ok(env) => new_envelopes.push(env),
                Err(err) => {
                    unwrapped_key_handle.purge_now();
                    keypair_handle.purge_now();
                    scrub_stack_frame();
                    return Err(err);
                }
            }
        }

        // Immediately scrub unwrapped DEK before publishing.
        unwrapped_key_handle.purge_now();
        scrub_stack_frame();

        let share_resp = match ctx
            .api
            .share_resource_envelopes(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                resource_id,
                &device_id,
                &new_envelopes,
            )
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };

        // When sharing a document resource, reconcile workspace authority and (when the recipient
        // is a verified active workspace member) share the manifest WKEK envelope and record the
        // collaborator in `WorkspaceManifest` so future `veil update` rotations preserve them.
        let manifest_shared = match share_and_record_in_manifest_best_effort(
            ctx,
            session,
            crypto_ws_id,
            core_ws_id,
            resource_id,
            &device_id,
            recipient_user_id,
            &recipient_devices,
            verified_authority.as_ref(),
            recipient_auth_rpk.as_ref(),
            &keypair_handle,
            args.require_pq,
        )
        .await
        {
            Ok(shared) => shared,
            Err(err) => {
                keypair_handle.purge_now();
                return Err(err);
            }
        };

        let recipient_device_ids: Vec<String> =
            recipient_devices.into_iter().map(|(id, _)| id).collect();
        (share_resp, recipient_device_ids, manifest_shared)
    };

    keypair_handle.purge_now();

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
        writeln!(
            ctx.stdout,
            "  workspace_id:     {}",
            sanitize_terminal_text(&output.workspace_id)
        )?;
        writeln!(
            ctx.stdout,
            "  resource_id:      {}",
            sanitize_terminal_text(&output.resource_id)
        )?;
        writeln!(
            ctx.stdout,
            "  recipient_user:   {}",
            sanitize_terminal_text(&output.recipient_user_id)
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn share_and_record_in_manifest_best_effort(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    caller_device_id: &DeviceId,
    recipient_user_id: &UserId,
    recipient_devices: &[(String, RecipientDevicePublicKey)],
    initial_authority: Option<&VerifiedWorkspaceAuthorityChain>,
    initial_recipient_auth_rpk: Option<&Ed25519VerifyingKey>,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    require_pq: bool,
) -> Result<bool, CliError> {
    let Ok(manifest_res_id) = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID) else {
        return Ok(false);
    };
    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let local_ws = ws_store.load_optional_v2(core_ws_id)?;
    let has_signed_workspace_context = initial_authority.is_some_and(|a| !a.statements.is_empty())
        || local_ws
            .as_ref()
            .is_some_and(|w| w.security_pin.has_any_signed_pin());
    let retrieved = match ephemeral_retrieve_verified(
        ctx,
        session,
        core_ws_id,
        &manifest_res_id,
        caller_device_id,
        None,
    )
    .await
    {
        Ok(retrieved) => retrieved,
        Err(CliError::Server {
            status: 403 | 404, ..
        }) if !has_signed_workspace_context => {
            return Ok(false);
        }
        Err(err) if err.error_code().is_some() || matches!(err, CliError::CapabilityDenied(_)) => {
            return Err(err);
        }
        Err(_) => return Ok(false),
    };

    let mounted_opt = super::open_mounted_storage_optional(ctx, core_ws_id).await?;
    let backend_opt = mounted_opt.as_ref().map(super::MountedCliStorage::as_dyn);
    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let initial_identity_pins = pin_store.load_snapshot()?;
    let now = ctx.now();

    // Phase 1 (Async, ZERO plaintext WKEK in RAM): verify authority, commitment chain,
    // Path A active signer, server-independent PQ posture, and download manifest ciphertext.
    let prefetched = match prefetch_and_verify_workspace_epoch_metadata(
        &ctx.api,
        session,
        core_ws_id,
        retrieved,
        local_ws.as_ref(),
        initial_identity_pins,
        backend_opt,
        EpochVerificationMode::ActiveManifestShare { require_pq },
        now,
    )
    .await
    {
        Ok(p) => p.with_require_blob_commitments(ctx.require_blob_commitments),
        Err(crate::verification_gate::VerificationGateError::Security { code, message }) => {
            // NEVER swallow ADR-005 authority/commitment/roster security violations into Ok(false)!
            return Err(CliError::security_code(code, message));
        }
        Err(
            crate::verification_gate::VerificationGateError::StaleRevokedSignerConfirmationRequired {
                message,
                ..
            },
        ) => {
            return Err(CliError::security_code(
                ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED,
                message,
            ));
        }
        Err(crate::verification_gate::VerificationGateError::Cli(
            err @ CliError::Server { status: 403, .. },
        )) if initial_authority.is_some_and(|a| !a.statements.is_empty())
            || local_ws
                .as_ref()
                .is_some_and(|w| w.security_pin.has_any_signed_pin()) =>
        {
            return Err(err);
        }
        Err(_) => return Ok(false),
    };

    // Reconcile the 1st GET /authority view against Phase 1's verified authority chain.
    // Fails closed on rollback, equivocation, genesis divergence, OR a split-view where the 1st
    // fetch returned None/empty (e.g., 403 or legacy) while Phase 1 returned signed statements.
    match initial_authority {
        Some(prev) => {
            let _ = reconcile_verified_authority_with_prefetched(prev, &prefetched)?;
            if prev.statements.is_empty() && prefetched.signed_mode {
                return Err(CliError::security_code(
                    ERR_WORKSPACE_AUTHORITY_INVALID,
                    format!(
                        "workspace authority activated between fetches for `{core_ws_id}`; refusing to wrap manifest WKEK for unanchored recipient devices"
                    ),
                ));
            }
        }
        None if prefetched.signed_mode => {
            return Err(CliError::security_code(
                ERR_WORKSPACE_AUTHORITY_INVALID,
                format!(
                    "initial GET /authority returned 403 while manifest verification returned signed WorkspaceAuthorityStatement for `{core_ws_id}`"
                ),
            ));
        }
        None => {}
    }

    // In signed workspaces, enforce strict membership and RPK_u consistency before wrapping WKEK.
    let should_share_manifest_wkek = if prefetched.signed_mode {
        let latest_member_rpk = prefetched
            .verified_authority_chain
            .last()
            .and_then(|stmt| {
                stmt.members
                    .iter()
                    .find(|m| m.user_id == recipient_user_id.as_str())
            })
            .map(|member| member.verifying_key().map_err(CliError::from))
            .transpose()?;
        match latest_member_rpk {
            None => {
                if initial_recipient_auth_rpk.is_some() {
                    return Err(CliError::security_code(
                        ERR_WORKSPACE_AUTHORITY_INVALID,
                        format!(
                            "recipient user `{recipient_user_id}` was removed from WorkspaceAuthorityStatement for `{core_ws_id}` between fetches"
                        ),
                    ));
                }
                // Resource-only collaborator (never a workspace member): do NOT wrap manifest WKEK.
                false
            }
            Some(latest_rpk) => {
                let Some(initial_rpk) = initial_recipient_auth_rpk else {
                    return Err(CliError::security_code(
                        ERR_WORKSPACE_AUTHORITY_INVALID,
                        format!(
                            "recipient user `{recipient_user_id}` was unanchored during initial authority fetch but present in manifest authority for `{core_ws_id}`"
                        ),
                    ));
                };
                if !constant_time_eq_digest(latest_rpk.as_bytes(), initial_rpk.as_bytes()) {
                    return Err(CliError::security_code(
                        ERR_WORKSPACE_AUTHORITY_INVALID,
                        format!(
                            "recipient user `{recipient_user_id}` root public key changed in WorkspaceAuthorityStatement for `{core_ws_id}` between fetches"
                        ),
                    ));
                }
                true
            }
        }
    } else {
        true
    };

    let wk_version = prefetched.retrieved.current_key_version;
    let _retrieved_blob_id = prefetched.retrieved.current_blob_id.clone();
    let effective_require_pq = require_pq
        || prefetched
            .head_commitment
            .as_ref()
            .is_some_and(|c| c.wrap_posture.is_strict_pq_hybrid());

    // Phase 2 (100% Synchronous, ZERO `.await`): verify HKDF commitment & manifest, wrap WKEK
    // (when recipient is a verified workspace member), and IMMEDIATELY purge ALL WKEK handles
    // + scrub stack BEFORE any `.await`!
    let (wrapped_batch, pin_updates) = {
        let unlocked = match verify_and_unwrap_prefetched_epoch(
            prefetched.clone(),
            caller_device_id,
            keypair_handle,
            &ctx.registry,
            MemoryLockPolicy::BestEffort,
        ) {
            Ok(u) => u,
            Err(crate::verification_gate::VerificationGateError::Security { code, message }) => {
                scrub_stack_frame();
                return Err(CliError::security_code(code, message));
            }
            Err(
                crate::verification_gate::VerificationGateError::StaleRevokedSignerConfirmationRequired {
                    message,
                    ..
                },
            ) => {
                scrub_stack_frame();
                return Err(CliError::security_code(
                    ERR_WKEK_STALE_REVOKED_SIGNER_CONFIRMATION_REQUIRED,
                    message,
                ));
            }
            Err(_) => {
                scrub_stack_frame();
                return Ok(false);
            }
        };
        if let Some(ref mh) = unlocked.manifest_handle {
            mh.purge_now();
        }
        unlocked.wkek_key_handle.purge_now();
        let cipher_suite = unlocked.manifest_cipher;
        let mut batch = if should_share_manifest_wkek {
            Vec::with_capacity(recipient_devices.len())
        } else {
            Vec::new()
        };
        if should_share_manifest_wkek {
            for (rec_dev_id, rec_pk) in recipient_devices {
                let wrapped_res = unlocked.wkek_buf_handle.with_lock(|key| {
                    wrap_workspace_key_for_server(
                        key,
                        core_ws_id.as_str(),
                        recipient_user_id.as_str(),
                        rec_dev_id,
                        cipher_suite,
                        wk_version,
                        rec_pk,
                        effective_require_pq,
                    )
                });
                match wrapped_res {
                    Ok(wrapped) => batch.push(wrapped),
                    Err(err) => {
                        unlocked.purge_secrets();
                        if effective_require_pq {
                            return Err(err);
                        }
                        return Ok(false);
                    }
                }
            }
        }
        let updates = unlocked.pin_updates.clone();
        unlocked.purge_secrets();
        (batch, updates)
    };

    // Phase 3: Atomically persist verified epoch pins before publishing envelopes.
    persist_verified_epoch_pins(&ctx.store, core_ws_id, &pin_updates, true, now)?;

    // Publish manifest WKEK envelopes strictly when the recipient is a verified workspace member
    // (ZERO plaintext WKEK live in RAM across `.await`).
    let shared_ok = if should_share_manifest_wkek {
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
            Ok(_) => true,
            Err(CliError::Server {
                status: 409,
                ref code,
                ..
            }) if code == "ENVELOPE_REVOKED_AT_VERSION" => {
                return Err(CliError::InvalidInput(format!(
                    "cannot re-wrap WKEK v{wk_version} for `{recipient_user_id}` because an envelope at this version was previously revoked; run `veil workspace rotate-wkek --workspace-id {core_ws_id}` before re-adding this member or device"
                )));
            }
            Err(CliError::Server {
                status: 409,
                ref code,
                ..
            }) if code == "ENVELOPE_VERSION_CONFLICT" => {
                // Idempotent per-device fallback when a subset of devices already holds an active WKEK.
                for env in &wrapped_batch {
                    match ctx
                        .api
                        .share_resource_envelopes(
                            &session.access_token,
                            session.step_up_token.as_ref(),
                            core_ws_id,
                            &manifest_res_id,
                            caller_device_id,
                            std::slice::from_ref(env),
                        )
                        .await
                    {
                        Ok(_) => {}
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
                            return Err(CliError::InvalidInput(format!(
                                "cannot re-wrap WKEK v{wk_version} for `{recipient_user_id}` because an envelope at this version was previously revoked; run `veil workspace rotate-wkek --workspace-id {core_ws_id}` before re-adding this member or device"
                            )));
                        }
                        Err(err) => return Err(err),
                    }
                }
                true
            }
            Err(err) => return Err(err),
        }
    } else {
        false
    };

    // Record recipient_user_id under `shares:<resource_id>` inside the encrypted WorkspaceManifest
    // (when a storage backend is configured) via crash-safe fresh-blob `WriteCondition::IfNotExists`
    // + atomic `POST .../commitment` CAS (zero `WriteCondition::IfMatch` overwrites!).
    // Reads & writes ciphertext asynchronously, unwrapping WKEK only inside a 100% synchronous
    // zero-`.await` critical section with immediate purge + stack scrub.
    if let Some(mounted) = mounted_opt
        && let Ok(storage_ws_id) = core_ws_id.to_storage_id()
    {
        let backend = mounted.as_dyn();
        let mut current_prefetched = prefetched;
        if let Some(refreshed_ws) = ws_store.load_optional_v2(core_ws_id)? {
            current_prefetched.local_manifest_pin =
                refreshed_ws.security_pin.manifest_commitment_pin().cloned();
            current_prefetched.local_highest_wk_version =
                refreshed_ws.security_pin.highest_wk_version;
        }
        let mut caller_coords: Option<CallerCommitmentSignerCoords> =
            if current_prefetched.signed_mode {
                if !keypair_handle.with_lock(|kp| kp.has_signing_key()) {
                    return Err(CliError::Config(
                        "signed workspace manifest update requires a v3 Ed25519 device keypair"
                            .to_owned(),
                    ));
                }
                let auth_view = VerifiedWorkspaceAuthorityChain {
                    statements: current_prefetched.verified_authority_chain.clone(),
                    hashes: current_prefetched.verified_authority_hashes.clone(),
                    genesis_wk_version: current_prefetched.genesis_wk_version,
                };
                resolve_caller_commitment_signer_coords(
                    &ctx.api,
                    &ctx.store,
                    session,
                    core_ws_id,
                    caller_device_id,
                    Some(&auth_view),
                    now,
                )
                .await?
            } else {
                None
            };

        for attempt in 0..MAX_MANIFEST_UPDATE_RETRIES {
            if attempt > 0 {
                let fresh_retrieved = ephemeral_retrieve_verified(
                    ctx,
                    session,
                    core_ws_id,
                    &manifest_res_id,
                    caller_device_id,
                    None,
                )
                .await?;
                let fresh_local_ws = ws_store.load_optional_v2(core_ws_id)?;
                let fresh_id_pins = pin_store.load_snapshot()?;
                current_prefetched = prefetch_and_verify_workspace_epoch_metadata(
                    &ctx.api,
                    session,
                    core_ws_id,
                    fresh_retrieved,
                    fresh_local_ws.as_ref(),
                    fresh_id_pins,
                    None,
                    EpochVerificationMode::ActiveManifestShare { require_pq },
                    now,
                )
                .await
                .map_err(CliError::from)?
                .with_require_blob_commitments(ctx.require_blob_commitments);
                if current_prefetched.signed_mode {
                    if !keypair_handle.with_lock(|kp| kp.has_signing_key()) {
                        return Err(CliError::Config(
                            "signed workspace manifest update requires a v3 Ed25519 device keypair"
                                .to_owned(),
                        ));
                    }
                    let auth_view = VerifiedWorkspaceAuthorityChain {
                        statements: current_prefetched.verified_authority_chain.clone(),
                        hashes: current_prefetched.verified_authority_hashes.clone(),
                        genesis_wk_version: current_prefetched.genesis_wk_version,
                    };
                    caller_coords = resolve_caller_commitment_signer_coords(
                        &ctx.api,
                        &ctx.store,
                        session,
                        core_ws_id,
                        caller_device_id,
                        Some(&auth_view),
                        now,
                    )
                    .await?;
                }
            }

            let Ok(old_manifest_blob_id) =
                BlobId::new(&current_prefetched.retrieved.current_blob_id)
            else {
                break;
            };
            let old_manifest_addr = BlobAddress::new(storage_ws_id.clone(), old_manifest_blob_id);
            let Ok(blob_read) = backend.get_blob(&old_manifest_addr).await else {
                break;
            };
            let Ok((manifest_bytes, manifest_meta)) =
                blob_read.into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES).await
            else {
                break;
            };

            let new_blob_name = OpaqueBlobName::random();
            let updated_res: Result<StagedManifestShareCommit, CliError> = {
                let mut attempt_prefetched = current_prefetched.clone();
                attempt_prefetched.manifest_bytes = Some(manifest_bytes);
                attempt_prefetched.manifest_actual_blob_id =
                    Some(manifest_meta.id.as_str().to_owned());
                attempt_prefetched.manifest_version_token = Some(manifest_meta.version.clone());
                match verify_and_unwrap_prefetched_epoch(
                    attempt_prefetched,
                    caller_device_id,
                    keypair_handle,
                    &ctx.registry,
                    MemoryLockPolicy::BestEffort,
                ) {
                    Ok(u) => {
                        let seal_res = match u.manifest_handle {
                            Some(ref mh) => mh.with_lock(|m| {
                                let mut shares = parse_manifest_shares(m, resource_id.as_str());
                                shares.insert(recipient_user_id.as_str().to_owned());
                                set_manifest_shares(m, resource_id.as_str(), &shares);
                                let effective_ts = now.max(m.created_at);
                                m.bump_revision(effective_ts)?;
                                let new_rev = m.revision;
                                let wire = u.wkek_key_handle.with_lock(|key| {
                                    let enc = EncryptedWorkspaceManifest::seal(
                                        crypto_ws_id,
                                        m,
                                        u.manifest_cipher,
                                        key,
                                        WORKSPACE_MANIFEST_AAD_CONTEXT,
                                    )?;
                                    enc.to_bytes().map_err(CliError::from)
                                })?;
                                Ok::<(Vec<u8>, u64, u32), CliError>((wire, new_rev, u.wk_version))
                            }),
                            None => Err(CliError::Config(
                                "missing decrypted manifest handle during manifest share update"
                                    .to_owned(),
                            )),
                        };
                        let attempt_pin_updates = u.pin_updates.clone();
                        u.purge_secrets();
                        match seal_res {
                            Ok((wire, new_rev, wk_ver)) => {
                                let req_res = build_manifest_commit_request(
                                    &current_prefetched.retrieved,
                                    current_prefetched.signed_mode,
                                    core_ws_id,
                                    &manifest_res_id,
                                    wk_ver,
                                    new_rev,
                                    new_blob_name.as_str(),
                                    &wire,
                                    &session.user_id,
                                    caller_device_id,
                                    keypair_handle,
                                    caller_coords,
                                );
                                scrub_stack_frame();
                                req_res.map(|(commit_req, signed_commitment)| {
                                    StagedManifestShareCommit {
                                        wire,
                                        new_rev,
                                        wk_ver,
                                        commit_req,
                                        signed_commitment,
                                        pin_updates: attempt_pin_updates,
                                    }
                                })
                            }
                            Err(err) => {
                                scrub_stack_frame();
                                Err(err)
                            }
                        }
                    }
                    Err(err) => {
                        scrub_stack_frame();
                        Err(err.into_cli_error())
                    }
                }
            };
            let StagedManifestShareCommit {
                wire: updated_wire,
                new_rev,
                wk_ver,
                commit_req,
                signed_commitment,
                pin_updates: attempt_pin_updates,
            } = match updated_res {
                Ok(v) => v,
                Err(err) => {
                    // NEVER swallow ADR-005 rollback/authority/commitment security errors!
                    if err.error_code().is_some() || matches!(err, CliError::CapabilityDenied(_)) {
                        return Err(err);
                    }
                    break;
                }
            };

            if attempt > 0 {
                persist_verified_epoch_pins(
                    &ctx.store,
                    core_ws_id,
                    &attempt_pin_updates,
                    true,
                    now,
                )?;
            }

            let new_sha = sha256_bytes(&updated_wire);
            let new_blob_id = BlobId::new(new_blob_name.as_str())?;
            let new_manifest_addr = BlobAddress::new(storage_ws_id.clone(), new_blob_id);
            let Ok(staged_meta) = backend
                .put_blob_atomic(
                    &new_manifest_addr,
                    BlobStream::from_bytes(updated_wire),
                    WriteCondition::IfNotExists,
                )
                .await
            else {
                break;
            };

            match ctx
                .api
                .commit_resource_blob(
                    &session.access_token,
                    session.step_up_token.as_ref(),
                    core_ws_id,
                    &manifest_res_id,
                    &commit_req,
                )
                .await
            {
                Ok(committed) => {
                    let pin = verify_commit_resource_blob_response(
                        core_ws_id,
                        &manifest_res_id,
                        &committed,
                        new_blob_name.as_str(),
                        wk_ver,
                        new_rev,
                        &new_sha,
                        signed_commitment.as_ref(),
                    )?;
                    persist_resource_commitment_pin(
                        &ws_store,
                        core_ws_id,
                        WORKSPACE_MANIFEST_RESOURCE_ID,
                        &pin,
                        Some(new_blob_name.as_str()),
                        now,
                    )?;
                    let _ = backend
                        .delete_blob(&old_manifest_addr, Some(&manifest_meta.version))
                        .await;
                    break;
                }
                Err(err) => {
                    if err.is_definitive_server_rejection() {
                        let _ = backend
                            .delete_blob(&new_manifest_addr, Some(&staged_meta.version))
                            .await;
                    }
                    if err.server_code() == Some(ERR_COMMITMENT_CONFLICT)
                        && attempt + 1 < MAX_MANIFEST_UPDATE_RETRIES
                    {
                        continue;
                    }
                    break;
                }
            }
        }
    }

    Ok(shared_ok)
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

struct StagedManifestShareCommit {
    wire: Vec<u8>,
    new_rev: u64,
    wk_ver: u32,
    commit_req: CommitResourceBlobRequestDto,
    signed_commitment: Option<SignedBlobFreshnessCommitment>,
    pin_updates: VerifiedEpochPinUpdates,
}

fn manifest_shares_attr_key(resource_id: &str) -> String {
    format!("shares:{resource_id}")
}

fn parse_manifest_shares(manifest: &WorkspaceManifest, resource_id: &str) -> BTreeSet<String> {
    manifest
        .custom_attributes
        .get(&manifest_shares_attr_key(resource_id))
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn set_manifest_shares(
    manifest: &mut WorkspaceManifest,
    resource_id: &str,
    collaborators: &BTreeSet<String>,
) {
    let key = manifest_shares_attr_key(resource_id);
    if collaborators.is_empty() {
        manifest.custom_attributes.remove(&key);
    } else {
        let encoded = collaborators
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(",");
        manifest.custom_attributes.insert(key, encoded);
    }
}

/// Verifies that a workspace's active WKEK and active member device fleet contain zero
/// legacy classical-only (`x25519`) envelopes or devices when `--require-pq` is set on
/// team-pool document mutations (`veil encrypt --require-pq`, `veil update --require-pq`,
/// `veil workspace rotate-all --require-pq`).
pub(crate) async fn ensure_workspace_members_pq_only(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    core_ws_id: &WorkspaceId,
    caller_device_id: &DeviceId,
    active_recipient_user_ids: &[String],
    all_active_envelopes_pq_hybrid: Option<bool>,
) -> Result<(), CliError> {
    if all_active_envelopes_pq_hybrid == Some(false) {
        return Err(CliError::CapabilityDenied(format!(
            "workspace `{core_ws_id}` has at least one active classical `x25519` WKEK envelope which is rejected under `--require-pq`; rotate the workspace key with `veil workspace rotate-wkek --workspace-id {core_ws_id} --require-pq` after upgrading legacy devices"
        )));
    }

    // Verify every active device of the caller (pinned against local AEAD keystores, failing
    // closed if `caller_device_id` is omitted or non-active in GET /v1/devices).
    let own_devices = ctx.api.list_devices(&session.access_token).await?;
    let _ = crate::envelope_codec::collect_verified_caller_active_devices(
        &ctx.store,
        &session.user_id,
        caller_device_id,
        &own_devices.devices,
        true,
    )?;

    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let mut member_ids: BTreeSet<String> = active_recipient_user_ids.iter().cloned().collect();
    let mut inspected_roles = false;
    match ctx
        .api
        .list_workspace_roles(
            &session.access_token,
            session.step_up_token.as_ref(),
            core_ws_id,
            false,
        )
        .await
    {
        Ok(roles_resp) => {
            inspected_roles = true;
            for assignment in &roles_resp.roles {
                if assignment.resource_id.is_none() && assignment.revoked_at.is_none() {
                    member_ids.insert(assignment.user_id.clone());
                }
            }
        }
        Err(CliError::Server { status: 403, .. }) => {
            // Non-admin/non-owner editors cannot list workspace roles; fail closed unless the
            // server explicitly attested `all_active_envelopes_pq_hybrid == Some(true)`.
            if all_active_envelopes_pq_hybrid != Some(true) {
                return Err(CliError::CapabilityDenied(format!(
                    "cannot verify whether other workspace `{core_ws_id}` members hold classical-only devices under `--require-pq` (server did not attest PQ-only WKEK status)"
                )));
            }
        }
        Err(err) => return Err(err),
    }

    if inspected_roles || !member_ids.is_empty() {
        for member_uid_str in &member_ids {
            if member_uid_str == &session.user_id {
                continue;
            }
            let Ok(member_uid) = UserId::new(member_uid_str) else {
                continue;
            };
            match ctx
                .api
                .get_user_device_public_keys(
                    &session.access_token,
                    session.step_up_token.as_ref(),
                    &member_uid,
                    core_ws_id,
                    Some(&manifest_res_id),
                    caller_device_id,
                )
                .await
            {
                Ok(resp) => {
                    for dev in &resp.devices {
                        if dev.status == "active" {
                            let pk = RecipientDevicePublicKey::from_user_device_dto(dev)?;
                            pk.ensure_pq_if_required(&dev.device_id, true)?;
                        }
                    }
                }
                Err(CliError::Server { status: 404, .. }) => {}
                Err(CliError::Server { status: 403, .. })
                    if all_active_envelopes_pq_hybrid == Some(true) => {}
                Err(err) => return Err(err),
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn unlock_manifest_for_mutation(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    backend: &dyn StorageBackend,
    core_ws_id: &WorkspaceId,
    storage_ws_id: &veil_storage::WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    require_editable: bool,
    epoch_mode: EpochVerificationMode,
) -> Result<Option<UnlockedManifestContext>, CliError> {
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let requested_mode = if require_editable {
        Some(CapabilityAccessMode::Editable)
    } else {
        None
    };

    match ephemeral_retrieve_verified(
        ctx,
        session,
        core_ws_id,
        &manifest_res_id,
        device_id,
        requested_mode,
    )
    .await
    {
        Ok(resp) => {
            if require_editable
                && resp.capability_claim.claims.access_mode != CapabilityAccessMode::Editable
            {
                return Err(CliError::CapabilityDenied(
                    "workspace capability claim is view_only; mutation is not permitted".to_owned(),
                ));
            }
            let active_recipient_user_ids = resp.active_recipient_user_ids.clone();
            let all_active_envelopes_pq_hybrid = resp.all_active_envelopes_pq_hybrid;
            let manifest_retrieved = resp.clone();
            let require_pq_wkek = matches!(
                epoch_mode,
                EpochVerificationMode::ActiveWrite { require_pq: true }
            );

            let unlocked = verify_and_unlock_workspace_epoch(
                &ctx.api,
                &ctx.store,
                session,
                core_ws_id,
                device_id,
                resp,
                keypair_handle,
                &ctx.registry,
                Some(backend),
                epoch_mode,
                true,
                ctx.require_blob_commitments,
                ctx.now(),
                MemoryLockPolicy::BestEffort,
            )
            .await
            .map_err(CliError::from)?;

            if let Some(mh) = unlocked.manifest_handle {
                mh.purge_now();
            }

            // Legacy unsigned workspace fallback for `--require-pq` member fleet check.
            if !unlocked.signed_mode && require_pq_wkek {
                if let Err(err) = ensure_workspace_members_pq_only(
                    ctx,
                    session,
                    core_ws_id,
                    device_id,
                    &active_recipient_user_ids,
                    all_active_envelopes_pq_hybrid,
                )
                .await
                {
                    unlocked.wkek_key_handle.purge_now();
                    unlocked.wkek_buf_handle.purge_now();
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

            let manifest_blob_id = BlobId::new(&unlocked.manifest_blob_id)?;
            Ok(Some(UnlockedManifestContext {
                wkek_handle: unlocked.wkek_key_handle,
                wkek_buf_handle: unlocked.wkek_buf_handle,
                wk_version: unlocked.wk_version,
                manifest_addr: BlobAddress::new(storage_ws_id.clone(), manifest_blob_id),
                manifest_cipher: unlocked.manifest_cipher,
                manifest_retrieved,
                verified_authority,
                verified_head_commitment: unlocked.head_commitment,
                signed_mode: unlocked.signed_mode,
            }))
        }
        Err(CliError::Server { status: 404, .. }) => Ok(None),
        Err(err) => Err(err),
    }
}

async fn read_tracked_collaborators(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    backend: &dyn StorageBackend,
    core_ws_id: &WorkspaceId,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    mctx: &UnlockedManifestContext,
    resource_id: &str,
) -> Result<BTreeSet<String>, CliError> {
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let (manifest_bytes, manifest_meta) = backend
        .get_blob(&mctx.manifest_addr)
        .await?
        .into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES)
        .await?;
    let now = ctx.now();
    let fetched_outcome = verify_fetched_blob_commitment(
        &ctx.api,
        &ctx.store,
        session,
        core_ws_id,
        &manifest_res_id,
        &manifest_bytes,
        &mctx.manifest_retrieved.current_blob_id,
        manifest_meta.id.as_str(),
        &mctx.manifest_retrieved,
        mctx.verified_authority.as_ref(),
        mctx.verified_head_commitment.as_ref(),
        false,
        ctx.require_blob_commitments,
        now,
    )
    .await?;
    let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
    let manifest = mctx
        .wkek_handle
        .with_lock(|key| encrypted.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT))?;
    let manifest_handle = ctx.registry.register_secret(manifest);
    let opened_rev = manifest_handle.with_lock(|m| m.revision);
    if let Err(err) = verify_opened_manifest_commitment(
        &ctx.store,
        core_ws_id,
        opened_rev,
        fetched_outcome.expected_server_revision,
        &fetched_outcome.blob_sha256_hex,
        fetched_outcome.commitment_authority_seq,
        Some(mctx.wk_version),
        Some(&mctx.manifest_retrieved.current_blob_id),
        now,
    ) {
        manifest_handle.purge_now();
        return Err(err);
    }
    let shares = manifest_handle.with_lock(|m| parse_manifest_shares(m, resource_id));
    manifest_handle.purge_now();
    Ok(shares)
}

/// Computes `(expected_revision, new_revision, prev_blob_sha256)` for rotating a document
/// (handling both already-committed resources and one-time legacy backfill).
pub(crate) fn compute_next_doc_commitment_transition(
    retrieved: &KeyEnvelopeAccessResponseDto,
    new_key_version: u32,
) -> Result<(Option<u64>, u64, [u8; 32]), CliError> {
    if let (Some(old_sha_hex), Some(old_rev)) = (
        retrieved.current_blob_sha256_hex.as_deref(),
        retrieved.current_revision,
    ) {
        let prev_bytes = hex::decode(old_sha_hex).map_err(|_| {
            CliError::Config("invalid hex in retrieved current_blob_sha256_hex".to_owned())
        })?;
        let prev_sha: [u8; 32] = prev_bytes.try_into().map_err(|_| {
            CliError::Config("retrieved current_blob_sha256_hex must be 32 bytes".to_owned())
        })?;
        let next_rev = old_rev.checked_add(1).ok_or_else(|| {
            CliError::Config("resource revision counter overflowed u64::MAX".to_owned())
        })?;
        Ok((Some(old_rev), next_rev, prev_sha))
    } else {
        Ok((None, u64::from(new_key_version.max(1)), [0u8; 32]))
    }
}

/// Signs a `BlobFreshnessCommitment` for a document create or rotate when the workspace has
/// verified signed authority and the caller holds an active v3 Ed25519 device keypair.
///
/// Fails closed if the workspace has signed authority (`resolve_caller_commitment_signer_coords`
/// returns `Some`) while the caller lacks a v3 Ed25519 signing key (`M-6`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn maybe_build_doc_blob_commitment(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    key_version: u32,
    expected_revision: Option<u64>,
    new_revision: u64,
    blob_id: &str,
    ciphertext_bytes: &[u8],
    prev_blob_sha256: [u8; 32],
    verified_authority: Option<&VerifiedWorkspaceAuthorityChain>,
    now: DateTime<Utc>,
) -> Result<
    Option<(
        BlobFreshnessCommitmentInputDto,
        SignedBlobFreshnessCommitment,
        ResourceCommitmentPinV2,
    )>,
    CliError,
> {
    let Some(coords) = resolve_caller_commitment_signer_coords(
        &ctx.api,
        &ctx.store,
        session,
        core_ws_id,
        device_id,
        verified_authority,
        now,
    )
    .await?
    else {
        return Ok(None);
    };
    if !keypair_handle.with_lock(|kp| kp.has_signing_key()) {
        return Err(CliError::Config(format!(
            "signed workspace `{}` requires a v3 Ed25519 device keypair to sign blob commitments",
            core_ws_id.as_str()
        )));
    }
    let blob_sha256 = sha256_bytes(ciphertext_bytes);
    let signed = build_signed_blob_commitment(
        keypair_handle,
        core_ws_id,
        resource_id,
        key_version,
        new_revision,
        blob_id,
        blob_sha256,
        prev_blob_sha256,
        &session.user_id,
        device_id,
        coords,
    )?;
    let dto = BlobFreshnessCommitmentInputDto::from_signed(&signed, expected_revision);
    let pin = ResourceCommitmentPinV2 {
        highest_revision: signed.revision,
        last_blob_sha256_hex: hex::encode(blob_sha256),
        last_commitment_authority_seq: Some(signed.authority_seq),
        last_key_version: Some(key_version),
    };
    Ok(Some((dto, signed, pin)))
}

#[allow(clippy::too_many_arguments)]
fn build_manifest_commit_request(
    manifest_retrieved: &KeyEnvelopeAccessResponseDto,
    signed_mode: bool,
    core_ws_id: &WorkspaceId,
    manifest_res_id: &ResourceId,
    wk_version: u32,
    new_revision: u64,
    new_blob_id: &str,
    updated_wire: &[u8],
    signer_user_id: &str,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    caller_coords: Option<CallerCommitmentSignerCoords>,
) -> Result<
    (
        CommitResourceBlobRequestDto,
        Option<SignedBlobFreshnessCommitment>,
    ),
    CliError,
> {
    if signed_mode {
        let coords = caller_coords.ok_or_else(|| {
            CliError::Config(
                "signed workspace manifest update requires verified caller device roster coordinates and v3 Ed25519 device key".to_owned(),
            )
        })?;
        let (expected_sha_hex, expected_rev, prev_sha) = if let (Some(old_sha_hex), Some(old_rev)) = (
            manifest_retrieved.current_blob_sha256_hex.as_deref(),
            manifest_retrieved.current_revision,
        ) {
            let prev_bytes = hex::decode(old_sha_hex).map_err(|_| {
                CliError::Config("invalid hex in manifest current_blob_sha256_hex".to_owned())
            })?;
            let prev_arr: [u8; 32] = prev_bytes.try_into().map_err(|_| {
                CliError::Config("manifest current_blob_sha256_hex must be 32 bytes".to_owned())
            })?;
            (Some(old_sha_hex.to_owned()), Some(old_rev), prev_arr)
        } else {
            // One-time legacy backfill: prev_blob_sha256 = [0u8; 32], adopting manifest.revision.
            (None, None, [0u8; 32])
        };
        let new_sha256 = sha256_bytes(updated_wire);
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
        )?;
        let req = CommitResourceBlobRequestDto::signed(
            &manifest_retrieved.current_blob_id,
            wk_version,
            expected_sha_hex,
            expected_rev,
            &signed,
        );
        Ok((req, Some(signed)))
    } else {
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

fn apply_committed_manifest_to_retrieved(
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

/// Crash-safe optimistic-concurrency read-modify-write helper for [`EncryptedWorkspaceManifest`]
/// (ADR-005 §3.5.2):
/// - Allocates a fresh immutable [`OpaqueBlobName::random`] (`WriteCondition::IfNotExists`).
/// - Atomically swings `opaque_resources.current_blob_id` (and signed `BlobFreshnessCommitment`
///   on signed workspaces) via `POST /v1/workspaces/{ws}/resources/res_workspace_manifest/commitment`.
/// - Deletes staged ciphertext ONLY on [`CliError::is_definitive_server_rejection`].
/// - Retries up to [`MAX_MANIFEST_UPDATE_RETRIES`] times on HTTP `409 COMMITMENT_CONFLICT`.
/// - Best-effort deletes the superseded old manifest blob ONLY AFTER server CAS commits.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn update_workspace_manifest_with_retry<F>(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    backend: &dyn StorageBackend,
    core_ws_id: &WorkspaceId,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    mctx: &mut UnlockedManifestContext,
    now: DateTime<Utc>,
    mut mutate: F,
) -> Result<u64, CliError>
where
    F: FnMut(&mut WorkspaceManifest) -> Result<(), CliError>,
{
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);

    let mut caller_coords: Option<CallerCommitmentSignerCoords> = if mctx.signed_mode {
        if !keypair_handle.with_lock(|kp| kp.has_signing_key()) {
            return Err(CliError::Config(
                "signed workspace manifest update requires a v3 Ed25519 device keypair".to_owned(),
            ));
        }
        resolve_caller_commitment_signer_coords(
            &ctx.api,
            &ctx.store,
            session,
            core_ws_id,
            device_id,
            mctx.verified_authority.as_ref(),
            now,
        )
        .await?
    } else {
        None
    };

    for attempt in 0..MAX_MANIFEST_UPDATE_RETRIES {
        if attempt > 0 {
            let fresh_retrieved = ephemeral_retrieve_verified(
                ctx,
                session,
                core_ws_id,
                &manifest_res_id,
                device_id,
                Some(CapabilityAccessMode::Editable),
            )
            .await?;
            if fresh_retrieved.current_key_version < mctx.wk_version {
                return Err(CliError::security_code(
                    ERR_MANIFEST_ROLLBACK_DETECTED,
                    format!(
                        "workspace manifest key_version regressed during CAS retry ({} < verified epoch v{})",
                        fresh_retrieved.current_key_version, mctx.wk_version
                    ),
                ));
            }
            if fresh_retrieved.current_key_version > mctx.wk_version {
                return Err(CliError::security_code(
                    ERR_COMMITMENT_CONFLICT,
                    format!(
                        "workspace manifest key_version changed during CAS retry ({} > verified epoch v{}); re-run command to verify the new WKEK epoch",
                        fresh_retrieved.current_key_version, mctx.wk_version
                    ),
                ));
            }
            let fresh_blob_id = BlobId::new(&fresh_retrieved.current_blob_id)?;
            mctx.manifest_addr = BlobAddress::new(storage_ws_id.clone(), fresh_blob_id);
            mctx.manifest_retrieved = fresh_retrieved;
            if mctx.signed_mode {
                let local_ws = ws_store.load_optional_v2(core_ws_id)?;
                let refreshed_auth = fetch_and_verify_workspace_authority(
                    &ctx.api,
                    session,
                    core_ws_id,
                    local_ws.as_ref(),
                )
                .await?;
                mctx.verified_authority = Some(refreshed_auth);
                caller_coords = resolve_caller_commitment_signer_coords(
                    &ctx.api,
                    &ctx.store,
                    session,
                    core_ws_id,
                    device_id,
                    mctx.verified_authority.as_ref(),
                    now,
                )
                .await?;
            }
        }

        let old_manifest_addr = mctx.manifest_addr.clone();
        let (manifest_bytes, manifest_meta) = backend
            .get_blob(&old_manifest_addr)
            .await?
            .into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES)
            .await?;
        // ADR-005 §3.5.3: verify fetched manifest commitment STRICTLY BEFORE decryption!
        let fetched_outcome = verify_fetched_blob_commitment(
            &ctx.api,
            &ctx.store,
            session,
            core_ws_id,
            &manifest_res_id,
            &manifest_bytes,
            &mctx.manifest_retrieved.current_blob_id,
            manifest_meta.id.as_str(),
            &mctx.manifest_retrieved,
            mctx.verified_authority.as_ref(),
            mctx.verified_head_commitment.as_ref(),
            false,
            ctx.require_blob_commitments,
            now,
        )
        .await?;

        let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
        let manifest = mctx
            .wkek_handle
            .with_lock(|key| encrypted.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT))?;
        let manifest_handle = ctx.registry.register_secret(manifest);

        let opened_rev = manifest_handle.with_lock(|m| m.revision);
        if let Err(err) = verify_opened_manifest_commitment(
            &ctx.store,
            core_ws_id,
            opened_rev,
            fetched_outcome.expected_server_revision,
            &fetched_outcome.blob_sha256_hex,
            fetched_outcome.commitment_authority_seq,
            Some(mctx.wk_version),
            Some(&mctx.manifest_retrieved.current_blob_id),
            now,
        ) {
            manifest_handle.purge_now();
            return Err(err);
        }

        let seal_res = manifest_handle.with_lock(|m| {
            mutate(m)?;
            let effective_ts = now.max(m.created_at);
            m.bump_revision(effective_ts)?;
            let rev = m.revision;
            let wire = mctx.wkek_handle.with_lock(|key| {
                let enc = EncryptedWorkspaceManifest::seal(
                    crypto_ws_id,
                    m,
                    mctx.manifest_cipher,
                    key,
                    WORKSPACE_MANIFEST_AAD_CONTEXT,
                )?;
                enc.to_bytes()
            })?;
            Ok::<(u64, Vec<u8>), CliError>((rev, wire))
        });
        manifest_handle.purge_now();
        let (new_rev, updated_wire) = seal_res?;

        let new_blob_name = OpaqueBlobName::random();
        let new_blob_id = BlobId::new(new_blob_name.as_str())?;
        let new_manifest_addr = BlobAddress::new(storage_ws_id.clone(), new_blob_id);
        let new_sha = sha256_bytes(&updated_wire);

        let (commit_req, signed_commitment) = build_manifest_commit_request(
            &mctx.manifest_retrieved,
            mctx.signed_mode,
            core_ws_id,
            &manifest_res_id,
            mctx.wk_version,
            new_rev,
            new_blob_name.as_str(),
            &updated_wire,
            &session.user_id,
            device_id,
            keypair_handle,
            caller_coords,
        )?;

        let staged_meta = backend
            .put_blob_atomic(
                &new_manifest_addr,
                BlobStream::from_bytes(updated_wire),
                WriteCondition::IfNotExists,
            )
            .await?;

        match ctx
            .api
            .commit_resource_blob(
                &session.access_token,
                session.step_up_token.as_ref(),
                core_ws_id,
                &manifest_res_id,
                &commit_req,
            )
            .await
        {
            Ok(committed) => {
                let pin = verify_commit_resource_blob_response(
                    core_ws_id,
                    &manifest_res_id,
                    &committed,
                    new_blob_name.as_str(),
                    mctx.wk_version,
                    new_rev,
                    &new_sha,
                    signed_commitment.as_ref(),
                )?;
                mctx.manifest_addr = new_manifest_addr;
                apply_committed_manifest_to_retrieved(&mut mctx.manifest_retrieved, &committed);
                persist_resource_commitment_pin(
                    &ws_store,
                    core_ws_id,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    &pin,
                    Some(new_blob_name.as_str()),
                    now,
                )?;
                let _ = backend
                    .delete_blob(&old_manifest_addr, Some(&manifest_meta.version))
                    .await;
                return Ok(new_rev);
            }
            Err(err) => {
                if err.is_definitive_server_rejection() {
                    let _ = backend
                        .delete_blob(&new_manifest_addr, Some(&staged_meta.version))
                        .await;
                } else {
                    tracing::warn!(
                        workspace_id = %core_ws_id,
                        opaque_blob_id = %new_blob_name,
                        "retaining staged manifest blob because server commit outcome was ambiguous"
                    );
                }
                if err.server_code() == Some(ERR_COMMITMENT_CONFLICT)
                    && attempt + 1 < MAX_MANIFEST_UPDATE_RETRIES
                {
                    continue;
                }
                return Err(err);
            }
        }
    }

    Err(CliError::Config(
        "exceeded optimistic-concurrency retries while updating workspace manifest".to_owned(),
    ))
}

/// Collects active device public keys (hybrid PQ or classical) for:
/// - All active devices of the authenticated caller (`GET /v1/devices`), pinned against local
///   AEAD-authenticated keystores to stop server-driven downgrade or key substitution
/// - Every explicitly passed `--recipient-user` (fails closed if user is not authorized or has no active devices)
/// - Every previously tracked collaborator from `WorkspaceManifest` (pruning revoked/inactive users cleanly)
///
/// When `require_pq` is `true`, fails closed immediately if any collected active device is classical-only.
///
/// Returns `(recipient_device_entries, surviving_collaborator_user_ids)`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn collect_target_device_pubkeys(
    ctx: &CommandContext<'_>,
    session: &crate::session::LocalSession,
    core_ws_id: &WorkspaceId,
    resource_id: Option<&ResourceId>,
    caller_device_id: &DeviceId,
    explicit_recipient_users: &[String],
    tracked_collaborators: &BTreeSet<String>,
    require_pq: bool,
) -> Result<
    (
        Vec<(String, String, RecipientDevicePublicKey)>,
        BTreeSet<String>,
    ),
    CliError,
> {
    let mut seen_devices = BTreeSet::new();
    let mut recipients = Vec::new();
    let mut surviving_collaborators = BTreeSet::new();

    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let local_ws = ws_store.load_optional_v2(core_ws_id)?;
    let local_has_authority_pin = local_ws
        .as_ref()
        .is_some_and(|w| w.security_pin.has_any_signed_pin());
    let verified_authority = match fetch_and_verify_workspace_authority(
        &ctx.api,
        session,
        core_ws_id,
        local_ws.as_ref(),
    )
    .await
    {
        Ok(auth) => Some(auth),
        Err(crate::verification_gate::VerificationGateError::Cli(CliError::Server {
            status: 403,
            ..
        })) if !local_has_authority_pin => None,
        Err(err) => return Err(err.into_cli_error()),
    };

    let pin_store = IdentityPinStore::from_session_store(&ctx.store);
    let mut identity_pins = pin_store.load_snapshot()?;
    let now = ctx.now();

    // Always include all active devices of the authenticated caller, verifying signed roster
    // (when present) + local AEAD-authenticated device keystores fail-closed.
    let caller_uid = UserId::new(&session.user_id)?;
    let caller_auth_rpk = verified_authority
        .as_ref()
        .map(|a| a.member_root_pk(caller_uid.as_str()))
        .transpose()?
        .flatten();
    let own_devices = ctx.api.list_all_devices(&session.access_token).await?;
    let own_views: Vec<DirectoryDeviceView<'_>> = own_devices
        .devices
        .iter()
        .map(DirectoryDeviceView::from)
        .collect();
    let (verified_own, _) = verify_recipient_devices_against_roster(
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
    for dev in verified_own {
        if seen_devices.insert(dev.device_id.clone()) {
            recipients.push((dev.user_id, dev.device_id, dev.pubkey));
        }
    }

    let explicit_set: BTreeSet<String> = explicit_recipient_users
        .iter()
        .filter(|u| u.as_str() != session.user_id.as_str())
        .cloned()
        .collect();

    // Explicit --recipient-user entries fail closed if unauthorized, unverified, or missing active devices.
    for raw_user_id in &explicit_set {
        let user_id = UserId::new(raw_user_id)?;
        let auth_rpk = verified_authority
            .as_ref()
            .map(|a| a.member_root_pk(user_id.as_str()))
            .transpose()?
            .flatten();
        let resp = ctx
            .api
            .get_all_user_device_public_keys_with_roster(
                &session.access_token,
                session.step_up_token.as_ref(),
                &user_id,
                Some(core_ws_id),
                resource_id,
                Some(caller_device_id),
                None,
            )
            .await?;
        let views: Vec<DirectoryDeviceView<'_>> =
            resp.devices.iter().map(DirectoryDeviceView::from).collect();
        let (verified_devs, _) = verify_recipient_devices_against_roster(
            ctx.api.base_url(),
            &user_id,
            &views,
            resp.root_identity.as_ref(),
            resp.roster_statement.as_ref(),
            &resp.roster_statements,
            auth_rpk.as_ref(),
            &mut identity_pins,
            None,
            require_pq,
            now,
        )?;
        let mut added = 0usize;
        for dev in verified_devs {
            if seen_devices.insert(dev.device_id.clone()) {
                recipients.push((dev.user_id, dev.device_id, dev.pubkey));
                added += 1;
            }
        }
        if added == 0 {
            return Err(CliError::InvalidInput(format!(
                "recipient user `{user_id}` has no active enrolled devices"
            )));
        }
        surviving_collaborators.insert(user_id.as_str().to_owned());
    }

    // Previously tracked collaborators are preserved when still active in the workspace,
    // and automatically pruned if revoked (404 / empty active device list).
    for raw_user_id in tracked_collaborators {
        if raw_user_id == &session.user_id || explicit_set.contains(raw_user_id) {
            continue;
        }
        let Ok(user_id) = UserId::new(raw_user_id) else {
            continue;
        };
        let auth_rpk = verified_authority
            .as_ref()
            .map(|a| a.member_root_pk(user_id.as_str()))
            .transpose()?
            .flatten();
        match ctx
            .api
            .get_all_user_device_public_keys_with_roster(
                &session.access_token,
                session.step_up_token.as_ref(),
                &user_id,
                Some(core_ws_id),
                resource_id,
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
                    &user_id,
                    &views,
                    resp.root_identity.as_ref(),
                    resp.roster_statement.as_ref(),
                    &resp.roster_statements,
                    auth_rpk.as_ref(),
                    &mut identity_pins,
                    None,
                    require_pq,
                    now,
                )?;
                let mut added = 0usize;
                for dev in verified_devs {
                    if seen_devices.insert(dev.device_id.clone()) {
                        recipients.push((dev.user_id, dev.device_id, dev.pubkey));
                        added += 1;
                    }
                }
                if added > 0 {
                    surviving_collaborators.insert(user_id.as_str().to_owned());
                }
            }
            Err(CliError::Server { status: 404, .. }) => {
                // Collaborator no longer holds active workspace membership; prune on rotation.
            }
            Err(err) => return Err(err),
        }
    }

    if identity_pins.is_dirty() {
        pin_store.save_snapshot(&identity_pins)?;
    }

    if recipients.is_empty() {
        return Err(CliError::Config(
            "no active enrolled devices available to wrap key envelopes".to_owned(),
        ));
    }

    Ok((recipients, surviving_collaborators))
}

/// Conservative framing-overhead budget reserved for the encrypted blob envelope,
/// AEAD stream header, and per-chunk authentication tags (`DEFAULT_CHUNK_SIZE = 64 KiB`
/// over 256 MiB yields <= 4096 chunks * 21 B = ~86 KiB plus encrypted metadata).
const DOCUMENT_BLOB_FRAMING_RESERVE_BYTES: u64 = 1024 * 1024;

/// Maximum plaintext file size permitted by `veil encrypt` and `veil update` so that
/// the resulting sealed blob never exceeds `MAX_DOCUMENT_BLOB_BYTES` (256 MiB) and
/// cannot cause unbounded client RAM OOM or unreadable uploads.
const MAX_DOCUMENT_PLAINTEXT_BYTES: u64 =
    (MAX_DOCUMENT_BLOB_BYTES as u64).saturating_sub(DOCUMENT_BLOB_FRAMING_RESERVE_BYTES);

/// Opens an input file exactly once without following symlinks or reparse points,
/// validates that the open handle refers to a regular file within the plaintext size
/// ceiling, and returns `(File, byte_len)` strictly from that handle's metadata.
fn open_regular_input_file_nofollow(path: &Path) -> Result<(File, u64), CliError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = match opts.open(path) {
        Ok(file) => file,
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CliError::InvalidInput(format!(
                "input path `{}` must be a regular file (symbolic links are not permitted)",
                path.display()
            )));
        }
        Err(err) => return Err(CliError::Io(err)),
    };

    let meta = file.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(CliError::InvalidInput(format!(
            "input path `{}` must be a regular file (symlinks and special files are not permitted)",
            path.display()
        )));
    }
    let len = meta.len();
    if len > MAX_DOCUMENT_PLAINTEXT_BYTES {
        return Err(CliError::InvalidInput(format!(
            "input file `{}` is {} bytes, exceeding the maximum supported plaintext size of {} bytes",
            path.display(),
            len,
            MAX_DOCUMENT_PLAINTEXT_BYTES
        )));
    }

    Ok((file, len))
}

/// Reader wrapper enforcing that an already-open input handle yields the exact byte length
/// previously recorded in `DocumentMetadata::plaintext_bytes` (detecting concurrent truncation
/// or growth without re-opening by path).
struct ExactLengthReader<R> {
    inner: R,
    expected: u64,
    read_so_far: u64,
}

impl<R> ExactLengthReader<R> {
    const fn new(inner: R, expected: u64) -> Self {
        Self {
            inner,
            expected,
            read_so_far: 0,
        }
    }
}

impl<R: io::Read> io::Read for ExactLengthReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.inner.read(buf)?;
        if n == 0 {
            if self.read_so_far != self.expected {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "input file shrank during encryption (expected {} bytes, read {})",
                        self.expected, self.read_so_far
                    ),
                ));
            }
            return Ok(0);
        }
        let n_u64 = u64::try_from(n)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "read length overflow"))?;
        self.read_so_far = self.read_so_far.checked_add(n_u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "input byte count overflow")
        })?;
        if self.read_so_far > self.expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "input file grew beyond expected {} bytes during encryption",
                    self.expected
                ),
            ));
        }
        Ok(n)
    }
}

/// Handle-anchored atomic plaintext export writer that creates missing parent directories
/// safely outside `sync_root`, pins the verified parent directory handle, enforces owner-only
/// permissions/ACL on the temporary file BEFORE writing plaintext bytes, and re-verifies
/// parent identity and sync-root exclusion immediately prior to rename.
#[allow(clippy::too_many_lines)]
fn write_plaintext_export_anchored(
    out_path: &Path,
    sync_root: Option<&Path>,
    contents: &[u8],
) -> Result<(), CliError> {
    let file_name = validate_normal_file_name(out_path)?;
    let raw_parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let resolved_sync_initial = match sync_root {
        Some(sr) => Some(resolve_path_with_symlinks(sr, 0)?),
        None => None,
    };

    let abs_parent = if raw_parent.is_absolute() {
        raw_parent.to_path_buf()
    } else {
        std::env::current_dir()?.join(raw_parent)
    };

    // Walk parent components carefully: follow benign OS symlinks (e.g. macOS /var -> /private/var),
    // reject any resolved ancestor inside sync_root, and create missing subdirectories with 0o700
    // without altering permissions on pre-existing shared directories like /tmp or ~/Downloads.
    let mut cur = PathBuf::new();
    for comp in abs_parent.components() {
        match comp {
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if cur.exists() {
                    cur = fs::canonicalize(&cur)?;
                }
                let _ = cur.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if let Ok(canon) = fs::canonicalize(&cur) {
                            cur = canon;
                        } else if meta.file_type().is_symlink() {
                            return Err(CliError::InvalidInput(format!(
                                "refusing to export plaintext through dangling symlink `{}`",
                                cur.display()
                            )));
                        }
                        if let Some(ref sync_dir) = resolved_sync_initial
                            && (cur == *sync_dir || cur.starts_with(sync_dir))
                        {
                            return Err(CliError::InvalidInput(
                                "refusing to write plaintext --output inside the Nextcloud sync directory"
                                    .to_owned(),
                            ));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        if let Some(ref sync_dir) = resolved_sync_initial
                            && (cur == *sync_dir || cur.starts_with(sync_dir))
                        {
                            return Err(CliError::InvalidInput(
                                "refusing to create plaintext --output directory inside the Nextcloud sync directory"
                                    .to_owned(),
                            ));
                        }
                        let mut builder = DirBuilder::new();
                        builder.recursive(false);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::DirBuilderExt as _;
                            builder.mode(0o700);
                        }
                        builder.create(&cur)?;
                        cur = fs::canonicalize(&cur)?;
                    }
                    Err(err) => return Err(CliError::Io(err)),
                }
            }
        }
    }

    let canonical_parent = fs::canonicalize(&cur)?;
    let parent_handle = open_dir_nofollow(&canonical_parent)?;
    let parent_meta = parent_handle.metadata()?;
    if is_symlink_or_reparse(&parent_meta) || !parent_meta.is_dir() {
        return Err(CliError::InvalidInput(format!(
            "plaintext export parent `{}` is not a real directory",
            canonical_parent.display()
        )));
    }

    if let Some(sr) = sync_root {
        assert_canonical_dir_outside_sync_root(&canonical_parent, &parent_handle, sr)?;
    }

    let final_path = canonical_parent.join(&file_name);
    match fs::symlink_metadata(&final_path) {
        Ok(meta) if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() => {
            return Err(CliError::InvalidInput(format!(
                "refusing to overwrite symbolic link or non-regular file `{}`",
                final_path.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let tmp_name = format!(".veil-export-{}.part", Uuid::new_v4().simple());
    let tmp_path = canonical_parent.join(tmp_name);

    let export_res = (|| -> Result<(), CliError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            opts.access_mode(
                WIN_GENERIC_WRITE | WIN_READ_CONTROL | WIN_WRITE_DAC | WIN_FILE_READ_ATTRIBUTES,
            )
            .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let mut tmp_file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            tmp_file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(target_os = "windows")]
        {
            veil_sandbox::windows::apply_owner_only_protected_dacl_handle(&tmp_file, false)
                .map_err(|err| {
                    CliError::Config(format!(
                        "failed to apply owner-only Windows ACL to plaintext export file: {err}"
                    ))
                })?;
        }

        tmp_file.write_all(contents)?;
        tmp_file.sync_all()?;
        drop(tmp_file);

        verify_dir_identity(&canonical_parent, &parent_handle, &canonical_parent)?;
        if let Some(sr) = sync_root {
            assert_canonical_dir_outside_sync_root(&canonical_parent, &parent_handle, sr)?;
        }
        match fs::symlink_metadata(&final_path) {
            Ok(meta) if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() => {
                return Err(CliError::InvalidInput(format!(
                    "refusing to overwrite symbolic link or non-regular file `{}`",
                    final_path.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(CliError::Io(err)),
        }

        fs::rename(&tmp_path, &final_path)?;
        Ok(())
    })();

    if export_res.is_err() {
        let _ = secure_remove_file(&tmp_path);
    }

    export_res
}

fn assert_canonical_dir_outside_sync_root(
    canonical_parent: &Path,
    parent_handle: &File,
    sync_root: &Path,
) -> Result<(), CliError> {
    let resolved_sync = resolve_path_with_symlinks(sync_root, 0)?;
    if canonical_parent == resolved_sync || canonical_parent.starts_with(&resolved_sync) {
        return Err(CliError::InvalidInput(
            "refusing to write plaintext --output inside the Nextcloud sync directory".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let Ok(sync_meta) = fs::metadata(&resolved_sync) {
            let sync_id = (sync_meta.dev(), sync_meta.ino());
            let handle_meta = parent_handle.metadata()?;
            if (handle_meta.dev(), handle_meta.ino()) == sync_id {
                return Err(CliError::InvalidInput(
                    "refusing to write plaintext --output inside the Nextcloud sync directory"
                        .to_owned(),
                ));
            }
            for ancestor in canonical_parent.ancestors() {
                if let Ok(anc_meta) = fs::metadata(ancestor)
                    && (anc_meta.dev(), anc_meta.ino()) == sync_id
                {
                    return Err(CliError::InvalidInput(
                        "refusing to write plaintext --output inside the Nextcloud sync directory"
                            .to_owned(),
                    ));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = parent_handle;
    }
    Ok(())
}

/// Ensures `output_path` cannot resolve inside `sync_root`, walking existing ancestors
/// and following symlinks (including symlinks followed by non-existent subdirectories
/// and dangling symlinks pointing into `sync_root`).
fn ensure_path_outside_sync_root(output_path: &Path, sync_root: &Path) -> Result<(), CliError> {
    let resolved_out = resolve_path_with_symlinks(output_path, 0)?;
    let resolved_sync = resolve_path_with_symlinks(sync_root, 0)?;
    if resolved_out == resolved_sync || resolved_out.starts_with(&resolved_sync) {
        return Err(CliError::InvalidInput(
            "refusing to write plaintext --output inside the Nextcloud sync directory".to_owned(),
        ));
    }
    Ok(())
}

fn resolve_path_with_symlinks(path: &Path, depth: usize) -> Result<PathBuf, CliError> {
    if depth > MAX_SYMLINK_HOPS {
        return Err(CliError::InvalidInput(
            "too many levels of symbolic links while validating --output path".to_owned(),
        ));
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut cur = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if cur.exists() {
                    cur = fs::canonicalize(&cur)?;
                }
                let _ = cur.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if let Ok(canon) = fs::canonicalize(&cur) {
                        cur = canon;
                    } else if meta.file_type().is_symlink() {
                        // Dangling symlink: resolve its target relative to the symlink's parent.
                        let target = fs::read_link(&cur)?;
                        let resolved_target = if target.is_absolute() {
                            target
                        } else {
                            cur.parent().unwrap_or_else(|| Path::new("/")).join(target)
                        };
                        cur = resolve_path_with_symlinks(&resolved_target, depth + 1)?;
                    }
                }
            }
        }
    }

    Ok(cur)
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

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use tempfile::tempdir;

    use super::*;
    use crate::client::WrappedKeyEnvelopeDto;

    #[test]
    fn find_active_device_envelope_fails_closed_on_key_version_mismatch() {
        let stale_env = WrappedKeyEnvelopeDto {
            envelope_id: Uuid::new_v4(),
            workspace_id: "ws_test".to_owned(),
            resource_id: "res_doc".to_owned(),
            recipient_user_id: "usr_alice".to_owned(),
            recipient_device_id: "dev_alice_01".to_owned(),
            key_version: 1,
            wrap_algorithm: "x25519-hkdf-sha256-aes-256-gcm".to_owned(),
            payload_cipher_suite: "aes-256-gcm".to_owned(),
            ephemeral_public_key_b64: String::new(),
            kem_ciphertext_b64: None,
            nonce_b64: String::new(),
            wrapped_key_ciphertext_b64: String::new(),
            integrity_tag_b64: String::new(),
            aad_context_b64: String::new(),
            status: "active".to_owned(),
            created_at: Utc::now(),
            revoked_at: None,
        };

        assert!(
            find_active_device_envelope(std::slice::from_ref(&stale_env), "dev_alice_01", 1)
                .is_ok()
        );
        assert!(matches!(
            find_active_device_envelope(&[stale_env], "dev_alice_01", 2),
            Err(CliError::CapabilityDenied(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn ensure_path_outside_sync_root_blocks_symlink_with_nonexistent_subdir_and_dangling_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir().unwrap();
        let sync_root = tmp.path().join("sync");
        fs::create_dir_all(&sync_root).unwrap();

        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();

        // Symlink pointing to sync_root, followed by non-existent nested subdirectory.
        let link_to_sync = outside.join("link_to_sync");
        symlink(&sync_root, &link_to_sync).unwrap();
        let nested_via_symlink = link_to_sync.join("new_sub").join("deep").join("leak.txt");
        assert!(matches!(
            ensure_path_outside_sync_root(&nested_via_symlink, &sync_root),
            Err(CliError::InvalidInput(_))
        ));

        // Dangling symlink pointing directly into a non-existent subdir of sync_root.
        let dangling_link = outside.join("dangling_to_sync");
        symlink(sync_root.join("new_sub").join("leak.txt"), &dangling_link).unwrap();
        assert!(matches!(
            ensure_path_outside_sync_root(&dangling_link, &sync_root),
            Err(CliError::InvalidInput(_))
        ));

        // Legitimate path outside sync_root (even under a non-existent subdir) is allowed.
        let safe_out = outside.join("exports").join("safe.txt");
        assert!(ensure_path_outside_sync_root(&safe_out, &sync_root).is_ok());
    }

    #[test]
    fn compute_next_doc_commitment_transition_handles_committed_and_legacy_backfill() {
        let now = Utc::now();
        let h1 = "aa".repeat(32);
        let mut resp = KeyEnvelopeAccessResponseDto {
            workspace_id: "ws_11111111-1111-4111-8111-111111111111".to_owned(),
            resource_id: "res_doc_1".to_owned(),
            current_blob_id: "blob_1".to_owned(),
            current_key_version: 1,
            user_id: "usr_alice".to_owned(),
            device_id: "dev_alice_1".to_owned(),
            totp_verified: true,
            totp_verified_at: now,
            envelopes: Vec::new(),
            workspace_wrapped_dek: None,
            current_wk_version: Some(1),
            wkek_epoch_status: Some("active".to_owned()),
            wkek_stale_reason: None,
            wkek_stale_since: None,
            capability_claim: crate::capability::SignedCapabilityClaimDto {
                signature_algorithm: crate::capability::CAPABILITY_SIGNATURE_ALGORITHM.to_owned(),
                signature_b64: "AA==".to_owned(),
                claims: crate::capability::CapabilityClaimsDto {
                    claim_id: Uuid::new_v4(),
                    server_key_id: "srv".to_owned(),
                    user_id: "usr_alice".to_owned(),
                    device_id: "dev_alice_1".to_owned(),
                    workspace_id: "ws_11111111-1111-4111-8111-111111111111".to_owned(),
                    resource_id: "res_doc_1".to_owned(),
                    key_version: 1,
                    access_mode: CapabilityAccessMode::Editable,
                    watermark_required: false,
                    watermark_label: None,
                    retrieval_nonce: Some("nonce".to_owned()),
                    current_blob_id: Some("blob_1".to_owned()),
                    current_blob_sha256_hex: None,
                    current_revision: None,
                    issued_at: now,
                    expires_at: now,
                },
            },
            active_recipient_user_ids: Vec::new(),
            all_active_envelopes_pq_hybrid: Some(true),
            wkek_commitment: None,
            current_blob_sha256_hex: None,
            prev_blob_sha256_hex: None,
            current_revision: None,
            commitment_signature_algorithm: None,
            commitment_authority_seq: None,
            commitment_signer_user_id: None,
            commitment_signer_root_generation: None,
            commitment_signer_roster_seq: None,
            commitment_signer_device_id: None,
            commitment_signature_b64: None,
            commitment_pq_signature_b64: None,
        };

        // Uncommitted legacy row -> one-time backfill with expected_revision = None and prev = [0; 32].
        let (exp, next, prev) = compute_next_doc_commitment_transition(&resp, 2).unwrap();
        assert_eq!(exp, None);
        assert_eq!(next, 2);
        assert_eq!(prev, [0u8; 32]);

        // Committed row -> normal revision + 1 chaining from old SHA-256.
        resp.current_blob_sha256_hex = Some(h1);
        resp.current_revision = Some(4);
        let (exp, next, prev) = compute_next_doc_commitment_transition(&resp, 2).unwrap();
        assert_eq!(exp, Some(4));
        assert_eq!(next, 5);
        assert_eq!(prev, [0xAAu8; 32]);
    }

    #[test]
    fn open_regular_input_file_nofollow_rejects_directories_and_reads_original_after_swap() {
        let tmp = tempdir().unwrap();
        let dir_path = tmp.path().join("subdir");
        fs::create_dir(&dir_path).unwrap();
        assert!(open_regular_input_file_nofollow(&dir_path).is_err());

        let file_path = tmp.path().join("input.txt");
        fs::write(&file_path, b"original-secret-bytes").unwrap();
        let (file, len) = open_regular_input_file_nofollow(&file_path).unwrap();
        assert_eq!(len, 21);

        // Even if the path on disk is replaced after open, the pinned handle streams ONLY
        // the originally validated file's exact bytes (zero TOCTOU re-open).
        #[cfg(unix)]
        {
            fs::remove_file(&file_path).unwrap();
            fs::write(&file_path, b"ATTACKER-SWAPPED-CONTENT").unwrap();
        }
        let mut reader = ExactLengthReader::new(file, len);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"original-secret-bytes");
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_input_file_nofollow_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir().unwrap();
        let target = tmp.path().join("real.txt");
        fs::write(&target, b"real").unwrap();
        let link = tmp.path().join("link.txt");
        symlink(&target, &link).unwrap();

        let err = open_regular_input_file_nofollow(&link).unwrap_err();
        assert!(matches!(err, CliError::InvalidInput(_)));
    }

    #[test]
    fn exact_length_reader_detects_concurrent_shrink_growth_and_allows_empty_file() {
        let mut empty = ExactLengthReader::new(Cursor::new(Vec::<u8>::new()), 0);
        let mut buf = Vec::new();
        empty.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, Vec::<u8>::new());

        let mut exact = ExactLengthReader::new(Cursor::new(b"abcd".to_vec()), 4);
        assert_eq!(exact.read(&mut []).unwrap(), 0);
        let mut exact_out = Vec::new();
        exact.read_to_end(&mut exact_out).unwrap();
        assert_eq!(exact_out, b"abcd");

        let mut shrank = ExactLengthReader::new(Cursor::new(b"abc".to_vec()), 4);
        let err = shrank.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        let mut grew = ExactLengthReader::new(Cursor::new(b"abcde".to_vec()), 4);
        let err = grew.read_to_end(&mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn open_regular_input_file_nofollow_rejects_plaintext_exceeding_max_document_ceiling() {
        let tmp = tempdir().unwrap();
        let oversized = tmp.path().join("too_large.bin");
        let file = File::create(&oversized).unwrap();
        file.set_len(MAX_DOCUMENT_PLAINTEXT_BYTES + 1).unwrap();
        drop(file);

        let err = open_regular_input_file_nofollow(&oversized).unwrap_err();
        assert!(
            matches!(err, CliError::InvalidInput(ref msg) if msg.contains("exceeding the maximum supported plaintext size")),
            "expected InvalidInput size ceiling rejection, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_plaintext_export_anchored_rejects_symlink_target_and_sync_root_escape() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let tmp = tempdir().unwrap();
        let sync_root = tmp.path().join("sync");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&sync_root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // Refuses writing inside sync_root directly.
        let inside_sync = sync_root.join("leak.txt");
        assert!(matches!(
            write_plaintext_export_anchored(&inside_sync, Some(&sync_root), b"secret"),
            Err(CliError::InvalidInput(_))
        ));

        // Refuses writing through symlinked subdir pointing into sync_root.
        let link_dir = outside.join("link_to_sync");
        symlink(&sync_root, &link_dir).unwrap();
        assert!(matches!(
            write_plaintext_export_anchored(
                &link_dir.join("sub/leak.txt"),
                Some(&sync_root),
                b"secret"
            ),
            Err(CliError::InvalidInput(_))
        ));

        // Refuses overwriting an existing symlink target and preserves sentinel contents.
        let sentinel = outside.join("sentinel.txt");
        fs::write(&sentinel, b"DO_NOT_OVERWRITE").unwrap();
        let link_target = outside.join("out.txt");
        symlink(&sentinel, &link_target).unwrap();
        assert!(matches!(
            write_plaintext_export_anchored(&link_target, Some(&sync_root), b"new"),
            Err(CliError::InvalidInput(_))
        ));
        assert_eq!(fs::read(&sentinel).unwrap(), b"DO_NOT_OVERWRITE");

        // Succeeds atomically with 0o600 outside sync_root.
        let safe_out = outside.join("exports").join("plain.txt");
        write_plaintext_export_anchored(&safe_out, Some(&sync_root), b"clean-export").unwrap();
        assert_eq!(fs::read(&safe_out).unwrap(), b"clean-export");
        let mode = fs::metadata(&safe_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
