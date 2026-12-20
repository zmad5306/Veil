//! In-memory editor Open I/O interception (`#37`) and atomic Save/Close stream
//! interception with fresh CSPRNG nonces, crash-safe key rotation, optimistic
//! concurrency, and deterministic memory zeroization (`#38`).
//!
//! # Security & Zero-Knowledge Guarantees (HLR §4, §6, §7)
//! - Strictly `#![forbid(unsafe_code)]` (inherited from crate root) and compatible
//!   with workspace MSRV Rust `1.85` (uses real OS anonymous pipes via
//!   `veil_sandbox::MemoryPipePair` / `MemoryPipeChannel` and `veil_sandbox::OsPipeSandboxExecutor`;
//!   zero plaintext temp files on disk).
//! - Every open and save operation enforces pinned Ed25519 `SignedCapabilityClaim`
//!   verification (`CapabilityAccessMode::Editable`), editable format allowlisting
//!   (rejecting `.pdf` and images fail-closed), and exact `expected_session_id` +
//!   workspace-switch epoch continuity across every `.await` boundary.
//! - Plaintext bytes are streamed strictly in RAM through real OS anonymous pipes
//!   (`veil_sandbox::MemoryPipeChannel` with `VMEM` control header + 256-bit CSPRNG
//!   per-channel token verified in constant time + bounded 64 KiB sensitive payload frames)
//!   into swap-pinned / page-isolated [`SecretBuffer`] / [`ZeroizingPlaintext`] containers
//!   tracked by [`PurgeRegistry`].
//! - Standard saves re-encrypt with fresh 96-bit CSPRNG metadata and stream nonces
//!   under a fresh [`OpaqueBlobName::random()`] staged via [`WriteCondition::IfNotExists`]
//!   and atomically committed via `POST .../commitment` CAS so concurrent remote edits
//!   surface a clean `storage_conflict` error without clobbering remote ciphertext.
//! - Key-rotating saves (explicit or policy-triggered) follow Veil's crash-safe
//!   rotation protocol: pre-check optimistic concurrency, generate fresh 256-bit DEK
//!   and fresh [`OpaqueBlobName::random()`], seal in-memory stream with fresh CSPRNG
//!   nonces, wrap DEK for caller + surviving authorized collaborator devices, commit
//!   new blob atomically (`IfNotExists`), submit `POST /v1/keys/rotate` (rolling back
//!   and deleting the uncommitted new blob if server rotation fails), update the
//!   encrypted [`WorkspaceManifest`] via fresh-blob `IfNotExists` + atomic `POST .../commitment`
//!   CAS retry, and delete the superseded old blob only after commit succeeds.
//! - Close, document switch, workspace switch, session lock, logout, window close,
//!   and application exit unconditionally scrub all plaintext buffers, close live OS
//!   pipe handles, zeroize per-channel pipe tokens, staging buffers, and unwrapped keys
//!   via [`PurgeRegistry::on_file_close()`].

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest as _, Sha256};
use tauri::State;
use uuid::Uuid;
use veil_cli::envelope_codec::{
    RecipientDevicePublicKey, WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID,
    find_active_device_envelope, manifest_resource_attr_key, parse_cipher_suite_str,
    unwrap_dek_with_workspace_key_from_server, unwrap_file_dek_from_server,
    unwrap_workspace_key_from_server, wrap_dek_with_workspace_key_for_server,
    wrap_file_dek_for_server,
};
use veil_cli::{
    BlobFreshnessCommitmentInputDto, CapabilityAccessMode, CliError, CommitResourceBlobRequestDto,
    DirectoryDeviceView, ERR_BLOB_ROLLBACK_DETECTED, ERR_COMMITMENT_CONFLICT,
    ERR_MANIFEST_ROLLBACK_DETECTED, EpochVerificationMode, KeyEnvelopeAccessResponseDto,
    LocalSession, MAX_DEVICE_KEY_PAGES, ResourceCommitmentPinV2, SecretText, UnlockedDeviceKeypair,
    VeilApiClient, VerificationGateError, VerifiedBlobCommitmentOutcome,
    VerifiedWorkspaceAuthorityChain, WrappedKeyEnvelopeDto, build_signed_blob_commitment,
    ephemeral_retrieve_verified, fetch_and_verify_workspace_authority, sha256_bytes,
    verify_commit_resource_blob_response, verify_create_resource_envelopes_response,
    verify_fetched_blob_commitment_sync, verify_key_rotate_response,
    verify_opened_manifest_commitment_sync, verify_recipient_devices_against_roster,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, DEFAULT_CHUNK_SIZE, DocumentMetadata, EncryptedWorkspaceManifest,
    MemoryLockPolicy, OpaqueBlobName, PayloadKey, PurgeRegistry, Purgeable as _, SealedBlob,
    SecretBuffer, SharedSecretHandle, SignedBlobFreshnessCommitment, WkekEpochCommitment,
    WorkspaceManifest, ZeroizingPlaintext, decrypt_sealed_blob_metadata, generate_symmetric_key,
    resolve_workspace_key_version, scrub_stack_frame, seal_blob_stream,
};
use veil_sandbox::{
    DEFAULT_IPC_MAX_FRAME_BYTES, DEFAULT_IPC_QUEUE_DEPTH, IPC_FLAG_CONTROL, IPC_FLAG_END_OF_STREAM,
    IPC_FLAG_SENSITIVE_PAYLOAD, IpcFrame, MemoryPipeChannel, MemoryPipeConfig, MemoryPipePair,
    SandboxError, SandboxExecutor, SandboxPolicy, SandboxSpawnSpec,
};
use veil_storage::{BlobAddress, BlobId, BlobStream, StorageBackend, StorageError, WriteCondition};
use zeroize::Zeroizing;

use crate::display_protection::DisplayProtectionManager;
use crate::document_create::{
    MAX_DOCUMENT_BLOB_BYTES as CREATE_MAX_DOCUMENT_BLOB_BYTES, MAX_DOCUMENT_SEGMENT_BYTES,
    MAX_UPLOAD_PLAINTEXT_BYTES, infer_document_mime_type, join_folder_and_filename,
    manifest_has_case_insensitive_path, manifest_has_file_prefix_collision,
    normalize_target_folder_path, validate_document_filename,
};
use crate::draft_store::DraftEditorKind;
use crate::editor_runtime::{
    EditableDocumentFormat, EditorBufferDto, EditorPersistenceHardening, EditorRuntimeManager,
};
use crate::error::DesktopError;
use crate::ipc::{OpenDocumentSessionDto, OpenDocumentSessionRequest};
use crate::lok_bridge::{LokBridgeManager, LokEventSink, LokOpenDocumentResponseDto};
use crate::markdown_wiki::validate_and_capture_wiki_markdown_content;
use crate::sandbox_posture::SandboxPostureManager;
use crate::state::{
    DesktopAppState, MAX_DOCUMENT_BLOB_BYTES as READ_MAX_DOCUMENT_BLOB_BYTES,
    MAX_MANIFEST_BLOB_BYTES, ReloadedDocumentCommit, SavedDocumentClaimUpdate, SavedDocumentCommit,
    map_dpop_missing_to_vault_locked,
};
use crate::verification_adapter::{
    apply_committed_manifest_to_retrieved, build_manifest_commit_request_sync,
    compute_next_doc_commitment_transition, load_workspace_and_identity_pins_blocking,
    persist_resource_commitment_pin_blocking, prefetch_blob_verification_inputs_desktop,
    resolve_caller_commitment_signer_coords_desktop, verify_doc_write_precommit_commitment_desktop,
    verify_fetched_blob_commitment_desktop,
};
use crate::watermark::{
    CandidateWatermarkClaim, GetDocumentWatermarkSpecRequest, WatermarkSpecDto,
};

/// Wire magic prefix for authenticated in-memory pipe header frames.
const MEMORY_PIPE_MAGIC: [u8; 4] = *b"VMEM";

/// Fixed length (bytes) of per-channel CSPRNG authentication tokens.
const MEMORY_PIPE_AUTH_TOKEN_LEN: usize = 32;

/// Fixed byte length of the `IPC_FLAG_CONTROL` transfer header (`VMEM` + 32B token + 8B BE len).
const MEMORY_PIPE_HEADER_LEN: usize = 4 + MEMORY_PIPE_AUTH_TOKEN_LEN + 8;

/// Bounded chunk size (64 KiB) used while streaming sensitive plaintext across OS
/// `MemoryPipeChannel` pipes (well within `DEFAULT_IPC_MAX_FRAME_BYTES` = 4 MiB).
const OS_MEMORY_PIPE_CHUNK_BYTES: usize = 64 * 1024;

/// Bounded chunk size (4 KiB) for request/response interleaved streaming over a single
/// bidirectional sandboxed worker stdio pipe (safely below macOS/Linux/Windows pipe buffers).
const ANONYMOUS_STDIO_PIPE_CHUNK_BYTES: usize = 4 * 1024;

/// Default per-transfer I/O timeout for OS anonymous pipe streaming.
const OS_MEMORY_PIPE_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum optimistic-concurrency retries when updating `EncryptedWorkspaceManifest`.
const MAX_MANIFEST_UPDATE_RETRIES: usize = 4;

/// Default bounded execution timeout for external anonymous-pipe helper processes.
pub const DEFAULT_ANONYMOUS_PIPE_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// RAII Purge Scope Guard
// ---------------------------------------------------------------------------

pub(crate) struct ScopedPurgeGuard {
    registry: PurgeRegistry,
}

impl ScopedPurgeGuard {
    pub(crate) const fn new(registry: PurgeRegistry) -> Self {
        Self { registry }
    }
}

impl Drop for ScopedPurgeGuard {
    fn drop(&mut self) {
        let _ = self.registry.on_file_close();
    }
}

// ---------------------------------------------------------------------------
// Real OS Anonymous Pipe / `veil-sandbox::MemoryPipeChannel` Transport
// ---------------------------------------------------------------------------

/// Memory-backed OS transport mechanism used to stream plaintext between Rust core
/// and the editor runtime / sandboxed worker without touching persistent block storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryTransportKind {
    /// Real OS anonymous pipe pair (`AF_UNIX` `socketpair` on Unix, owner-only overlapped
    /// local named pipe on Windows) framed via `veil_sandbox::MemoryPipeChannel`.
    OsMemoryPipe,
    /// Sandboxed worker OS anonymous stdin/stdout pipe (`SandboxProcess::channel()`).
    AnonymousStdioPipe,
}

fn default_os_memory_pipe_config() -> MemoryPipeConfig {
    MemoryPipeConfig {
        max_frame_bytes: DEFAULT_IPC_MAX_FRAME_BYTES,
        queue_depth: DEFAULT_IPC_QUEUE_DEPTH,
        io_timeout: OS_MEMORY_PIPE_IO_TIMEOUT,
    }
}

/// Constant-time comparison for fixed-size per-channel authentication tokens.
fn constant_time_eq_32(lhs: &[u8; MEMORY_PIPE_AUTH_TOKEN_LEN], rhs: &[u8]) -> bool {
    if rhs.len() != MEMORY_PIPE_AUTH_TOKEN_LEN {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn build_transfer_header_frame(
    auth_token: &[u8; MEMORY_PIPE_AUTH_TOKEN_LEN],
    payload_len: usize,
) -> Result<IpcFrame, DesktopError> {
    let payload_len_u64 = u64::try_from(payload_len).map_err(|_| {
        DesktopError::InvalidInput("plaintext payload length overflows u64".to_owned())
    })?;
    let mut header = Zeroizing::new(Vec::with_capacity(MEMORY_PIPE_HEADER_LEN));
    header.extend_from_slice(&MEMORY_PIPE_MAGIC);
    header.extend_from_slice(auth_token);
    header.extend_from_slice(&payload_len_u64.to_be_bytes());
    Ok(IpcFrame::control(header.as_slice().to_vec()))
}

fn parse_and_verify_transfer_header_frame(
    frame: &IpcFrame,
    expected_token: &[u8; MEMORY_PIPE_AUTH_TOKEN_LEN],
    max_bytes: usize,
) -> Result<usize, DesktopError> {
    if frame.flags() != IPC_FLAG_CONTROL {
        return Err(DesktopError::SecurityPolicyViolation(
            "expected control header frame on OS memory pipe".to_owned(),
        ));
    }
    let payload = frame.payload();
    if payload.len() != MEMORY_PIPE_HEADER_LEN {
        return Err(DesktopError::SecurityPolicyViolation(
            "OS memory pipe control header frame has invalid length".to_owned(),
        ));
    }
    if payload[..4] != MEMORY_PIPE_MAGIC {
        return Err(DesktopError::SecurityPolicyViolation(
            "OS memory pipe frame magic mismatch".to_owned(),
        ));
    }
    if !constant_time_eq_32(expected_token, &payload[4..36]) {
        return Err(DesktopError::SecurityPolicyViolation(
            "OS memory pipe authentication token mismatch".to_owned(),
        ));
    }
    let len_bytes: [u8; 8] = payload[36..44].try_into().map_err(|_| {
        DesktopError::InvalidInput("invalid OS memory pipe length field".to_owned())
    })?;
    let declared_len_u64 = u64::from_be_bytes(len_bytes);
    let declared_len = usize::try_from(declared_len_u64).map_err(|_| {
        DesktopError::InvalidInput("OS memory pipe payload length overflows usize".to_owned())
    })?;
    if declared_len > max_bytes {
        return Err(DesktopError::InvalidInput(format!(
            "OS memory pipe frame declares {declared_len} bytes exceeding max {max_bytes}"
        )));
    }
    Ok(declared_len)
}

/// Sends `plaintext` across a real `veil_sandbox::MemoryPipeChannel` using a framed
/// control header (`VMEM` + 32-byte CSPRNG auth token + length), bounded 64 KiB
/// `IPC_FLAG_SENSITIVE_PAYLOAD` chunks, and `IPC_FLAG_END_OF_STREAM`.
pub(crate) fn send_chunked_payload_over_pipe(
    channel: &mut MemoryPipeChannel,
    auth_token: &[u8; MEMORY_PIPE_AUTH_TOKEN_LEN],
    plaintext: &[u8],
    max_bytes: usize,
) -> Result<(), DesktopError> {
    if plaintext.len() > max_bytes {
        return Err(DesktopError::InvalidInput(format!(
            "plaintext payload of {} bytes exceeds memory pipe limit of {max_bytes} bytes",
            plaintext.len()
        )));
    }
    let header_frame = build_transfer_header_frame(auth_token, plaintext.len())?;
    channel.send_frame(&header_frame)?;

    for chunk in plaintext.chunks(OS_MEMORY_PIPE_CHUNK_BYTES) {
        let data_frame = IpcFrame::sensitive_data(chunk.to_vec());
        channel.send_frame(&data_frame)?;
    }

    let eos_frame = IpcFrame::end_of_stream();
    channel.send_frame(&eos_frame)?;
    Ok(())
}

/// Receives and authenticates a chunked payload from a real `veil_sandbox::MemoryPipeChannel`,
/// enforcing the 32-byte CSPRNG auth token in constant time, exact declared length, and
/// `max_bytes` bounds while zeroizing all intermediate frames.
pub(crate) fn recv_chunked_payload_from_pipe(
    channel: &mut MemoryPipeChannel,
    expected_token: &[u8; MEMORY_PIPE_AUTH_TOKEN_LEN],
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let header_frame = channel.recv_frame()?;
    let declared_len =
        parse_and_verify_transfer_header_frame(&header_frame, expected_token, max_bytes)?;
    drop(header_frame);

    let mut received = Zeroizing::new(Vec::with_capacity(declared_len.min(256 * 1024)));
    loop {
        let frame = channel.recv_frame()?;
        match frame.flags() {
            IPC_FLAG_SENSITIVE_PAYLOAD => {
                let chunk = frame.payload();
                if chunk.is_empty() {
                    return Err(DesktopError::SecurityPolicyViolation(
                        "unexpected empty payload chunk on OS memory pipe".to_owned(),
                    ));
                }
                let next_len = received.len().checked_add(chunk.len()).ok_or_else(|| {
                    DesktopError::SecurityPolicyViolation(
                        "OS memory pipe payload length overflow".to_owned(),
                    )
                })?;
                if next_len > declared_len {
                    return Err(DesktopError::SecurityPolicyViolation(
                        "OS memory pipe payload exceeded declared length".to_owned(),
                    ));
                }
                received.extend_from_slice(chunk);
            }
            IPC_FLAG_END_OF_STREAM => {
                if !frame.payload().is_empty() {
                    return Err(DesktopError::SecurityPolicyViolation(
                        "OS memory pipe end-of-stream frame must have empty payload".to_owned(),
                    ));
                }
                if received.len() != declared_len {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "OS memory pipe stream ended after {} bytes (expected {declared_len})",
                        received.len()
                    )));
                }
                break;
            }
            _ => {
                return Err(DesktopError::SecurityPolicyViolation(
                    "unexpected IPC frame flag on OS memory pipe".to_owned(),
                ));
            }
        }
    }
    Ok(received)
}

/// Transfers `plaintext` concurrently across both ends of a live OS [`MemoryPipePair`]
/// using `std::thread::scope` so multi-megabyte payloads (exceeding OS pipe buffers and
/// `MemoryPipeConfig::queue_depth`) never deadlock on Linux, macOS, or Windows.
fn transfer_over_memory_pipe_pair(
    pair: &mut MemoryPipePair,
    parent_to_child: bool,
    plaintext: &[u8],
    auth_token: &[u8; MEMORY_PIPE_AUTH_TOKEN_LEN],
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    if plaintext.len() > max_bytes {
        return Err(DesktopError::InvalidInput(format!(
            "plaintext payload of {} bytes exceeds memory pipe limit of {max_bytes} bytes",
            plaintext.len()
        )));
    }
    let (sender, receiver) = if parent_to_child {
        (&mut pair.parent, &mut pair.child)
    } else {
        (&mut pair.child, &mut pair.parent)
    };

    std::thread::scope(|scope| {
        let send_handle = scope.spawn(move || {
            let res = send_chunked_payload_over_pipe(sender, auth_token, plaintext, max_bytes);
            if res.is_err() {
                sender.close();
            }
            res
        });

        let recv_res = recv_chunked_payload_from_pipe(receiver, auth_token, max_bytes);
        if recv_res.is_err() {
            receiver.close();
        }

        let send_res = send_handle.join().map_err(|_| {
            DesktopError::Runtime("OS memory pipe sender thread panicked".to_owned())
        })?;

        match (send_res, recv_res) {
            (Ok(()), Ok(bytes)) => Ok(bytes),
            (Err(send_err), _) => Err(send_err),
            (Ok(()), Err(recv_err)) => Err(recv_err),
        }
    })
}

/// Streams `plaintext` strictly through a real OS anonymous pipe pair
/// (`veil_sandbox::MemoryPipePair::new_os_pair`: `AF_UNIX` `socketpair` on Unix,
/// private owner-only overlapped named pipes on Windows) authenticated by a 256-bit
/// CSPRNG per-transfer token, returning a [`Zeroizing<Vec<u8>>`] buffer while zeroizing
/// every intermediate frame and never touching disk.
pub async fn stream_bytes_via_memory_pipe(
    plaintext: &[u8],
    auth_token: &SecretBuffer,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    if plaintext.len() > max_bytes {
        return Err(DesktopError::InvalidInput(format!(
            "plaintext payload of {} bytes exceeds memory pipe limit of {max_bytes} bytes",
            plaintext.len()
        )));
    }
    let token_arr = Zeroizing::new(*auth_token.try_as_array::<MEMORY_PIPE_AUTH_TOKEN_LEN>()?);
    let owned_payload = Zeroizing::new(plaintext.to_vec());

    tokio::task::spawn_blocking(move || {
        let mut pair = MemoryPipePair::new_os_pair(default_os_memory_pipe_config())?;
        let res =
            transfer_over_memory_pipe_pair(&mut pair, true, &owned_payload, &token_arr, max_bytes);
        pair.parent.close();
        pair.child.close();
        res
    })
    .await
    .map_err(|err| DesktopError::Runtime(format!("OS memory pipe transfer task failed: {err}")))?
}

/// Streams `plaintext` strictly through OS anonymous stdin/stdout pipes managed by
/// the host's configured [`SandboxPostureManager`] / [`SandboxExecutor`] into a sanitized,
/// persistence-hardened external helper executable and captures its output strictly into a
/// bounded [`Zeroizing<Vec<u8>>`] buffer with zero temporary files on disk and deterministic
/// process-tree reaping.
pub async fn stream_through_anonymous_stdio_pipe(
    executable: &Path,
    args: &[String],
    hardening: &EditorPersistenceHardening,
    plaintext: &[u8],
    max_output_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    stream_through_anonymous_stdio_pipe_with_timeout(
        executable,
        args,
        hardening,
        plaintext,
        max_output_bytes,
        DEFAULT_ANONYMOUS_PIPE_TIMEOUT,
    )
    .await
}

struct CancelledPurgeGuard {
    cancelled: Arc<AtomicBool>,
    registry: PurgeRegistry,
}

impl Drop for CancelledPurgeGuard {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let _ = self.registry.on_file_close();
    }
}

/// Streams `plaintext` strictly through OS anonymous pipes managed by the environment-configured
/// [`SandboxPostureManager`] / [`SandboxExecutor`] with an explicit bounded execution timeout
/// and unconditional [`PurgeRegistry`] RAII cancellation/reaping on drop or timeout.
pub async fn stream_through_anonymous_stdio_pipe_with_timeout(
    executable: &Path,
    args: &[String],
    hardening: &EditorPersistenceHardening,
    plaintext: &[u8],
    max_output_bytes: usize,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let posture = SandboxPostureManager::from_env()?;
    stream_through_anonymous_stdio_pipe_with_posture(
        executable,
        args,
        hardening,
        plaintext,
        max_output_bytes,
        timeout,
        &posture,
    )
    .await
}

/// Streams `plaintext` strictly through OS anonymous pipes governed by `sandbox_posture`,
/// enforcing configured `StrictFailClosed` / `PlatformAdaptive` sandbox compliance before
/// spawning the helper executable.
pub async fn stream_through_anonymous_stdio_pipe_with_posture(
    executable: &Path,
    args: &[String],
    hardening: &EditorPersistenceHardening,
    plaintext: &[u8],
    max_output_bytes: usize,
    timeout: Duration,
    sandbox_posture: &SandboxPostureManager,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let executor = sandbox_posture.executor()?;
    stream_through_anonymous_stdio_pipe_with_executor(
        executable,
        args,
        hardening,
        plaintext,
        max_output_bytes,
        timeout,
        executor,
    )
    .await
}

/// Streams `plaintext` strictly through OS anonymous pipes managed by the supplied
/// [`SandboxExecutor`] with an explicit bounded execution timeout, hardened [`SandboxPolicy`],
/// and unconditional [`PurgeRegistry`] RAII cancellation/reaping on drop or timeout.
#[allow(clippy::too_many_lines)]
pub async fn stream_through_anonymous_stdio_pipe_with_executor(
    executable: &Path,
    args: &[String],
    hardening: &EditorPersistenceHardening,
    plaintext: &[u8],
    max_output_bytes: usize,
    timeout: Duration,
    executor: Arc<dyn SandboxExecutor>,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    hardening.validate()?;
    if !executable.is_absolute() {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "anonymous pipe editor executable `{}` must be an absolute path",
            executable.display()
        )));
    }
    if timeout.is_zero() {
        return Err(DesktopError::InvalidInput(
            "anonymous pipe timeout must be greater than zero".to_owned(),
        ));
    }

    let mut spec = SandboxSpawnSpec::new(executable.to_path_buf(), "veil-anonymous-pipe-helper")
        .with_args(args.iter().cloned())
        .with_env("VEIL_EDITOR_NETWORK_DISABLED", "1");
    for (k, v) in hardening.env_vars() {
        spec = spec.with_env(k, v);
    }
    #[cfg(windows)]
    {
        if let Some(sysroot) = std::env::var_os("SYSTEMROOT") {
            spec = spec.with_env("SYSTEMROOT", sysroot.to_string_lossy().into_owned());
        }
    }

    let policy = SandboxPolicy::hardened_default();

    let transfer_token = generate_symmetric_key(MemoryLockPolicy::NoLock)?;
    let token_arr = Zeroizing::new(*transfer_token.try_as_array::<MEMORY_PIPE_AUTH_TOKEN_LEN>()?);
    let owned_payload = Zeroizing::new(plaintext.to_vec());

    // RAII `CancelledPurgeGuard` lives on the async future itself: if this future is cancelled
    // or dropped mid-flight (even before `spawn_blocking` finishes registering its purge hook),
    // setting `cancelled` BEFORE `on_file_close()` closes the race window so `spawn_blocking`
    // either aborts without spawning or immediately terminates & reaps the newly spawned tree.
    let worker_registry = PurgeRegistry::new();
    let cancelled = Arc::new(AtomicBool::new(false));
    let _future_drop_guard = CancelledPurgeGuard {
        cancelled: Arc::clone(&cancelled),
        registry: worker_registry.clone(),
    };
    let blocking_registry = worker_registry.clone();
    let blocking_cancelled = Arc::clone(&cancelled);

    let blocking_handle = tokio::task::spawn_blocking(move || {
        if blocking_cancelled.load(Ordering::SeqCst) {
            return Err(DesktopError::Runtime(
                "anonymous-pipe editor helper cancelled before spawn".to_owned(),
            ));
        }

        let mut proc_handle = executor
            .spawn(spec, &policy, &blocking_registry)
            .map_err(|err| {
                DesktopError::Runtime(format!(
                    "failed to spawn sandboxed anonymous-pipe editor helper process via `{}`: {err}",
                    executor.name()
                ))
            })?;

        if blocking_cancelled.load(Ordering::SeqCst) {
            let _ = proc_handle.terminate_and_reap();
            return Err(DesktopError::Runtime(
                "anonymous-pipe editor helper cancelled during spawn".to_owned(),
            ));
        }

        let deadline = Instant::now() + timeout;
        let exchange_res = (|| -> Result<Zeroizing<Vec<u8>>, DesktopError> {
            let header = build_transfer_header_frame(&token_arr, owned_payload.len())?;
            proc_handle.channel().send_frame(&header)?;
            let resp_header = proc_handle.channel().recv_frame()?;
            let declared_len =
                parse_and_verify_transfer_header_frame(&resp_header, &token_arr, max_output_bytes)?;
            drop(resp_header);

            let mut out = Zeroizing::new(Vec::with_capacity(declared_len.min(64 * 1024)));
            for chunk in owned_payload.chunks(ANONYMOUS_STDIO_PIPE_CHUNK_BYTES) {
                let data_frame = IpcFrame::sensitive_data(chunk.to_vec());
                proc_handle.channel().send_frame(&data_frame)?;

                let resp_frame = proc_handle.channel().recv_frame()?;
                if resp_frame.flags() != IPC_FLAG_SENSITIVE_PAYLOAD {
                    return Err(DesktopError::SecurityPolicyViolation(
                        "unexpected non-payload frame from anonymous-pipe helper".to_owned(),
                    ));
                }
                let echoed = resp_frame.payload();
                if out.len().saturating_add(echoed.len()) > max_output_bytes {
                    return Err(DesktopError::InvalidInput(format!(
                        "anonymous pipe editor output exceeded max limit of {max_output_bytes} bytes"
                    )));
                }
                out.extend_from_slice(echoed);
            }

            let eos = IpcFrame::end_of_stream();
            proc_handle.channel().send_frame(&eos)?;
            let resp_eos = proc_handle.channel().recv_frame()?;
            if resp_eos.flags() != IPC_FLAG_END_OF_STREAM || !resp_eos.payload().is_empty() {
                return Err(DesktopError::SecurityPolicyViolation(
                    "invalid end-of-stream frame from anonymous-pipe helper".to_owned(),
                ));
            }
            if out.len() != declared_len {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "anonymous pipe helper returned {} bytes (expected {declared_len})",
                    out.len()
                )));
            }

            // Close stdin/stdout channel so EOF-driven helpers (e.g., `cat`) exit cleanly.
            proc_handle.channel().close();
            let grace_deadline = deadline.min(Instant::now() + Duration::from_secs(2));
            while Instant::now() < grace_deadline {
                if !proc_handle.is_alive()? {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            let status = proc_handle.terminate_and_reap()?;
            if status.forced_termination || status.code != Some(0) {
                return Err(DesktopError::Runtime(format!(
                    "anonymous-pipe editor helper exited with non-zero status (code={:?}, signal={:?})",
                    status.code, status.terminated_by_signal
                )));
            }
            Ok(out)
        })();

        match exchange_res {
            Ok(bytes) => Ok(bytes),
            Err(err) => {
                let _ = proc_handle.terminate_and_reap();
                match err {
                    DesktopError::Sandbox(SandboxError::IpcBackpressureTimeout { .. }) => {
                        Err(DesktopError::Runtime(format!(
                            "anonymous-pipe editor helper timed out after {} ms",
                            timeout.as_millis()
                        )))
                    }
                    other => Err(other),
                }
            }
        }
    });

    match tokio::time::timeout(timeout, blocking_handle).await {
        Ok(Ok(res)) => res,
        Ok(Err(join_err)) => {
            cancelled.store(true, Ordering::SeqCst);
            let _ = worker_registry.on_file_close();
            Err(DesktopError::Runtime(format!(
                "anonymous-pipe editor helper task failed: {join_err}"
            )))
        }
        Err(_elapsed) => {
            cancelled.store(true, Ordering::SeqCst);
            let _ = worker_registry.on_file_close();
            Err(DesktopError::Runtime(format!(
                "anonymous-pipe editor helper timed out after {} ms",
                timeout.as_millis()
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// Save Rotation Policy & IPC Request/Response DTOs
// ---------------------------------------------------------------------------

/// Policy governing automatic key rotation during editor save operations (`#38`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EditorSavePolicy {
    /// When `true`, every editor save triggers full DEK + opaque blob key rotation.
    pub rotate_key_on_every_save: bool,
    /// Optional revision cadence (e.g., `Some(5)` rotates whenever `next_doc_version % 5 == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotate_after_revision_interval: Option<u64>,
}

impl EditorSavePolicy {
    /// Returns `true` when key rotation must execute for this save.
    #[must_use]
    pub const fn should_rotate(&self, explicit_rotate: bool, next_document_version: u64) -> bool {
        if explicit_rotate || self.rotate_key_on_every_save {
            return true;
        }
        match self.rotate_after_revision_interval {
            Some(interval) if interval > 0 => next_document_version % interval == 0,
            _ => false,
        }
    }
}

const fn default_true() -> bool {
    true
}

/// Request payload for `editor_io_open_document` (`Deserialize` ONLY — NEVER `Serialize`).
#[derive(Deserialize)]
pub struct EditorIoOpenRequest {
    /// Opaque workspace identifier owning the editable document.
    pub workspace_id: String,
    /// Opaque resource identifier to fetch, verify, decrypt, and stream into the editor.
    pub resource_id: String,
    /// Optional explicit enrolled device identifier override.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional local device keystore passphrase wrapped in zeroizing [`SecretText`].
    /// When omitted, uses the active session's RAM-only unlocked vault or fails closed with
    /// [`DesktopError::VaultLocked`].
    #[serde(default)]
    pub passphrase: Option<SecretText>,
    /// Optional explicit session continuity guard (must match active authenticated `session_id`).
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// When `true` (default), immediately close & zeroize any other open editor sessions
    /// and their in-memory I/O channels on document switch.
    #[serde(default = "default_true")]
    pub close_previous_editor_sessions: bool,
    /// When `true`, explicitly requests a `ViewOnly` read-only open without acquiring an edit
    /// lease or starting a renewal heartbeat; all edit/save/draft mutations fail closed.
    #[serde(default)]
    pub read_only: bool,
    /// When `true` ("Edit Anyway"), opens editable without acquiring or stealing another
    /// collaborator's edit lease and without starting a renewal heartbeat.
    #[serde(default)]
    pub skip_edit_lease: bool,
}

impl fmt::Debug for EditorIoOpenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditorIoOpenRequest")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("device_id", &self.device_id)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expected_session_id", &self.expected_session_id)
            .field(
                "close_previous_editor_sessions",
                &self.close_previous_editor_sessions,
            )
            .field("read_only", &self.read_only)
            .field("skip_edit_lease", &self.skip_edit_lease)
            .finish()
    }
}

/// Response returned by `editor_io_open_document`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorIoOpenResponseDto {
    /// Verified Rust-side document session summary.
    pub document: OpenDocumentSessionDto,
    /// Structured editable document buffer loaded strictly via memory pipe.
    pub buffer: EditorBufferDto,
    /// Unique identifier for the authenticated in-memory I/O channel.
    pub channel_id: Uuid,
    /// Memory-backed transport mechanism used (`os_memory_pipe` via `MemoryPipeChannel`).
    pub transport_kind: MemoryTransportKind,
    /// Enforced persistence hardening configuration disabling disk writes.
    pub persistence_hardening: EditorPersistenceHardening,
    /// Total decrypted bytes streamed strictly through the memory pipe.
    pub bytes_streamed: u64,
    /// Number of prior editor sessions purged due to document switch.
    pub purged_previous_sessions: usize,
    /// Server-verified `#44` watermark specification assembled in Rust before plaintext transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark_spec: Option<WatermarkSpecDto>,
}

/// Request payload for `editor_io_save_document` (`Deserialize` ONLY — NEVER `Serialize`).
#[derive(Deserialize)]
pub struct EditorSaveDocumentRequest {
    /// Active Rust-side document / editor session identifier.
    pub document_session_id: Uuid,
    /// Optional local device keystore passphrase wrapped in zeroizing [`SecretText`].
    /// When omitted, uses the active session's RAM-only unlocked vault or fails closed with
    /// [`DesktopError::VaultLocked`].
    #[serde(default)]
    pub passphrase: Option<SecretText>,
    /// Optional explicit enrolled device identifier override.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional explicit session continuity guard (must match active authenticated `session_id`).
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// When `true`, performs full DEK + opaque blob key rotation via `POST /v1/keys/rotate`.
    #[serde(default)]
    pub rotate_key: bool,
    /// Optional explicit AEAD cipher suite override when rotating (defaults to existing suite).
    /// Accepts both kebab-case (`"aes-256-gcm"`, `"chacha20-poly1305"`) and `PascalCase`
    /// (`"Aes256Gcm"`, `"ChaCha20Poly1305"`) wire encodings.
    #[serde(default, deserialize_with = "deserialize_optional_cipher_suite")]
    pub cipher_suite: Option<CipherSuite>,
    /// Optional additional authorized recipient user IDs to include when rotating keys.
    #[serde(default)]
    pub additional_recipient_users: Vec<String>,
    /// When `true`, immediately close and zeroize editor, I/O pipe, and document buffers after commit.
    #[serde(default)]
    pub close_after_save: bool,
}

impl fmt::Debug for EditorSaveDocumentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EditorSaveDocumentRequest")
            .field("document_session_id", &self.document_session_id)
            .field("device_id", &self.device_id)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expected_session_id", &self.expected_session_id)
            .field("rotate_key", &self.rotate_key)
            .field("cipher_suite", &self.cipher_suite)
            .field(
                "additional_recipient_users",
                &self.additional_recipient_users,
            )
            .field("close_after_save", &self.close_after_save)
            .finish()
    }
}

/// Non-secret summary returned by `editor_io_save_document`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorSaveDocumentResponseDto {
    /// Saved Rust-side document session identifier.
    pub document_session_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Previous opaque blob identifier prior to save.
    pub previous_opaque_blob_id: String,
    /// Committed opaque blob identifier after save (fresh random ID when rotated).
    pub opaque_blob_id: String,
    /// Storage backend optimistic concurrency version token returned by `put_blob_atomic`.
    pub blob_version: String,
    /// Previous key version prior to save.
    pub previous_key_version: u32,
    /// Active key version after save (`previous + 1` when rotated).
    pub key_version: u32,
    /// Whether full DEK + opaque blob rotation was executed.
    pub rotated: bool,
    /// Always `true` — fresh 96-bit CSPRNG nonces generated for metadata and stream encryption.
    pub nonce_refreshed: bool,
    /// AEAD cipher suite used for the committed ciphertext blob.
    pub cipher_suite: String,
    /// Updated monotonic `DocumentMetadata` revision counter.
    pub document_version: u64,
    /// Plaintext byte length streamed and re-encrypted strictly in memory.
    pub plaintext_bytes: u64,
    /// Committed ciphertext byte length persisted atomically to blind storage.
    pub ciphertext_bytes: u64,
    /// Lowercase hex SHA-256 digest of the saved plaintext bytes.
    pub plaintext_sha256: String,
    /// Updated UTC modification timestamp recorded inside encrypted `DocumentMetadata`.
    pub modified_at: DateTime<Utc>,
    /// Number of superseded key envelopes revoked on `veil-server` (non-zero on rotation).
    pub revoked_previous_envelopes: u64,
    /// Number of newly stored wrapped key envelopes on `veil-server` (non-zero on rotation).
    pub stored_new_envelopes: u64,
    /// Updated encrypted `WorkspaceManifest` revision, if manifest was updated on rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_revision: Option<u64>,
    /// Whether the editor, I/O pipe, and document buffers were immediately closed & zeroized.
    pub closed_after_save: bool,
    /// Total number of `Purgeable` secret targets zeroized during save/close cleanup.
    pub purged_targets: usize,
    /// Non-secret key-wrapping mode (`"workspace_wrapped"` or `"restricted_device_envelopes"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_wrapping_mode: Option<String>,
    /// Workspace key (`WKEK`) version bound to the saved DEK (team-pool docs only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
}

/// Request payload for `editor_io_close_document`.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct EditorIoCloseRequest {
    /// Active editor / document session identifier to close and zeroize.
    pub document_session_id: Uuid,
    /// When `true` (default), also closes and purges the underlying Rust document session
    /// in [`DesktopAppState`].
    #[serde(default = "default_true")]
    pub close_document_session: bool,
}

/// Non-secret summary returned by `editor_io_close_document`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorIoCloseResponseDto {
    /// Closed document / editor session identifier.
    pub document_session_id: Uuid,
    /// Whether an active embedded editor session was closed and zeroized.
    pub editor_session_closed: bool,
    /// Whether an active in-memory I/O channel was closed and zeroized.
    pub io_channel_closed: bool,
    /// Whether the underlying Rust document session in [`DesktopAppState`] was closed.
    pub document_session_closed: bool,
    /// Total number of registered [`veil_crypto::Purgeable`] targets zeroized.
    pub purged_targets: usize,
    /// Remaining open in-memory editor I/O channels.
    pub remaining_io_channels: usize,
}

/// Secret-free observer handle allowing integration tests to verify that a closed
/// channel's authentication token [`SecretBuffer`] AND live OS anonymous pipe handles
/// were deterministically scrubbed and closed without retaining any plaintext copies.
#[derive(Clone)]
pub struct ChannelPurgeObserver {
    auth_token: SharedSecretHandle<SecretBuffer>,
    pipe_closed: Arc<AtomicBool>,
}

impl ChannelPurgeObserver {
    /// Returns `true` when the per-channel CSPRNG authentication token has been
    /// scrubbed via [`PurgeRegistry::on_file_close()`] AND the OS anonymous pipe pair closed.
    #[must_use]
    pub fn is_fully_purged(&self) -> bool {
        self.auth_token.is_purged() && self.pipe_closed.load(Ordering::SeqCst)
    }
}

impl fmt::Debug for ChannelPurgeObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelPurgeObserver")
            .field("auth_token_purged", &self.auth_token.is_purged())
            .field("pipe_closed", &self.pipe_closed.load(Ordering::SeqCst))
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Active In-Memory I/O Channel Registry & EditorIoService
// ---------------------------------------------------------------------------

struct ActiveIoChannel {
    channel_id: Uuid,
    owner_session_id: Uuid,
    transport_kind: MemoryTransportKind,
    channel_registry: PurgeRegistry,
    auth_token_handle: SharedSecretHandle<SecretBuffer>,
    pipe_pair: Arc<Mutex<Option<MemoryPipePair>>>,
    pipe_closed: Arc<AtomicBool>,
    bytes_streamed_in: u64,
    bytes_streamed_out: u64,
}

impl ActiveIoChannel {
    fn purge_and_close(&self) -> usize {
        self.pipe_closed.store(true, Ordering::SeqCst);
        if let Some(mut pair) = lock_unpoisoned(&self.pipe_pair).take() {
            pair.parent.close();
            pair.child.close();
        }
        self.channel_registry.on_file_close().purged_targets
    }

    fn observer(&self) -> ChannelPurgeObserver {
        ChannelPurgeObserver {
            auth_token: self.auth_token_handle.clone(),
            pipe_closed: Arc::clone(&self.pipe_closed),
        }
    }
}

impl Drop for ActiveIoChannel {
    fn drop(&mut self) {
        let _ = self.purge_and_close();
    }
}

/// RAII drop guard ensuring a freshly opened `ActiveDocumentSession` is closed
/// if `EditorIoService::open_editable_document` fails or is asynchronously
/// cancelled (dropped at any `.await`) prior to returning.
struct FreshDocSessionGuard<'a> {
    state: &'a DesktopAppState,
    doc_id: Uuid,
    armed: bool,
}

impl<'a> FreshDocSessionGuard<'a> {
    fn new(state: &'a DesktopAppState, doc_id: Uuid) -> Self {
        Self {
            state,
            doc_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for FreshDocSessionGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            let _ = self.state.close_document_session(self.doc_id);
        }
    }
}

/// Managed coordinator for in-memory editor Open I/O interception (`#37`) and atomic
/// Save/Close stream interception with nonce/key rotation (`#38`).
pub struct EditorIoService {
    policy: Mutex<EditorSavePolicy>,
    channels: Mutex<BTreeMap<Uuid, ActiveIoChannel>>,
}

impl fmt::Debug for EditorIoService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let channel_count = lock_unpoisoned(&self.channels).len();
        let policy = lock_unpoisoned(&self.policy).clone();
        f.debug_struct("EditorIoService")
            .field("policy", &policy)
            .field("active_channels", &channel_count)
            .finish()
    }
}

impl Default for EditorIoService {
    fn default() -> Self {
        Self::new()
    }
}

/// Non-secret telemetry snapshot for an active in-memory editor I/O channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorIoChannelMetricsDto {
    /// Unique authenticated in-memory channel identifier.
    pub channel_id: Uuid,
    /// Memory transport kind (`os_memory_pipe` or `anonymous_stdio_pipe`).
    pub transport_kind: MemoryTransportKind,
    /// Cumulative decrypted bytes streamed into the editor strictly in memory.
    pub bytes_streamed_in: u64,
    /// Cumulative modified plaintext bytes streamed out of the editor for re-encryption.
    pub bytes_streamed_out: u64,
}

impl EditorIoService {
    /// Constructs a new [`EditorIoService`] with default save-rotation policy.
    #[must_use]
    pub fn new() -> Self {
        Self::with_policy(EditorSavePolicy::default())
    }

    /// Constructs a new [`EditorIoService`] with an explicit [`EditorSavePolicy`].
    #[must_use]
    pub fn with_policy(policy: EditorSavePolicy) -> Self {
        Self {
            policy: Mutex::new(policy),
            channels: Mutex::new(BTreeMap::new()),
        }
    }

    /// Updates the active [`EditorSavePolicy`] governing policy-triggered key rotation.
    pub fn set_save_policy(&self, policy: EditorSavePolicy) {
        *lock_unpoisoned(&self.policy) = policy;
    }

    /// Returns a clone of the current [`EditorSavePolicy`].
    #[must_use]
    pub fn save_policy(&self) -> EditorSavePolicy {
        lock_unpoisoned(&self.policy).clone()
    }

    /// Attaches `Weak` teardown hooks to `state.session_purge_registry()`,
    /// `state.watermark_state()` (`#44` fail-closed), `state.register_document_loss_hook`
    /// (`#46`/`#47` display-protection loss), and `state.register_document_close_hook` so
    /// lock, logout, login switch, watermark tampering, display-capture protection loss,
    /// document close, window close, and application exit immediately zeroize active in-memory
    /// I/O channels and per-channel authentication tokens.
    pub fn attach_to_desktop_state(self: &Arc<Self>, state: &DesktopAppState) -> u64 {
        let weak_session = Arc::downgrade(self);
        let hook_id = state.session_purge_registry().register_hook(move |reason| {
            if let Some(svc) = weak_session.upgrade() {
                let _ = svc.purge_all_channels(&format!("session_purge:{reason:?}"));
            }
        });

        let weak_wm = Arc::downgrade(self);
        state
            .watermark_state()
            .register_fail_closed_hook(move |doc_id, reason| {
                if let Some(svc) = weak_wm.upgrade() {
                    let (was_open, _, _) = svc.close_channel(doc_id);
                    if was_open {
                        tracing::warn!(
                            document_session_id = %doc_id,
                            reason = reason,
                            "closed and zeroized editor I/O channel on watermark fail-closed"
                        );
                    }
                }
            });

        let weak_loss = Arc::downgrade(self);
        state.register_document_loss_hook(move || {
            if let Some(svc) = weak_loss.upgrade() {
                svc.purge_all_channels("display_protection_loss")
            } else {
                0
            }
        });

        let weak_close = Arc::downgrade(self);
        state.register_document_close_hook(move |doc_id| {
            if let Some(svc) = weak_close.upgrade() {
                let (_, purged, _) = svc.close_channel(doc_id);
                purged
            } else {
                0
            }
        });

        hook_id
    }

    /// Returns the number of currently active in-memory editor I/O channels.
    #[must_use]
    pub fn active_channel_count(&self) -> usize {
        lock_unpoisoned(&self.channels).len()
    }

    /// Returns the document session IDs of all currently active in-memory I/O channels.
    #[must_use]
    pub(crate) fn active_channel_ids(&self) -> Vec<Uuid> {
        lock_unpoisoned(&self.channels).keys().copied().collect()
    }

    /// Registers an externally managed `MemoryPipeChannel` session (such as a sandboxed
    /// `veil-lok-worker` IPC session) for unified channel telemetry and [`PurgeRegistry`]
    /// teardown tracking.
    pub(crate) fn register_external_channel(
        self: &Arc<Self>,
        doc_id: Uuid,
        owner_session_id: Uuid,
        doc_registry: &PurgeRegistry,
        bytes_streamed_in: u64,
    ) -> Result<Uuid, DesktopError> {
        let channel_registry = PurgeRegistry::new();
        let auth_token = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
        let auth_token_handle = channel_registry.register_secret(auth_token);
        let channel_id = Uuid::new_v4();
        let pipe_closed = Arc::new(AtomicBool::new(false));
        let hook_closed = Arc::clone(&pipe_closed);
        channel_registry.register_hook(move |_reason| {
            hook_closed.store(true, Ordering::SeqCst);
        });
        let active_channel = ActiveIoChannel {
            channel_id,
            owner_session_id,
            transport_kind: MemoryTransportKind::OsMemoryPipe,
            channel_registry,
            auth_token_handle,
            pipe_pair: Arc::new(Mutex::new(None)),
            pipe_closed,
            bytes_streamed_in,
            bytes_streamed_out: 0,
        };
        {
            let mut guard = lock_unpoisoned(&self.channels);
            if let Some(prev) = guard.insert(doc_id, active_channel) {
                let _ = prev.purge_and_close();
            }
        }
        let weak_svc = Arc::downgrade(self);
        doc_registry.register_hook(move |_reason| {
            if let Some(svc) = weak_svc.upgrade() {
                let _ = svc.close_channel(doc_id);
            }
        });
        Ok(channel_id)
    }

    /// Returns non-secret telemetry metrics for an active in-memory I/O channel.
    #[must_use]
    pub fn channel_metrics(&self, document_session_id: Uuid) -> Option<EditorIoChannelMetricsDto> {
        lock_unpoisoned(&self.channels)
            .get(&document_session_id)
            .map(|ch| EditorIoChannelMetricsDto {
                channel_id: ch.channel_id,
                transport_kind: ch.transport_kind,
                bytes_streamed_in: ch.bytes_streamed_in,
                bytes_streamed_out: ch.bytes_streamed_out,
            })
    }

    /// Returns a secret-free [`ChannelPurgeObserver`] for `document_session_id`, if active.
    #[must_use]
    pub fn channel_purge_observer(
        &self,
        document_session_id: Uuid,
    ) -> Option<ChannelPurgeObserver> {
        lock_unpoisoned(&self.channels)
            .get(&document_session_id)
            .map(ActiveIoChannel::observer)
    }

    /// Closes and immediately zeroizes a single in-memory I/O channel, returning
    /// `(was_present, purged_targets, remaining_channels)`.
    pub fn close_channel(&self, document_session_id: Uuid) -> (bool, usize, usize) {
        let (removed, remaining) = {
            let mut guard = lock_unpoisoned(&self.channels);
            let removed = guard.remove(&document_session_id);
            (removed, guard.len())
        };
        if let Some(channel) = removed {
            let purged = channel.purge_and_close();
            drop(channel);
            (true, purged, remaining)
        } else {
            (false, 0, remaining)
        }
    }

    /// Immediately closes and zeroizes ALL active in-memory I/O channels.
    #[must_use]
    pub fn purge_all_channels(&self, reason: &str) -> usize {
        let drained: Vec<ActiveIoChannel> = {
            let mut guard = lock_unpoisoned(&self.channels);
            let keys: Vec<Uuid> = guard.keys().copied().collect();
            let mut out = Vec::with_capacity(keys.len());
            for id in keys {
                if let Some(ch) = guard.remove(&id) {
                    out.push(ch);
                }
            }
            out
        };
        let mut purged_total = 0usize;
        for ch in drained {
            purged_total = purged_total.saturating_add(ch.purge_and_close());
            drop(ch);
        }
        if purged_total > 0 {
            tracing::info!(
                reason = reason,
                purged_targets = purged_total,
                "purged all in-memory editor I/O channels"
            );
        }
        purged_total
    }

    /// Opens an editable document via verified Ed25519 capability (`CapabilityAccessMode::Editable`),
    /// decrypts strictly into swap-pinned `ZeroizingPlaintext`, streams plaintext exclusively over
    /// an authenticated OS anonymous pipe (`veil_sandbox::MemoryPipeChannel`) into [`EditorRuntimeManager`]
    /// with zero plaintext files on disk, and registers per-document + session purge hooks (`#37`).
    #[allow(clippy::too_many_lines)]
    pub async fn open_editable_document(
        self: &Arc<Self>,
        state: &DesktopAppState,
        editor: &Arc<EditorRuntimeManager>,
        request: EditorIoOpenRequest,
    ) -> Result<EditorIoOpenResponseDto, DesktopError> {
        // Fail closed immediately if runtime persistence hardening or bind config is invalid.
        editor.config().validate()?;

        let active_session_id = state.active_authenticated_session_id()?;
        if let Some(expected) = request.expected_session_id
            && expected != active_session_id
        {
            return Err(DesktopError::SessionLocked(
                "active desktop session changed before opening editable document".to_owned(),
            ));
        }

        // Step 1: Request Editable capability from veil-server, offline-verify Ed25519 claim,
        // unwrap DEK in pinned memory, fetch encrypted blob from StorageBackend, verify AEAD tag,
        // and decrypt strictly into swap-pinned ZeroizingPlaintext in DesktopAppState.
        // Note: Previous editor sessions are closed AFTER this new open validates so failed opens
        // (e.g., wrong passphrase, ViewOnly, or .pdf) never destroy unsaved edits in an open doc.
        let requested_mode = if request.read_only {
            CapabilityAccessMode::ViewOnly
        } else {
            CapabilityAccessMode::Editable
        };
        let require_editable = !request.read_only;
        let open_req = OpenDocumentSessionRequest {
            workspace_id: request.workspace_id,
            resource_id: request.resource_id,
            device_id: request.device_id,
            passphrase: request.passphrase,
            read_only: request.read_only,
            skip_edit_lease: request.skip_edit_lease,
        };
        let doc_summary = state
            .open_document_session_with_mode(open_req, Some(requested_mode))
            .await?;
        let doc_id = doc_summary.document_session_id;
        let mut fresh_doc_guard = FreshDocSessionGuard::new(state, doc_id);

        // Re-verify session continuity after async open.
        if let Err(err) = state.verify_authenticated_document_session_continuity(
            active_session_id,
            Some(doc_id),
            require_editable,
        ) {
            let _ = state.close_document_session(doc_id);
            fresh_doc_guard.disarm();
            return Err(err);
        }

        // Fail closed on non-editable/view-only formats (e.g., .pdf, images) even if workspace
        // RBAC granted Editable, purging the opened document immediately.
        if let Err(err) =
            EditableDocumentFormat::detect(&doc_summary.original_filename, &doc_summary.mime_hint)
        {
            let _ = state.close_document_session(doc_id);
            fresh_doc_guard.disarm();
            return Err(err);
        }

        // Step 1b: Enforce mandatory `#44` watermark verification BEFORE any plaintext
        // is copied, streamed over the memory pipe, or returned over IPC.
        let watermark_spec = match state
            .watermark_state()
            .build_document_watermark_spec(
                state,
                GetDocumentWatermarkSpecRequest {
                    document_session_id: doc_id,
                    force_refresh: false,
                },
            )
            .await
        {
            Ok(spec) => {
                if doc_summary.watermark_required && !spec.server_verified {
                    let _ = state.close_document_session(doc_id);
                    fresh_doc_guard.disarm();
                    return Err(DesktopError::SecurityPolicyViolation(
                        "mandatory watermark verification did not complete against server; aborting editable document open"
                            .to_owned(),
                    ));
                }
                spec
            }
            Err(err) => {
                let _ = state.close_document_session(doc_id);
                fresh_doc_guard.disarm();
                return Err(err);
            }
        };

        // Re-verify session continuity after async watermark verification.
        if let Err(err) = state.verify_authenticated_document_session_continuity(
            active_session_id,
            Some(doc_id),
            require_editable,
        ) {
            let _ = state.close_document_session(doc_id);
            fresh_doc_guard.disarm();
            return Err(err);
        }

        // Step 2: Copy decrypted plaintext out of DesktopAppState's swap-pinned ZeroizingPlaintext
        // and stream strictly through an authenticated OS anonymous memory pipe (`MemoryPipeChannel`)
        // into EditorRuntimeManager.
        let max_bytes = editor.config().max_document_bytes;
        let (_summary, owner_session_id, doc_registry, staged_plaintext) = match state
            .with_document_plaintext_for_editor(
                doc_id,
                Some(active_session_id),
                request.read_only,
                |_, plaintext| {
                    if plaintext.len() > max_bytes {
                        return Err(DesktopError::InvalidInput(format!(
                            "document exceeds maximum editable size of {max_bytes} bytes"
                        )));
                    }
                    Ok(Zeroizing::new(plaintext.to_vec()))
                },
            ) {
            Ok(tuple) => tuple,
            Err(err) => {
                let _ = state.close_document_session(doc_id);
                fresh_doc_guard.disarm();
                return Err(err);
            }
        };

        let channel_registry = PurgeRegistry::new();
        let auth_token = match generate_symmetric_key(MemoryLockPolicy::BestEffort) {
            Ok(tok) => tok,
            Err(err) => {
                let _ = state.close_document_session(doc_id);
                fresh_doc_guard.disarm();
                return Err(err.into());
            }
        };
        let auth_token_handle = channel_registry.register_secret(auth_token);

        let (delivered_plaintext, live_pipe_pair) = {
            let token_arr = match auth_token_handle.with_lock(|t| {
                t.try_as_array::<MEMORY_PIPE_AUTH_TOKEN_LEN>()
                    .map(|arr| Zeroizing::new(*arr))
            }) {
                Ok(tok) => tok,
                Err(err) => {
                    let _ = channel_registry.on_file_close();
                    let _ = state.close_document_session(doc_id);
                    fresh_doc_guard.disarm();
                    return Err(err.into());
                }
            };
            let stream_res = tokio::task::spawn_blocking(move || {
                let mut pair = MemoryPipePair::new_os_pair(default_os_memory_pipe_config())?;
                match transfer_over_memory_pipe_pair(
                    &mut pair,
                    true,
                    &staged_plaintext,
                    &token_arr,
                    max_bytes,
                ) {
                    Ok(bytes) => Ok((bytes, pair)),
                    Err(err) => {
                        pair.parent.close();
                        pair.child.close();
                        Err(err)
                    }
                }
            })
            .await
            .map_err(|err| {
                DesktopError::Runtime(format!("OS memory pipe open transfer failed: {err}"))
            });

            match stream_res {
                Ok(Ok((bytes, pair))) => (bytes, pair),
                Ok(Err(err)) | Err(err) => {
                    let _ = channel_registry.on_file_close();
                    let _ = state.close_document_session(doc_id);
                    fresh_doc_guard.disarm();
                    return Err(err);
                }
            }
        };

        let bytes_streamed = u64::try_from(delivered_plaintext.len()).unwrap_or(u64::MAX);

        // Re-verify session continuity after async OS pipe streaming.
        if let Err(err) = state.verify_authenticated_document_session_continuity(
            owner_session_id,
            Some(doc_id),
            require_editable,
        ) {
            drop(delivered_plaintext);
            let mut pair = live_pipe_pair;
            pair.parent.close();
            pair.child.close();
            let _ = channel_registry.on_file_close();
            let _ = state.close_document_session(doc_id);
            fresh_doc_guard.disarm();
            return Err(err);
        }

        // Step 3: Deliver pipe-transferred plaintext bytes directly into EditorRuntimeManager
        // (consuming and zeroizing `delivered_plaintext` without retaining a stale duplicate copy).
        let mut buffer = match editor.open_session_from_streamed_bytes_with_mode(
            state,
            doc_id,
            Some(owner_session_id),
            delivered_plaintext,
            request.read_only,
        ) {
            Ok(buf) => buf,
            Err(err) => {
                let mut pair = live_pipe_pair;
                pair.parent.close();
                pair.child.close();
                let _ = channel_registry.on_file_close();
                let _ = state.close_document_session(doc_id);
                fresh_doc_guard.disarm();
                return Err(err);
            }
        };

        // Step 3b: Now that the new editable document is validated and loaded, close & zeroize
        // any prior editor sessions, channels, and document sessions on document switch.
        let mut purged_previous_sessions = 0usize;
        if request.close_previous_editor_sessions {
            let mut prev_ids: BTreeSet<Uuid> =
                lock_unpoisoned(&self.channels).keys().copied().collect();
            prev_ids.extend(editor.active_session_ids());
            prev_ids.remove(&doc_id);
            for prev_id in prev_ids {
                let _ = self.close_channel(prev_id);
                if editor.close_session(prev_id).is_ok() {
                    purged_previous_sessions = purged_previous_sessions.saturating_add(1);
                }
                let _ = state.close_document_session(prev_id);
            }
            buffer.runtime.active_editor_sessions = editor.active_session_count();
        }

        // Step 4: Register active I/O channel owning the live OS `MemoryPipePair` + 32-byte auth
        // token in `PurgeRegistry` (zero duplicate plaintext copies) and attach teardown hooks.
        let channel_id = Uuid::new_v4();
        let pipe_pair = Arc::new(Mutex::new(Some(live_pipe_pair)));
        let pipe_closed = Arc::new(AtomicBool::new(false));
        let hook_pipe = Arc::clone(&pipe_pair);
        let hook_closed = Arc::clone(&pipe_closed);
        channel_registry.register_hook(move |_reason| {
            hook_closed.store(true, Ordering::SeqCst);
            if let Some(mut pair) = lock_unpoisoned(&hook_pipe).take() {
                pair.parent.close();
                pair.child.close();
            }
        });
        let active_channel = ActiveIoChannel {
            channel_id,
            owner_session_id,
            transport_kind: MemoryTransportKind::OsMemoryPipe,
            channel_registry,
            auth_token_handle,
            pipe_pair,
            pipe_closed,
            bytes_streamed_in: bytes_streamed,
            bytes_streamed_out: 0,
        };

        {
            let mut guard = lock_unpoisoned(&self.channels);
            if let Some(prev) = guard.insert(doc_id, active_channel) {
                let _ = prev.purge_and_close();
            }
        }

        let weak_svc = Arc::downgrade(self);
        doc_registry.register_hook(move |_reason| {
            if let Some(svc) = weak_svc.upgrade() {
                let _ = svc.close_channel(doc_id);
            }
        });

        // Final TOCTOU continuity check after channel registration.
        if let Err(err) = state.verify_authenticated_document_session_continuity(
            owner_session_id,
            Some(doc_id),
            require_editable,
        ) {
            let _ = self.close_channel(doc_id);
            let _ = editor.close_session(doc_id);
            let _ = state.close_document_session(doc_id);
            fresh_doc_guard.disarm();
            return Err(err);
        }

        fresh_doc_guard.disarm();

        tracing::info!(
            document_session_id = %doc_id,
            channel_id = %channel_id,
            bytes_streamed = bytes_streamed,
            "opened editable document strictly via authenticated OS anonymous memory pipe"
        );

        Ok(EditorIoOpenResponseDto {
            document: doc_summary,
            buffer,
            channel_id,
            transport_kind: MemoryTransportKind::OsMemoryPipe,
            persistence_hardening: editor.config().persistence_hardening.clone(),
            bytes_streamed,
            purged_previous_sessions,
            watermark_spec: Some(watermark_spec),
        })
    }

    /// Intercepts the modified editor buffer strictly in memory via an authenticated OS memory
    /// pipe (`os_memory_pipe` / `MemoryPipeChannel`),
    /// verifies `CapabilityAccessMode::Editable` + `expected_session_id` continuity across every
    /// `.await`, re-encrypts with freshly generated CSPRNG nonces (and optional/policy-triggered
    /// crash-safe DEK + opaque blob rotation via `POST /v1/keys/rotate` with rollback on server
    /// failure), commits atomically via [`StorageBackend::put_blob_atomic`] with optimistic
    /// concurrency, and optionally closes & zeroizes all buffers (`#38`).
    pub async fn save_document(
        self: &Arc<Self>,
        state: &DesktopAppState,
        editor: &Arc<EditorRuntimeManager>,
        request: EditorSaveDocumentRequest,
    ) -> Result<EditorSaveDocumentResponseDto, DesktopError> {
        // Enforce runtime persistence-hardening & OS sandbox posture before handling plaintext.
        editor.config().validate()?;
        state.ensure_sandbox_allowed()?;

        let doc_id = request.document_session_id;
        let expected_session_id = if let Some(expected) = request.expected_session_id {
            state.verify_authenticated_session_continuity(expected, Some(doc_id))?;
            expected
        } else {
            let active_id = state.current_authenticated_session_id()?;
            state.verify_authenticated_session_continuity(active_id, Some(doc_id))?;
            active_id
        };

        // Enforce `#44` watermark verification and fail-closed latch before reading
        // modified plaintext from the editor runtime.
        state.watermark_state().ensure_document_watermark_verified(
            state,
            doc_id,
            Some(expected_session_id),
            false,
        )?;

        // Defense-in-depth format check: reject view-only formats (.pdf, images) fail-closed
        // before attempting to snapshot an embedded editor buffer.
        let (_sess_id, summary) = state.document_session_summary(doc_id)?;
        let _format =
            EditableDocumentFormat::detect(&summary.original_filename, &summary.mime_hint)?;

        let (raw_editor_bytes, saved_editor_revision, _owner_id) = editor
            .snapshot_plaintext_bytes_with_revision(state, doc_id, Some(expected_session_id))?;
        let max_bytes = editor.config().max_document_bytes;

        self.save_plaintext_bytes(
            state,
            request,
            raw_editor_bytes,
            max_bytes,
            true,
            Some((editor, saved_editor_revision)),
        )
        .await
    }

    /// Shared audited save pipeline used by both `editor_io_save_document` (embedded editor
    /// buffers streamed over `ActiveIoChannel`) and `lok_save_document` (in-memory saved bytes
    /// streamed from the sandboxed `veil-lok-worker` over `MemoryPipeChannel`).
    ///
    /// Preserves 100% of Veil's zero-knowledge save invariants:
    /// - OS sandbox posture + display-capture protection + session/claim expiry + `Editable` check
    /// - Mandatory `#44` watermark verification & fail-closed latch check before & across awaits
    /// - Fresh CSPRNG nonces on every save (`seal_blob_stream`)
    /// - Atomic `WriteCondition::IfNotExists` fresh-blob staging + `POST .../commitment` / `/v1/keys/rotate` CAS commits
    /// - Crash-safe DEK rotation + rollback on server failure
    /// - Collaborator envelope pruning ONLY on HTTP `404`; fail-closed save abort on HTTP `403`
    pub(crate) async fn save_plaintext_bytes(
        self: &Arc<Self>,
        state: &DesktopAppState,
        request: EditorSaveDocumentRequest,
        raw_plaintext_bytes: Zeroizing<Vec<u8>>,
        max_bytes: usize,
        stream_through_local_pipe: bool,
        editor_sync: Option<(&Arc<EditorRuntimeManager>, u64)>,
    ) -> Result<EditorSaveDocumentResponseDto, DesktopError> {
        Box::pin(self.save_plaintext_bytes_inner(
            state,
            request,
            raw_plaintext_bytes,
            max_bytes,
            stream_through_local_pipe,
            editor_sync,
        ))
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn save_plaintext_bytes_inner(
        self: &Arc<Self>,
        state: &DesktopAppState,
        request: EditorSaveDocumentRequest,
        raw_plaintext_bytes: Zeroizing<Vec<u8>>,
        max_bytes: usize,
        stream_through_local_pipe: bool,
        editor_sync: Option<(&Arc<EditorRuntimeManager>, u64)>,
    ) -> Result<EditorSaveDocumentResponseDto, DesktopError> {
        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());
        let passphrase_handle = request.passphrase.map(|pw| op_registry.register_secret(pw));

        state.ensure_sandbox_allowed()?;

        let doc_id = request.document_session_id;
        let save_ctx = state.prepare_editable_document_for_save(
            doc_id,
            request.expected_session_id,
            &op_registry,
        )?;
        let expected_session_id = save_ctx.expected_session_id;
        let initial_switch_epoch = save_ctx.initial_switch_epoch;

        // Enforce `#44` watermark verification and fail-closed latch before reading,
        // re-encrypting, or committing modified plaintext.
        state.watermark_state().ensure_document_watermark_verified(
            state,
            doc_id,
            Some(expected_session_id),
            false,
        )?;

        // Defense-in-depth format check: reject view-only formats (.pdf, images) fail-closed.
        let _format = EditableDocumentFormat::detect(
            &save_ctx.summary.original_filename,
            &save_ctx.summary.mime_hint,
        )?;

        if raw_plaintext_bytes.len() > max_bytes {
            return Err(DesktopError::InvalidInput(format!(
                "document plaintext size ({} bytes) exceeds maximum allowed limit ({max_bytes} bytes)",
                raw_plaintext_bytes.len()
            )));
        }

        let crypto_ws_id = veil_crypto::WorkspaceId::parse(&save_ctx.summary.workspace_id)?;
        let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
        let resource_id = ResourceId::new(&save_ctx.summary.resource_id)?;
        let owner_user_id = save_ctx
            .session_handle
            .with_lock(|s| UserId::new(&s.user_id).ok());

        // Step 1: When saving from the in-process embedded editor, stream bytes back
        // (`child -> parent`) across the active OS anonymous `MemoryPipePair`. For LOK saves,
        // bytes were already streamed over the sandboxed worker's `MemoryPipeChannel`.
        let streamed_plaintext = if stream_through_local_pipe {
            let transfer_token = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
            let transfer_token_handle = op_registry.register_secret(transfer_token);
            let borrowed_pipe: Option<MemoryPipePair> = {
                let channels = lock_unpoisoned(&self.channels);
                channels
                    .get(&doc_id)
                    .filter(|ch| ch.owner_session_id == expected_session_id)
                    .and_then(|ch| lock_unpoisoned(&ch.pipe_pair).take())
            };
            let reused_channel_pipe = borrowed_pipe.is_some();

            let (streamed, returned_pipe) = {
                let tok_arr = transfer_token_handle.with_lock(|t| {
                    t.try_as_array::<MEMORY_PIPE_AUTH_TOKEN_LEN>()
                        .map(|arr| Zeroizing::new(*arr))
                })?;
                let transfer_res = tokio::task::spawn_blocking(move || {
                    let mut pair = match borrowed_pipe {
                        Some(existing) => existing,
                        None => MemoryPipePair::new_os_pair(default_os_memory_pipe_config())?,
                    };
                    match transfer_over_memory_pipe_pair(
                        &mut pair,
                        false,
                        &raw_plaintext_bytes,
                        &tok_arr,
                        max_bytes,
                    ) {
                        Ok(bytes) => Ok((bytes, pair)),
                        Err(err) => {
                            pair.parent.close();
                            pair.child.close();
                            Err(err)
                        }
                    }
                })
                .await
                .map_err(|err| {
                    DesktopError::Runtime(format!("OS memory pipe save transfer failed: {err}"))
                })?;
                transfer_res?
            };
            transfer_token_handle.purge_now();

            // Return the live OS pipe pair to `ActiveIoChannel` only if it came from the channel
            // and the channel is still open for the same owner session; otherwise close immediately.
            if reused_channel_pipe {
                let mut returned_slot = Some(returned_pipe);
                {
                    let channels = lock_unpoisoned(&self.channels);
                    if let Some(ch) = channels.get(&doc_id)
                        && ch.owner_session_id == expected_session_id
                        && !ch.pipe_closed.load(Ordering::SeqCst)
                    {
                        *lock_unpoisoned(&ch.pipe_pair) = returned_slot.take();
                    }
                }
                if let Some(mut orphaned) = returned_slot {
                    orphaned.parent.close();
                    orphaned.child.close();
                }
            } else {
                let mut ephemeral = returned_pipe;
                ephemeral.parent.close();
                ephemeral.child.close();
            }
            streamed
        } else {
            raw_plaintext_bytes
        };

        let plaintext_len_u64 = u64::try_from(streamed_plaintext.len()).unwrap_or(u64::MAX);
        let plaintext_sha256 = hex::encode(Sha256::digest(&streamed_plaintext));
        let plaintext_secret =
            ZeroizingPlaintext::with_policy(&streamed_plaintext, MemoryLockPolicy::NoLock)?;
        drop(streamed_plaintext);
        let plaintext_handle = op_registry.register_secret(plaintext_secret);

        // Update active channel metrics if a channel is tracked for this document.
        {
            let mut channels = lock_unpoisoned(&self.channels);
            if let Some(ch) = channels.get_mut(&doc_id)
                && ch.owner_session_id == expected_session_id
            {
                ch.bytes_streamed_out = ch.bytes_streamed_out.saturating_add(plaintext_len_u64);
            }
        }

        // Re-verify session continuity after async memory-pipe transfer.
        state.verify_save_session_continuity(expected_session_id, doc_id, initial_switch_epoch)?;

        // Step 2: Acquire unlocked local encrypted device keypair and immediately scrub passphrase.
        let (device_id, resolved_keypair) = state.resolve_and_unlock_device_keypair(
            &save_ctx.session_handle,
            expected_session_id,
            request.device_id.as_deref(),
            passphrase_handle.as_ref(),
            &op_registry,
        )?;
        if let Some(pw_handle) = passphrase_handle {
            pw_handle.purge_now();
        }
        let dpop_api = state.api_client_for_keypair(&device_id, resolved_keypair.handle());

        // Step 3: Live Editable capability verification against veil-server (offline-verifying
        // the pinned Ed25519 signature) so revoked or downgraded ViewOnly principals fail closed.
        let retrieve_res = {
            let mut session_snapshot = save_ctx.session_handle.with_lock(|s| s.clone());
            let res = ephemeral_retrieve_verified(
                &dpop_api,
                state.session_store(),
                &session_snapshot,
                state.pinned_capability_key_fingerprint(),
                &core_ws_id,
                &resource_id,
                &device_id,
                Some(CapabilityAccessMode::Editable),
                state.now(),
            )
            .await;
            session_snapshot.purge();
            res
        };

        state.verify_save_session_continuity(expected_session_id, doc_id, initial_switch_epoch)?;
        let retrieved = retrieve_res?;

        if retrieved.capability_claim.claims.access_mode != CapabilityAccessMode::Editable {
            resolved_keypair.release_if_ephemeral();
            return Err(DesktopError::CapabilityDenied(
                "verified server capability claim is view_only; saving is forbidden".to_owned(),
            ));
        }

        // Fail closed with structured Conflict if another client rotated the blob/key out-of-band.
        if retrieved.current_blob_id != save_ctx.summary.opaque_blob_id
            || retrieved.current_key_version != save_ctx.summary.key_version
        {
            resolved_keypair.release_if_ephemeral();
            return Err(DesktopError::Conflict(format!(
                "remote document state changed out-of-band (expected blob `{}` key_v{}, remote has `{}` key_v{})",
                save_ctx.summary.opaque_blob_id,
                save_ctx.summary.key_version,
                retrieved.current_blob_id,
                retrieved.current_key_version,
            )));
        }

        let current_key_version = retrieved.current_key_version;
        let backend_res = state.resolve_mounted_storage_backend(&core_ws_id).await;
        state.verify_save_session_continuity(expected_session_id, doc_id, initial_switch_epoch)?;
        let backend = backend_res?;
        if resolved_keypair.handle().is_purged() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while saving document".to_owned(),
            ));
        }

        // Dual-mode DEK unwrap with §3.2.3 Path A ActiveWrite verification gate,
        // `spawn_blocking` pin I/O, and zero plaintext WKEK across any `.await`.
        let desktop_unwrapped =
            match Box::pin(crate::verification_adapter::unwrap_document_dek_desktop(
                state,
                &dpop_api,
                &save_ctx.session_handle,
                backend.as_ref(),
                &op_registry,
                &core_ws_id,
                &resource_id,
                &device_id,
                &retrieved,
                resolved_keypair.handle(),
                EpochVerificationMode::ActiveWrite { require_pq: false },
                state.keystore_memory_lock_policy(),
                || {
                    state.verify_save_session_continuity(
                        expected_session_id,
                        doc_id,
                        initial_switch_epoch,
                    )
                },
            ))
            .await
            {
                Ok(unwrapped) => unwrapped,
                Err(_err) if resolved_keypair.handle().is_purged() => {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked while saving document".to_owned(),
                    ));
                }
                Err(err) => return Err(err),
            };
        state.verify_save_session_continuity(expected_session_id, doc_id, initial_switch_epoch)?;
        let deferred_pin_updates = desktop_unwrapped.deferred_pin_updates;
        let unwrapped = desktop_unwrapped.unwrapped;

        let existing_cipher = unwrapped.cipher_suite;
        let is_workspace_wrapped = unwrapped.mode.is_workspace_wrapped();
        let doc_wk_version = unwrapped.mode.wk_version();
        let observed_current_wk_version = unwrapped
            .current_wk_version
            .or(retrieved.current_wk_version);

        // Fail closed if wrapping mode or wrapped wk_version changed out-of-band.
        if (save_ctx.is_workspace_wrapped != is_workspace_wrapped
            && save_ctx.summary.key_wrapping_mode.is_some())
            || (save_ctx.wrapped_wk_version.is_some()
                && doc_wk_version.is_some()
                && save_ctx.wrapped_wk_version != doc_wk_version)
        {
            resolved_keypair.release_if_ephemeral();
            return Err(DesktopError::Conflict(
                "document key-wrapping mode or wk_version changed out-of-band; close and re-open the document"
                    .to_owned(),
            ));
        }

        let current_dek_key = PayloadKey::from_secret_buffer(unwrapped.dek)?;
        let current_dek_handle = op_registry.register_secret(current_dek_key);

        // Step 4: Increment DocumentMetadata revision in memory (clamping against clock skew).
        let save_ts = state.now();
        let (updated_doc_version, updated_modified_at, doc_virtual_path) =
            save_ctx.metadata_handle.with_lock(|meta| {
                let effective_save_ts = save_ts.max(meta.created_at);
                meta.record_revision(effective_save_ts, Some(plaintext_len_u64))?;
                Ok::<(u64, DateTime<Utc>, String), DesktopError>((
                    meta.version,
                    meta.modified_at,
                    meta.virtual_path.clone(),
                ))
            })?;

        // Lazy DEK rotation trigger: whenever `wk_version` has advanced for a team-pool document
        // since this document's DEK was wrapped, force fresh DEK rotation under the latest WKEK!
        let wk_advanced = match (doc_wk_version, observed_current_wk_version) {
            (Some(doc_wk), Some(latest_wk)) => latest_wk > doc_wk,
            _ => false,
        };
        let effective_rotate = wk_advanced
            || self
                .save_policy()
                .should_rotate(request.rotate_key, updated_doc_version);

        let storage_ws_id = core_ws_id.to_storage_id()?;
        let old_blob_name = OpaqueBlobName::parse(&save_ctx.summary.opaque_blob_id)?;
        let old_blob_id = BlobId::new(old_blob_name.as_str())?;
        let old_blob_addr = BlobAddress::new(storage_ws_id.clone(), old_blob_id);

        let (
            committed_blob_name,
            committed_blob_meta,
            final_key_version,
            final_cipher,
            final_wk_version,
            ciphertext_bytes,
            revoked_previous_envelopes,
            stored_new_envelopes,
            manifest_revision,
        ) = if effective_rotate {
            // -------------------------------------------------------------------
            // Branch A: Crash-Safe Key Rotation Save + POST /v1/keys/rotate + Rollback
            // -------------------------------------------------------------------
            // Branch A never reuses the old DEK; purge immediately before any storage/network `.await`.
            current_dek_handle.purge_now();
            if is_workspace_wrapped && !request.additional_recipient_users.is_empty() {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::InvalidInput(
                    "additional_recipient_users is only valid for restricted per-device documents; team-pool documents inherit workspace membership via WKEK"
                        .to_owned(),
                ));
            }

            let new_key_version = current_key_version.checked_add(1).ok_or_else(|| {
                DesktopError::InvalidInput(
                    "resource key_version overflow during rotation".to_owned(),
                )
            })?;
            let new_cipher = request.cipher_suite.unwrap_or(existing_cipher);

            // Pre-check optimistic concurrency on the existing blob before mutating storage or server.
            let blobs = backend.list_blobs(&storage_ws_id).await?;
            state.verify_save_session_continuity(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
            )?;

            let current_remote_version = blobs
                .iter()
                .find(|m| m.id.as_str() == old_blob_name.as_str())
                .map(|m| m.version.clone());
            if current_remote_version.as_ref() != Some(&save_ctx.expected_blob_version) {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::Storage(StorageError::Conflict {
                    workspace_id: storage_ws_id.as_str().to_owned(),
                    blob_id: old_blob_name.as_str().to_owned(),
                    expected: Some(save_ctx.expected_blob_version.as_str().to_owned()),
                    actual: current_remote_version.map(|v| v.as_str().to_owned()),
                }));
            }

            if resolved_keypair.handle().is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while rotating document key".to_owned(),
                ));
            }
            // Unlock & verify workspace manifest via Path A ActiveWrite gate.
            let manifest_ctx = match Box::pin(unlock_manifest_for_rotation(
                state,
                &op_registry,
                &save_ctx.session_handle,
                &core_ws_id,
                &storage_ws_id,
                &device_id,
                resolved_keypair.handle(),
                Some(backend.as_ref()),
                || {
                    state.verify_save_session_continuity(
                        expected_session_id,
                        doc_id,
                        initial_switch_epoch,
                    )
                },
            ))
            .await
            {
                Ok(mctx) => mctx,
                Err(err)
                    if !is_workspace_wrapped
                        && crate::draft_ipc::is_manifest_access_unavailable_error(&err) =>
                {
                    None
                }
                Err(err) => {
                    resolved_keypair.release_if_ephemeral();
                    return Err(err);
                }
            };

            state.verify_save_session_continuity(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
            )?;

            if is_workspace_wrapped {
                let Some(mctx) = manifest_ctx.as_ref() else {
                    resolved_keypair.release_if_ephemeral();
                    return Err(DesktopError::Config(
                        "workspace manifest is required to rotate a team-pool WKEK-wrapped document"
                            .to_owned(),
                    ));
                };
                if let Some(prev_wk) = doc_wk_version
                    && mctx.wk_version < prev_wk
                {
                    resolved_keypair.release_if_ephemeral();
                    mctx.purge_now();
                    return Err(DesktopError::Conflict(format!(
                        "unlocked workspace wk_version {} is older than document wk_version {prev_wk}",
                        mctx.wk_version
                    )));
                }
            }

            if let Some(ref mctx) = manifest_ctx {
                let pre_seal_live_path = read_live_manifest_path(
                    state,
                    &dpop_api,
                    &save_ctx.session_handle,
                    backend.as_ref(),
                    &op_registry,
                    &crypto_ws_id,
                    mctx,
                    resolved_keypair.handle(),
                    state.keystore_memory_lock_policy(),
                    &old_blob_name,
                    resource_id.as_str(),
                    Some(doc_virtual_path.as_str()),
                    || {
                        state.verify_save_session_continuity(
                            expected_session_id,
                            doc_id,
                            initial_switch_epoch,
                        )
                    },
                )
                .await;
                if let Err(err) = state.verify_save_session_continuity(
                    expected_session_id,
                    doc_id,
                    initial_switch_epoch,
                ) {
                    resolved_keypair.release_if_ephemeral();
                    mctx.purge_now();
                    return Err(err);
                }
                let pre_seal_live_path = match pre_seal_live_path {
                    Ok(path) => path,
                    Err(err) => {
                        resolved_keypair.release_if_ephemeral();
                        mctx.purge_now();
                        return Err(err);
                    }
                };
                if pre_seal_live_path != doc_virtual_path {
                    let healed_leaf =
                        leaf_filename_from_virtual_path(&pre_seal_live_path).to_owned();
                    save_ctx.metadata_handle.with_lock(|meta| {
                        meta.virtual_path.clone_from(&pre_seal_live_path);
                        meta.original_filename.clone_from(&healed_leaf);
                    });
                }
            }

            // Only restricted per-device docs collect collaborator device pubkeys.
            // Team-pool docs wrap ONCE under latest WKEK (O(1), zero fan-out!).
            let (target_recipients, surviving_collaborators, rotated_effective_require_pq) =
                if is_workspace_wrapped {
                    (
                        Vec::new(),
                        BTreeSet::new(),
                        manifest_ctx.as_ref().is_some_and(|m| m.strict_pq_posture),
                    )
                } else {
                    // Treat server-authoritative `active_recipient_user_ids` as the exclusive source
                    // of active collaborators whenever present so collaborators revoked on this resource
                    // (whose stale IDs may still remain in `WorkspaceManifest` `shares:<resource_id>`)
                    // are never resurrected with a fresh rotated DEK envelope. Only fall back to reading
                    // `WorkspaceManifest` `shares:<resource_id>` when `active_recipient_user_ids` is empty
                    // (e.g., backwards compatibility with a legacy server that omits the field).
                    let tracked_collaborators: BTreeSet<String> =
                        if !retrieved.active_recipient_user_ids.is_empty() {
                            retrieved
                                .active_recipient_user_ids
                                .iter()
                                .cloned()
                                .collect()
                        } else if let Some(mctx) = &manifest_ctx {
                            let from_manifest = read_tracked_collaborators(
                                state,
                                &dpop_api,
                                &save_ctx.session_handle,
                                backend.as_ref(),
                                &op_registry,
                                &crypto_ws_id,
                                mctx,
                                resolved_keypair.handle(),
                                state.keystore_memory_lock_policy(),
                                resource_id.as_str(),
                                || {
                                    state.verify_save_session_continuity(
                                        expected_session_id,
                                        doc_id,
                                        initial_switch_epoch,
                                    )
                                },
                            )
                            .await?;
                            state.verify_save_session_continuity(
                                expected_session_id,
                                doc_id,
                                initial_switch_epoch,
                            )?;
                            from_manifest
                        } else {
                            BTreeSet::new()
                        };

                    let initial_require_pq =
                        manifest_ctx.as_ref().is_some_and(|m| m.strict_pq_posture);
                    let verified_authority = manifest_ctx
                        .as_ref()
                        .and_then(|m| m.verified_authority.as_ref());
                    Box::pin(collect_target_device_pubkeys(
                        state,
                        &dpop_api,
                        &save_ctx.session_handle,
                        expected_session_id,
                        doc_id,
                        initial_switch_epoch,
                        &core_ws_id,
                        &resource_id,
                        &device_id,
                        &request.additional_recipient_users,
                        &tracked_collaborators,
                        verified_authority,
                        initial_require_pq,
                    ))
                    .await?
                };

            state.verify_save_session_continuity(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
            )?;

            // Generate fresh 256-bit DEK and brand-new opaque blob ID (old blob untouched until commit).
            let new_dek_buf = generate_symmetric_key(MemoryLockPolicy::BestEffort)?;
            let new_dek_key = PayloadKey::from_secret_buffer(new_dek_buf.try_clone()?)?;
            let new_dek_buf_handle = op_registry.register_secret(new_dek_buf);
            let new_dek_key_handle = op_registry.register_secret(new_dek_key);

            let new_blob_name = OpaqueBlobName::random();
            let new_blob_id = BlobId::new(new_blob_name.as_str())?;
            let new_blob_addr = BlobAddress::new(storage_ws_id.clone(), new_blob_id);

            let mut rotated_ciphertext = Vec::new();
            save_ctx.metadata_handle.with_lock(|meta| {
                new_dek_key_handle.with_lock(|key| {
                    plaintext_handle.with_lock(|pt| {
                        let slice = pt.try_as_slice()?;
                        seal_blob_stream(
                            &crypto_ws_id,
                            &new_blob_name,
                            meta,
                            new_cipher,
                            key,
                            resource_id.as_str().as_bytes(),
                            DEFAULT_CHUNK_SIZE,
                            Cursor::new(slice),
                            &mut rotated_ciphertext,
                        )
                    })
                })
            })?;
            let ct_len = u64::try_from(rotated_ciphertext.len()).unwrap_or(u64::MAX);
            let new_blob_sha256 = sha256_bytes(&rotated_ciphertext);

            let (rotated_envelopes, rotated_workspace_dek, target_wk_version) =
                if is_workspace_wrapped {
                    let mctx = manifest_ctx.as_ref().ok_or_else(|| {
                        DesktopError::Config(
                            "workspace manifest is required to rotate a team-pool WKEK-wrapped document"
                                .to_owned(),
                        )
                    })?;
                    let wwd = mctx.with_ephemeral_wkek_buf(
                        resolved_keypair.handle(),
                        &op_registry,
                        state.keystore_memory_lock_policy(),
                        |wkek| {
                            new_dek_buf_handle.with_lock(|dek| {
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
                                .map_err(DesktopError::from)
                            })
                        },
                    )?;
                    (Vec::new(), Some(wwd), Some(mctx.wk_version))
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
                                rotated_effective_require_pq,
                            )
                        })?;
                        envelopes.push(wrapped);
                    }
                    (envelopes, None, None)
                };

            // Immediately scrub rotated DEK before network/storage I/O.
            new_dek_key_handle.purge_now();
            new_dek_buf_handle.purge_now();
            scrub_stack_frame();

            // Resolve caller commitment signer coordinates & enforce anti-stripping/non-regression
            // BEFORE staging rotated ciphertext.
            let (local_ws_for_rotate, caller_coords) =
                resolve_caller_commitment_signer_coords_desktop(
                    state,
                    &dpop_api,
                    &save_ctx.session_handle,
                    &core_ws_id,
                    &device_id,
                    resolved_keypair.handle(),
                    manifest_ctx
                        .as_ref()
                        .and_then(|m| m.verified_authority.as_ref()),
                    !retrieved.has_any_blob_commitment_field(),
                    save_ts,
                    || {
                        state.verify_save_session_continuity(
                            expected_session_id,
                            doc_id,
                            initial_switch_epoch,
                        )
                    },
                )
                .await?;
            let local_doc_pin = local_ws_for_rotate
                .as_ref()
                .and_then(|w| w.security_pin.resource_commitment_pin(resource_id.as_str()));
            if let Err(err) = Box::pin(verify_doc_write_precommit_commitment_desktop(
                state,
                &dpop_api,
                &save_ctx.session_handle,
                backend.as_ref(),
                &core_ws_id,
                &resource_id,
                &old_blob_addr,
                &retrieved,
                local_doc_pin,
                manifest_ctx
                    .as_ref()
                    .and_then(|m| m.verified_authority.as_ref()),
                || {
                    state.verify_save_session_continuity(
                        expected_session_id,
                        doc_id,
                        initial_switch_epoch,
                    )
                },
            ))
            .await
            {
                resolved_keypair.release_if_ephemeral();
                if let Some(ref mctx) = manifest_ctx {
                    mctx.purge_now();
                }
                return Err(err);
            }

            let rotate_blob_commitment: Option<(
                BlobFreshnessCommitmentInputDto,
                SignedBlobFreshnessCommitment,
                ResourceCommitmentPinV2,
            )> = if let Some(coords) = caller_coords {
                let signer_user_id = save_ctx.session_handle.with_lock(|s| {
                    if s.is_purged() || s.user_id.is_empty() {
                        return Err(DesktopError::SessionLocked(
                            "desktop session locked while signing rotation blob commitment"
                                .to_owned(),
                        ));
                    }
                    Ok(s.user_id.clone())
                })?;
                let (_, expected_rev, new_doc_rev, prev_sha) =
                    compute_next_doc_commitment_transition(&retrieved, new_key_version)?;
                let signed = build_signed_blob_commitment(
                    resolved_keypair.handle(),
                    &core_ws_id,
                    &resource_id,
                    new_key_version,
                    new_doc_rev,
                    new_blob_name.as_str(),
                    new_blob_sha256,
                    prev_sha,
                    &signer_user_id,
                    &device_id,
                    coords,
                )
                .map_err(DesktopError::from)?;
                let dto = BlobFreshnessCommitmentInputDto::from_signed(&signed, expected_rev);
                let pin = ResourceCommitmentPinV2 {
                    highest_revision: new_doc_rev,
                    last_blob_sha256_hex: hex::encode(new_blob_sha256),
                    last_commitment_authority_seq: Some(signed.authority_seq),
                    last_key_version: Some(new_key_version),
                };
                Some((dto, signed, pin))
            } else {
                if retrieved.has_any_blob_commitment_field()
                    || local_ws_for_rotate
                        .as_ref()
                        .is_some_and(|w| w.security_pin.has_any_signed_pin())
                {
                    resolved_keypair.release_if_ephemeral();
                    if let Some(ref mctx) = manifest_ctx {
                        mctx.purge_now();
                    }
                    return Err(DesktopError::security_verification(
                        ERR_BLOB_ROLLBACK_DETECTED,
                        "cannot submit unsigned key rotation on a signed workspace or committed document".to_owned(),
                    ));
                }
                None
            };

            state.verify_save_session_continuity(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
            )?;
            state.watermark_state().ensure_document_watermark_verified(
                state,
                doc_id,
                Some(expected_session_id),
                false,
            )?;

            // Step A1: Commit new encrypted blob atomically under fresh opaque ID.
            let committed_meta = backend
                .put_blob_atomic(
                    &new_blob_addr,
                    BlobStream::from_bytes(rotated_ciphertext),
                    WriteCondition::IfNotExists,
                )
                .await?;

            // Re-verify session continuity IMMEDIATELY after Step A1 and BEFORE Step A2 (`rotate_keys`).
            // On lock/logout/workspace switch, roll back and delete the uncommitted new blob.
            if let Err(err) = state.verify_save_session_continuity(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
            ) {
                resolved_keypair.release_if_ephemeral();
                rollback_uncommitted_blob(
                    backend.as_ref(),
                    &new_blob_addr,
                    &committed_meta.version,
                    manifest_ctx.as_ref(),
                )
                .await;
                return Err(err);
            }

            // Re-verify `old_blob_addr`'s VersionToken right before calling `POST /v1/keys/rotate`
            // so any concurrent standard save landing mid-rotation triggers rollback + Conflict
            // instead of silent clobber.
            let pre_rotate_blobs = match backend.list_blobs(&storage_ws_id).await {
                Ok(b) => b,
                Err(err) => {
                    resolved_keypair.release_if_ephemeral();
                    rollback_uncommitted_blob(
                        backend.as_ref(),
                        &new_blob_addr,
                        &committed_meta.version,
                        manifest_ctx.as_ref(),
                    )
                    .await;
                    return Err(DesktopError::Storage(err));
                }
            };
            if let Err(err) = state
                .verify_save_session_continuity(expected_session_id, doc_id, initial_switch_epoch)
                .and_then(|()| {
                    state.watermark_state().ensure_document_watermark_verified(
                        state,
                        doc_id,
                        Some(expected_session_id),
                        false,
                    )
                })
            {
                resolved_keypair.release_if_ephemeral();
                rollback_uncommitted_blob(
                    backend.as_ref(),
                    &new_blob_addr,
                    &committed_meta.version,
                    manifest_ctx.as_ref(),
                )
                .await;
                return Err(err);
            }
            let pre_rotate_remote_version = pre_rotate_blobs
                .iter()
                .find(|m| m.id.as_str() == old_blob_name.as_str())
                .map(|m| m.version.clone());
            if pre_rotate_remote_version.as_ref() != Some(&save_ctx.expected_blob_version) {
                resolved_keypair.release_if_ephemeral();
                rollback_uncommitted_blob(
                    backend.as_ref(),
                    &new_blob_addr,
                    &committed_meta.version,
                    manifest_ctx.as_ref(),
                )
                .await;
                return Err(DesktopError::Storage(StorageError::Conflict {
                    workspace_id: storage_ws_id.as_str().to_owned(),
                    blob_id: old_blob_name.as_str().to_owned(),
                    expected: Some(save_ctx.expected_blob_version.as_str().to_owned()),
                    actual: pre_rotate_remote_version.map(|v| v.as_str().to_owned()),
                }));
            }

            // Re-verify document presence in the live WorkspaceManifest right BEFORE calling
            // `POST /v1/keys/rotate` so any concurrent delete fails closed with Conflict and
            // rolls back `new_blob_addr` without rotating server keys for a deleted file.
            if let Some(ref mctx) = manifest_ctx {
                let pre_rotate_hint = save_ctx
                    .metadata_handle
                    .with_lock(|m| m.virtual_path.clone());
                let pre_rotate_manifest_res = read_live_manifest_path(
                    state,
                    &dpop_api,
                    &save_ctx.session_handle,
                    backend.as_ref(),
                    &op_registry,
                    &crypto_ws_id,
                    mctx,
                    resolved_keypair.handle(),
                    state.keystore_memory_lock_policy(),
                    &old_blob_name,
                    resource_id.as_str(),
                    Some(pre_rotate_hint.as_str()),
                    || {
                        state.verify_save_session_continuity(
                            expected_session_id,
                            doc_id,
                            initial_switch_epoch,
                        )
                    },
                )
                .await;
                if let Err(err) = state.verify_save_session_continuity(
                    expected_session_id,
                    doc_id,
                    initial_switch_epoch,
                ) {
                    resolved_keypair.release_if_ephemeral();
                    rollback_uncommitted_blob(
                        backend.as_ref(),
                        &new_blob_addr,
                        &committed_meta.version,
                        manifest_ctx.as_ref(),
                    )
                    .await;
                    return Err(err);
                }
                if let Err(err) = pre_rotate_manifest_res {
                    resolved_keypair.release_if_ephemeral();
                    rollback_uncommitted_blob(
                        backend.as_ref(),
                        &new_blob_addr,
                        &committed_meta.version,
                        manifest_ctx.as_ref(),
                    )
                    .await;
                    return Err(err);
                }
            }

            // Step A2: Submit rotated wrapped DEK (O(1) WKEK->DEK or restricted per-device)
            // with signed BlobFreshnessCommitment to veil-server; delete uncommitted staged blob
            // STRICTLY on definitive 4xx server rejection (excluding 408/429).
            let rotate_res = {
                let mut session_snapshot = save_ctx.session_handle.with_lock(|s| s.clone());
                let res = if let Some(ref wwd) = rotated_workspace_dek {
                    dpop_api
                        .rotate_workspace_wrapped_dek_with_blob_commitment(
                            &session_snapshot.access_token,
                            session_snapshot.step_up_token.as_ref(),
                            &core_ws_id,
                            &resource_id,
                            new_blob_name.as_str(),
                            new_key_version,
                            Some(current_key_version),
                            &device_id,
                            wwd,
                            rotate_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                        )
                        .await
                } else {
                    dpop_api
                        .rotate_keys_checked_with_blob_commitment(
                            &session_snapshot.access_token,
                            session_snapshot.step_up_token.as_ref(),
                            &core_ws_id,
                            &resource_id,
                            new_blob_name.as_str(),
                            new_key_version,
                            Some(current_key_version),
                            &device_id,
                            &rotated_envelopes,
                            rotated_effective_require_pq,
                            None,
                            rotate_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                        )
                        .await
                };
                session_snapshot.purge();
                res
            };
            let rotate_resp = match rotate_res {
                Ok(resp) => resp,
                Err(err) => {
                    resolved_keypair.release_if_ephemeral();
                    if err.is_definitive_server_rejection() {
                        rollback_uncommitted_blob(
                            backend.as_ref(),
                            &new_blob_addr,
                            &committed_meta.version,
                            manifest_ctx.as_ref(),
                        )
                        .await;
                    } else {
                        if let Some(ref mctx) = manifest_ctx {
                            mctx.purge_now();
                        }
                        tracing::warn!(
                            workspace_id = %core_ws_id,
                            resource_id = %resource_id,
                            opaque_blob_id = %new_blob_name,
                            "preserving staged rotated blob after ambiguous server rotation outcome"
                        );
                    }
                    return Err(match err {
                        CliError::Server {
                            status: 409,
                            ref code,
                            ref message,
                            ..
                        } if code == ERR_COMMITMENT_CONFLICT => {
                            DesktopError::Conflict(message.clone())
                        }
                        other => map_dpop_missing_to_vault_locked(other),
                    });
                }
            };
            let expected_rotate_rev = rotate_blob_commitment
                .as_ref()
                .map_or(u64::from(new_key_version.max(1)), |(_, s, _)| s.revision);
            if let Err(err) = verify_key_rotate_response(
                &core_ws_id,
                &resource_id,
                &rotate_resp,
                new_blob_name.as_str(),
                new_key_version,
                expected_rotate_rev,
                &new_blob_sha256,
                rotate_blob_commitment.as_ref().map(|(_, s, _)| s),
            ) {
                resolved_keypair.release_if_ephemeral();
                if let Some(ref mctx) = manifest_ctx {
                    mctx.purge_now();
                }
                return Err(DesktopError::from(err));
            }
            let committed_wk_version = rotate_resp.wk_version.or(target_wk_version);

            if let Some((_, _, new_doc_pin)) = rotate_blob_commitment {
                if let Err(persist_err) = persist_resource_commitment_pin_blocking(
                    state.session_store(),
                    &core_ws_id,
                    resource_id.as_str(),
                    new_doc_pin,
                    None,
                    save_ts,
                )
                .await
                {
                    tracing::warn!(
                        workspace_id = %core_ws_id,
                        resource_id = %resource_id,
                        error = %persist_err,
                        "post-commit document commitment pin persistence failed after key rotation"
                    );
                }
            }

            // Step A3: Update WorkspaceManifest with crash-safe fresh-blob CAS retry.
            // Resolve the live manifest path by matching `old_blob_name` + `res:<live_path> == resource_id`
            // on every retry so concurrent renames/moves never resurrect stale paths and concurrent
            // deletes fail closed with `DesktopError::Conflict`.
            let updated_manifest_rev = if let Some(mut mctx) = manifest_ctx {
                let hint_virtual_path = save_ctx
                    .metadata_handle
                    .with_lock(|m| m.virtual_path.clone());
                let mut committed_live_path: Option<String> = None;
                let rev_res = Box::pin(update_workspace_manifest_with_retry(
                    state,
                    &dpop_api,
                    &save_ctx.session_handle,
                    backend.as_ref(),
                    &op_registry,
                    &crypto_ws_id,
                    &mut mctx,
                    resolved_keypair.handle(),
                    state.keystore_memory_lock_policy(),
                    save_ts,
                    || {
                        state.verify_save_session_continuity(
                            expected_session_id,
                            doc_id,
                            initial_switch_epoch,
                        )
                    },
                    |manifest| {
                        let live_path = resolve_live_manifest_path_in_manifest(
                            manifest,
                            &old_blob_name,
                            resource_id.as_str(),
                            Some(hint_virtual_path.as_str()),
                        )?;
                        manifest.record_entry(&live_path, new_blob_name.clone())?;
                        manifest.custom_attributes.insert(
                            manifest_resource_attr_key(&live_path),
                            resource_id.as_str().to_owned(),
                        );
                        if !is_workspace_wrapped {
                            set_manifest_shares(
                                manifest,
                                resource_id.as_str(),
                                &surviving_collaborators,
                            );
                        }
                        committed_live_path = Some(live_path);
                        Ok(())
                    },
                ))
                .await;
                resolved_keypair.release_if_ephemeral();
                mctx.purge_now();
                match rev_res {
                    Ok(rev) => {
                        if let Some(live_path) = committed_live_path {
                            let live_leaf = leaf_filename_from_virtual_path(&live_path).to_owned();
                            save_ctx.metadata_handle.with_lock(|meta| {
                                meta.virtual_path.clone_from(&live_path);
                                meta.original_filename.clone_from(&live_leaf);
                            });
                            if let Some((editor, _)) = editor_sync {
                                let _ = editor.sync_session_path(doc_id, &live_path, &live_leaf);
                            }
                        }
                        Some(rev)
                    }
                    Err(manifest_err) => {
                        if request.close_after_save {
                            if let Some((editor, _)) = editor_sync {
                                let _ = editor.close_session(doc_id);
                            }
                            let _ = self.close_channel(doc_id);
                            let _ = state.close_document_session(doc_id);
                        } else if let Ok(next_plaintext) =
                            plaintext_handle.with_lock(|pt| pt.try_clone())
                        {
                            let next_meta = save_ctx.metadata_handle.with_lock(|m| m.clone());
                            let _ = state.commit_saved_document_state(
                                expected_session_id,
                                doc_id,
                                initial_switch_epoch,
                                SavedDocumentCommit {
                                    opaque_blob_id: new_blob_name.as_str().to_owned(),
                                    blob_version: committed_meta.version.clone(),
                                    key_version: rotate_resp.current_key_version,
                                    cipher_suite: new_cipher.as_str().to_owned(),
                                    is_workspace_wrapped,
                                    wrapped_wk_version: committed_wk_version,
                                    metadata: next_meta,
                                    plaintext: next_plaintext,
                                    plaintext_bytes: plaintext_len_u64,
                                    plaintext_sha256: plaintext_sha256.clone(),
                                    claim_expires_at: retrieved.capability_claim.claims.expires_at,
                                    claim_update: None,
                                },
                            );
                            if let Some((editor, saved_editor_revision)) = editor_sync {
                                let _ = editor.mark_session_saved(
                                    doc_id,
                                    expected_session_id,
                                    saved_editor_revision,
                                    updated_modified_at,
                                );
                            }
                        }
                        if let Some(ref uid) = owner_user_id {
                            let _ = state.delete_local_draft_best_effort(
                                uid,
                                &device_id,
                                &core_ws_id,
                                &resource_id,
                            );
                        }
                        tracing::warn!(
                            workspace_id = %core_ws_id,
                            resource_id = %resource_id,
                            new_blob_id = %new_blob_name,
                            key_version = rotate_resp.current_key_version,
                            error = %manifest_err,
                            "workspace manifest update failed after server key rotation commit; local editor session synchronized to rotated state"
                        );
                        return Err(manifest_err);
                    }
                }
            } else {
                resolved_keypair.release_if_ephemeral();
                None
            };

            // Step A4: Only AFTER server commit + manifest update succeed, delete old blob.
            if let Err(del_err) = backend
                .delete_blob(&old_blob_addr, Some(&save_ctx.expected_blob_version))
                .await
            {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    resource_id = %resource_id,
                    old_blob_id = %old_blob_name,
                    error = %del_err,
                    "superseded old blob deletion failed after key rotation commit"
                );
            }

            (
                new_blob_name,
                committed_meta,
                rotate_resp.current_key_version,
                new_cipher,
                committed_wk_version,
                ct_len,
                rotate_resp.revoked_previous_envelopes,
                rotate_resp.stored_new_envelopes,
                updated_manifest_rev,
            )
        } else {
            // -------------------------------------------------------------------
            // Branch B: Crash-Safe Fresh-Blob Save + POST .../commitment CAS
            // -------------------------------------------------------------------
            let target_cipher = existing_cipher;
            let new_blob_name = OpaqueBlobName::random();
            let new_blob_id = BlobId::new(new_blob_name.as_str())?;
            let new_blob_addr = BlobAddress::new(storage_ws_id.clone(), new_blob_id);

            let mut sealed_ciphertext = Vec::new();
            save_ctx.metadata_handle.with_lock(|meta| {
                current_dek_handle.with_lock(|key| {
                    plaintext_handle.with_lock(|pt| {
                        let slice = pt.try_as_slice()?;
                        seal_blob_stream(
                            &crypto_ws_id,
                            &new_blob_name,
                            meta,
                            target_cipher,
                            key,
                            resource_id.as_str().as_bytes(),
                            DEFAULT_CHUNK_SIZE,
                            Cursor::new(slice),
                            &mut sealed_ciphertext,
                        )
                    })
                })
            })?;
            let new_blob_sha256 = sha256_bytes(&sealed_ciphertext);
            let ct_len = u64::try_from(sealed_ciphertext.len()).unwrap_or(u64::MAX);
            current_dek_handle.purge_now();
            scrub_stack_frame();

            if let Some((pin_updates, pin_now)) = deferred_pin_updates {
                state.verify_save_session_continuity(
                    expected_session_id,
                    doc_id,
                    initial_switch_epoch,
                )?;
                let persist_res =
                    crate::verification_adapter::persist_verified_epoch_pins_blocking(
                        state.session_store(),
                        &core_ws_id,
                        pin_updates,
                        true,
                        pin_now,
                    )
                    .await;
                state.verify_save_session_continuity(
                    expected_session_id,
                    doc_id,
                    initial_switch_epoch,
                )?;
                persist_res?;
            }

            // Pre-check optimistic concurrency on `old_blob_addr` before staging or committing.
            let blobs = backend.list_blobs(&storage_ws_id).await?;
            state.verify_save_session_continuity(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
            )?;
            let current_remote_version = blobs
                .iter()
                .find(|m| m.id.as_str() == old_blob_name.as_str())
                .map(|m| m.version.clone());
            if current_remote_version.as_ref() != Some(&save_ctx.expected_blob_version) {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::Storage(StorageError::Conflict {
                    workspace_id: storage_ws_id.as_str().to_owned(),
                    blob_id: old_blob_name.as_str().to_owned(),
                    expected: Some(save_ctx.expected_blob_version.as_str().to_owned()),
                    actual: current_remote_version.map(|v| v.as_str().to_owned()),
                }));
            }

            if resolved_keypair.handle().is_purged() {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while preparing standard save".to_owned(),
                ));
            }

            // Unlock & verify workspace manifest when caller has manifest access (degrading to
            // `None` ONLY for share-only non-workspace-wrapped collaborators on unavailable access).
            let manifest_ctx = match Box::pin(unlock_manifest_for_rotation(
                state,
                &op_registry,
                &save_ctx.session_handle,
                &core_ws_id,
                &storage_ws_id,
                &device_id,
                resolved_keypair.handle(),
                Some(backend.as_ref()),
                || {
                    state.verify_save_session_continuity(
                        expected_session_id,
                        doc_id,
                        initial_switch_epoch,
                    )
                },
            ))
            .await
            {
                Ok(mctx) => mctx,
                Err(err)
                    if !is_workspace_wrapped
                        && crate::draft_ipc::is_manifest_access_unavailable_error(&err) =>
                {
                    None
                }
                Err(err) => {
                    resolved_keypair.release_if_ephemeral();
                    return Err(err);
                }
            };
            state.verify_save_session_continuity(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
            )?;
            if is_workspace_wrapped && manifest_ctx.is_none() {
                resolved_keypair.release_if_ephemeral();
                return Err(DesktopError::Config(
                    "workspace manifest is required to save a team-pool WKEK-wrapped document"
                        .to_owned(),
                ));
            }

            // Resolve caller commitment signer coordinates & enforce anti-stripping/non-regression.
            let (local_ws_for_save, caller_coords) =
                match resolve_caller_commitment_signer_coords_desktop(
                    state,
                    &dpop_api,
                    &save_ctx.session_handle,
                    &core_ws_id,
                    &device_id,
                    resolved_keypair.handle(),
                    manifest_ctx
                        .as_ref()
                        .and_then(|m| m.verified_authority.as_ref()),
                    !retrieved.has_any_blob_commitment_field(),
                    save_ts,
                    || {
                        state.verify_save_session_continuity(
                            expected_session_id,
                            doc_id,
                            initial_switch_epoch,
                        )
                    },
                )
                .await
                {
                    Ok(pair) => pair,
                    Err(err) => {
                        resolved_keypair.release_if_ephemeral();
                        if let Some(ref mctx) = manifest_ctx {
                            mctx.purge_now();
                        }
                        return Err(err);
                    }
                };
            let local_doc_pin = local_ws_for_save
                .as_ref()
                .and_then(|w| w.security_pin.resource_commitment_pin(resource_id.as_str()));
            if let Err(err) = Box::pin(verify_doc_write_precommit_commitment_desktop(
                state,
                &dpop_api,
                &save_ctx.session_handle,
                backend.as_ref(),
                &core_ws_id,
                &resource_id,
                &old_blob_addr,
                &retrieved,
                local_doc_pin,
                manifest_ctx
                    .as_ref()
                    .and_then(|m| m.verified_authority.as_ref()),
                || {
                    state.verify_save_session_continuity(
                        expected_session_id,
                        doc_id,
                        initial_switch_epoch,
                    )
                },
            ))
            .await
            {
                resolved_keypair.release_if_ephemeral();
                if let Some(ref mctx) = manifest_ctx {
                    mctx.purge_now();
                }
                return Err(err);
            }

            let (commit_req, signed_commitment, target_doc_rev) = if let Some(coords) =
                caller_coords
            {
                let signer_user_id = save_ctx.session_handle.with_lock(|s| {
                    if s.is_purged() || s.user_id.is_empty() {
                        return Err(DesktopError::SessionLocked(
                            "desktop session locked while signing document blob commitment"
                                .to_owned(),
                        ));
                    }
                    Ok(s.user_id.clone())
                })?;
                let (expected_sha_hex, expected_rev, new_doc_rev, prev_sha) =
                    compute_next_doc_commitment_transition(&retrieved, current_key_version)?;
                let signed = build_signed_blob_commitment(
                    resolved_keypair.handle(),
                    &core_ws_id,
                    &resource_id,
                    current_key_version,
                    new_doc_rev,
                    new_blob_name.as_str(),
                    new_blob_sha256,
                    prev_sha,
                    &signer_user_id,
                    &device_id,
                    coords,
                )
                .map_err(DesktopError::from)?;
                (
                    CommitResourceBlobRequestDto::signed(
                        old_blob_name.as_str(),
                        current_key_version,
                        expected_sha_hex,
                        expected_rev,
                        &signed,
                    ),
                    Some(signed),
                    new_doc_rev,
                )
            } else {
                if retrieved.has_any_blob_commitment_field()
                    || local_ws_for_save
                        .as_ref()
                        .is_some_and(|w| w.security_pin.has_any_signed_pin())
                {
                    resolved_keypair.release_if_ephemeral();
                    if let Some(ref mctx) = manifest_ctx {
                        mctx.purge_now();
                    }
                    return Err(DesktopError::security_verification(
                            ERR_BLOB_ROLLBACK_DETECTED,
                            "cannot submit unsigned blob commit on a signed workspace or committed document".to_owned(),
                        ));
                }
                (
                    CommitResourceBlobRequestDto::legacy_unsigned_cas(
                        old_blob_name.as_str(),
                        current_key_version,
                        new_blob_name.as_str(),
                    ),
                    None,
                    u64::from(current_key_version.max(1)),
                )
            };

            state.verify_save_session_continuity(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
            )?;
            state.watermark_state().ensure_document_watermark_verified(
                state,
                doc_id,
                Some(expected_session_id),
                false,
            )?;

            // Step B1: Stage fresh immutable blob (`WriteCondition::IfNotExists`).
            let committed_meta = backend
                .put_blob_atomic(
                    &new_blob_addr,
                    BlobStream::from_bytes(sealed_ciphertext),
                    WriteCondition::IfNotExists,
                )
                .await?;

            if let Err(err) = state
                .verify_save_session_continuity(expected_session_id, doc_id, initial_switch_epoch)
                .and_then(|()| {
                    state.watermark_state().ensure_document_watermark_verified(
                        state,
                        doc_id,
                        Some(expected_session_id),
                        false,
                    )
                })
            {
                resolved_keypair.release_if_ephemeral();
                rollback_uncommitted_blob(
                    backend.as_ref(),
                    &new_blob_addr,
                    &committed_meta.version,
                    manifest_ctx.as_ref(),
                )
                .await;
                return Err(err);
            }

            // Step B2: Atomic `POST /v1/workspaces/{ws}/resources/{res}/commitment` CAS.
            let commit_outcome = {
                let mut session_snapshot = save_ctx.session_handle.with_lock(|s| s.clone());
                let res = dpop_api
                    .commit_resource_blob(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &core_ws_id,
                        &resource_id,
                        &commit_req,
                    )
                    .await;
                session_snapshot.purge();
                res
            };
            let committed_resp = match commit_outcome {
                Ok(resp) => resp,
                Err(cli_err) => {
                    resolved_keypair.release_if_ephemeral();
                    if cli_err.is_definitive_server_rejection() {
                        rollback_uncommitted_blob(
                            backend.as_ref(),
                            &new_blob_addr,
                            &committed_meta.version,
                            manifest_ctx.as_ref(),
                        )
                        .await;
                    } else {
                        if let Some(ref mctx) = manifest_ctx {
                            mctx.purge_now();
                        }
                        tracing::warn!(
                            workspace_id = %core_ws_id,
                            resource_id = %resource_id,
                            opaque_blob_id = %new_blob_name,
                            "preserving staged save blob after ambiguous server commitment CAS outcome"
                        );
                    }
                    return Err(match cli_err {
                        CliError::Server {
                            status: 409,
                            ref code,
                            ref message,
                            ..
                        } if code == ERR_COMMITMENT_CONFLICT => {
                            DesktopError::Conflict(message.clone())
                        }
                        other => map_dpop_missing_to_vault_locked(other),
                    });
                }
            };

            let committed_pin = verify_commit_resource_blob_response(
                &core_ws_id,
                &resource_id,
                &committed_resp,
                new_blob_name.as_str(),
                current_key_version,
                target_doc_rev,
                &new_blob_sha256,
                signed_commitment.as_ref(),
            )
            .map_err(DesktopError::from)?;
            if signed_commitment.is_some()
                && let Err(persist_err) = persist_resource_commitment_pin_blocking(
                    state.session_store(),
                    &core_ws_id,
                    resource_id.as_str(),
                    committed_pin,
                    None,
                    save_ts,
                )
                .await
            {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    resource_id = %resource_id,
                    error = %persist_err,
                    "post-commit document commitment pin persistence failed after Branch B CAS"
                );
            }

            // Step B3: Update `WorkspaceManifest` if accessible.
            let updated_manifest_rev = if let Some(mut mctx) = manifest_ctx {
                let hint_virtual_path = save_ctx
                    .metadata_handle
                    .with_lock(|m| m.virtual_path.clone());
                let mut committed_live_path: Option<String> = None;
                let rev_res = Box::pin(update_workspace_manifest_with_retry(
                    state,
                    &dpop_api,
                    &save_ctx.session_handle,
                    backend.as_ref(),
                    &op_registry,
                    &crypto_ws_id,
                    &mut mctx,
                    resolved_keypair.handle(),
                    state.keystore_memory_lock_policy(),
                    save_ts,
                    || {
                        state.verify_save_session_continuity(
                            expected_session_id,
                            doc_id,
                            initial_switch_epoch,
                        )
                    },
                    |manifest| {
                        let live_path = resolve_live_manifest_path_in_manifest(
                            manifest,
                            &old_blob_name,
                            resource_id.as_str(),
                            Some(hint_virtual_path.as_str()),
                        )?;
                        manifest.record_entry(&live_path, new_blob_name.clone())?;
                        manifest.custom_attributes.insert(
                            manifest_resource_attr_key(&live_path),
                            resource_id.as_str().to_owned(),
                        );
                        committed_live_path = Some(live_path);
                        Ok(())
                    },
                ))
                .await;
                resolved_keypair.release_if_ephemeral();
                mctx.purge_now();
                match rev_res {
                    Ok(rev) => {
                        if let Some(live_path) = committed_live_path {
                            let live_leaf = leaf_filename_from_virtual_path(&live_path).to_owned();
                            save_ctx.metadata_handle.with_lock(|meta| {
                                meta.virtual_path.clone_from(&live_path);
                                meta.original_filename.clone_from(&live_leaf);
                            });
                            if let Some((editor, _)) = editor_sync {
                                let _ = editor.sync_session_path(doc_id, &live_path, &live_leaf);
                            }
                        }
                        Some(rev)
                    }
                    Err(manifest_err) => {
                        if request.close_after_save {
                            if let Some((editor, _)) = editor_sync {
                                let _ = editor.close_session(doc_id);
                            }
                            let _ = self.close_channel(doc_id);
                            let _ = state.close_document_session(doc_id);
                        } else if let Ok(next_plaintext) =
                            plaintext_handle.with_lock(|pt| pt.try_clone())
                        {
                            let next_meta = save_ctx.metadata_handle.with_lock(|m| m.clone());
                            let _ = state.commit_saved_document_state(
                                expected_session_id,
                                doc_id,
                                initial_switch_epoch,
                                SavedDocumentCommit {
                                    opaque_blob_id: new_blob_name.as_str().to_owned(),
                                    blob_version: committed_meta.version.clone(),
                                    key_version: current_key_version,
                                    cipher_suite: target_cipher.as_str().to_owned(),
                                    is_workspace_wrapped,
                                    wrapped_wk_version: doc_wk_version,
                                    metadata: next_meta,
                                    plaintext: next_plaintext,
                                    plaintext_bytes: plaintext_len_u64,
                                    plaintext_sha256: plaintext_sha256.clone(),
                                    claim_expires_at: retrieved.capability_claim.claims.expires_at,
                                    claim_update: None,
                                },
                            );
                            if let Some((editor, saved_editor_revision)) = editor_sync {
                                let _ = editor.mark_session_saved(
                                    doc_id,
                                    expected_session_id,
                                    saved_editor_revision,
                                    updated_modified_at,
                                );
                            }
                        }
                        if let Some(ref uid) = owner_user_id {
                            let _ = state.delete_local_draft_best_effort(
                                uid,
                                &device_id,
                                &core_ws_id,
                                &resource_id,
                            );
                        }
                        tracing::warn!(
                            workspace_id = %core_ws_id,
                            resource_id = %resource_id,
                            new_blob_id = %new_blob_name,
                            key_version = current_key_version,
                            error = %manifest_err,
                            "workspace manifest update failed after Branch B commitment CAS; local editor session synchronized to committed state"
                        );
                        return Err(manifest_err);
                    }
                }
            } else {
                resolved_keypair.release_if_ephemeral();
                None
            };

            // Step B4: Best-effort delete superseded old blob ONLY post-commit.
            if let Err(del_err) = backend
                .delete_blob(&old_blob_addr, Some(&save_ctx.expected_blob_version))
                .await
            {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    resource_id = %resource_id,
                    old_blob_id = %old_blob_name,
                    error = %del_err,
                    "superseded old blob deletion failed after Branch B commitment CAS"
                );
            }

            (
                new_blob_name,
                committed_meta,
                current_key_version,
                target_cipher,
                doc_wk_version,
                ct_len,
                0u64,
                0u64,
                updated_manifest_rev,
            )
        };

        // Step 5: Blind-storage save is already committed; immediately delete any matching
        // local `.vdraft` (best-effort) BEFORE local state sync so a local sync/continuity
        // error can never leave a stale `.vdraft` behind (`M-3`).
        if let Some(ref uid) = owner_user_id {
            let _ =
                state.delete_local_draft_best_effort(uid, &device_id, &core_ws_id, &resource_id);
        }

        // Synchronize Rust-side DesktopAppState & EditorRuntimeManager or close & zeroize.
        let mut purged_targets = 0usize;
        if request.close_after_save {
            let continuity_res = state.verify_save_session_continuity(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
            );
            if let Some((editor, _)) = editor_sync
                && let Ok(ed_close) = editor.close_session(doc_id)
            {
                purged_targets = purged_targets.saturating_add(ed_close.purged_targets);
            }
            let (_, ch_purged, _) = self.close_channel(doc_id);
            purged_targets = purged_targets.saturating_add(ch_purged);
            if let Ok(doc_close) = state.close_document_session(doc_id) {
                purged_targets = purged_targets.saturating_add(doc_close.purged_targets);
            }
            continuity_res?;
        } else {
            let next_meta = save_ctx.metadata_handle.with_lock(|m| m.clone());
            let next_plaintext = plaintext_handle.with_lock(|pt| pt.try_clone())?;
            let _updated_summary = state.commit_saved_document_state(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
                SavedDocumentCommit {
                    opaque_blob_id: committed_blob_name.as_str().to_owned(),
                    blob_version: committed_blob_meta.version.clone(),
                    key_version: final_key_version,
                    cipher_suite: final_cipher.as_str().to_owned(),
                    is_workspace_wrapped,
                    wrapped_wk_version: final_wk_version,
                    metadata: next_meta,
                    plaintext: next_plaintext,
                    plaintext_bytes: plaintext_len_u64,
                    plaintext_sha256: plaintext_sha256.clone(),
                    claim_expires_at: retrieved.capability_claim.claims.expires_at,
                    claim_update: None,
                },
            )?;

            if let Some((editor, saved_editor_revision)) = editor_sync {
                let _ = editor.mark_session_saved(
                    doc_id,
                    expected_session_id,
                    saved_editor_revision,
                    updated_modified_at,
                )?;
            }
        }

        // Explicitly purge op-scoped secrets before returning (also guaranteed by ScopedPurgeGuard).
        let op_report = op_registry.on_file_close();
        purged_targets = purged_targets.saturating_add(op_report.purged_targets);

        let key_wrapping_mode = if is_workspace_wrapped {
            "workspace_wrapped".to_owned()
        } else {
            "restricted_device_envelopes".to_owned()
        };

        tracing::info!(
            document_session_id = %doc_id,
            workspace_id = %core_ws_id,
            resource_id = %resource_id,
            rotated = effective_rotate,
            lazy_wk_rotation = wk_advanced,
            key_version = final_key_version,
            wk_version = ?final_wk_version,
            document_version = updated_doc_version,
            closed_after_save = request.close_after_save,
            "committed in-memory editor save atomically to blind storage"
        );

        Ok(EditorSaveDocumentResponseDto {
            document_session_id: doc_id,
            workspace_id: core_ws_id.as_str().to_owned(),
            resource_id: resource_id.as_str().to_owned(),
            previous_opaque_blob_id: old_blob_name.as_str().to_owned(),
            opaque_blob_id: committed_blob_name.as_str().to_owned(),
            blob_version: committed_blob_meta.version.as_str().to_owned(),
            previous_key_version: current_key_version,
            key_version: final_key_version,
            rotated: effective_rotate,
            nonce_refreshed: true,
            cipher_suite: final_cipher.as_str().to_owned(),
            document_version: updated_doc_version,
            plaintext_bytes: plaintext_len_u64,
            ciphertext_bytes,
            plaintext_sha256,
            modified_at: updated_modified_at,
            revoked_previous_envelopes,
            stored_new_envelopes,
            manifest_revision,
            closed_after_save: request.close_after_save,
            purged_targets,
            key_wrapping_mode: Some(key_wrapping_mode),
            wk_version: final_wk_version,
        })
    }

    /// Unconditionally closes and zeroizes the embedded editor buffer, in-memory I/O pipe
    /// tokens/staging buffers, and (when `close_document_session == true`) the underlying
    /// Rust document session (`#38`).
    pub fn close_document(
        &self,
        state: &DesktopAppState,
        editor: &EditorRuntimeManager,
        request: EditorIoCloseRequest,
    ) -> Result<EditorIoCloseResponseDto, DesktopError> {
        let doc_id = request.document_session_id;
        let mut purged_targets = 0usize;

        let editor_session_closed = match editor.close_session(doc_id) {
            Ok(resp) => {
                purged_targets = purged_targets.saturating_add(resp.purged_targets);
                true
            }
            Err(DesktopError::DocumentSessionNotFound(_)) => false,
            Err(err) => return Err(err),
        };

        let (io_channel_closed, ch_purged, remaining_io_channels) = self.close_channel(doc_id);
        purged_targets = purged_targets.saturating_add(ch_purged);

        let document_session_closed = if request.close_document_session {
            match state.close_document_session(doc_id) {
                Ok(resp) => {
                    purged_targets = purged_targets.saturating_add(resp.purged_targets);
                    let _ = state.watermark_state().clear_document(doc_id);
                    true
                }
                Err(DesktopError::DocumentSessionNotFound(_)) => false,
                Err(err) => return Err(err),
            }
        } else {
            false
        };

        if !editor_session_closed && !io_channel_closed && !document_session_closed {
            return Err(DesktopError::DocumentSessionNotFound(doc_id));
        }

        tracing::info!(
            document_session_id = %doc_id,
            editor_session_closed = editor_session_closed,
            io_channel_closed = io_channel_closed,
            document_session_closed = document_session_closed,
            purged_targets = purged_targets,
            "closed and zeroized editor session, in-memory I/O pipe, and document buffers"
        );

        Ok(EditorIoCloseResponseDto {
            document_session_id: doc_id,
            editor_session_closed,
            io_channel_closed,
            document_session_closed,
            purged_targets,
            remaining_io_channels,
        })
    }
}

impl Drop for EditorIoService {
    fn drop(&mut self) {
        let _ = self.purge_all_channels("service_drop");
    }
}

// ---------------------------------------------------------------------------
// Manifest & Collaborator Helpers for Crash-Safe Key Rotation
// ---------------------------------------------------------------------------

/// Strictly non-secret verified workspace manifest context.
///
/// Holds ZERO plaintext `WKEK` bytes across `.await` points. Instead retains the already-verified
/// wrapped manifest envelope (`manifest_envelope`) and unwraps `WKEK` ephemerally inside
/// synchronous crypto-only closures (`with_ephemeral_wkek_buf` / `with_ephemeral_wkek_key`),
/// purging `WKEK` and scrubbing the stack frame before returning.
pub(crate) struct UnlockedManifestContext {
    pub(crate) core_ws_id: WorkspaceId,
    pub(crate) device_id: DeviceId,
    pub(crate) manifest_envelope: WrappedKeyEnvelopeDto,
    pub(crate) wk_version: u32,
    pub(crate) manifest_addr: BlobAddress,
    pub(crate) manifest_cipher: CipherSuite,
    pub(crate) strict_pq_posture: bool,
    pub(crate) signed_mode: bool,
    pub(crate) verified_authority: Option<VerifiedWorkspaceAuthorityChain>,
    pub(crate) verified_head_commitment: Option<WkekEpochCommitment>,
    pub(crate) manifest_retrieved: KeyEnvelopeAccessResponseDto,
}

impl UnlockedManifestContext {
    /// Scrubs the active stack frame (no long-lived plaintext WKEK is stored in this context).
    #[allow(clippy::unused_self)]
    pub(crate) fn purge_now(&self) {
        scrub_stack_frame();
    }

    /// Ephemerally unwraps the verified `WKEK` into a swap-pinned [`SecretBuffer`], runs
    /// synchronous closure `f(&wkek_buf)`, and UNCONDITIONALLY purges `WKEK` + scrubs stack
    /// frame before returning. ZERO `.await` points occur while plaintext `WKEK` is live in RAM.
    pub(crate) fn with_ephemeral_wkek_buf<T, F>(
        &self,
        keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
        op_registry: &PurgeRegistry,
        lock_policy: MemoryLockPolicy,
        f: F,
    ) -> Result<T, DesktopError>
    where
        F: FnOnce(&SecretBuffer) -> Result<T, DesktopError>,
    {
        let (wkek_buf, _) = keypair_handle.with_lock(|kp| {
            if kp.is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while unwrapping workspace key".to_owned(),
                ));
            }
            unwrap_workspace_key_from_server(
                &self.manifest_envelope,
                kp,
                self.core_ws_id.as_str(),
                self.device_id.as_str(),
                self.wk_version,
                lock_policy,
            )
            .map_err(DesktopError::from)
        })?;
        let wkek_buf_handle = op_registry.register_secret(wkek_buf);
        let res = wkek_buf_handle.with_lock(|buf| f(buf));
        wkek_buf_handle.purge_now();
        scrub_stack_frame();
        res
    }

    /// Ephemerally unwraps the verified `WKEK` as an AEAD [`PayloadKey`], runs synchronous
    /// closure `f(&wkek_key)`, and UNCONDITIONALLY purges `WKEK` + scrubs stack frame before
    /// returning. ZERO `.await` points occur while plaintext `WKEK` is live in RAM.
    pub(crate) fn with_ephemeral_wkek_key<T, F>(
        &self,
        keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
        op_registry: &PurgeRegistry,
        lock_policy: MemoryLockPolicy,
        f: F,
    ) -> Result<T, DesktopError>
    where
        F: FnOnce(&PayloadKey) -> Result<T, DesktopError>,
    {
        self.with_ephemeral_wkek_buf(keypair_handle, op_registry, lock_policy, |wkek_buf| {
            let wkek_key = PayloadKey::from_secret_buffer(wkek_buf.try_clone()?)?;
            let wkek_key_handle = op_registry.register_secret(wkek_key);
            let res = wkek_key_handle.with_lock(|key| f(key));
            wkek_key_handle.purge_now();
            res
        })
    }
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

pub(crate) fn set_manifest_shares(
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

#[allow(clippy::too_many_arguments)]
async fn unlock_manifest_for_rotation<C>(
    state: &DesktopAppState,
    op_registry: &PurgeRegistry,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    storage_ws_id: &veil_storage::WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    backend: Option<&dyn StorageBackend>,
    check_continuity: C,
) -> Result<Option<UnlockedManifestContext>, DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    unlock_manifest_with_mode(
        state,
        op_registry,
        session_handle,
        core_ws_id,
        storage_ws_id,
        device_id,
        keypair_handle,
        backend,
        None,
        EpochVerificationMode::ActiveWrite { require_pq: false },
        check_continuity,
    )
    .await
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn unlock_manifest_with_mode<C>(
    state: &DesktopAppState,
    op_registry: &PurgeRegistry,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    storage_ws_id: &veil_storage::WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    backend: Option<&dyn StorageBackend>,
    requested_mode: Option<CapabilityAccessMode>,
    epoch_mode: EpochVerificationMode,
    mut check_continuity: C,
) -> Result<Option<UnlockedManifestContext>, DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let dpop_api = state.api_client_for_keypair(device_id, keypair_handle);
    check_continuity()?;
    let retrieve_res = {
        let mut session_snapshot = session_handle.with_lock(|s| s.clone());
        let res = ephemeral_retrieve_verified(
            &dpop_api,
            state.session_store(),
            &session_snapshot,
            state.pinned_capability_key_fingerprint(),
            core_ws_id,
            &manifest_res_id,
            device_id,
            requested_mode,
            state.now(),
        )
        .await;
        session_snapshot.purge();
        res
    };
    check_continuity()?;

    let resp = match retrieve_res {
        Ok(resp) => resp,
        Err(veil_cli::CliError::Server { status: 404, .. }) => {
            // H-7: Close manifest-404 stripping attack — if local WorkspaceStateStore already pins
            // any signed authority or WKEK commitment for this workspace, NEVER degrade to Ok(None).
            check_continuity()?;
            let local_pin_res =
                crate::verification_adapter::load_workspace_and_identity_pins_blocking(
                    state.session_store(),
                    core_ws_id,
                )
                .await;
            check_continuity()?;
            let (local_ws, _) = local_pin_res?;
            if local_ws
                .as_ref()
                .is_some_and(|w| w.security_pin.has_any_signed_pin())
            {
                return Err(DesktopError::security_verification(
                    veil_cli::ERR_WKEK_COMMITMENT_INVALID,
                    format!(
                        "server returned HTTP 404 for workspace manifest `{core_ws_id}`, conflicting with locally pinned signed workspace state"
                    ),
                ));
            }
            return Ok(None);
        }
        Err(veil_cli::CliError::Server {
            status: 403,
            message,
            ..
        }) if requested_mode == Some(CapabilityAccessMode::Editable) => {
            return Err(DesktopError::CapabilityDenied(format!(
                "editable workspace capability denied by server: {message}"
            )));
        }
        Err(err) => return Err(crate::state::map_dpop_missing_to_vault_locked(err)),
    };

    if requested_mode == Some(CapabilityAccessMode::Editable)
        && resp.capability_claim.claims.access_mode != CapabilityAccessMode::Editable
    {
        return Err(DesktopError::CapabilityDenied(
            "workspace manifest capability is view-only; editable capability required".to_owned(),
        ));
    }

    let manifest_env = find_active_device_envelope(
        &resp.envelopes,
        device_id.as_str(),
        resp.current_key_version,
    )?
    .clone();
    let wk_version = resp.current_key_version;
    let manifest_blob_id = BlobId::new(&resp.current_blob_id)?;

    let manifest_retrieved = resp.clone();

    // Run full 3-phase §3.2.3 verification gate (Phase 0 spawn_blocking -> Phase 1 async ->
    // Phase 2 sync unwrap + HKDF (+ optional manifest decrypt when caller passed `Some(backend)`)
    // + UNCONDITIONAL purge -> Phase 3 spawn_blocking).
    let (
        manifest_cipher,
        strict_pq_posture,
        signed_mode,
        verified_authority,
        verified_head_commitment,
    ) = crate::verification_adapter::run_verified_epoch_extract(
        state,
        &dpop_api,
        session_handle,
        core_ws_id,
        device_id,
        resp,
        keypair_handle,
        op_registry,
        backend,
        epoch_mode,
        true,
        check_continuity,
        |unlocked| {
            let strict_pq = unlocked
                .head_commitment
                .as_ref()
                .is_some_and(|c| c.wrap_posture.is_strict_pq_hybrid());
            let authority = if unlocked.signed_mode && !unlocked.verified_authority_chain.is_empty()
            {
                Some(VerifiedWorkspaceAuthorityChain {
                    statements: unlocked.verified_authority_chain.clone(),
                    hashes: unlocked.verified_authority_hashes.clone(),
                    genesis_wk_version: unlocked
                        .verified_authority_chain
                        .first()
                        .map(|s| s.genesis_wk_version),
                })
            } else {
                None
            };
            Ok((
                unlocked.manifest_cipher,
                strict_pq,
                unlocked.signed_mode,
                authority,
                unlocked.head_commitment.clone(),
            ))
        },
    )
    .await?;

    // Return strictly non-secret verified context (ZERO plaintext WKEK held across `.await`).
    Ok(Some(UnlockedManifestContext {
        core_ws_id: core_ws_id.clone(),
        device_id: device_id.clone(),
        manifest_envelope: manifest_env,
        wk_version,
        manifest_addr: BlobAddress::new(storage_ws_id.clone(), manifest_blob_id),
        manifest_cipher,
        strict_pq_posture,
        signed_mode,
        verified_authority,
        verified_head_commitment,
        manifest_retrieved,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn read_tracked_collaborators<C>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    backend: &dyn StorageBackend,
    registry: &PurgeRegistry,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    mctx: &UnlockedManifestContext,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    lock_policy: MemoryLockPolicy,
    resource_id: &str,
    mut check_continuity: C,
) -> Result<BTreeSet<String>, DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    check_continuity()?;
    let blob_obj = backend.get_blob(&mctx.manifest_addr).await?;
    check_continuity()?;
    let (manifest_bytes, manifest_meta) = blob_obj
        .into_bytes_bounded(crate::state::MAX_MANIFEST_BLOB_BYTES)
        .await?;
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

    let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
    let (shares, opened_pin) =
        mctx.with_ephemeral_wkek_key(keypair_handle, registry, lock_policy, |wkek_key| {
            let manifest =
                encrypted.open(crypto_ws_id, wkek_key, WORKSPACE_MANIFEST_AAD_CONTEXT)?;
            let manifest_handle = registry.register_secret(manifest);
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
                Ok::<_, DesktopError>((parse_manifest_shares(m, resource_id), opened_pin))
            });
            manifest_handle.purge_now();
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
    Ok(shares)
}

fn leaf_filename_from_virtual_path(virtual_path: &str) -> &str {
    virtual_path
        .rsplit('/')
        .next()
        .filter(|seg| !seg.is_empty())
        .unwrap_or(virtual_path)
}

/// Resolves a document's authoritative live virtual path inside `manifest` by matching
/// `expected_blob_name` in `manifest.entries`, strictly verifying against
/// `res:<live_path> == resource_id` whenever a `res:` attribute is present.
///
/// Fails closed with [`DesktopError::Conflict`] if the document is no longer present in the
/// manifest (e.g., deleted concurrently) or if `res:<path>` belongs to a different resource.
fn resolve_live_manifest_path_in_manifest(
    manifest: &WorkspaceManifest,
    expected_blob_name: &OpaqueBlobName,
    resource_id: &str,
    hint_path: Option<&str>,
) -> Result<String, DesktopError> {
    let mut verified_matches: Vec<&str> = Vec::new();
    let mut resource_id_recovery_matches: Vec<&str> = Vec::new();
    let mut legacy_unattributed_matches: Vec<&str> = Vec::new();

    for (path, blob) in &manifest.entries {
        let res_key = manifest_resource_attr_key(path);
        let blob_matches = blob.as_str() == expected_blob_name.as_str();
        match manifest.custom_attributes.get(&res_key) {
            Some(mapped_res) if mapped_res == resource_id => {
                if blob_matches {
                    verified_matches.push(path.as_str());
                } else {
                    // Handles recovery after a prior key rotation committed on veil-server
                    // but failed transiently while updating the manifest: the live entry still
                    // exists under `res:<live_path> == resource_id` with the previous blob ID.
                    resource_id_recovery_matches.push(path.as_str());
                }
            }
            None if blob_matches => {
                legacy_unattributed_matches.push(path.as_str());
            }
            Some(_) | None => {}
        }
    }

    for candidates in [
        &verified_matches,
        &resource_id_recovery_matches,
        &legacy_unattributed_matches,
    ] {
        if let Some(hint) = hint_path
            && candidates.contains(&hint)
        {
            return Ok(hint.to_owned());
        }
        if let Some(first) = candidates.first() {
            return Ok((*first).to_owned());
        }
    }

    Err(DesktopError::Conflict(
        "document is no longer present in workspace manifest (deleted or replaced concurrently)"
            .to_owned(),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn read_live_manifest_path<C>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    backend: &dyn StorageBackend,
    registry: &PurgeRegistry,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    mctx: &UnlockedManifestContext,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    lock_policy: MemoryLockPolicy,
    expected_blob_name: &OpaqueBlobName,
    resource_id: &str,
    hint_path: Option<&str>,
    mut check_continuity: C,
) -> Result<String, DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    check_continuity()?;
    let blob_obj = backend.get_blob(&mctx.manifest_addr).await?;
    check_continuity()?;
    let (manifest_bytes, manifest_meta) = blob_obj
        .into_bytes_bounded(crate::state::MAX_MANIFEST_BLOB_BYTES)
        .await?;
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

    let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
    let (resolved, opened_pin) =
        mctx.with_ephemeral_wkek_key(keypair_handle, registry, lock_policy, |wkek_key| {
            let manifest =
                encrypted.open(crypto_ws_id, wkek_key, WORKSPACE_MANIFEST_AAD_CONTEXT)?;
            let manifest_handle = registry.register_secret(manifest);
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
                let live_path = resolve_live_manifest_path_in_manifest(
                    m,
                    expected_blob_name,
                    resource_id,
                    hint_path,
                )?;
                Ok::<_, DesktopError>((live_path, opened_pin))
            });
            manifest_handle.purge_now();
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
    Ok(resolved)
}

/// Best-effort reconciliation of a document's authoritative `(virtual_path, original_filename)`
/// from the encrypted `WorkspaceManifest` during `open_document_session_with_mode`.
///
/// After a zero-copy rename or move updates `WorkspaceManifest` without rewriting the blob's
/// inner `DocumentMetadata`, reopening the document heals its active `(virtual_path,
/// original_filename)` from the manifest so format detection, relative wiki links, and
/// subsequent saves all operate on the current authoritative path.
///
/// Degrades gracefully (`Ok(None)`) when no workspace manifest exists or the caller holds
/// restricted document-only access without workspace manifest access, while still failing
/// closed on session lock/purge.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn resolve_authoritative_manifest_path_for_open(
    state: &DesktopAppState,
    op_registry: &PurgeRegistry,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    _storage_ws_id: &veil_storage::WorkspaceId,
    _crypto_ws_id: &veil_crypto::WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    backend: &dyn StorageBackend,
    blob_name: &OpaqueBlobName,
    resource_id: &str,
    fallback_virtual_path: &str,
) -> Result<Option<(String, String)>, DesktopError> {
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let dpop_api = state.api_client_for_keypair(device_id, keypair_handle);
    let retrieve_res = {
        let mut session_snapshot = session_handle.with_lock(|s| s.clone());
        let res = ephemeral_retrieve_verified(
            &dpop_api,
            state.session_store(),
            &session_snapshot,
            state.pinned_capability_key_fingerprint(),
            core_ws_id,
            &manifest_res_id,
            device_id,
            None,
            state.now(),
        )
        .await;
        session_snapshot.purge();
        res
    };

    let retrieved = match retrieve_res {
        Ok(resp) => resp,
        Err(CliError::Server { status: 403, .. }) => return Ok(None),
        Err(CliError::Server { status: 404, .. }) => {
            // H-7: Close manifest-404 stripping attack — if local WorkspaceStateStore already pins
            // any signed authority or WKEK commitment for this workspace, NEVER degrade to Ok(None).
            if keypair_handle.is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while reconciling manifest path".to_owned(),
                ));
            }
            let local_pin_res =
                load_workspace_and_identity_pins_blocking(state.session_store(), core_ws_id).await;
            if keypair_handle.is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while reconciling manifest path".to_owned(),
                ));
            }
            let (local_ws, _) = local_pin_res?;
            if local_ws
                .as_ref()
                .is_some_and(|w| w.security_pin.has_any_signed_pin())
            {
                return Err(DesktopError::security_verification(
                    veil_cli::ERR_WKEK_COMMITMENT_INVALID,
                    format!(
                        "workspace manifest unexpectedly missing (404) for a signed pinned workspace `{core_ws_id}`"
                    ),
                ));
            }
            return Ok(None);
        }
        Err(err) => {
            let derr = DesktopError::from(err);
            if matches!(derr, DesktopError::SessionLocked(_)) || derr.is_security_verification() {
                return Err(derr);
            }
            return Ok(None);
        }
    };

    let extract_res = crate::verification_adapter::run_verified_epoch_extract(
        state,
        &dpop_api,
        session_handle,
        core_ws_id,
        device_id,
        retrieved,
        keypair_handle,
        op_registry,
        Some(backend),
        EpochVerificationMode::ReadOnlyUnwrap,
        true,
        || {
            if keypair_handle.is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while reconciling manifest path".to_owned(),
                ));
            }
            Ok(())
        },
        |unlocked| {
            let Some(ref mh) = unlocked.manifest_handle else {
                return Ok(None);
            };
            let resolved = mh.with_lock(|m| {
                resolve_live_manifest_path_in_manifest(
                    m,
                    blob_name,
                    resource_id,
                    Some(fallback_virtual_path),
                )
            });
            match resolved {
                Ok(live_path) => {
                    let live_filename = leaf_filename_from_virtual_path(&live_path).to_owned();
                    Ok(Some((live_path, live_filename)))
                }
                Err(_) => Ok(None),
            }
        },
    )
    .await;

    match extract_res {
        Ok(pair) => Ok(pair),
        Err(err)
            if matches!(err, DesktopError::SessionLocked(_)) || err.is_security_verification() =>
        {
            Err(err)
        }
        Err(_) => Ok(None),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn update_workspace_manifest_with_retry<F, C>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    backend: &dyn StorageBackend,
    registry: &PurgeRegistry,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    mctx: &mut UnlockedManifestContext,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    lock_policy: MemoryLockPolicy,
    now: DateTime<Utc>,
    mut check_continuity: C,
    mut mutate: F,
) -> Result<u64, DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
    F: FnMut(&mut WorkspaceManifest) -> Result<(), DesktopError>,
{
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let storage_ws_id = mctx.manifest_addr.workspace_id.clone();

    let mut caller_coords = if mctx.signed_mode {
        let (_, coords) = resolve_caller_commitment_signer_coords_desktop(
            state,
            dpop_api,
            session_handle,
            &mctx.core_ws_id,
            &mctx.device_id,
            keypair_handle,
            mctx.verified_authority.as_ref(),
            false,
            now,
            &mut check_continuity,
        )
        .await?;
        coords
    } else {
        None
    };

    let mut last_conflict_err: Option<DesktopError> = None;

    for attempt in 0..MAX_MANIFEST_UPDATE_RETRIES {
        if attempt > 0 {
            check_continuity()?;
            let fresh_res = {
                let mut session_snapshot = snapshot_local_session(session_handle)?;
                let res = ephemeral_retrieve_verified(
                    dpop_api,
                    state.session_store(),
                    &session_snapshot,
                    state.pinned_capability_key_fingerprint(),
                    &mctx.core_ws_id,
                    &manifest_res_id,
                    &mctx.device_id,
                    Some(CapabilityAccessMode::Editable),
                    now,
                )
                .await;
                session_snapshot.purge();
                res
            };
            check_continuity()?;
            let fresh_retrieved = fresh_res.map_err(map_dpop_missing_to_vault_locked)?;

            if fresh_retrieved.current_key_version < mctx.wk_version {
                return Err(DesktopError::security_verification(
                    ERR_MANIFEST_ROLLBACK_DETECTED,
                    format!(
                        "workspace manifest key_version regressed from {} to {} during CAS retry",
                        mctx.wk_version, fresh_retrieved.current_key_version
                    ),
                ));
            }
            if fresh_retrieved.current_key_version > mctx.wk_version {
                return Err(DesktopError::Server {
                    status: 409,
                    code: ERR_COMMITMENT_CONFLICT.to_owned(),
                    message: format!(
                        "workspace manifest key_version advanced from {} to {} during CAS retry",
                        mctx.wk_version, fresh_retrieved.current_key_version
                    ),
                    retry_after_seconds: None,
                });
            }

            let fresh_blob_id = BlobId::new(&fresh_retrieved.current_blob_id)?;
            mctx.manifest_addr = BlobAddress::new(storage_ws_id.clone(), fresh_blob_id);
            mctx.manifest_retrieved = fresh_retrieved;

            if mctx.signed_mode {
                check_continuity()?;
                let load_res = load_workspace_and_identity_pins_blocking(
                    state.session_store(),
                    &mctx.core_ws_id,
                )
                .await;
                check_continuity()?;
                let (local_ws, _) = load_res?;

                check_continuity()?;
                let auth_res = {
                    let mut session_snapshot = snapshot_local_session(session_handle)?;
                    let res = fetch_and_verify_workspace_authority(
                        dpop_api,
                        &session_snapshot,
                        &mctx.core_ws_id,
                        local_ws.as_ref(),
                    )
                    .await;
                    session_snapshot.purge();
                    res
                };
                check_continuity()?;
                let refreshed_authority = match auth_res {
                    Ok(chain) => chain,
                    Err(VerificationGateError::Cli(cli_err)) => {
                        return Err(map_dpop_missing_to_vault_locked(cli_err));
                    }
                    Err(other) => return Err(DesktopError::from(other)),
                };
                mctx.verified_authority = if refreshed_authority.statements.is_empty() {
                    None
                } else {
                    Some(refreshed_authority)
                };
                let (_, refreshed_coords) = resolve_caller_commitment_signer_coords_desktop(
                    state,
                    dpop_api,
                    session_handle,
                    &mctx.core_ws_id,
                    &mctx.device_id,
                    keypair_handle,
                    mctx.verified_authority.as_ref(),
                    false,
                    now,
                    &mut check_continuity,
                )
                .await?;
                caller_coords = refreshed_coords;
            }
        }

        let old_manifest_addr = mctx.manifest_addr.clone();
        check_continuity()?;
        let blob_obj = backend.get_blob(&old_manifest_addr).await?;
        check_continuity()?;
        let (manifest_bytes, manifest_meta) = blob_obj
            .into_bytes_bounded(crate::state::MAX_MANIFEST_BLOB_BYTES)
            .await?;
        check_continuity()?;

        let (fetched_outcome, local_manifest_pin) = verify_fetched_blob_commitment_desktop(
            state,
            dpop_api,
            session_handle,
            &mctx.core_ws_id,
            &manifest_res_id,
            &manifest_bytes,
            &mctx.manifest_retrieved.current_blob_id,
            manifest_meta.id.as_str(),
            &mctx.manifest_retrieved,
            mctx.verified_authority.as_ref(),
            mctx.verified_head_commitment.as_ref(),
            false,
            &mut check_continuity,
        )
        .await?;

        let (new_rev, updated_wire, opened_pin) =
            mctx.with_ephemeral_wkek_key(keypair_handle, registry, lock_policy, |wkek_key| {
                let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
                let manifest =
                    encrypted.open(crypto_ws_id, wkek_key, WORKSPACE_MANIFEST_AAD_CONTEXT)?;
                let manifest_handle = registry.register_secret(manifest);
                let seal_res = manifest_handle.with_lock(|m| {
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
                    mutate(m)?;
                    let effective_ts = now.max(m.created_at);
                    m.bump_revision(effective_ts)?;
                    let rev = m.revision;
                    let enc = EncryptedWorkspaceManifest::seal(
                        crypto_ws_id,
                        m,
                        mctx.manifest_cipher,
                        wkek_key,
                        WORKSPACE_MANIFEST_AAD_CONTEXT,
                    )?;
                    let wire = enc.to_bytes()?;
                    Ok::<(u64, Vec<u8>, ResourceCommitmentPinV2), DesktopError>((
                        rev, wire, opened_pin,
                    ))
                });
                manifest_handle.purge_now();
                seal_res
            })?;

        // Persist opened manifest pin BEFORE staging/committing (ZERO plaintext WKEK in RAM).
        check_continuity()?;
        let persist_opened_res = persist_resource_commitment_pin_blocking(
            state.session_store(),
            &mctx.core_ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            opened_pin,
            Some(old_manifest_addr.blob_id.as_str().to_owned()),
            now,
        )
        .await;
        check_continuity()?;
        persist_opened_res?;

        let new_blob_name = OpaqueBlobName::random();
        let new_blob_id = BlobId::new(new_blob_name.as_str())?;
        let new_manifest_addr = BlobAddress::new(storage_ws_id.clone(), new_blob_id);
        let new_sha256 = sha256_bytes(&updated_wire);

        let signer_user_id = session_handle.with_lock(|s| {
            if s.is_purged() || s.user_id.is_empty() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while signing manifest commitment".to_owned(),
                ));
            }
            Ok(s.user_id.clone())
        })?;
        let (commit_req, signed_commitment) = build_manifest_commit_request_sync(
            &mctx.manifest_retrieved,
            mctx.signed_mode,
            &mctx.core_ws_id,
            &manifest_res_id,
            mctx.wk_version,
            new_rev,
            new_blob_name.as_str(),
            new_sha256,
            &signer_user_id,
            &mctx.device_id,
            keypair_handle,
            caller_coords,
        )?;

        check_continuity()?;
        let staged_meta = match backend
            .put_blob_atomic(
                &new_manifest_addr,
                BlobStream::from_bytes(updated_wire),
                WriteCondition::IfNotExists,
            )
            .await
        {
            Ok(meta) => meta,
            Err(err) if err.is_conflict() && attempt + 1 < MAX_MANIFEST_UPDATE_RETRIES => {
                last_conflict_err = Some(DesktopError::Storage(err));
                continue;
            }
            Err(err) => return Err(DesktopError::Storage(err)),
        };

        if let Err(err) = check_continuity() {
            rollback_uncommitted_blob(backend, &new_manifest_addr, &staged_meta.version, None)
                .await;
            return Err(err);
        }

        let commit_outcome = {
            let mut session_snapshot = match snapshot_local_session(session_handle) {
                Ok(snap) => snap,
                Err(err) => {
                    rollback_uncommitted_blob(
                        backend,
                        &new_manifest_addr,
                        &staged_meta.version,
                        None,
                    )
                    .await;
                    return Err(err);
                }
            };
            let res = dpop_api
                .commit_resource_blob(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &mctx.core_ws_id,
                    &manifest_res_id,
                    &commit_req,
                )
                .await;
            session_snapshot.purge();
            res
        };

        match commit_outcome {
            Ok(committed) => {
                let committed_pin = verify_commit_resource_blob_response(
                    &mctx.core_ws_id,
                    &manifest_res_id,
                    &committed,
                    new_blob_name.as_str(),
                    mctx.wk_version,
                    new_rev,
                    &new_sha256,
                    signed_commitment.as_ref(),
                )
                .map_err(DesktopError::from)?;
                mctx.manifest_addr = new_manifest_addr;
                apply_committed_manifest_to_retrieved(&mut mctx.manifest_retrieved, &committed);
                let persist_res = persist_resource_commitment_pin_blocking(
                    state.session_store(),
                    &mctx.core_ws_id,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    committed_pin,
                    Some(new_blob_name.as_str().to_owned()),
                    now,
                )
                .await;
                if let Err(del_err) = backend
                    .delete_blob(&old_manifest_addr, Some(&manifest_meta.version))
                    .await
                {
                    tracing::warn!(
                        workspace_id = %mctx.core_ws_id,
                        old_manifest_blob_id = %old_manifest_addr.blob_id,
                        error = %del_err,
                        "superseded old manifest blob deletion failed after CAS commit"
                    );
                }
                persist_res?;
                check_continuity()?;
                return Ok(new_rev);
            }
            Err(cli_err) => {
                if cli_err.is_definitive_server_rejection() {
                    let _ = backend
                        .delete_blob(&new_manifest_addr, Some(&staged_meta.version))
                        .await;
                } else {
                    tracing::warn!(
                        workspace_id = %mctx.core_ws_id,
                        staged_manifest_blob_id = %new_manifest_addr.blob_id,
                        "preserving staged manifest blob after ambiguous server CAS outcome"
                    );
                }
                if cli_err.server_code() == Some(ERR_COMMITMENT_CONFLICT)
                    && attempt + 1 < MAX_MANIFEST_UPDATE_RETRIES
                {
                    last_conflict_err = Some(map_dpop_missing_to_vault_locked(cli_err));
                    continue;
                }
                return Err(map_dpop_missing_to_vault_locked(cli_err));
            }
        }
    }

    Err(last_conflict_err.unwrap_or_else(|| {
        DesktopError::Conflict(
            "exceeded optimistic-concurrency retries while updating workspace manifest".to_owned(),
        )
    }))
}

pub(crate) async fn rollback_uncommitted_blob(
    backend: &dyn StorageBackend,
    new_blob_addr: &BlobAddress,
    committed_version: &veil_storage::VersionToken,
    manifest_ctx: Option<&UnlockedManifestContext>,
) {
    if backend
        .delete_blob(new_blob_addr, Some(committed_version))
        .await
        .is_err()
    {
        let _ = backend.delete_blob(new_blob_addr, None).await;
    }
    if let Some(mctx) = manifest_ctx {
        mctx.purge_now();
    }
}

#[allow(clippy::too_many_arguments)]
async fn collect_target_device_pubkeys(
    state: &DesktopAppState,
    api: &veil_cli::VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    expected_session_id: Uuid,
    doc_id: Uuid,
    initial_switch_epoch: u64,
    core_ws_id: &WorkspaceId,
    resource_id: &ResourceId,
    caller_device_id: &DeviceId,
    explicit_recipient_users: &[String],
    tracked_collaborators: &BTreeSet<String>,
    verified_authority: Option<&VerifiedWorkspaceAuthorityChain>,
    require_pq: bool,
) -> Result<
    (
        Vec<(String, String, RecipientDevicePublicKey)>,
        BTreeSet<String>,
        bool,
    ),
    DesktopError,
> {
    collect_target_device_pubkeys_with_guard(
        state,
        api,
        session_handle,
        core_ws_id,
        Some(resource_id),
        caller_device_id,
        explicit_recipient_users,
        tracked_collaborators,
        verified_authority,
        require_pq,
        || state.verify_save_session_continuity(expected_session_id, doc_id, initial_switch_epoch),
    )
    .await
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) async fn collect_target_device_pubkeys_with_guard<F>(
    state: &DesktopAppState,
    api: &veil_cli::VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    resource_id: Option<&ResourceId>,
    caller_device_id: &DeviceId,
    explicit_recipient_users: &[String],
    tracked_collaborators: &BTreeSet<String>,
    verified_authority: Option<&VerifiedWorkspaceAuthorityChain>,
    require_pq: bool,
    mut verify_continuity: F,
) -> Result<
    (
        Vec<(String, String, RecipientDevicePublicKey)>,
        BTreeSet<String>,
        bool,
    ),
    DesktopError,
>
where
    F: FnMut() -> Result<(), DesktopError>,
{
    let mut seen_devices = BTreeSet::new();
    let mut recipients = Vec::new();
    let mut surviving_collaborators = BTreeSet::new();

    let caller_user_id = session_handle.with_lock(|s| s.user_id.clone());
    let caller_uid = UserId::new(&caller_user_id)?;
    let now = state.now();

    // Load local workspace & identity pins via `spawn_blocking` (and fetch authority + WKEK
    // commitment if caller did not supply a pre-verified authority chain, mirroring H-7).
    verify_continuity()?;
    let load_res = crate::verification_adapter::load_workspace_and_identity_pins_blocking(
        state.session_store(),
        core_ws_id,
    )
    .await;
    verify_continuity()?;
    let (local_ws, mut identity_pins) = load_res?;

    let mut effective_require_pq = require_pq
        || local_ws.as_ref().is_some_and(|w| {
            w.security_pin.last_wkek_wrap_posture.as_deref() == Some("strict_pq_hybrid")
        });

    let owned_authority = if verified_authority.is_some() {
        None
    } else {
        let local_has_any_signed_pin = local_ws
            .as_ref()
            .is_some_and(|w| w.security_pin.has_any_signed_pin());
        let auth_res = {
            let mut session_snapshot = session_handle.with_lock(|s| s.clone());
            let res = fetch_and_verify_workspace_authority(
                api,
                &session_snapshot,
                core_ws_id,
                local_ws.as_ref(),
            )
            .await;
            session_snapshot.purge();
            res
        };
        verify_continuity()?;
        let mut authority_returned_403 = false;
        let auth = match auth_res {
            Ok(chain) => Some(chain),
            Err(VerificationGateError::Cli(CliError::Server { status: 403, .. }))
                if !local_has_any_signed_pin =>
            {
                authority_returned_403 = true;
                None
            }
            Err(err) => return Err(DesktopError::from(err)),
        };

        // H-7: On HTTP 403 from GET /authority, cross-check `caller_workspace_role` so a
        // compromised server cannot downgrade an active workspace member to unsigned mode.
        if authority_returned_403 {
            verify_continuity()?;
            let roles_res = {
                let mut session_snapshot = session_handle.with_lock(|s| s.clone());
                let res = api
                    .list_workspace_roles(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        core_ws_id,
                        false,
                    )
                    .await;
                session_snapshot.purge();
                res
            };
            verify_continuity()?;
            if let Ok(existing_roles) = roles_res {
                let caller_has_workspace_role = existing_roles.roles.iter().any(|r| {
                    r.revoked_at.is_none() && r.resource_id.is_none() && r.user_id == caller_user_id
                });
                if caller_has_workspace_role {
                    return Err(DesktopError::security_verification(
                        veil_cli::ERR_WORKSPACE_AUTHORITY_INVALID,
                        "server refused workspace authority verification (HTTP 403) for an active workspace member; refusing to wrap keys without verified workspace authority"
                            .to_owned(),
                    ));
                }
            }
        }

        // H-7: Verify signed `WkekEpochCommitment` whenever signed authority is present so
        // `StrictPqHybrid` posture is enforced even when manifest_ctx was None (Branch A).
        if let Some(ref auth_chain) = auth
            && !auth_chain.statements.is_empty()
        {
            let verified_comm =
                crate::verification_adapter::verify_workspace_wkek_commitment_for_share(
                    api,
                    session_handle,
                    core_ws_id,
                    auth_chain,
                    local_ws.as_ref(),
                    &mut identity_pins,
                    now,
                    &mut verify_continuity,
                )
                .await?;
            if verified_comm.wrap_posture.is_strict_pq_hybrid() {
                effective_require_pq = true;
            }
        }
        auth
    };
    let effective_authority = verified_authority.or(owned_authority.as_ref());

    // Paginate caller's own enrolled devices + signed roster.
    let caller_auth_rpk = effective_authority
        .and_then(|a| a.member_root_pk(caller_uid.as_str()).transpose())
        .transpose()?;
    let own_since_seq = identity_pins
        .get_pin(api.base_url(), &caller_uid)
        .map_err(|err| {
            crate::verification_adapter::sanitize_local_store_error(err, "identity pin store")
        })?
        .and_then(|p| (p.last_verified_roster_seq > 0).then_some(p.last_verified_roster_seq));
    let mut aggregated_own_devices = Vec::new();
    let mut own_root_identity = None;
    let mut own_roster_statement = None;
    let mut own_roster_statements = Vec::new();
    let mut own_offset = 0u64;
    for page_idx in 0..MAX_DEVICE_KEY_PAGES {
        verify_continuity()?;
        let page_offset = (page_idx > 0).then_some(own_offset);
        let page_since = (page_idx == 0).then_some(own_since_seq).flatten();
        let page_res = {
            let mut session_snapshot = session_handle.with_lock(|s| s.clone());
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
        verify_continuity()?;
        let page = page_res.map_err(crate::state::map_dpop_missing_to_vault_locked)?;
        if page_idx == 0 {
            own_root_identity = page.root_identity;
            own_roster_statement = page.roster_statement;
            own_roster_statements = page.roster_statements;
        }
        aggregated_own_devices.extend(page.devices);
        match crate::workspace_keys::next_pagination_offset(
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

    // Verify caller's devices against signed roster + local keystore inside `spawn_blocking`.
    verify_continuity()?;
    let (verified_own, updated_pins) = {
        let store_for_task = state.session_store().clone();
        let server_url = api.base_url().to_owned();
        let uid_for_task = caller_uid.clone();
        let dev_for_task = caller_device_id.clone();
        let mut pins_for_task = identity_pins;
        let verify_res = tokio::task::spawn_blocking(move || {
            let views: Vec<DirectoryDeviceView<'_>> = aggregated_own_devices
                .iter()
                .map(DirectoryDeviceView::from)
                .collect();
            let (devices, _) = verify_recipient_devices_against_roster(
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
            .map_err(crate::workspace_keys::sanitize_caller_device_verification_error)?;
            if effective_require_pq && devices.iter().any(|d| !d.pubkey.is_hybrid()) {
                return Err(DesktopError::security_verification(
                    veil_cli::ERR_PQ_HYBRID_KEM_REQUIRED,
                    format!(
                        "workspace requires post-quantum hybrid device keys; caller `{uid_for_task}` has an active legacy device"
                    ),
                ));
            }
            Ok::<_, DesktopError>((devices, pins_for_task))
        })
        .await;
        verify_continuity()?;
        verify_res.map_err(|_| {
            DesktopError::SecurityPolicyViolation(
                "failed to verify caller device keystore against server key directory".to_owned(),
            )
        })??
    };
    identity_pins = updated_pins;

    let own_added = verified_own.len();
    for dev in verified_own {
        if seen_devices.insert(dev.device_id.clone()) {
            recipients.push((dev.user_id, dev.device_id, dev.pubkey));
        }
    }
    // Always preserve the caller in `shares:<resource_id>` so alternating rotations
    // by peers never drop the previous collaborator.
    if own_added > 0 {
        surviving_collaborators.insert(caller_user_id.clone());
    }

    let explicit_set: BTreeSet<String> = explicit_recipient_users
        .iter()
        .filter(|u| u.as_str() != caller_user_id.as_str())
        .cloned()
        .collect();

    for raw_user_id in &explicit_set {
        verify_continuity()?;
        let user_id = UserId::new(raw_user_id)?;
        let member_auth_rpk = effective_authority
            .and_then(|a| a.member_root_pk(user_id.as_str()).transpose())
            .transpose()?;
        let member_since_seq = identity_pins
            .get_pin(api.base_url(), &user_id)
            .map_err(|err| {
                crate::verification_adapter::sanitize_local_store_error(err, "identity pin store")
            })?
            .and_then(|p| (p.last_verified_roster_seq > 0).then_some(p.last_verified_roster_seq));

        let mut aggregated = Vec::new();
        let mut root_id = None;
        let mut roster_stmt = None;
        let mut roster_stmts = Vec::new();
        let mut offset = 0u64;
        for page_idx in 0..MAX_DEVICE_KEY_PAGES {
            verify_continuity()?;
            let page_offset = (page_idx > 0).then_some(offset);
            let page_since = (page_idx == 0).then_some(member_since_seq).flatten();
            let page_res = {
                let mut session_snapshot = session_handle.with_lock(|s| s.clone());
                let res = api
                    .get_user_device_public_keys_with_roster_page(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &user_id,
                        Some(core_ws_id),
                        resource_id,
                        Some(caller_device_id),
                        None,
                        page_offset,
                        page_since,
                    )
                    .await;
                session_snapshot.purge();
                res
            };
            verify_continuity()?;
            let page = page_res.map_err(crate::state::map_dpop_missing_to_vault_locked)?;
            if page.user_id != user_id.as_str() {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "device key directory returned keys for unexpected user `{}` (expected `{user_id}`)",
                    page.user_id
                )));
            }
            if page_idx == 0 {
                root_id = page.root_identity;
                roster_stmt = page.roster_statement;
                roster_stmts = page.roster_statements;
            }
            aggregated.extend(page.devices);
            match crate::workspace_keys::next_pagination_offset(
                page.truncated,
                page.next_offset,
                offset,
                page_idx,
                MAX_DEVICE_KEY_PAGES,
                user_id.as_str(),
            )? {
                Some(next) => offset = next,
                None => break,
            }
        }
        let views: Vec<DirectoryDeviceView<'_>> =
            aggregated.iter().map(DirectoryDeviceView::from).collect();
        let (verified, _) = verify_recipient_devices_against_roster(
            api.base_url(),
            &user_id,
            &views,
            root_id.as_ref(),
            roster_stmt.as_ref(),
            &roster_stmts,
            member_auth_rpk.as_ref(),
            &mut identity_pins,
            None,
            false,
            now,
        )?;
        if effective_require_pq && verified.iter().any(|d| !d.pubkey.is_hybrid()) {
            return Err(DesktopError::security_verification(
                veil_cli::ERR_PQ_HYBRID_KEM_REQUIRED,
                format!(
                    "workspace requires post-quantum hybrid device keys; recipient `{user_id}` has an active legacy device"
                ),
            ));
        }
        let mut added = 0usize;
        for dev in verified {
            if seen_devices.insert(dev.device_id.clone()) {
                recipients.push((dev.user_id, dev.device_id, dev.pubkey));
                added += 1;
            }
        }
        if added == 0 {
            return Err(DesktopError::InvalidInput(format!(
                "recipient user `{user_id}` has no active enrolled devices"
            )));
        }
        surviving_collaborators.insert(user_id.as_str().to_owned());
    }

    for raw_user_id in tracked_collaborators {
        if raw_user_id == &caller_user_id || explicit_set.contains(raw_user_id) {
            continue;
        }
        let Ok(user_id) = UserId::new(raw_user_id) else {
            continue;
        };
        let member_auth_rpk = effective_authority
            .and_then(|a| a.member_root_pk(user_id.as_str()).transpose())
            .transpose()?;
        let member_since_seq = identity_pins
            .get_pin(api.base_url(), &user_id)
            .map_err(|err| {
                crate::verification_adapter::sanitize_local_store_error(err, "identity pin store")
            })?
            .and_then(|p| (p.last_verified_roster_seq > 0).then_some(p.last_verified_roster_seq));

        let mut aggregated = Vec::new();
        let mut root_id = None;
        let mut roster_stmt = None;
        let mut roster_stmts = Vec::new();
        let mut offset = 0u64;
        let mut collaborator_missing = false;

        for page_idx in 0..MAX_DEVICE_KEY_PAGES {
            verify_continuity()?;
            let page_offset = (page_idx > 0).then_some(offset);
            let page_since = (page_idx == 0).then_some(member_since_seq).flatten();
            let lookup_res = {
                let mut session_snapshot = session_handle.with_lock(|s| s.clone());
                let res = api
                    .get_user_device_public_keys_with_roster_page(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &user_id,
                        Some(core_ws_id),
                        resource_id,
                        Some(caller_device_id),
                        None,
                        page_offset,
                        page_since,
                    )
                    .await;
                session_snapshot.purge();
                res
            };
            verify_continuity()?;
            let page = match lookup_res {
                Ok(p) => p,
                Err(CliError::Server { status: 404, .. }) => {
                    collaborator_missing = true;
                    break;
                }
                Err(err) => return Err(crate::state::map_dpop_missing_to_vault_locked(err)),
            };
            if page.user_id != user_id.as_str() {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "device key directory returned keys for unexpected user `{}` (expected `{user_id}`)",
                    page.user_id
                )));
            }
            if page_idx == 0 {
                root_id = page.root_identity;
                roster_stmt = page.roster_statement;
                roster_stmts = page.roster_statements;
            }
            aggregated.extend(page.devices);
            match crate::workspace_keys::next_pagination_offset(
                page.truncated,
                page.next_offset,
                offset,
                page_idx,
                MAX_DEVICE_KEY_PAGES,
                user_id.as_str(),
            )? {
                Some(next) => offset = next,
                None => break,
            }
        }
        if collaborator_missing {
            continue;
        }
        let views: Vec<DirectoryDeviceView<'_>> =
            aggregated.iter().map(DirectoryDeviceView::from).collect();
        let (verified, _) = verify_recipient_devices_against_roster(
            api.base_url(),
            &user_id,
            &views,
            root_id.as_ref(),
            roster_stmt.as_ref(),
            &roster_stmts,
            member_auth_rpk.as_ref(),
            &mut identity_pins,
            None,
            false,
            now,
        )?;
        if effective_require_pq && verified.iter().any(|d| !d.pubkey.is_hybrid()) {
            return Err(DesktopError::security_verification(
                veil_cli::ERR_PQ_HYBRID_KEM_REQUIRED,
                format!(
                    "workspace requires post-quantum hybrid device keys; collaborator `{user_id}` has an active legacy device"
                ),
            ));
        }
        let mut added = 0usize;
        for dev in verified {
            if seen_devices.insert(dev.device_id.clone()) {
                recipients.push((dev.user_id, dev.device_id, dev.pubkey));
                added += 1;
            }
        }
        if added > 0 {
            surviving_collaborators.insert(user_id.as_str().to_owned());
        }
    }

    if identity_pins.is_dirty() {
        verify_continuity()?;
        let save_res = crate::verification_adapter::save_identity_pins_blocking(
            state.session_store(),
            identity_pins,
        )
        .await;
        verify_continuity()?;
        save_res?;
    }

    if recipients.is_empty() {
        return Err(DesktopError::Config(
            "no active enrolled devices available to wrap key envelopes".to_owned(),
        ));
    }

    Ok((recipients, surviving_collaborators, effective_require_pq))
}

/// Parses an optional cipher suite string (e.g., from IPC), accepting both canonical
/// kebab-case (`"aes-256-gcm"`, `"chacha20-poly1305"`) and serde `PascalCase`
/// (`"Aes256Gcm"`, `"ChaCha20Poly1305"`) variants.
pub fn parse_optional_cipher_suite(raw: Option<&str>) -> Result<Option<CipherSuite>, DesktopError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some("Aes256Gcm") => Ok(Some(CipherSuite::Aes256Gcm)),
        Some("ChaCha20Poly1305") => Ok(Some(CipherSuite::ChaCha20Poly1305)),
        Some(val) => Ok(Some(parse_cipher_suite_str(val)?)),
        None => Ok(None),
    }
}

fn deserialize_optional_cipher_suite<'de, D>(
    deserializer: D,
) -> Result<Option<CipherSuite>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    parse_optional_cipher_suite(raw.as_deref()).map_err(serde::de::Error::custom)
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

// ---------------------------------------------------------------------------
// Typed Tauri v2 IPC Command Handlers (#37 / #38)
// ---------------------------------------------------------------------------

/// Opens an editable document via capability verification, swap-pinned decryption,
/// and authenticated OS anonymous memory pipe (`os_memory_pipe` / `MemoryPipeChannel`)
/// delivery into the embedded editor runtime (`#37`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn editor_io_open_document(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    editor_io: State<'_, Arc<EditorIoService>>,
    request: EditorIoOpenRequest,
) -> Result<EditorIoOpenResponseDto, DesktopError> {
    editor_io
        .open_editable_document(&state, &editor, request)
        .await
}

/// Intercepts the edited document stream strictly in memory, re-encrypts with fresh CSPRNG
/// nonces (and optional/policy-triggered key rotation), and commits atomically to blind
/// storage with optimistic concurrency (`#38`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn editor_io_save_document(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    editor_io: State<'_, Arc<EditorIoService>>,
    request: EditorSaveDocumentRequest,
) -> Result<EditorSaveDocumentResponseDto, DesktopError> {
    editor_io.save_document(&state, &editor, request).await
}

/// Immediately closes and zeroizes the embedded editor buffer, in-memory I/O pipe tokens,
/// staging buffers, and underlying Rust document session (`#38`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn editor_io_close_document(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    editor_io: State<'_, Arc<EditorIoService>>,
    request: EditorIoCloseRequest,
) -> Result<EditorIoCloseResponseDto, DesktopError> {
    editor_io.close_document(&state, &editor, request)
}

// ===========================================================================
// Story #193 — Actionable Conflict Resolution (Save as Copy, Reload Latest,
// Force Overwrite)
// ===========================================================================

/// Maximum sibling conflict-copy suffix index probed when resolving name collisions.
const MAX_CONFLICT_COPY_SUFFIX_ATTEMPTS: u32 = 10_000;

/// Request payload for `save_document_as_copy` (`Deserialize` ONLY — NEVER `Serialize`,
/// `#[serde(deny_unknown_fields)]`, zero `passphrase` field).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveDocumentAsCopyRequest {
    /// Active Rust-side document / editor session identifier with unsaved local edits.
    pub document_session_id: Uuid,
    /// Optional explicit session continuity guard (must match active authenticated `session_id`).
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Optional explicit enrolled device identifier override.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional Markdown Wiki plaintext override (Wiki ONLY — rejected fail-closed for Basic/LOK).
    #[serde(default)]
    pub markdown_content: Option<SecretText>,
    /// Optional explicit AEAD cipher suite override (defaults to existing document cipher suite).
    #[serde(default, deserialize_with = "deserialize_optional_cipher_suite")]
    pub cipher_suite: Option<CipherSuite>,
}

impl fmt::Debug for SaveDocumentAsCopyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveDocumentAsCopyRequest")
            .field("document_session_id", &self.document_session_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("device_id", &self.device_id)
            .field(
                "markdown_content",
                &self.markdown_content.as_ref().map(|_| "[REDACTED]"),
            )
            .field("cipher_suite", &self.cipher_suite)
            .finish()
    }
}

/// Non-secret summary returned by `save_document_as_copy`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveDocumentAsCopyResponseDto {
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Fresh opaque resource identifier assigned to the conflict copy.
    pub resource_id: String,
    /// Unique non-colliding sibling virtual path chosen in the same parent folder.
    pub virtual_path: String,
    /// Leaf filename of the saved conflict copy.
    pub filename: String,
    /// Fresh random opaque blob identifier persisted to blind storage.
    pub opaque_blob_id: String,
    /// Inferred MIME type of the saved conflict copy.
    pub mime_type: String,
    /// Plaintext byte length captured in RAM and encrypted.
    pub plaintext_bytes: u64,
    /// Ciphertext byte length persisted atomically to blind storage.
    pub ciphertext_bytes: u64,
    /// Updated encrypted `WorkspaceManifest` revision after appending the copy.
    pub manifest_revision: u64,
    /// Key-wrapping mode (`"workspace_wrapped"` or `"restricted_device_envelopes"`).
    pub key_wrapping_mode: String,
    /// Workspace key (`WKEK`) version bound to the copy's DEK (team-pool docs only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
    /// Original active document session identifier whose dirty buffer was copied.
    pub original_document_session_id: Uuid,
    /// Always `true` — original document tab's local encrypted draft is preserved intact.
    pub original_draft_preserved: bool,
}

impl fmt::Debug for SaveDocumentAsCopyResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveDocumentAsCopyResponseDto")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("virtual_path", &"[REDACTED]")
            .field("filename", &"[REDACTED]")
            .field("opaque_blob_id", &self.opaque_blob_id)
            .field("mime_type", &self.mime_type)
            .field("plaintext_bytes", &self.plaintext_bytes)
            .field("ciphertext_bytes", &self.ciphertext_bytes)
            .field("manifest_revision", &self.manifest_revision)
            .field("key_wrapping_mode", &self.key_wrapping_mode)
            .field("wk_version", &self.wk_version)
            .field(
                "original_document_session_id",
                &self.original_document_session_id,
            )
            .field("original_draft_preserved", &self.original_draft_preserved)
            .finish()
    }
}

/// Request payload for `reload_document_session` (`Deserialize` ONLY — NEVER `Serialize`,
/// `#[serde(deny_unknown_fields)]`, zero `passphrase` field).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReloadDocumentSessionRequest {
    /// Active Rust-side document / editor session identifier to reload in place.
    pub document_session_id: Uuid,
    /// Optional explicit session continuity guard (must match active authenticated `session_id`).
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Optional explicit enrolled device identifier override.
    #[serde(default)]
    pub device_id: Option<String>,
}

impl fmt::Debug for ReloadDocumentSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadDocumentSessionRequest")
            .field("document_session_id", &self.document_session_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("device_id", &self.device_id)
            .finish()
    }
}

/// Non-secret summary returned by `reload_document_session`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadDocumentSessionResponseDto {
    /// Updated active Rust-side document session summary reflecting the live server version.
    pub document: OpenDocumentSessionDto,
    /// Editor surface reloaded (`"Basic"`, `"RichOffice"`, or `"MarkdownWiki"`).
    pub editor_kind: DraftEditorKind,
    /// Always `false` after a clean reload of the live version.
    pub dirty: bool,
    /// Whether an obsolete local `.vdraft` existed and was securely deleted.
    pub draft_deleted: bool,
    /// Populated when reloaded into Basic or Markdown Wiki (`EditorRuntimeManager`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor_buffer: Option<EditorBufferDto>,
    /// Populated when reloaded into Rich Office (`LokBridgeManager`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lok_session: Option<LokOpenDocumentResponseDto>,
    /// Refreshed server-verified `#44` watermark specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark_spec: Option<WatermarkSpecDto>,
}

impl fmt::Debug for ReloadDocumentSessionResponseDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadDocumentSessionResponseDto")
            .field("document_session_id", &self.document.document_session_id)
            .field("workspace_id", &self.document.workspace_id)
            .field("resource_id", &self.document.resource_id)
            .field("opaque_blob_id", &self.document.opaque_blob_id)
            .field("key_version", &self.document.key_version)
            .field("document_version", &self.document.document_version)
            .field("editor_kind", &self.editor_kind)
            .field("dirty", &self.dirty)
            .field("draft_deleted", &self.draft_deleted)
            .field(
                "editor_buffer",
                &self.editor_buffer.as_ref().map(|_| "[REDACTED]"),
            )
            .field("has_lok_session", &self.lok_session.is_some())
            .field("has_watermark_spec", &self.watermark_spec.is_some())
            .finish()
    }
}

/// Request payload for `force_overwrite_document_session` (`Deserialize` ONLY — NEVER `Serialize`,
/// `#[serde(deny_unknown_fields)]`, zero `passphrase` field).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForceOverwriteDocumentSessionRequest {
    /// Active Rust-side document / editor session identifier.
    pub document_session_id: Uuid,
    /// Explicit destructive confirmation flag; MUST be `true` or fails closed with `InvalidInput`.
    pub confirm_overwrite: bool,
    /// Optional explicit session continuity guard (must match active authenticated `session_id`).
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Optional explicit enrolled device identifier override.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional Markdown Wiki plaintext override (Wiki ONLY — rejected fail-closed for Basic/LOK).
    #[serde(default)]
    pub markdown_content: Option<SecretText>,
    /// Optional explicit AEAD cipher suite override when rotating keys.
    #[serde(default, deserialize_with = "deserialize_optional_cipher_suite")]
    pub cipher_suite: Option<CipherSuite>,
    /// Optional additional authorized recipient user IDs (restricted per-device documents ONLY).
    #[serde(default)]
    pub additional_recipient_users: Vec<String>,
}

impl fmt::Debug for ForceOverwriteDocumentSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForceOverwriteDocumentSessionRequest")
            .field("document_session_id", &self.document_session_id)
            .field("confirm_overwrite", &self.confirm_overwrite)
            .field("expected_session_id", &self.expected_session_id)
            .field("device_id", &self.device_id)
            .field(
                "markdown_content",
                &self.markdown_content.as_ref().map(|_| "[REDACTED]"),
            )
            .field("cipher_suite", &self.cipher_suite)
            .field(
                "additional_recipient_users_count",
                &self.additional_recipient_users.len(),
            )
            .finish()
    }
}

/// Non-secret summary returned by `force_overwrite_document_session`.
///
/// Mirrors [`EditorSaveDocumentResponseDto`] 1:1 plus `draft_deleted` and `overwrite_branch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ForceOverwriteDocumentSessionResponseDto {
    /// Saved Rust-side document session identifier.
    pub document_session_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Previous remote opaque blob identifier superseded by the overwrite.
    pub previous_opaque_blob_id: String,
    /// Committed opaque blob identifier after overwrite (fresh random ID on Branch A).
    pub opaque_blob_id: String,
    /// Storage backend optimistic concurrency version token returned by `put_blob_atomic`.
    pub blob_version: String,
    /// Remote key version observed prior to overwrite.
    pub previous_key_version: u32,
    /// Active key version after overwrite (`previous + 1` on Branch A).
    pub key_version: u32,
    /// Whether full DEK + opaque blob rotation (Branch A) was executed.
    pub rotated: bool,
    /// Always `true` — fresh 96-bit CSPRNG nonces generated for metadata and stream encryption.
    pub nonce_refreshed: bool,
    /// AEAD cipher suite used for the committed ciphertext blob.
    pub cipher_suite: String,
    /// Updated strictly monotonic `DocumentMetadata` revision counter.
    pub document_version: u64,
    /// Plaintext byte length captured and re-encrypted strictly in memory.
    pub plaintext_bytes: u64,
    /// Committed ciphertext byte length persisted atomically to blind storage.
    pub ciphertext_bytes: u64,
    /// Lowercase hex SHA-256 digest of the saved plaintext bytes.
    pub plaintext_sha256: String,
    /// Updated UTC modification timestamp recorded inside encrypted `DocumentMetadata`.
    pub modified_at: DateTime<Utc>,
    /// Number of superseded key envelopes revoked on `veil-server` (non-zero on Branch A).
    pub revoked_previous_envelopes: u64,
    /// Number of newly stored wrapped key envelopes on `veil-server` (non-zero on Branch A).
    pub stored_new_envelopes: u64,
    /// Updated encrypted `WorkspaceManifest` revision, if manifest was updated on Branch A.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_revision: Option<u64>,
    /// Always `false` — overwrite keeps the active editor session open and clean.
    pub closed_after_save: bool,
    /// Total number of `Purgeable` secret targets zeroized during overwrite cleanup.
    pub purged_targets: usize,
    /// Non-secret key-wrapping mode (`"workspace_wrapped"` or `"restricted_device_envelopes"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_wrapping_mode: Option<String>,
    /// Workspace key (`WKEK`) version bound to the saved DEK (team-pool docs only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
    /// Whether an obsolete local `.vdraft` existed and was securely deleted via `spawn_blocking`.
    pub draft_deleted: bool,
    /// Overwrite commit path taken (`"key_rotation"` for Branch A or `"in_place_if_match"` for Branch B).
    pub overwrite_branch: String,
}

// ---------------------------------------------------------------------------
// Continuity Guard & Zero-Await Crypto Helpers (Story #193)
// ---------------------------------------------------------------------------

struct ConflictContinuityGuard {
    active_session_id: Uuid,
    document_session_id: Uuid,
    initial_switch_epoch: u64,
    initial_display_purge_epoch: u64,
    initial_display_guard: Option<(Arc<DisplayProtectionManager>, u64)>,
}

impl ConflictContinuityGuard {
    fn verify_session_and_display(&self, state: &DesktopAppState) -> Result<(), DesktopError> {
        state.ensure_sandbox_allowed()?;
        state.verify_workspace_mutation_continuity(
            self.active_session_id,
            self.initial_switch_epoch,
            self.initial_display_purge_epoch,
            self.initial_display_guard.as_ref(),
        )?;
        state.verify_authenticated_session_continuity(
            self.active_session_id,
            Some(self.document_session_id),
        )
    }

    fn verify_editable_with_step_up(&self, state: &DesktopAppState) -> Result<(), DesktopError> {
        self.verify_session_and_display(state)?;
        state.ensure_fresh_step_up(self.active_session_id)?;
        state.verify_save_session_continuity(
            self.active_session_id,
            self.document_session_id,
            self.initial_switch_epoch,
        )
    }
}

fn snapshot_local_session(
    session_handle: &SharedSecretHandle<LocalSession>,
) -> Result<LocalSession, DesktopError> {
    session_handle.with_lock(|session| {
        if session.is_purged() || session.access_token.is_empty() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked during conflict resolution operation".to_owned(),
            ));
        }
        Ok(session.clone())
    })
}

/// Non-secret server envelope reference for `WORKSPACE_MANIFEST_RESOURCE_ID` (zero unwrapped
/// WKEK material held across `.await` points), verified through the ADR-005 §3.2.3 3-phase gate.
struct FetchedManifestEnvelope {
    manifest_addr: BlobAddress,
    wk_version: u32,
    caller_env: WrappedKeyEnvelopeDto,
    is_wkek_stale: bool,
    strict_pq_posture: bool,
    signed_mode: bool,
    verified_authority: Option<VerifiedWorkspaceAuthorityChain>,
    verified_head_commitment: Option<WkekEpochCommitment>,
    manifest_retrieved: KeyEnvelopeAccessResponseDto,
}

fn is_server_capability_denial_code(code: &str) -> bool {
    matches!(
        code.trim().to_ascii_uppercase().as_str(),
        "VIEW_ONLY_CONSTRAINT"
            | "FORBIDDEN"
            | "ADMIN_REQUIRED"
            | "NO_ROLE_ASSIGNMENT"
            | "NO_ACTIVE_ROLE"
            | "ROLE_INSUFFICIENT"
            | "INSUFFICIENT_ROLE_PRIVILEGE"
            | "EXPLICIT_ABAC_DENY"
            | "ABAC_POLICY_NOT_SATISFIED"
            | "WORKSPACE_MEMBERSHIP_REQUIRED"
            | "ACCESS_DENIED"
            | "CAPABILITY_DENIED"
    )
}

fn map_retrieve_server_error(err: CliError, capability_context: &str) -> DesktopError {
    match err {
        CliError::Server {
            status: 403,
            ref code,
            ref message,
            ..
        } if is_server_capability_denial_code(code) => {
            DesktopError::CapabilityDenied(format!("{capability_context}: {message}"))
        }
        other => map_dpop_missing_to_vault_locked(other),
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn fetch_manifest_envelope_no_unwrap<C>(
    state: &DesktopAppState,
    dpop_api: &veil_cli::VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    storage_ws_id: &veil_storage::WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    op_registry: &PurgeRegistry,
    backend: Option<&dyn StorageBackend>,
    requested_mode: Option<CapabilityAccessMode>,
    epoch_mode: EpochVerificationMode,
    mut check_continuity: C,
) -> Result<Option<FetchedManifestEnvelope>, DesktopError>
where
    C: FnMut() -> Result<(), DesktopError>,
{
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    check_continuity()?;
    let retrieve_res = {
        let mut session_snapshot = snapshot_local_session(session_handle)?;
        let res = ephemeral_retrieve_verified(
            dpop_api,
            state.session_store(),
            &session_snapshot,
            state.pinned_capability_key_fingerprint(),
            core_ws_id,
            &manifest_res_id,
            device_id,
            requested_mode,
            state.now(),
        )
        .await;
        session_snapshot.purge();
        res
    };
    check_continuity()?;

    let resp = match retrieve_res {
        Ok(resp) => resp,
        Err(CliError::Server { status: 404, .. }) => {
            // H-7: Close manifest-404 stripping attack — fail closed whenever local
            // WorkspaceStateStore already pins any signed authority or WKEK commitment.
            check_continuity()?;
            let load_res = crate::verification_adapter::load_workspace_and_identity_pins_blocking(
                state.session_store(),
                core_ws_id,
            )
            .await;
            check_continuity()?;
            let (local_ws, _) = load_res?;
            if local_ws
                .as_ref()
                .is_some_and(|w| w.security_pin.has_any_signed_pin())
            {
                return Err(DesktopError::security_verification(
                    veil_cli::ERR_WKEK_COMMITMENT_INVALID,
                    format!(
                        "server returned HTTP 404 for workspace manifest `{core_ws_id}`, conflicting with locally pinned signed workspace state"
                    ),
                ));
            }
            return Ok(None);
        }
        Err(err) if requested_mode == Some(CapabilityAccessMode::Editable) => {
            return Err(map_retrieve_server_error(
                err,
                "editable workspace capability denied by server",
            ));
        }
        Err(err) => return Err(map_dpop_missing_to_vault_locked(err)),
    };

    if requested_mode == Some(CapabilityAccessMode::Editable)
        && resp.capability_claim.claims.access_mode != CapabilityAccessMode::Editable
    {
        return Err(DesktopError::CapabilityDenied(
            "workspace manifest capability is view-only; editable capability required".to_owned(),
        ));
    }
    let caller_env = find_active_device_envelope(
        &resp.envelopes,
        device_id.as_str(),
        resp.current_key_version,
    )?
    .clone();
    let manifest_blob_id = BlobId::new(&resp.current_blob_id)?;
    let wk_version = resp.current_key_version;
    let is_wkek_stale = resp.is_wkek_stale();

    // Active-write conflict resolution paths fail closed immediately on `is_wkek_stale` with
    // `409 WKEK_EPOCH_STALE` without unwrapping WKEK or mutating any blob.
    if is_wkek_stale && matches!(epoch_mode, EpochVerificationMode::ActiveWrite { .. }) {
        return Ok(Some(FetchedManifestEnvelope {
            manifest_addr: BlobAddress::new(storage_ws_id.clone(), manifest_blob_id),
            wk_version,
            caller_env,
            is_wkek_stale: true,
            strict_pq_posture: false,
            signed_mode: false,
            verified_authority: None,
            verified_head_commitment: None,
            manifest_retrieved: resp,
        }));
    }

    let manifest_retrieved = resp.clone();

    // Run full 3-phase ADR-005 §3.2.3 verification gate (Phase 0 spawn_blocking -> Phase 1 async
    // -> Phase 2 sync unwrap + HKDF + manifest decrypt + Path B key_chain + UNCONDITIONAL purge
    // -> Phase 3 spawn_blocking pin persistence).
    let (strict_pq_posture, signed_mode, verified_authority, verified_head_commitment) =
        crate::verification_adapter::run_verified_epoch_extract(
            state,
            dpop_api,
            session_handle,
            core_ws_id,
            device_id,
            resp,
            keypair_handle,
            op_registry,
            backend,
            epoch_mode,
            true,
            check_continuity,
            |unlocked| {
                let strict_pq = unlocked
                    .head_commitment
                    .as_ref()
                    .is_some_and(|c| c.wrap_posture.is_strict_pq_hybrid());
                let authority =
                    if unlocked.signed_mode && !unlocked.verified_authority_chain.is_empty() {
                        Some(VerifiedWorkspaceAuthorityChain {
                            genesis_wk_version: unlocked
                                .verified_authority_chain
                                .first()
                                .map(|s| s.genesis_wk_version),
                            statements: unlocked.verified_authority_chain.clone(),
                            hashes: unlocked.verified_authority_hashes.clone(),
                        })
                    } else {
                        None
                    };
                Ok((
                    strict_pq,
                    unlocked.signed_mode,
                    authority,
                    unlocked.head_commitment.clone(),
                ))
            },
        )
        .await?;

    Ok(Some(FetchedManifestEnvelope {
        manifest_addr: BlobAddress::new(storage_ws_id.clone(), manifest_blob_id),
        wk_version,
        caller_env,
        is_wkek_stale,
        strict_pq_posture,
        signed_mode,
        verified_authority,
        verified_head_commitment,
        manifest_retrieved,
    }))
}

fn unwrap_wkek_sync(
    manifest_env: &FetchedManifestEnvelope,
    core_ws_id: &WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    op_registry: &PurgeRegistry,
    lock_policy: MemoryLockPolicy,
) -> Result<
    (
        SharedSecretHandle<SecretBuffer>,
        SharedSecretHandle<PayloadKey>,
        CipherSuite,
    ),
    DesktopError,
> {
    let (wkek_buf, manifest_cipher) = keypair_handle.with_lock(|kp| {
        if kp.is_purged() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while unwrapping workspace key".to_owned(),
            ));
        }
        unwrap_workspace_key_from_server(
            &manifest_env.caller_env,
            kp,
            core_ws_id.as_str(),
            device_id.as_str(),
            manifest_env.wk_version,
            lock_policy,
        )
        .map_err(DesktopError::from)
    })?;
    scrub_stack_frame();
    let wkek_key = match wkek_buf
        .try_clone()
        .and_then(PayloadKey::from_secret_buffer)
    {
        Ok(key) => key,
        Err(err) => {
            drop(wkek_buf);
            scrub_stack_frame();
            return Err(err.into());
        }
    };
    let wkek_buf_handle = op_registry.register_secret(wkek_buf);
    let wkek_key_handle = op_registry.register_secret(wkek_key);
    Ok((wkek_buf_handle, wkek_key_handle, manifest_cipher))
}

struct SyncUnwrappedDek {
    dek_buf_handle: SharedSecretHandle<SecretBuffer>,
    dek_key_handle: SharedSecretHandle<PayloadKey>,
    cipher_suite: CipherSuite,
    is_workspace_wrapped: bool,
    doc_wk_version: Option<u32>,
    current_wk_version: Option<u32>,
}

impl SyncUnwrappedDek {
    fn purge_now(&self) {
        self.dek_key_handle.purge_now();
        self.dek_buf_handle.purge_now();
        scrub_stack_frame();
    }
}

/// Purely synchronous dual-mode DEK unwrap (ZERO `.await` points while raw WKEK or DEK is live).
///
/// Precondition: Whenever `manifest_bytes` is `Some(_)`, the caller MUST have already verified
/// `manifest_bytes` via `verify_fetched_blob_commitment_sync` and pass `manifest_fetched_outcome`
/// so `verify_opened_manifest_commitment_sync` runs immediately after `encrypted_manifest.open`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn unwrap_document_dek_sync(
    core_ws_id: &WorkspaceId,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    resource_id: &ResourceId,
    device_id: &DeviceId,
    retrieved: &KeyEnvelopeAccessResponseDto,
    manifest_env: Option<&FetchedManifestEnvelope>,
    manifest_bytes: Option<&[u8]>,
    manifest_fetched_outcome: Option<&VerifiedBlobCommitmentOutcome>,
    local_manifest_pin: Option<&ResourceCommitmentPinV2>,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    op_registry: &PurgeRegistry,
    lock_policy: MemoryLockPolicy,
) -> Result<SyncUnwrappedDek, DesktopError> {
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
        let m_env = manifest_env.ok_or_else(|| {
            DesktopError::Config(
                "workspace manifest envelope is required to unwrap a team-pool document".to_owned(),
            )
        })?;

        // Validate `wk_version` ordering and parse manifest wire format BEFORE unwrapping WKEK.
        let pre_parsed_manifest = match wwd.wk_version.cmp(&m_env.wk_version) {
            core::cmp::Ordering::Greater => {
                return Err(DesktopError::CapabilityDenied(format!(
                    "document wrapped under future wk_version {} exceeding caller's active wk_version {}",
                    wwd.wk_version, m_env.wk_version
                )));
            }
            core::cmp::Ordering::Equal => None,
            core::cmp::Ordering::Less => {
                let raw_manifest = manifest_bytes.ok_or_else(|| {
                    DesktopError::Config(
                        "encrypted workspace manifest blob is required for historical WKEK chain resolution"
                            .to_owned(),
                    )
                })?;
                let fetched_outcome = manifest_fetched_outcome.ok_or_else(|| {
                    DesktopError::security_verification(
                        ERR_MANIFEST_ROLLBACK_DETECTED,
                        "missing pre-decryption manifest commitment verification outcome"
                            .to_owned(),
                    )
                })?;
                Some((
                    EncryptedWorkspaceManifest::from_bytes(raw_manifest)?,
                    fetched_outcome,
                ))
            }
        };

        let (wkek_buf_handle, wkek_key_handle, _manifest_cipher) = unwrap_wkek_sync(
            m_env,
            core_ws_id,
            device_id,
            keypair_handle,
            op_registry,
            lock_policy,
        )?;

        let unwrap_res: Result<(SecretBuffer, CipherSuite), DesktopError> = (|| {
            if let Some((encrypted_manifest, fetched_outcome)) = pre_parsed_manifest {
                let opened_manifest = wkek_key_handle.with_lock(|key| {
                    encrypted_manifest.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)
                })?;
                let manifest_handle = op_registry.register_secret(opened_manifest);
                let resolved_wkek_res = manifest_handle.with_lock(|m| {
                    verify_opened_manifest_commitment_sync(
                        core_ws_id,
                        m.revision,
                        fetched_outcome.expected_server_revision,
                        &fetched_outcome.blob_sha256_hex,
                        fetched_outcome.commitment_authority_seq,
                        Some(m_env.wk_version),
                        local_manifest_pin,
                    )
                    .map_err(DesktopError::from)?;
                    wkek_buf_handle
                        .with_lock(|current_wkek| {
                            resolve_workspace_key_version(
                                current_wkek,
                                m_env.wk_version,
                                wwd.wk_version,
                                core_ws_id.as_str(),
                                &m.key_chain,
                                lock_policy,
                            )
                        })
                        .map_err(DesktopError::from)
                });
                manifest_handle.purge_now();
                let historical_wkek = resolved_wkek_res?;
                let historical_wkek_handle = op_registry.register_secret(historical_wkek);
                let dek_res = historical_wkek_handle.with_lock(|hist_wkek| {
                    unwrap_dek_with_workspace_key_from_server(
                        wwd,
                        hist_wkek,
                        core_ws_id.as_str(),
                        resource_id.as_str(),
                        retrieved.current_key_version,
                        wwd.wk_version,
                        lock_policy,
                    )
                    .map_err(DesktopError::from)
                });
                historical_wkek_handle.purge_now();
                dek_res
            } else {
                wkek_buf_handle.with_lock(|wkek| {
                    unwrap_dek_with_workspace_key_from_server(
                        wwd,
                        wkek,
                        core_ws_id.as_str(),
                        resource_id.as_str(),
                        retrieved.current_key_version,
                        wwd.wk_version,
                        lock_policy,
                    )
                    .map_err(DesktopError::from)
                })
            }
        })();

        wkek_key_handle.purge_now();
        wkek_buf_handle.purge_now();
        scrub_stack_frame();

        let (dek_buf, cipher_suite) = unwrap_res?;
        let dek_key = match dek_buf.try_clone().and_then(PayloadKey::from_secret_buffer) {
            Ok(key) => key,
            Err(err) => {
                drop(dek_buf);
                scrub_stack_frame();
                return Err(err.into());
            }
        };
        let dek_buf_handle = op_registry.register_secret(dek_buf);
        let dek_key_handle = op_registry.register_secret(dek_key);
        Ok(SyncUnwrappedDek {
            dek_buf_handle,
            dek_key_handle,
            cipher_suite,
            is_workspace_wrapped: true,
            doc_wk_version: Some(wwd.wk_version),
            current_wk_version: Some(m_env.wk_version),
        })
    } else {
        let caller_env = find_active_device_envelope(
            &retrieved.envelopes,
            device_id.as_str(),
            retrieved.current_key_version,
        )?;
        let (dek_buf, cipher_suite) = keypair_handle.with_lock(|kp| {
            if kp.is_purged() {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while unwrapping document key".to_owned(),
                ));
            }
            unwrap_file_dek_from_server(
                caller_env,
                kp,
                core_ws_id.as_str(),
                resource_id.as_str(),
                device_id.as_str(),
                retrieved.current_key_version,
                lock_policy,
            )
            .map_err(DesktopError::from)
        })?;
        scrub_stack_frame();
        let dek_key = match dek_buf.try_clone().and_then(PayloadKey::from_secret_buffer) {
            Ok(key) => key,
            Err(err) => {
                drop(dek_buf);
                scrub_stack_frame();
                return Err(err.into());
            }
        };
        let dek_buf_handle = op_registry.register_secret(dek_buf);
        let dek_key_handle = op_registry.register_secret(dek_key);
        Ok(SyncUnwrappedDek {
            dek_buf_handle,
            dek_key_handle,
            cipher_suite,
            is_workspace_wrapped: false,
            doc_wk_version: None,
            current_wk_version: manifest_env
                .map(|m| m.wk_version)
                .or(retrieved.current_wk_version),
        })
    }
}

/// Crash-safe fresh-blob CAS manifest update loop with ZERO `.await` points while raw WKEK or
/// decrypted [`WorkspaceManifest`] is live in RAM.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn update_workspace_manifest_zero_await_cas<F, G>(
    state: &DesktopAppState,
    dpop_api: &VeilApiClient,
    session_handle: &SharedSecretHandle<LocalSession>,
    backend: &dyn StorageBackend,
    op_registry: &PurgeRegistry,
    core_ws_id: &WorkspaceId,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    manifest_env: &mut FetchedManifestEnvelope,
    lock_policy: MemoryLockPolicy,
    now: DateTime<Utc>,
    mut verify_continuity: G,
    mut mutate: F,
) -> Result<u64, DesktopError>
where
    G: FnMut() -> Result<(), DesktopError>,
    F: FnMut(&mut WorkspaceManifest) -> Result<(), DesktopError>,
{
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let storage_ws_id = manifest_env.manifest_addr.workspace_id.clone();

    let mut caller_coords = if manifest_env.signed_mode {
        let (_, coords) = resolve_caller_commitment_signer_coords_desktop(
            state,
            dpop_api,
            session_handle,
            core_ws_id,
            device_id,
            keypair_handle,
            manifest_env.verified_authority.as_ref(),
            false,
            now,
            &mut verify_continuity,
        )
        .await?;
        coords
    } else {
        None
    };

    let mut last_conflict_err: Option<DesktopError> = None;

    for attempt in 0..MAX_MANIFEST_UPDATE_RETRIES {
        if attempt > 0 {
            verify_continuity()?;
            let fresh_res = {
                let mut session_snapshot = snapshot_local_session(session_handle)?;
                let res = ephemeral_retrieve_verified(
                    dpop_api,
                    state.session_store(),
                    &session_snapshot,
                    state.pinned_capability_key_fingerprint(),
                    core_ws_id,
                    &manifest_res_id,
                    device_id,
                    Some(CapabilityAccessMode::Editable),
                    now,
                )
                .await;
                session_snapshot.purge();
                res
            };
            verify_continuity()?;
            let fresh_retrieved = fresh_res.map_err(map_dpop_missing_to_vault_locked)?;

            if fresh_retrieved.current_key_version < manifest_env.wk_version {
                return Err(DesktopError::security_verification(
                    ERR_MANIFEST_ROLLBACK_DETECTED,
                    format!(
                        "workspace manifest key_version regressed from {} to {} during zero-await CAS retry",
                        manifest_env.wk_version, fresh_retrieved.current_key_version
                    ),
                ));
            }
            if fresh_retrieved.current_key_version > manifest_env.wk_version {
                return Err(DesktopError::Server {
                    status: 409,
                    code: ERR_COMMITMENT_CONFLICT.to_owned(),
                    message: format!(
                        "workspace manifest key_version advanced from {} to {} during zero-await CAS retry",
                        manifest_env.wk_version, fresh_retrieved.current_key_version
                    ),
                    retry_after_seconds: None,
                });
            }

            let fresh_blob_id = BlobId::new(&fresh_retrieved.current_blob_id)?;
            manifest_env.manifest_addr = BlobAddress::new(storage_ws_id.clone(), fresh_blob_id);
            manifest_env.manifest_retrieved = fresh_retrieved;

            if manifest_env.signed_mode {
                verify_continuity()?;
                let load_res =
                    load_workspace_and_identity_pins_blocking(state.session_store(), core_ws_id)
                        .await;
                verify_continuity()?;
                let (local_ws, _) = load_res?;

                verify_continuity()?;
                let auth_res = {
                    let mut session_snapshot = snapshot_local_session(session_handle)?;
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
                verify_continuity()?;
                let refreshed_authority = match auth_res {
                    Ok(chain) => chain,
                    Err(VerificationGateError::Cli(cli_err)) => {
                        return Err(map_dpop_missing_to_vault_locked(cli_err));
                    }
                    Err(other) => return Err(DesktopError::from(other)),
                };
                manifest_env.verified_authority = if refreshed_authority.statements.is_empty() {
                    None
                } else {
                    Some(refreshed_authority)
                };
                let (_, refreshed_coords) = resolve_caller_commitment_signer_coords_desktop(
                    state,
                    dpop_api,
                    session_handle,
                    core_ws_id,
                    device_id,
                    keypair_handle,
                    manifest_env.verified_authority.as_ref(),
                    false,
                    now,
                    &mut verify_continuity,
                )
                .await?;
                caller_coords = refreshed_coords;
            }
        }

        let old_manifest_addr = manifest_env.manifest_addr.clone();
        verify_continuity()?;
        let blob_obj = backend.get_blob(&old_manifest_addr).await?;
        verify_continuity()?;
        let (manifest_bytes, manifest_meta) =
            blob_obj.into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES).await?;
        verify_continuity()?;

        let (local_ws, prefetched_inputs) = prefetch_blob_verification_inputs_desktop(
            state,
            dpop_api,
            session_handle,
            core_ws_id,
            &manifest_env.manifest_retrieved,
            manifest_env.verified_authority.as_ref(),
            &mut verify_continuity,
        )
        .await?;
        let local_manifest_pin = local_ws.as_ref().and_then(|w| {
            w.security_pin
                .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
        });
        let local_highest_wk_version = local_ws
            .as_ref()
            .and_then(|w| w.security_pin.highest_wk_version);

        // Synchronous zero-await crypto critical section:
        // verify fetched commitment -> parse manifest wire format -> unwrap WKEK -> open manifest
        // -> verify opened manifest revision -> mutate -> bump revision -> seal -> purge WKEK & manifest.
        let (
            new_rev,
            updated_wire,
            opened_pin,
            new_blob_name,
            new_sha256,
            commit_req,
            signed_commitment,
        ) = {
            let fetched_outcome = verify_fetched_blob_commitment_sync(
                core_ws_id,
                &manifest_res_id,
                &manifest_bytes,
                &manifest_env.manifest_retrieved.current_blob_id,
                manifest_meta.id.as_str(),
                &manifest_env.manifest_retrieved,
                local_manifest_pin,
                local_highest_wk_version,
                prefetched_inputs.authority_chain.as_ref(),
                prefetched_inputs.signer_roster_statements.as_deref(),
                manifest_env.verified_head_commitment.as_ref(),
                false,
                state.require_blob_commitments(),
            )
            .map_err(DesktopError::from)?;

            let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
            let (wkek_buf_handle, wkek_key_handle, manifest_cipher) = unwrap_wkek_sync(
                manifest_env,
                core_ws_id,
                device_id,
                keypair_handle,
                op_registry,
                lock_policy,
            )?;
            let manifest_res = wkek_key_handle
                .with_lock(|key| encrypted.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT));
            let manifest = match manifest_res {
                Ok(m) => m,
                Err(err) => {
                    wkek_key_handle.purge_now();
                    wkek_buf_handle.purge_now();
                    scrub_stack_frame();
                    return Err(err.into());
                }
            };
            let manifest_handle = op_registry.register_secret(manifest);
            let seal_res = manifest_handle.with_lock(|m| {
                let opened_pin = verify_opened_manifest_commitment_sync(
                    core_ws_id,
                    m.revision,
                    fetched_outcome.expected_server_revision,
                    &fetched_outcome.blob_sha256_hex,
                    fetched_outcome.commitment_authority_seq,
                    Some(manifest_env.wk_version),
                    local_manifest_pin,
                )
                .map_err(DesktopError::from)?;
                mutate(m)?;
                let effective_ts = now.max(m.created_at);
                m.bump_revision(effective_ts)?;
                let rev = m.revision;
                let wire = wkek_key_handle.with_lock(|key| {
                    let enc = EncryptedWorkspaceManifest::seal(
                        crypto_ws_id,
                        m,
                        manifest_cipher,
                        key,
                        WORKSPACE_MANIFEST_AAD_CONTEXT,
                    )?;
                    enc.to_bytes()
                })?;
                Ok::<(u64, Vec<u8>, ResourceCommitmentPinV2), DesktopError>((rev, wire, opened_pin))
            });
            manifest_handle.purge_now();
            wkek_key_handle.purge_now();
            wkek_buf_handle.purge_now();
            scrub_stack_frame();
            let (new_rev, updated_wire, opened_pin) = seal_res?;

            let new_blob_name = OpaqueBlobName::random();
            let new_sha256 = sha256_bytes(&updated_wire);
            let signer_user_id = session_handle.with_lock(|s| {
                if s.is_purged() || s.user_id.is_empty() {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked while signing manifest commitment".to_owned(),
                    ));
                }
                Ok(s.user_id.clone())
            })?;
            let (commit_req, signed_commitment) = build_manifest_commit_request_sync(
                &manifest_env.manifest_retrieved,
                manifest_env.signed_mode,
                core_ws_id,
                &manifest_res_id,
                manifest_env.wk_version,
                new_rev,
                new_blob_name.as_str(),
                new_sha256,
                &signer_user_id,
                device_id,
                keypair_handle,
                caller_coords,
            )?;
            (
                new_rev,
                updated_wire,
                opened_pin,
                new_blob_name,
                new_sha256,
                commit_req,
                signed_commitment,
            )
        };

        // Persist opened manifest pin BEFORE staging/committing (ZERO WKEK/manifest in RAM).
        verify_continuity()?;
        let persist_opened_res = persist_resource_commitment_pin_blocking(
            state.session_store(),
            core_ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            opened_pin,
            Some(old_manifest_addr.blob_id.as_str().to_owned()),
            now,
        )
        .await;
        verify_continuity()?;
        persist_opened_res?;

        let new_blob_id = BlobId::new(new_blob_name.as_str())?;
        let new_manifest_addr = BlobAddress::new(storage_ws_id.clone(), new_blob_id);

        verify_continuity()?;
        let staged_meta = match backend
            .put_blob_atomic(
                &new_manifest_addr,
                BlobStream::from_bytes(updated_wire),
                WriteCondition::IfNotExists,
            )
            .await
        {
            Ok(meta) => meta,
            Err(err) if err.is_conflict() && attempt + 1 < MAX_MANIFEST_UPDATE_RETRIES => {
                last_conflict_err = Some(DesktopError::Storage(err));
                continue;
            }
            Err(err) => return Err(DesktopError::Storage(err)),
        };

        if let Err(err) = verify_continuity() {
            rollback_uncommitted_blob(backend, &new_manifest_addr, &staged_meta.version, None)
                .await;
            return Err(err);
        }

        let commit_outcome = {
            let mut session_snapshot = match snapshot_local_session(session_handle) {
                Ok(snap) => snap,
                Err(err) => {
                    rollback_uncommitted_blob(
                        backend,
                        &new_manifest_addr,
                        &staged_meta.version,
                        None,
                    )
                    .await;
                    return Err(err);
                }
            };
            let res = dpop_api
                .commit_resource_blob(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    core_ws_id,
                    &manifest_res_id,
                    &commit_req,
                )
                .await;
            session_snapshot.purge();
            res
        };

        match commit_outcome {
            Ok(committed) => {
                let committed_pin = verify_commit_resource_blob_response(
                    core_ws_id,
                    &manifest_res_id,
                    &committed,
                    new_blob_name.as_str(),
                    manifest_env.wk_version,
                    new_rev,
                    &new_sha256,
                    signed_commitment.as_ref(),
                )
                .map_err(DesktopError::from)?;
                manifest_env.manifest_addr = new_manifest_addr;
                apply_committed_manifest_to_retrieved(
                    &mut manifest_env.manifest_retrieved,
                    &committed,
                );
                let persist_res = persist_resource_commitment_pin_blocking(
                    state.session_store(),
                    core_ws_id,
                    WORKSPACE_MANIFEST_RESOURCE_ID,
                    committed_pin,
                    Some(new_blob_name.as_str().to_owned()),
                    now,
                )
                .await;
                if let Err(del_err) = backend
                    .delete_blob(&old_manifest_addr, Some(&manifest_meta.version))
                    .await
                {
                    tracing::warn!(
                        workspace_id = %core_ws_id,
                        old_manifest_blob_id = %old_manifest_addr.blob_id,
                        error = %del_err,
                        "superseded old manifest blob deletion failed after zero-await CAS commit"
                    );
                }
                persist_res?;
                verify_continuity()?;
                return Ok(new_rev);
            }
            Err(cli_err) => {
                if cli_err.is_definitive_server_rejection() {
                    let _ = backend
                        .delete_blob(&new_manifest_addr, Some(&staged_meta.version))
                        .await;
                } else {
                    tracing::warn!(
                        workspace_id = %core_ws_id,
                        staged_manifest_blob_id = %new_manifest_addr.blob_id,
                        "preserving staged manifest blob after ambiguous zero-await CAS outcome"
                    );
                }
                if cli_err.server_code() == Some(ERR_COMMITMENT_CONFLICT)
                    && attempt + 1 < MAX_MANIFEST_UPDATE_RETRIES
                {
                    last_conflict_err = Some(map_dpop_missing_to_vault_locked(cli_err));
                    continue;
                }
                return Err(map_dpop_missing_to_vault_locked(cli_err));
            }
        }
    }

    Err(last_conflict_err.unwrap_or_else(|| {
        DesktopError::Conflict(
            "exceeded optimistic-concurrency retries while updating workspace manifest".to_owned(),
        )
    }))
}

// ---------------------------------------------------------------------------
// Sibling Conflict-Copy Path Synthesis (Story #193)
// ---------------------------------------------------------------------------

fn split_virtual_path_parent_and_leaf(
    virtual_path: &str,
) -> Result<(String, String), DesktopError> {
    let trimmed = virtual_path.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(DesktopError::InvalidInput(
            "cannot derive conflict copy path from empty virtual path".to_owned(),
        ));
    }
    match trimmed.rsplit_once('/') {
        Some((parent_raw, leaf_raw)) => {
            let folder = normalize_target_folder_path(&format!("/{parent_raw}"))?;
            Ok((folder, leaf_raw.to_owned()))
        }
        None => Ok(("/".to_owned(), trimmed.to_owned())),
    }
}

fn split_filename_stem_and_ext(filename: &str) -> (&str, &str) {
    match filename.rfind('.') {
        Some(dot_idx) if dot_idx > 0 && dot_idx + 1 < filename.len() => {
            (&filename[..dot_idx], &filename[dot_idx..])
        }
        _ => (filename, ""),
    }
}

fn truncate_utf8_prefix(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = 0usize;
    for (idx, ch) in input.char_indices() {
        let next_end = idx.saturating_add(ch.len_utf8());
        if next_end > max_bytes {
            break;
        }
        end = next_end;
    }
    &input[..end]
}

/// Builds a deterministic, UTF-8-safe, `<= max_leaf_bytes` (capped at
/// `MAX_DOCUMENT_SEGMENT_BYTES (200)`) conflict copy filename
/// `<stem> (Conflict Copy YYYY-MM-DD HH-MM)[-<N>].<ext>` and validates it against
/// Veil's filename/Bidi/Windows-reserved/manifest-reserved rules.
pub(crate) fn build_conflict_copy_filename_bounded(
    original_filename: &str,
    now: DateTime<Utc>,
    suffix_index: u32,
    max_leaf_bytes: usize,
) -> Result<String, DesktopError> {
    let effective_max_bytes = MAX_DOCUMENT_SEGMENT_BYTES.min(max_leaf_bytes);
    let ts = now.format("%Y-%m-%d %H-%M");
    let suffix = if suffix_index <= 1 {
        format!(" (Conflict Copy {ts})")
    } else {
        format!(" (Conflict Copy {ts}-{suffix_index})")
    };

    let (raw_stem, raw_ext) = split_filename_stem_and_ext(original_filename.trim());
    let ext = if raw_ext.len().saturating_add(suffix.len()) < effective_max_bytes {
        raw_ext
    } else {
        ""
    };
    let max_stem_bytes = effective_max_bytes
        .checked_sub(suffix.len().saturating_add(ext.len()))
        .filter(|&n| n > 0)
        .ok_or_else(|| {
            DesktopError::InvalidInput(
                "conflict copy path exceeds maximum allowed virtual path or segment length"
                    .to_owned(),
            )
        })?;

    let truncated_stem = truncate_utf8_prefix(raw_stem, max_stem_bytes)
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace());

    if !truncated_stem.is_empty() {
        let candidate = format!("{truncated_stem}{suffix}{ext}");
        if candidate.len() <= effective_max_bytes
            && let Ok(valid) = validate_document_filename(&candidate)
        {
            return Ok(valid);
        }
    }

    let fallback_stem = truncate_utf8_prefix("Document", max_stem_bytes);
    let fallback_candidate = format!("{fallback_stem}{suffix}{ext}");
    if fallback_candidate.len() <= effective_max_bytes
        && let Ok(valid) = validate_document_filename(&fallback_candidate)
    {
        return Ok(valid);
    }

    if !ext.is_empty() {
        let max_stem_no_ext = effective_max_bytes
            .checked_sub(suffix.len())
            .filter(|&n| n > 0)
            .ok_or_else(|| {
                DesktopError::InvalidInput(
                    "conflict copy path exceeds maximum allowed virtual path or segment length"
                        .to_owned(),
                )
            })?;
        let fallback_stem_no_ext = truncate_utf8_prefix("Document", max_stem_no_ext);
        let fallback_no_ext = format!("{fallback_stem_no_ext}{suffix}");
        if fallback_no_ext.len() > effective_max_bytes {
            return Err(DesktopError::InvalidInput(
                "conflict copy path exceeds maximum allowed virtual path or segment length"
                    .to_owned(),
            ));
        }
        return validate_document_filename(&fallback_no_ext);
    }

    if fallback_candidate.len() > effective_max_bytes {
        return Err(DesktopError::InvalidInput(
            "conflict copy path exceeds maximum allowed virtual path or segment length".to_owned(),
        ));
    }
    validate_document_filename(&fallback_candidate)
}

/// Builds a deterministic, UTF-8-safe, `<= MAX_DOCUMENT_SEGMENT_BYTES (200)` conflict copy
/// filename `<stem> (Conflict Copy YYYY-MM-DD HH-MM)[-<N>].<ext>` and validates it against
/// Veil's filename/Bidi/Windows-reserved/manifest-reserved rules.
#[cfg(test)]
pub(crate) fn build_conflict_copy_filename(
    original_filename: &str,
    now: DateTime<Utc>,
    suffix_index: u32,
) -> Result<String, DesktopError> {
    build_conflict_copy_filename_bounded(
        original_filename,
        now,
        suffix_index,
        MAX_DOCUMENT_SEGMENT_BYTES,
    )
}

/// Selects a unique non-colliding sibling virtual path in the same parent folder as
/// `original_virtual_path`, enforcing full normalization, depth limits, `MAX_VIRTUAL_PATH_BYTES`,
/// Unicode Bidi / Windows reserved-name rules, and case-insensitive + file-prefix collision checks.
pub(crate) fn select_non_colliding_conflict_copy_path(
    manifest: &WorkspaceManifest,
    original_virtual_path: &str,
    now: DateTime<Utc>,
) -> Result<(String, String), DesktopError> {
    let (parent_folder, leaf_filename) = split_virtual_path_parent_and_leaf(original_virtual_path)?;
    let normalized_parent = normalize_target_folder_path(&parent_folder)?;
    let parent_prefix_len = if normalized_parent == "/" {
        1
    } else {
        normalized_parent.len().saturating_add(1)
    };
    let max_leaf_bytes = MAX_DOCUMENT_SEGMENT_BYTES
        .min(veil_crypto::MAX_VIRTUAL_PATH_BYTES.saturating_sub(parent_prefix_len));
    // Pre-verify that even the worst-case CAS retry suffix fits within `MAX_VIRTUAL_PATH_BYTES`
    // so manifest CAS retries after server registration can never overflow and orphan a resource.
    let _ = build_conflict_copy_filename_bounded(
        &leaf_filename,
        now,
        MAX_CONFLICT_COPY_SUFFIX_ATTEMPTS,
        max_leaf_bytes,
    )?;

    for suffix_index in 1..=MAX_CONFLICT_COPY_SUFFIX_ATTEMPTS {
        let candidate_filename = build_conflict_copy_filename_bounded(
            &leaf_filename,
            now,
            suffix_index,
            max_leaf_bytes,
        )?;
        let (_folder, validated_filename, candidate_path) =
            join_folder_and_filename(&normalized_parent, &candidate_filename)?;
        if candidate_path.len() > veil_crypto::MAX_VIRTUAL_PATH_BYTES {
            return Err(DesktopError::InvalidInput(format!(
                "conflict copy virtual path exceeds maximum allowed length of {} bytes",
                veil_crypto::MAX_VIRTUAL_PATH_BYTES
            )));
        }
        if !manifest_has_case_insensitive_path(manifest, &candidate_path)
            && !manifest_has_file_prefix_collision(manifest, &candidate_path)
        {
            return Ok((candidate_path, validated_filename));
        }
    }
    Err(DesktopError::Conflict(
        "could not allocate a unique sibling conflict copy filename".to_owned(),
    ))
}

// ---------------------------------------------------------------------------
// Active Editor Capture Helper (Shared by Save-as-Copy & Force-Overwrite)
// ---------------------------------------------------------------------------

enum CapturedEditorSource {
    BasicOrWiki {
        plaintext_handle: SharedSecretHandle<SecretBuffer>,
        saved_revision: u64,
    },
    Lok {
        plaintext_handle: SharedSecretHandle<SecretBuffer>,
        edit_revision: u64,
        session_epoch: u64,
        owner_session_id: Uuid,
    },
}

impl CapturedEditorSource {
    fn plaintext_handle(&self) -> &SharedSecretHandle<SecretBuffer> {
        match self {
            Self::BasicOrWiki {
                plaintext_handle, ..
            }
            | Self::Lok {
                plaintext_handle, ..
            } => plaintext_handle,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn capture_active_editor_plaintext(
    state: &DesktopAppState,
    editor: &Arc<EditorRuntimeManager>,
    lok_bridge: &Arc<LokBridgeManager>,
    document_session_id: Uuid,
    active_session_id: Uuid,
    markdown_content: Option<SecretText>,
    op_registry: &PurgeRegistry,
) -> Result<CapturedEditorSource, DesktopError> {
    let is_lok = lok_bridge.is_document_active(document_session_id);
    let is_editor = editor.is_session_open(document_session_id);

    if is_lok && is_editor {
        if let Some(md) = markdown_content {
            let h = op_registry.register_secret(md);
            h.purge_now();
        }
        return Err(DesktopError::InvalidInput(
            "document session is simultaneously active in multiple editors".to_owned(),
        ));
    }

    if is_lok {
        if let Some(md) = markdown_content {
            let h = op_registry.register_secret(md);
            h.purge_now();
            return Err(DesktopError::InvalidInput(
                "markdown_content is only permitted for active editable Markdown Wiki sessions"
                    .to_owned(),
            ));
        }
        let lok_snap = lok_bridge
            .export_live_secret_buffer(
                state,
                document_session_id,
                Some(active_session_id),
                op_registry,
            )
            .await?;
        Ok(CapturedEditorSource::Lok {
            plaintext_handle: lok_snap.plaintext_handle,
            edit_revision: lok_snap.edit_revision,
            session_epoch: lok_snap.session_epoch,
            owner_session_id: lok_snap.owner_session_id,
        })
    } else if is_editor {
        let ed_snap = validate_and_capture_wiki_markdown_content(
            state,
            editor.as_ref(),
            document_session_id,
            Some(active_session_id),
            markdown_content,
            op_registry,
        )?;
        Ok(CapturedEditorSource::BasicOrWiki {
            plaintext_handle: ed_snap.plaintext_handle,
            saved_revision: ed_snap.revision,
        })
    } else {
        if let Some(md) = markdown_content {
            let h = op_registry.register_secret(md);
            h.purge_now();
        }
        Err(DesktopError::DocumentSessionNotFound(document_session_id))
    }
}

// ---------------------------------------------------------------------------
// Command 1: save_document_as_copy_inner
// ---------------------------------------------------------------------------

/// Deterministic Rust-only implementation of `save_document_as_copy` (Story #193).
///
/// Captures the active editor's dirty plaintext in RAM (`SecretBuffer`: zero plaintext crossing
/// IPC for Basic/LOK; validated UTF-8 for Wiki), synthesizes a unique non-colliding sibling
/// virtual path in the same parent folder, seals under a fresh 256-bit DEK + `resource_id` +
/// `OpaqueBlobName::random()` (`WriteCondition::IfNotExists`), preserves restricted wrapping
/// mode (never silently broadening a restricted doc to team-pool WKEK), fails closed on
/// `409 WKEK_EPOCH_STALE`, rolls back uncommitted staged blobs strictly on definitive 4xx
/// server rejection (excluding 408), appends to `WorkspaceManifest` via zero-await CAS retry,
/// and preserves the original document tab's local encrypted draft intact.
///
/// # Auth Policy
/// Enforces unlocked RAM vault (`None` passphrase), fresh TOTP step-up (`ensure_fresh_step_up`,
/// matching `document_create.rs` and `veil-server`'s `require_totp_step_up` on resource creation),
/// live `Editable` capability, `DPoP`, display protection, and `expected_session_id` continuity
/// before and after every `.await`.
pub async fn save_document_as_copy_inner(
    state: &DesktopAppState,
    editor: &Arc<EditorRuntimeManager>,
    lok_bridge: &Arc<LokBridgeManager>,
    request: SaveDocumentAsCopyRequest,
) -> Result<SaveDocumentAsCopyResponseDto, DesktopError> {
    Box::pin(save_document_as_copy_boxed(
        state, editor, lok_bridge, request,
    ))
    .await
}

#[allow(clippy::too_many_lines)]
async fn save_document_as_copy_boxed(
    state: &DesktopAppState,
    editor: &Arc<EditorRuntimeManager>,
    lok_bridge: &Arc<LokBridgeManager>,
    request: SaveDocumentAsCopyRequest,
) -> Result<SaveDocumentAsCopyResponseDto, DesktopError> {
    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());
    // Register any incoming `markdown_content` immediately so early failures scrub it.
    let markdown_content = request.markdown_content;

    state.ensure_sandbox_allowed()?;
    state.ensure_display_capture_protection_for_document_access()?;

    let doc_id = request.document_session_id;
    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;
    let continuity = ConflictContinuityGuard {
        active_session_id,
        document_session_id: doc_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    };

    // Enforce display protection, session continuity, fresh TOTP step-up, and active Editable doc.
    continuity.verify_editable_with_step_up(state)?;

    let save_ctx =
        state.prepare_editable_document_for_save(doc_id, Some(active_session_id), &op_registry)?;
    state.watermark_state().ensure_document_watermark_verified(
        state,
        doc_id,
        Some(active_session_id),
        false,
    )?;

    // Reject view-only formats fail-closed.
    let _format = EditableDocumentFormat::detect(
        &save_ctx.summary.original_filename,
        &save_ctx.summary.mime_hint,
    )?;

    // Acquire unlocked RAM-only device keypair (zero inline passphrases).
    let (device_id, resolved_keypair) = state.resolve_and_unlock_device_keypair(
        &session_handle,
        active_session_id,
        request.device_id.as_deref(),
        None,
        &op_registry,
    )?;
    continuity.verify_editable_with_step_up(state)?;
    if resolved_keypair.handle().is_purged() {
        return Err(DesktopError::SessionLocked(
            "desktop session locked while preparing conflict copy".to_owned(),
        ));
    }

    let (caller_user_id, _, _) = state.authenticated_session_device_snapshot(active_session_id)?;
    let dpop_api = state.api_client_for_keypair(&device_id, resolved_keypair.handle());
    let lock_policy = state.keystore_memory_lock_policy();

    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&save_ctx.summary.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let original_blob_name = OpaqueBlobName::parse(&save_ctx.summary.opaque_blob_id)?;
    let original_resource_id = save_ctx.summary.resource_id.clone();
    let original_virtual_path = save_ctx.summary.virtual_path.clone();
    let preserve_restricted = !save_ctx.is_workspace_wrapped;

    let target_cipher = match request.cipher_suite {
        Some(suite) => suite,
        None => {
            parse_cipher_suite_str(&save_ctx.summary.cipher_suite).unwrap_or(CipherSuite::Aes256Gcm)
        }
    };

    // Capture dirty editor plaintext strictly in RAM (`SecretBuffer`).
    let captured = capture_active_editor_plaintext(
        state,
        editor,
        lok_bridge,
        doc_id,
        active_session_id,
        markdown_content,
        &op_registry,
    )
    .await?;
    continuity.verify_editable_with_step_up(state)?;

    let plaintext_len = captured.plaintext_handle().with_lock(|buf| {
        let slice = buf.try_as_slice().map_err(DesktopError::from)?;
        if slice.len() > MAX_UPLOAD_PLAINTEXT_BYTES {
            return Err(DesktopError::InvalidInput(format!(
                "document content exceeds maximum size of {MAX_UPLOAD_PLAINTEXT_BYTES} bytes"
            )));
        }
        Ok::<usize, DesktopError>(slice.len())
    })?;
    let plaintext_bytes = u64::try_from(plaintext_len).unwrap_or(u64::MAX);

    // .await #1: Resolve blind-storage backend so the §3.2.3 ActiveWrite gate verifies the
    // encrypted workspace manifest BEFORE any key unwrap or upload.
    continuity.verify_editable_with_step_up(state)?;
    let backend = state.resolve_mounted_storage_backend(&core_ws_id).await?;
    continuity.verify_editable_with_step_up(state)?;

    // .await #2: Retrieve & verify workspace manifest epoch (ActiveWrite) WITHOUT holding WKEK
    // across any `.await`.
    continuity.verify_editable_with_step_up(state)?;
    let manifest_env = fetch_manifest_envelope_no_unwrap(
        state,
        &dpop_api,
        &session_handle,
        &core_ws_id,
        &storage_ws_id,
        &device_id,
        resolved_keypair.handle(),
        &op_registry,
        Some(backend.as_ref()),
        Some(CapabilityAccessMode::Editable),
        EpochVerificationMode::ActiveWrite { require_pq: false },
        || continuity.verify_editable_with_step_up(state),
    )
    .await?;
    continuity.verify_editable_with_step_up(state)?;

    let Some(mut manifest_env) = manifest_env else {
        return Err(DesktopError::Config(
            "workspace manifest not initialized on server".to_owned(),
        ));
    };

    // Fail closed immediately on stale WKEK epoch BEFORE staging any blob (including restricted
    // copies, because `save_document_as_copy` always mutates and re-seals `WorkspaceManifest`
    // under the workspace WKEK — `M-5`).
    if manifest_env.is_wkek_stale {
        return Err(DesktopError::Server {
            status: 409,
            code: "WKEK_EPOCH_STALE".to_owned(),
            message:
                "workspace encryption keys are stale and must be refreshed before saving a copy"
                    .to_owned(),
            retry_after_seconds: None,
        });
    }

    // .await #3 (restricted only): Collect caller's own signed-roster-verified active devices
    // BEFORE unwrapping WKEK/DEK, enforcing `StrictPqHybrid` posture when declared.
    let (restricted_recipients, restricted_shares, restricted_require_pq) = if preserve_restricted {
        continuity.verify_editable_with_step_up(state)?;
        let empty_tracked = BTreeSet::new();
        let (own_verified, _surviving, effective_require_pq) =
            collect_target_device_pubkeys_with_guard(
                state,
                &dpop_api,
                &session_handle,
                &core_ws_id,
                None,
                &device_id,
                &[],
                &empty_tracked,
                manifest_env.verified_authority.as_ref(),
                manifest_env.strict_pq_posture,
                || continuity.verify_editable_with_step_up(state),
            )
            .await?;
        continuity.verify_editable_with_step_up(state)?;
        if own_verified.is_empty() {
            return Err(DesktopError::Config(
                "no active enrolled caller devices available to wrap restricted conflict copy"
                    .to_owned(),
            ));
        }
        let mut shares = BTreeSet::new();
        shares.insert(caller_user_id.clone());
        (own_verified, shares, effective_require_pq)
    } else {
        (Vec::new(), BTreeSet::new(), manifest_env.strict_pq_posture)
    };

    // .await #4: Download current encrypted workspace manifest bytes bounded by `MAX_MANIFEST_BLOB_BYTES`.
    continuity.verify_editable_with_step_up(state)?;
    let manifest_blob = backend.get_blob(&manifest_env.manifest_addr).await?;
    continuity.verify_editable_with_step_up(state)?;
    let (manifest_bytes, manifest_meta) = manifest_blob
        .into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES)
        .await?;
    continuity.verify_editable_with_step_up(state)?;

    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let (local_ws_for_copy, prefetched_manifest_inputs) =
        prefetch_blob_verification_inputs_desktop(
            state,
            &dpop_api,
            &session_handle,
            &core_ws_id,
            &manifest_env.manifest_retrieved,
            manifest_env.verified_authority.as_ref(),
            || continuity.verify_editable_with_step_up(state),
        )
        .await?;
    let local_manifest_pin = local_ws_for_copy.as_ref().and_then(|w| {
        w.security_pin
            .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
    });
    let local_highest_wk_version = local_ws_for_copy
        .as_ref()
        .and_then(|w| w.security_pin.highest_wk_version);

    let now = state.now();
    let new_resource_id = ResourceId::new(format!("res_{}", Uuid::new_v4()))?;
    let new_blob_name = OpaqueBlobName::random();
    let new_blob_id = BlobId::new(new_blob_name.as_str())?;
    let new_blob_addr = BlobAddress::new(storage_ws_id.clone(), new_blob_id);

    // Synchronous Crypto Block #1 (ZERO `.await` while WKEK or DEK is live in RAM):
    // 1. Verify fetched manifest commitment -> parse manifest -> unwrap WKEK -> open manifest
    //    -> verify opened manifest revision -> heal original path & pick unique sibling conflict path.
    // 2. Generate fresh 256-bit DEK -> seal ciphertext -> wrap DEK under WKEK or caller devices.
    // 3. Immediately purge ALL key, manifest, metadata, and plaintext handles + scrub stack.
    let (
        opened_manifest_pin,
        base_virtual_path_for_cas,
        initial_virtual_path,
        initial_filename,
        mime_type,
        ciphertext,
        ciphertext_bytes,
        new_blob_sha256,
        wrapped_envelopes,
        workspace_wrapped_dek,
        key_wrapping_mode,
        wrapped_wk_version,
    ) = {
        let fetched_manifest_outcome = verify_fetched_blob_commitment_sync(
            &core_ws_id,
            &manifest_res_id,
            &manifest_bytes,
            &manifest_env.manifest_retrieved.current_blob_id,
            manifest_meta.id.as_str(),
            &manifest_env.manifest_retrieved,
            local_manifest_pin,
            local_highest_wk_version,
            prefetched_manifest_inputs.authority_chain.as_ref(),
            prefetched_manifest_inputs
                .signer_roster_statements
                .as_deref(),
            manifest_env.verified_head_commitment.as_ref(),
            false,
            state.require_blob_commitments(),
        )
        .map_err(DesktopError::from)?;

        let encrypted_manifest = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
        let (wkek_buf_handle, wkek_key_handle, manifest_cipher) = unwrap_wkek_sync(
            &manifest_env,
            &core_ws_id,
            &device_id,
            resolved_keypair.handle(),
            &op_registry,
            lock_policy,
        )?;
        let manifest_open_res = wkek_key_handle.with_lock(|key| {
            encrypted_manifest.open(&crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)
        });
        wkek_key_handle.purge_now();
        let manifest = match manifest_open_res {
            Ok(m) => m,
            Err(err) => {
                wkek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(err.into());
            }
        };
        let manifest_handle = op_registry.register_secret(manifest);

        let path_selection_res = manifest_handle.with_lock(|m| {
            let opened_pin = verify_opened_manifest_commitment_sync(
                &core_ws_id,
                m.revision,
                fetched_manifest_outcome.expected_server_revision,
                &fetched_manifest_outcome.blob_sha256_hex,
                fetched_manifest_outcome.commitment_authority_seq,
                Some(manifest_env.wk_version),
                local_manifest_pin,
            )
            .map_err(DesktopError::from)?;
            // Heal moved/renamed original path from live manifest when still present; fall back
            // to the open session's path if the original was deleted concurrently so the user
            // can still rescue their unsaved edits into a sibling copy.
            let healed_base = resolve_live_manifest_path_in_manifest(
                m,
                &original_blob_name,
                &original_resource_id,
                Some(original_virtual_path.as_str()),
            )
            .unwrap_or_else(|_| original_virtual_path.clone());
            let (chosen_path, chosen_file) =
                select_non_colliding_conflict_copy_path(m, &healed_base, now)?;
            Ok::<(ResourceCommitmentPinV2, String, String, String), DesktopError>((
                opened_pin,
                healed_base,
                chosen_path,
                chosen_file,
            ))
        });
        manifest_handle.purge_now();
        let (opened_manifest_pin, healed_base_path, chosen_virtual_path, chosen_filename) =
            match path_selection_res {
                Ok(v) => v,
                Err(err) => {
                    wkek_buf_handle.purge_now();
                    scrub_stack_frame();
                    return Err(err);
                }
            };

        let mime_type = infer_document_mime_type(&chosen_virtual_path);

        let dek_buf = match generate_symmetric_key(lock_policy) {
            Ok(buf) => buf,
            Err(err) => {
                wkek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(err.into());
            }
        };
        let dek_key = match dek_buf.try_clone().and_then(PayloadKey::from_secret_buffer) {
            Ok(k) => k,
            Err(err) => {
                wkek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(err.into());
            }
        };
        let dek_buf_handle = op_registry.register_secret(dek_buf);
        let dek_key_handle = op_registry.register_secret(dek_key);

        let mut doc_meta = match DocumentMetadata::new(
            chosen_filename.clone(),
            chosen_virtual_path.clone(),
            mime_type.clone(),
            1,
            now,
            now,
        ) {
            Ok(m) => m,
            Err(err) => {
                dek_key_handle.purge_now();
                dek_buf_handle.purge_now();
                wkek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(err.into());
            }
        };
        doc_meta.plaintext_size = Some(plaintext_bytes);
        let meta_handle = op_registry.register_secret(doc_meta);

        let mut ciphertext = Vec::new();
        let seal_res = captured.plaintext_handle().with_lock(|pt| {
            let slice = pt.try_as_slice().map_err(DesktopError::from)?;
            meta_handle.with_lock(|meta| {
                dek_key_handle.with_lock(|key| {
                    seal_blob_stream(
                        &crypto_ws_id,
                        &new_blob_name,
                        meta,
                        target_cipher,
                        key,
                        new_resource_id.as_str().as_bytes(),
                        DEFAULT_CHUNK_SIZE,
                        Cursor::new(slice),
                        &mut ciphertext,
                    )
                    .map_err(DesktopError::from)
                })
            })
        });
        captured.plaintext_handle().purge_now();
        meta_handle.purge_now();
        dek_key_handle.purge_now();
        if let Err(err) = seal_res {
            dek_buf_handle.purge_now();
            wkek_buf_handle.purge_now();
            scrub_stack_frame();
            return Err(err);
        }

        if ciphertext.len() > CREATE_MAX_DOCUMENT_BLOB_BYTES {
            dek_buf_handle.purge_now();
            wkek_buf_handle.purge_now();
            scrub_stack_frame();
            return Err(DesktopError::InvalidInput(format!(
                "encrypted document blob exceeds maximum size of {CREATE_MAX_DOCUMENT_BLOB_BYTES} bytes"
            )));
        }
        let ciphertext_bytes = u64::try_from(ciphertext.len()).unwrap_or(u64::MAX);
        let new_blob_sha256 = sha256_bytes(&ciphertext);

        let wrap_res = if preserve_restricted {
            let mut envelopes = Vec::with_capacity(restricted_recipients.len());
            for (uid, dev_id, pk) in &restricted_recipients {
                let env = dek_buf_handle.with_lock(|dek| {
                    wrap_file_dek_for_server(
                        dek,
                        core_ws_id.as_str(),
                        new_resource_id.as_str(),
                        uid,
                        dev_id,
                        target_cipher,
                        1,
                        pk,
                        restricted_require_pq,
                    )
                });
                match env {
                    Ok(e) => envelopes.push(e),
                    Err(err) => {
                        dek_buf_handle.purge_now();
                        wkek_buf_handle.purge_now();
                        scrub_stack_frame();
                        return Err(err.into());
                    }
                }
            }
            Ok::<_, DesktopError>((
                envelopes,
                None,
                "restricted_device_envelopes".to_owned(),
                None,
            ))
        } else {
            let wwd = dek_buf_handle.with_lock(|dek| {
                wkek_buf_handle.with_lock(|wkek| {
                    wrap_dek_with_workspace_key_for_server(
                        dek,
                        wkek,
                        core_ws_id.as_str(),
                        new_resource_id.as_str(),
                        manifest_cipher,
                        target_cipher,
                        manifest_env.wk_version,
                        1,
                    )
                })
            });
            match wwd {
                Ok(w) => Ok((
                    Vec::new(),
                    Some(w),
                    "workspace_wrapped".to_owned(),
                    Some(manifest_env.wk_version),
                )),
                Err(err) => Err(err.into()),
            }
        };

        dek_buf_handle.purge_now();
        wkek_buf_handle.purge_now();
        scrub_stack_frame();

        let (wrapped_envelopes, workspace_wrapped_dek, key_wrapping_mode, wrapped_wk_version) =
            wrap_res?;
        (
            opened_manifest_pin,
            healed_base_path,
            chosen_virtual_path,
            chosen_filename,
            mime_type,
            ciphertext,
            ciphertext_bytes,
            new_blob_sha256,
            wrapped_envelopes,
            workspace_wrapped_dek,
            key_wrapping_mode,
            wrapped_wk_version,
        )
    };

    // Persist verified manifest pin via `spawn_blocking` (ZERO plaintext WKEK/DEK in RAM).
    continuity.verify_editable_with_step_up(state)?;
    let persist_manifest_pin_res = persist_resource_commitment_pin_blocking(
        state.session_store(),
        &core_ws_id,
        WORKSPACE_MANIFEST_RESOURCE_ID,
        opened_manifest_pin,
        Some(manifest_env.manifest_addr.blob_id.as_str().to_owned()),
        now,
    )
    .await;
    continuity.verify_editable_with_step_up(state)?;
    persist_manifest_pin_res?;

    // Resolve caller commitment signer coords & sign initial BlobFreshnessCommitment (key_version=1, rev=1).
    let (_, caller_coords) = Box::pin(resolve_caller_commitment_signer_coords_desktop(
        state,
        &dpop_api,
        &session_handle,
        &core_ws_id,
        &device_id,
        resolved_keypair.handle(),
        manifest_env.verified_authority.as_ref(),
        false,
        now,
        || continuity.verify_editable_with_step_up(state),
    ))
    .await?;
    let create_blob_commitment: Option<(
        BlobFreshnessCommitmentInputDto,
        SignedBlobFreshnessCommitment,
        ResourceCommitmentPinV2,
    )> = if let Some(coords) = caller_coords {
        let signed = build_signed_blob_commitment(
            resolved_keypair.handle(),
            &core_ws_id,
            &new_resource_id,
            1,
            1,
            new_blob_name.as_str(),
            new_blob_sha256,
            [0u8; 32],
            &caller_user_id,
            &device_id,
            coords,
        )
        .map_err(DesktopError::from)?;
        let dto = BlobFreshnessCommitmentInputDto::from_signed(&signed, None);
        let pin = ResourceCommitmentPinV2 {
            highest_revision: 1,
            last_blob_sha256_hex: hex::encode(new_blob_sha256),
            last_commitment_authority_seq: Some(signed.authority_seq),
            last_key_version: Some(1),
        };
        Some((dto, signed, pin))
    } else {
        None
    };

    // .await #5: Stage opaque `.vblob` atomically via `WriteCondition::IfNotExists`.
    continuity.verify_editable_with_step_up(state)?;
    let committed_meta = backend
        .put_blob_atomic(
            &new_blob_addr,
            BlobStream::from_bytes(ciphertext),
            WriteCondition::IfNotExists,
        )
        .await?;

    if let Err(err) = continuity.verify_editable_with_step_up(state) {
        rollback_uncommitted_blob(
            backend.as_ref(),
            &new_blob_addr,
            &committed_meta.version,
            None,
        )
        .await;
        return Err(err);
    }

    // .await #6: Register new resource + wrapped DEK(s) + signed BlobFreshnessCommitment with `veil-server`.
    let register_res = {
        let mut session_snapshot = match snapshot_local_session(&session_handle) {
            Ok(snap) => snap,
            Err(err) => {
                rollback_uncommitted_blob(
                    backend.as_ref(),
                    &new_blob_addr,
                    &committed_meta.version,
                    None,
                )
                .await;
                return Err(err);
            }
        };
        let res = if let Some(ref wwd) = workspace_wrapped_dek {
            dpop_api
                .create_workspace_wrapped_resource_with_blob_commitment(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &core_ws_id,
                    &new_resource_id,
                    new_blob_name.as_str(),
                    1,
                    &[],
                    &device_id,
                    wwd,
                    create_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                )
                .await
        } else {
            dpop_api
                .create_resource_envelopes_with_blob_commitment(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &core_ws_id,
                    &new_resource_id,
                    new_blob_name.as_str(),
                    1,
                    &[],
                    &device_id,
                    &wrapped_envelopes,
                    None,
                    create_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                )
                .await
        };
        session_snapshot.purge();
        res
    };

    let created_resp = match register_res {
        Ok(resp) => resp,
        Err(cli_err) => {
            // Delete uncommitted staged blob STRICTLY on definitive 4xx server rejection (excluding 408/429).
            if cli_err.is_definitive_server_rejection() {
                rollback_uncommitted_blob(
                    backend.as_ref(),
                    &new_blob_addr,
                    &committed_meta.version,
                    None,
                )
                .await;
            } else {
                tracing::warn!(
                    workspace_id = %core_ws_id,
                    resource_id = %new_resource_id,
                    opaque_blob_id = %new_blob_name,
                    "preserving staged conflict-copy blob after ambiguous server registration outcome"
                );
            }
            return Err(map_dpop_missing_to_vault_locked(cli_err));
        }
    };

    verify_create_resource_envelopes_response(
        &core_ws_id,
        &new_resource_id,
        &created_resp,
        new_blob_name.as_str(),
        1,
        1,
        &new_blob_sha256,
        create_blob_commitment.as_ref().map(|(_, s, _)| s),
    )
    .map_err(DesktopError::from)?;

    if let Some((_, _, new_doc_pin)) = create_blob_commitment
        && let Err(persist_err) = persist_resource_commitment_pin_blocking(
            state.session_store(),
            &core_ws_id,
            new_resource_id.as_str(),
            new_doc_pin,
            None,
            now,
        )
        .await
    {
        tracing::warn!(
            workspace_id = %core_ws_id,
            resource_id = %new_resource_id,
            error = %persist_err,
            "post-commit document commitment pin persistence failed after conflict-copy creation"
        );
    }

    // Server registration committed; DO NOT roll back staged blob on any subsequent failure.
    // Use `verify_session_and_display` (not TOTP step-up) so mid-CAS step-up expiry cannot
    // orphan an already-committed server resource.
    continuity.verify_session_and_display(state)?;

    // .await #7: Append conflict copy into encrypted `WorkspaceManifest` with zero-await CAS retry.
    let mut final_virtual_path = initial_virtual_path;
    let mut final_filename = initial_filename;
    let manifest_revision = Box::pin(update_workspace_manifest_zero_await_cas(
        state,
        &dpop_api,
        &session_handle,
        backend.as_ref(),
        &op_registry,
        &core_ws_id,
        &crypto_ws_id,
        &device_id,
        resolved_keypair.handle(),
        &mut manifest_env,
        lock_policy,
        now,
        || continuity.verify_session_and_display(state),
        |manifest| {
            let (chosen_path, chosen_name) =
                if !manifest_has_case_insensitive_path(manifest, &final_virtual_path)
                    && !manifest_has_file_prefix_collision(manifest, &final_virtual_path)
                {
                    (final_virtual_path.clone(), final_filename.clone())
                } else {
                    // Re-select next non-colliding `-N` sibling candidate if raced between snapshot & CAS.
                    select_non_colliding_conflict_copy_path(
                        manifest,
                        &base_virtual_path_for_cas,
                        now,
                    )?
                };
            manifest.record_entry(&chosen_path, new_blob_name.clone())?;
            manifest.custom_attributes.insert(
                manifest_resource_attr_key(&chosen_path),
                new_resource_id.as_str().to_owned(),
            );
            if preserve_restricted && !restricted_shares.is_empty() {
                set_manifest_shares(manifest, new_resource_id.as_str(), &restricted_shares);
            }
            final_virtual_path = chosen_path;
            final_filename = chosen_name;
            Ok(())
        },
    ))
    .await?;

    continuity.verify_session_and_display(state)?;

    tracing::info!(
        original_document_session_id = %doc_id,
        workspace_id = %core_ws_id,
        resource_id = %new_resource_id,
        opaque_blob_id = %new_blob_name,
        manifest_revision,
        key_wrapping_mode = %key_wrapping_mode,
        "saved conflict copy to blind storage and workspace manifest"
    );

    Ok(SaveDocumentAsCopyResponseDto {
        workspace_id: core_ws_id.as_str().to_owned(),
        resource_id: new_resource_id.as_str().to_owned(),
        virtual_path: final_virtual_path,
        filename: final_filename,
        opaque_blob_id: new_blob_name.as_str().to_owned(),
        mime_type,
        plaintext_bytes,
        ciphertext_bytes,
        manifest_revision,
        key_wrapping_mode,
        wk_version: wrapped_wk_version,
        original_document_session_id: doc_id,
        original_draft_preserved: true,
    })
}

// ---------------------------------------------------------------------------
// Command 2: reload_document_session_inner
// ---------------------------------------------------------------------------

/// Deterministic Rust-only implementation of `reload_document_session` (Story #193).
///
/// Re-fetches and decrypts the latest live version of the active document from `veil-server` +
/// blind storage (with zero `.await` while raw DEK or WKEK is live in RAM), verifies live
/// `Editable` capability + `expected_session_id` + display protection + manifest metadata,
/// reloads the live editor buffer cleanly (`dirty = false`) across Basic, LOK Office (with
/// OOXML pre-validation and zombie-free deterministic worker reaping on failure), and Markdown
/// Wiki, updates `ActiveDocumentSession` in place, and deletes any obsolete local `.vdraft`
/// via `tokio::task::spawn_blocking` respecting `logout_epoch`.
pub async fn reload_document_session_inner(
    state: &DesktopAppState,
    editor: &Arc<EditorRuntimeManager>,
    editor_io: &Arc<EditorIoService>,
    lok_bridge: &Arc<LokBridgeManager>,
    sink: &dyn LokEventSink,
    request: ReloadDocumentSessionRequest,
) -> Result<ReloadDocumentSessionResponseDto, DesktopError> {
    Box::pin(reload_document_session_boxed(
        state, editor, editor_io, lok_bridge, sink, request,
    ))
    .await
}

#[allow(clippy::too_many_lines)]
async fn reload_document_session_boxed(
    state: &DesktopAppState,
    editor: &Arc<EditorRuntimeManager>,
    editor_io: &Arc<EditorIoService>,
    lok_bridge: &Arc<LokBridgeManager>,
    sink: &dyn LokEventSink,
    request: ReloadDocumentSessionRequest,
) -> Result<ReloadDocumentSessionResponseDto, DesktopError> {
    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());

    state.ensure_sandbox_allowed()?;
    state.ensure_display_capture_protection_for_document_access()?;

    let doc_id = request.document_session_id;
    let initial_logout_epoch = state.logout_epoch_handle().load(Ordering::SeqCst);
    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;
    let continuity = ConflictContinuityGuard {
        active_session_id,
        document_session_id: doc_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    };

    continuity.verify_session_and_display(state)?;

    // Step 0: Validate ActiveDocumentSession ownership, Editable capability, and watermark latch
    // FIRST so ViewOnly documents (open in Viewer, not Basic/Wiki/LOK) return `CapabilityDenied`
    // rather than `DocumentSessionNotFound`, and wrong-session IDs return `SessionLocked`.
    let (owner_sid, existing_summary) = state.document_session_summary(doc_id)?;
    if owner_sid != active_session_id {
        return Err(DesktopError::SessionLocked(
            "document_session_id does not belong to the active desktop session".to_owned(),
        ));
    }
    if existing_summary.access_mode != CapabilityAccessMode::Editable {
        return Err(DesktopError::CapabilityDenied(
            "document session is view-only; editable reload is forbidden".to_owned(),
        ));
    }
    if let Some(reason) = state.watermark_state().fail_closed_reason(doc_id) {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "watermark fail-closed tripped for document: {reason}"
        )));
    }

    // Determine active editor ownership up front (reject split-brain or closed editor).
    let is_lok = lok_bridge.is_document_active(doc_id);
    let editor_format_opt = editor.session_format(doc_id);
    if is_lok && editor_format_opt.is_some() {
        return Err(DesktopError::InvalidInput(
            "document session is simultaneously active in multiple editors".to_owned(),
        ));
    }
    if !is_lok && editor_format_opt.is_none() {
        return Err(DesktopError::DocumentSessionNotFound(doc_id));
    }

    let teardown_editable_session = |reason: &str| {
        if is_lok {
            let _ = lok_bridge.force_kill_document(doc_id, reason);
            let _ = editor_io.close_channel(doc_id);
        } else {
            let _ = editor.close_session(doc_id);
        }
        let _ = state.close_document_session(doc_id);
    };

    // Borrow ONLY RAM-cached unlocked vault (zero inline passphrase).
    let (device_id, resolved_keypair) = state.resolve_and_unlock_device_keypair(
        &session_handle,
        active_session_id,
        request.device_id.as_deref(),
        None,
        &op_registry,
    )?;
    continuity.verify_session_and_display(state)?;
    if resolved_keypair.handle().is_purged() {
        return Err(DesktopError::SessionLocked(
            "desktop session locked while preparing document reload".to_owned(),
        ));
    }

    let (caller_user_id_str, _, _) =
        state.authenticated_session_device_snapshot(active_session_id)?;
    let caller_user_id = UserId::new(&caller_user_id_str)?;
    let dpop_api = state.api_client_for_keypair(&device_id, resolved_keypair.handle());
    let lock_policy = state.keystore_memory_lock_policy();

    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&existing_summary.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let resource_id = ResourceId::new(&existing_summary.resource_id)?;

    // .await #1: Re-verify live Editable capability & latest server blob/key metadata.
    continuity.verify_session_and_display(state)?;
    let retrieve_res = {
        let mut session_snapshot = snapshot_local_session(&session_handle)?;
        let res = ephemeral_retrieve_verified(
            &dpop_api,
            state.session_store(),
            &session_snapshot,
            state.pinned_capability_key_fingerprint(),
            &core_ws_id,
            &resource_id,
            &device_id,
            Some(CapabilityAccessMode::Editable),
            state.now(),
        )
        .await;
        session_snapshot.purge();
        res
    };
    continuity.verify_session_and_display(state)?;
    let retrieved = match retrieve_res {
        Ok(r) => r,
        Err(err) => {
            let mapped = map_retrieve_server_error(
                err,
                "editable capability denied by server while reloading document",
            );
            // Tear down the open editable session & worker on confirmed revocation or 404 (`M-4`).
            if matches!(
                mapped,
                DesktopError::CapabilityDenied(_) | DesktopError::Server { status: 404, .. }
            ) {
                teardown_editable_session("live_reload_access_revoked");
            }
            return Err(mapped);
        }
    };
    if retrieved.capability_claim.claims.access_mode != CapabilityAccessMode::Editable {
        teardown_editable_session("live_reload_access_revoked");
        return Err(DesktopError::CapabilityDenied(
            "verified server capability claim is view_only; editable reload is forbidden"
                .to_owned(),
        ));
    }

    // .await #2: Mount blind storage backend.
    continuity.verify_session_and_display(state)?;
    let backend = state.resolve_mounted_storage_backend(&core_ws_id).await?;
    continuity.verify_session_and_display(state)?;

    // .await #3: Fetch latest encrypted document blob bounded by `READ_MAX_DOCUMENT_BLOB_BYTES`.
    let live_blob_name = OpaqueBlobName::parse(&retrieved.current_blob_id)?;
    let live_blob_id = BlobId::new(live_blob_name.as_str())?;
    let live_blob_addr = BlobAddress::new(storage_ws_id.clone(), live_blob_id);
    continuity.verify_session_and_display(state)?;
    let doc_blob_obj = backend.get_blob(&live_blob_addr).await?;
    continuity.verify_session_and_display(state)?;
    let (ciphertext_bytes, live_blob_meta) = doc_blob_obj
        .into_bytes_bounded(READ_MAX_DOCUMENT_BLOB_BYTES)
        .await?;
    continuity.verify_session_and_display(state)?;

    // .await #4: Fetch encrypted workspace manifest envelope + encrypted manifest bytes (if present)
    // BEFORE unwrapping any keys so ZERO `.await` points occur while WKEK or DEK is live in RAM.
    let manifest_env = match fetch_manifest_envelope_no_unwrap(
        state,
        &dpop_api,
        &session_handle,
        &core_ws_id,
        &storage_ws_id,
        &device_id,
        resolved_keypair.handle(),
        &op_registry,
        Some(backend.as_ref()),
        None,
        EpochVerificationMode::ReadOnlyUnwrap,
        || continuity.verify_session_and_display(state),
    )
    .await
    {
        Ok(env) => env,
        Err(err)
            if retrieved.workspace_wrapped_dek.is_none()
                && crate::draft_ipc::is_manifest_access_unavailable_error(&err) =>
        {
            None
        }
        Err(err) => return Err(err),
    };
    continuity.verify_session_and_display(state)?;

    let manifest_blob_and_meta: Option<(Vec<u8>, veil_storage::BlobMetadata)> =
        if let Some(ref m_env) = manifest_env {
            continuity.verify_session_and_display(state)?;
            let m_blob = backend.get_blob(&m_env.manifest_addr).await?;
            continuity.verify_session_and_display(state)?;
            let pair = m_blob.into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES).await?;
            continuity.verify_session_and_display(state)?;
            Some(pair)
        } else {
            None
        };

    // Prefetch document & manifest commitment verification inputs BEFORE entering the zero-await
    // crypto block so verification runs strictly BEFORE unwrap/decrypt with ZERO `.await` while
    // DEK or WKEK is live in RAM.
    let (local_ws_for_doc, doc_prefetched_inputs) =
        Box::pin(prefetch_blob_verification_inputs_desktop(
            state,
            &dpop_api,
            &session_handle,
            &core_ws_id,
            &retrieved,
            manifest_env
                .as_ref()
                .and_then(|m| m.verified_authority.as_ref()),
            || continuity.verify_session_and_display(state),
        ))
        .await?;
    let local_doc_pin = local_ws_for_doc
        .as_ref()
        .and_then(|w| w.security_pin.resource_commitment_pin(resource_id.as_str()));
    let local_highest_wk_version = local_ws_for_doc
        .as_ref()
        .and_then(|w| w.security_pin.highest_wk_version);

    let manifest_prefetch_bundle = if let Some(ref m_env) = manifest_env {
        let (local_ws_m, m_prefetched) = Box::pin(prefetch_blob_verification_inputs_desktop(
            state,
            &dpop_api,
            &session_handle,
            &core_ws_id,
            &m_env.manifest_retrieved,
            m_env.verified_authority.as_ref(),
            || continuity.verify_session_and_display(state),
        ))
        .await?;
        Some((local_ws_m, m_prefetched))
    } else {
        None
    };
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;

    // Synchronous Crypto Block (ZERO `.await` while WKEK or DEK is live in RAM):
    // Verify doc + manifest commitments BEFORE decryption -> unwrap DEK -> decrypt document blob
    // -> verify & heal live path from manifest -> copy into swap-pinned `SecretBuffer` ->
    // immediately purge DEK/WKEK/manifest handles + scrub stack.
    let (
        doc_verified_pin,
        opened_manifest_pin,
        live_doc_meta,
        live_plaintext,
        live_plaintext_bytes,
        live_plaintext_sha256,
        live_cipher_suite,
        live_is_workspace_wrapped,
        live_doc_wk_version,
        reload_buf_handle,
    ) = {
        let doc_outcome = verify_fetched_blob_commitment_sync(
            &core_ws_id,
            &resource_id,
            &ciphertext_bytes,
            &retrieved.current_blob_id,
            live_blob_meta.id.as_str(),
            &retrieved,
            local_doc_pin,
            local_highest_wk_version,
            doc_prefetched_inputs.authority_chain.as_ref(),
            doc_prefetched_inputs.signer_roster_statements.as_deref(),
            None,
            false,
            state.require_blob_commitments(),
        )
        .map_err(DesktopError::from)?;

        let manifest_local_pin = manifest_prefetch_bundle.as_ref().and_then(|(ws, _)| {
            ws.as_ref().and_then(|w| {
                w.security_pin
                    .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
            })
        });
        let manifest_fetched_outcome =
            if let (Some(m_env), Some((m_bytes, m_meta)), Some((m_ws, m_prefetched))) = (
                manifest_env.as_ref(),
                manifest_blob_and_meta.as_ref(),
                manifest_prefetch_bundle.as_ref(),
            ) {
                let m_highest_wk = m_ws
                    .as_ref()
                    .and_then(|w| w.security_pin.highest_wk_version);
                Some(
                    verify_fetched_blob_commitment_sync(
                        &core_ws_id,
                        &manifest_res_id,
                        m_bytes,
                        &m_env.manifest_retrieved.current_blob_id,
                        m_meta.id.as_str(),
                        &m_env.manifest_retrieved,
                        manifest_local_pin,
                        m_highest_wk,
                        m_prefetched.authority_chain.as_ref(),
                        m_prefetched.signer_roster_statements.as_deref(),
                        m_env.verified_head_commitment.as_ref(),
                        false,
                        state.require_blob_commitments(),
                    )
                    .map_err(DesktopError::from)?,
                )
            } else {
                None
            };

        let unwrapped = unwrap_document_dek_sync(
            &core_ws_id,
            &crypto_ws_id,
            &resource_id,
            &device_id,
            &retrieved,
            manifest_env.as_ref(),
            manifest_blob_and_meta.as_ref().map(|(b, _)| b.as_slice()),
            manifest_fetched_outcome.as_ref(),
            manifest_local_pin,
            resolved_keypair.handle(),
            &op_registry,
            lock_policy,
        )?;
        let sealed = SealedBlob {
            workspace_id: crypto_ws_id.clone(),
            blob_name: live_blob_name.clone(),
            bytes: ciphertext_bytes,
        };
        let open_res = unwrapped
            .dek_key_handle
            .with_lock(|key| sealed.open(key, resource_id.as_str().as_bytes()));
        let cipher_suite = unwrapped.cipher_suite;
        let is_workspace_wrapped = unwrapped.is_workspace_wrapped;
        let doc_wk_version = unwrapped.doc_wk_version;
        unwrapped.purge_now();

        let (mut doc_meta, plaintext) = open_res?;

        // Reconcile authoritative live `(virtual_path, original_filename)` from manifest if available.
        // Fail closed on any manifest decode, open, revision rollback, or missing-entry conflict error.
        let mut opened_manifest_pin: Option<ResourceCommitmentPinV2> = None;
        if let (Some(m_env), Some((m_bytes, _)), Some(m_outcome)) = (
            manifest_env.as_ref(),
            manifest_blob_and_meta.as_ref(),
            manifest_fetched_outcome.as_ref(),
        ) {
            let enc = match EncryptedWorkspaceManifest::from_bytes(m_bytes) {
                Ok(enc) => enc,
                Err(err) => {
                    drop(plaintext);
                    return Err(err.into());
                }
            };
            let (wkek_buf_handle, wkek_key_handle, _) = match unwrap_wkek_sync(
                m_env,
                &core_ws_id,
                &device_id,
                resolved_keypair.handle(),
                &op_registry,
                lock_policy,
            ) {
                Ok(handles) => handles,
                Err(err) => {
                    drop(plaintext);
                    return Err(err);
                }
            };
            let manifest_open_res = wkek_key_handle
                .with_lock(|key| enc.open(&crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT));
            let manifest_step_res = match manifest_open_res {
                Ok(manifest) => {
                    let mh = op_registry.register_secret(manifest);
                    let res = mh.with_lock(|m| {
                        let pin = verify_opened_manifest_commitment_sync(
                            &core_ws_id,
                            m.revision,
                            m_outcome.expected_server_revision,
                            &m_outcome.blob_sha256_hex,
                            m_outcome.commitment_authority_seq,
                            Some(m_env.wk_version),
                            manifest_local_pin,
                        )
                        .map_err(DesktopError::from)?;
                        let live_path = resolve_live_manifest_path_in_manifest(
                            m,
                            &live_blob_name,
                            resource_id.as_str(),
                            Some(doc_meta.virtual_path.as_str()),
                        )?;
                        Ok::<(String, ResourceCommitmentPinV2), DesktopError>((live_path, pin))
                    });
                    mh.purge_now();
                    res
                }
                Err(err) => Err(err.into()),
            };
            wkek_key_handle.purge_now();
            wkek_buf_handle.purge_now();
            scrub_stack_frame();
            match manifest_step_res {
                Ok((live_path, pin)) => {
                    leaf_filename_from_virtual_path(&live_path)
                        .clone_into(&mut doc_meta.original_filename);
                    doc_meta.virtual_path = live_path;
                    opened_manifest_pin = Some(pin);
                }
                Err(err) => {
                    drop(plaintext);
                    return Err(err);
                }
            }
        }

        let (pt_len_u64, pt_sha256, reload_buf) = {
            let slice = plaintext.try_as_slice()?;
            let digest = hex::encode(Sha256::digest(slice));
            let len = u64::try_from(slice.len()).unwrap_or(u64::MAX);
            let sec = SecretBuffer::with_policy(slice, MemoryLockPolicy::BestEffort)?;
            (len, digest, sec)
        };
        let reload_buf_handle = op_registry.register_secret(reload_buf);

        (
            doc_outcome.verified_commitment_pin,
            opened_manifest_pin,
            doc_meta,
            plaintext,
            pt_len_u64,
            pt_sha256,
            cipher_suite,
            is_workspace_wrapped,
            doc_wk_version,
            reload_buf_handle,
        )
    };

    // Persist verified doc & manifest commitment pins via `spawn_blocking` (ZERO DEK/WKEK in RAM).
    let reload_now = state.now();
    if let Some(doc_pin) = doc_verified_pin {
        continuity.verify_session_and_display(state)?;
        let persist_res = persist_resource_commitment_pin_blocking(
            state.session_store(),
            &core_ws_id,
            resource_id.as_str(),
            doc_pin,
            None,
            reload_now,
        )
        .await;
        continuity.verify_session_and_display(state)?;
        persist_res?;
    }
    if let (Some(m_pin), Some(m_env)) = (opened_manifest_pin, manifest_env.as_ref()) {
        continuity.verify_session_and_display(state)?;
        let persist_res = persist_resource_commitment_pin_blocking(
            state.session_store(),
            &core_ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            m_pin,
            Some(m_env.manifest_addr.blob_id.as_str().to_owned()),
            reload_now,
        )
        .await;
        continuity.verify_session_and_display(state)?;
        persist_res?;
    }

    let live_format =
        EditableDocumentFormat::detect(&live_doc_meta.original_filename, &live_doc_meta.mime_hint)?;

    // Phase 1: Strictly pre-validate format compatibility & payload integrity BEFORE mutating
    // `ActiveDocumentSession`, `WatermarkState`, or the live editor/LOK worker so corrupt or
    // incompatible remote payloads leave the user's open dirty session 100% intact (`M-2`).
    let is_office_ooxml = |fmt: EditableDocumentFormat| {
        matches!(
            fmt,
            EditableDocumentFormat::Docx
                | EditableDocumentFormat::Xlsx
                | EditableDocumentFormat::Pptx
        )
    };
    let editor_kind = if is_lok {
        reload_buf_handle.with_lock(|buf| {
            lok_bridge.validate_live_reload_bytes_for_session(doc_id, live_format, buf)
        })?;
        DraftEditorKind::RichOffice
    } else {
        if let Some(initial_format) = editor_format_opt {
            let initial_is_office = is_office_ooxml(initial_format);
            let live_is_office = is_office_ooxml(live_format);
            if initial_is_office != live_is_office
                || (initial_is_office && initial_format != live_format)
            {
                return Err(DesktopError::InvalidInput(
                    "document format changed remotely; close and reopen the document to reload"
                        .to_owned(),
                ));
            }
        }
        reload_buf_handle
            .with_lock(|buf| editor.prevalidate_live_reload_buffer(live_format, buf))?;
        match live_format {
            EditableDocumentFormat::Markdown => DraftEditorKind::MarkdownWiki,
            EditableDocumentFormat::Txt
            | EditableDocumentFormat::Docx
            | EditableDocumentFormat::Xlsx
            | EditableDocumentFormat::Pptx => DraftEditorKind::Basic,
        }
    };

    // Phase 1B (`H-3`): Pre-verify `#44` watermark attestation against the NEW capability claim
    // STRICTLY BEFORE Phase 2A (`commit_reloaded_document_state`) so transient `/v1/auth/me`
    // outages or mandatory-watermark verification errors abort cleanly pre-commit without
    // destroying `ActiveDocumentSession` or the LOK worker.
    continuity.verify_session_and_display(state)?;
    let claim = &retrieved.capability_claim.claims;
    let candidate_watermark_claim = CandidateWatermarkClaim {
        claim_id: claim.claim_id,
        access_mode: claim.access_mode,
        watermark_required: claim.watermark_required,
        watermark_label: claim.watermark_label.clone(),
        claim_expires_at: claim.expires_at,
    };
    let prepared_watermark = state
        .watermark_state()
        .prepare_document_watermark_spec_for_claim(state, doc_id, &candidate_watermark_claim, true)
        .await?;
    continuity.verify_session_and_display(state)?;

    // Unified idempotent post-commit teardown helper: guarantees ZERO zombie `ActiveLokSession`
    // and ZERO Basic/Wiki split-brain if any post-commit watermark/swap/continuity step fails.
    let abort_post_commit_reload = |reason: &str| {
        reload_buf_handle.purge_now();
        teardown_editable_session(reason);
    };

    // Phase 2A: Commit `ActiveDocumentSession` atomically with the new `claim_id`,
    // `watermark_required`, `watermark_label`, `claim_expires_at`, and healed metadata.
    let reload_commit = ReloadedDocumentCommit {
        opaque_blob_id: retrieved.current_blob_id.clone(),
        blob_version: live_blob_meta.version,
        key_version: claim.key_version,
        cipher_suite: live_cipher_suite.as_str().to_owned(),
        claim_id: claim.claim_id,
        server_key_id: claim.server_key_id.clone(),
        access_mode: claim.access_mode,
        watermark_required: claim.watermark_required,
        watermark_label: claim.watermark_label.clone(),
        is_workspace_wrapped: live_is_workspace_wrapped,
        wrapped_wk_version: live_doc_wk_version,
        metadata: live_doc_meta.clone(),
        plaintext: live_plaintext,
        plaintext_bytes: live_plaintext_bytes,
        plaintext_sha256: live_plaintext_sha256,
        claim_expires_at: claim.expires_at,
    };

    let updated_summary = match state.commit_reloaded_document_state(
        active_session_id,
        doc_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        continuity.initial_display_guard.as_ref(),
        reload_commit,
    ) {
        Ok(summary) => summary,
        Err(err) => {
            reload_buf_handle.purge_now();
            if is_lok
                && matches!(
                    err,
                    DesktopError::SecurityPolicyViolation(_) | DesktopError::SessionLocked(_)
                )
            {
                let _ = lok_bridge.force_kill_document(doc_id, "live_reload_commit_aborted");
                let _ = editor_io.close_channel(doc_id);
            }
            return Err(err);
        }
    };

    // Phase 2B: Synchronously commit the pre-verified `#44` watermark attestation bound to the
    // newly committed `claim_id` strictly BEFORE swapping LOK / Basic / Wiki.
    let watermark_spec = match state
        .watermark_state()
        .commit_prepared_document_watermark(state, prepared_watermark)
    {
        Ok(spec) => spec,
        Err(err) => {
            abort_post_commit_reload("live_reload_watermark_aborted");
            return Err(err);
        }
    };
    if let Err(err) = continuity.verify_session_and_display(state) {
        abort_post_commit_reload("live_reload_watermark_continuity_aborted");
        return Err(err);
    }

    // Phase 2C: Swap live LOK worker or Basic/Wiki buffer ONLY AFTER `#44` attestation succeeded.
    let (editor_buffer, lok_session) = if is_lok {
        let lok_reload_buf = match reload_buf_handle.with_lock(|buf| {
            let slice = buf.try_as_slice().map_err(DesktopError::from)?;
            SecretBuffer::with_policy(slice, MemoryLockPolicy::BestEffort)
                .map_err(DesktopError::from)
        }) {
            Ok(buf) => buf,
            Err(err) => {
                abort_post_commit_reload("live_reload_buffer_aborted");
                return Err(err);
            }
        };
        reload_buf_handle.purge_now();

        let lok_res = lok_bridge
            .reload_live_document_bytes(
                state,
                sink,
                doc_id,
                Some(active_session_id),
                &lok_reload_buf,
            )
            .await;
        drop(lok_reload_buf);

        let (lok_metadata, lok_format, sandbox_tier, initial_events) = match lok_res {
            Ok(ok) => ok,
            Err(err) => {
                abort_post_commit_reload("live_reload_aborted");
                return Err(err);
            }
        };
        if let Err(err) = continuity.verify_session_and_display(state) {
            abort_post_commit_reload("live_reload_post_swap_aborted");
            return Err(err);
        }

        let channel_id = editor_io
            .channel_metrics(doc_id)
            .map_or_else(Uuid::new_v4, |m| m.channel_id);
        let lok_dto = LokOpenDocumentResponseDto {
            document: updated_summary.clone(),
            metadata: lok_metadata,
            format: lok_format,
            channel_id,
            watermark_spec: watermark_spec.clone(),
            sandbox_tier,
            purged_previous_sessions: 0,
            initial_events,
        };
        (None, Some(lok_dto))
    } else {
        let buffer_res = reload_buf_handle.with_lock(|buf| {
            editor.reload_live_document_buffer(
                state,
                doc_id,
                Some(active_session_id),
                buf,
                live_doc_meta.virtual_path.clone(),
                live_doc_meta.original_filename.clone(),
                live_doc_meta.modified_at,
            )
        });
        reload_buf_handle.purge_now();
        let buffer = match buffer_res {
            Ok(buf) => buf,
            Err(err) => {
                abort_post_commit_reload("live_reload_editor_swap_aborted");
                return Err(err);
            }
        };
        (Some(buffer), None)
    };

    // Phase 2D: Delete obsolete local `.vdraft` via `spawn_blocking` respecting `logout_epoch`
    // (after `commit_reloaded_document_state` has already advanced `save_commit_epoch`) + final
    // continuity gate with deterministic teardown on error.
    let draft_deleted = state
        .delete_local_draft_async_best_effort(
            &caller_user_id,
            &device_id,
            &core_ws_id,
            &resource_id,
            initial_logout_epoch,
        )
        .await;

    if let Err(err) = continuity.verify_session_and_display(state) {
        abort_post_commit_reload("live_reload_post_draft_cleanup_aborted");
        return Err(err);
    }

    tracing::info!(
        document_session_id = %doc_id,
        workspace_id = %core_ws_id,
        resource_id = %resource_id,
        opaque_blob_id = %updated_summary.opaque_blob_id,
        key_version = updated_summary.key_version,
        document_version = updated_summary.document_version,
        draft_deleted,
        "reloaded live document session cleanly with dirty = false"
    );

    Ok(ReloadDocumentSessionResponseDto {
        document: updated_summary,
        editor_kind,
        dirty: false,
        draft_deleted,
        editor_buffer,
        lok_session,
        watermark_spec: Some(watermark_spec),
    })
}

// ---------------------------------------------------------------------------
// Command 3: force_overwrite_document_session_inner
// ---------------------------------------------------------------------------

/// Deterministic Rust-only implementation of `force_overwrite_document_session` (Story #193).
///
/// Requires explicit `confirm_overwrite: true` (rejects `false` fail-closed with `InvalidInput`),
/// fresh TOTP step-up (`ensure_fresh_step_up`), RAM-unlocked vault, live `Editable` capability,
/// `DPoP`, and `ContinuityGuard` before/after every `.await`.
///
/// Re-fetches the latest remote `(blob_id, blob_version, key_version, wk_version)` and remote
/// `DocumentMetadata.version`, computes strictly monotonic
/// `next_version = local_meta.version.max(remote_meta.version) + 1`, fails closed with
/// `409 WKEK_EPOCH_STALE` if team-pool WKEK is stale, and executes:
/// - **Branch A (`"key_rotation"`)** if `key_version`, `wk_version`, `blob_id`, or wrapping mode
///   advanced remotely (or cipher/policy/recipients require rotation): fresh 256-bit DEK +
///   `OpaqueBlobName::random()` (`IfNotExists`) + `POST /v1/keys/rotate` CAS
///   (`expected_current_key_version = Some(retrieved.current_key_version)`) + zero-await
///   `WorkspaceManifest` CAS update + delete old blob ONLY after commit (rolling back newly staged
///   blob on server/continuity failure).
/// - **Branch B (`"in_place_if_match"`)** if same key/wk/wrapping mode: re-seal with current DEK +
///   fresh CSPRNG nonces under a fresh `OpaqueBlobName::random()` staged via
///   `WriteCondition::IfNotExists` + atomic `POST .../commitment` CAS (cleanly returning
///   `storage_conflict` again if a *third* concurrent save raced in between).
///
/// Zero `.await` points occur while raw plaintext DEK or WKEK is live in RAM. After commit,
/// updates `ActiveDocumentSession`, resets editor `dirty = false`, and deletes any local `.vdraft`
/// via `tokio::task::spawn_blocking` respecting `logout_epoch`.
pub async fn force_overwrite_document_session_inner(
    state: &DesktopAppState,
    editor: &Arc<EditorRuntimeManager>,
    editor_io: &Arc<EditorIoService>,
    lok_bridge: &Arc<LokBridgeManager>,
    request: ForceOverwriteDocumentSessionRequest,
) -> Result<ForceOverwriteDocumentSessionResponseDto, DesktopError> {
    Box::pin(force_overwrite_document_session_boxed(
        state, editor, editor_io, lok_bridge, request,
    ))
    .await
}

#[allow(clippy::too_many_lines)]
async fn force_overwrite_document_session_boxed(
    state: &DesktopAppState,
    editor: &Arc<EditorRuntimeManager>,
    editor_io: &Arc<EditorIoService>,
    lok_bridge: &Arc<LokBridgeManager>,
    request: ForceOverwriteDocumentSessionRequest,
) -> Result<ForceOverwriteDocumentSessionResponseDto, DesktopError> {
    let op_registry = PurgeRegistry::new();
    let _purge_guard = ScopedPurgeGuard::new(op_registry.clone());
    // Register `markdown_content` so early rejection still deterministically scrubs it.
    let markdown_content = request.markdown_content;

    // Fail-closed explicit confirmation gate BEFORE touching vault, editor, or network.
    if !request.confirm_overwrite {
        if let Some(md) = markdown_content {
            let h = op_registry.register_secret(md);
            h.purge_now();
        }
        return Err(DesktopError::InvalidInput(
            "explicit confirm_overwrite = true is required to overwrite the remote document"
                .to_owned(),
        ));
    }

    state.ensure_sandbox_allowed()?;
    state.ensure_display_capture_protection_for_document_access()?;

    let doc_id = request.document_session_id;
    let initial_logout_epoch = state.logout_epoch_handle().load(Ordering::SeqCst);
    let initial_display_guard = state.current_display_protection_manager_and_epoch()?;
    let (session_handle, active_session_id, initial_switch_epoch, initial_display_purge_epoch) =
        state.clone_non_expired_authenticated_session(request.expected_session_id, &op_registry)?;
    let continuity = ConflictContinuityGuard {
        active_session_id,
        document_session_id: doc_id,
        initial_switch_epoch,
        initial_display_purge_epoch,
        initial_display_guard,
    };

    // Enforce display protection, session continuity, fresh TOTP step-up, and active Editable doc.
    continuity.verify_editable_with_step_up(state)?;

    let save_ctx =
        state.prepare_editable_document_for_save(doc_id, Some(active_session_id), &op_registry)?;
    state.watermark_state().ensure_document_watermark_verified(
        state,
        doc_id,
        Some(active_session_id),
        false,
    )?;

    let _format = EditableDocumentFormat::detect(
        &save_ctx.summary.original_filename,
        &save_ctx.summary.mime_hint,
    )?;

    // Acquire unlocked RAM-only device keypair (zero inline passphrases).
    let (device_id, resolved_keypair) = state.resolve_and_unlock_device_keypair(
        &session_handle,
        active_session_id,
        request.device_id.as_deref(),
        None,
        &op_registry,
    )?;
    continuity.verify_editable_with_step_up(state)?;
    if resolved_keypair.handle().is_purged() {
        return Err(DesktopError::SessionLocked(
            "desktop session locked while preparing force overwrite".to_owned(),
        ));
    }

    let (caller_user_id_str, _, _) =
        state.authenticated_session_device_snapshot(active_session_id)?;
    let caller_user_id = UserId::new(&caller_user_id_str)?;
    let dpop_api = state.api_client_for_keypair(&device_id, resolved_keypair.handle());
    let lock_policy = state.keystore_memory_lock_policy();

    let crypto_ws_id = veil_crypto::WorkspaceId::parse(&save_ctx.summary.workspace_id)?;
    let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
    let storage_ws_id = core_ws_id.to_storage_id()?;
    let resource_id = ResourceId::new(&save_ctx.summary.resource_id)?;

    // Capture local editor plaintext strictly in RAM across all 3 editors.
    let captured = capture_active_editor_plaintext(
        state,
        editor,
        lok_bridge,
        doc_id,
        active_session_id,
        markdown_content,
        &op_registry,
    )
    .await?;
    continuity.verify_editable_with_step_up(state)?;

    let (plaintext_len_u64, plaintext_sha256_bytes, plaintext_sha256_hex, plaintext_handle) =
        captured.plaintext_handle().with_lock(|buf| {
            let slice = buf.try_as_slice().map_err(DesktopError::from)?;
            if slice.len() > MAX_UPLOAD_PLAINTEXT_BYTES {
                return Err(DesktopError::InvalidInput(format!(
                    "document plaintext size ({} bytes) exceeds maximum allowed limit ({MAX_UPLOAD_PLAINTEXT_BYTES} bytes)",
                    slice.len()
                )));
            }
            let len_u64 = u64::try_from(slice.len()).unwrap_or(u64::MAX);
            let digest_bytes: [u8; 32] = Sha256::digest(slice).into();
            let digest_hex = hex::encode(digest_bytes);
            let zp = ZeroizingPlaintext::with_policy(slice, MemoryLockPolicy::NoLock)
                .map_err(DesktopError::from)?;
            let handle = op_registry.register_secret(zp);
            Ok::<(u64, [u8; 32], String, SharedSecretHandle<ZeroizingPlaintext>), DesktopError>((
                len_u64,
                digest_bytes,
                digest_hex,
                handle,
            ))
        })?;
    captured.plaintext_handle().purge_now();

    // .await #1: Re-fetch live server metadata & verify Editable capability.
    continuity.verify_editable_with_step_up(state)?;
    let retrieve_res = {
        let mut session_snapshot = snapshot_local_session(&session_handle)?;
        let res = ephemeral_retrieve_verified(
            &dpop_api,
            state.session_store(),
            &session_snapshot,
            state.pinned_capability_key_fingerprint(),
            &core_ws_id,
            &resource_id,
            &device_id,
            Some(CapabilityAccessMode::Editable),
            state.now(),
        )
        .await;
        session_snapshot.purge();
        res
    };
    continuity.verify_editable_with_step_up(state)?;
    let retrieved = retrieve_res.map_err(|err| {
        map_retrieve_server_error(
            err,
            "editable capability denied by server while overwriting document",
        )
    })?;
    if retrieved.capability_claim.claims.access_mode != CapabilityAccessMode::Editable {
        return Err(DesktopError::CapabilityDenied(
            "verified server capability claim is view_only; overwriting is forbidden".to_owned(),
        ));
    }

    // M-3: Fail closed before staging if remote watermark policy escalated or changed its label
    // while the tab was open; if mandatory watermark remains active, pre-verify `#44` attestation
    // for the fresh `claim_id` so committing the new claim keeps `WatermarkState` synchronized.
    let overwrite_claim = &retrieved.capability_claim.claims;
    if (overwrite_claim.watermark_required && !save_ctx.summary.watermark_required)
        || overwrite_claim.watermark_label != save_ctx.summary.watermark_label
    {
        return Err(DesktopError::SecurityPolicyViolation(
            "watermark policy changed remotely; reload or reopen the document before overwriting"
                .to_owned(),
        ));
    }
    let mut prepared_overwrite_watermark = if overwrite_claim.watermark_required {
        let candidate = CandidateWatermarkClaim {
            claim_id: overwrite_claim.claim_id,
            access_mode: overwrite_claim.access_mode,
            watermark_required: overwrite_claim.watermark_required,
            watermark_label: overwrite_claim.watermark_label.clone(),
            claim_expires_at: overwrite_claim.expires_at,
        };
        let prepared = state
            .watermark_state()
            .prepare_document_watermark_spec_for_claim(state, doc_id, &candidate, false)
            .await?;
        continuity.verify_editable_with_step_up(state)?;
        Some(prepared)
    } else {
        None
    };

    let is_workspace_wrapped = retrieved.workspace_wrapped_dek.is_some();
    if is_workspace_wrapped && retrieved.is_wkek_stale() {
        return Err(DesktopError::Server {
            status: 409,
            code: "WKEK_EPOCH_STALE".to_owned(),
            message: "workspace encryption keys are stale and must be refreshed before overwriting"
                .to_owned(),
            retry_after_seconds: None,
        });
    }
    if is_workspace_wrapped && !request.additional_recipient_users.is_empty() {
        return Err(DesktopError::InvalidInput(
            "additional_recipient_users is only valid for restricted per-device documents; team-pool documents inherit workspace membership via WKEK"
                .to_owned(),
        ));
    }

    let remote_key_version = retrieved.current_key_version;
    let remote_blob_name = OpaqueBlobName::parse(&retrieved.current_blob_id)?;
    let remote_blob_id = BlobId::new(remote_blob_name.as_str())?;
    let remote_blob_addr = BlobAddress::new(storage_ws_id.clone(), remote_blob_id);

    // .await #2: Mount blind storage backend.
    continuity.verify_editable_with_step_up(state)?;
    let backend = state.resolve_mounted_storage_backend(&core_ws_id).await?;
    continuity.verify_editable_with_step_up(state)?;

    // .await #3: Download latest remote document blob bounded by `READ_MAX_DOCUMENT_BLOB_BYTES`
    // to obtain `fresh_remote_blob_version` and encrypted `DocumentMetadata` for monotonic versioning.
    continuity.verify_editable_with_step_up(state)?;
    let remote_blob_obj = backend.get_blob(&remote_blob_addr).await?;
    continuity.verify_editable_with_step_up(state)?;
    let (remote_blob_bytes, remote_blob_meta) = remote_blob_obj
        .into_bytes_bounded(READ_MAX_DOCUMENT_BLOB_BYTES)
        .await?;
    continuity.verify_editable_with_step_up(state)?;
    let remote_blob_meta_id = remote_blob_meta.id;
    let fresh_remote_blob_version = remote_blob_meta.version;

    // .await #4: Fetch encrypted workspace manifest envelope & bytes (if present) BEFORE unwrapping keys.
    let overwrite_epoch_mode = if is_workspace_wrapped {
        EpochVerificationMode::ActiveWrite { require_pq: false }
    } else {
        EpochVerificationMode::ReadOnlyUnwrap
    };
    let mut manifest_env = match fetch_manifest_envelope_no_unwrap(
        state,
        &dpop_api,
        &session_handle,
        &core_ws_id,
        &storage_ws_id,
        &device_id,
        resolved_keypair.handle(),
        &op_registry,
        Some(backend.as_ref()),
        None,
        overwrite_epoch_mode,
        || continuity.verify_editable_with_step_up(state),
    )
    .await
    {
        Ok(env) => env,
        Err(err)
            if !is_workspace_wrapped
                && crate::draft_ipc::is_manifest_access_unavailable_error(&err) =>
        {
            None
        }
        Err(err) => return Err(err),
    };
    continuity.verify_editable_with_step_up(state)?;

    if is_workspace_wrapped {
        let Some(ref m_env) = manifest_env else {
            return Err(DesktopError::Config(
                "workspace manifest is required to overwrite a team-pool WKEK-wrapped document"
                    .to_owned(),
            ));
        };
        if m_env.is_wkek_stale {
            return Err(DesktopError::Server {
                status: 409,
                code: "WKEK_EPOCH_STALE".to_owned(),
                message:
                    "workspace encryption keys are stale and must be refreshed before overwriting"
                        .to_owned(),
                retry_after_seconds: None,
            });
        }
    }

    let manifest_blob_and_meta: Option<(Vec<u8>, veil_storage::BlobMetadata)> =
        if let Some(ref m_env) = manifest_env {
            continuity.verify_editable_with_step_up(state)?;
            let m_blob = backend.get_blob(&m_env.manifest_addr).await?;
            continuity.verify_editable_with_step_up(state)?;
            let pair = m_blob.into_bytes_bounded(MAX_MANIFEST_BLOB_BYTES).await?;
            continuity.verify_editable_with_step_up(state)?;
            Some(pair)
        } else {
            None
        };

    // Prefetch document & manifest commitment verification inputs BEFORE Crypto Block #1 so
    // verification executes strictly BEFORE unwrap/decrypt with ZERO `.await` while keys are live.
    let (local_ws_for_doc, doc_prefetched_inputs) =
        Box::pin(prefetch_blob_verification_inputs_desktop(
            state,
            &dpop_api,
            &session_handle,
            &core_ws_id,
            &retrieved,
            manifest_env
                .as_ref()
                .and_then(|m| m.verified_authority.as_ref()),
            || continuity.verify_editable_with_step_up(state),
        ))
        .await?;
    let local_doc_pin = local_ws_for_doc
        .as_ref()
        .and_then(|w| w.security_pin.resource_commitment_pin(resource_id.as_str()));
    let local_highest_wk_version = local_ws_for_doc
        .as_ref()
        .and_then(|w| w.security_pin.highest_wk_version);

    let manifest_prefetch_bundle = if let Some(ref m_env) = manifest_env {
        let (local_ws_m, m_prefetched) = Box::pin(prefetch_blob_verification_inputs_desktop(
            state,
            &dpop_api,
            &session_handle,
            &core_ws_id,
            &m_env.manifest_retrieved,
            m_env.verified_authority.as_ref(),
            || continuity.verify_editable_with_step_up(state),
        ))
        .await?;
        Some((local_ws_m, m_prefetched))
    } else {
        None
    };
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;

    let save_ts = state.now();

    // Synchronous Crypto Block #1 (ZERO `.await` while WKEK or DEK is live in RAM):
    // 1. Verify fetched doc + manifest commitments strictly BEFORE decryption.
    // 2. Unwrap remote DEK -> read remote `DocumentMetadata.version` -> compute monotonic `next_version`.
    // 3. Verify opened manifest revision -> heal live path & read tracked collaborators from manifest (if present).
    // 4. Decide Branch A vs Branch B; if Branch B, seal ciphertext under fresh `OpaqueBlobName::random()` while DEK is live.
    // 5. Purge ALL key & manifest handles + `scrub_stack_frame()`.
    let (
        doc_verified_pin,
        opened_manifest_pin,
        existing_cipher,
        remote_doc_wk_version,
        use_branch_a,
        updated_doc_version,
        updated_modified_at,
        manifest_tracked_collaborators,
        manifest_missing_err,
        branch_b_staged,
    ) = {
        let doc_outcome = verify_fetched_blob_commitment_sync(
            &core_ws_id,
            &resource_id,
            &remote_blob_bytes,
            &retrieved.current_blob_id,
            remote_blob_meta_id.as_str(),
            &retrieved,
            local_doc_pin,
            local_highest_wk_version,
            doc_prefetched_inputs.authority_chain.as_ref(),
            doc_prefetched_inputs.signer_roster_statements.as_deref(),
            None,
            false,
            state.require_blob_commitments(),
        )
        .map_err(DesktopError::from)?;

        let manifest_local_pin = manifest_prefetch_bundle.as_ref().and_then(|(ws, _)| {
            ws.as_ref().and_then(|w| {
                w.security_pin
                    .resource_commitment_pin(WORKSPACE_MANIFEST_RESOURCE_ID)
            })
        });
        let manifest_fetched_outcome =
            if let (Some(m_env), Some((m_bytes, m_meta)), Some((m_ws, m_prefetched))) = (
                manifest_env.as_ref(),
                manifest_blob_and_meta.as_ref(),
                manifest_prefetch_bundle.as_ref(),
            ) {
                let m_highest_wk = m_ws
                    .as_ref()
                    .and_then(|w| w.security_pin.highest_wk_version);
                Some(
                    verify_fetched_blob_commitment_sync(
                        &core_ws_id,
                        &manifest_res_id,
                        m_bytes,
                        &m_env.manifest_retrieved.current_blob_id,
                        m_meta.id.as_str(),
                        &m_env.manifest_retrieved,
                        manifest_local_pin,
                        m_highest_wk,
                        m_prefetched.authority_chain.as_ref(),
                        m_prefetched.signer_roster_statements.as_deref(),
                        m_env.verified_head_commitment.as_ref(),
                        false,
                        state.require_blob_commitments(),
                    )
                    .map_err(DesktopError::from)?,
                )
            } else {
                None
            };

        let unwrapped = unwrap_document_dek_sync(
            &core_ws_id,
            &crypto_ws_id,
            &resource_id,
            &device_id,
            &retrieved,
            manifest_env.as_ref(),
            manifest_blob_and_meta.as_ref().map(|(b, _)| b.as_slice()),
            manifest_fetched_outcome.as_ref(),
            manifest_local_pin,
            resolved_keypair.handle(),
            &op_registry,
            lock_policy,
        )?;
        let existing_cipher = unwrapped.cipher_suite;
        let remote_doc_wk_version = unwrapped.doc_wk_version;
        let observed_current_wk_version = unwrapped
            .current_wk_version
            .or(retrieved.current_wk_version);

        let remote_meta_res = unwrapped.dek_key_handle.with_lock(|key| {
            decrypt_sealed_blob_metadata(
                &crypto_ws_id,
                &remote_blob_name,
                key,
                resource_id.as_str().as_bytes(),
                Cursor::new(remote_blob_bytes.as_slice()),
            )
        });
        let remote_meta = match remote_meta_res {
            Ok(m) => m,
            Err(err) => {
                unwrapped.purge_now();
                return Err(err.into());
            }
        };
        let remote_meta_version = remote_meta.version;
        let remote_modified_at = remote_meta.modified_at;
        drop(remote_meta);

        // Inspect manifest (healed live path + legacy collaborator fallback), failing closed on
        // any decode, open, or revision rollback error and purging WKEK & manifest immediately.
        let mut healed_live_path: Option<String> = None;
        let mut tracked_collabs = BTreeSet::new();
        let mut manifest_missing_err: Option<DesktopError> = None;
        let mut opened_manifest_pin: Option<ResourceCommitmentPinV2> = None;
        if let (Some(m_env), Some((m_bytes, _)), Some(m_outcome)) = (
            manifest_env.as_ref(),
            manifest_blob_and_meta.as_ref(),
            manifest_fetched_outcome.as_ref(),
        ) {
            let enc = match EncryptedWorkspaceManifest::from_bytes(m_bytes) {
                Ok(enc) => enc,
                Err(err) => {
                    unwrapped.purge_now();
                    return Err(err.into());
                }
            };
            let (wkek_buf_handle, wkek_key_handle, _) = match unwrap_wkek_sync(
                m_env,
                &core_ws_id,
                &device_id,
                resolved_keypair.handle(),
                &op_registry,
                lock_policy,
            ) {
                Ok(handles) => handles,
                Err(err) => {
                    unwrapped.purge_now();
                    return Err(err);
                }
            };
            let manifest_open_res = wkek_key_handle
                .with_lock(|key| enc.open(&crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT));
            let manifest_step_res = match manifest_open_res {
                Ok(manifest) => {
                    let mh = op_registry.register_secret(manifest);
                    let hint_path = save_ctx
                        .metadata_handle
                        .with_lock(|m| m.virtual_path.clone());
                    let step_res = mh.with_lock(|m| {
                        let pin = verify_opened_manifest_commitment_sync(
                            &core_ws_id,
                            m.revision,
                            m_outcome.expected_server_revision,
                            &m_outcome.blob_sha256_hex,
                            m_outcome.commitment_authority_seq,
                            Some(m_env.wk_version),
                            manifest_local_pin,
                        )
                        .map_err(DesktopError::from)?;
                        let path_res = resolve_live_manifest_path_in_manifest(
                            m,
                            &remote_blob_name,
                            resource_id.as_str(),
                            Some(hint_path.as_str()),
                        );
                        let collabs = if !is_workspace_wrapped
                            && retrieved.active_recipient_user_ids.is_empty()
                        {
                            parse_manifest_shares(m, resource_id.as_str())
                        } else {
                            BTreeSet::new()
                        };
                        Ok::<
                            (
                                ResourceCommitmentPinV2,
                                Result<String, DesktopError>,
                                BTreeSet<String>,
                            ),
                            DesktopError,
                        >((pin, path_res, collabs))
                    });
                    mh.purge_now();
                    step_res
                }
                Err(err) => Err(err.into()),
            };
            wkek_key_handle.purge_now();
            wkek_buf_handle.purge_now();
            scrub_stack_frame();
            match manifest_step_res {
                Ok((pin, path_res, collabs)) => {
                    opened_manifest_pin = Some(pin);
                    tracked_collabs = collabs;
                    match path_res {
                        Ok(live_path) => {
                            healed_live_path = Some(live_path);
                        }
                        Err(err) => {
                            manifest_missing_err = Some(err);
                        }
                    }
                }
                Err(err) => {
                    unwrapped.purge_now();
                    return Err(err);
                }
            }
        }

        // Update local DocumentMetadata with strictly monotonic `next_version = max(local, remote) + 1`.
        let (updated_doc_version, updated_modified_at) =
            save_ctx.metadata_handle.with_lock(|meta| {
                if let Some(ref live_path) = healed_live_path {
                    meta.virtual_path.clone_from(live_path);
                    leaf_filename_from_virtual_path(live_path)
                        .clone_into(&mut meta.original_filename);
                }
                let next_version = meta.version.max(remote_meta_version).saturating_add(1);
                let effective_save_ts = save_ts.max(meta.created_at).max(remote_modified_at);
                meta.version = next_version;
                meta.modified_at = effective_save_ts;
                meta.plaintext_size = Some(plaintext_len_u64);
                (meta.version, meta.modified_at)
            });

        let wk_advanced = match (remote_doc_wk_version, observed_current_wk_version) {
            (Some(doc_wk), Some(latest_wk)) => latest_wk > doc_wk,
            _ => false,
        };
        // Under Story 4, standard Branch B saves allocate a fresh `OpaqueBlobName::random()` while
        // keeping `key_version` unchanged, so dispatch Branch A strictly on key_version or wrapping
        // mode changes (NOT `current_blob_id` changes).
        let remote_key_or_mode_changed = remote_key_version != save_ctx.summary.key_version
            || save_ctx.is_workspace_wrapped != is_workspace_wrapped
            || save_ctx.wrapped_wk_version != remote_doc_wk_version;

        let use_branch_a = remote_key_or_mode_changed
            || wk_advanced
            || request
                .cipher_suite
                .is_some_and(|requested| requested != existing_cipher)
            || !request.additional_recipient_users.is_empty()
            || editor_io
                .save_policy()
                .should_rotate(false, updated_doc_version);

        let branch_b_staged = if use_branch_a || manifest_missing_err.is_some() {
            None
        } else {
            let branch_b_new_blob_name = OpaqueBlobName::random();
            let mut sealed_ct = Vec::new();
            let seal_res = save_ctx.metadata_handle.with_lock(|meta| {
                unwrapped.dek_key_handle.with_lock(|key| {
                    plaintext_handle.with_lock(|pt| {
                        let slice = pt.try_as_slice().map_err(DesktopError::from)?;
                        seal_blob_stream(
                            &crypto_ws_id,
                            &branch_b_new_blob_name,
                            meta,
                            existing_cipher,
                            key,
                            resource_id.as_str().as_bytes(),
                            DEFAULT_CHUNK_SIZE,
                            Cursor::new(slice),
                            &mut sealed_ct,
                        )
                        .map_err(DesktopError::from)
                    })
                })
            });
            if let Err(err) = seal_res {
                unwrapped.purge_now();
                return Err(err);
            }
            if sealed_ct.len() > CREATE_MAX_DOCUMENT_BLOB_BYTES {
                unwrapped.purge_now();
                return Err(DesktopError::InvalidInput(format!(
                    "encrypted document blob exceeds maximum size of {CREATE_MAX_DOCUMENT_BLOB_BYTES} bytes"
                )));
            }
            Some((branch_b_new_blob_name, sealed_ct))
        };

        unwrapped.purge_now();
        (
            doc_outcome.verified_commitment_pin,
            opened_manifest_pin,
            existing_cipher,
            remote_doc_wk_version,
            use_branch_a,
            updated_doc_version,
            updated_modified_at,
            tracked_collabs,
            manifest_missing_err,
            branch_b_staged,
        )
    };

    // Persist verified doc & manifest commitment pins via `spawn_blocking` (ZERO DEK/WKEK in RAM).
    if let Some(doc_pin) = doc_verified_pin {
        continuity.verify_editable_with_step_up(state)?;
        let persist_res = persist_resource_commitment_pin_blocking(
            state.session_store(),
            &core_ws_id,
            resource_id.as_str(),
            doc_pin,
            None,
            save_ts,
        )
        .await;
        continuity.verify_editable_with_step_up(state)?;
        persist_res?;
    }
    if let (Some(m_pin), Some(m_env)) = (opened_manifest_pin, manifest_env.as_ref()) {
        continuity.verify_editable_with_step_up(state)?;
        let persist_res = persist_resource_commitment_pin_blocking(
            state.session_store(),
            &core_ws_id,
            WORKSPACE_MANIFEST_RESOURCE_ID,
            m_pin,
            Some(m_env.manifest_addr.blob_id.as_str().to_owned()),
            save_ts,
        )
        .await;
        continuity.verify_editable_with_step_up(state)?;
        persist_res?;
    }

    // H-1: Fail closed strictly BEFORE Branch A/B dispatch if the document was deleted from
    // `WorkspaceManifest` (preserving `manifest_env == None` for share-only restricted users).
    if let Some(err) = manifest_missing_err {
        return Err(err);
    }

    // Execute Branch A (Key Rotation) or Branch B (Fresh-Blob IfNotExists + Commitment CAS) with ZERO DEK/WKEK across `.await`.
    let (
        committed_blob_name,
        committed_blob_meta,
        final_key_version,
        final_cipher,
        final_wk_version,
        ciphertext_bytes,
        revoked_previous_envelopes,
        stored_new_envelopes,
        manifest_revision,
        overwrite_branch,
    ) = if use_branch_a {
        // -------------------------------------------------------------------
        // Branch A: Fresh DEK + OpaqueBlobName::random() + POST /v1/keys/rotate CAS
        // -------------------------------------------------------------------
        // M-5: Branch A updates and re-seals `WorkspaceManifest` whenever `manifest_env` is
        // present (including restricted docs). Fail closed BEFORE staging if WKEK is stale.
        if manifest_env.as_ref().is_some_and(|m| m.is_wkek_stale) {
            return Err(DesktopError::Server {
                status: 409,
                code: "WKEK_EPOCH_STALE".to_owned(),
                message:
                    "workspace encryption keys are stale and must be refreshed before overwriting"
                        .to_owned(),
                retry_after_seconds: None,
            });
        }
        let new_key_version = remote_key_version.checked_add(1).ok_or_else(|| {
            DesktopError::InvalidInput("resource key_version overflow during overwrite".to_owned())
        })?;
        let new_cipher = request.cipher_suite.unwrap_or(existing_cipher);

        if is_workspace_wrapped
            && let Some(ref m_env) = manifest_env
            && let Some(prev_wk) = remote_doc_wk_version
            && m_env.wk_version < prev_wk
        {
            return Err(DesktopError::Conflict(format!(
                "unlocked workspace wk_version {} is older than document wk_version {prev_wk}",
                m_env.wk_version
            )));
        }

        // Collect signed-roster-verified recipient pubkeys (restricted documents ONLY) BEFORE
        // generating a fresh DEK, enforcing `StrictPqHybrid` posture & H-7 authority verification.
        let (target_recipients, surviving_collaborators, overwrite_require_pq) =
            if is_workspace_wrapped {
                (
                    Vec::new(),
                    BTreeSet::new(),
                    manifest_env.as_ref().is_some_and(|m| m.strict_pq_posture),
                )
            } else {
                let tracked_collaborators: BTreeSet<String> =
                    if retrieved.active_recipient_user_ids.is_empty() {
                        manifest_tracked_collaborators
                    } else {
                        retrieved
                            .active_recipient_user_ids
                            .iter()
                            .cloned()
                            .collect()
                    };

                continuity.verify_editable_with_step_up(state)?;
                let (recipients, surviving, effective_require_pq) =
                    collect_target_device_pubkeys_with_guard(
                        state,
                        &dpop_api,
                        &session_handle,
                        &core_ws_id,
                        Some(&resource_id),
                        &device_id,
                        &request.additional_recipient_users,
                        &tracked_collaborators,
                        manifest_env
                            .as_ref()
                            .and_then(|m| m.verified_authority.as_ref()),
                        manifest_env.as_ref().is_some_and(|m| m.strict_pq_posture),
                        || continuity.verify_editable_with_step_up(state),
                    )
                    .await?;
                continuity.verify_editable_with_step_up(state)?;

                if recipients.is_empty() {
                    return Err(DesktopError::Config(
                        "no active enrolled devices available to wrap key envelopes".to_owned(),
                    ));
                }
                (recipients, surviving, effective_require_pq)
            };

        // Synchronous Crypto Block #2 (ZERO `.await` while new DEK or WKEK is live in RAM):
        let new_blob_name = OpaqueBlobName::random();
        let new_blob_id = BlobId::new(new_blob_name.as_str())?;
        let new_blob_addr = BlobAddress::new(storage_ws_id.clone(), new_blob_id);

        let (
            rotated_ciphertext,
            ct_len,
            rotated_envelopes,
            rotated_workspace_dek,
            target_wk_version,
        ) = {
            let new_dek_buf = generate_symmetric_key(lock_policy)?;
            let new_dek_key = match new_dek_buf
                .try_clone()
                .and_then(PayloadKey::from_secret_buffer)
            {
                Ok(key) => key,
                Err(err) => {
                    drop(new_dek_buf);
                    scrub_stack_frame();
                    return Err(err.into());
                }
            };
            let new_dek_buf_handle = op_registry.register_secret(new_dek_buf);
            let new_dek_key_handle = op_registry.register_secret(new_dek_key);

            let mut rotated_ct = Vec::new();
            let seal_res = save_ctx.metadata_handle.with_lock(|meta| {
                new_dek_key_handle.with_lock(|key| {
                    plaintext_handle.with_lock(|pt| {
                        let slice = pt.try_as_slice().map_err(DesktopError::from)?;
                        seal_blob_stream(
                            &crypto_ws_id,
                            &new_blob_name,
                            meta,
                            new_cipher,
                            key,
                            resource_id.as_str().as_bytes(),
                            DEFAULT_CHUNK_SIZE,
                            Cursor::new(slice),
                            &mut rotated_ct,
                        )
                        .map_err(DesktopError::from)
                    })
                })
            });
            new_dek_key_handle.purge_now();
            if let Err(err) = seal_res {
                new_dek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(err);
            }
            if rotated_ct.len() > CREATE_MAX_DOCUMENT_BLOB_BYTES {
                new_dek_buf_handle.purge_now();
                scrub_stack_frame();
                return Err(DesktopError::InvalidInput(format!(
                    "encrypted document blob exceeds maximum size of {CREATE_MAX_DOCUMENT_BLOB_BYTES} bytes"
                )));
            }
            let ct_len = u64::try_from(rotated_ct.len()).unwrap_or(u64::MAX);

            let wrap_res: Result<_, DesktopError> = (|| {
                if is_workspace_wrapped {
                    let m_env = manifest_env.as_ref().ok_or_else(|| {
                        DesktopError::Config(
                            "workspace manifest is required to rotate a team-pool WKEK-wrapped document"
                                .to_owned(),
                        )
                    })?;
                    let (wkek_buf_handle, wkek_key_handle, manifest_cipher) = unwrap_wkek_sync(
                        m_env,
                        &core_ws_id,
                        &device_id,
                        resolved_keypair.handle(),
                        &op_registry,
                        lock_policy,
                    )?;
                    wkek_key_handle.purge_now();
                    let wwd_res = new_dek_buf_handle.with_lock(|dek| {
                        wkek_buf_handle.with_lock(|wkek| {
                            wrap_dek_with_workspace_key_for_server(
                                dek,
                                wkek,
                                core_ws_id.as_str(),
                                resource_id.as_str(),
                                manifest_cipher,
                                new_cipher,
                                m_env.wk_version,
                                new_key_version,
                            )
                        })
                    });
                    wkek_buf_handle.purge_now();
                    wwd_res
                        .map(|wwd| (Vec::new(), Some(wwd), Some(m_env.wk_version)))
                        .map_err(DesktopError::from)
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
                                overwrite_require_pq,
                            )
                        })?;
                        envelopes.push(wrapped);
                    }
                    Ok((envelopes, None, None))
                }
            })();

            new_dek_buf_handle.purge_now();
            scrub_stack_frame();

            let (envelopes, wwd, target_wk) = wrap_res?;
            (rotated_ct, ct_len, envelopes, wwd, target_wk)
        };

        // Resolve caller commitment signer coords & build signed BlobFreshnessCommitment BEFORE staging.
        let new_blob_sha256 = sha256_bytes(&rotated_ciphertext);
        let (local_ws_for_ow_a, caller_coords_a) = resolve_caller_commitment_signer_coords_desktop(
            state,
            &dpop_api,
            &session_handle,
            &core_ws_id,
            &device_id,
            resolved_keypair.handle(),
            manifest_env
                .as_ref()
                .and_then(|m| m.verified_authority.as_ref()),
            !retrieved.has_any_blob_commitment_field(),
            save_ts,
            || continuity.verify_editable_with_step_up(state),
        )
        .await?;
        let rotate_blob_commitment: Option<(
            BlobFreshnessCommitmentInputDto,
            SignedBlobFreshnessCommitment,
            ResourceCommitmentPinV2,
        )> = if let Some(coords) = caller_coords_a {
            let (_, expected_rev, new_doc_rev, prev_sha) =
                compute_next_doc_commitment_transition(&retrieved, new_key_version)?;
            let signed = build_signed_blob_commitment(
                resolved_keypair.handle(),
                &core_ws_id,
                &resource_id,
                new_key_version,
                new_doc_rev,
                new_blob_name.as_str(),
                new_blob_sha256,
                prev_sha,
                caller_user_id.as_str(),
                &device_id,
                coords,
            )
            .map_err(DesktopError::from)?;
            let dto = BlobFreshnessCommitmentInputDto::from_signed(&signed, expected_rev);
            let pin = ResourceCommitmentPinV2 {
                highest_revision: new_doc_rev,
                last_blob_sha256_hex: hex::encode(new_blob_sha256),
                last_commitment_authority_seq: Some(signed.authority_seq),
                last_key_version: Some(new_key_version),
            };
            Some((dto, signed, pin))
        } else {
            if retrieved.has_any_blob_commitment_field()
                || local_ws_for_ow_a
                    .as_ref()
                    .is_some_and(|w| w.security_pin.has_any_signed_pin())
            {
                return Err(DesktopError::security_verification(
                    ERR_BLOB_ROLLBACK_DETECTED,
                    "cannot submit unsigned force-overwrite rotation on a signed workspace or committed document".to_owned(),
                ));
            }
            None
        };

        // Step A1: Stage rotated blob atomically via `WriteCondition::IfNotExists`.
        continuity.verify_editable_with_step_up(state)?;
        state.watermark_state().ensure_document_watermark_verified(
            state,
            doc_id,
            Some(active_session_id),
            false,
        )?;
        let committed_meta = backend
            .put_blob_atomic(
                &new_blob_addr,
                BlobStream::from_bytes(rotated_ciphertext),
                WriteCondition::IfNotExists,
            )
            .await?;

        if let Err(err) = continuity.verify_editable_with_step_up(state) {
            rollback_uncommitted_blob(
                backend.as_ref(),
                &new_blob_addr,
                &committed_meta.version,
                None,
            )
            .await;
            return Err(err);
        }

        // Step A2: Submit `POST /v1/keys/rotate` with CAS `expected_current_key_version` & signed commitment.
        let rotate_res = {
            let mut session_snapshot = match snapshot_local_session(&session_handle) {
                Ok(snap) => snap,
                Err(err) => {
                    rollback_uncommitted_blob(
                        backend.as_ref(),
                        &new_blob_addr,
                        &committed_meta.version,
                        None,
                    )
                    .await;
                    return Err(err);
                }
            };
            let res = if let Some(ref wwd) = rotated_workspace_dek {
                dpop_api
                    .rotate_workspace_wrapped_dek_with_blob_commitment(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &core_ws_id,
                        &resource_id,
                        new_blob_name.as_str(),
                        new_key_version,
                        Some(remote_key_version),
                        &device_id,
                        wwd,
                        rotate_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                    )
                    .await
            } else {
                dpop_api
                    .rotate_keys_checked_with_blob_commitment(
                        &session_snapshot.access_token,
                        session_snapshot.step_up_token.as_ref(),
                        &core_ws_id,
                        &resource_id,
                        new_blob_name.as_str(),
                        new_key_version,
                        Some(remote_key_version),
                        &device_id,
                        &rotated_envelopes,
                        overwrite_require_pq,
                        None,
                        rotate_blob_commitment.as_ref().map(|(dto, _, _)| dto),
                    )
                    .await
            };
            session_snapshot.purge();
            res
        };

        let rotate_resp = match rotate_res {
            Ok(resp) => resp,
            Err(cli_err) => {
                if cli_err.is_definitive_server_rejection() {
                    rollback_uncommitted_blob(
                        backend.as_ref(),
                        &new_blob_addr,
                        &committed_meta.version,
                        None,
                    )
                    .await;
                } else {
                    tracing::warn!(
                        workspace_id = %core_ws_id,
                        resource_id = %resource_id,
                        opaque_blob_id = %new_blob_name,
                        "preserving staged rotated blob after ambiguous server rotation outcome"
                    );
                }
                return Err(match cli_err {
                    CliError::Server {
                        status: 409,
                        ref code,
                        ref message,
                        ..
                    } if code == "KEY_VERSION_CONFLICT"
                        || code == "STALE_WORKSPACE_KEY_VERSION"
                        || code == ERR_COMMITMENT_CONFLICT =>
                    {
                        DesktopError::Conflict(message.clone())
                    }
                    other => map_dpop_missing_to_vault_locked(other),
                });
            }
        };

        let expected_rotate_rev = rotate_blob_commitment
            .as_ref()
            .map_or(u64::from(new_key_version.max(1)), |(_, s, _)| s.revision);
        let _verified_rotate_pin = verify_key_rotate_response(
            &core_ws_id,
            &resource_id,
            &rotate_resp,
            new_blob_name.as_str(),
            new_key_version,
            expected_rotate_rev,
            &new_blob_sha256,
            rotate_blob_commitment.as_ref().map(|(_, s, _)| s),
        )
        .map_err(DesktopError::from)?;

        if let Some((_, _, new_doc_pin)) = rotate_blob_commitment
            && let Err(persist_err) = persist_resource_commitment_pin_blocking(
                state.session_store(),
                &core_ws_id,
                resource_id.as_str(),
                new_doc_pin,
                None,
                save_ts,
            )
            .await
        {
            tracing::warn!(
                workspace_id = %core_ws_id,
                resource_id = %resource_id,
                error = %persist_err,
                "post-commit document commitment pin persistence failed after force-overwrite rotation"
            );
        }

        if let Err(err) = continuity.verify_session_and_display(state) {
            // Server rotation already committed; best-effort delete obsolete `.vdraft`
            // (guarded by `initial_logout_epoch`) before failing closed.
            let _ = state
                .delete_local_draft_async_best_effort(
                    &caller_user_id,
                    &device_id,
                    &core_ws_id,
                    &resource_id,
                    initial_logout_epoch,
                )
                .await;
            return Err(err);
        }
        let committed_wk_version = rotate_resp.wk_version.or(target_wk_version);

        // Step A3: Update `WorkspaceManifest` via zero-await CAS retry (do NOT delete committed
        // `new_blob_addr` if manifest update fails after server key rotation committed).
        let updated_manifest_rev = if let Some(ref mut m_env) = manifest_env {
            let hint_virtual_path = save_ctx
                .metadata_handle
                .with_lock(|m| m.virtual_path.clone());
            let mut committed_live_path: Option<String> = None;
            let rev = match Box::pin(update_workspace_manifest_zero_await_cas(
                state,
                &dpop_api,
                &session_handle,
                backend.as_ref(),
                &op_registry,
                &core_ws_id,
                &crypto_ws_id,
                &device_id,
                resolved_keypair.handle(),
                m_env,
                lock_policy,
                save_ts,
                || continuity.verify_session_and_display(state),
                |manifest| {
                    let live_path = resolve_live_manifest_path_in_manifest(
                        manifest,
                        &remote_blob_name,
                        resource_id.as_str(),
                        Some(hint_virtual_path.as_str()),
                    )?;
                    manifest.record_entry(&live_path, new_blob_name.clone())?;
                    manifest.custom_attributes.insert(
                        manifest_resource_attr_key(&live_path),
                        resource_id.as_str().to_owned(),
                    );
                    if !is_workspace_wrapped {
                        set_manifest_shares(
                            manifest,
                            resource_id.as_str(),
                            &surviving_collaborators,
                        );
                    }
                    committed_live_path = Some(live_path);
                    Ok(())
                },
            ))
            .await
            {
                Ok(rev) => rev,
                Err(manifest_err) => {
                    // Server rotation already committed; synchronize local `ActiveDocumentSession`
                    // and editor/LOK saved state to the rotated blob + key_version and clear stale
                    // `.vdraft` before returning `Err` (matching `editor_io.rs:2389-2419`).
                    if let Ok(next_plaintext) = plaintext_handle.with_lock(|pt| pt.try_clone()) {
                        let next_meta = save_ctx.metadata_handle.with_lock(|m| m.clone());
                        if state
                            .commit_saved_document_state_with_continuity(
                                active_session_id,
                                doc_id,
                                initial_switch_epoch,
                                Some(initial_display_purge_epoch),
                                continuity.initial_display_guard.as_ref(),
                                SavedDocumentCommit {
                                    opaque_blob_id: new_blob_name.as_str().to_owned(),
                                    blob_version: committed_meta.version.clone(),
                                    key_version: rotate_resp.current_key_version,
                                    cipher_suite: new_cipher.as_str().to_owned(),
                                    is_workspace_wrapped,
                                    wrapped_wk_version: committed_wk_version,
                                    metadata: next_meta,
                                    plaintext: next_plaintext,
                                    plaintext_bytes: plaintext_len_u64,
                                    plaintext_sha256: plaintext_sha256_hex.clone(),
                                    claim_expires_at: overwrite_claim.expires_at,
                                    claim_update: Some(SavedDocumentClaimUpdate {
                                        claim_id: overwrite_claim.claim_id,
                                        server_key_id: overwrite_claim.server_key_id.clone(),
                                        watermark_required: overwrite_claim.watermark_required,
                                        watermark_label: overwrite_claim.watermark_label.clone(),
                                    }),
                                },
                            )
                            .is_ok()
                        {
                            if let Some(prepared_wm) = prepared_overwrite_watermark.take() {
                                let _ = state
                                    .watermark_state()
                                    .commit_prepared_document_watermark(state, prepared_wm);
                            }
                            match &captured {
                                CapturedEditorSource::BasicOrWiki { saved_revision, .. } => {
                                    let _ = editor.mark_session_saved(
                                        doc_id,
                                        active_session_id,
                                        *saved_revision,
                                        updated_modified_at,
                                    );
                                }
                                CapturedEditorSource::Lok {
                                    edit_revision,
                                    session_epoch,
                                    owner_session_id,
                                    ..
                                } => {
                                    lok_bridge.mark_session_saved_if_revision_matches(
                                        doc_id,
                                        *owner_session_id,
                                        *session_epoch,
                                        *edit_revision,
                                        plaintext_sha256_bytes,
                                    );
                                }
                            }
                        }
                    }
                    let _ = state
                        .delete_local_draft_async_best_effort(
                            &caller_user_id,
                            &device_id,
                            &core_ws_id,
                            &resource_id,
                            initial_logout_epoch,
                        )
                        .await;
                    tracing::warn!(
                        workspace_id = %core_ws_id,
                        resource_id = %resource_id,
                        new_blob_id = %new_blob_name,
                        key_version = rotate_resp.current_key_version,
                        error = %manifest_err,
                        "workspace manifest update failed after force-overwrite key rotation commit; local editor session synchronized to rotated state"
                    );
                    return Err(manifest_err);
                }
            };

            if let Some(live_path) = committed_live_path {
                let live_leaf = leaf_filename_from_virtual_path(&live_path).to_owned();
                save_ctx.metadata_handle.with_lock(|meta| {
                    meta.virtual_path.clone_from(&live_path);
                    meta.original_filename.clone_from(&live_leaf);
                });
            }
            Some(rev)
        } else {
            None
        };

        // Step A4: ONLY AFTER server commit + manifest update succeed, delete superseded remote blob.
        if let Err(err) = continuity.verify_session_and_display(state) {
            let _ = state
                .delete_local_draft_async_best_effort(
                    &caller_user_id,
                    &device_id,
                    &core_ws_id,
                    &resource_id,
                    initial_logout_epoch,
                )
                .await;
            return Err(err);
        }
        if let Err(del_err) = backend
            .delete_blob(&remote_blob_addr, Some(&fresh_remote_blob_version))
            .await
        {
            tracing::warn!(
                workspace_id = %core_ws_id,
                resource_id = %resource_id,
                old_blob_id = %remote_blob_name,
                error = %del_err,
                "superseded old blob deletion failed after force-overwrite rotation commit"
            );
        }

        (
            new_blob_name,
            committed_meta,
            rotate_resp.current_key_version,
            new_cipher,
            committed_wk_version,
            ct_len,
            rotate_resp.revoked_previous_envelopes,
            rotate_resp.stored_new_envelopes,
            updated_manifest_rev,
            "key_rotation".to_owned(),
        )
    } else {
        // -------------------------------------------------------------------
        // Branch B: Crash-Safe Fresh-Blob Overwrite + POST .../commitment CAS
        // (Preserves `overwrite_branch: "in_place_if_match"` IPC wire tag!)
        // -------------------------------------------------------------------
        if manifest_env.as_ref().is_some_and(|m| m.is_wkek_stale) {
            return Err(DesktopError::Server {
                status: 409,
                code: "WKEK_EPOCH_STALE".to_owned(),
                message:
                    "workspace encryption keys are stale and must be refreshed before overwriting"
                        .to_owned(),
                retry_after_seconds: None,
            });
        }
        let (new_blob_name, sealed_ct) = branch_b_staged.ok_or_else(|| {
            DesktopError::Runtime("missing sealed ciphertext for Branch B overwrite".to_owned())
        })?;
        let new_blob_id = BlobId::new(new_blob_name.as_str())?;
        let new_blob_addr = BlobAddress::new(storage_ws_id.clone(), new_blob_id);
        let ct_len = u64::try_from(sealed_ct.len()).unwrap_or(u64::MAX);
        let new_blob_sha256 = sha256_bytes(&sealed_ct);

        let (local_ws_for_ow_b, caller_coords_b) = resolve_caller_commitment_signer_coords_desktop(
            state,
            &dpop_api,
            &session_handle,
            &core_ws_id,
            &device_id,
            resolved_keypair.handle(),
            manifest_env
                .as_ref()
                .and_then(|m| m.verified_authority.as_ref()),
            !retrieved.has_any_blob_commitment_field(),
            save_ts,
            || continuity.verify_editable_with_step_up(state),
        )
        .await?;

        let (commit_req, signed_commitment, target_doc_rev) = if let Some(coords) = caller_coords_b
        {
            let (expected_sha_hex, expected_rev, new_doc_rev, prev_sha) =
                compute_next_doc_commitment_transition(&retrieved, remote_key_version)?;
            let signed = build_signed_blob_commitment(
                resolved_keypair.handle(),
                &core_ws_id,
                &resource_id,
                remote_key_version,
                new_doc_rev,
                new_blob_name.as_str(),
                new_blob_sha256,
                prev_sha,
                caller_user_id.as_str(),
                &device_id,
                coords,
            )
            .map_err(DesktopError::from)?;
            (
                CommitResourceBlobRequestDto::signed(
                    remote_blob_name.as_str(),
                    remote_key_version,
                    expected_sha_hex,
                    expected_rev,
                    &signed,
                ),
                Some(signed),
                new_doc_rev,
            )
        } else {
            if retrieved.has_any_blob_commitment_field()
                || local_ws_for_ow_b
                    .as_ref()
                    .is_some_and(|w| w.security_pin.has_any_signed_pin())
            {
                return Err(DesktopError::security_verification(
                        ERR_BLOB_ROLLBACK_DETECTED,
                        "cannot submit unsigned force-overwrite commit on a signed workspace or committed document".to_owned(),
                    ));
            }
            (
                CommitResourceBlobRequestDto::legacy_unsigned_cas(
                    remote_blob_name.as_str(),
                    remote_key_version,
                    new_blob_name.as_str(),
                ),
                None,
                u64::from(remote_key_version.max(1)),
            )
        };

        continuity.verify_editable_with_step_up(state)?;
        state.watermark_state().ensure_document_watermark_verified(
            state,
            doc_id,
            Some(active_session_id),
            false,
        )?;

        // Step B1: Stage fresh immutable blob (`WriteCondition::IfNotExists`).
        let committed_meta = backend
            .put_blob_atomic(
                &new_blob_addr,
                BlobStream::from_bytes(sealed_ct),
                WriteCondition::IfNotExists,
            )
            .await?;

        if let Err(err) = continuity.verify_editable_with_step_up(state) {
            rollback_uncommitted_blob(
                backend.as_ref(),
                &new_blob_addr,
                &committed_meta.version,
                None,
            )
            .await;
            return Err(err);
        }

        // Step B2: Atomic `POST /v1/workspaces/{ws}/resources/{res}/commitment` CAS.
        let commit_outcome = {
            let mut session_snapshot = match snapshot_local_session(&session_handle) {
                Ok(snap) => snap,
                Err(err) => {
                    rollback_uncommitted_blob(
                        backend.as_ref(),
                        &new_blob_addr,
                        &committed_meta.version,
                        None,
                    )
                    .await;
                    return Err(err);
                }
            };
            let res = dpop_api
                .commit_resource_blob(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &core_ws_id,
                    &resource_id,
                    &commit_req,
                )
                .await;
            session_snapshot.purge();
            res
        };
        let committed_resp = match commit_outcome {
            Ok(resp) => resp,
            Err(cli_err) => {
                if cli_err.is_definitive_server_rejection() {
                    rollback_uncommitted_blob(
                        backend.as_ref(),
                        &new_blob_addr,
                        &committed_meta.version,
                        None,
                    )
                    .await;
                } else {
                    tracing::warn!(
                        workspace_id = %core_ws_id,
                        resource_id = %resource_id,
                        opaque_blob_id = %new_blob_name,
                        "preserving staged overwrite blob after ambiguous server commitment CAS outcome"
                    );
                }
                return Err(match cli_err {
                    CliError::Server {
                        status: 409,
                        ref code,
                        ref message,
                        ..
                    } if code == ERR_COMMITMENT_CONFLICT => DesktopError::Conflict(message.clone()),
                    other => map_dpop_missing_to_vault_locked(other),
                });
            }
        };

        let committed_doc_pin = verify_commit_resource_blob_response(
            &core_ws_id,
            &resource_id,
            &committed_resp,
            new_blob_name.as_str(),
            remote_key_version,
            target_doc_rev,
            &new_blob_sha256,
            signed_commitment.as_ref(),
        )
        .map_err(DesktopError::from)?;
        if signed_commitment.is_some()
            && let Err(persist_err) = persist_resource_commitment_pin_blocking(
                state.session_store(),
                &core_ws_id,
                resource_id.as_str(),
                committed_doc_pin,
                None,
                save_ts,
            )
            .await
        {
            tracing::warn!(
                workspace_id = %core_ws_id,
                resource_id = %resource_id,
                error = %persist_err,
                "post-commit document commitment pin persistence failed after force-overwrite Branch B CAS"
            );
        }

        if let Err(err) = continuity.verify_session_and_display(state) {
            let _ = state
                .delete_local_draft_async_best_effort(
                    &caller_user_id,
                    &device_id,
                    &core_ws_id,
                    &resource_id,
                    initial_logout_epoch,
                )
                .await;
            return Err(err);
        }

        // Step B3: Update `WorkspaceManifest` via zero-await CAS retry when accessible.
        let updated_manifest_rev = if let Some(ref mut m_env) = manifest_env {
            let hint_virtual_path = save_ctx
                .metadata_handle
                .with_lock(|m| m.virtual_path.clone());
            let mut committed_live_path: Option<String> = None;
            let rev = match Box::pin(update_workspace_manifest_zero_await_cas(
                state,
                &dpop_api,
                &session_handle,
                backend.as_ref(),
                &op_registry,
                &core_ws_id,
                &crypto_ws_id,
                &device_id,
                resolved_keypair.handle(),
                m_env,
                lock_policy,
                save_ts,
                || continuity.verify_session_and_display(state),
                |manifest| {
                    let live_path = resolve_live_manifest_path_in_manifest(
                        manifest,
                        &remote_blob_name,
                        resource_id.as_str(),
                        Some(hint_virtual_path.as_str()),
                    )?;
                    manifest.record_entry(&live_path, new_blob_name.clone())?;
                    manifest.custom_attributes.insert(
                        manifest_resource_attr_key(&live_path),
                        resource_id.as_str().to_owned(),
                    );
                    committed_live_path = Some(live_path);
                    Ok(())
                },
            ))
            .await
            {
                Ok(rev) => rev,
                Err(manifest_err) => {
                    if let Ok(next_plaintext) = plaintext_handle.with_lock(|pt| pt.try_clone()) {
                        let next_meta = save_ctx.metadata_handle.with_lock(|m| m.clone());
                        if state
                            .commit_saved_document_state_with_continuity(
                                active_session_id,
                                doc_id,
                                initial_switch_epoch,
                                Some(initial_display_purge_epoch),
                                continuity.initial_display_guard.as_ref(),
                                SavedDocumentCommit {
                                    opaque_blob_id: new_blob_name.as_str().to_owned(),
                                    blob_version: committed_meta.version.clone(),
                                    key_version: remote_key_version,
                                    cipher_suite: existing_cipher.as_str().to_owned(),
                                    is_workspace_wrapped,
                                    wrapped_wk_version: remote_doc_wk_version,
                                    metadata: next_meta,
                                    plaintext: next_plaintext,
                                    plaintext_bytes: plaintext_len_u64,
                                    plaintext_sha256: plaintext_sha256_hex.clone(),
                                    claim_expires_at: overwrite_claim.expires_at,
                                    claim_update: Some(SavedDocumentClaimUpdate {
                                        claim_id: overwrite_claim.claim_id,
                                        server_key_id: overwrite_claim.server_key_id.clone(),
                                        watermark_required: overwrite_claim.watermark_required,
                                        watermark_label: overwrite_claim.watermark_label.clone(),
                                    }),
                                },
                            )
                            .is_ok()
                        {
                            if let Some(prepared_wm) = prepared_overwrite_watermark.take() {
                                let _ = state
                                    .watermark_state()
                                    .commit_prepared_document_watermark(state, prepared_wm);
                            }
                            match &captured {
                                CapturedEditorSource::BasicOrWiki { saved_revision, .. } => {
                                    let _ = editor.mark_session_saved(
                                        doc_id,
                                        active_session_id,
                                        *saved_revision,
                                        updated_modified_at,
                                    );
                                }
                                CapturedEditorSource::Lok {
                                    edit_revision,
                                    session_epoch,
                                    owner_session_id,
                                    ..
                                } => {
                                    lok_bridge.mark_session_saved_if_revision_matches(
                                        doc_id,
                                        *owner_session_id,
                                        *session_epoch,
                                        *edit_revision,
                                        plaintext_sha256_bytes,
                                    );
                                }
                            }
                        }
                    }
                    let _ = state
                        .delete_local_draft_async_best_effort(
                            &caller_user_id,
                            &device_id,
                            &core_ws_id,
                            &resource_id,
                            initial_logout_epoch,
                        )
                        .await;
                    tracing::warn!(
                        workspace_id = %core_ws_id,
                        resource_id = %resource_id,
                        new_blob_id = %new_blob_name,
                        key_version = remote_key_version,
                        error = %manifest_err,
                        "workspace manifest update failed after force-overwrite Branch B commitment CAS; local editor session synchronized to committed state"
                    );
                    return Err(manifest_err);
                }
            };

            if let Some(live_path) = committed_live_path {
                let live_leaf = leaf_filename_from_virtual_path(&live_path).to_owned();
                save_ctx.metadata_handle.with_lock(|meta| {
                    meta.virtual_path.clone_from(&live_path);
                    meta.original_filename.clone_from(&live_leaf);
                });
            }
            Some(rev)
        } else {
            None
        };

        // Step B4: Best-effort delete superseded remote blob ONLY post-commit.
        if let Err(err) = continuity.verify_session_and_display(state) {
            let _ = state
                .delete_local_draft_async_best_effort(
                    &caller_user_id,
                    &device_id,
                    &core_ws_id,
                    &resource_id,
                    initial_logout_epoch,
                )
                .await;
            return Err(err);
        }
        if let Err(del_err) = backend
            .delete_blob(&remote_blob_addr, Some(&fresh_remote_blob_version))
            .await
        {
            tracing::warn!(
                workspace_id = %core_ws_id,
                resource_id = %resource_id,
                old_blob_id = %remote_blob_name,
                error = %del_err,
                "superseded old blob deletion failed after force-overwrite Branch B commitment CAS"
            );
        }

        (
            new_blob_name,
            committed_meta,
            remote_key_version,
            existing_cipher,
            remote_doc_wk_version,
            ct_len,
            0u64,
            0u64,
            updated_manifest_rev,
            "in_place_if_match".to_owned(),
        )
    };

    // Remote overwrite is now authoritatively committed (Branch A or Branch B).
    // 1. Capture immediate post-`.await` continuity status (covers Step A4 `delete_blob.await`
    //    and Branch B `put_blob_atomic.await`).
    // 2. Immediately delete any obsolete local `.vdraft` via `tokio::task::spawn_blocking`
    //    (respecting `initial_logout_epoch`) BEFORE local state commit so a subsequent local
    //    continuity/commit failure can never leave a stale `.vdraft` on disk (matching `M-3`).
    // 3. Propagate pre-draft-delete continuity error, then re-verify post-`.await` continuity
    //    after `delete_local_draft_async_best_effort.await` before committing local state.
    let post_remote_continuity = continuity.verify_session_and_display(state);
    let draft_deleted = state
        .delete_local_draft_async_best_effort(
            &caller_user_id,
            &device_id,
            &core_ws_id,
            &resource_id,
            initial_logout_epoch,
        )
        .await;
    post_remote_continuity?;
    continuity.verify_session_and_display(state)?;

    let next_meta = save_ctx.metadata_handle.with_lock(|m| m.clone());
    let next_plaintext = plaintext_handle.with_lock(|pt| pt.try_clone())?;
    let updated_summary = state.commit_saved_document_state_with_continuity(
        active_session_id,
        doc_id,
        initial_switch_epoch,
        Some(initial_display_purge_epoch),
        continuity.initial_display_guard.as_ref(),
        SavedDocumentCommit {
            opaque_blob_id: committed_blob_name.as_str().to_owned(),
            blob_version: committed_blob_meta.version.clone(),
            key_version: final_key_version,
            cipher_suite: final_cipher.as_str().to_owned(),
            is_workspace_wrapped,
            wrapped_wk_version: final_wk_version,
            metadata: next_meta,
            plaintext: next_plaintext,
            plaintext_bytes: plaintext_len_u64,
            plaintext_sha256: plaintext_sha256_hex.clone(),
            claim_expires_at: overwrite_claim.expires_at,
            claim_update: Some(SavedDocumentClaimUpdate {
                claim_id: overwrite_claim.claim_id,
                server_key_id: overwrite_claim.server_key_id.clone(),
                watermark_required: overwrite_claim.watermark_required,
                watermark_label: overwrite_claim.watermark_label.clone(),
            }),
        },
    )?;
    if let Some(prepared_wm) = prepared_overwrite_watermark.take() {
        let _ = state
            .watermark_state()
            .commit_prepared_document_watermark(state, prepared_wm)?;
    }

    match captured {
        CapturedEditorSource::BasicOrWiki { saved_revision, .. } => {
            if updated_summary.virtual_path != save_ctx.summary.virtual_path
                || updated_summary.original_filename != save_ctx.summary.original_filename
            {
                let _ = editor.sync_session_path(
                    doc_id,
                    &updated_summary.virtual_path,
                    &updated_summary.original_filename,
                );
            }
            let _ = editor.mark_session_saved(
                doc_id,
                active_session_id,
                saved_revision,
                updated_modified_at,
            )?;
        }
        CapturedEditorSource::Lok {
            edit_revision,
            session_epoch,
            owner_session_id,
            ..
        } => {
            lok_bridge.mark_session_saved_if_revision_matches(
                doc_id,
                owner_session_id,
                session_epoch,
                edit_revision,
                plaintext_sha256_bytes,
            );
        }
    }

    let op_report = op_registry.on_file_close();
    let purged_targets = op_report.purged_targets;

    let key_wrapping_mode = if is_workspace_wrapped {
        "workspace_wrapped".to_owned()
    } else {
        "restricted_device_envelopes".to_owned()
    };

    tracing::info!(
        document_session_id = %doc_id,
        workspace_id = %core_ws_id,
        resource_id = %resource_id,
        overwrite_branch = %overwrite_branch,
        rotated = use_branch_a,
        key_version = final_key_version,
        wk_version = ?final_wk_version,
        document_version = updated_doc_version,
        draft_deleted,
        "committed force overwrite atomically to blind storage"
    );

    Ok(ForceOverwriteDocumentSessionResponseDto {
        document_session_id: doc_id,
        workspace_id: core_ws_id.as_str().to_owned(),
        resource_id: resource_id.as_str().to_owned(),
        previous_opaque_blob_id: remote_blob_name.as_str().to_owned(),
        opaque_blob_id: committed_blob_name.as_str().to_owned(),
        blob_version: committed_blob_meta.version.as_str().to_owned(),
        previous_key_version: remote_key_version,
        key_version: final_key_version,
        rotated: use_branch_a,
        nonce_refreshed: true,
        cipher_suite: final_cipher.as_str().to_owned(),
        document_version: updated_doc_version,
        plaintext_bytes: plaintext_len_u64,
        ciphertext_bytes,
        plaintext_sha256: plaintext_sha256_hex,
        modified_at: updated_modified_at,
        revoked_previous_envelopes,
        stored_new_envelopes,
        manifest_revision,
        closed_after_save: false,
        purged_targets,
        key_wrapping_mode: Some(key_wrapping_mode),
        wk_version: final_wk_version,
        draft_deleted,
        overwrite_branch,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn os_memory_pipe_roundtrips_small_empty_and_multimegabyte_payloads_and_rejects_oversized()
     {
        let token = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();

        // Empty payload
        let empty = stream_bytes_via_memory_pipe(b"", &token, 4096)
            .await
            .unwrap();
        assert!(empty.is_empty());

        // Standard small payload
        let payload =
            b"Strictly in-memory plaintext stream via OS anonymous MemoryPipeChannel\nLine 2.";
        let delivered = stream_bytes_via_memory_pipe(payload, &token, 4096)
            .await
            .unwrap();
        assert_eq!(delivered.as_slice(), payload);

        // Multi-megabyte payload (2 MiB = 32 frames > DEFAULT_IPC_QUEUE_DEPTH=16 and >> macOS 8 KiB socket buffer)
        let large_payload: Vec<u8> = (0..(2 * 1024 * 1024))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let delivered_large = stream_bytes_via_memory_pipe(&large_payload, &token, 4 * 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(delivered_large.as_slice(), large_payload.as_slice());

        // Oversized payload fails closed
        let err = stream_bytes_via_memory_pipe(payload, &token, 8)
            .await
            .unwrap_err();
        assert!(matches!(err, DesktopError::InvalidInput(_)));

        // Mismatched auth token on OS MemoryPipePair fails closed immediately without hanging
        let wrong_token = generate_symmetric_key(MemoryLockPolicy::NoLock).unwrap();
        let send_arr = *token.try_as_array::<MEMORY_PIPE_AUTH_TOKEN_LEN>().unwrap();
        let recv_arr = *wrong_token
            .try_as_array::<MEMORY_PIPE_AUTH_TOKEN_LEN>()
            .unwrap();
        let pair = MemoryPipePair::new_os_pair(default_os_memory_pipe_config()).unwrap();
        let auth_err = std::thread::scope(|s| {
            let mut parent = pair.parent;
            let mut child = pair.child;
            let h = s.spawn(move || {
                let r = send_chunked_payload_over_pipe(&mut parent, &send_arr, b"secret", 1024);
                parent.close();
                r
            });
            let r = recv_chunked_payload_from_pipe(&mut child, &recv_arr, 1024);
            child.close();
            let _ = h.join();
            r
        })
        .unwrap_err();
        assert!(matches!(auth_err, DesktopError::SecurityPolicyViolation(_)));
    }

    #[test]
    fn request_debug_redacts_passphrases() {
        let open_req = EditorIoOpenRequest {
            workspace_id: "ws_test".to_owned(),
            resource_id: "res_test".to_owned(),
            device_id: None,
            passphrase: Some(SecretText::new("SuperSecretOpenPassphrase!1")),
            expected_session_id: None,
            close_previous_editor_sessions: true,
            read_only: false,
            skip_edit_lease: false,
        };
        let open_dbg = format!("{open_req:?}");
        assert!(!open_dbg.contains("SuperSecretOpenPassphrase"));
        assert!(open_dbg.contains("[REDACTED]"));

        let save_req = EditorSaveDocumentRequest {
            document_session_id: Uuid::new_v4(),
            passphrase: Some(SecretText::new("SuperSecretSavePassphrase!2")),
            device_id: None,
            expected_session_id: None,
            rotate_key: true,
            cipher_suite: None,
            additional_recipient_users: Vec::new(),
            close_after_save: false,
        };
        let save_dbg = format!("{save_req:?}");
        assert!(!save_dbg.contains("SuperSecretSavePassphrase"));
        assert!(save_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn save_policy_rotation_cadence_behaves_deterministically() {
        let default_policy = EditorSavePolicy::default();
        assert!(!default_policy.should_rotate(false, 2));
        assert!(default_policy.should_rotate(true, 2));

        let always = EditorSavePolicy {
            rotate_key_on_every_save: true,
            rotate_after_revision_interval: None,
        };
        assert!(always.should_rotate(false, 2));

        let periodic = EditorSavePolicy {
            rotate_key_on_every_save: false,
            rotate_after_revision_interval: Some(3),
        };
        assert!(!periodic.should_rotate(false, 2));
        assert!(periodic.should_rotate(false, 3));
        assert!(!periodic.should_rotate(false, 4));
        assert!(periodic.should_rotate(false, 6));
    }

    #[test]
    fn save_request_deserializes_kebab_and_pascal_case_cipher_suites() {
        let doc_id = Uuid::new_v4();
        let cases = [
            (r#""aes-256-gcm""#, Some(CipherSuite::Aes256Gcm)),
            (
                r#""chacha20-poly1305""#,
                Some(CipherSuite::ChaCha20Poly1305),
            ),
            (r#""Aes256Gcm""#, Some(CipherSuite::Aes256Gcm)),
            (r#""ChaCha20Poly1305""#, Some(CipherSuite::ChaCha20Poly1305)),
            ("null", None),
        ];
        for (raw_cs, expected) in cases {
            let json = format!(
                r#"{{"document_session_id":"{doc_id}","passphrase":"secret","rotate_key":true,"cipher_suite":{raw_cs}}}"#
            );
            let req: EditorSaveDocumentRequest = serde_json::from_str(&json).unwrap();
            assert_eq!(req.cipher_suite, expected);
        }

        let omitted = format!(r#"{{"document_session_id":"{doc_id}","passphrase":"secret"}}"#);
        let req_omitted: EditorSaveDocumentRequest = serde_json::from_str(&omitted).unwrap();
        assert_eq!(req_omitted.cipher_suite, None);
        assert!(req_omitted.passphrase.is_some());

        let omitted_pw = format!(r#"{{"document_session_id":"{doc_id}"}}"#);
        let req_omitted_pw: EditorSaveDocumentRequest = serde_json::from_str(&omitted_pw).unwrap();
        assert!(req_omitted_pw.passphrase.is_none());

        let invalid = format!(
            r#"{{"document_session_id":"{doc_id}","passphrase":"secret","cipher_suite":"rc4-invalid"}}"#
        );
        assert!(serde_json::from_str::<EditorSaveDocumentRequest>(&invalid).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn anonymous_stdio_pipe_timeout_and_drop_kill_spawned_child_process() {
        let sh_path = if Path::new("/bin/sh").exists() {
            Path::new("/bin/sh")
        } else {
            Path::new("/usr/bin/sh")
        };
        if !sh_path.exists() {
            return;
        }
        let pid_dir = tempfile::tempdir().unwrap();

        // 1. Timeout must abort and reap the hanging helper child process (using explicit
        //    `OsPipeSandboxExecutor` here so the test helper can write its host PID probe file).
        let timeout_pid_file = pid_dir.path().join("timeout.pid");
        let timeout_script = format!(
            "echo $$ > \"{}\"; exec sleep 30",
            timeout_pid_file.display()
        );
        let timeout_exec: Arc<dyn SandboxExecutor> = Arc::new(
            veil_sandbox::OsPipeSandboxExecutor::new().with_io_timeout(Duration::from_millis(200)),
        );
        let timeout_err = stream_through_anonymous_stdio_pipe_with_executor(
            sh_path,
            &["-c".to_owned(), timeout_script],
            &EditorPersistenceHardening::hardened(),
            b"secret-payload",
            1024,
            Duration::from_millis(200),
            timeout_exec,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(timeout_err, DesktopError::Runtime(ref msg) if msg.contains("timed out")),
            "expected timeout runtime error, got: {timeout_err:?}"
        );
        if let Ok(pid_str) = std::fs::read_to_string(&timeout_pid_file) {
            let pid = pid_str.trim();
            if !pid.is_empty() {
                let mut alive = true;
                for _ in 0..30 {
                    let status = std::process::Command::new(sh_path)
                        .args(["-c", &format!("kill -0 {pid}")])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                    if status.is_ok_and(|s| !s.success()) {
                        alive = false;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                assert!(!alive, "timed-out child PID {pid} must be terminated");
            }
        }

        // 2. Dropping/cancelling the future mid-flight must kill the child via `kill_on_drop(true)`.
        let cancel_pid_file = pid_dir.path().join("cancel.pid");
        let cancel_script = format!("echo $$ > \"{}\"; exec sleep 30", cancel_pid_file.display());
        let cancel_args = ["-c".to_owned(), cancel_script];
        let hardened = EditorPersistenceHardening::hardened();
        let cancel_exec: Arc<dyn SandboxExecutor> = Arc::new(
            veil_sandbox::OsPipeSandboxExecutor::new().with_io_timeout(Duration::from_secs(30)),
        );
        let mut fut = Box::pin(stream_through_anonymous_stdio_pipe_with_executor(
            sh_path,
            &cancel_args,
            &hardened,
            b"secret-payload",
            1024,
            Duration::from_secs(30),
            cancel_exec,
        ));

        let mut spawned_pid = None;
        for _ in 0..40 {
            let poll_wait = tokio::time::timeout(Duration::from_millis(25), &mut fut).await;
            assert!(
                poll_wait.is_err(),
                "hanging helper should not exit before cancellation"
            );
            if let Ok(pid_str) = std::fs::read_to_string(&cancel_pid_file) {
                let trimmed = pid_str.trim().to_owned();
                if !trimmed.is_empty() {
                    spawned_pid = Some(trimmed);
                    break;
                }
            }
        }
        assert!(
            spawned_pid.is_some(),
            "helper script must have spawned and written its PID before cancellation"
        );
        // Drop the boxed in-flight future to trigger `Child::drop` -> `kill_on_drop(true)`.
        drop(fut);

        if let Some(pid) = spawned_pid {
            let mut alive = true;
            for _ in 0..40 {
                // Using `tokio::process::Command` also pumps Tokio's process orphan reaper
                // so a child already killed by `kill_on_drop(true)` is reaped out of zombie state.
                let status = tokio::process::Command::new(sh_path)
                    .args(["-c", &format!("kill -0 {pid}")])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .await;
                if status.is_ok_and(|s| !s.success()) {
                    alive = false;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                !alive,
                "cancelled/dropped anonymous-pipe child PID {pid} must be terminated by kill_on_drop(true)"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anonymous_stdio_pipe_poll_once_then_drop_leaks_zero_processes() {
        use std::future::Future as _;
        use std::task::{Context, Waker};

        let sh_path = if Path::new("/bin/sh").exists() {
            Path::new("/bin/sh")
        } else {
            Path::new("/usr/bin/sh")
        };
        if !sh_path.exists() {
            return;
        }

        let pid_dir = tempfile::tempdir().unwrap();
        let hardened = EditorPersistenceHardening::hardened();
        let waker = Waker::noop();

        for iter in 0..5 {
            let pid_file = pid_dir.path().join(format!("race_{iter}.pids"));
            // Spawn a 3-level process tree (shell -> subshell -> sleep 30) recording all PIDs.
            let script = format!(
                "echo $$ >> \"{p}\"; (sleep 30 & echo $! >> \"{p}\"; wait) & echo $! >> \"{p}\"; wait",
                p = pid_file.display()
            );
            let args = ["-c".to_owned(), script];
            let race_exec: Arc<dyn SandboxExecutor> = Arc::new(
                veil_sandbox::OsPipeSandboxExecutor::new().with_io_timeout(Duration::from_secs(15)),
            );
            let mut fut = Box::pin(stream_through_anonymous_stdio_pipe_with_executor(
                sh_path,
                &args,
                &hardened,
                b"secret-payload",
                1024,
                Duration::from_secs(15),
                race_exec,
            ));

            let mut cx = Context::from_waker(waker);
            let _ = fut.as_mut().poll(&mut cx);
            // Drop immediately after the first poll (racing against `spawn_blocking` + `executor.spawn`).
            drop(fut);

            // Give the blocking thread a brief moment to either abort before spawn or
            // observe `cancelled` immediately after spawn and reap the entire process group.
            tokio::time::sleep(Duration::from_millis(150)).await;

            if let Ok(contents) = std::fs::read_to_string(&pid_file) {
                let pids: Vec<&str> = contents
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .collect();
                for pid in pids {
                    let mut alive = true;
                    for _ in 0..40 {
                        let status = tokio::process::Command::new(sh_path)
                            .args(["-c", &format!("kill -0 {pid}")])
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status()
                            .await;
                        if status.is_ok_and(|s| !s.success()) {
                            alive = false;
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    assert!(
                        !alive,
                        "iteration {iter}: leaked process PID {pid} survived poll-once-then-drop"
                    );
                }
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn anonymous_stdio_pipe_routes_through_configured_sandbox_executor_and_enforces_posture()
    {
        use std::sync::atomic::AtomicUsize;
        use veil_sandbox::{
            HardwareAttestationReport, HardwareIsolationPosture, MockSandboxExecutor,
            SandboxCapabilities, SandboxConfinementTier, SandboxEnforcementMode,
            SandboxHostPosture, SandboxPlatform, SandboxProcess,
        };

        #[derive(Debug)]
        struct SpySandboxExecutor {
            inner: MockSandboxExecutor,
            spawn_calls: AtomicUsize,
            saw_disallow_child_process: AtomicBool,
        }

        impl SandboxExecutor for SpySandboxExecutor {
            fn name(&self) -> &'static str {
                "spy-sandbox-executor"
            }

            fn platform(&self) -> SandboxPlatform {
                SandboxPlatform::Mock
            }

            fn capabilities(&self) -> SandboxCapabilities {
                self.inner.capabilities()
            }

            fn spawn(
                &self,
                spec: SandboxSpawnSpec,
                policy: &SandboxPolicy,
                purge_registry: &PurgeRegistry,
            ) -> Result<Box<dyn SandboxProcess>, SandboxError> {
                self.spawn_calls.fetch_add(1, Ordering::SeqCst);
                if policy.mitigations.disallow_child_process_creation {
                    self.saw_disallow_child_process
                        .store(true, Ordering::SeqCst);
                }
                self.inner.spawn(spec, policy, purge_registry)
            }
        }

        let spy = Arc::new(SpySandboxExecutor {
            inner: MockSandboxExecutor::new_echo(),
            spawn_calls: AtomicUsize::new(0),
            saw_disallow_child_process: AtomicBool::new(false),
        });
        let spy_exec: Arc<dyn SandboxExecutor> = Arc::clone(&spy) as Arc<dyn SandboxExecutor>;

        let compliant_posture = SandboxHostPosture {
            platform: SandboxPlatform::Mock,
            os_sandbox_available: true,
            active_tier: SandboxConfinementTier::LinuxNamespaces,
            active_executor_name: "spy-sandbox-executor".to_owned(),
            capabilities: spy.capabilities(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                platform: "mock".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "test".to_owned(),
            },
            details: "compliant test sandbox".to_owned(),
        };
        let posture_mgr = SandboxPostureManager::with_posture_and_executor(
            crate::sandbox_posture::SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::StrictFailClosed,
            },
            compliant_posture,
            Some(spy_exec),
        );

        let synth_abs_bin = std::env::temp_dir().join("veil-mock-pipe-helper");
        let payload = b"SAND_BOXED_STDIO_PIPE_ROUTING_VERIFIED";
        let out = stream_through_anonymous_stdio_pipe_with_posture(
            &synth_abs_bin,
            &[],
            &EditorPersistenceHardening::hardened(),
            payload,
            1024,
            Duration::from_secs(5),
            &posture_mgr,
        )
        .await
        .expect("configured SandboxExecutor via SandboxPostureManager must handle pipe stream");
        assert_eq!(out.as_slice(), payload);
        assert_eq!(
            spy.spawn_calls.load(Ordering::SeqCst),
            1,
            "stream_through_anonymous_stdio_pipe_with_posture MUST invoke configured SandboxExecutor"
        );
        assert!(
            spy.saw_disallow_child_process.load(Ordering::SeqCst),
            "hardened SandboxPolicy must retain disallow_child_process_creation = true"
        );

        // Non-compliant StrictFailClosed posture MUST fail closed without spawning anything.
        let degraded_posture = SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: false,
            active_tier: SandboxConfinementTier::OsPipeOnly,
            active_executor_name: "os-anonymous-pipe".to_owned(),
            capabilities: SandboxCapabilities::default(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::SoftwareOnly,
                verified: false,
                platform: "linux".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "test".to_owned(),
            },
            details: "native sandbox unavailable".to_owned(),
        };
        let strict_denied_mgr = SandboxPostureManager::with_posture_and_executor(
            crate::sandbox_posture::SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::StrictFailClosed,
            },
            degraded_posture,
            None,
        );
        let denied_err = stream_through_anonymous_stdio_pipe_with_posture(
            &synth_abs_bin,
            &[],
            &EditorPersistenceHardening::hardened(),
            payload,
            1024,
            Duration::from_secs(5),
            &strict_denied_mgr,
        )
        .await
        .expect_err("StrictFailClosed posture without native OS sandbox must fail closed");
        assert!(
            matches!(denied_err, DesktopError::SecurityPolicyViolation(_)),
            "expected SecurityPolicyViolation, got: {denied_err:?}"
        );
    }

    #[test]
    fn conflict_copy_filename_and_sibling_path_handle_collisions_truncation_and_reserved_names() {
        let ws_id =
            veil_crypto::WorkspaceId::parse("ws_11111111-1111-4111-8111-111111111111").unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-13T15:24:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut manifest = WorkspaceManifest::new(ws_id, "Test Workspace", 1, now, now).unwrap();

        // Standard sibling copy in nested folder
        let (path1, name1) =
            select_non_colliding_conflict_copy_path(&manifest, "/Finance/Budget.xlsx", now)
                .unwrap();
        assert_eq!(name1, "Budget (Conflict Copy 2026-12-13 15-24).xlsx");
        assert_eq!(
            path1,
            "/Finance/Budget (Conflict Copy 2026-12-13 15-24).xlsx"
        );

        // Case-insensitive collision advances to -2, then -3
        manifest
            .record_entry(
                "/Finance/budget (conflict copy 2026-12-13 15-24).xlsx",
                OpaqueBlobName::random(),
            )
            .unwrap();
        let (path2, name2) =
            select_non_colliding_conflict_copy_path(&manifest, "/Finance/Budget.xlsx", now)
                .unwrap();
        assert_eq!(name2, "Budget (Conflict Copy 2026-12-13 15-24-2).xlsx");
        assert_eq!(
            path2,
            "/Finance/Budget (Conflict Copy 2026-12-13 15-24-2).xlsx"
        );

        manifest
            .record_entry(&path2, OpaqueBlobName::random())
            .unwrap();
        let (path3, name3) =
            select_non_colliding_conflict_copy_path(&manifest, "/Finance/Budget.xlsx", now)
                .unwrap();
        assert_eq!(name3, "Budget (Conflict Copy 2026-12-13 15-24-3).xlsx");
        assert_eq!(
            path3,
            "/Finance/Budget (Conflict Copy 2026-12-13 15-24-3).xlsx"
        );

        // Extensionless root file
        let (extless_path, extless_name) =
            select_non_colliding_conflict_copy_path(&manifest, "/README", now).unwrap();
        assert_eq!(extless_name, "README (Conflict Copy 2026-12-13 15-24)");
        assert_eq!(extless_path, "/README (Conflict Copy 2026-12-13 15-24)");

        // 200-byte UTF-8 boundary-safe truncation with multibyte characters (é = 2 bytes, 🚀 = 4 bytes)
        let long_stem = "é🚀".repeat(60);
        let long_path = format!("/Docs/{long_stem}.docx");
        let (trunc_path, trunc_name) =
            select_non_colliding_conflict_copy_path(&manifest, &long_path, now).unwrap();
        assert!(trunc_name.len() <= MAX_DOCUMENT_SEGMENT_BYTES);
        assert!(trunc_name.ends_with(" (Conflict Copy 2026-12-13 15-24).docx"));
        assert!(trunc_path.starts_with("/Docs/"));
        assert!(validate_document_filename(&trunc_name).is_ok());

        // Unicode Bidi control characters fall back safely to sanitized "Document" stem
        let bidi_name = build_conflict_copy_filename("evil\u{202E}txt.md", now, 1).unwrap();
        assert_eq!(bidi_name, "Document (Conflict Copy 2026-12-13 15-24).md");

        // Forbidden characters in extension (Bidi override, colon, percent-encoded separator,
        // or near-limit invalid extension where `max_stem_bytes < "Document".len()`) MUST fall
        // back cleanly to sanitized extless `"Document (Conflict Copy ...)"`.
        let near_limit_bad_ext = format!("report.{}:\u{202E}t", "x".repeat(156));
        for bad_ext_name in [
            "report.tx\u{202E}t",
            "report.foo:bar",
            "report.%2Ftxt",
            near_limit_bad_ext.as_str(),
        ] {
            let sanitized = build_conflict_copy_filename(bad_ext_name, now, 1).unwrap();
            assert_eq!(sanitized, "Document (Conflict Copy 2026-12-13 15-24)");
            assert!(validate_document_filename(&sanitized).is_ok());
        }
        // Oversized extension (`ext.len() + suffix.len() >= MAX_DOCUMENT_SEGMENT_BYTES`) is
        // dropped up front while preserving the valid stem.
        let oversized_bad_ext = format!("report.{}:\u{202E}txt", "x".repeat(165));
        let sanitized_oversized = build_conflict_copy_filename(&oversized_bad_ext, now, 1).unwrap();
        assert_eq!(
            sanitized_oversized,
            "report (Conflict Copy 2026-12-13 15-24)"
        );
        assert!(validate_document_filename(&sanitized_oversized).is_ok());

        // Windows reserved stem combined with conflict copy suffix remains valid and safe
        let win_name = build_conflict_copy_filename("CON.txt", now, 1).unwrap();
        assert_eq!(win_name, "CON (Conflict Copy 2026-12-13 15-24).txt");
        assert!(validate_document_filename(&win_name).is_ok());

        // Reserved manifest stem falls back cleanly
        let manifest_name =
            build_conflict_copy_filename("res_workspace_manifest.md", now, 1).unwrap();
        assert!(validate_document_filename(&manifest_name).is_ok());
    }

    #[test]
    fn conflict_resolution_requests_deny_unknown_fields_and_redact_debug() {
        let doc_id = Uuid::new_v4();
        let sess_id = Uuid::new_v4();

        // `passphrase` and arbitrary unknown fields MUST be rejected on all 3 request structs.
        let copy_with_passphrase = serde_json::json!({
            "document_session_id": doc_id,
            "passphrase": "leaked-passphrase"
        });
        assert!(serde_json::from_value::<SaveDocumentAsCopyRequest>(copy_with_passphrase).is_err());

        let reload_with_passphrase = serde_json::json!({
            "document_session_id": doc_id,
            "passphrase": "leaked-passphrase"
        });
        assert!(
            serde_json::from_value::<ReloadDocumentSessionRequest>(reload_with_passphrase).is_err()
        );

        let overwrite_with_passphrase = serde_json::json!({
            "document_session_id": doc_id,
            "confirm_overwrite": true,
            "passphrase": "leaked-passphrase"
        });
        assert!(
            serde_json::from_value::<ForceOverwriteDocumentSessionRequest>(
                overwrite_with_passphrase
            )
            .is_err()
        );

        let overwrite_with_extra = serde_json::json!({
            "document_session_id": doc_id,
            "confirm_overwrite": true,
            "unexpected_field": 123
        });
        assert!(
            serde_json::from_value::<ForceOverwriteDocumentSessionRequest>(overwrite_with_extra)
                .is_err()
        );

        // Redacted `Debug` MUST hide `markdown_content` secrets.
        let copy_req = SaveDocumentAsCopyRequest {
            document_session_id: doc_id,
            expected_session_id: Some(sess_id),
            device_id: Some("dev_01".to_owned()),
            markdown_content: Some(SecretText::new("TOP_SECRET_WIKI_COPY_PLAINTEXT")),
            cipher_suite: Some(CipherSuite::ChaCha20Poly1305),
        };
        let copy_dbg = format!("{copy_req:?}");
        assert!(!copy_dbg.contains("TOP_SECRET_WIKI_COPY_PLAINTEXT"));
        assert!(copy_dbg.contains("[REDACTED]"));

        let overwrite_req = ForceOverwriteDocumentSessionRequest {
            document_session_id: doc_id,
            confirm_overwrite: true,
            expected_session_id: Some(sess_id),
            device_id: Some("dev_01".to_owned()),
            markdown_content: Some(SecretText::new("TOP_SECRET_OVERWRITE_PLAINTEXT")),
            cipher_suite: None,
            additional_recipient_users: vec!["usr_bob".to_owned()],
        };
        let overwrite_dbg = format!("{overwrite_req:?}");
        assert!(!overwrite_dbg.contains("TOP_SECRET_OVERWRITE_PLAINTEXT"));
        assert!(overwrite_dbg.contains("[REDACTED]"));

        // Redacted `Debug` on `SaveDocumentAsCopyResponseDto` MUST hide decrypted paths/filenames.
        let copy_resp = SaveDocumentAsCopyResponseDto {
            workspace_id: "ws_redacted_test".to_owned(),
            resource_id: "res_copy_01".to_owned(),
            virtual_path: "/SecretBoard/AcquisitionPlan (Conflict Copy 2026-12-13 15-24).docx"
                .to_owned(),
            filename: "AcquisitionPlan (Conflict Copy 2026-12-13 15-24).docx".to_owned(),
            opaque_blob_id: "blob_opaque_01".to_owned(),
            mime_type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                .to_owned(),
            plaintext_bytes: 128,
            ciphertext_bytes: 256,
            manifest_revision: 4,
            key_wrapping_mode: "workspace_wrapped".to_owned(),
            wk_version: Some(1),
            original_document_session_id: doc_id,
            original_draft_preserved: true,
        };
        let resp_dbg = format!("{copy_resp:?}");
        assert!(!resp_dbg.contains("SecretBoard"));
        assert!(!resp_dbg.contains("AcquisitionPlan"));
        assert!(resp_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn conflict_resolution_map_retrieve_server_error_preserves_non_capability_403_codes() {
        for capability_code in [
            "VIEW_ONLY_CONSTRAINT",
            "FORBIDDEN",
            "ADMIN_REQUIRED",
            "NO_ROLE_ASSIGNMENT",
            "NO_ACTIVE_ROLE",
            "ROLE_INSUFFICIENT",
            "INSUFFICIENT_ROLE_PRIVILEGE",
            "EXPLICIT_ABAC_DENY",
            "ABAC_POLICY_NOT_SATISFIED",
            "WORKSPACE_MEMBERSHIP_REQUIRED",
            "ACCESS_DENIED",
            "CAPABILITY_DENIED",
        ] {
            let mapped = map_retrieve_server_error(
                CliError::Server {
                    status: 403,
                    code: capability_code.to_owned(),
                    message: "denied".to_owned(),
                    retry_after_seconds: None,
                },
                "test capability context",
            );
            assert_eq!(
                mapped.ipc_code(),
                "capability_denied",
                "capability denial code `{capability_code}` must map to capability_denied"
            );
            assert!(matches!(mapped, DesktopError::CapabilityDenied(_)));
        }

        for preserved_code in [
            "TOTP_STEP_UP_REQUIRED",
            "TOTP_STEP_UP_EXPIRED",
            "TOTP_STEP_UP_INVALID",
            "TOTP_ENROLLMENT_REQUIRED",
            "DPOP_DEVICE_REVOKED",
            "DPOP_DEVICE_MISMATCH",
            "DPOP_SESSION_DEVICE_MISMATCH",
            "ACCOUNT_SUSPENDED",
            "ACCOUNT_REVOKED",
            "SESSION_REVOKED",
            "FUTURE_UNKNOWN_POLICY_CODE",
        ] {
            let mapped = map_retrieve_server_error(
                CliError::Server {
                    status: 403,
                    code: preserved_code.to_owned(),
                    message: "preserved".to_owned(),
                    retry_after_seconds: None,
                },
                "test capability context",
            );
            assert_eq!(
                mapped.ipc_code(),
                preserved_code,
                "non-capability 403 code `{preserved_code}` MUST be preserved verbatim"
            );
            assert!(matches!(
                mapped,
                DesktopError::Server {
                    status: 403,
                    ref code,
                    ..
                } if code == preserved_code
            ));
        }
    }

    #[test]
    fn conflict_copy_path_synthesis_enforces_max_virtual_path_bytes_across_cas_retries() {
        let ws_id =
            veil_crypto::WorkspaceId::parse("ws_22222222-2222-4222-8222-222222222222").unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-13T15:24:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut manifest = WorkspaceManifest::new(ws_id, "Deep Workspace", 1, now, now).unwrap();

        // Build a valid nested parent folder (depth 23 <= MAX_TREE_DEPTH=32) whose prefix leaves
        // only 80 bytes before MAX_VIRTUAL_PATH_BYTES (4096).
        let seg = "a".repeat(179);
        let mut parent = format!("/{}", vec![seg.as_str(); 22].join("/"));
        let target_parent_len = veil_crypto::MAX_VIRTUAL_PATH_BYTES - 80 - 1;
        let rem = target_parent_len - parent.len() - 1;
        parent.push('/');
        parent.push_str(&"b".repeat(rem));
        assert_eq!(parent.len(), target_parent_len);

        let long_leaf = format!("{}.xlsx", "BudgetReport".repeat(5));
        let original = format!("{parent}/{long_leaf}");
        assert!(original.len() <= veil_crypto::MAX_VIRTUAL_PATH_BYTES);

        let (copy1, name1) =
            select_non_colliding_conflict_copy_path(&manifest, &original, now).unwrap();
        assert!(
            copy1.len() <= veil_crypto::MAX_VIRTUAL_PATH_BYTES,
            "first conflict copy path exceeded MAX_VIRTUAL_PATH_BYTES: {}",
            copy1.len()
        );
        assert!(
            std::path::Path::new(&name1)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("xlsx"))
        );

        // Collide copy1 so retry `-2` executes -> must still stay <= MAX_VIRTUAL_PATH_BYTES.
        manifest
            .record_entry(&copy1, OpaqueBlobName::random())
            .unwrap();
        let (copy2, name2) =
            select_non_colliding_conflict_copy_path(&manifest, &original, now).unwrap();
        assert!(
            copy2.len() <= veil_crypto::MAX_VIRTUAL_PATH_BYTES,
            "retry -2 conflict copy path exceeded MAX_VIRTUAL_PATH_BYTES: {}",
            copy2.len()
        );
        assert!(name2.contains("-2)."));
        assert!(
            std::path::Path::new(&name2)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("xlsx"))
        );

        // Parent path so close to 4096 that even the shortest conflict copy suffix + 1B stem
        // cannot fit MUST fail closed up front with InvalidInput.
        let mut tight_parent = format!("/{}", vec![seg.as_str(); 22].join("/"));
        let tight_target = veil_crypto::MAX_VIRTUAL_PATH_BYTES - 16;
        let tight_rem = tight_target - tight_parent.len() - 1;
        tight_parent.push('/');
        tight_parent.push_str(&"c".repeat(tight_rem));
        let tight_original = format!("{tight_parent}/a.txt");
        assert!(tight_original.len() <= veil_crypto::MAX_VIRTUAL_PATH_BYTES);

        let err =
            select_non_colliding_conflict_copy_path(&manifest, &tight_original, now).unwrap_err();
        assert!(
            matches!(err, DesktopError::InvalidInput(_)),
            "expected InvalidInput when parent leaves insufficient bytes for conflict suffix, got {err:?}"
        );
    }
}
