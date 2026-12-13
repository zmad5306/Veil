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
//!   and commit atomically via [`StorageBackend::put_blob_atomic`] with
//!   [`WriteCondition::IfMatch`] optimistic concurrency so concurrent remote edits
//!   surface a clean `storage_conflict` error without clobbering remote ciphertext.
//! - Key-rotating saves (explicit or policy-triggered) follow Veil's crash-safe
//!   rotation protocol: pre-check optimistic concurrency, generate fresh 256-bit DEK
//!   and fresh [`OpaqueBlobName::random()`], seal in-memory stream with fresh CSPRNG
//!   nonces, wrap DEK for caller + surviving authorized collaborator devices, commit
//!   new blob atomically (`IfNotExists`), submit `POST /v1/keys/rotate` (rolling back
//!   and deleting the uncommitted new blob if server rotation fails), update the
//!   encrypted [`WorkspaceManifest`] with `IfMatch` retry, and delete the superseded
//!   old blob only after commit succeeds.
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
    PreUnlockedWorkspaceKey, RecipientDevicePublicKey, WORKSPACE_MANIFEST_AAD_CONTEXT,
    WORKSPACE_MANIFEST_RESOURCE_ID, find_active_device_envelope, manifest_resource_attr_key,
    parse_cipher_suite_str, unwrap_document_dek_dual_mode, unwrap_workspace_key_from_server,
    wrap_dek_with_workspace_key_for_server, wrap_file_dek_for_server,
};
use veil_cli::{
    CapabilityAccessMode, LocalSession, SecretText, UnlockedDeviceKeypair,
    ephemeral_retrieve_verified,
};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::{
    CipherSuite, DEFAULT_CHUNK_SIZE, EncryptedWorkspaceManifest, MemoryLockPolicy, OpaqueBlobName,
    PayloadKey, PurgeRegistry, SecretBuffer, SharedSecretHandle, WorkspaceManifest,
    ZeroizingPlaintext, generate_symmetric_key, seal_blob_stream,
};
use veil_sandbox::{
    DEFAULT_IPC_MAX_FRAME_BYTES, DEFAULT_IPC_QUEUE_DEPTH, IPC_FLAG_CONTROL, IPC_FLAG_END_OF_STREAM,
    IPC_FLAG_SENSITIVE_PAYLOAD, IpcFrame, MemoryPipeChannel, MemoryPipeConfig, MemoryPipePair,
    SandboxError, SandboxExecutor, SandboxPolicy, SandboxSpawnSpec,
};
use veil_storage::{BlobAddress, BlobId, BlobStream, StorageBackend, StorageError, WriteCondition};
use zeroize::Zeroizing;

use crate::editor_runtime::{
    EditableDocumentFormat, EditorBufferDto, EditorPersistenceHardening, EditorRuntimeManager,
};
use crate::error::DesktopError;
use crate::ipc::{OpenDocumentSessionDto, OpenDocumentSessionRequest};
use crate::sandbox_posture::SandboxPostureManager;
use crate::state::{DesktopAppState, SavedDocumentCommit};
use crate::watermark::{GetDocumentWatermarkSpecRequest, WatermarkSpecDto};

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
        let open_req = OpenDocumentSessionRequest {
            workspace_id: request.workspace_id,
            resource_id: request.resource_id,
            device_id: request.device_id,
            passphrase: request.passphrase,
        };
        let doc_summary = state
            .open_document_session_with_mode(open_req, Some(CapabilityAccessMode::Editable))
            .await?;
        let doc_id = doc_summary.document_session_id;

        // Re-verify session continuity after async open.
        if let Err(err) =
            state.verify_authenticated_session_continuity(active_session_id, Some(doc_id))
        {
            let _ = state.close_document_session(doc_id);
            return Err(err);
        }

        // Fail closed on non-editable/view-only formats (e.g., .pdf, images) even if workspace
        // RBAC granted Editable, purging the opened document immediately.
        if let Err(err) =
            EditableDocumentFormat::detect(&doc_summary.original_filename, &doc_summary.mime_hint)
        {
            let _ = state.close_document_session(doc_id);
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
                    return Err(DesktopError::SecurityPolicyViolation(
                        "mandatory watermark verification did not complete against server; aborting editable document open"
                            .to_owned(),
                    ));
                }
                spec
            }
            Err(err) => {
                let _ = state.close_document_session(doc_id);
                return Err(err);
            }
        };

        // Re-verify session continuity after async watermark verification.
        if let Err(err) =
            state.verify_authenticated_session_continuity(active_session_id, Some(doc_id))
        {
            let _ = state.close_document_session(doc_id);
            return Err(err);
        }

        // Step 2: Copy decrypted plaintext out of DesktopAppState's swap-pinned ZeroizingPlaintext
        // and stream strictly through an authenticated OS anonymous memory pipe (`MemoryPipeChannel`)
        // into EditorRuntimeManager.
        let max_bytes = editor.config().max_document_bytes;
        let (_summary, owner_session_id, doc_registry, staged_plaintext) = match state
            .with_editable_document_plaintext(doc_id, Some(active_session_id), |_, plaintext| {
                if plaintext.len() > max_bytes {
                    return Err(DesktopError::InvalidInput(format!(
                        "document exceeds maximum editable size of {max_bytes} bytes"
                    )));
                }
                Ok(Zeroizing::new(plaintext.to_vec()))
            }) {
            Ok(tuple) => tuple,
            Err(err) => {
                let _ = state.close_document_session(doc_id);
                return Err(err);
            }
        };

        let channel_registry = PurgeRegistry::new();
        let auth_token = match generate_symmetric_key(MemoryLockPolicy::BestEffort) {
            Ok(tok) => tok,
            Err(err) => {
                let _ = state.close_document_session(doc_id);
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
                    return Err(err);
                }
            }
        };

        let bytes_streamed = u64::try_from(delivered_plaintext.len()).unwrap_or(u64::MAX);

        // Re-verify session continuity after async OS pipe streaming.
        if let Err(err) =
            state.verify_authenticated_session_continuity(owner_session_id, Some(doc_id))
        {
            drop(delivered_plaintext);
            let mut pair = live_pipe_pair;
            pair.parent.close();
            pair.child.close();
            let _ = channel_registry.on_file_close();
            let _ = state.close_document_session(doc_id);
            return Err(err);
        }

        // Step 3: Deliver pipe-transferred plaintext bytes directly into EditorRuntimeManager
        // (consuming and zeroizing `delivered_plaintext` without retaining a stale duplicate copy).
        let mut buffer = match editor.open_session_from_streamed_bytes(
            state,
            doc_id,
            Some(owner_session_id),
            delivered_plaintext,
        ) {
            Ok(buf) => buf,
            Err(err) => {
                let mut pair = live_pipe_pair;
                pair.parent.close();
                pair.child.close();
                let _ = channel_registry.on_file_close();
                let _ = state.close_document_session(doc_id);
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
        if let Err(err) =
            state.verify_authenticated_session_continuity(owner_session_id, Some(doc_id))
        {
            let _ = self.close_channel(doc_id);
            let _ = editor.close_session(doc_id);
            let _ = state.close_document_session(doc_id);
            return Err(err);
        }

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
    /// - Atomic `WriteCondition::IfMatch` / `WriteCondition::IfNotExists` commits
    /// - Crash-safe DEK rotation + rollback on server failure
    /// - Collaborator envelope pruning ONLY on HTTP `404`; fail-closed save abort on HTTP `403`
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn save_plaintext_bytes(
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
        let retrieved = {
            let session_snapshot = save_ctx.session_handle.with_lock(|s| s.clone());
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
            drop(session_snapshot);
            res?
        };

        state.verify_save_session_continuity(expected_session_id, doc_id, initial_switch_epoch)?;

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
        let backend = state.resolve_mounted_storage_backend(&core_ws_id).await?;
        state.verify_save_session_continuity(expected_session_id, doc_id, initial_switch_epoch)?;
        if resolved_keypair.handle().is_purged() {
            return Err(DesktopError::SessionLocked(
                "desktop session locked while saving document".to_owned(),
            ));
        }

        // Dual-mode DEK unwrap (supporting both team-pool `workspace_wrapped_dek` with current
        // or historical WKEK chain resolution AND restricted per-device X25519 `FileKeyEnvelope`).
        let unwrapped = {
            let session_snapshot = save_ctx.session_handle.with_lock(|s| s.clone());
            let res = unwrap_document_dek_dual_mode(
                &dpop_api,
                state.session_store(),
                &session_snapshot,
                state.pinned_capability_key_fingerprint(),
                backend.as_ref(),
                &op_registry,
                &core_ws_id,
                &resource_id,
                &device_id,
                &retrieved,
                resolved_keypair.handle(),
                None,
                state.now(),
                MemoryLockPolicy::BestEffort,
            )
            .await;
            drop(session_snapshot);
            match res {
                Ok(unwrapped) => unwrapped,
                Err(_err) if resolved_keypair.handle().is_purged() => {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked while saving document".to_owned(),
                    ));
                }
                Err(err) => return Err(err.into()),
            }
        };
        state.verify_save_session_continuity(expected_session_id, doc_id, initial_switch_epoch)?;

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
            if is_workspace_wrapped && !request.additional_recipient_users.is_empty() {
                resolved_keypair.release_if_ephemeral();
                current_dek_handle.purge_now();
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
                current_dek_handle.purge_now();
                return Err(DesktopError::Storage(StorageError::Conflict {
                    workspace_id: storage_ws_id.as_str().to_owned(),
                    blob_id: old_blob_name.as_str().to_owned(),
                    expected: Some(save_ctx.expected_blob_version.as_str().to_owned()),
                    actual: current_remote_version.map(|v| v.as_str().to_owned()),
                }));
            }

            if resolved_keypair.handle().is_purged() {
                current_dek_handle.purge_now();
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while rotating document key".to_owned(),
                ));
            }
            // Unlock workspace manifest (required for team-pool WKEK->DEK rotation; optional for legacy).
            let manifest_ctx = unlock_manifest_for_rotation(
                state,
                &op_registry,
                &save_ctx.session_handle,
                &core_ws_id,
                &storage_ws_id,
                &device_id,
                resolved_keypair.handle(),
            )
            .await?;
            current_dek_handle.purge_now();

            state.verify_save_session_continuity(
                expected_session_id,
                doc_id,
                initial_switch_epoch,
            )?;

            if is_workspace_wrapped {
                let Some(mctx) = manifest_ctx.as_ref() else {
                    return Err(DesktopError::Config(
                        "workspace manifest is required to rotate a team-pool WKEK-wrapped document"
                            .to_owned(),
                    ));
                };
                if let Some(prev_wk) = doc_wk_version
                    && mctx.wk_version < prev_wk
                {
                    mctx.purge_now();
                    return Err(DesktopError::Conflict(format!(
                        "unlocked workspace wk_version {} is older than document wk_version {prev_wk}",
                        mctx.wk_version
                    )));
                }
            }

            if let Some(ref mctx) = manifest_ctx {
                let pre_seal_live_path = read_live_manifest_path(
                    backend.as_ref(),
                    &op_registry,
                    &crypto_ws_id,
                    mctx,
                    &old_blob_name,
                    resource_id.as_str(),
                    Some(doc_virtual_path.as_str()),
                )
                .await;
                if let Err(err) = state.verify_save_session_continuity(
                    expected_session_id,
                    doc_id,
                    initial_switch_epoch,
                ) {
                    mctx.purge_now();
                    return Err(err);
                }
                let pre_seal_live_path = match pre_seal_live_path {
                    Ok(path) => path,
                    Err(err) => {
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
            let (target_recipients, surviving_collaborators) = if is_workspace_wrapped {
                (Vec::new(), BTreeSet::new())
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
                            backend.as_ref(),
                            &op_registry,
                            &crypto_ws_id,
                            mctx,
                            resource_id.as_str(),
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

                collect_target_device_pubkeys(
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
                )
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

            let (rotated_envelopes, rotated_workspace_dek, target_wk_version) =
                if is_workspace_wrapped {
                    let mctx = manifest_ctx.as_ref().ok_or_else(|| {
                        DesktopError::Config(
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
                                false,
                            )
                        })?;
                        envelopes.push(wrapped);
                    }
                    (envelopes, None, None)
                };

            // Immediately scrub rotated DEK before network/storage I/O.
            new_dek_key_handle.purge_now();
            new_dek_buf_handle.purge_now();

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
                    backend.as_ref(),
                    &op_registry,
                    &crypto_ws_id,
                    mctx,
                    &old_blob_name,
                    resource_id.as_str(),
                    Some(pre_rotate_hint.as_str()),
                )
                .await;
                if let Err(err) = state.verify_save_session_continuity(
                    expected_session_id,
                    doc_id,
                    initial_switch_epoch,
                ) {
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
            // to veil-server; on ANY failure, immediately roll back and delete the uncommitted new blob!
            let rotate_res = {
                let session_snapshot = save_ctx.session_handle.with_lock(|s| s.clone());
                let res = if let Some(ref wwd) = rotated_workspace_dek {
                    dpop_api
                        .rotate_workspace_wrapped_dek(
                            &session_snapshot.access_token,
                            session_snapshot.step_up_token.as_ref(),
                            &core_ws_id,
                            &resource_id,
                            new_blob_name.as_str(),
                            new_key_version,
                            Some(current_key_version),
                            &device_id,
                            wwd,
                        )
                        .await
                } else {
                    dpop_api
                        .rotate_keys_checked(
                            &session_snapshot.access_token,
                            session_snapshot.step_up_token.as_ref(),
                            &core_ws_id,
                            &resource_id,
                            new_blob_name.as_str(),
                            new_key_version,
                            Some(current_key_version),
                            &device_id,
                            &rotated_envelopes,
                        )
                        .await
                };
                drop(session_snapshot);
                res
            };
            resolved_keypair.release_if_ephemeral();

            let rotate_resp = match rotate_res {
                Ok(resp) => resp,
                Err(err) => {
                    rollback_uncommitted_blob(
                        backend.as_ref(),
                        &new_blob_addr,
                        &committed_meta.version,
                        manifest_ctx.as_ref(),
                    )
                    .await;
                    return Err(err.into());
                }
            };
            let committed_wk_version = rotate_resp.wk_version.or(target_wk_version);

            // Step A3: Update WorkspaceManifest with optimistic-concurrency retry.
            // Resolve the live manifest path by matching `old_blob_name` + `res:<live_path> == resource_id`
            // on every retry so concurrent renames/moves never resurrect stale paths and concurrent
            // deletes fail closed with `DesktopError::Conflict`.
            let updated_manifest_rev = if let Some(mctx) = manifest_ctx {
                let hint_virtual_path = save_ctx
                    .metadata_handle
                    .with_lock(|m| m.virtual_path.clone());
                let mut committed_live_path: Option<String> = None;
                let rev_res = update_workspace_manifest_with_retry(
                    backend.as_ref(),
                    &op_registry,
                    &crypto_ws_id,
                    &mctx,
                    save_ts,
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
                )
                .await;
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
            // Branch B: Standard Atomic Save with Fresh CSPRNG Nonces + IfMatch
            // -------------------------------------------------------------------
            resolved_keypair.release_if_ephemeral();
            let target_cipher = existing_cipher;
            let mut sealed_ciphertext = Vec::new();
            save_ctx.metadata_handle.with_lock(|meta| {
                current_dek_handle.with_lock(|key| {
                    plaintext_handle.with_lock(|pt| {
                        let slice = pt.try_as_slice()?;
                        seal_blob_stream(
                            &crypto_ws_id,
                            &old_blob_name,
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
            current_dek_handle.purge_now();

            let ct_len = u64::try_from(sealed_ciphertext.len()).unwrap_or(u64::MAX);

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

            let committed_meta = backend
                .put_blob_atomic(
                    &old_blob_addr,
                    BlobStream::from_bytes(sealed_ciphertext),
                    WriteCondition::IfMatch(save_ctx.expected_blob_version.clone()),
                )
                .await?;

            (
                old_blob_name.clone(),
                committed_meta,
                current_key_version,
                target_cipher,
                doc_wk_version,
                ct_len,
                0u64,
                0u64,
                None,
            )
        };

        // Step 5: Synchronize Rust-side DesktopAppState & EditorRuntimeManager or close & zeroize.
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
            if let Some(ref uid) = owner_user_id {
                let _ = state.delete_local_draft_best_effort(
                    uid,
                    &device_id,
                    &core_ws_id,
                    &resource_id,
                );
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
            if let Some(ref uid) = owner_user_id {
                let _ = state.delete_local_draft_best_effort(
                    uid,
                    &device_id,
                    &core_ws_id,
                    &resource_id,
                );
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

pub(crate) struct UnlockedManifestContext {
    pub(crate) wkek_handle: SharedSecretHandle<PayloadKey>,
    pub(crate) wkek_buf_handle: SharedSecretHandle<SecretBuffer>,
    pub(crate) wk_version: u32,
    pub(crate) manifest_addr: BlobAddress,
    pub(crate) manifest_cipher: CipherSuite,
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
        }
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

async fn unlock_manifest_for_rotation(
    state: &DesktopAppState,
    op_registry: &PurgeRegistry,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    storage_ws_id: &veil_storage::WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
) -> Result<Option<UnlockedManifestContext>, DesktopError> {
    unlock_manifest_with_mode(
        state,
        op_registry,
        session_handle,
        core_ws_id,
        storage_ws_id,
        device_id,
        keypair_handle,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn unlock_manifest_with_mode(
    state: &DesktopAppState,
    op_registry: &PurgeRegistry,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    storage_ws_id: &veil_storage::WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    requested_mode: Option<CapabilityAccessMode>,
) -> Result<Option<UnlockedManifestContext>, DesktopError> {
    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let dpop_api = state.api_client_for_keypair(device_id, keypair_handle);
    let retrieve_res = {
        let session_snapshot = session_handle.with_lock(|s| s.clone());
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
        drop(session_snapshot);
        res
    };

    match retrieve_res {
        Ok(resp) => {
            if requested_mode == Some(CapabilityAccessMode::Editable)
                && resp.capability_claim.claims.access_mode != CapabilityAccessMode::Editable
            {
                return Err(DesktopError::CapabilityDenied(
                    "workspace manifest capability is view-only; editable capability required"
                        .to_owned(),
                ));
            }
            let manifest_env = find_active_device_envelope(
                &resp.envelopes,
                device_id.as_str(),
                resp.current_key_version,
            )?;
            let (wkek_buf, manifest_cipher) = keypair_handle.with_lock(|kp| {
                if kp.is_purged() {
                    return Err(DesktopError::SessionLocked(
                        "desktop session locked while unlocking workspace manifest".to_owned(),
                    ));
                }
                unwrap_workspace_key_from_server(
                    manifest_env,
                    kp,
                    core_ws_id.as_str(),
                    device_id.as_str(),
                    resp.current_key_version,
                    MemoryLockPolicy::BestEffort,
                )
                .map_err(DesktopError::from)
            })?;
            let wkek_key = PayloadKey::from_secret_buffer(wkek_buf.try_clone()?)?;
            let wkek_handle = op_registry.register_secret(wkek_key);
            let wkek_buf_handle = op_registry.register_secret(wkek_buf);
            let manifest_blob_id = BlobId::new(&resp.current_blob_id)?;
            Ok(Some(UnlockedManifestContext {
                wkek_handle,
                wkek_buf_handle,
                wk_version: resp.current_key_version,
                manifest_addr: BlobAddress::new(storage_ws_id.clone(), manifest_blob_id),
                manifest_cipher,
            }))
        }
        Err(veil_cli::CliError::Server { status: 404, .. }) => Ok(None),
        Err(veil_cli::CliError::Server {
            status: 403,
            message,
            ..
        }) if requested_mode == Some(CapabilityAccessMode::Editable) => {
            Err(DesktopError::CapabilityDenied(format!(
                "editable workspace capability denied by server: {message}"
            )))
        }
        Err(err) => Err(err.into()),
    }
}

pub(crate) async fn read_tracked_collaborators(
    backend: &dyn StorageBackend,
    registry: &PurgeRegistry,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    mctx: &UnlockedManifestContext,
    resource_id: &str,
) -> Result<BTreeSet<String>, DesktopError> {
    let (manifest_bytes, _) = backend
        .get_blob(&mctx.manifest_addr)
        .await?
        .into_bytes_bounded(crate::state::MAX_MANIFEST_BLOB_BYTES)
        .await?;
    let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
    let manifest = mctx
        .wkek_handle
        .with_lock(|key| encrypted.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT))?;
    let manifest_handle = registry.register_secret(manifest);
    let shares = manifest_handle.with_lock(|m| parse_manifest_shares(m, resource_id));
    manifest_handle.purge_now();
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

async fn read_live_manifest_path(
    backend: &dyn StorageBackend,
    registry: &PurgeRegistry,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    mctx: &UnlockedManifestContext,
    expected_blob_name: &OpaqueBlobName,
    resource_id: &str,
    hint_path: Option<&str>,
) -> Result<String, DesktopError> {
    let (manifest_bytes, _) = backend
        .get_blob(&mctx.manifest_addr)
        .await?
        .into_bytes_bounded(crate::state::MAX_MANIFEST_BLOB_BYTES)
        .await?;
    let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
    let manifest = mctx
        .wkek_handle
        .with_lock(|key| encrypted.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT))?;
    let manifest_handle = registry.register_secret(manifest);
    let resolved = manifest_handle.with_lock(|m| {
        resolve_live_manifest_path_in_manifest(m, expected_blob_name, resource_id, hint_path)
    });
    manifest_handle.purge_now();
    resolved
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
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_authoritative_manifest_path_for_open(
    state: &DesktopAppState,
    op_registry: &PurgeRegistry,
    session_handle: &SharedSecretHandle<LocalSession>,
    core_ws_id: &WorkspaceId,
    storage_ws_id: &veil_storage::WorkspaceId,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    device_id: &DeviceId,
    keypair_handle: &SharedSecretHandle<UnlockedDeviceKeypair>,
    backend: &dyn StorageBackend,
    blob_name: &OpaqueBlobName,
    resource_id: &str,
    fallback_virtual_path: &str,
) -> Result<Option<(String, String)>, DesktopError> {
    let mctx = match unlock_manifest_with_mode(
        state,
        op_registry,
        session_handle,
        core_ws_id,
        storage_ws_id,
        device_id,
        keypair_handle,
        None,
    )
    .await
    {
        Ok(Some(mctx)) => mctx,
        Err(DesktopError::SessionLocked(msg)) => return Err(DesktopError::SessionLocked(msg)),
        Ok(None) | Err(_) => return Ok(None),
    };

    let resolved = read_live_manifest_path(
        backend,
        op_registry,
        crypto_ws_id,
        &mctx,
        blob_name,
        resource_id,
        Some(fallback_virtual_path),
    )
    .await;
    mctx.purge_now();

    match resolved {
        Ok(live_path) => {
            let live_filename = leaf_filename_from_virtual_path(&live_path).to_owned();
            Ok(Some((live_path, live_filename)))
        }
        Err(_) => Ok(None),
    }
}

pub(crate) async fn update_workspace_manifest_with_retry<F>(
    backend: &dyn StorageBackend,
    registry: &PurgeRegistry,
    crypto_ws_id: &veil_crypto::WorkspaceId,
    mctx: &UnlockedManifestContext,
    now: DateTime<Utc>,
    mut mutate: F,
) -> Result<u64, DesktopError>
where
    F: FnMut(&mut WorkspaceManifest) -> Result<(), DesktopError>,
{
    for attempt in 0..MAX_MANIFEST_UPDATE_RETRIES {
        let (manifest_bytes, manifest_meta) = backend
            .get_blob(&mctx.manifest_addr)
            .await?
            .into_bytes_bounded(crate::state::MAX_MANIFEST_BLOB_BYTES)
            .await?;
        let encrypted = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
        let manifest = mctx
            .wkek_handle
            .with_lock(|key| encrypted.open(crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT))?;
        let manifest_handle = registry.register_secret(manifest);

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
            Ok::<(u64, Vec<u8>), DesktopError>((rev, wire))
        });
        manifest_handle.purge_now();
        let (new_rev, updated_wire) = seal_res?;

        match backend
            .put_blob_atomic(
                &mctx.manifest_addr,
                BlobStream::from_bytes(updated_wire),
                WriteCondition::IfMatch(manifest_meta.version),
            )
            .await
        {
            Ok(_) => return Ok(new_rev),
            Err(err) if err.is_conflict() && attempt + 1 < MAX_MANIFEST_UPDATE_RETRIES => {}
            Err(err) => return Err(DesktopError::Storage(err)),
        }
    }

    Err(DesktopError::Conflict(
        "exceeded optimistic-concurrency retries while updating workspace manifest".to_owned(),
    ))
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
) -> Result<
    (
        Vec<(String, String, RecipientDevicePublicKey)>,
        BTreeSet<String>,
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
    mut verify_continuity: F,
) -> Result<
    (
        Vec<(String, String, RecipientDevicePublicKey)>,
        BTreeSet<String>,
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

    verify_continuity()?;
    let own_devices = {
        let session_snapshot = session_handle.with_lock(|s| s.clone());
        let res = api.list_devices(&session_snapshot.access_token).await;
        drop(session_snapshot);
        res?
    };
    let verified_own = veil_cli::collect_verified_caller_active_devices(
        state.session_store(),
        &caller_user_id,
        caller_device_id,
        &own_devices.devices,
        false,
    )?;
    let own_added = verified_own.len();
    for (uid, dev_id, pk) in verified_own {
        seen_devices.insert(dev_id.clone());
        recipients.push((uid, dev_id, pk));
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
        let resp = {
            let session_snapshot = session_handle.with_lock(|s| s.clone());
            let res = api
                .get_user_device_public_keys(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &user_id,
                    core_ws_id,
                    resource_id,
                    caller_device_id,
                )
                .await;
            drop(session_snapshot);
            res?
        };
        let mut added = 0usize;
        for dev in &resp.devices {
            if dev.status == "active" && seen_devices.insert(dev.device_id.clone()) {
                let pk = RecipientDevicePublicKey::from_user_device_dto(dev)?;
                recipients.push((dev.user_id.clone(), dev.device_id.clone(), pk));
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
        verify_continuity()?;
        let lookup_res = {
            let session_snapshot = session_handle.with_lock(|s| s.clone());
            let res = api
                .get_user_device_public_keys(
                    &session_snapshot.access_token,
                    session_snapshot.step_up_token.as_ref(),
                    &user_id,
                    core_ws_id,
                    resource_id,
                    caller_device_id,
                )
                .await;
            drop(session_snapshot);
            res
        };
        match lookup_res {
            Ok(resp) => {
                let mut added = 0usize;
                for dev in &resp.devices {
                    if dev.status == "active" && seen_devices.insert(dev.device_id.clone()) {
                        let pk = RecipientDevicePublicKey::from_user_device_dto(dev)?;
                        recipients.push((dev.user_id.clone(), dev.device_id.clone(), pk));
                        added += 1;
                    }
                }
                if added > 0 {
                    surviving_collaborators.insert(user_id.as_str().to_owned());
                }
            }
            Err(veil_cli::CliError::Server { status: 404, .. }) => {
                // Collaborator removed or no longer in workspace; prune cleanly.
            }
            Err(err) => return Err(err.into()),
        }
    }

    if recipients.is_empty() {
        return Err(DesktopError::Config(
            "no active enrolled devices available to wrap key envelopes".to_owned(),
        ));
    }

    Ok((recipients, surviving_collaborators))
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
}
