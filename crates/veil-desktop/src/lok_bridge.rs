//! Sandboxed `LibreOfficeKit` (LOK) host bridge and Tauri v2 IPC commands for
//! `veil-desktop` (Story `#97`; `ADR-002`; HLR §2, §4, §6, §7).
//!
//! # Security & Architecture Invariants
//! - Inherits `#![forbid(unsafe_code)]` from the `veil-desktop` crate root. All
//!   `LibreOfficeKit` dynamic loading and C ABI calls stay quarantined inside the
//!   out-of-process `veil-lok-worker` binary (`crates/veil-lok-worker/src/ffi.rs`).
//! - Spawns and supervises `veil-lok-worker` strictly through
//!   [`veil_sandbox::SandboxExecutor::spawn`] — zero direct `std::process::Command::new`.
//! - Spawns and owns each worker on a **dedicated persistent OS supervisor thread**
//!   (`veil-lok-worker-supervisor`) so Linux `PR_SET_PDEATHSIG(SIGKILL)` never kills
//!   the worker prematurely when short-lived Tokio blocking threads exit.
//! - Enforces OS display-capture protection, sandbox posture, authenticated session
//!   continuity, access-token expiration, capability-claim expiration,
//!   `CapabilityAccessMode::Editable`, and mandatory `#44` [`crate::watermark::WatermarkState`]
//!   verification fail-closed on every document IPC command.
//! - Double-validates UNO commands via [`veil_lok_worker::validate_uno_command`] on
//!   both the desktop host and the sandboxed worker.
//! - Attaches teardown hooks to ALL 4 desktop lifecycle registries
//!   (`session_purge_registry`, `document_close_hooks`, `document_loss_hooks`, and
//!   `WatermarkState::register_fail_closed_hook`) plus `Drop` so close, lock, logout,
//!   window close, app exit, expiry, display-capture loss, and watermark tamper
//!   deterministically kill and reap the worker and suppress post-close events.

use core::fmt;
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tauri::{AppHandle, Emitter as _, State};
use tokio::sync::oneshot;
use uuid::Uuid;
use veil_cli::{CapabilityAccessMode, SecretText};
use veil_crypto::{MemoryLockPolicy, PurgeRegistry, SecretBuffer, SharedSecretHandle};
use veil_lok_worker::{
    DEFAULT_WORKSPACE_SCRATCH_QUOTA_BYTES, DocumentMetadata, EphemeralWipeBudget,
    LOK_IPC_MAX_FRAME_BYTES, LokCallbackEvent, LokDiscoverySource, LokDocumentFormat, LokError,
    LokKeyEventType, LokMouseEventType, LokRuntimeDiscovery, LokTextSelectionType, LokWorkerClient,
    MAX_DOCUMENT_BYTES, MAX_PREVIEW_DIMENSION_PX, MAX_TILE_DIMENSION_PX, MockLokEngine,
    MouseEventParams, RenderTileParams, TileRgba, VEIL_LOK_PROGRAM_PATH_ENV,
    VEIL_LOK_SCRATCH_QUOTA_BYTES_ENV, WorkerLoop, discover_libreoffice_program_path_with_env,
    lok_default_sandbox_policy, validate_cell_address, validate_tile_dimensions,
    validate_uno_command, wipe_and_remove_ephemeral_dir, wipe_and_remove_ephemeral_dir_with_budget,
};
#[cfg(target_os = "linux")]
use veil_sandbox::linux::{LinuxNamespaceConfig, LinuxNamespaceSandboxExecutor};
#[cfg(target_os = "windows")]
use veil_sandbox::windows::{AppContainerSandboxExecutor, apply_owner_only_protected_dacl};
use veil_sandbox::{
    MemoryPipeChannel, MemoryPipeConfig, MemoryPipePair, OsPipeSandboxExecutor,
    SandboxConfinementTier, SandboxExecutor, SandboxPolicy, SandboxProcess, SandboxSpawnSpec,
};
use zeroize::{Zeroize, Zeroizing};

use crate::editor_io::{
    EditorIoCloseRequest, EditorIoCloseResponseDto, EditorIoService, EditorSaveDocumentRequest,
    EditorSaveDocumentResponseDto,
};
use crate::editor_runtime::EditableDocumentFormat;
use crate::error::DesktopError;
use crate::ipc::{OpenDocumentSessionDto, OpenDocumentSessionRequest};
use crate::sandbox_posture::{SandboxPostureManager, WorkerFailurePhase};
use crate::state::DesktopAppState;
use crate::watermark::{GetDocumentWatermarkSpecRequest, WatermarkSpecDto};

// ---------------------------------------------------------------------------
// Constants & Event Names
// ---------------------------------------------------------------------------

/// Environment variable allowing an explicit, validated override path to the
/// `veil-lok-worker` binary. Fails closed if set to an invalid path.
pub const VEIL_LOK_WORKER_BIN_ENV: &str = "VEIL_LOK_WORKER_BIN";

/// Default IPC I/O timeout for real `LibreOfficeKit` cold-start, rendering, and save operations.
pub const DEFAULT_LOK_IPC_TIMEOUT: Duration = Duration::from_secs(60);

/// Dedicated upper bound on waiting for a LOK worker draft export response so a wedged
/// worker cannot hang background autosave for the full 60-second LOK I/O timeout (`M-5`).
pub const LOK_DRAFT_EXPORT_TIMEOUT: Duration = Duration::from_secs(5);

/// Strips deterministic trailing `\n<!--MOCK_EDITED:...-->` / `\n<!--MOCK_CELL:...-->`
/// markers appended by `veil_lok_worker::MockLokEngine::save_document` so host-side OOXML
/// archive validation runs the real `veil_lok_worker::validate_ooxml_archive` parser even
/// under mock launch modes. NEVER invoked under `LokWorkerLaunchMode::RealSandboxedBinary`.
fn strip_mock_lok_trailing_markers(mut bytes: &[u8]) -> &[u8] {
    while let Some(without_end) = bytes.strip_suffix(b"-->") {
        let Some(marker_pos) = without_end
            .windows(b"\n<!--MOCK_".len())
            .rposition(|w| w == b"\n<!--MOCK_")
        else {
            break;
        };
        let marker_body = &without_end[marker_pos + b"\n<!--MOCK_".len()..];
        if marker_body.starts_with(b"EDITED:") || marker_body.starts_with(b"CELL:") {
            bytes = &without_end[..marker_pos];
        } else {
            break;
        }
    }
    bytes
}

/// Validates incoming/recovered OOXML bytes strictly host-side (`1..=MAX_DOCUMENT_BYTES`
/// and full OOXML archive validation via [`veil_lok_worker::validate_ooxml_archive`])
/// BEFORE killing/reloading/spawning any worker (`H-4`, `H-5`).
fn validate_recovered_lok_bytes(
    launch_mode: LokWorkerLaunchMode,
    format: LokDocumentFormat,
    bytes: &[u8],
) -> Result<(), DesktopError> {
    if bytes.is_empty() {
        return Err(DesktopError::InvalidInput(
            "recovered LibreOfficeKit draft must not be empty".to_owned(),
        ));
    }
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(DesktopError::InvalidInput(format!(
            "recovered document size ({} bytes) exceeds LibreOfficeKit maximum ({MAX_DOCUMENT_BYTES} bytes)",
            bytes.len()
        )));
    }
    let ooxml_bytes = match launch_mode {
        LokWorkerLaunchMode::RealSandboxedBinary => bytes,
        LokWorkerLaunchMode::MockSandboxedBinary | LokWorkerLaunchMode::InProcessMockPipe => {
            strip_mock_lok_trailing_markers(bytes)
        }
    };
    veil_lok_worker::validate_ooxml_archive(format, ooxml_bytes).map_err(DesktopError::from)?;
    Ok(())
}

/// Maximum number of concurrent sandboxed `veil-lok-worker` Office sessions permitted
/// simultaneously inside a single Veil desktop process to bound host RAM consumption.
pub const MAX_CONCURRENT_LOK_SESSIONS: usize = 6;

/// Maximum number of pending commands queued for a single worker supervisor thread.
pub const MAX_SUPERVISOR_PENDING_COMMANDS: usize = 64;

/// Maximum aggregate estimated payload bytes queued for a single worker supervisor thread.
pub const MAX_SUPERVISOR_PENDING_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of concurrent in-flight `lok_open_document` startup attempts.
pub const MAX_PENDING_LOK_OPENS: usize = 4;

/// Maximum aggregate plaintext document bytes buffered across concurrent in-flight
/// `lok_open_document` startups before rejecting additional opens fail-closed.
pub const MAX_PENDING_LOK_OPEN_BYTES: usize = 128 * 1024 * 1024;

/// Maximum aggregate host-managed ephemeral scratch bytes reserved across all active
/// non-mount-namespace LOK workers (512 MiB).
pub const MAX_HOST_LOK_SCRATCH_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

/// Per-worker host scratch quota reservation deducted from `MAX_HOST_LOK_SCRATCH_TOTAL_BYTES`.
const HOST_SCRATCH_RESERVATION_BYTES: u64 = DEFAULT_WORKSPACE_SCRATCH_QUOTA_BYTES;

/// Maximum directories buffered in the background scratch cleanup offload queue.
const MAX_PENDING_SCRATCH_CLEANUP_DIRS: usize = 32;

/// Bounded synchronous fast-pass duration for tearing down normal scratch directories
/// before offloading pathological trees to the background cleanup worker.
const SYNC_SCRATCH_WIPE_FAST_BUDGET: Duration = Duration::from_millis(250);

fn ensure_concurrent_lok_session_capacity<T>(
    sessions: &BTreeMap<Uuid, T>,
    doc_id: Uuid,
) -> Result<(), DesktopError> {
    if !sessions.contains_key(&doc_id) && sessions.len() >= MAX_CONCURRENT_LOK_SESSIONS {
        return Err(DesktopError::InvalidInput(format!(
            "Maximum of {MAX_CONCURRENT_LOK_SESSIONS} open Office documents reached. Close an open document tab before opening another."
        )));
    }
    Ok(())
}

/// Maps any [`DesktopError`] to an opaque, static reason code safe for structured logs
/// so decrypted OOXML metadata, file paths, or native engine errors never appear in logs.
const fn lok_error_reason_code(err: &DesktopError) -> &'static str {
    match err {
        DesktopError::InvalidInput(_) => "invalid_input",
        DesktopError::Config(_) => "config_error",
        DesktopError::NotAuthenticated(_) => "not_authenticated",
        DesktopError::SessionLocked(_) => "session_locked",
        DesktopError::TotpRequired(_) => "totp_required",
        DesktopError::VaultLocked(_) => "vault_locked",
        DesktopError::CapabilityDenied(_) => "capability_denied",
        DesktopError::SecurityVerification { .. } => "security_verification_failed",
        DesktopError::StaleRevokedSignerConfirmationRequired { .. } => {
            "wkek_stale_revoked_signer_confirmation_required"
        }
        DesktopError::DraftAccessRevoked { .. } => "draft_access_revoked",
        DesktopError::DocumentSessionNotFound(_) => "document_session_not_found",
        DesktopError::SecurityPolicyViolation(_) => "security_policy_violation",
        DesktopError::Server { .. } => "server_error",
        DesktopError::Transport(_) => "transport_error",
        DesktopError::Io(_) => "io_error",
        DesktopError::Serialization(_) => "serialization_error",
        DesktopError::Crypto(_) => "crypto_error",
        DesktopError::Conflict(_) => "storage_conflict",
        DesktopError::FolderNotEmpty { .. } => "folder_not_empty",
        DesktopError::Storage(_) => "storage_error",
        DesktopError::Core(_) => "validation_error",
        DesktopError::Sandbox(_) => "sandbox_error",
        DesktopError::SharePartialFailure(_) => "share_partial_failure",
        DesktopError::Runtime(_) => "runtime_error",
    }
}

/// Maximum bounded wait for normal graceful `CloseDocument` + `Shutdown` before escalating to
/// immediate forced process-tree termination (`SIGKILL` / `TerminateJobObject`).
const GRACEFUL_SHUTDOWN_WAIT: Duration = Duration::from_millis(1500);

/// Linux namespace `tmpfs` scratch size (128 MiB) for real `LibreOfficeKit` ephemeral profiles.
#[cfg(target_os = "linux")]
const LINUX_REAL_LOK_TMPFS_BYTES: u64 = 128 * 1024 * 1024;

/// Tauri event emitted when rendered document tiles are invalidated.
pub const EVENT_LOK_INVALIDATE_TILES: &str = "veil://lok-invalidate-tiles";

/// Tauri event emitted when the visible text/cell caret rectangle changes.
pub const EVENT_LOK_CURSOR: &str = "veil://lok-cursor";

/// Tauri event emitted when the text/cell selection rectangles change.
pub const EVENT_LOK_SELECTION: &str = "veil://lok-selection";

/// Tauri event emitted when a UNO formatting/toggle command state changes.
pub const EVENT_LOK_STATE_CHANGED: &str = "veil://lok-state-changed";

/// Tauri event emitted when the active Calc cell formula changes.
pub const EVENT_LOK_CELL_FORMULA: &str = "veil://lok-cell-formula";

/// Tauri event emitted when the active Calc cell address changes.
pub const EVENT_LOK_CELL_ADDRESS: &str = "veil://lok-cell-address";

/// Tauri event emitted when document dimensions change (in twips).
pub const EVENT_LOK_DOCUMENT_SIZE_CHANGED: &str = "veil://lok-document-size-changed";

/// Tauri event emitted when sheet/slide parts or the active part index change.
pub const EVENT_LOK_PARTS_CHANGED: &str = "veil://lok-parts-changed";

/// Byte size of the binary header (`[width_u32_le][height_u32_le]`) prepended to
/// binary tile and part-preview responses.
pub const LOK_TILE_BINARY_HEADER_BYTES: usize = 8;

const SUPPORTED_LOK_FORMATS: [&str; 3] = ["docx", "xlsx", "pptx"];

// ---------------------------------------------------------------------------
// Event Sink Abstraction (Tauri + Headless Test Channel)
// ---------------------------------------------------------------------------

/// Secret-safe sink forwarding asynchronous `veil://lok-*` events to the `WebView`
/// (or into a test channel in headless integration tests).
pub trait LokEventSink: Send + Sync {
    /// Emits a single `veil://lok-*` event with its JSON payload.
    fn emit_event(&self, event_name: &'static str, payload: serde_json::Value);
}

/// Production [`LokEventSink`] backed by Tauri's [`AppHandle::emit`].
pub struct TauriLokEventSink {
    app: AppHandle,
}

impl fmt::Debug for TauriLokEventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TauriLokEventSink").finish_non_exhaustive()
    }
}

impl TauriLokEventSink {
    /// Wraps a Tauri [`AppHandle`] for event forwarding.
    #[must_use]
    pub const fn new(app: AppHandle) -> Self {
        Self { app }
    }
}

impl LokEventSink for TauriLokEventSink {
    fn emit_event(&self, event_name: &'static str, payload: serde_json::Value) {
        let _ = self.app.emit(event_name, payload);
    }
}

/// Test-friendly [`LokEventSink`] capturing emitted events into an unbounded Tokio channel.
#[derive(Debug)]
pub struct ChannelLokEventSink {
    tx: tokio::sync::mpsc::UnboundedSender<(&'static str, serde_json::Value)>,
}

impl ChannelLokEventSink {
    /// Creates a new `(sink, receiver)` pair for deterministic event assertions.
    #[must_use]
    pub fn pair() -> (
        Self,
        tokio::sync::mpsc::UnboundedReceiver<(&'static str, serde_json::Value)>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (Self { tx }, rx)
    }
}

impl LokEventSink for ChannelLokEventSink {
    fn emit_event(&self, event_name: &'static str, payload: serde_json::Value) {
        let _ = self.tx.send((event_name, payload));
    }
}

/// No-op event sink used when callers do not require asynchronous event forwarding.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopLokEventSink;

impl LokEventSink for NoopLokEventSink {
    fn emit_event(&self, _event_name: &'static str, _payload: serde_json::Value) {}
}

// ---------------------------------------------------------------------------
// Configuration & Worker Launch Modes
// ---------------------------------------------------------------------------

/// Selects how [`LokBridgeManager`] launches `veil-lok-worker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LokWorkerLaunchMode {
    /// Production mode: discovers `LibreOffice` and spawns the sandboxed `veil-lok-worker` binary.
    #[default]
    RealSandboxedBinary,
    /// Spawns the real `veil-lok-worker --mock` binary through `veil-sandbox::SandboxExecutor`
    /// without requiring a host `LibreOffice` installation.
    MockSandboxedBinary,
    /// Spawns an in-process `WorkerLoop<MockLokEngine>` across a real OS `MemoryPipePair`
    /// for fast cross-platform unit/integration tests when the worker binary is not pre-built.
    InProcessMockPipe,
}

/// Configuration for [`LokBridgeManager`].
#[derive(Debug, Clone)]
pub struct LokBridgeConfig {
    /// Optional bundled application resources directory (`<app_resources>`).
    pub app_resources_dir: Option<PathBuf>,
    /// Optional explicit override path to `veil-lok-worker[.exe]`.
    pub worker_bin_override: Option<PathBuf>,
    /// Optional explicit override path to `LibreOffice`'s `program` directory.
    pub program_dir_override: Option<PathBuf>,
    /// Worker launch mode (defaults to [`LokWorkerLaunchMode::RealSandboxedBinary`]).
    pub launch_mode: LokWorkerLaunchMode,
    /// Per-RPC I/O timeout for sandbox pipe communication.
    pub io_timeout: Duration,
}

impl Default for LokBridgeConfig {
    fn default() -> Self {
        Self {
            app_resources_dir: None,
            worker_bin_override: None,
            program_dir_override: None,
            launch_mode: LokWorkerLaunchMode::RealSandboxedBinary,
            io_timeout: DEFAULT_LOK_IPC_TIMEOUT,
        }
    }
}

// ---------------------------------------------------------------------------
// IPC Request & Response DTOs
// ---------------------------------------------------------------------------

const fn default_true() -> bool {
    true
}

/// Secret-free runtime availability and sandbox posture summary returned by `lok_runtime_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct LokRuntimeStatusDto {
    /// `true` when `LibreOfficeKit` (or configured mock mode), `veil-lok-worker`, and sandbox
    /// posture are all available to open Office documents.
    pub available: bool,
    /// How the `LibreOffice` runtime path was discovered (`env_override`, `app_resources`,
    /// `system_path`, `mock_mode`, or `unavailable`).
    pub discovery_source: String,
    /// Redacted/safe non-secret display path of the discovered `LibreOffice` runtime, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_path: Option<String>,
    /// `true` when the `veil-lok-worker` binary (or in-process mock transport) is available.
    pub worker_binary_available: bool,
    /// Active OS sandbox confinement tier for LOK worker execution.
    pub sandbox_tier: SandboxConfinementTier,
    /// `true` when host sandbox posture satisfies configured enforcement policy.
    pub sandbox_compliant: bool,
    /// Office formats handled by the WYSIWYG LOK canvas (`["docx", "xlsx", "pptx"]`).
    pub supported_formats: Vec<String>,
    /// `true` when the pure-Rust OOXML fallback editor remains available if LOK is absent.
    pub fallback_available: bool,
    /// Human-readable non-secret status summary or setup guidance.
    pub detail: String,
}

/// Request payload for `lok_open_document`.
///
/// Supports either:
/// - Opening a workspace document directly (`workspace_id` + `resource_id` + `passphrase`), or
/// - Attaching to an already-open Editable Rust document session (`document_session_id`).
#[derive(Deserialize)]
pub struct LokOpenDocumentRequest {
    /// Optional already-open Rust document session ID to attach to LOK.
    #[serde(default)]
    pub document_session_id: Option<Uuid>,
    /// Opaque workspace identifier (required when `document_session_id` is `None`).
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Opaque resource identifier (required when `document_session_id` is `None`).
    #[serde(default)]
    pub resource_id: Option<String>,
    /// Optional explicit device identifier override.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Local device keystore passphrase wrapped in zeroizing [`SecretText`] (required when
    /// `document_session_id` is `None`).
    #[serde(default)]
    pub passphrase: Option<SecretText>,
    /// Optional active desktop session ID pin to guard against mid-flight session swaps.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// When `true` (default), closes and scrubs any previous LOK/editor sessions after
    /// the new document opens successfully.
    #[serde(default = "default_true")]
    pub close_previous_sessions: bool,
    /// When `true`, explicitly requests a `ViewOnly` read-only open without acquiring an edit
    /// lease or starting a renewal heartbeat; all LOK input/mutation/save calls fail closed.
    #[serde(default)]
    pub read_only: bool,
    /// When `true` ("Edit Anyway"), opens editable without acquiring or stealing another
    /// collaborator's edit lease and without starting a renewal heartbeat.
    #[serde(default)]
    pub skip_edit_lease: bool,
}

impl fmt::Debug for LokOpenDocumentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LokOpenDocumentRequest")
            .field("document_session_id", &self.document_session_id)
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("device_id", &self.device_id)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expected_session_id", &self.expected_session_id)
            .field("close_previous_sessions", &self.close_previous_sessions)
            .field("read_only", &self.read_only)
            .field("skip_edit_lease", &self.skip_edit_lease)
            .finish()
    }
}

/// Initial `LibreOfficeKit` callback event captured during `lok_open_document` so the
/// frontend can deterministically replay initial cursor, Calc A1 formula/cell address,
/// and ribbon toggle states even before live `veil://lok-*` event listeners finish attaching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LokInitialEventDto {
    /// Canonical `veil://lok-*` event name (e.g. `veil://lok-cursor`, `veil://lok-cell-formula`).
    pub event: String,
    /// Structured payload matching the corresponding `veil://lok-*` Tauri event schema.
    pub payload: serde_json::Value,
}

/// Non-secret response payload returned by `lok_open_document`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LokOpenDocumentResponseDto {
    /// Verified Rust-side document session summary.
    pub document: OpenDocumentSessionDto,
    /// Document layout metadata reported by `LibreOfficeKit` (type, twips size, parts).
    pub metadata: DocumentMetadata,
    /// Detected Office format (`docx`, `xlsx`, or `pptx`).
    pub format: LokDocumentFormat,
    /// Authenticated in-memory I/O channel identifier tracked in [`EditorIoService`].
    pub channel_id: Uuid,
    /// Server-verified `#44` dynamic watermark specification for the opened document.
    pub watermark_spec: WatermarkSpecDto,
    /// Actual OS sandbox confinement tier actively confining this worker process.
    pub sandbox_tier: SandboxConfinementTier,
    /// Number of previously open LOK/editor sessions purged on document switch.
    pub purged_previous_sessions: usize,
    /// Initial callback events captured on open so the UI never misses initial cursor,
    /// Calc A1 formula/address, or ribbon toggle states.
    #[serde(default)]
    pub initial_events: Vec<LokInitialEventDto>,
}

/// Request payload for `lok_render_tile`.
#[derive(Debug, Clone, Deserialize)]
pub struct LokRenderTileRequest {
    /// Active document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session ID pin.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Zero-based part index (page/sheet/slide).
    pub part: i32,
    /// Requested output canvas width in device pixels (`1..=2048`).
    pub canvas_width_px: u32,
    /// Requested output canvas height in device pixels (`1..=2048`).
    pub canvas_height_px: u32,
    /// Tile X origin in twips.
    pub tile_pos_x_twips: i32,
    /// Tile Y origin in twips.
    pub tile_pos_y_twips: i32,
    /// Tile width in twips (must be `> 0`).
    pub tile_width_twips: i32,
    /// Tile height in twips (must be `> 0`).
    pub tile_height_twips: i32,
}

/// Request payload for `lok_render_part_preview`.
#[derive(Debug, Clone, Deserialize)]
pub struct LokRenderPartPreviewRequest {
    /// Active document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session ID pin.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Zero-based slide/sheet part index.
    pub part: i32,
    /// Maximum preview width in pixels (`1..=1024`).
    pub max_width_px: u32,
    /// Maximum preview height in pixels (`1..=1024`).
    pub max_height_px: u32,
}

/// Request payload for `lok_post_key` (redacts `char_code` in `Debug` and omits `Serialize`).
#[derive(Deserialize)]
pub struct LokPostKeyRequest {
    /// Active document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session ID pin.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// `key_input` or `key_up`.
    pub event_type: LokKeyEventType,
    /// Unicode codepoint (or `0` for non-character keys).
    pub char_code: i32,
    /// `LibreOffice` VCL keycode + modifier mask.
    pub key_code: i32,
}

impl fmt::Debug for LokPostKeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LokPostKeyRequest")
            .field("document_session_id", &self.document_session_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("event_type", &self.event_type)
            .field("char_code", &"[REDACTED]")
            .field("key_code", &"[REDACTED]")
            .finish()
    }
}

/// Request payload for `lok_post_mouse`.
#[derive(Debug, Clone, Deserialize)]
pub struct LokPostMouseRequest {
    /// Active document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session ID pin.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// `mouse_button_down`, `mouse_button_up`, or `mouse_move`.
    pub event_type: LokMouseEventType,
    /// X coordinate in twips.
    pub x_twips: i32,
    /// Y coordinate in twips.
    pub y_twips: i32,
    /// Click count (`1` single, `2` double).
    pub count: i32,
    /// Button bitmask (`1` left, `2` middle, `4` right).
    pub buttons: i32,
    /// Modifier bitmask.
    pub modifier: i32,
}

/// Request payload for `lok_post_uno_command` (redacts `arguments_json` in `Debug`).
#[derive(Deserialize)]
pub struct LokPostUnoCommandRequest {
    /// Active document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session ID pin.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Allowlisted `.uno:*` command string.
    pub command: String,
    /// Optional JSON arguments object wrapped in zeroizing [`SecretText`].
    #[serde(default)]
    pub arguments_json: Option<SecretText>,
}

impl fmt::Debug for LokPostUnoCommandRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LokPostUnoCommandRequest")
            .field("document_session_id", &self.document_session_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("command", &self.command)
            .field(
                "arguments_json",
                &self.arguments_json.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Request payload for `lok_set_part`.
#[derive(Debug, Clone, Deserialize)]
pub struct LokSetPartRequest {
    /// Active document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session ID pin.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Target zero-based sheet/slide/page index.
    pub part: i32,
}

/// Request payload for `lok_set_cell_formula` (redacts `formula` in `Debug`).
#[derive(Deserialize)]
pub struct LokSetCellFormulaRequest {
    /// Active document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session ID pin.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Optional A1-style cell address (e.g., `B4` or `Sheet1.B4`).
    #[serde(default)]
    pub cell_address: Option<String>,
    /// Cell formula or value wrapped in zeroizing [`SecretText`].
    pub formula: SecretText,
}

impl fmt::Debug for LokSetCellFormulaRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LokSetCellFormulaRequest")
            .field("document_session_id", &self.document_session_id)
            .field("expected_session_id", &self.expected_session_id)
            .field("cell_address", &self.cell_address)
            .field("formula", &"[REDACTED]")
            .finish()
    }
}

/// Request payload for `lok_set_client_zoom`.
#[derive(Debug, Clone, Deserialize)]
pub struct LokSetClientZoomRequest {
    /// Active document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session ID pin.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Tile width in pixels (`1..=2048`).
    pub tile_pixel_width: i32,
    /// Tile height in pixels (`1..=2048`).
    pub tile_pixel_height: i32,
    /// Tile width in twips (`> 0`).
    pub tile_twip_width: i32,
    /// Tile height in twips (`> 0`).
    pub tile_twip_height: i32,
}

/// Request payload for `lok_select_text`.
#[derive(Debug, Clone, Deserialize)]
pub struct LokSelectTextRequest {
    /// Active document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session ID pin.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
    /// Selection handle (`start`, `end`, or `reset`).
    pub selection_type: LokTextSelectionType,
    /// X coordinate in twips.
    pub x_twips: i32,
    /// Y coordinate in twips.
    pub y_twips: i32,
}

/// Request payload for `lok_reset_selection` and `lok_poll_events`.
#[derive(Debug, Clone, Deserialize)]
pub struct LokDocumentSessionRefRequest {
    /// Active document session identifier.
    pub document_session_id: Uuid,
    /// Optional active desktop session ID pin.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

/// Non-secret acknowledgement returned by interactive LOK commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LokCommandAckDto {
    /// Always `true` on success.
    pub ok: bool,
    /// Number of worker callback events forwarded during this command.
    pub events_emitted: usize,
}

// ---------------------------------------------------------------------------
// Discovery Helpers (LibreOffice + `veil-lok-worker` Binary)
// ---------------------------------------------------------------------------

/// Expected platform executable filename for the sandboxed LOK worker.
#[must_use]
pub const fn worker_binary_filename() -> &'static str {
    if cfg!(target_os = "windows") {
        "veil-lok-worker.exe"
    } else {
        "veil-lok-worker"
    }
}

#[cfg(target_os = "macos")]
fn is_macos_root_compat_symlink(path: &Path) -> bool {
    matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
}

/// Validates a candidate `veil-lok-worker` executable path fail-closed.
///
/// Rejects non-UTF-8 paths, empty/whitespace paths, ALL Unicode control characters
/// (including ASCII C0/DEL and C1 controls such as `\u{0085}`), parent-directory
/// traversal (`..`), relative paths, symlinked ancestor directories, symlinked leaf
/// binaries, non-regular files, and (on Unix) files without execute permissions.
pub fn validate_worker_binary_path(path: &Path) -> Result<PathBuf, DesktopError> {
    let raw = path.to_str().ok_or_else(|| {
        DesktopError::InvalidInput("veil-lok-worker binary path must be valid UTF-8".to_owned())
    })?;
    if raw.trim().is_empty() {
        return Err(DesktopError::InvalidInput(
            "veil-lok-worker binary path must not be empty".to_owned(),
        ));
    }
    if raw.chars().any(|c| c.is_control() || c == '\0') {
        return Err(DesktopError::InvalidInput(
            "veil-lok-worker binary path must not contain control or NUL characters".to_owned(),
        ));
    }
    if !path.is_absolute() {
        return Err(DesktopError::InvalidInput(format!(
            "veil-lok-worker binary path `{}` must be absolute",
            path.display()
        )));
    }
    let mut current = PathBuf::new();
    for comp in path.components() {
        current.push(comp);
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                return Err(DesktopError::InvalidInput(format!(
                    "veil-lok-worker binary path `{}` must not contain parent-directory traversal",
                    path.display()
                )));
            }
            Component::Normal(_) => {
                let comp_meta = fs::symlink_metadata(&current).map_err(|err| {
                    DesktopError::InvalidInput(format!(
                        "veil-lok-worker binary path component `{}` is not accessible: {err}",
                        current.display()
                    ))
                })?;
                if comp_meta.file_type().is_symlink() {
                    #[cfg(target_os = "macos")]
                    if current != path && is_macos_root_compat_symlink(&current) {
                        continue;
                    }
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "veil-lok-worker binary `{}` must not traverse or point to symlink `{}`",
                        path.display(),
                        current.display()
                    )));
                }
            }
        }
    }
    let meta = fs::symlink_metadata(path).map_err(|err| {
        DesktopError::InvalidInput(format!(
            "veil-lok-worker binary `{}` is not accessible: {err}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "veil-lok-worker binary `{}` must not be a symlink",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(DesktopError::InvalidInput(format!(
            "veil-lok-worker binary `{}` is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        if meta.permissions().mode() & 0o111 == 0 {
            return Err(DesktopError::InvalidInput(format!(
                "veil-lok-worker binary `{}` does not have execute permissions",
                path.display()
            )));
        }
    }
    Ok(path.to_path_buf())
}

/// Discovers the `veil-lok-worker` binary using deterministic, fail-closed precedence:
/// 1. Explicit `override_path` (if `Some`) — fails closed if invalid.
/// 2. `VEIL_LOK_WORKER_BIN` environment variable (if set & non-empty) — fails closed if invalid.
/// 3. `<app_resources>/bin/veil-lok-worker[.exe]` and `<app_resources>/veil-lok-worker[.exe]`.
/// 4. Sibling of `current_exe()` (including `<exe_dir>/../veil-lok-worker[.exe]` when running
///    inside Cargo's `target/<profile>/deps/` directory during integration tests).
pub fn discover_worker_binary(
    override_path: Option<&Path>,
    app_resources_dir: Option<&Path>,
) -> Result<PathBuf, DesktopError> {
    let env_override = std::env::var_os(VEIL_LOK_WORKER_BIN_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    discover_worker_binary_with_inputs(
        override_path,
        env_override.as_deref(),
        app_resources_dir,
        std::env::current_exe().ok().as_deref(),
    )
}

/// Deterministic, testable implementation of [`discover_worker_binary`].
pub fn discover_worker_binary_with_inputs(
    override_path: Option<&Path>,
    env_override: Option<&Path>,
    app_resources_dir: Option<&Path>,
    current_exe: Option<&Path>,
) -> Result<PathBuf, DesktopError> {
    if let Some(explicit) = override_path {
        return validate_worker_binary_path(explicit);
    }
    if let Some(env_path) = env_override {
        return validate_worker_binary_path(env_path);
    }

    let bin_name = worker_binary_filename();
    let mut candidates = Vec::new();
    if let Some(res_dir) = app_resources_dir {
        candidates.push(res_dir.join("bin").join(bin_name));
        candidates.push(res_dir.join(bin_name));
    }
    if let Some(exe) = current_exe
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push(exe_dir.join(bin_name));
        let mut cursor = Some(exe_dir);
        while let Some(dir) = cursor {
            if matches!(
                dir.file_name().and_then(|n| n.to_str()),
                Some("deps" | "build")
            ) && let Some(profile_dir) = dir.parent()
            {
                candidates.push(profile_dir.join(bin_name));
                break;
            }
            cursor = dir.parent();
        }
    }

    for candidate in candidates {
        if let Ok(valid) = validate_worker_binary_path(&candidate) {
            return Ok(valid);
        }
    }

    Err(DesktopError::Runtime(format!(
        "could not locate `{bin_name}` worker binary; build `veil-lok-worker` or set {VEIL_LOK_WORKER_BIN_ENV}"
    )))
}

fn redact_discovery_display_path(discovery: &LokRuntimeDiscovery) -> String {
    match discovery.source {
        LokDiscoverySource::SystemInstall => discovery.program_dir.to_string_lossy().into_owned(),
        LokDiscoverySource::BundledResources => "<app_resources>/libreoffice/program".to_owned(),
        LokDiscoverySource::EnvironmentVariable => {
            let tail = discovery.program_dir.file_name().map_or_else(
                || "program".to_owned(),
                |n| n.to_string_lossy().into_owned(),
            );
            format!("<{VEIL_LOK_PROGRAM_PATH_ENV}>/{tail}")
        }
        LokDiscoverySource::ExplicitPath => {
            let tail = discovery.program_dir.file_name().map_or_else(
                || "program".to_owned(),
                |n| n.to_string_lossy().into_owned(),
            );
            format!("<explicit>/{tail}")
        }
    }
}

const fn discovery_source_label(source: LokDiscoverySource) -> &'static str {
    match source {
        LokDiscoverySource::EnvironmentVariable => "env_override",
        LokDiscoverySource::BundledResources => "app_resources",
        LokDiscoverySource::SystemInstall => "system_path",
        LokDiscoverySource::ExplicitPath => "explicit_path",
    }
}

fn editable_to_lok_format(
    format: EditableDocumentFormat,
) -> Result<LokDocumentFormat, DesktopError> {
    match format {
        EditableDocumentFormat::Docx => Ok(LokDocumentFormat::Docx),
        EditableDocumentFormat::Xlsx => Ok(LokDocumentFormat::Xlsx),
        EditableDocumentFormat::Pptx => Ok(LokDocumentFormat::Pptx),
        EditableDocumentFormat::Txt => Err(DesktopError::InvalidInput(
            "plain text documents (.txt/.csv/.json) use the lightweight text editor, not LibreOfficeKit".to_owned(),
        )),
        EditableDocumentFormat::Markdown => Err(DesktopError::InvalidInput(
            "Markdown documents (.md/.markdown) use the Collectives Markdown Wiki surface, not LibreOfficeKit".to_owned(),
        )),
    }
}

/// Encodes a validated [`TileRgba`] into Veil's zero-copy binary IPC frame:
/// `[width_u32_le: 4B][height_u32_le: 4B][straight RGBA8 pixels]`.
pub fn encode_tile_binary_payload(
    tile: &TileRgba,
    max_dimension_px: u32,
) -> Result<Vec<u8>, DesktopError> {
    let expected_rgba = validate_tile_dimensions(tile.width, tile.height, max_dimension_px)?;
    tile.validate()?;
    if tile.rgba_bytes.len() != expected_rgba {
        return Err(DesktopError::Runtime(format!(
            "LibreOfficeKit tile RGBA byte length mismatch: expected {expected_rgba}, got {}",
            tile.rgba_bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(LOK_TILE_BINARY_HEADER_BYTES + expected_rgba);
    out.extend_from_slice(&tile.width.to_le_bytes());
    out.extend_from_slice(&tile.height.to_le_bytes());
    out.extend_from_slice(&tile.rgba_bytes);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Dedicated Persistent OS Supervisor Thread (`PR_SET_PDEATHSIG` Safe)
// ---------------------------------------------------------------------------

enum WorkerClientTransport {
    Sandboxed(LokWorkerClient<Box<dyn SandboxProcess>>),
    InProcessPipe {
        client: LokWorkerClient<MemoryPipeChannel>,
        worker_join: Option<JoinHandle<()>>,
    },
}

impl WorkerClientTransport {
    fn open_document(
        &mut self,
        format: LokDocumentFormat,
        bytes: Vec<u8>,
    ) -> Result<(DocumentMetadata, Vec<LokCallbackEvent>), LokError> {
        match self {
            Self::Sandboxed(c) => {
                let meta = c.open_document(format, bytes)?;
                let mut evts = c.drain_events();
                if let Ok(polled) = c.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok((meta, evts))
            }
            Self::InProcessPipe { client, .. } => {
                let meta = client.open_document(format, bytes)?;
                let mut evts = client.drain_events();
                if let Ok(polled) = client.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok((meta, evts))
            }
        }
    }

    fn render_tile(&mut self, params: RenderTileParams) -> Result<TileRgba, LokError> {
        match self {
            Self::Sandboxed(c) => c.render_tile(params),
            Self::InProcessPipe { client, .. } => client.render_tile(params),
        }
    }

    fn render_part_preview(
        &mut self,
        part: i32,
        max_width_px: u32,
        max_height_px: u32,
    ) -> Result<TileRgba, LokError> {
        match self {
            Self::Sandboxed(c) => c.render_part_preview(part, max_width_px, max_height_px),
            Self::InProcessPipe { client, .. } => {
                client.render_part_preview(part, max_width_px, max_height_px)
            }
        }
    }

    fn post_key_event(
        &mut self,
        event_type: LokKeyEventType,
        char_code: i32,
        key_code: i32,
    ) -> Result<Vec<LokCallbackEvent>, LokError> {
        match self {
            Self::Sandboxed(c) => {
                c.post_key_event(event_type, char_code, key_code)?;
                let mut evts = c.drain_events();
                if let Ok(polled) = c.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
            Self::InProcessPipe { client, .. } => {
                client.post_key_event(event_type, char_code, key_code)?;
                let mut evts = client.drain_events();
                if let Ok(polled) = client.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
        }
    }

    fn post_mouse_event(
        &mut self,
        params: MouseEventParams,
    ) -> Result<Vec<LokCallbackEvent>, LokError> {
        match self {
            Self::Sandboxed(c) => {
                c.post_mouse_event(params)?;
                let mut evts = c.drain_events();
                if let Ok(polled) = c.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
            Self::InProcessPipe { client, .. } => {
                client.post_mouse_event(params)?;
                let mut evts = client.drain_events();
                if let Ok(polled) = client.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
        }
    }

    fn post_uno_command(
        &mut self,
        command: &str,
        arguments_json: Option<&str>,
    ) -> Result<Vec<LokCallbackEvent>, LokError> {
        match self {
            Self::Sandboxed(c) => {
                c.post_uno_command(command, arguments_json)?;
                let mut evts = c.drain_events();
                if let Ok(polled) = c.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
            Self::InProcessPipe { client, .. } => {
                client.post_uno_command(command, arguments_json)?;
                let mut evts = client.drain_events();
                if let Ok(polled) = client.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
        }
    }

    fn set_part(
        &mut self,
        part: i32,
    ) -> Result<(DocumentMetadata, Vec<LokCallbackEvent>), LokError> {
        match self {
            Self::Sandboxed(c) => {
                let meta = c.set_part(part)?;
                let mut evts = c.drain_events();
                if let Ok(polled) = c.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok((meta, evts))
            }
            Self::InProcessPipe { client, .. } => {
                let meta = client.set_part(part)?;
                let mut evts = client.drain_events();
                if let Ok(polled) = client.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok((meta, evts))
            }
        }
    }

    fn set_cell_formula(
        &mut self,
        cell_address: Option<&str>,
        formula: &str,
    ) -> Result<Vec<LokCallbackEvent>, LokError> {
        match self {
            Self::Sandboxed(c) => {
                c.set_cell_formula(cell_address, formula)?;
                let mut evts = c.drain_events();
                if let Ok(polled) = c.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
            Self::InProcessPipe { client, .. } => {
                client.set_cell_formula(cell_address, formula)?;
                let mut evts = client.drain_events();
                if let Ok(polled) = client.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
        }
    }

    fn set_client_zoom(
        &mut self,
        tile_pixel_width: i32,
        tile_pixel_height: i32,
        tile_twip_width: i32,
        tile_twip_height: i32,
    ) -> Result<Vec<LokCallbackEvent>, LokError> {
        match self {
            Self::Sandboxed(c) => {
                c.set_client_zoom(
                    tile_pixel_width,
                    tile_pixel_height,
                    tile_twip_width,
                    tile_twip_height,
                )?;
                Ok(c.drain_events())
            }
            Self::InProcessPipe { client, .. } => {
                client.set_client_zoom(
                    tile_pixel_width,
                    tile_pixel_height,
                    tile_twip_width,
                    tile_twip_height,
                )?;
                Ok(client.drain_events())
            }
        }
    }

    fn select_text(
        &mut self,
        selection_type: LokTextSelectionType,
        x_twips: i32,
        y_twips: i32,
    ) -> Result<Vec<LokCallbackEvent>, LokError> {
        match self {
            Self::Sandboxed(c) => {
                c.select_text(selection_type, x_twips, y_twips)?;
                let mut evts = c.drain_events();
                if let Ok(polled) = c.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
            Self::InProcessPipe { client, .. } => {
                client.select_text(selection_type, x_twips, y_twips)?;
                let mut evts = client.drain_events();
                if let Ok(polled) = client.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
        }
    }

    fn reset_selection(&mut self) -> Result<Vec<LokCallbackEvent>, LokError> {
        match self {
            Self::Sandboxed(c) => {
                c.reset_selection()?;
                let mut evts = c.drain_events();
                if let Ok(polled) = c.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
            Self::InProcessPipe { client, .. } => {
                client.reset_selection()?;
                let mut evts = client.drain_events();
                if let Ok(polled) = client.poll_and_drain_events() {
                    evts.extend(polled);
                }
                Ok(evts)
            }
        }
    }

    fn poll_events(&mut self) -> Result<Vec<LokCallbackEvent>, LokError> {
        match self {
            Self::Sandboxed(c) => c.poll_and_drain_events(),
            Self::InProcessPipe { client, .. } => client.poll_and_drain_events(),
        }
    }

    fn save_document(
        &mut self,
        target_format: LokDocumentFormat,
    ) -> Result<Zeroizing<Vec<u8>>, LokError> {
        match self {
            Self::Sandboxed(c) => c.save_document(target_format),
            Self::InProcessPipe { client, .. } => client.save_document(target_format),
        }
    }

    fn pid(&self) -> Option<u32> {
        match self {
            Self::Sandboxed(c) => c.process().pid(),
            Self::InProcessPipe { .. } => None,
        }
    }

    fn force_terminate_and_reap(&mut self) {
        match self {
            Self::Sandboxed(c) => {
                let _ = c.process_mut().terminate_and_reap();
            }
            Self::InProcessPipe {
                client,
                worker_join,
            } => {
                let _ = client.close_document();
                let _ = client.shutdown();
                if let Some(join) = worker_join.take() {
                    let _ = join.join();
                }
            }
        }
    }

    fn shutdown_and_reap(&mut self) {
        match self {
            Self::Sandboxed(c) => {
                let _ = c.close_document();
                let _ = c.shutdown_and_reap();
            }
            Self::InProcessPipe {
                client,
                worker_join,
            } => {
                let _ = client.close_document();
                let _ = client.shutdown();
                if let Some(join) = worker_join.take() {
                    let _ = join.join();
                }
            }
        }
    }
}

enum SupervisorCmd {
    RenderTile {
        params: RenderTileParams,
        reply: oneshot::Sender<Result<TileRgba, DesktopError>>,
    },
    RenderPartPreview {
        part: i32,
        max_width_px: u32,
        max_height_px: u32,
        reply: oneshot::Sender<Result<TileRgba, DesktopError>>,
    },
    PostKey {
        event_type: LokKeyEventType,
        char_code: i32,
        key_code: i32,
        reply: oneshot::Sender<Result<Vec<LokCallbackEvent>, DesktopError>>,
    },
    PostMouse {
        params: MouseEventParams,
        reply: oneshot::Sender<Result<Vec<LokCallbackEvent>, DesktopError>>,
    },
    PostUnoCommand {
        command: String,
        arguments_json: Option<Zeroizing<String>>,
        reply: oneshot::Sender<Result<Vec<LokCallbackEvent>, DesktopError>>,
    },
    SetPart {
        part: i32,
        reply: oneshot::Sender<Result<(DocumentMetadata, Vec<LokCallbackEvent>), DesktopError>>,
    },
    SetCellFormula {
        cell_address: Option<String>,
        formula: Zeroizing<String>,
        reply: oneshot::Sender<Result<Vec<LokCallbackEvent>, DesktopError>>,
    },
    SetClientZoom {
        tile_pixel_width: i32,
        tile_pixel_height: i32,
        tile_twip_width: i32,
        tile_twip_height: i32,
        reply: oneshot::Sender<Result<Vec<LokCallbackEvent>, DesktopError>>,
    },
    SelectText {
        selection_type: LokTextSelectionType,
        x_twips: i32,
        y_twips: i32,
        reply: oneshot::Sender<Result<Vec<LokCallbackEvent>, DesktopError>>,
    },
    ResetSelection {
        reply: oneshot::Sender<Result<Vec<LokCallbackEvent>, DesktopError>>,
    },
    PollEvents {
        reply: oneshot::Sender<Result<Vec<LokCallbackEvent>, DesktopError>>,
    },
    SaveDocument {
        target_format: LokDocumentFormat,
        reply: oneshot::Sender<Result<Zeroizing<Vec<u8>>, DesktopError>>,
    },
    ReloadDocument {
        format: LokDocumentFormat,
        bytes: Zeroizing<Vec<u8>>,
        reply: oneshot::Sender<Result<(DocumentMetadata, Vec<LokCallbackEvent>), DesktopError>>,
    },
}

impl SupervisorCmd {
    fn estimated_bytes(&self) -> usize {
        let base = core::mem::size_of::<Self>();
        let extra = match self {
            Self::PostUnoCommand {
                command,
                arguments_json,
                ..
            } => command
                .len()
                .saturating_add(arguments_json.as_ref().map_or(0, |v| v.len())),
            Self::SetCellFormula {
                cell_address,
                formula,
                ..
            } => cell_address
                .as_ref()
                .map_or(0, String::len)
                .saturating_add(formula.len()),
            Self::ReloadDocument { bytes, .. } => bytes.len(),
            Self::RenderTile { .. }
            | Self::RenderPartPreview { .. }
            | Self::PostKey { .. }
            | Self::PostMouse { .. }
            | Self::SetPart { .. }
            | Self::SetClientZoom { .. }
            | Self::SelectText { .. }
            | Self::ResetSelection { .. }
            | Self::PollEvents { .. }
            | Self::SaveDocument { .. } => 0,
        };
        base.saturating_add(extra)
    }

    fn is_droppable_on_reload(&self) -> bool {
        matches!(
            self,
            Self::RenderTile { .. } | Self::RenderPartPreview { .. } | Self::PollEvents { .. }
        )
    }
}

struct SupervisorCommandQueueInner {
    queue: VecDeque<(SupervisorCmd, usize)>,
    queued_bytes: usize,
    force_terminate: bool,
    closed: bool,
}

/// Bounded command queue for a single LOK worker supervisor thread with an
/// out-of-band priority `request_force_terminate()` flag that can NEVER be
/// starved or blocked by queued RPC backpressure.
#[derive(Clone)]
struct SupervisorCommandQueue {
    inner: Arc<(Mutex<SupervisorCommandQueueInner>, Condvar)>,
    max_commands: usize,
    max_bytes: usize,
}

impl SupervisorCommandQueue {
    fn new(max_commands: usize, max_bytes: usize) -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(SupervisorCommandQueueInner {
                    queue: VecDeque::new(),
                    queued_bytes: 0,
                    force_terminate: false,
                    closed: false,
                }),
                Condvar::new(),
            )),
            max_commands,
            max_bytes,
        }
    }

    fn try_enqueue(&self, cmd: SupervisorCmd) -> Result<(), DesktopError> {
        let cmd_bytes = cmd.estimated_bytes();
        let (lock, cvar) = &*self.inner;
        let mut guard = lock_unpoisoned(lock);
        if guard.closed || guard.force_terminate {
            return Err(DesktopError::Runtime(
                "LOK worker supervisor channel is closed".to_owned(),
            ));
        }
        if guard.queue.len() >= self.max_commands
            || guard.queued_bytes.saturating_add(cmd_bytes) > self.max_bytes
        {
            return Err(DesktopError::InvalidInput(
                "Office worker request queue is busy; try again shortly".to_owned(),
            ));
        }
        guard.queued_bytes = guard.queued_bytes.saturating_add(cmd_bytes);
        guard.queue.push_back((cmd, cmd_bytes));
        cvar.notify_one();
        Ok(())
    }

    /// Enqueues a bounded `ReloadDocument` payload (up to [`MAX_DOCUMENT_BYTES`]) while
    /// preserving queue-depth limits and dropping stale non-mutating render/poll commands
    /// superseded by the full document reload (`H-3`).
    fn try_enqueue_reload(&self, cmd: SupervisorCmd) -> Result<(), DesktopError> {
        let cmd_bytes = cmd.estimated_bytes();
        if cmd_bytes > MAX_DOCUMENT_BYTES.saturating_add(core::mem::size_of::<SupervisorCmd>()) {
            return Err(DesktopError::InvalidInput(format!(
                "recovered document exceeds LibreOfficeKit maximum ({MAX_DOCUMENT_BYTES} bytes)"
            )));
        }
        let (lock, cvar) = &*self.inner;
        let mut guard = lock_unpoisoned(lock);
        if guard.closed || guard.force_terminate {
            return Err(DesktopError::Runtime(
                "LOK worker supervisor channel is closed".to_owned(),
            ));
        }
        // Drop obsolete non-mutating render/poll commands so normal tile rendering cannot
        // spuriously starve or abort a live document reload.
        if guard
            .queue
            .iter()
            .any(|(queued, _)| queued.is_droppable_on_reload())
        {
            guard
                .queue
                .retain(|(queued, _)| !queued.is_droppable_on_reload());
            guard.queued_bytes = guard
                .queue
                .iter()
                .fold(0usize, |acc, (_, b)| acc.saturating_add(*b));
        }
        if guard.queue.len() >= self.max_commands
            || (guard.queued_bytes > 0
                && guard.queued_bytes.saturating_add(cmd_bytes) > self.max_bytes)
        {
            return Err(DesktopError::InvalidInput(
                "Office worker request queue is busy; try again shortly".to_owned(),
            ));
        }
        guard.queued_bytes = guard.queued_bytes.saturating_add(cmd_bytes);
        guard.queue.push_back((cmd, cmd_bytes));
        cvar.notify_one();
        Ok(())
    }

    /// Out-of-band priority termination signal that immediately drops all
    /// queued commands and wakes the supervisor thread regardless of queue depth.
    fn request_force_terminate(&self) {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock_unpoisoned(lock);
        guard.force_terminate = true;
        guard.closed = true;
        guard.queue.clear();
        guard.queued_bytes = 0;
        cvar.notify_all();
    }

    fn close(&self) {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock_unpoisoned(lock);
        guard.closed = true;
        guard.queue.clear();
        guard.queued_bytes = 0;
        cvar.notify_all();
    }

    fn recv_next(&self) -> Option<SupervisorCmd> {
        let (lock, cvar) = &*self.inner;
        let mut guard = lock_unpoisoned(lock);
        loop {
            if guard.force_terminate {
                return None;
            }
            if let Some((cmd, bytes)) = guard.queue.pop_front() {
                guard.queued_bytes = guard.queued_bytes.saturating_sub(bytes);
                return Some(cmd);
            }
            if guard.closed {
                return None;
            }
            guard = cvar
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Bounded background offload worker for wiping large/pathological ephemeral
/// host scratch trees without stalling UI or shutdown threads.
struct ScratchCleanupWorker {
    queue: Arc<(Mutex<VecDeque<PathBuf>>, Condvar)>,
}

impl ScratchCleanupWorker {
    fn global() -> &'static Self {
        static WORKER: OnceLock<ScratchCleanupWorker> = OnceLock::new();
        WORKER.get_or_init(|| {
            let queue: Arc<(Mutex<VecDeque<PathBuf>>, Condvar)> =
                Arc::new((Mutex::new(VecDeque::new()), Condvar::new()));
            let bg_queue = Arc::clone(&queue);
            let _ = std::thread::Builder::new()
                .name("veil-lok-scratch-cleanup".to_owned())
                .spawn(move || {
                    let (lock, cvar) = &*bg_queue;
                    loop {
                        let next_dir = {
                            let mut guard = lock_unpoisoned(lock);
                            while guard.is_empty() {
                                guard = cvar
                                    .wait(guard)
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                            }
                            guard.pop_front()
                        };
                        if let Some(dir) = next_dir
                            && wipe_and_remove_ephemeral_dir_with_budget(
                                &dir,
                                EphemeralWipeBudget::default(),
                            )
                            .is_err()
                        {
                            tracing::warn!(
                                reason_code = "scratch_wipe_error",
                                "background ephemeral LOK scratch cleanup encountered an error"
                            );
                        }
                    }
                });
            Self { queue }
        })
    }

    /// Runs a bounded synchronous fast pass first so normal scratch directories
    /// are wiped deterministically before returning; offloads any remaining
    /// oversized tree to the bounded background cleanup worker.
    fn wipe_or_offload(dir: &Path) -> bool {
        let fast_budget = EphemeralWipeBudget {
            max_elapsed: SYNC_SCRATCH_WIPE_FAST_BUDGET,
            ..EphemeralWipeBudget::default()
        };
        let fast_res = wipe_and_remove_ephemeral_dir_with_budget(dir, fast_budget);
        if !dir.exists() {
            return fast_res.is_ok();
        }
        let worker = Self::global();
        let (lock, cvar) = &*worker.queue;
        let enqueued = {
            let mut guard = lock_unpoisoned(lock);
            if guard.len() < MAX_PENDING_SCRATCH_CLEANUP_DIRS {
                guard.push_back(dir.to_path_buf());
                cvar.notify_one();
                true
            } else {
                false
            }
        };
        if enqueued {
            true
        } else {
            wipe_and_remove_ephemeral_dir_with_budget(dir, EphemeralWipeBudget::default()).is_ok()
        }
    }
}

/// RAII lease metering an allocated host ephemeral scratch directory against
/// `MAX_HOST_LOK_SCRATCH_TOTAL_BYTES` and deterministically wiping/offloading on drop.
struct HostScratchLease {
    path: PathBuf,
    reserved_bytes: u64,
    active_total: Arc<AtomicU64>,
    released: bool,
}

impl HostScratchLease {
    fn acquire(active_total: Arc<AtomicU64>) -> Result<Self, DesktopError> {
        let mut cur = active_total.load(Ordering::SeqCst);
        loop {
            let next = cur.saturating_add(HOST_SCRATCH_RESERVATION_BYTES);
            if next > MAX_HOST_LOK_SCRATCH_TOTAL_BYTES {
                return Err(DesktopError::InvalidInput(
                    "Aggregate Office scratch storage quota reached. Close an open Office document before opening another."
                        .to_owned(),
                ));
            }
            match active_total.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break,
                Err(observed) => cur = observed,
            }
        }

        match allocate_host_ephemeral_scratch_dir() {
            Ok(path) => Ok(Self {
                path,
                reserved_bytes: HOST_SCRATCH_RESERVATION_BYTES,
                active_total,
                released: false,
            }),
            Err(err) => {
                release_atomic_u64(&active_total, HOST_SCRATCH_RESERVATION_BYTES);
                Err(err)
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn cleanup_now(mut self) -> bool {
        self.cleanup_inner()
    }

    fn cleanup_inner(&mut self) -> bool {
        if self.released {
            return true;
        }
        self.released = true;
        let ok = ScratchCleanupWorker::wipe_or_offload(&self.path);
        release_atomic_u64(&self.active_total, self.reserved_bytes);
        ok
    }
}

impl Drop for HostScratchLease {
    fn drop(&mut self) {
        let _ = self.cleanup_inner();
    }
}

fn release_atomic_u64(counter: &AtomicU64, amount: u64) {
    let mut cur = counter.load(Ordering::SeqCst);
    while let Err(next) = counter.compare_exchange_weak(
        cur,
        cur.saturating_sub(amount),
        Ordering::SeqCst,
        Ordering::SeqCst,
    ) {
        cur = next;
    }
}

struct SpawnedSupervisorInner {
    metadata: DocumentMetadata,
    initial_events: Vec<LokCallbackEvent>,
    actual_sandbox_tier: SandboxConfinementTier,
    worker_pid: Option<u32>,
    worker_purge_registry: PurgeRegistry,
    host_scratch_lease: Option<HostScratchLease>,
    supervisor_exited: Arc<(Mutex<bool>, Condvar)>,
    cmd_queue: SupervisorCommandQueue,
    join_handle: JoinHandle<()>,
}

struct SpawnedSupervisor {
    inner: Option<SpawnedSupervisorInner>,
}

impl SpawnedSupervisor {
    fn new(inner: SpawnedSupervisorInner) -> Self {
        Self { inner: Some(inner) }
    }

    fn into_active_session(
        mut self,
        document_session_id: Uuid,
        owner_session_id: Uuid,
        format: LokDocumentFormat,
        read_only: bool,
        initial_dirty: bool,
        base_plaintext_sha256: [u8; 32],
    ) -> Option<(ActiveLokSession, DocumentMetadata, Vec<LokCallbackEvent>)> {
        let inner = self.inner.take()?;
        let active_session = ActiveLokSession {
            document_session_id,
            owner_session_id,
            format,
            read_only,
            session_epoch: 0,
            sandbox_tier: inner.actual_sandbox_tier,
            worker_pid: inner.worker_pid,
            worker_purge_registry: inner.worker_purge_registry,
            host_scratch_lease: inner.host_scratch_lease,
            supervisor_exited: inner.supervisor_exited,
            cmd_queue: inner.cmd_queue,
            join_handle: Some(inner.join_handle),
            active: Arc::new(AtomicBool::new(true)),
            terminated: false,
            dirty: initial_dirty,
            edit_revision: if initial_dirty { 2 } else { 1 },
            base_plaintext_sha256,
        };
        Some((active_session, inner.metadata, inner.initial_events))
    }
}

impl Drop for SpawnedSupervisor {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            inner.cmd_queue.request_force_terminate();
            let _ = inner.worker_purge_registry.on_file_close();
            let _ = inner.join_handle.join();
            if let Some(lease) = inner.host_scratch_lease {
                let _ = lease.cleanup_now();
            }
        }
    }
}

struct SupervisorSpawnPlan {
    launch_mode: LokWorkerLaunchMode,
    worker_bin: Option<PathBuf>,
    program_dir: Option<PathBuf>,
    io_timeout: Duration,
    sandbox_posture: Arc<SandboxPostureManager>,
    format: LokDocumentFormat,
    document_bytes: Zeroizing<Vec<u8>>,
    cancel_flag: Arc<AtomicBool>,
    active_attempt_registry: Arc<Mutex<Option<PurgeRegistry>>>,
    active_host_scratch_bytes: Arc<AtomicU64>,
}

/// Phase-tagged startup/open error enforcing that weaker-isolation adaptive fallback
/// is strictly limited to pre-submission OS sandbox startup failures and NEVER runs
/// after untrusted document bytes have been transmitted to a worker or after cancellation.
#[derive(Debug)]
enum LokLaunchError {
    SandboxStartup(DesktopError),
    PostSubmission(DesktopError),
    Cancelled(DesktopError),
}

/// Executes a primary native-sandbox launch/open attempt and permits adaptive
/// fallback ONLY on `PreSubmissionStartup` failures when `posture` allows it.
///
/// Post-submission failures and cancellations ALWAYS fail closed without invoking `fallback`.
fn execute_primary_with_adaptive_fallback<T, FPrimary, FFallback>(
    posture: &SandboxPostureManager,
    primary_label: &'static str,
    primary: FPrimary,
    fallback: FFallback,
) -> Result<T, DesktopError>
where
    FPrimary: FnOnce() -> Result<T, LokLaunchError>,
    FFallback: FnOnce() -> Result<T, DesktopError>,
{
    match primary() {
        Ok(value) => Ok(value),
        Err(LokLaunchError::Cancelled(err)) => Err(err),
        Err(LokLaunchError::PostSubmission(desktop_err)) => {
            let reason_code = lok_error_reason_code(&desktop_err);
            tracing::warn!(
                sandbox_tier = primary_label,
                failure_phase = "post_submission_document_processing",
                reason_code = reason_code,
                "sandboxed LibreOfficeKit worker failed after document submission; refusing weaker-isolation fallback"
            );
            Err(desktop_err)
        }
        Err(LokLaunchError::SandboxStartup(desktop_err)) => {
            let reason_code = lok_error_reason_code(&desktop_err);
            if posture.allows_adaptive_fallback(WorkerFailurePhase::PreSubmissionStartup) {
                tracing::warn!(
                    sandbox_tier = primary_label,
                    failure_phase = "pre_submission_startup",
                    reason_code = reason_code,
                    "native OS sandbox failed before document submission in PlatformAdaptive mode; falling back to OsPipeSandboxExecutor"
                );
                fallback()
            } else {
                Err(DesktopError::SecurityPolicyViolation(format!(
                    "strict OS sandbox required for LibreOfficeKit worker and {primary_label} startup failed ({reason_code})"
                )))
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_real_writable_dir(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.is_dir() && !meta.permissions().readonly()
}

#[cfg_attr(not(target_os = "windows"), allow(clippy::unnecessary_wraps))]
fn select_host_scratch_parent_dir() -> Result<PathBuf, DesktopError> {
    #[cfg(target_os = "linux")]
    {
        let dev_shm = Path::new("/dev/shm");
        if is_real_writable_dir(dev_shm) {
            return Ok(dev_shm.to_path_buf());
        }
        Ok(std::env::temp_dir())
    }
    #[cfg(target_os = "macos")]
    {
        let private_tmp = Path::new("/private/tmp");
        if is_real_writable_dir(private_tmp) {
            return Ok(private_tmp.to_path_buf());
        }
        let fallback = std::env::temp_dir();
        Ok(fs::canonicalize(&fallback).unwrap_or(fallback))
    }
    #[cfg(target_os = "windows")]
    {
        ensure_windows_private_host_scratch_parent()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(std::env::temp_dir())
    }
}

/// Resolves and strictly validates the Windows per-user local app-data base directory
/// (`%LOCALAPPDATA%` or `%USERPROFILE%\AppData\Local`) for private LOK scratch storage.
///
/// Rejects missing/empty env vars, non-UTF-8/control characters, UNC/device paths
/// (`\\...`, `//...`), non-drive-anchored paths, and `..` traversal components fail-closed
/// instead of ever falling back to shared `std::env::temp_dir()`.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn resolve_windows_private_scratch_base_from_env(
    local_app_data: Option<&OsStr>,
    user_profile: Option<&OsStr>,
) -> Result<PathBuf, DesktopError> {
    let (raw_os, append_appdata_local) = if let Some(val) = local_app_data.filter(|v| !v.is_empty())
    {
        (val, false)
    } else if let Some(val) = user_profile.filter(|v| !v.is_empty()) {
        (val, true)
    } else {
        return Err(DesktopError::SecurityPolicyViolation(
            "Windows private LOK scratch directory requires LOCALAPPDATA or USERPROFILE; refusing shared temp_dir"
                .to_owned(),
        ));
    };

    let Some(raw_str) = raw_os.to_str() else {
        return Err(DesktopError::SecurityPolicyViolation(
            "Windows private LOK scratch base path must be valid UTF-8".to_owned(),
        ));
    };
    if raw_str.chars().any(char::is_control) {
        return Err(DesktopError::SecurityPolicyViolation(
            "Windows private LOK scratch base path must not contain control characters".to_owned(),
        ));
    }
    if raw_str.starts_with(r"\\") || raw_str.starts_with("//") {
        return Err(DesktopError::SecurityPolicyViolation(
            "Windows private LOK scratch base must not be a UNC or device path".to_owned(),
        ));
    }
    let bytes = raw_str.as_bytes();
    let drive_anchored = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if !drive_anchored || raw_str.split(['\\', '/']).any(|seg| seg == "..") {
        return Err(DesktopError::SecurityPolicyViolation(
            "Windows private LOK scratch base must be a local drive-anchored path without traversal"
                .to_owned(),
        ));
    }

    let base = PathBuf::from(raw_str);
    if append_appdata_local {
        Ok(base.join("AppData").join("Local"))
    } else {
        Ok(base)
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn normalize_windows_dos_path_for_compare(raw: &str) -> Option<String> {
    if raw.starts_with(r"\\?\UNC\") || raw.starts_with(r"\\.\") {
        return None;
    }
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let normalized = stripped.replace('/', "\\");
    let trimmed = normalized.trim_end_matches('\\');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn is_windows_83_short_component(segment: &str) -> bool {
    if segment.is_empty() || segment.len() > 12 || !segment.is_ascii() {
        return false;
    }
    let Some((prefix, rest)) = segment.rsplit_once('~') else {
        return false;
    };
    if prefix.is_empty()
        || prefix.len() > 6
        || prefix.contains('~')
        || prefix.contains('.')
        || !prefix
            .chars()
            .all(|c| !c.is_control() && c != '\\' && c != '/')
    {
        return false;
    }
    let (digits, ext) = match rest.split_once('.') {
        Some((d, e)) => (d, Some(e)),
        None => (rest, None),
    };
    if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(ext) = ext
        && (ext.is_empty() || ext.len() > 3 || ext.contains('.'))
    {
        return false;
    }
    true
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn windows_dos_paths_equivalent_allowing_83_short(raw: &str, canonical: &str) -> bool {
    let (Some(raw_norm), Some(canon_norm)) = (
        normalize_windows_dos_path_for_compare(raw),
        normalize_windows_dos_path_for_compare(canonical),
    ) else {
        return false;
    };
    let raw_parts: Vec<&str> = raw_norm.split('\\').filter(|s| !s.is_empty()).collect();
    let canon_parts: Vec<&str> = canon_norm.split('\\').filter(|s| !s.is_empty()).collect();
    if raw_parts.is_empty() || raw_parts.len() != canon_parts.len() {
        return false;
    }
    let drive_raw = raw_parts[0];
    let drive_canon = canon_parts[0];
    if drive_raw.len() != 2
        || !drive_raw.as_bytes()[0].is_ascii_alphabetic()
        || drive_raw.as_bytes()[1] != b':'
        || !drive_raw.eq_ignore_ascii_case(drive_canon)
    {
        return false;
    }
    raw_parts[1..]
        .iter()
        .zip(canon_parts[1..].iter())
        .all(|(r, c)| r.eq_ignore_ascii_case(c) || is_windows_83_short_component(r))
}

#[cfg(target_os = "windows")]
fn reject_windows_reparse_components(path: &Path) -> Result<(), DesktopError> {
    use std::os::windows::fs::MetadataExt as _;
    use std::path::Component;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        match component {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                return Err(DesktopError::SecurityPolicyViolation(
                    "Windows private LOK scratch path must not contain parent traversal (`..`)"
                        .to_owned(),
                ));
            }
            Component::Normal(_) => {
                let meta = fs::symlink_metadata(&current).map_err(|err| {
                    DesktopError::Runtime(format!(
                        "Windows private LOK scratch ancestor inaccessible ({}): {err}",
                        current.display()
                    ))
                })?;
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(DesktopError::SecurityPolicyViolation(
                        "Windows private LOK scratch path traverses a symlink, junction, or reparse point"
                            .to_owned(),
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn canonicalize_and_verify_windows_local_dir(path: &Path) -> Result<PathBuf, DesktopError> {
    let path_str = path.to_string_lossy();
    let Some(path_norm) = normalize_windows_dos_path_for_compare(&path_str) else {
        return Err(DesktopError::SecurityPolicyViolation(
            "Windows private LOK scratch path is not a local DOS path".to_owned(),
        ));
    };
    // Inspect per-component reparse attributes directly before canonicalization so valid
    // Windows 8.3 short aliases (e.g. `C:\Users\RUNNER~1\...`) are accepted while symlinks,
    // junctions, and volume mount points are rejected fail-closed even if named like 8.3 aliases.
    reject_windows_reparse_components(path)?;

    let canonical = fs::canonicalize(path).map_err(|err| {
        DesktopError::Runtime(format!(
            "failed to canonicalize Windows private LOK scratch directory: {err}"
        ))
    })?;
    let canon_str = canonical.to_string_lossy();
    let Some(canon_norm) = normalize_windows_dos_path_for_compare(&canon_str) else {
        return Err(DesktopError::SecurityPolicyViolation(
            "Windows private LOK scratch path resolved to non-local canonical target".to_owned(),
        ));
    };
    if !windows_dos_paths_equivalent_allowing_83_short(&path_norm, &canon_norm) {
        return Err(DesktopError::SecurityPolicyViolation(
            "Windows private LOK scratch path traverses a symlink, junction, or reparse point"
                .to_owned(),
        ));
    }
    let canon_path = PathBuf::from(&canon_norm);
    reject_windows_reparse_components(&canon_path)?;
    Ok(canon_path)
}

#[cfg(target_os = "windows")]
fn ensure_windows_private_host_scratch_parent() -> Result<PathBuf, DesktopError> {
    use std::os::windows::fs::MetadataExt as _;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let local_app_data = std::env::var_os("LOCALAPPDATA");
    let user_profile = std::env::var_os("USERPROFILE");
    let base_root = resolve_windows_private_scratch_base_from_env(
        local_app_data.as_deref(),
        user_profile.as_deref(),
    )?;

    let base_meta = fs::symlink_metadata(&base_root).map_err(|err| {
        DesktopError::Runtime(format!("Windows LOCALAPPDATA base inaccessible: {err}"))
    })?;
    if base_meta.file_type().is_symlink()
        || (base_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || !base_meta.is_dir()
    {
        return Err(DesktopError::SecurityPolicyViolation(
            "Windows private LOK scratch base must be a real non-reparse directory".to_owned(),
        ));
    }
    let mut current = canonicalize_and_verify_windows_local_dir(&base_root)?;

    for segment in ["Veil", "lok-scratch"] {
        current = current.join(segment);
        match fs::create_dir(&current) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(DesktopError::Runtime(format!(
                    "failed to provision Windows private LOK scratch directory: {err}"
                )));
            }
        }
        let seg_meta = fs::symlink_metadata(&current).map_err(|err| {
            DesktopError::Runtime(format!(
                "failed to stat Windows private LOK scratch directory: {err}"
            ))
        })?;
        if seg_meta.file_type().is_symlink()
            || (seg_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || !seg_meta.is_dir()
        {
            return Err(DesktopError::SecurityPolicyViolation(
                "Windows private LOK scratch path must not traverse a symlink or reparse point"
                    .to_owned(),
            ));
        }
    }

    let verified = canonicalize_and_verify_windows_local_dir(&current)?;
    apply_owner_only_protected_dacl(&verified)?;
    Ok(verified)
}

fn compact_scratch_hex_12() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let uuid_bytes = *Uuid::new_v4().as_bytes();
    let sample = [
        uuid_bytes[0],
        uuid_bytes[1],
        uuid_bytes[2],
        uuid_bytes[3],
        uuid_bytes[4],
        uuid_bytes[5],
    ];
    let mut out = String::with_capacity(12);
    for b in sample {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

/// Allocates a unique owner-only (`0o700` on Unix; protected owner-only DACL under
/// `%LOCALAPPDATA%\Veil\lok-scratch` on Windows) host-tracked ephemeral scratch parent
/// directory for non-mount-namespace real `LibreOfficeKit` workers (`OsPipeOnly`, macOS,
/// Windows) so the desktop host can deterministically zero-overwrite and remove all worker
/// scratch files AFTER the worker PID is reaped (even after `SIGKILL`/crash).
fn allocate_host_ephemeral_scratch_dir() -> Result<PathBuf, DesktopError> {
    let base_dir = select_host_scratch_parent_dir()?;
    for _ in 0..8 {
        let candidate = base_dir.join(format!("vh-{}", compact_scratch_hex_12()));
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&candidate).map_err(|err| {
                    DesktopError::Runtime(format!(
                        "failed to stat host ephemeral LOK scratch dir `{}`: {err}",
                        candidate.display()
                    ))
                })?;
                #[cfg(windows)]
                let is_reparse = {
                    use std::os::windows::fs::MetadataExt as _;
                    (meta.file_attributes() & 0x0400) != 0
                };
                #[cfg(not(windows))]
                let is_reparse = false;
                if meta.file_type().is_symlink() || is_reparse || !meta.is_dir() {
                    let _ = wipe_and_remove_ephemeral_dir(&candidate);
                    return Err(DesktopError::SecurityPolicyViolation(
                        "allocated host ephemeral LOK scratch path is not a real directory"
                            .to_owned(),
                    ));
                }
                #[cfg(target_os = "windows")]
                let candidate = {
                    if let Err(err) = apply_owner_only_protected_dacl(&candidate) {
                        let _ = wipe_and_remove_ephemeral_dir(&candidate);
                        return Err(err.into());
                    }
                    match canonicalize_and_verify_windows_local_dir(&candidate) {
                        Ok(verified) => verified,
                        Err(err) => {
                            let _ = wipe_and_remove_ephemeral_dir(&candidate);
                            return Err(err);
                        }
                    }
                };
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(DesktopError::Runtime(format!(
                    "failed to allocate host ephemeral LOK scratch dir under `{}`: {err}",
                    base_dir.display()
                )));
            }
        }
    }
    Err(DesktopError::Runtime(
        "failed to allocate unique host ephemeral LOK scratch directory after retries".to_owned(),
    ))
}

#[cfg(target_os = "linux")]
fn build_linux_lok_policy(
    base: &SandboxPolicy,
    program_dir: Option<&Path>,
    is_mock: bool,
) -> SandboxPolicy {
    let mut policy = base.clone();
    if is_mock {
        return policy;
    }

    let mut mounts: BTreeSet<PathBuf> = policy.readonly_mounts.iter().cloned().collect();
    for system_ro in ["/etc/fonts", "/etc/libreoffice", "/var/cache/fontconfig"] {
        let p = Path::new(system_ro);
        if p.exists() {
            mounts.insert(p.to_path_buf());
        }
    }
    if let Some(prog_dir) = program_dir {
        let root = if prog_dir.file_name().and_then(|n| n.to_str()) == Some("program") {
            prog_dir.parent().unwrap_or(prog_dir)
        } else {
            prog_dir
        };
        let is_default_bound = root.starts_with("/usr")
            || root.starts_with("/lib")
            || root.starts_with("/lib64")
            || root.starts_with("/bin")
            || root.starts_with("/sbin")
            || root.starts_with("/tmp")
            || root.starts_with("/dev");
        if !is_default_bound && root.is_absolute() && root.exists() {
            mounts.insert(root.to_path_buf());
        }
    }
    policy.readonly_mounts = mounts.into_iter().collect();
    policy
}

/// Builds the Windows `AppContainer` sandbox policy for `veil-lok-worker`.
///
/// For real `LibreOfficeKit` (`!is_mock`), disables Arbitrary Code Guard
/// (`disable_dynamic_code = false`) because `LibreOffice`'s Windows x64 C++ UNO
/// bridge (`mscx_uno.dll`, `cpp2uno.cxx`) dynamically generates executable x64
/// vtable trampolines and aborts (`0xC0000409`) under `PROHIBIT_DYNAMIC_CODE`.
/// Zero `AppContainer` capabilities, isolated hidden desktop, per-session SID
/// scratch ACL, Job Object memory/active-process/CPU/UI/clipboard limits, and
/// all other process mitigations (`HEAP_TERMINATE`, `ASLR`, `STRICT_HANDLE_CHECKS`,
/// `EXTENSION_POINT_DISABLE`, `IMAGE_LOAD_NO_REMOTE`, `CHILD_PROCESS_RESTRICTED`)
/// remain strictly enforced.
#[cfg(target_os = "windows")]
fn build_windows_lok_policy(base: &SandboxPolicy, is_mock: bool) -> SandboxPolicy {
    let mut policy = base.clone();
    if !is_mock {
        policy.mitigations.disable_dynamic_code = false;
    }
    policy
}

fn build_lok_spawn_spec(
    worker_bin: &Path,
    program_dir: Option<&Path>,
    is_mock: bool,
    scratch_dir: Option<&str>,
) -> SandboxSpawnSpec {
    let label = if is_mock {
        "veil-lok-worker-mock"
    } else {
        "veil-lok-worker"
    };
    let mut spec = SandboxSpawnSpec::new(worker_bin, label);
    if is_mock {
        spec = spec.with_args(["--mock"]);
    } else if let Some(dir) = program_dir {
        spec = spec.with_env(
            VEIL_LOK_PROGRAM_PATH_ENV,
            dir.to_string_lossy().into_owned(),
        );
    }
    if let Some(scratch) = scratch_dir {
        spec = spec.with_env(veil_lok_worker::VEIL_LOK_SCRATCH_DIR_ENV, scratch);
    }
    spec = spec.with_env(
        VEIL_LOK_SCRATCH_QUOTA_BYTES_ENV,
        DEFAULT_WORKSPACE_SCRATCH_QUOTA_BYTES.to_string(),
    );
    spec
}

type SpawnedLokTransport = (
    WorkerClientTransport,
    DocumentMetadata,
    Vec<LokCallbackEvent>,
    SandboxConfinementTier,
    PurgeRegistry,
    Option<HostScratchLease>,
);

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn attempt_spawn_and_open_with_executor(
    plan: &SupervisorSpawnPlan,
    worker_bin: &Path,
    is_mock: bool,
    exec: &dyn SandboxExecutor,
    tier: SandboxConfinementTier,
    policy: &SandboxPolicy,
    scratch_dir_override: Option<&str>,
    host_scratch_lease: Option<HostScratchLease>,
) -> Result<SpawnedLokTransport, LokLaunchError> {
    let effective_scratch = match (&host_scratch_lease, scratch_dir_override) {
        (Some(lease), _) => Some(lease.path().to_str().ok_or_else(|| {
            LokLaunchError::SandboxStartup(DesktopError::Runtime(
                "host ephemeral LOK scratch directory path is not valid UTF-8".to_owned(),
            ))
        })?),
        (None, explicit) => explicit,
    };

    if plan.cancel_flag.load(Ordering::SeqCst) {
        if let Some(lease) = host_scratch_lease {
            let _ = lease.cleanup_now();
        }
        return Err(LokLaunchError::Cancelled(DesktopError::SessionLocked(
            "LibreOfficeKit document open cancelled before sandbox spawn".to_owned(),
        )));
    }

    // Use a fresh per-attempt PurgeRegistry so failed primary attempts never leak dead
    // hooks into a fallback attempt's registry, and publish it on the pending open BEFORE
    // re-checking `cancel_flag` to close any cancellation TOCTOU window.
    let attempt_registry = PurgeRegistry::new();
    *lock_unpoisoned(&plan.active_attempt_registry) = Some(attempt_registry.clone());
    if plan.cancel_flag.load(Ordering::SeqCst) {
        *lock_unpoisoned(&plan.active_attempt_registry) = None;
        if let Some(lease) = host_scratch_lease {
            let _ = lease.cleanup_now();
        }
        return Err(LokLaunchError::Cancelled(DesktopError::SessionLocked(
            "LibreOfficeKit document open cancelled before sandbox spawn".to_owned(),
        )));
    }

    let spec = build_lok_spawn_spec(
        worker_bin,
        plan.program_dir.as_deref(),
        is_mock,
        effective_scratch,
    );
    let process = match exec.spawn(spec, policy, &attempt_registry) {
        Ok(p) => p,
        Err(err) => {
            *lock_unpoisoned(&plan.active_attempt_registry) = None;
            let _ = attempt_registry.on_file_close();
            if let Some(lease) = host_scratch_lease {
                let _ = lease.cleanup_now();
            }
            if plan.cancel_flag.load(Ordering::SeqCst) {
                return Err(LokLaunchError::Cancelled(DesktopError::SessionLocked(
                    "LibreOfficeKit document open cancelled during sandbox spawn".to_owned(),
                )));
            }
            return Err(LokLaunchError::SandboxStartup(err.into()));
        }
    };
    let mut transport = WorkerClientTransport::Sandboxed(LokWorkerClient::from_process(process));

    let force_teardown_attempt =
        |transport: &mut WorkerClientTransport, host_scratch_lease: Option<HostScratchLease>| {
            *lock_unpoisoned(&plan.active_attempt_registry) = None;
            let _ = attempt_registry.on_file_close();
            transport.force_terminate_and_reap();
            if let Some(lease) = host_scratch_lease {
                let _ = lease.cleanup_now();
            }
        };

    if plan.cancel_flag.load(Ordering::SeqCst) {
        force_teardown_attempt(&mut transport, host_scratch_lease);
        return Err(LokLaunchError::Cancelled(DesktopError::SessionLocked(
            "LibreOfficeKit document open cancelled immediately after spawn".to_owned(),
        )));
    }

    // Pre-submission readiness probe: verify the worker booted cleanly inside its
    // native OS sandbox BEFORE transmitting any untrusted document bytes!
    if let Err(err) = transport.poll_events() {
        force_teardown_attempt(&mut transport, host_scratch_lease);
        if plan.cancel_flag.load(Ordering::SeqCst) {
            return Err(LokLaunchError::Cancelled(DesktopError::SessionLocked(
                "LibreOfficeKit document open cancelled during readiness check".to_owned(),
            )));
        }
        return Err(LokLaunchError::SandboxStartup(err.into()));
    }

    if plan.cancel_flag.load(Ordering::SeqCst) {
        force_teardown_attempt(&mut transport, host_scratch_lease);
        return Err(LokLaunchError::Cancelled(DesktopError::SessionLocked(
            "LibreOfficeKit document open cancelled before submitting document".to_owned(),
        )));
    }

    // Post-submission document processing: ANY failure from this point onward
    // MUST NEVER trigger weaker-isolation fallback!
    match transport.open_document(plan.format, plan.document_bytes.to_vec()) {
        Ok((meta, evts)) => {
            *lock_unpoisoned(&plan.active_attempt_registry) = None;
            Ok((
                transport,
                meta,
                evts,
                tier,
                attempt_registry,
                host_scratch_lease,
            ))
        }
        Err(err) => {
            force_teardown_attempt(&mut transport, host_scratch_lease);
            if plan.cancel_flag.load(Ordering::SeqCst) {
                return Err(LokLaunchError::Cancelled(DesktopError::SessionLocked(
                    "LibreOfficeKit document open cancelled during document open".to_owned(),
                )));
            }
            Err(LokLaunchError::PostSubmission(err.into()))
        }
    }
}

#[allow(clippy::too_many_lines)]
fn spawn_lok_transport_on_supervisor_thread(
    plan: &SupervisorSpawnPlan,
) -> Result<SpawnedLokTransport, DesktopError> {
    plan.sandbox_posture.ensure_sandbox_allowed()?;
    if plan.cancel_flag.load(Ordering::SeqCst) {
        return Err(DesktopError::SessionLocked(
            "LibreOfficeKit document open cancelled before worker startup".to_owned(),
        ));
    }

    if plan.launch_mode == LokWorkerLaunchMode::InProcessMockPipe {
        let pipe_cfg = MemoryPipeConfig {
            max_frame_bytes: LOK_IPC_MAX_FRAME_BYTES,
            io_timeout: plan.io_timeout,
            ..MemoryPipeConfig::default()
        };
        let pair = MemoryPipePair::new_os_pair(pipe_cfg)?;
        let MemoryPipePair { parent, mut child } = pair;
        let worker_join = std::thread::Builder::new()
            .name("veil-lok-inproc-mock".to_owned())
            .spawn(move || {
                let mut worker_loop =
                    WorkerLoop::new(MockLokEngine::new(), LOK_IPC_MAX_FRAME_BYTES);
                let _ = worker_loop.run_channel(&mut child);
                child.close();
            })
            .map_err(|err| {
                DesktopError::Runtime(format!(
                    "failed to spawn in-process mock LOK worker thread: {err}"
                ))
            })?;
        let mut transport = WorkerClientTransport::InProcessPipe {
            client: LokWorkerClient::new(parent),
            worker_join: Some(worker_join),
        };
        if plan.cancel_flag.load(Ordering::SeqCst) {
            transport.shutdown_and_reap();
            return Err(DesktopError::SessionLocked(
                "LibreOfficeKit document open cancelled before submitting document".to_owned(),
            ));
        }
        let (meta, evts) = transport.open_document(plan.format, plan.document_bytes.to_vec())?;
        return Ok((
            transport,
            meta,
            evts,
            plan.sandbox_posture.posture().active_tier,
            PurgeRegistry::new(),
            None,
        ));
    }

    let worker_bin = plan.worker_bin.as_deref().ok_or_else(|| {
        DesktopError::Runtime("veil-lok-worker binary path was not resolved".to_owned())
    })?;
    let is_mock = plan.launch_mode == LokWorkerLaunchMode::MockSandboxedBinary;
    let base_policy = lok_default_sandbox_policy();

    let attempt_spawn_and_open = |exec: &dyn SandboxExecutor,
                                  tier: SandboxConfinementTier,
                                  policy: &SandboxPolicy,
                                  scratch_dir_override: Option<&str>,
                                  host_scratch_lease: Option<HostScratchLease>|
     -> Result<SpawnedLokTransport, LokLaunchError> {
        attempt_spawn_and_open_with_executor(
            plan,
            worker_bin,
            is_mock,
            exec,
            tier,
            policy,
            scratch_dir_override,
            host_scratch_lease,
        )
    };

    let run_os_pipe_fallback = || -> Result<SpawnedLokTransport, DesktopError> {
        if !plan
            .sandbox_posture
            .allows_adaptive_fallback(WorkerFailurePhase::PreSubmissionStartup)
        {
            return Err(DesktopError::SecurityPolicyViolation(
                "strict OS sandbox enforcement prohibits falling back to OsPipeSandboxExecutor"
                    .to_owned(),
            ));
        }
        let pipe_exec = OsPipeSandboxExecutor::new().with_io_timeout(plan.io_timeout);
        let fallback_scratch_lease = if is_mock {
            None
        } else {
            Some(HostScratchLease::acquire(Arc::clone(
                &plan.active_host_scratch_bytes,
            ))?)
        };
        attempt_spawn_and_open(
            &pipe_exec,
            SandboxConfinementTier::OsPipeOnly,
            &base_policy,
            None,
            fallback_scratch_lease,
        )
        .map_err(|launch_err| match launch_err {
            LokLaunchError::SandboxStartup(err)
            | LokLaunchError::PostSubmission(err)
            | LokLaunchError::Cancelled(err) => err,
        })
    };

    #[cfg(target_os = "linux")]
    {
        let posture = plan.sandbox_posture.posture();
        if posture.os_sandbox_available
            && posture.active_tier == SandboxConfinementTier::LinuxNamespaces
        {
            let ns_cfg = if is_mock {
                LinuxNamespaceConfig::hardened_default()
            } else {
                LinuxNamespaceConfig::hardened_default()
                    .with_mount_tmpfs(Some(LINUX_REAL_LOK_TMPFS_BYTES))
                    .with_seccomp(None)
            };
            let ns_exec =
                LinuxNamespaceSandboxExecutor::new(ns_cfg).with_io_timeout(plan.io_timeout);
            let ns_policy =
                build_linux_lok_policy(&base_policy, plan.program_dir.as_deref(), is_mock);
            let scratch = if is_mock { None } else { Some("/tmp") };
            return execute_primary_with_adaptive_fallback(
                plan.sandbox_posture.as_ref(),
                "linux_namespaces",
                || {
                    attempt_spawn_and_open(
                        &ns_exec,
                        SandboxConfinementTier::LinuxNamespaces,
                        &ns_policy,
                        scratch,
                        None,
                    )
                },
                run_os_pipe_fallback,
            );
        }
    }

    #[cfg(target_os = "windows")]
    {
        let posture = plan.sandbox_posture.posture();
        if posture.os_sandbox_available
            && posture.active_tier == SandboxConfinementTier::WindowsAppContainer
        {
            let win_policy = build_windows_lok_policy(&base_policy, is_mock);
            // Acquire the host scratch lease BEFORE `execute_primary_with_adaptive_fallback`
            // so transient 512 MiB host scratch quota exhaustion or Windows path-policy
            // violations NEVER misclassify as native sandbox startup failure or fall back
            // to weaker `OsPipeSandboxExecutor` isolation.
            let host_scratch_lease = if is_mock {
                None
            } else {
                Some(HostScratchLease::acquire(Arc::clone(
                    &plan.active_host_scratch_bytes,
                ))?)
            };
            return execute_primary_with_adaptive_fallback(
                plan.sandbox_posture.as_ref(),
                "windows_appcontainer",
                || {
                    let mut app_exec = AppContainerSandboxExecutor::new()
                        .with_io_timeout(plan.io_timeout)
                        .with_isolated_desktop(!is_mock);
                    if let Some(lease) = host_scratch_lease.as_ref() {
                        app_exec = app_exec.with_writable_scratch_dir(lease.path());
                    }
                    attempt_spawn_and_open(
                        &app_exec,
                        SandboxConfinementTier::WindowsAppContainer,
                        &win_policy,
                        None,
                        host_scratch_lease,
                    )
                },
                run_os_pipe_fallback,
            );
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let posture = plan.sandbox_posture.posture();
        if posture.os_sandbox_available && posture.active_tier.is_os_sandboxed() {
            let primary_exec = plan.sandbox_posture.executor()?;
            // Acquire the host scratch lease BEFORE `execute_primary_with_adaptive_fallback`
            // so transient 512 MiB host scratch quota exhaustion never triggers weaker
            // `OsPipeSandboxExecutor` fallback.
            let host_scratch_lease = if is_mock {
                None
            } else {
                Some(HostScratchLease::acquire(Arc::clone(
                    &plan.active_host_scratch_bytes,
                ))?)
            };
            return execute_primary_with_adaptive_fallback(
                plan.sandbox_posture.as_ref(),
                "native_os_sandbox",
                || {
                    attempt_spawn_and_open(
                        primary_exec.as_ref(),
                        posture.active_tier,
                        &base_policy,
                        None,
                        host_scratch_lease,
                    )
                },
                run_os_pipe_fallback,
            );
        }
    }

    run_os_pipe_fallback()
}

type SupervisorInitMessage = (
    DocumentMetadata,
    Vec<LokCallbackEvent>,
    SandboxConfinementTier,
    Option<u32>,
    PurgeRegistry,
    Option<HostScratchLease>,
);

#[allow(clippy::too_many_lines)]
fn spawn_supervisor_thread(plan: SupervisorSpawnPlan) -> Result<SpawnedSupervisor, DesktopError> {
    let cmd_queue = SupervisorCommandQueue::new(
        MAX_SUPERVISOR_PENDING_COMMANDS,
        MAX_SUPERVISOR_PENDING_BYTES,
    );
    let worker_queue = cmd_queue.clone();
    let (init_tx, init_rx) = mpsc::channel::<Result<SupervisorInitMessage, DesktopError>>();
    let supervisor_exited = Arc::new((Mutex::new(false), Condvar::new()));
    let exited_signal = Arc::clone(&supervisor_exited);

    let join_handle = std::thread::Builder::new()
        .name("veil-lok-worker-supervisor".to_owned())
        .spawn(move || {
            struct ExitNotifier(Arc<(Mutex<bool>, Condvar)>);
            impl Drop for ExitNotifier {
                fn drop(&mut self) {
                    let (lock, cvar) = &*self.0;
                    let mut done = lock_unpoisoned(lock);
                    *done = true;
                    cvar.notify_all();
                }
            }
            let _exit_notifier = ExitNotifier(exited_signal);

            let (
                mut transport,
                meta,
                initial_events,
                actual_tier,
                worker_purge_registry,
                host_scratch_lease,
            ) = match spawn_lok_transport_on_supervisor_thread(&plan) {
                Ok(v) => v,
                Err(err) => {
                    worker_queue.close();
                    let _ = init_tx.send(Err(err));
                    return;
                }
            };
            let worker_pid = transport.pid();
            // Drop input plaintext bytes immediately once handed to the worker pipe.
            drop(plan);

            let fallback_registry = worker_purge_registry.clone();
            if let Err(send_err) = init_tx.send(Ok((
                meta,
                initial_events,
                actual_tier,
                worker_pid,
                worker_purge_registry,
                host_scratch_lease,
            ))) {
                transport.shutdown_and_reap();
                let _ = fallback_registry.on_file_close();
                if let Ok((_, _, _, _, _, Some(lease))) = send_err.0 {
                    let _ = lease.cleanup_now();
                }
                worker_queue.close();
                return;
            }

            while let Some(cmd) = worker_queue.recv_next() {
                match cmd {
                    SupervisorCmd::RenderTile { params, reply } => {
                        let res = transport.render_tile(params).map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::RenderPartPreview {
                        part,
                        max_width_px,
                        max_height_px,
                        reply,
                    } => {
                        let res = transport
                            .render_part_preview(part, max_width_px, max_height_px)
                            .map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::PostKey {
                        event_type,
                        char_code,
                        key_code,
                        reply,
                    } => {
                        let res = transport
                            .post_key_event(event_type, char_code, key_code)
                            .map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::PostMouse { params, reply } => {
                        let res = transport
                            .post_mouse_event(params)
                            .map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::PostUnoCommand {
                        command,
                        arguments_json,
                        reply,
                    } => {
                        let res = transport
                            .post_uno_command(
                                &command,
                                arguments_json.as_deref().map(String::as_str),
                            )
                            .map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::SetPart { part, reply } => {
                        let res = transport.set_part(part).map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::SetCellFormula {
                        cell_address,
                        formula,
                        reply,
                    } => {
                        let res = transport
                            .set_cell_formula(cell_address.as_deref(), formula.as_str())
                            .map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::SetClientZoom {
                        tile_pixel_width,
                        tile_pixel_height,
                        tile_twip_width,
                        tile_twip_height,
                        reply,
                    } => {
                        let res = transport
                            .set_client_zoom(
                                tile_pixel_width,
                                tile_pixel_height,
                                tile_twip_width,
                                tile_twip_height,
                            )
                            .map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::SelectText {
                        selection_type,
                        x_twips,
                        y_twips,
                        reply,
                    } => {
                        let res = transport
                            .select_text(selection_type, x_twips, y_twips)
                            .map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::ResetSelection { reply } => {
                        let res = transport.reset_selection().map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::PollEvents { reply } => {
                        let res = transport.poll_events().map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::SaveDocument {
                        target_format,
                        reply,
                    } => {
                        let res = transport
                            .save_document(target_format)
                            .map_err(DesktopError::from);
                        let _ = reply.send(res);
                    }
                    SupervisorCmd::ReloadDocument {
                        format,
                        mut bytes,
                        reply,
                    } => {
                        let payload = std::mem::take(&mut *bytes);
                        drop(bytes);
                        let res = transport
                            .open_document(format, payload)
                            .map_err(DesktopError::from);
                        let failed = res.is_err();
                        let _ = reply.send(res);
                        if failed {
                            break;
                        }
                    }
                }
            }

            worker_queue.close();
            transport.shutdown_and_reap();
        })
        .map_err(|err| {
            DesktopError::Runtime(format!(
                "failed to spawn persistent LOK worker supervisor thread: {err}"
            ))
        })?;

    match init_rx.recv() {
        Ok(Ok((
            metadata,
            initial_events,
            actual_sandbox_tier,
            worker_pid,
            worker_purge_registry,
            host_scratch_lease,
        ))) => Ok(SpawnedSupervisor::new(SpawnedSupervisorInner {
            metadata,
            initial_events,
            actual_sandbox_tier,
            worker_pid,
            worker_purge_registry,
            host_scratch_lease,
            supervisor_exited,
            cmd_queue,
            join_handle,
        })),
        Ok(Err(err)) => {
            let _ = join_handle.join();
            Err(err)
        }
        Err(_) => {
            let _ = join_handle.join();
            Err(DesktopError::Runtime(
                "LOK worker supervisor thread terminated unexpectedly during startup".to_owned(),
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Active Session Handle & LokBridgeManager
// ---------------------------------------------------------------------------

/// Host-side zero-IPC snapshot of an active `LibreOfficeKit` document exported via
/// `MemoryPipeChannel` into a swap-pinned [`SecretBuffer`] registered in the caller's
/// [`PurgeRegistry`].
pub(crate) struct LokDraftSnapshot {
    pub(crate) plaintext_handle: SharedSecretHandle<SecretBuffer>,
    pub(crate) dirty: bool,
    pub(crate) edit_revision: u64,
    pub(crate) base_plaintext_sha256: [u8; 32],
}

impl fmt::Debug for LokDraftSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LokDraftSnapshot")
            .field("dirty", &self.dirty)
            .field("edit_revision", &self.edit_revision)
            .field("plaintext", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Swap-pinned live document export snapshot from an active sandboxed `veil-lok-worker`
/// carrying session-epoch coordinates for clean post-save dirty reset.
pub(crate) struct LokLiveExportSnapshot {
    pub(crate) plaintext_handle: SharedSecretHandle<SecretBuffer>,
    pub(crate) edit_revision: u64,
    pub(crate) session_epoch: u64,
    pub(crate) owner_session_id: Uuid,
}

impl fmt::Debug for LokLiveExportSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LokLiveExportSnapshot")
            .field("edit_revision", &self.edit_revision)
            .field("session_epoch", &self.session_epoch)
            .field("owner_session_id", &self.owner_session_id)
            .field("plaintext", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

struct ActiveLokSession {
    document_session_id: Uuid,
    owner_session_id: Uuid,
    format: LokDocumentFormat,
    read_only: bool,
    session_epoch: u64,
    sandbox_tier: SandboxConfinementTier,
    worker_pid: Option<u32>,
    worker_purge_registry: PurgeRegistry,
    host_scratch_lease: Option<HostScratchLease>,
    supervisor_exited: Arc<(Mutex<bool>, Condvar)>,
    cmd_queue: SupervisorCommandQueue,
    join_handle: Option<JoinHandle<()>>,
    active: Arc<AtomicBool>,
    terminated: bool,
    dirty: bool,
    edit_revision: u64,
    base_plaintext_sha256: [u8; 32],
}

impl ActiveLokSession {
    fn allows_graceful_shutdown(reason: &str) -> bool {
        matches!(
            reason,
            "lok_close_document" | "close_after_save" | "replaced_by_new_lok_document"
        )
    }

    fn terminate_and_reap(mut self, reason: &str) -> usize {
        let allow_graceful = Self::allows_graceful_shutdown(reason);
        self.terminate_and_reap_inner(reason, allow_graceful)
    }

    fn terminate_and_reap_inner(&mut self, reason: &str, allow_graceful: bool) -> usize {
        if self.terminated {
            return 0;
        }
        self.terminated = true;
        self.dirty = false;
        self.base_plaintext_sha256.zeroize();
        self.active.store(false, Ordering::SeqCst);

        // Request supervisor exit first via out-of-band priority termination so normal
        // closes can run `CloseDocument` + `Shutdown` without ever blocking behind queued RPCs.
        self.cmd_queue.request_force_terminate();

        if allow_graceful {
            let (lock, cvar) = &*self.supervisor_exited;
            let deadline = Instant::now() + GRACEFUL_SHUTDOWN_WAIT;
            let mut done = lock_unpoisoned(lock);
            while !*done {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let wait = deadline.saturating_duration_since(now);
                let (guard, timeout) = cvar
                    .wait_timeout(done, wait)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                done = guard;
                if timeout.timed_out() {
                    break;
                }
            }
        }

        // Always trigger the worker's PurgeRegistry (`SIGKILL` / `TerminateJobObject` + pipe close):
        // - Instant escalation on emergency purges or wedged workers.
        // - Idempotent defense-in-depth if graceful shutdown already exited.
        let report = self.worker_purge_registry.on_file_close();
        if let Some(join) = self.join_handle.take() {
            let _ = join.join();
        }

        // ALWAYS AFTER the worker PID is 100% reaped (even after SIGKILL, crash, or OOM),
        // deterministically zero-overwrite and remove any host-tracked ephemeral scratch dir
        // used by non-mount-namespace sandboxes (`OsPipeOnly`, macOS, Windows).
        let mut purged_targets = report.purged_targets;
        if let Some(lease) = self.host_scratch_lease.take() {
            if lease.cleanup_now() {
                purged_targets = purged_targets.saturating_add(1);
            } else {
                tracing::warn!(
                    document_session_id = %self.document_session_id,
                    reason_code = "scratch_wipe_error",
                    "failed to fully wipe host ephemeral LOK scratch directory after reap"
                );
            }
        }

        tracing::info!(
            document_session_id = %self.document_session_id,
            worker_pid = ?self.worker_pid,
            reason = reason,
            purged_targets = purged_targets,
            "terminated and reaped sandboxed veil-lok-worker session"
        );
        purged_targets
    }
}

impl Drop for ActiveLokSession {
    fn drop(&mut self) {
        let _ = self.terminate_and_reap_inner("active_lok_session_drop", false);
    }
}

/// RAII drop guard ensuring a freshly opened `ActiveDocumentSession` is closed
/// if `LokBridgeManager::open_document` fails or is asynchronously cancelled
/// (dropped at any `.await`) prior to committing.
struct FreshDocSessionGuard<'a> {
    state: &'a DesktopAppState,
    doc_id: Uuid,
    armed: bool,
}

impl<'a> FreshDocSessionGuard<'a> {
    fn new(state: &'a DesktopAppState, doc_id: Uuid, opened_fresh: bool) -> Self {
        Self {
            state,
            doc_id,
            armed: opened_fresh,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for FreshDocSessionGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.state.close_document_session(self.doc_id);
        }
    }
}

/// Tracked in-flight `lok_open_document` startup reservation so concurrent opens
/// are bounded in count & aggregate plaintext bytes and can be cancelled/reaped
/// immediately on lock, logout, purge, or per-document close.
struct PendingLokOpen {
    doc_id: Uuid,
    reserved_doc_bytes: usize,
    cancel_flag: Arc<AtomicBool>,
    active_attempt_registry: Arc<Mutex<Option<PurgeRegistry>>>,
}

impl PendingLokOpen {
    fn cancel_and_trigger_purge(&self) -> usize {
        self.cancel_flag.store(true, Ordering::SeqCst);
        let maybe_reg = lock_unpoisoned(&self.active_attempt_registry).clone();
        maybe_reg.map_or(0, |reg| reg.on_file_close().purged_targets)
    }
}

/// RAII guard releasing a [`PendingLokOpen`] reservation unconditionally on
/// normal commit, error return, or async future drop/cancellation.
struct PendingOpenGuard<'a> {
    mgr: &'a LokBridgeManager,
    open_id: u64,
    armed: bool,
}

impl<'a> PendingOpenGuard<'a> {
    fn new(mgr: &'a LokBridgeManager, open_id: u64) -> Self {
        Self {
            mgr,
            open_id,
            armed: true,
        }
    }

    fn release(&mut self) {
        if self.armed {
            self.armed = false;
            let mut guard = lock_unpoisoned(&self.mgr.inner);
            if let Some(pending) = guard.pending_opens.remove(&self.open_id) {
                guard.pending_open_bytes = guard
                    .pending_open_bytes
                    .saturating_sub(pending.reserved_doc_bytes);
            }
        }
    }
}

impl Drop for PendingOpenGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let removed = {
                let mut guard = lock_unpoisoned(&self.mgr.inner);
                let removed = guard.pending_opens.remove(&self.open_id);
                if let Some(ref pending) = removed {
                    guard.pending_open_bytes = guard
                        .pending_open_bytes
                        .saturating_sub(pending.reserved_doc_bytes);
                }
                removed
            };
            self.armed = false;
            if let Some(pending) = removed {
                let _ = pending.cancel_and_trigger_purge();
            }
        }
    }
}

#[derive(Clone, Copy)]
struct LokSessionOpToken {
    doc_id: Uuid,
    owner_session_id: Uuid,
    session_epoch: u64,
    global_teardown_epoch: u64,
}

struct CheckedOutLokSession {
    cmd_queue: SupervisorCommandQueue,
    format: LokDocumentFormat,
    token: LokSessionOpToken,
}

#[derive(Default)]
struct LokBridgeInner {
    sessions: BTreeMap<Uuid, ActiveLokSession>,
    pending_opens: BTreeMap<u64, PendingLokOpen>,
    pending_open_bytes: usize,
    next_pending_open_id: u64,
    last_active_doc_id: Option<Uuid>,
    next_session_epoch: u64,
}

impl LokBridgeInner {
    fn resolve_last_active_session(&self) -> Option<&ActiveLokSession> {
        if let Some(last_id) = self.last_active_doc_id
            && let Some(session) = self.sessions.get(&last_id)
            && session.active.load(Ordering::SeqCst)
        {
            return Some(session);
        }
        self.sessions
            .values()
            .find(|s| s.active.load(Ordering::SeqCst))
    }

    fn refresh_last_active_doc_id(&mut self, removed_doc_id: Uuid) {
        if self.last_active_doc_id == Some(removed_doc_id) {
            self.last_active_doc_id = self
                .sessions
                .values()
                .find(|s| s.active.load(Ordering::SeqCst))
                .map(|s| s.document_session_id);
        }
    }
}

/// Manages sandboxed out-of-process `veil-lok-worker` sessions, lifecycle teardown hooks,
/// security-gated IPC command execution, and leak-free `veil://lok-*` event forwarding.
pub struct LokBridgeManager {
    config: Mutex<LokBridgeConfig>,
    sandbox_posture: Arc<SandboxPostureManager>,
    inner: Mutex<LokBridgeInner>,
    teardown_epoch: AtomicU64,
    active_host_scratch_bytes: Arc<AtomicU64>,
}

impl fmt::Debug for LokBridgeManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (active_count, pending_count, active_doc, active_docs) = {
            let guard = lock_unpoisoned(&self.inner);
            let active_docs: Vec<Uuid> = guard
                .sessions
                .values()
                .filter(|s| s.active.load(Ordering::SeqCst))
                .map(|s| s.document_session_id)
                .collect();
            let active_doc = guard
                .resolve_last_active_session()
                .map(|s| s.document_session_id);
            (
                active_docs.len(),
                guard.pending_opens.len(),
                active_doc,
                active_docs,
            )
        };
        f.debug_struct("LokBridgeManager")
            .field("active_session_count", &active_count)
            .field("pending_open_count", &pending_count)
            .field("active_document_session_id", &active_doc)
            .field("active_document_session_ids", &active_docs)
            .field(
                "teardown_epoch",
                &self.teardown_epoch.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for LokBridgeManager {
    fn drop(&mut self) {
        let _ = self.shutdown_all_for_purge("lok_bridge_drop");
    }
}

impl LokBridgeManager {
    /// Creates a new [`LokBridgeManager`] governed by `sandbox_posture` and default config.
    #[must_use]
    pub fn new_with_sandbox_posture(sandbox_posture: Arc<SandboxPostureManager>) -> Self {
        Self::with_config(LokBridgeConfig::default(), sandbox_posture)
    }

    /// Creates a new [`LokBridgeManager`] with explicit [`LokBridgeConfig`].
    #[must_use]
    pub fn with_config(
        config: LokBridgeConfig,
        sandbox_posture: Arc<SandboxPostureManager>,
    ) -> Self {
        Self {
            config: Mutex::new(config),
            sandbox_posture,
            inner: Mutex::new(LokBridgeInner::default()),
            teardown_epoch: AtomicU64::new(0),
            active_host_scratch_bytes: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns the number of currently in-flight `lok_open_document` startups.
    #[must_use]
    pub fn pending_open_count(&self) -> usize {
        lock_unpoisoned(&self.inner).pending_opens.len()
    }

    /// Updates the bundled application resources directory discovered by Tauri `.setup(...)`.
    pub fn set_app_resources_dir(&self, dir: PathBuf) {
        lock_unpoisoned(&self.config).app_resources_dir = Some(dir);
    }

    /// Returns a clone of the active [`LokBridgeConfig`].
    #[must_use]
    pub fn config(&self) -> LokBridgeConfig {
        lock_unpoisoned(&self.config).clone()
    }

    /// Returns the most recently active LOK document session ID, if any.
    #[must_use]
    pub fn active_document_session_id(&self) -> Option<Uuid> {
        lock_unpoisoned(&self.inner)
            .resolve_last_active_session()
            .map(|s| s.document_session_id)
    }

    /// Returns the OS PID of the most recently active sandboxed `veil-lok-worker`, if any.
    #[must_use]
    pub fn active_worker_pid(&self) -> Option<u32> {
        lock_unpoisoned(&self.inner)
            .resolve_last_active_session()
            .and_then(|s| s.worker_pid)
    }

    /// Returns the active sandbox confinement tier of the most recently active running worker, if any.
    #[must_use]
    pub fn active_worker_sandbox_tier(&self) -> Option<SandboxConfinementTier> {
        lock_unpoisoned(&self.inner)
            .resolve_last_active_session()
            .map(|s| s.sandbox_tier)
    }

    /// Returns the count of currently active concurrent LOK document sessions.
    #[must_use]
    pub fn session_count(&self) -> usize {
        lock_unpoisoned(&self.inner)
            .sessions
            .values()
            .filter(|s| s.active.load(Ordering::SeqCst))
            .count()
    }

    /// Returns all currently active LOK document session IDs in deterministic `BTreeMap` order.
    #[must_use]
    pub fn active_document_session_ids(&self) -> Vec<Uuid> {
        lock_unpoisoned(&self.inner)
            .sessions
            .values()
            .filter(|s| s.active.load(Ordering::SeqCst))
            .map(|s| s.document_session_id)
            .collect()
    }

    /// Returns `true` if `doc_id` currently has an active sandboxed LOK worker session.
    #[must_use]
    pub fn is_document_active(&self, doc_id: Uuid) -> bool {
        lock_unpoisoned(&self.inner)
            .sessions
            .get(&doc_id)
            .is_some_and(|s| s.active.load(Ordering::SeqCst))
    }

    /// Returns the OS PID of the active sandboxed `veil-lok-worker` for `doc_id`, if any.
    #[must_use]
    pub fn worker_pid_for_document(&self, doc_id: Uuid) -> Option<u32> {
        lock_unpoisoned(&self.inner)
            .sessions
            .get(&doc_id)
            .filter(|s| s.active.load(Ordering::SeqCst))
            .and_then(|s| s.worker_pid)
    }

    /// Returns the active sandbox confinement tier of the running worker for `doc_id`, if any.
    #[must_use]
    pub fn worker_sandbox_tier_for_document(&self, doc_id: Uuid) -> Option<SandboxConfinementTier> {
        lock_unpoisoned(&self.inner)
            .sessions
            .get(&doc_id)
            .filter(|s| s.active.load(Ordering::SeqCst))
            .map(|s| s.sandbox_tier)
    }

    /// Attaches weak teardown hooks to ALL 4 desktop lifecycle registries:
    /// 1. `state.session_purge_registry()` (lock, logout, login switch, window close, app exit, token expiry)
    /// 2. `state.register_document_close_hook(...)` (explicit close, workspace switch, claim expiry)
    /// 3. `state.register_document_loss_hook(...)` (OS display-capture protection loss)
    /// 4. `state.watermark_state().register_fail_closed_hook(...)` (`#44` watermark tamper/fail-closed)
    pub fn attach_to_desktop_state(
        self: &Arc<Self>,
        state: &DesktopAppState,
        editor_io: &Arc<EditorIoService>,
    ) -> u64 {
        let weak_session = Arc::downgrade(self);
        let hook_id = state.session_purge_registry().register_hook(move |reason| {
            if let Some(mgr) = weak_session.upgrade() {
                let _ = mgr.shutdown_all_for_purge(&format!("session_purge:{reason:?}"));
            }
        });

        let weak_doc_close = Arc::downgrade(self);
        state.register_document_close_hook(move |doc_id| {
            weak_doc_close.upgrade().map_or(0, |mgr| {
                mgr.force_kill_document(doc_id, "document_closed").1
            })
        });

        let weak_loss = Arc::downgrade(self);
        state.register_document_loss_hook(move || {
            weak_loss.upgrade().map_or(0, |mgr| {
                mgr.shutdown_all_for_purge("display_protection_loss")
            })
        });

        let weak_wm = Arc::downgrade(self);
        let weak_io = Arc::downgrade(editor_io);
        state
            .watermark_state()
            .register_fail_closed_hook(move |doc_id, reason| {
                if let Some(mgr) = weak_wm.upgrade() {
                    let _ = mgr.force_kill_document(doc_id, &format!("watermark_tamper:{reason}"));
                }
                if let Some(io) = weak_io.upgrade() {
                    let _ = io.close_channel(doc_id);
                }
            });

        hook_id
    }

    /// Immediately terminates and reaps the active LOK worker (and cancels any in-flight
    /// startup) for `doc_id` without disturbing sibling document tabs or bumping the global
    /// purge `teardown_epoch`. Returns `(was_active_or_pending, purged_targets)`.
    pub fn force_kill_document(&self, doc_id: Uuid, reason: &str) -> (bool, usize) {
        let (removed, cancelled_pending): (Option<ActiveLokSession>, Vec<PendingLokOpen>) = {
            let mut guard = lock_unpoisoned(&self.inner);
            let removed = guard.sessions.remove(&doc_id);
            if removed.is_some() {
                guard.refresh_last_active_doc_id(doc_id);
            }
            let matching_ids: Vec<u64> = guard
                .pending_opens
                .iter()
                .filter(|(_, p)| p.doc_id == doc_id)
                .map(|(id, _)| *id)
                .collect();
            let mut cancelled = Vec::with_capacity(matching_ids.len());
            for open_id in matching_ids {
                if let Some(pending) = guard.pending_opens.remove(&open_id) {
                    guard.pending_open_bytes = guard
                        .pending_open_bytes
                        .saturating_sub(pending.reserved_doc_bytes);
                    cancelled.push(pending);
                }
            }
            (removed, cancelled)
        };
        let mut purged_total = 0usize;
        let had_pending = !cancelled_pending.is_empty();
        for pending in cancelled_pending {
            purged_total = purged_total.saturating_add(pending.cancel_and_trigger_purge());
        }
        match removed {
            Some(session) => (
                true,
                purged_total.saturating_add(session.terminate_and_reap(reason)),
            ),
            None => (had_pending, purged_total),
        }
    }

    /// Terminates and reaps `doc_id` ONLY if the stored session still matches `expected_session_epoch`.
    /// Used by `open_document` rollback paths so a failing open can never tear down a
    /// concurrently committed replacement session for the same `doc_id`.
    fn force_kill_document_if_epoch(
        &self,
        doc_id: Uuid,
        expected_session_epoch: u64,
        reason: &str,
    ) -> (bool, usize) {
        let removed = {
            let mut guard = lock_unpoisoned(&self.inner);
            if guard
                .sessions
                .get(&doc_id)
                .is_some_and(|s| s.session_epoch == expected_session_epoch)
            {
                let removed = guard.sessions.remove(&doc_id);
                guard.refresh_last_active_doc_id(doc_id);
                removed
            } else {
                None
            }
        };
        match removed {
            Some(session) => (true, session.terminate_and_reap(reason)),
            None => (false, 0),
        }
    }

    /// Immediately terminates and reaps ALL active LOK workers AND cancels/reaps ALL
    /// in-flight `lok_open_document` startups across all documents, incrementing the
    /// global `teardown_epoch` to abort any in-flight RPCs fail-closed.
    #[must_use]
    pub fn shutdown_all_for_purge(&self, reason: &str) -> usize {
        let (drained, cancelled_pending): (Vec<ActiveLokSession>, Vec<PendingLokOpen>) = {
            let mut guard = lock_unpoisoned(&self.inner);
            self.teardown_epoch.fetch_add(1, Ordering::SeqCst);
            guard.last_active_doc_id = None;
            let keys: Vec<Uuid> = guard.sessions.keys().copied().collect();
            let mut out = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(session) = guard.sessions.remove(&key) {
                    out.push(session);
                }
            }
            let pending_keys: Vec<u64> = guard.pending_opens.keys().copied().collect();
            let mut cancelled = Vec::with_capacity(pending_keys.len());
            for open_id in pending_keys {
                if let Some(pending) = guard.pending_opens.remove(&open_id) {
                    cancelled.push(pending);
                }
            }
            guard.pending_open_bytes = 0;
            (out, cancelled)
        };
        let mut total_purged = 0usize;
        for pending in cancelled_pending {
            total_purged = total_purged.saturating_add(pending.cancel_and_trigger_purge());
        }
        for session in drained {
            total_purged = total_purged.saturating_add(session.terminate_and_reap(reason));
        }
        total_purged
    }

    /// Probes non-secret `LibreOfficeKit` runtime availability, worker binary availability,
    /// and OS sandbox posture without revealing user credentials or plaintext.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn runtime_status(&self) -> LokRuntimeStatusDto {
        let cfg = self.config();
        let posture = self.sandbox_posture.posture();
        let sandbox_compliant = self.sandbox_posture.is_compliant();
        let supported_formats: Vec<String> = SUPPORTED_LOK_FORMATS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();

        let worker_bin_res = match cfg.launch_mode {
            LokWorkerLaunchMode::InProcessMockPipe => Ok(PathBuf::from("<in-process-mock>")),
            LokWorkerLaunchMode::RealSandboxedBinary | LokWorkerLaunchMode::MockSandboxedBinary => {
                discover_worker_binary(
                    cfg.worker_bin_override.as_deref(),
                    cfg.app_resources_dir.as_deref(),
                )
            }
        };
        let worker_binary_available = worker_bin_res.is_ok();

        if matches!(
            cfg.launch_mode,
            LokWorkerLaunchMode::MockSandboxedBinary | LokWorkerLaunchMode::InProcessMockPipe
        ) {
            let available = worker_binary_available && sandbox_compliant;
            let detail = if available {
                "LibreOfficeKit mock worker mode active for deterministic testing.".to_owned()
            } else if !sandbox_compliant {
                self.sandbox_posture
                    .denial_reason()
                    .unwrap_or("OS sandbox policy violation")
                    .to_owned()
            } else {
                worker_bin_res.err().map_or_else(
                    || "veil-lok-worker binary unavailable".to_owned(),
                    |e| e.to_string(),
                )
            };
            return LokRuntimeStatusDto {
                available,
                discovery_source: "mock_mode".to_owned(),
                display_path: Some("<mock-lok-engine>".to_owned()),
                worker_binary_available,
                sandbox_tier: posture.active_tier,
                sandbox_compliant,
                supported_formats,
                fallback_available: true,
                detail,
            };
        }

        let env_override = cfg.program_dir_override.or_else(|| {
            std::env::var_os(VEIL_LOK_PROGRAM_PATH_ENV)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let discovery_res = discover_libreoffice_program_path_with_env(
            env_override.as_deref(),
            cfg.app_resources_dir.as_deref(),
        );

        match discovery_res {
            Ok(discovery) => {
                let available = worker_binary_available && sandbox_compliant;
                let detail = if available {
                    format!(
                        "LibreOfficeKit ready via {} under {} sandbox posture.",
                        discovery_source_label(discovery.source),
                        posture.active_tier
                    )
                } else if !sandbox_compliant {
                    self.sandbox_posture
                        .denial_reason()
                        .unwrap_or("OS sandbox policy non-compliant; failing closed.")
                        .to_owned()
                } else {
                    worker_bin_res.err().map_or_else(
                        || "veil-lok-worker executable not found.".to_owned(),
                        |e| e.to_string(),
                    )
                };
                LokRuntimeStatusDto {
                    available,
                    discovery_source: discovery_source_label(discovery.source).to_owned(),
                    display_path: Some(redact_discovery_display_path(&discovery)),
                    worker_binary_available,
                    sandbox_tier: posture.active_tier,
                    sandbox_compliant,
                    supported_formats,
                    fallback_available: true,
                    detail,
                }
            }
            Err(err) => LokRuntimeStatusDto {
                available: false,
                discovery_source: "unavailable".to_owned(),
                display_path: None,
                worker_binary_available,
                sandbox_tier: posture.active_tier,
                sandbox_compliant,
                supported_formats,
                fallback_available: true,
                detail: format!(
                    "LibreOfficeKit runtime not found ({err}). Install LibreOffice or set {VEIL_LOK_PROGRAM_PATH_ENV} (see docs/libreofficekit-setup.md); pure-Rust fallback editor remains available."
                ),
            },
        }
    }

    /// Resolves a [`CheckedOutLokSession`] after enforcing ALL security gates fail-closed:
    /// 1. OS display-capture protection (global purge on failure)
    /// 2. OS sandbox posture compliance (global purge on failure)
    /// 3. Authenticated session continuity + access-token expiry + capability-claim expiry + `Editable`
    /// 4. Mandatory `#44` server-verified `WatermarkState` & fail-closed tamper latch
    ///
    /// If per-document watermark or session verification fails, immediately kills ONLY
    /// the worker for `document_session_id` without disturbing healthy sibling tabs.
    fn verify_and_checkout_session(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        require_fresh_watermark_ttl: bool,
        require_editable: bool,
    ) -> Result<CheckedOutLokSession, DesktopError> {
        if let Err(err) = state.ensure_display_capture_protection_for_document_access() {
            let _ = self.shutdown_all_for_purge("display_protection_denied");
            return Err(err);
        }
        if let Err(err) = state.ensure_sandbox_allowed() {
            let _ = self.shutdown_all_for_purge("sandbox_posture_denied");
            return Err(err);
        }

        let (checked_out, session_read_only) = {
            let mut guard = lock_unpoisoned(&self.inner);
            let (cmd_queue, owner_session_id, format, session_epoch, read_only) = {
                let session = guard
                    .sessions
                    .get(&document_session_id)
                    .ok_or(DesktopError::DocumentSessionNotFound(document_session_id))?;
                if !session.active.load(Ordering::SeqCst) {
                    return Err(DesktopError::DocumentSessionNotFound(document_session_id));
                }
                // Fail closed BEFORE touching or killing a healthy read-only LOK viewer tab!
                if require_editable && session.read_only {
                    return Err(DesktopError::CapabilityDenied(
                        "document session is view-only; editing or saving is forbidden".to_owned(),
                    ));
                }
                (
                    session.cmd_queue.clone(),
                    session.owner_session_id,
                    session.format,
                    session.session_epoch,
                    session.read_only,
                )
            };
            guard.last_active_doc_id = Some(document_session_id);
            (
                CheckedOutLokSession {
                    cmd_queue,
                    format,
                    token: LokSessionOpToken {
                        doc_id: document_session_id,
                        owner_session_id,
                        session_epoch,
                        global_teardown_epoch: self.teardown_epoch.load(Ordering::SeqCst),
                    },
                },
                read_only,
            )
        };

        let owner_session_id = checked_out.token.owner_session_id;
        if let Some(expected) = expected_session_id
            && expected != owner_session_id
        {
            let _ = self.force_kill_document(document_session_id, "session_mismatch");
            return Err(DesktopError::SessionLocked(
                "active desktop session changed; LibreOfficeKit session invalidated".to_owned(),
            ));
        }

        if let Err(err) = state.verify_authenticated_document_session_continuity(
            owner_session_id,
            Some(document_session_id),
            require_editable || !session_read_only,
        ) {
            let _ = self.force_kill_document(document_session_id, "session_continuity_failed");
            return Err(err);
        }

        if let Err(err) = state.watermark_state().ensure_document_watermark_verified(
            state,
            document_session_id,
            Some(owner_session_id),
            require_fresh_watermark_ttl,
        ) {
            let _ = self.force_kill_document(document_session_id, "watermark_verification_failed");
            return Err(err);
        }

        Ok(checked_out)
    }

    /// Marks an active LOK session dirty and advances its monotonic `edit_revision` iff its
    /// `session_epoch` and `owner_session_id` still match `token`.
    fn mark_document_dirty(&self, token: LokSessionOpToken) {
        let mut guard = lock_unpoisoned(&self.inner);
        if self.teardown_epoch.load(Ordering::SeqCst) == token.global_teardown_epoch
            && let Some(session) = guard.sessions.get_mut(&token.doc_id)
            && session.session_epoch == token.session_epoch
            && session.owner_session_id == token.owner_session_id
            && session.active.load(Ordering::SeqCst)
            && !session.read_only
        {
            session.dirty = true;
            session.edit_revision = session.edit_revision.saturating_add(1);
        }
    }

    /// Re-verifies all security gates AFTER an async worker round-trip and emits drained
    /// `veil://lok-*` events ONLY if the global purge epoch, per-document session epoch,
    /// owner session, display protection, and `#44` watermark are all still valid
    /// (guaranteeing zero post-close/post-purge event leakage while allowing sibling tabs
    /// to open/close concurrently without aborting in-flight operations).
    fn verify_post_op_and_emit_events(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        token: LokSessionOpToken,
        events: Vec<LokCallbackEvent>,
    ) -> Result<usize, DesktopError> {
        let session_read_only = {
            let guard = lock_unpoisoned(&self.inner);
            if self.teardown_epoch.load(Ordering::SeqCst) != token.global_teardown_epoch {
                return Err(DesktopError::DocumentSessionNotFound(token.doc_id));
            }
            let Some(session) = guard.sessions.get(&token.doc_id) else {
                return Err(DesktopError::DocumentSessionNotFound(token.doc_id));
            };
            if session.session_epoch != token.session_epoch
                || session.owner_session_id != token.owner_session_id
                || !session.active.load(Ordering::SeqCst)
            {
                return Err(DesktopError::DocumentSessionNotFound(token.doc_id));
            }
            session.read_only
        };

        state.ensure_display_capture_protection_for_document_access()?;
        state.verify_authenticated_document_session_continuity(
            token.owner_session_id,
            Some(token.doc_id),
            !session_read_only,
        )?;
        state.watermark_state().ensure_document_watermark_verified(
            state,
            token.doc_id,
            Some(token.owner_session_id),
            false,
        )?;

        let modified_reported = events.iter().any(|evt| {
            matches!(
                evt,
                LokCallbackEvent::StateChanged { command, value }
                    if command == ".uno:ModifiedStatus" && value.eq_ignore_ascii_case("true")
            )
        });
        if modified_reported && !session_read_only {
            self.mark_document_dirty(token);
        }

        let mut emitted = 0usize;
        for evt in events {
            let (event_name, payload) = callback_event_to_tauri_payload(token.doc_id, evt);
            sink.emit_event(event_name, payload);
            emitted = emitted.saturating_add(1);
        }
        Ok(emitted)
    }

    /// Opens an Editable `.docx`, `.xlsx`, or `.pptx` document inside a sandboxed
    /// `veil-lok-worker` process strictly via `MemoryPipeChannel`, verifying `#44`
    /// mandatory watermark BEFORE streaming plaintext bytes to the worker.
    pub async fn open_document(
        self: &Arc<Self>,
        state: &DesktopAppState,
        editor_io: &Arc<EditorIoService>,
        sink: &dyn LokEventSink,
        request: LokOpenDocumentRequest,
    ) -> Result<LokOpenDocumentResponseDto, DesktopError> {
        self.open_document_internal(state, editor_io, sink, request, None, false)
            .await
    }

    /// Opens an Editable `.docx`, `.xlsx`, or `.pptx` document inside a sandboxed
    /// `veil-lok-worker` process using decrypted draft recovery bytes strictly in RAM,
    /// marking the session `dirty = true` while keeping the live server `ActiveDocumentSession`
    /// metadata (`opaque_blob_id`, `blob_version`, `key_version`) intact for explicit Save.
    pub(crate) async fn open_document_with_recovered_bytes(
        self: &Arc<Self>,
        state: &DesktopAppState,
        editor_io: &Arc<EditorIoService>,
        sink: &dyn LokEventSink,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        recovered_plaintext: &SecretBuffer,
    ) -> Result<LokOpenDocumentResponseDto, DesktopError> {
        let request = LokOpenDocumentRequest {
            document_session_id: Some(document_session_id),
            workspace_id: None,
            resource_id: None,
            device_id: None,
            passphrase: None,
            expected_session_id,
            close_previous_sessions: false,
            read_only: false,
            skip_edit_lease: false,
        };
        self.open_document_internal(
            state,
            editor_io,
            sink,
            request,
            Some(recovered_plaintext),
            true,
        )
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn open_document_internal(
        self: &Arc<Self>,
        state: &DesktopAppState,
        editor_io: &Arc<EditorIoService>,
        sink: &dyn LokEventSink,
        request: LokOpenDocumentRequest,
        override_plaintext: Option<&SecretBuffer>,
        initial_dirty: bool,
    ) -> Result<LokOpenDocumentResponseDto, DesktopError> {
        let initial_global_teardown_epoch = self.teardown_epoch.load(Ordering::SeqCst);
        state.ensure_display_capture_protection_for_document_access()?;
        state.ensure_sandbox_allowed()?;

        let active_session_id = state.active_authenticated_session_id()?;
        if let Some(expected) = request.expected_session_id
            && expected != active_session_id
        {
            return Err(DesktopError::SessionLocked(
                "active desktop session changed before opening LibreOfficeKit document".to_owned(),
            ));
        }

        // Resolve runtime & worker paths fail-closed BEFORE decrypting or opening a new session.
        let cfg = self.config();
        let worker_bin = match cfg.launch_mode {
            LokWorkerLaunchMode::InProcessMockPipe => None,
            LokWorkerLaunchMode::RealSandboxedBinary | LokWorkerLaunchMode::MockSandboxedBinary => {
                Some(discover_worker_binary(
                    cfg.worker_bin_override.as_deref(),
                    cfg.app_resources_dir.as_deref(),
                )?)
            }
        };
        let program_dir = match cfg.launch_mode {
            LokWorkerLaunchMode::RealSandboxedBinary => {
                let env_override = cfg.program_dir_override.clone().or_else(|| {
                    std::env::var_os(VEIL_LOK_PROGRAM_PATH_ENV)
                        .filter(|v| !v.is_empty())
                        .map(PathBuf::from)
                });
                let discovery = discover_libreoffice_program_path_with_env(
                    env_override.as_deref(),
                    cfg.app_resources_dir.as_deref(),
                )?;
                Some(discovery.program_dir)
            }
            LokWorkerLaunchMode::MockSandboxedBinary | LokWorkerLaunchMode::InProcessMockPipe => {
                None
            }
        };

        if override_plaintext.is_some() && request.read_only {
            return Err(DesktopError::CapabilityDenied(
                "cannot restore an editable draft into a read-only LibreOfficeKit session"
                    .to_owned(),
            ));
        }

        // Step 1: Acquire or open the Rust-side ActiveDocumentSession.
        let (doc_summary, opened_fresh_doc_session) = if let Some(existing_doc_id) =
            request.document_session_id
        {
            state.verify_authenticated_document_session_continuity(
                active_session_id,
                Some(existing_doc_id),
                !request.read_only,
            )?;
            let (_sess_id, summary) = state.document_session_summary(existing_doc_id)?;
            (summary, false)
        } else {
            let workspace_id = request.workspace_id.ok_or_else(|| {
                DesktopError::InvalidInput(
                    "workspace_id is required when opening a LibreOfficeKit document".to_owned(),
                )
            })?;
            let resource_id = request.resource_id.ok_or_else(|| {
                DesktopError::InvalidInput(
                    "resource_id is required when opening a LibreOfficeKit document".to_owned(),
                )
            })?;
            let requested_mode = if request.read_only {
                CapabilityAccessMode::ViewOnly
            } else {
                CapabilityAccessMode::Editable
            };
            let open_req = OpenDocumentSessionRequest {
                workspace_id,
                resource_id,
                device_id: request.device_id,
                passphrase: request.passphrase,
                read_only: request.read_only,
                skip_edit_lease: request.skip_edit_lease,
            };
            let summary = state
                .open_document_session_with_mode(open_req, Some(requested_mode))
                .await?;
            (summary, true)
        };

        let is_read_only =
            request.read_only || doc_summary.access_mode != CapabilityAccessMode::Editable;
        let doc_id = doc_summary.document_session_id;
        let mut fresh_doc_guard =
            FreshDocSessionGuard::new(state, doc_id, opened_fresh_doc_session);

        state.verify_authenticated_document_session_continuity(
            active_session_id,
            Some(doc_id),
            !is_read_only,
        )?;

        // Reject non-OOXML formats (.txt, .md, .pdf, images) fail-closed.
        let editable_format =
            EditableDocumentFormat::detect(&doc_summary.original_filename, &doc_summary.mime_hint)?;
        let lok_format = editable_to_lok_format(editable_format)?;

        // Step 2: Enforce `#44` mandatory watermark BEFORE touching decrypted plaintext bytes!
        let watermark_spec = state
            .watermark_state()
            .build_document_watermark_spec(
                state,
                GetDocumentWatermarkSpecRequest {
                    document_session_id: doc_id,
                    force_refresh: false,
                },
            )
            .await?;
        state.watermark_state().ensure_document_watermark_verified(
            state,
            doc_id,
            Some(active_session_id),
            true,
        )?;

        // Step 3a: Peek plaintext byte length WITHOUT copying plaintext yet so
        // concurrent session caps, pending startup caps, and aggregate startup
        // byte budgets fail closed BEFORE cloning plaintext or spawning a worker.
        let bytes_len = if let Some(recovered) = override_plaintext {
            let slice = recovered.try_as_slice()?;
            validate_recovered_lok_bytes(cfg.launch_mode, lok_format, slice)?;
            // Still enforce Editable capability on `doc_id` before reserving startup capacity.
            let _ = state.with_editable_document_plaintext(
                doc_id,
                Some(active_session_id),
                |_, _| Ok(()),
            )?;
            slice.len()
        } else {
            let (_summary_peek, _owner_peek, _doc_reg_peek, len) = state
                .with_document_plaintext_for_editor(
                    doc_id,
                    Some(active_session_id),
                    is_read_only,
                    |_, bytes| {
                        if bytes.len() > MAX_DOCUMENT_BYTES {
                            return Err(DesktopError::InvalidInput(format!(
                                "document size ({} bytes) exceeds LibreOfficeKit maximum ({MAX_DOCUMENT_BYTES} bytes)",
                                bytes.len()
                            )));
                        }
                        Ok(bytes.len())
                    },
                )?;
            len
        };
        let bytes_len_u64 = u64::try_from(bytes_len).unwrap_or(u64::MAX);

        // Step 3b: Enforce concurrent session cap, pending startup count cap, and
        // aggregate in-flight plaintext byte cap BEFORE copying plaintext or spawning
        // a fresh OS worker, and register a cancellable `PendingLokOpen` so lock/purge/close
        // can reap any live worker immediately mid-startup.
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let active_attempt_registry: Arc<Mutex<Option<PurgeRegistry>>> = Arc::new(Mutex::new(None));
        let pending_open_id = {
            let mut guard = lock_unpoisoned(&self.inner);
            if self.teardown_epoch.load(Ordering::SeqCst) != initial_global_teardown_epoch {
                return Err(DesktopError::SessionLocked(
                    "session or display protection purged before starting LibreOfficeKit worker"
                        .to_owned(),
                ));
            }
            if !request.close_previous_sessions {
                ensure_concurrent_lok_session_capacity(&guard.sessions, doc_id)?;
                let distinct_pending_other_docs = guard
                    .pending_opens
                    .values()
                    .filter(|p| p.doc_id != doc_id && !guard.sessions.contains_key(&p.doc_id))
                    .count();
                if !guard.sessions.contains_key(&doc_id)
                    && guard
                        .sessions
                        .len()
                        .saturating_add(distinct_pending_other_docs)
                        >= MAX_CONCURRENT_LOK_SESSIONS
                {
                    return Err(DesktopError::InvalidInput(format!(
                        "Maximum of {MAX_CONCURRENT_LOK_SESSIONS} open Office documents reached. Close an open document tab before opening another."
                    )));
                }
            }
            if guard.pending_opens.len() >= MAX_PENDING_LOK_OPENS {
                return Err(DesktopError::InvalidInput(format!(
                    "Maximum of {MAX_PENDING_LOK_OPENS} concurrent Office document opens in progress. Wait for an open to finish before opening another."
                )));
            }
            if guard.pending_open_bytes.saturating_add(bytes_len) > MAX_PENDING_LOK_OPEN_BYTES {
                return Err(DesktopError::InvalidInput(
                    "Concurrent Office document startup memory budget exceeded. Wait for an active open to finish."
                        .to_owned(),
                ));
            }
            guard.next_pending_open_id = guard.next_pending_open_id.wrapping_add(1).max(1);
            let open_id = guard.next_pending_open_id;
            guard.pending_open_bytes = guard.pending_open_bytes.saturating_add(bytes_len);
            guard.pending_opens.insert(
                open_id,
                PendingLokOpen {
                    doc_id,
                    reserved_doc_bytes: bytes_len,
                    cancel_flag: Arc::clone(&cancel_flag),
                    active_attempt_registry: Arc::clone(&active_attempt_registry),
                },
            );
            open_id
        };
        let mut pending_open_guard = PendingOpenGuard::new(self, pending_open_id);

        // Step 3c: ONLY AFTER pending reservation is acquired, copy decrypted bytes
        // into `Zeroizing<Vec<u8>>` and compute `base_plaintext_sha256` of the live document.
        let (_summary_copy, owner_session_id, doc_registry, (doc_bytes, base_plaintext_sha256)) =
            state.with_document_plaintext_for_editor(
                doc_id,
                Some(active_session_id),
                is_read_only,
                |_, bytes| {
                    let live_sha: [u8; 32] = Sha256::digest(bytes).into();
                    if let Some(recovered) = override_plaintext {
                        let slice = recovered.try_as_slice()?;
                        validate_recovered_lok_bytes(cfg.launch_mode, lok_format, slice)?;
                        Ok((Zeroizing::new(slice.to_vec()), live_sha))
                    } else {
                        if bytes.len() > MAX_DOCUMENT_BYTES {
                            return Err(DesktopError::InvalidInput(format!(
                                "document size ({} bytes) exceeds LibreOfficeKit maximum ({MAX_DOCUMENT_BYTES} bytes)",
                                bytes.len()
                            )));
                        }
                        Ok((Zeroizing::new(bytes.to_vec()), live_sha))
                    }
                },
            )?;
        if cancel_flag.load(Ordering::SeqCst) {
            return Err(DesktopError::SessionLocked(
                "LibreOfficeKit document open cancelled before spawning worker".to_owned(),
            ));
        }

        // Step 4: Spawn persistent OS supervisor thread -> SandboxExecutor -> veil-lok-worker
        // and stream plaintext bytes strictly over MemoryPipeChannel.
        let spawn_plan = SupervisorSpawnPlan {
            launch_mode: cfg.launch_mode,
            worker_bin,
            program_dir,
            io_timeout: cfg.io_timeout,
            sandbox_posture: Arc::clone(&self.sandbox_posture),
            format: lok_format,
            document_bytes: doc_bytes,
            cancel_flag: Arc::clone(&cancel_flag),
            active_attempt_registry,
            active_host_scratch_bytes: Arc::clone(&self.active_host_scratch_bytes),
        };

        let spawned = tokio::task::spawn_blocking(move || spawn_supervisor_thread(spawn_plan))
            .await
            .map_err(|join_err| {
                DesktopError::Runtime(format!("LOK worker startup task failed: {join_err}"))
            })??;

        let (mut active_session, metadata, initial_events) = spawned
            .into_active_session(
                doc_id,
                owner_session_id,
                lok_format,
                is_read_only,
                initial_dirty && !is_read_only,
                base_plaintext_sha256,
            )
            .ok_or_else(|| {
                DesktopError::Runtime(
                    "LOK worker supervisor handle was unexpectedly empty during commit".to_owned(),
                )
            })?;
        let actual_sandbox_tier = active_session.sandbox_tier;

        if cancel_flag.load(Ordering::SeqCst) {
            pending_open_guard.release();
            let _ = active_session.terminate_and_reap("open_cancelled_before_commit");
            return Err(DesktopError::SessionLocked(
                "LibreOfficeKit document open cancelled by lock, purge, or close".to_owned(),
            ));
        }

        // Re-verify continuity, display protection, and watermark BEFORE committing active session.
        if let Err(err) = state
            .ensure_display_capture_protection_for_document_access()
            .and_then(|()| {
                state.verify_authenticated_document_session_continuity(
                    owner_session_id,
                    Some(doc_id),
                    !is_read_only,
                )
            })
            .and_then(|()| {
                state.watermark_state().ensure_document_watermark_verified(
                    state,
                    doc_id,
                    Some(owner_session_id),
                    false,
                )
            })
        {
            pending_open_guard.release();
            let _ = active_session.terminate_and_reap("open_post_check_failed");
            return Err(err);
        }

        // Step 5: Commit into multi-session map (and optionally close previous sessions).
        let (previous_sessions, session_epoch) = {
            let mut guard = lock_unpoisoned(&self.inner);
            if cancel_flag.load(Ordering::SeqCst)
                || self.teardown_epoch.load(Ordering::SeqCst) != initial_global_teardown_epoch
            {
                drop(guard);
                pending_open_guard.release();
                let _ = active_session.terminate_and_reap("open_global_purge_race");
                return Err(DesktopError::SessionLocked(
                    "session or display protection purged while opening LibreOfficeKit document"
                        .to_owned(),
                ));
            }
            if !request.close_previous_sessions
                && let Err(err) = ensure_concurrent_lok_session_capacity(&guard.sessions, doc_id)
            {
                drop(guard);
                pending_open_guard.release();
                let _ = active_session.terminate_and_reap("max_concurrent_lok_sessions_exceeded");
                return Err(err);
            }
            if let Some(pending) = guard.pending_opens.remove(&pending_open_id) {
                guard.pending_open_bytes = guard
                    .pending_open_bytes
                    .saturating_sub(pending.reserved_doc_bytes);
            }
            pending_open_guard.armed = false;
            guard.next_session_epoch = guard.next_session_epoch.wrapping_add(1);
            let session_epoch = guard.next_session_epoch;
            active_session.session_epoch = session_epoch;

            let mut previous_sessions = Vec::new();
            if request.close_previous_sessions {
                let keys: Vec<Uuid> = guard.sessions.keys().copied().collect();
                for key in keys {
                    if let Some(prev) = guard.sessions.remove(&key) {
                        previous_sessions.push(prev);
                    }
                }
                guard.sessions.insert(doc_id, active_session);
            } else if let Some(prev_same) = guard.sessions.insert(doc_id, active_session) {
                previous_sessions.push(prev_same);
            }
            guard.last_active_doc_id = Some(doc_id);
            (previous_sessions, session_epoch)
        };

        let mut purged_previous_sessions = 0usize;
        for prev in previous_sessions {
            let prev_doc_id = prev.document_session_id;
            let _ = prev.terminate_and_reap("replaced_by_new_lok_document");
            purged_previous_sessions = purged_previous_sessions.saturating_add(1);
            if request.close_previous_sessions && prev_doc_id != doc_id {
                let _ = editor_io.close_channel(prev_doc_id);
                let _ = state.close_document_session(prev_doc_id);
            }
        }
        if request.close_previous_sessions {
            for prev_id in editor_io.active_channel_ids() {
                if prev_id != doc_id {
                    let _ = editor_io.close_channel(prev_id);
                    if state.close_document_session(prev_id).is_ok() {
                        purged_previous_sessions = purged_previous_sessions.saturating_add(1);
                    }
                }
            }
        }

        // Step 6: Register ActiveIoChannel + per-document PurgeRegistry hook.
        let channel_id = match editor_io.register_external_channel(
            doc_id,
            owner_session_id,
            &doc_registry,
            bytes_len_u64,
        ) {
            Ok(id) => id,
            Err(err) => {
                let _ = self.force_kill_document_if_epoch(
                    doc_id,
                    session_epoch,
                    "channel_registration_failed",
                );
                return Err(err);
            }
        };

        let weak_mgr = Arc::downgrade(self);
        doc_registry.register_hook(move |_reason| {
            if let Some(mgr) = weak_mgr.upgrade() {
                let _ = mgr.force_kill_document(doc_id, "doc_registry_purge");
            }
        });

        // Capture initial callback events for the response payload so the UI can replay
        // initial cursor, Calc A1 formula/address, and ribbon toggle states deterministically
        // even if live `veil://lok-*` listeners attach after `lok_open_document` resolves.
        let initial_event_dtos: Vec<LokInitialEventDto> = initial_events
            .iter()
            .map(|event| {
                let (event_name, payload) = callback_event_to_tauri_payload(doc_id, event.clone());
                LokInitialEventDto {
                    event: event_name.to_owned(),
                    payload,
                }
            })
            .collect();

        // Final TOCTOU verification & emit initial callback events (e.g., cursor/state/formula).
        let open_token = LokSessionOpToken {
            doc_id,
            owner_session_id,
            session_epoch,
            global_teardown_epoch: initial_global_teardown_epoch,
        };
        if let Err(err) =
            self.verify_post_op_and_emit_events(state, sink, open_token, initial_events)
        {
            let (removed_our_epoch, _) = self.force_kill_document_if_epoch(
                doc_id,
                session_epoch,
                "open_final_toctou_failed",
            );
            if removed_our_epoch || !self.is_document_active(doc_id) {
                let _ = editor_io.close_channel(doc_id);
            }
            return Err(err);
        }

        // Commit succeeded: disarm RAII guard so the newly opened document session stays open.
        fresh_doc_guard.disarm();

        tracing::info!(
            document_session_id = %doc_id,
            channel_id = %channel_id,
            format = ?lok_format,
            sandbox_tier = %actual_sandbox_tier,
            initial_event_count = initial_event_dtos.len(),
            "opened Office document in sandboxed veil-lok-worker"
        );

        Ok(LokOpenDocumentResponseDto {
            document: doc_summary,
            metadata,
            format: lok_format,
            channel_id,
            watermark_spec,
            sandbox_tier: actual_sandbox_tier,
            purged_previous_sessions,
            initial_events: initial_event_dtos,
        })
    }

    /// Renders a bounded straight-RGBA8 tile from the active sandboxed `veil-lok-worker`.
    pub async fn render_tile(
        &self,
        state: &DesktopAppState,
        request: LokRenderTileRequest,
    ) -> Result<TileRgba, DesktopError> {
        if request.part < 0 {
            return Err(DesktopError::InvalidInput(format!(
                "tile part index must be non-negative, got {}",
                request.part
            )));
        }
        let _ = validate_tile_dimensions(
            request.canvas_width_px,
            request.canvas_height_px,
            MAX_TILE_DIMENSION_PX,
        )?;
        if request.tile_width_twips <= 0 || request.tile_height_twips <= 0 {
            return Err(DesktopError::InvalidInput(
                "tile twip dimensions must be strictly positive".to_owned(),
            ));
        }

        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            false,
        )?;

        let (reply_tx, reply_rx) = oneshot::channel();
        checked.cmd_queue.try_enqueue(SupervisorCmd::RenderTile {
            params: RenderTileParams {
                part: request.part,
                canvas_width_px: request.canvas_width_px,
                canvas_height_px: request.canvas_height_px,
                tile_pos_x_twips: request.tile_pos_x_twips,
                tile_pos_y_twips: request.tile_pos_y_twips,
                tile_width_twips: request.tile_width_twips,
                tile_height_twips: request.tile_height_twips,
            },
            reply: reply_tx,
        })?;

        let tile = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated before returning rendered tile".to_owned())
        })??;

        // Re-verify session/epoch/display/watermark BEFORE releasing rendered pixels!
        let _ = self.verify_post_op_and_emit_events(
            state,
            &NoopLokEventSink,
            checked.token,
            Vec::new(),
        )?;

        Ok(tile)
    }

    /// Renders a bounded straight-RGBA8 preview thumbnail for a slide or sheet part.
    pub async fn render_part_preview(
        &self,
        state: &DesktopAppState,
        request: LokRenderPartPreviewRequest,
    ) -> Result<TileRgba, DesktopError> {
        if request.part < 0 {
            return Err(DesktopError::InvalidInput(format!(
                "preview part index must be non-negative, got {}",
                request.part
            )));
        }
        let _ = validate_tile_dimensions(
            request.max_width_px,
            request.max_height_px,
            MAX_PREVIEW_DIMENSION_PX,
        )?;

        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            false,
        )?;

        let (reply_tx, reply_rx) = oneshot::channel();
        checked
            .cmd_queue
            .try_enqueue(SupervisorCmd::RenderPartPreview {
                part: request.part,
                max_width_px: request.max_width_px,
                max_height_px: request.max_height_px,
                reply: reply_tx,
            })?;

        let tile = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated before returning part preview".to_owned())
        })??;

        let _ = self.verify_post_op_and_emit_events(
            state,
            &NoopLokEventSink,
            checked.token,
            Vec::new(),
        )?;

        Ok(tile)
    }

    /// Forwards a sanitized keyboard event to the sandboxed `veil-lok-worker`.
    pub async fn post_key(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        request: LokPostKeyRequest,
    ) -> Result<LokCommandAckDto, DesktopError> {
        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            true,
        )?;
        let is_mutating_key = request.event_type == LokKeyEventType::KeyInput;
        let (reply_tx, reply_rx) = oneshot::channel();
        checked.cmd_queue.try_enqueue(SupervisorCmd::PostKey {
            event_type: request.event_type,
            char_code: request.char_code,
            key_code: request.key_code,
            reply: reply_tx,
        })?;
        let events = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated during key event".to_owned())
        })??;
        let events_emitted =
            self.verify_post_op_and_emit_events(state, sink, checked.token, events)?;
        if is_mutating_key {
            self.mark_document_dirty(checked.token);
        }
        Ok(LokCommandAckDto {
            ok: true,
            events_emitted,
        })
    }

    /// Forwards a sanitized pointer/mouse event in twips to the sandboxed `veil-lok-worker`.
    pub async fn post_mouse(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        request: LokPostMouseRequest,
    ) -> Result<LokCommandAckDto, DesktopError> {
        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            true,
        )?;
        let (reply_tx, reply_rx) = oneshot::channel();
        checked.cmd_queue.try_enqueue(SupervisorCmd::PostMouse {
            params: MouseEventParams {
                event_type: request.event_type,
                x_twips: request.x_twips,
                y_twips: request.y_twips,
                count: request.count,
                buttons: request.buttons,
                modifier: request.modifier,
            },
            reply: reply_tx,
        })?;
        let events = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated during mouse event".to_owned())
        })??;
        let events_emitted =
            self.verify_post_op_and_emit_events(state, sink, checked.token, events)?;
        Ok(LokCommandAckDto {
            ok: true,
            events_emitted,
        })
    }

    /// Dispatches a double-validated `.uno:*` command to the sandboxed `veil-lok-worker`.
    ///
    /// Enforces [`validate_uno_command`] on the desktop host BEFORE forwarding across IPC
    /// (and `veil-lok-worker` independently validates again).
    pub async fn post_uno_command(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        request: LokPostUnoCommandRequest,
    ) -> Result<LokCommandAckDto, DesktopError> {
        let args_zeroizing = request
            .arguments_json
            .as_ref()
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()));

        // Host-side fail-closed UNO validation BEFORE even touching the worker pipe.
        validate_uno_command(
            &request.command,
            args_zeroizing.as_deref().map(String::as_str),
        )
        .map_err(|err| DesktopError::SecurityPolicyViolation(err.to_string()))?;

        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            true,
        )?;
        let (reply_tx, reply_rx) = oneshot::channel();
        checked
            .cmd_queue
            .try_enqueue(SupervisorCmd::PostUnoCommand {
                command: request.command,
                arguments_json: args_zeroizing,
                reply: reply_tx,
            })?;
        let events = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated during UNO command".to_owned())
        })??;
        let events_emitted =
            self.verify_post_op_and_emit_events(state, sink, checked.token, events)?;
        self.mark_document_dirty(checked.token);
        Ok(LokCommandAckDto {
            ok: true,
            events_emitted,
        })
    }

    /// Switches the active Calc sheet or Impress slide and returns refreshed [`DocumentMetadata`].
    pub async fn set_part(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        request: LokSetPartRequest,
    ) -> Result<DocumentMetadata, DesktopError> {
        if request.part < 0 {
            return Err(DesktopError::InvalidInput(format!(
                "part index must be non-negative, got {}",
                request.part
            )));
        }
        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            false,
        )?;
        let (reply_tx, reply_rx) = oneshot::channel();
        checked.cmd_queue.try_enqueue(SupervisorCmd::SetPart {
            part: request.part,
            reply: reply_tx,
        })?;
        let (metadata, events) = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated during set_part".to_owned())
        })??;
        let _ = self.verify_post_op_and_emit_events(state, sink, checked.token, events)?;
        Ok(metadata)
    }

    /// Sets a Calc cell formula or value (e.g. `=SUM(A1:A10)`) and forwards resulting callbacks.
    pub async fn set_cell_formula(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        request: LokSetCellFormulaRequest,
    ) -> Result<LokCommandAckDto, DesktopError> {
        if let Some(addr) = request.cell_address.as_deref() {
            validate_cell_address(addr)
                .map_err(|err| DesktopError::InvalidInput(err.to_string()))?;
        }
        let formula = Zeroizing::new(request.formula.expose_secret().to_owned());

        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            true,
        )?;
        let (reply_tx, reply_rx) = oneshot::channel();
        checked
            .cmd_queue
            .try_enqueue(SupervisorCmd::SetCellFormula {
                cell_address: request.cell_address,
                formula,
                reply: reply_tx,
            })?;
        let events = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated during set_cell_formula".to_owned())
        })??;
        let events_emitted =
            self.verify_post_op_and_emit_events(state, sink, checked.token, events)?;
        self.mark_document_dirty(checked.token);
        Ok(LokCommandAckDto {
            ok: true,
            events_emitted,
        })
    }

    /// Updates client zoom hints on the active LOK session.
    pub async fn set_client_zoom(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        request: LokSetClientZoomRequest,
    ) -> Result<LokCommandAckDto, DesktopError> {
        let w = u32::try_from(request.tile_pixel_width).map_err(|_| {
            DesktopError::InvalidInput("tile_pixel_width must be positive".to_owned())
        })?;
        let h = u32::try_from(request.tile_pixel_height).map_err(|_| {
            DesktopError::InvalidInput("tile_pixel_height must be positive".to_owned())
        })?;
        let _ = validate_tile_dimensions(w, h, MAX_TILE_DIMENSION_PX)?;
        if request.tile_twip_width <= 0 || request.tile_twip_height <= 0 {
            return Err(DesktopError::InvalidInput(
                "tile twip dimensions must be strictly positive".to_owned(),
            ));
        }

        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            false,
        )?;
        let (reply_tx, reply_rx) = oneshot::channel();
        checked
            .cmd_queue
            .try_enqueue(SupervisorCmd::SetClientZoom {
                tile_pixel_width: request.tile_pixel_width,
                tile_pixel_height: request.tile_pixel_height,
                tile_twip_width: request.tile_twip_width,
                tile_twip_height: request.tile_twip_height,
                reply: reply_tx,
            })?;
        let events = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated during set_client_zoom".to_owned())
        })??;
        let events_emitted =
            self.verify_post_op_and_emit_events(state, sink, checked.token, events)?;
        Ok(LokCommandAckDto {
            ok: true,
            events_emitted,
        })
    }

    /// Updates text selection start/end handles in twips on the active LOK session.
    pub async fn select_text(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        request: LokSelectTextRequest,
    ) -> Result<LokCommandAckDto, DesktopError> {
        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            true,
        )?;
        let (reply_tx, reply_rx) = oneshot::channel();
        checked.cmd_queue.try_enqueue(SupervisorCmd::SelectText {
            selection_type: request.selection_type,
            x_twips: request.x_twips,
            y_twips: request.y_twips,
            reply: reply_tx,
        })?;
        let events = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated during select_text".to_owned())
        })??;
        let events_emitted =
            self.verify_post_op_and_emit_events(state, sink, checked.token, events)?;
        Ok(LokCommandAckDto {
            ok: true,
            events_emitted,
        })
    }

    /// Clears any active text/cell selection on the active LOK session.
    pub async fn reset_selection(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        request: LokDocumentSessionRefRequest,
    ) -> Result<LokCommandAckDto, DesktopError> {
        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            true,
        )?;
        let (reply_tx, reply_rx) = oneshot::channel();
        checked
            .cmd_queue
            .try_enqueue(SupervisorCmd::ResetSelection { reply: reply_tx })?;
        let events = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated during reset_selection".to_owned())
        })??;
        let events_emitted =
            self.verify_post_op_and_emit_events(state, sink, checked.token, events)?;
        Ok(LokCommandAckDto {
            ok: true,
            events_emitted,
        })
    }

    /// Polls and flushes pending asynchronous LOK worker callbacks (e.g., delayed VCL invalidations).
    pub async fn poll_events(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        request: LokDocumentSessionRefRequest,
    ) -> Result<LokCommandAckDto, DesktopError> {
        let checked = self.verify_and_checkout_session(
            state,
            request.document_session_id,
            request.expected_session_id,
            false,
            false,
        )?;
        let (reply_tx, reply_rx) = oneshot::channel();
        checked
            .cmd_queue
            .try_enqueue(SupervisorCmd::PollEvents { reply: reply_tx })?;
        let events = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated during poll_events".to_owned())
        })??;
        let events_emitted =
            self.verify_post_op_and_emit_events(state, sink, checked.token, events)?;
        Ok(LokCommandAckDto {
            ok: true,
            events_emitted,
        })
    }

    /// Retrieves in-memory saved document bytes from `veil-lok-worker` (`Zeroizing<Vec<u8>>`),
    /// re-encrypts them with fresh CSPRNG nonces (and optional crash-safe DEK rotation honoring
    /// HTTP `404`-only collaborator prune and HTTP `403` fail-closed abort), and commits atomically
    /// via [`EditorIoService::save_plaintext_bytes`].
    pub async fn save_document(
        &self,
        state: &DesktopAppState,
        editor_io: &Arc<EditorIoService>,
        request: EditorSaveDocumentRequest,
    ) -> Result<EditorSaveDocumentResponseDto, DesktopError> {
        let doc_id = request.document_session_id;
        let close_after_save = request.close_after_save;

        let checked = self.verify_and_checkout_session(
            state,
            doc_id,
            request.expected_session_id,
            false,
            true,
        )?;
        let saved_edit_revision = {
            let guard = lock_unpoisoned(&self.inner);
            guard
                .sessions
                .get(&doc_id)
                .filter(|s| s.session_epoch == checked.token.session_epoch)
                .map_or(0, |s| s.edit_revision)
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        checked.cmd_queue.try_enqueue(SupervisorCmd::SaveDocument {
            target_format: checked.format,
            reply: reply_tx,
        })?;

        let saved_bytes = reply_rx.await.map_err(|_| {
            DesktopError::Runtime("LOK worker terminated during save_document".to_owned())
        })??;

        // Re-verify session continuity, epoch, display protection, and watermark before encrypting.
        let _ = self.verify_post_op_and_emit_events(
            state,
            &NoopLokEventSink,
            checked.token,
            Vec::new(),
        )?;

        let saved_sha256: [u8; 32] = Sha256::digest(saved_bytes.as_slice()).into();

        let mut resp = editor_io
            .save_plaintext_bytes(state, request, saved_bytes, MAX_DOCUMENT_BYTES, false, None)
            .await?;

        if close_after_save {
            let (_was_active, worker_purged) = self.force_kill_document(doc_id, "close_after_save");
            resp.purged_targets = resp.purged_targets.saturating_add(worker_purged);
        } else {
            let mut guard = lock_unpoisoned(&self.inner);
            if let Some(session) = guard.sessions.get_mut(&doc_id)
                && session.session_epoch == checked.token.session_epoch
                && session.owner_session_id == checked.token.owner_session_id
            {
                session.base_plaintext_sha256 = saved_sha256;
                if session.edit_revision == saved_edit_revision {
                    session.dirty = false;
                }
            }
        }

        Ok(resp)
    }

    /// Returns whether an active `LibreOfficeKit` session currently has unsaved edits (`dirty`).
    #[must_use]
    pub fn is_document_dirty(&self, document_session_id: Uuid) -> Option<bool> {
        let guard = lock_unpoisoned(&self.inner);
        guard
            .sessions
            .get(&document_session_id)
            .filter(|s| s.active.load(Ordering::SeqCst))
            .map(|s| s.dirty)
    }

    /// Returns `(dirty, edit_revision)` for an active `LibreOfficeKit` session without
    /// touching the worker pipe (`M-1`, `M-4`).
    #[must_use]
    pub(crate) fn session_dirty_and_revision(
        &self,
        document_session_id: Uuid,
    ) -> Option<(bool, u64)> {
        let guard = lock_unpoisoned(&self.inner);
        guard
            .sessions
            .get(&document_session_id)
            .filter(|s| s.active.load(Ordering::SeqCst))
            .map(|s| (s.dirty, s.edit_revision))
    }

    /// Verifies that `document_session_id` is an active LOK session matching
    /// `expected_session_id`, display protection, sandbox posture, and watermark policy
    /// WITHOUT sending `SaveDocument` over the worker pipe (`M-4`).
    pub(crate) fn verify_session_for_clean_draft_skip(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
    ) -> Result<(), DesktopError> {
        let _checked = self.verify_and_checkout_session(
            state,
            document_session_id,
            expected_session_id,
            false,
            true,
        )?;
        Ok(())
    }

    /// Validates recovered OOXML draft bytes host-side (`1..=MAX_DOCUMENT_BYTES` and, under
    /// [`LokWorkerLaunchMode::RealSandboxedBinary`], strict OOXML archive validation via
    /// [`veil_lok_worker::validate_ooxml_archive`]) strictly BEFORE killing any live worker
    /// or spawning a new one (`H-4`).
    pub(crate) fn validate_recovered_draft_bytes_for_format(
        &self,
        editable_format: EditableDocumentFormat,
        recovered_plaintext: &SecretBuffer,
    ) -> Result<LokDocumentFormat, DesktopError> {
        let lok_format = editable_to_lok_format(editable_format)?;
        let slice = recovered_plaintext.try_as_slice()?;
        validate_recovered_lok_bytes(self.config().launch_mode, lok_format, slice)?;
        Ok(lok_format)
    }

    /// Validates freshly fetched live document bytes against the active LOK session's
    /// fixed format (`active_format == editable_to_lok_format(live_format)`) and OOXML
    /// bounds/archive rules strictly BEFORE committing `ActiveDocumentSession` or touching
    /// the live worker.
    pub(crate) fn validate_live_reload_bytes_for_session(
        &self,
        document_session_id: Uuid,
        live_format: EditableDocumentFormat,
        live_plaintext: &SecretBuffer,
    ) -> Result<LokDocumentFormat, DesktopError> {
        let active_format = {
            let guard = lock_unpoisoned(&self.inner);
            guard
                .sessions
                .get(&document_session_id)
                .filter(|s| s.active.load(Ordering::SeqCst))
                .map(|s| s.format)
                .ok_or(DesktopError::DocumentSessionNotFound(document_session_id))?
        };
        let live_lok_format = editable_to_lok_format(live_format)?;
        if live_lok_format != active_format {
            return Err(DesktopError::InvalidInput(
                "document format changed remotely; close and reopen the document to reload"
                    .to_owned(),
            ));
        }
        let slice = live_plaintext.try_as_slice()?;
        validate_recovered_lok_bytes(self.config().launch_mode, live_lok_format, slice)?;
        Ok(live_lok_format)
    }

    /// Exports the current in-RAM `LibreOfficeKit` document bytes strictly over
    /// `MemoryPipeChannel` into a swap-pinned [`SecretBuffer`] registered in `registry`
    /// (zero plaintext over IPC; `LibreOffice` built-in autosave/recovery stay 100% disabled).
    ///
    /// Enforces a dedicated bounded timeout (`LOK_DRAFT_EXPORT_TIMEOUT` clamped to `io_timeout`)
    /// so a wedged worker cannot hang background autosave for 60s (`M-5`).
    pub(crate) async fn export_draft_secret_buffer(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        registry: &PurgeRegistry,
    ) -> Result<LokDraftSnapshot, DesktopError> {
        let checked = self.verify_and_checkout_session(
            state,
            document_session_id,
            expected_session_id,
            false,
            true,
        )?;
        let (dirty, edit_revision, base_plaintext_sha256) = {
            let guard = lock_unpoisoned(&self.inner);
            let Some(session) = guard
                .sessions
                .get(&document_session_id)
                .filter(|s| s.session_epoch == checked.token.session_epoch)
            else {
                return Err(DesktopError::DocumentSessionNotFound(document_session_id));
            };
            (
                session.dirty,
                session.edit_revision,
                session.base_plaintext_sha256,
            )
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        checked.cmd_queue.try_enqueue(SupervisorCmd::SaveDocument {
            target_format: checked.format,
            reply: reply_tx,
        })?;

        let export_timeout = self.config().io_timeout.min(LOK_DRAFT_EXPORT_TIMEOUT);
        let saved_bytes = match tokio::time::timeout(export_timeout, reply_rx).await {
            Ok(Ok(Ok(bytes))) => bytes,
            Ok(Ok(Err(err))) => return Err(err),
            Ok(Err(_)) => {
                return Err(DesktopError::Runtime(
                    "LOK worker terminated during draft export".to_owned(),
                ));
            }
            Err(_) => {
                return Err(DesktopError::Runtime(format!(
                    "LOK worker timed out during draft export after {}ms",
                    export_timeout.as_millis()
                )));
            }
        };

        let _ = self.verify_post_op_and_emit_events(
            state,
            &NoopLokEventSink,
            checked.token,
            Vec::new(),
        )?;

        if saved_bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(DesktopError::InvalidInput(format!(
                "LibreOfficeKit draft size ({} bytes) exceeds maximum ({MAX_DOCUMENT_BYTES} bytes)",
                saved_bytes.len()
            )));
        }

        let secret_buf =
            SecretBuffer::with_policy(saved_bytes.as_slice(), MemoryLockPolicy::BestEffort)?;
        drop(saved_bytes);
        let plaintext_handle = registry.register_secret(secret_buf);

        Ok(LokDraftSnapshot {
            plaintext_handle,
            dirty,
            edit_revision,
            base_plaintext_sha256,
        })
    }

    /// Exports the current in-RAM `LibreOfficeKit` document bytes strictly over
    /// `MemoryPipeChannel` into a swap-pinned [`SecretBuffer`] registered in `registry` using the
    /// full configured `io_timeout` (for explicit user-triggered Save-as-Copy and Force-Overwrite
    /// actions). Zero plaintext crosses IPC or touches disk.
    pub(crate) async fn export_live_secret_buffer(
        &self,
        state: &DesktopAppState,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        registry: &PurgeRegistry,
    ) -> Result<LokLiveExportSnapshot, DesktopError> {
        let checked = self.verify_and_checkout_session(
            state,
            document_session_id,
            expected_session_id,
            false,
            true,
        )?;
        let edit_revision = {
            let guard = lock_unpoisoned(&self.inner);
            let Some(session) = guard
                .sessions
                .get(&document_session_id)
                .filter(|s| s.session_epoch == checked.token.session_epoch)
            else {
                return Err(DesktopError::DocumentSessionNotFound(document_session_id));
            };
            session.edit_revision
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        checked.cmd_queue.try_enqueue(SupervisorCmd::SaveDocument {
            target_format: checked.format,
            reply: reply_tx,
        })?;

        let saved_bytes = self
            .await_live_export_reply(document_session_id, checked.token.session_epoch, reply_rx)
            .await?;

        let _ = self.verify_post_op_and_emit_events(
            state,
            &NoopLokEventSink,
            checked.token,
            Vec::new(),
        )?;

        if saved_bytes.is_empty() {
            return Err(DesktopError::InvalidInput(
                "LibreOfficeKit live export returned empty document bytes".to_owned(),
            ));
        }

        if saved_bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(DesktopError::InvalidInput(format!(
                "LibreOfficeKit document size ({} bytes) exceeds maximum ({MAX_DOCUMENT_BYTES} bytes)",
                saved_bytes.len()
            )));
        }

        let secret_buf =
            SecretBuffer::with_policy(saved_bytes.as_slice(), MemoryLockPolicy::BestEffort)?;
        drop(saved_bytes);
        let plaintext_handle = registry.register_secret(secret_buf);

        Ok(LokLiveExportSnapshot {
            plaintext_handle,
            edit_revision,
            session_epoch: checked.token.session_epoch,
            owner_session_id: checked.token.owner_session_id,
        })
    }

    async fn await_live_export_reply(
        &self,
        document_session_id: Uuid,
        session_epoch: u64,
        reply_rx: oneshot::Receiver<Result<Zeroizing<Vec<u8>>, DesktopError>>,
    ) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
        let export_timeout = self.config().io_timeout;
        let saved_bytes = match tokio::time::timeout(export_timeout, reply_rx).await {
            Ok(Ok(Ok(bytes))) => bytes,
            Ok(Ok(Err(err))) => return Err(err),
            Ok(Err(_)) => {
                let _ = self.force_kill_document_if_epoch(
                    document_session_id,
                    session_epoch,
                    "live_export_failed",
                );
                return Err(DesktopError::Runtime(
                    "LOK worker terminated during live document export".to_owned(),
                ));
            }
            Err(_) => {
                let _ = self.force_kill_document_if_epoch(
                    document_session_id,
                    session_epoch,
                    "live_export_failed",
                );
                return Err(DesktopError::Runtime(format!(
                    "LOK worker timed out during live document export after {}ms",
                    export_timeout.as_millis()
                )));
            }
        };
        if saved_bytes.is_empty() {
            return Err(DesktopError::InvalidInput(
                "LibreOfficeKit live export returned empty document bytes".to_owned(),
            ));
        }
        Ok(saved_bytes)
    }

    /// Marks an active `LibreOfficeKit` session clean (`dirty = false`) and updates its
    /// `base_plaintext_sha256` after an atomic save/overwrite commit if and only if its
    /// `session_epoch`, `owner_session_id`, and `edit_revision` still match the exported snapshot.
    pub(crate) fn mark_session_saved_if_revision_matches(
        &self,
        document_session_id: Uuid,
        owner_session_id: Uuid,
        session_epoch: u64,
        saved_edit_revision: u64,
        saved_sha256: [u8; 32],
    ) {
        let mut guard = lock_unpoisoned(&self.inner);
        if let Some(session) = guard.sessions.get_mut(&document_session_id)
            && session.session_epoch == session_epoch
            && session.owner_session_id == owner_session_id
        {
            session.base_plaintext_sha256 = saved_sha256;
            if session.edit_revision == saved_edit_revision {
                session.dirty = false;
            }
        }
    }

    /// Reloads decrypted draft recovery bytes in-place into an already-open sandboxed
    /// `veil-lok-worker` via `SupervisorCmd::ReloadDocument`, marking the session `dirty = true`.
    ///
    /// Pre-validates recovered OOXML bytes strictly BEFORE enqueuing `ReloadDocument` (`H-5`),
    /// and deterministically reaps the worker via [`Self::force_kill_document`] if the worker
    /// fails to load or terminates after closing the prior document so no zombie
    /// `ActiveLokSession` (`NoDocumentOpen`) can remain.
    pub(crate) async fn reload_recovered_draft_bytes(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        recovered_plaintext: &SecretBuffer,
    ) -> Result<
        (
            DocumentMetadata,
            LokDocumentFormat,
            SandboxConfinementTier,
            Vec<LokInitialEventDto>,
        ),
        DesktopError,
    > {
        self.reload_document_bytes_internal(
            state,
            sink,
            document_session_id,
            expected_session_id,
            recovered_plaintext,
            true,
        )
        .await
    }

    /// Reloads freshly fetched live server document bytes in-place into an already-open sandboxed
    /// `veil-lok-worker` via `SupervisorCmd::ReloadDocument`, marking the session `dirty = false`,
    /// updating `base_plaintext_sha256`, and bumping `edit_revision` and `session_epoch`.
    ///
    /// Pre-validates OOXML bytes strictly BEFORE touching the live worker and deterministically
    /// reaps the worker via [`Self::force_kill_document`] on ANY failure or continuity loss so
    /// zero zombie `ActiveLokSession` can remain.
    pub(crate) async fn reload_live_document_bytes(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        live_plaintext: &SecretBuffer,
    ) -> Result<
        (
            DocumentMetadata,
            LokDocumentFormat,
            SandboxConfinementTier,
            Vec<LokInitialEventDto>,
        ),
        DesktopError,
    > {
        self.reload_document_bytes_internal(
            state,
            sink,
            document_session_id,
            expected_session_id,
            live_plaintext,
            false,
        )
        .await
    }

    async fn reload_document_bytes_internal(
        &self,
        state: &DesktopAppState,
        sink: &dyn LokEventSink,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        incoming_plaintext: &SecretBuffer,
        mark_dirty: bool,
    ) -> Result<
        (
            DocumentMetadata,
            LokDocumentFormat,
            SandboxConfinementTier,
            Vec<LokInitialEventDto>,
        ),
        DesktopError,
    > {
        let checked = self.verify_and_checkout_session(
            state,
            document_session_id,
            expected_session_id,
            true,
            true,
        )?;
        let sandbox_tier = {
            let guard = lock_unpoisoned(&self.inner);
            guard
                .sessions
                .get(&document_session_id)
                .filter(|s| s.session_epoch == checked.token.session_epoch)
                .map(|s| s.sandbox_tier)
                .ok_or(DesktopError::DocumentSessionNotFound(document_session_id))?
        };

        let slice = incoming_plaintext.try_as_slice()?;
        validate_recovered_lok_bytes(self.config().launch_mode, checked.format, slice)?;
        let reloaded_sha256: [u8; 32] = Sha256::digest(slice).into();
        let bytes = Zeroizing::new(slice.to_vec());

        let (reply_tx, reply_rx) = oneshot::channel();
        checked
            .cmd_queue
            .try_enqueue_reload(SupervisorCmd::ReloadDocument {
                format: checked.format,
                bytes,
                reply: reply_tx,
            })?;

        let (metadata, initial_events) = self
            .await_reload_reply(document_session_id, reply_rx, mark_dirty)
            .await?;

        let initial_event_dtos: Vec<LokInitialEventDto> = initial_events
            .iter()
            .map(|event| {
                let (event_name, payload) =
                    callback_event_to_tauri_payload(document_session_id, event.clone());
                LokInitialEventDto {
                    event: event_name.to_owned(),
                    payload,
                }
            })
            .collect();

        let post_emit_res = self
            .verify_post_op_and_emit_events(state, sink, checked.token, initial_events)
            .and_then(|_| {
                state.ensure_display_capture_protection_for_document_access()?;
                state.verify_authenticated_session_continuity(
                    checked.token.owner_session_id,
                    Some(document_session_id),
                )
            });
        if let Err(err) = post_emit_res {
            let abort_reason = if mark_dirty {
                "draft_reload_aborted"
            } else {
                "live_reload_aborted"
            };
            let _ = self.force_kill_document(document_session_id, abort_reason);
            return Err(err);
        }

        if mark_dirty {
            self.mark_document_dirty(checked.token);
        } else {
            let mut guard = lock_unpoisoned(&self.inner);
            let next_epoch = guard.next_session_epoch.wrapping_add(1);
            if let Some(session) = guard.sessions.get_mut(&document_session_id)
                && session.session_epoch == checked.token.session_epoch
                && session.owner_session_id == checked.token.owner_session_id
            {
                // Bump `session_epoch` so any in-flight `PostKey` / `PollEvents` checked out
                // before the live reload cannot mark the freshly reloaded session dirty.
                session.session_epoch = next_epoch;
                session.base_plaintext_sha256 = reloaded_sha256;
                session.dirty = false;
                session.edit_revision = session.edit_revision.saturating_add(1);
                guard.next_session_epoch = next_epoch;
            }
        }

        Ok((metadata, checked.format, sandbox_tier, initial_event_dtos))
    }

    async fn await_reload_reply(
        &self,
        document_session_id: Uuid,
        reply_rx: oneshot::Receiver<
            Result<(DocumentMetadata, Vec<LokCallbackEvent>), DesktopError>,
        >,
        mark_dirty: bool,
    ) -> Result<(DocumentMetadata, Vec<LokCallbackEvent>), DesktopError> {
        let fail_reason = if mark_dirty {
            "draft_reload_failed"
        } else {
            "live_reload_failed"
        };
        let terminated_msg = if mark_dirty {
            "LOK worker terminated during draft reload"
        } else {
            "LOK worker terminated during live reload"
        };
        let reload_timeout = self.config().io_timeout;
        match tokio::time::timeout(reload_timeout, reply_rx).await {
            Ok(Ok(Ok(ok))) => Ok(ok),
            Ok(Ok(Err(err))) => {
                let _ = self.force_kill_document(document_session_id, fail_reason);
                Err(err)
            }
            Ok(Err(_)) => {
                let _ = self.force_kill_document(document_session_id, fail_reason);
                Err(DesktopError::Runtime(terminated_msg.to_owned()))
            }
            Err(_) => {
                let _ = self.force_kill_document(document_session_id, fail_reason);
                let kind = if mark_dirty {
                    "draft reload"
                } else {
                    "live reload"
                };
                Err(DesktopError::Runtime(format!(
                    "LOK worker timed out during {kind} after {}ms",
                    reload_timeout.as_millis()
                )))
            }
        }
    }

    /// Deterministically terminates and reaps the sandboxed `veil-lok-worker`, closes its
    /// [`EditorIoService`] channel, clears per-document watermark state, and (when
    /// `close_document_session == true`) closes and purges the underlying Rust document session.
    pub fn close_document(
        &self,
        state: &DesktopAppState,
        editor_io: &EditorIoService,
        request: EditorIoCloseRequest,
    ) -> Result<EditorIoCloseResponseDto, DesktopError> {
        let doc_id = request.document_session_id;
        let (worker_closed, worker_purged) = self.force_kill_document(doc_id, "lok_close_document");
        let (io_channel_closed, ch_purged, remaining_io_channels) = editor_io.close_channel(doc_id);

        let mut purged_targets = worker_purged.saturating_add(ch_purged);

        let document_session_closed = if request.close_document_session {
            match state.close_document_session(doc_id) {
                Ok(resp) => {
                    purged_targets = purged_targets.saturating_add(resp.purged_targets);
                    true
                }
                Err(DesktopError::DocumentSessionNotFound(_)) => false,
                Err(err) => return Err(err),
            }
        } else {
            let _ = state.watermark_state().clear_document(doc_id);
            false
        };

        Ok(EditorIoCloseResponseDto {
            document_session_id: doc_id,
            editor_session_closed: worker_closed,
            io_channel_closed,
            document_session_closed,
            purged_targets,
            remaining_io_channels,
        })
    }
}

// ---------------------------------------------------------------------------
// Callback Event Translation
// ---------------------------------------------------------------------------

fn callback_event_to_tauri_payload(
    document_session_id: Uuid,
    event: LokCallbackEvent,
) -> (&'static str, serde_json::Value) {
    match event {
        LokCallbackEvent::InvalidateTiles { part, rect_twips } => (
            EVENT_LOK_INVALIDATE_TILES,
            serde_json::json!({
                "document_session_id": document_session_id,
                "part": part,
                "rect_twips": rect_twips,
            }),
        ),
        LokCallbackEvent::InvalidateVisibleCursor { rect_twips } => (
            EVENT_LOK_CURSOR,
            serde_json::json!({
                "document_session_id": document_session_id,
                "rect_twips": rect_twips,
            }),
        ),
        LokCallbackEvent::TextSelection { rects_twips } => (
            EVENT_LOK_SELECTION,
            serde_json::json!({
                "document_session_id": document_session_id,
                "rects_twips": rects_twips,
            }),
        ),
        LokCallbackEvent::StateChanged { command, value } => (
            EVENT_LOK_STATE_CHANGED,
            serde_json::json!({
                "document_session_id": document_session_id,
                "command": command,
                "value": value,
            }),
        ),
        LokCallbackEvent::CellFormula { formula } => (
            EVENT_LOK_CELL_FORMULA,
            serde_json::json!({
                "document_session_id": document_session_id,
                "formula": formula.as_str(),
            }),
        ),
        LokCallbackEvent::CellAddress { address } => (
            EVENT_LOK_CELL_ADDRESS,
            serde_json::json!({
                "document_session_id": document_session_id,
                "cell_address": address,
            }),
        ),
        LokCallbackEvent::DocumentSizeChanged {
            width_twips,
            height_twips,
        } => (
            EVENT_LOK_DOCUMENT_SIZE_CHANGED,
            serde_json::json!({
                "document_session_id": document_session_id,
                "width_twips": width_twips,
                "height_twips": height_twips,
            }),
        ),
        LokCallbackEvent::PartsChanged { parts, active_part } => (
            EVENT_LOK_PARTS_CHANGED,
            serde_json::json!({
                "document_session_id": document_session_id,
                "parts": parts,
                "active_part": active_part,
            }),
        ),
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Tauri v2 IPC Commands (11 Required + 4 Companion Helpers)
// ---------------------------------------------------------------------------

/// Tauri IPC command returning non-secret `LibreOfficeKit` runtime availability & sandbox posture.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn lok_runtime_status(
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
) -> Result<LokRuntimeStatusDto, DesktopError> {
    Ok(lok_bridge.runtime_status())
}

/// Tauri IPC command opening an Editable `.docx`/`.xlsx`/`.pptx` document inside a sandboxed
/// `veil-lok-worker` process over `MemoryPipeChannel`.
#[tauri::command]
pub async fn lok_open_document(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    editor_io: State<'_, Arc<EditorIoService>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokOpenDocumentRequest,
) -> Result<LokOpenDocumentResponseDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    lok_bridge
        .open_document(state.inner(), editor_io.inner(), &sink, request)
        .await
}

/// Tauri IPC command returning a binary tile payload:
/// `[width_u32_le: 4B][height_u32_le: 4B][straight RGBA8 pixels]`.
#[tauri::command]
pub async fn lok_render_tile(
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokRenderTileRequest,
) -> Result<tauri::ipc::Response, DesktopError> {
    let tile = lok_bridge.render_tile(state.inner(), request).await?;
    let raw = encode_tile_binary_payload(&tile, MAX_TILE_DIMENSION_PX)?;
    drop(tile);
    Ok(tauri::ipc::Response::new(raw))
}

/// Tauri IPC command returning a binary part-preview thumbnail payload:
/// `[width_u32_le: 4B][height_u32_le: 4B][straight RGBA8 pixels]`.
#[tauri::command]
pub async fn lok_render_part_preview(
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokRenderPartPreviewRequest,
) -> Result<tauri::ipc::Response, DesktopError> {
    let tile = lok_bridge
        .render_part_preview(state.inner(), request)
        .await?;
    let raw = encode_tile_binary_payload(&tile, MAX_PREVIEW_DIMENSION_PX)?;
    drop(tile);
    Ok(tauri::ipc::Response::new(raw))
}

/// Tauri IPC command forwarding a sanitized keyboard event to `veil-lok-worker`.
#[tauri::command]
pub async fn lok_post_key(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokPostKeyRequest,
) -> Result<LokCommandAckDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    lok_bridge.post_key(state.inner(), &sink, request).await
}

/// Tauri IPC command forwarding a sanitized pointer/mouse event to `veil-lok-worker`.
#[tauri::command]
pub async fn lok_post_mouse(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokPostMouseRequest,
) -> Result<LokCommandAckDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    lok_bridge.post_mouse(state.inner(), &sink, request).await
}

/// Tauri IPC command dispatching a double-validated `.uno:*` formatting/editing command.
#[tauri::command]
pub async fn lok_post_uno_command(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokPostUnoCommandRequest,
) -> Result<LokCommandAckDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    lok_bridge
        .post_uno_command(state.inner(), &sink, request)
        .await
}

/// Tauri IPC command switching the active Calc sheet or Impress slide.
#[tauri::command]
pub async fn lok_set_part(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokSetPartRequest,
) -> Result<DocumentMetadata, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    lok_bridge.set_part(state.inner(), &sink, request).await
}

/// Tauri IPC command setting a Calc cell formula or value (`=SUM(A1:A10)`).
#[tauri::command]
pub async fn lok_set_cell_formula(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokSetCellFormulaRequest,
) -> Result<LokCommandAckDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    lok_bridge
        .set_cell_formula(state.inner(), &sink, request)
        .await
}

/// Tauri IPC command saving modified LOK document bytes strictly in memory with fresh CSPRNG
/// nonces and optional crash-safe DEK key rotation.
#[tauri::command]
pub async fn lok_save_document(
    state: State<'_, Arc<DesktopAppState>>,
    editor_io: State<'_, Arc<EditorIoService>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: EditorSaveDocumentRequest,
) -> Result<EditorSaveDocumentResponseDto, DesktopError> {
    lok_bridge
        .save_document(state.inner(), editor_io.inner(), request)
        .await
}

/// Tauri IPC command deterministically closing and reaping the sandboxed LOK worker and
/// scrubbing all associated channels and document sessions.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn lok_close_document(
    state: State<'_, Arc<DesktopAppState>>,
    editor_io: State<'_, Arc<EditorIoService>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: EditorIoCloseRequest,
) -> Result<EditorIoCloseResponseDto, DesktopError> {
    lok_bridge.close_document(state.inner(), editor_io.inner(), request)
}

/// Companion Tauri IPC command updating client zoom tile ratios in `veil-lok-worker`.
#[tauri::command]
pub async fn lok_set_client_zoom(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokSetClientZoomRequest,
) -> Result<LokCommandAckDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    lok_bridge
        .set_client_zoom(state.inner(), &sink, request)
        .await
}

/// Companion Tauri IPC command updating text selection start/end handles in twips.
#[tauri::command]
pub async fn lok_select_text(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokSelectTextRequest,
) -> Result<LokCommandAckDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    lok_bridge.select_text(state.inner(), &sink, request).await
}

/// Companion Tauri IPC command resetting the active text/cell selection.
#[tauri::command]
pub async fn lok_reset_selection(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokDocumentSessionRefRequest,
) -> Result<LokCommandAckDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    lok_bridge
        .reset_selection(state.inner(), &sink, request)
        .await
}

/// Companion Tauri IPC command flushing pending asynchronous worker callback events.
#[tauri::command]
pub async fn lok_poll_events(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: LokDocumentSessionRefRequest,
) -> Result<LokCommandAckDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    lok_bridge.poll_events(state.inner(), &sink, request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_binary_validation_rejects_relative_traversal_control_chars_and_symlinks() {
        assert!(validate_worker_binary_path(Path::new("")).is_err());
        assert!(validate_worker_binary_path(Path::new("relative/veil-lok-worker")).is_err());
        assert!(validate_worker_binary_path(Path::new("/tmp/../etc/passwd")).is_err());
        assert!(validate_worker_binary_path(Path::new("/tmp/veil-lok-worker\n")).is_err());
        assert!(validate_worker_binary_path(Path::new("/tmp/veil-lok-worker\u{0085}")).is_err());

        let tmp = tempfile::tempdir().expect("tempdir");
        let real_dir = tmp.path().join("real_bin");
        let sub_dir = real_dir.join("sub");
        fs::create_dir_all(&sub_dir).expect("mkdir");

        let real_file = real_dir.join(worker_binary_filename());
        let nested_file = sub_dir.join(worker_binary_filename());
        fs::write(&real_file, b"#!/bin/sh\nexit 0\n").expect("write stub");
        fs::write(&nested_file, b"#!/bin/sh\nexit 0\n").expect("write nested stub");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&real_file, fs::Permissions::from_mode(0o755)).expect("chmod");
            fs::set_permissions(&nested_file, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        assert_eq!(
            validate_worker_binary_path(&real_file).expect("valid worker binary"),
            real_file
        );

        #[cfg(unix)]
        {
            use std::ffi::OsString;
            use std::os::unix::ffi::OsStringExt as _;
            use std::os::unix::fs::PermissionsExt as _;

            // Leaf symlink rejected
            let link = tmp.path().join("veil-lok-worker-link");
            std::os::unix::fs::symlink(&real_file, &link).expect("symlink");
            assert!(matches!(
                validate_worker_binary_path(&link),
                Err(DesktopError::SecurityPolicyViolation(_))
            ));

            // Parent directory symlink rejected
            let sym_parent = tmp.path().join("sym_parent_dir");
            std::os::unix::fs::symlink(&real_dir, &sym_parent).expect("parent symlink");
            assert!(matches!(
                validate_worker_binary_path(&sym_parent.join(worker_binary_filename())),
                Err(DesktopError::SecurityPolicyViolation(_))
            ));

            // Grandparent directory symlink rejected
            assert!(matches!(
                validate_worker_binary_path(&sym_parent.join("sub").join(worker_binary_filename())),
                Err(DesktopError::SecurityPolicyViolation(_))
            ));

            // C1 Unicode control character (\u{0085}) in executable filename rejected
            let c1_file = real_dir.join("worker_\u{0085}_c1");
            fs::write(&c1_file, b"#!/bin/sh\nexit 0\n").expect("write c1");
            fs::set_permissions(&c1_file, fs::Permissions::from_mode(0o755)).expect("chmod c1");
            assert!(matches!(
                validate_worker_binary_path(&c1_file),
                Err(DesktopError::InvalidInput(_))
            ));

            // Non-UTF-8 executable filename rejected.
            // macOS APFS rejects non-UTF-8 filenames at the kernel level (EILSEQ / errno 92),
            // so materialize the on-disk executable only on Linux while asserting fail-closed
            // UTF-8 rejection in `validate_worker_binary_path` across all Unix targets.
            let mut non_utf8_bytes = real_dir.as_os_str().as_encoded_bytes().to_vec();
            non_utf8_bytes.extend_from_slice(b"/worker_\xff_bad");
            let non_utf8_path = PathBuf::from(OsString::from_vec(non_utf8_bytes));
            #[cfg(target_os = "linux")]
            {
                fs::write(&non_utf8_path, b"#!/bin/sh\nexit 0\n").expect("write non-utf8");
                fs::set_permissions(&non_utf8_path, fs::Permissions::from_mode(0o755))
                    .expect("chmod non-utf8");
            }
            assert!(matches!(
                validate_worker_binary_path(&non_utf8_path),
                Err(DesktopError::InvalidInput(msg)) if msg.contains("UTF-8")
            ));
        }
    }

    #[test]
    fn worker_binary_discovery_prefers_override_then_env_then_resources_then_deps_sibling() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let res_dir = tmp.path().join("resources");
        let profile_dir = tmp.path().join("target/debug");
        let deps_dir = profile_dir.join("deps");
        fs::create_dir_all(&res_dir).expect("mkdir resources");
        fs::create_dir_all(&deps_dir).expect("mkdir deps");

        let deps_sibling = profile_dir.join(worker_binary_filename());
        fs::write(&deps_sibling, b"bin").expect("write sibling");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&deps_sibling, fs::Permissions::from_mode(0o755)).expect("chmod");
        }

        let fake_test_exe = deps_dir.join("lok_bridge_integration-12345");
        let found =
            discover_worker_binary_with_inputs(None, None, Some(&res_dir), Some(&fake_test_exe))
                .expect("discover sibling from deps/");
        assert_eq!(found, deps_sibling);

        // Explicit env override must fail closed if invalid (never silently fall back).
        let bad_env = tmp.path().join("nonexistent-worker");
        assert!(
            discover_worker_binary_with_inputs(
                None,
                Some(&bad_env),
                Some(&res_dir),
                Some(&fake_test_exe),
            )
            .is_err()
        );
    }

    #[test]
    fn binary_tile_payload_encodes_le_dimensions_and_rgba_bytes() {
        let tile = TileRgba {
            width: 2,
            height: 2,
            rgba_bytes: Zeroizing::new(vec![
                1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255, 10, 11, 12, 255,
            ]),
        };
        let encoded = encode_tile_binary_payload(&tile, MAX_TILE_DIMENSION_PX).expect("encode");
        assert_eq!(encoded.len(), LOK_TILE_BINARY_HEADER_BYTES + 16);
        assert_eq!(
            u32::from_le_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]),
            2
        );
        assert_eq!(
            u32::from_le_bytes([encoded[4], encoded[5], encoded[6], encoded[7]]),
            2
        );
        assert_eq!(&encoded[8..12], &[1, 2, 3, 255]);
    }

    #[test]
    fn spawned_supervisor_drop_terminates_and_wipes_host_scratch_dir() {
        let scratch_parent = tempfile::tempdir().expect("tempdir");
        let host_scratch_dir = scratch_parent.path().join("vh-drop-test");
        fs::create_dir_all(&host_scratch_dir).expect("mkdir scratch");
        let canary_file = host_scratch_dir.join("plaintext.docx");
        fs::write(&canary_file, b"CONFIDENTIAL_PLAINTEXT_CANARY").expect("write canary");

        let active_total = Arc::new(AtomicU64::new(HOST_SCRATCH_RESERVATION_BYTES));
        let host_scratch_lease = HostScratchLease {
            path: host_scratch_dir.clone(),
            reserved_bytes: HOST_SCRATCH_RESERVATION_BYTES,
            active_total: Arc::clone(&active_total),
            released: false,
        };

        let cmd_queue = SupervisorCommandQueue::new(
            MAX_SUPERVISOR_PENDING_COMMANDS,
            MAX_SUPERVISOR_PENDING_BYTES,
        );
        let worker_queue = cmd_queue.clone();
        let supervisor_exited = Arc::new((Mutex::new(false), Condvar::new()));
        let exited_clone = Arc::clone(&supervisor_exited);
        let saw_force_terminate = Arc::new(AtomicBool::new(false));
        let saw_force_clone = Arc::clone(&saw_force_terminate);

        let join_handle = std::thread::spawn(move || {
            if worker_queue.recv_next().is_none() {
                saw_force_clone.store(true, Ordering::SeqCst);
            }
            let (lock, cvar) = &*exited_clone;
            *lock_unpoisoned(lock) = true;
            cvar.notify_all();
        });

        let purge_fired = Arc::new(AtomicBool::new(false));
        let purge_fired_clone = Arc::clone(&purge_fired);
        let worker_purge_registry = PurgeRegistry::new();
        worker_purge_registry.register_hook(move |_reason| {
            purge_fired_clone.store(true, Ordering::SeqCst);
        });

        let spawned = SpawnedSupervisor::new(SpawnedSupervisorInner {
            metadata: DocumentMetadata {
                doc_type: veil_lok_worker::LokDocumentType::Text,
                parts: vec![],
                active_part: 0,
                width_twips: 1000,
                height_twips: 1000,
            },
            initial_events: Vec::new(),
            actual_sandbox_tier: SandboxConfinementTier::OsPipeOnly,
            worker_pid: None,
            worker_purge_registry,
            host_scratch_lease: Some(host_scratch_lease),
            supervisor_exited: Arc::clone(&supervisor_exited),
            cmd_queue,
            join_handle,
        });

        // Simulate Tokio dropping an uncommitted `SpawnedSupervisor` when `open_document` is aborted.
        drop(spawned);

        assert!(
            saw_force_terminate.load(Ordering::SeqCst),
            "SpawnedSupervisor::drop MUST trigger out-of-band force terminate on supervisor queue"
        );
        assert!(
            purge_fired.load(Ordering::SeqCst),
            "SpawnedSupervisor::drop MUST trigger worker_purge_registry.on_file_close()"
        );
        assert!(
            *lock_unpoisoned(&supervisor_exited.0),
            "SpawnedSupervisor::drop MUST join supervisor thread before returning"
        );
        assert!(
            !host_scratch_dir.exists(),
            "SpawnedSupervisor::drop MUST deterministically wipe and remove host_scratch_dir"
        );
        assert_eq!(
            active_total.load(Ordering::SeqCst),
            0,
            "HostScratchLease drop MUST release aggregate host scratch quota"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn execute_primary_with_adaptive_fallback_forbids_post_submission_fallback() {
        use veil_sandbox::{
            HardwareAttestationReport, HardwareIsolationPosture, SandboxCapabilities,
            SandboxEnforcementMode, SandboxHostPosture, SandboxPlatform,
        };

        let posture_stub = SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: true,
            active_tier: SandboxConfinementTier::LinuxNamespaces,
            active_executor_name: "linux-namespaces".to_owned(),
            capabilities: SandboxCapabilities::default(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::LinuxKernelHardened,
                verified: true,
                platform: "linux".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "test".to_owned(),
            },
            details: "test".to_owned(),
        };

        let adaptive = SandboxPostureManager::with_posture_and_executor(
            crate::sandbox_posture::SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::PlatformAdaptive,
            },
            posture_stub.clone(),
            Some(Arc::new(OsPipeSandboxExecutor::new())),
        );
        let strict = SandboxPostureManager::with_posture_and_executor(
            crate::sandbox_posture::SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::StrictFailClosed,
            },
            posture_stub,
            Some(Arc::new(OsPipeSandboxExecutor::new())),
        );

        // 1. PlatformAdaptive + PreSubmissionStartup -> fallback runs cleanly.
        let fallback_ran = AtomicBool::new(false);
        let res_pre = execute_primary_with_adaptive_fallback(
            &adaptive,
            "linux_namespaces",
            || {
                Err(LokLaunchError::SandboxStartup(DesktopError::Runtime(
                    "unprivileged userns disabled".to_owned(),
                )))
            },
            || {
                fallback_ran.store(true, Ordering::SeqCst);
                Ok("fallback_ok")
            },
        );
        assert_eq!(
            res_pre.expect("adaptive pre-submission fallback"),
            "fallback_ok"
        );
        assert!(fallback_ran.load(Ordering::SeqCst));

        // 2. PlatformAdaptive + PostSubmissionDocumentProcessing -> MUST NEVER run fallback!
        let post_fallback_ran = AtomicBool::new(false);
        let res_post: Result<&str, DesktopError> = execute_primary_with_adaptive_fallback(
            &adaptive,
            "linux_namespaces",
            || {
                Err(LokLaunchError::PostSubmission(DesktopError::InvalidInput(
                    "malformed OOXML archive".to_owned(),
                )))
            },
            || {
                post_fallback_ran.store(true, Ordering::SeqCst);
                Ok("must_never_run")
            },
        );
        assert!(matches!(res_post, Err(DesktopError::InvalidInput(_))));
        assert!(
            !post_fallback_ran.load(Ordering::SeqCst),
            "post-submission failure MUST NEVER retry under weaker OsPipeSandboxExecutor"
        );

        // 3. StrictFailClosed + PreSubmissionStartup -> MUST NEVER run fallback!
        let strict_fallback_ran = AtomicBool::new(false);
        let res_strict: Result<&str, DesktopError> = execute_primary_with_adaptive_fallback(
            &strict,
            "linux_namespaces",
            || {
                Err(LokLaunchError::SandboxStartup(DesktopError::Runtime(
                    "userns denied".to_owned(),
                )))
            },
            || {
                strict_fallback_ran.store(true, Ordering::SeqCst);
                Ok("must_never_run")
            },
        );
        assert!(matches!(
            res_strict,
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(!strict_fallback_ran.load(Ordering::SeqCst));

        // 4. StrictFailClosed + PostSubmissionDocumentProcessing -> MUST NEVER run fallback!
        let strict_post_fallback_ran = AtomicBool::new(false);
        let res_strict_post: Result<&str, DesktopError> = execute_primary_with_adaptive_fallback(
            &strict,
            "linux_namespaces",
            || {
                Err(LokLaunchError::PostSubmission(DesktopError::Runtime(
                    "worker crashed after document submission".to_owned(),
                )))
            },
            || {
                strict_post_fallback_ran.store(true, Ordering::SeqCst);
                Ok("must_never_run")
            },
        );
        assert!(matches!(res_strict_post, Err(DesktopError::Runtime(_))));
        assert!(!strict_post_fallback_ran.load(Ordering::SeqCst));
    }

    #[test]
    fn supervisor_command_queue_enforces_count_and_byte_caps_with_oob_force_terminate() {
        // 1. Count cap rejects command #(max_commands + 1) while out-of-band force_terminate succeeds immediately.
        let q = SupervisorCommandQueue::new(3, 1024 * 1024);
        let mut rxs = Vec::new();
        for _ in 0..3 {
            let (tx, rx) = oneshot::channel();
            q.try_enqueue(SupervisorCmd::ResetSelection { reply: tx })
                .expect("within count cap");
            rxs.push(rx);
        }
        let (overflow_tx, _overflow_rx) = oneshot::channel();
        let err = q
            .try_enqueue(SupervisorCmd::ResetSelection { reply: overflow_tx })
            .expect_err("must reject once full");
        assert!(matches!(err, DesktopError::InvalidInput(_)));

        // Out-of-band force terminate succeeds even when queue is 100% full, drops pending cmds,
        // and immediately returns None to supervisor thread.
        q.request_force_terminate();
        assert!(q.recv_next().is_none());
        let (post_tx, _) = oneshot::channel();
        assert!(matches!(
            q.try_enqueue(SupervisorCmd::ResetSelection { reply: post_tx }),
            Err(DesktopError::Runtime(_))
        ));
        for mut rx in rxs {
            assert!(
                rx.try_recv().is_err(),
                "dropped queued commands must close caller oneshot immediately"
            );
        }

        // 2. Byte cap rejects oversized aggregate queued payloads even below command count cap.
        let q_bytes = SupervisorCommandQueue::new(64, 2048);
        let (tx1, _rx1) = oneshot::channel();
        q_bytes
            .try_enqueue(SupervisorCmd::SetCellFormula {
                cell_address: Some("A1".to_owned()),
                formula: Zeroizing::new("X".repeat(1200)),
                reply: tx1,
            })
            .expect("first command within byte budget");
        let (tx2, _rx2) = oneshot::channel();
        let err_bytes = q_bytes
            .try_enqueue(SupervisorCmd::SetCellFormula {
                cell_address: Some("A2".to_owned()),
                formula: Zeroizing::new("Y".repeat(1200)),
                reply: tx2,
            })
            .expect_err("second command must exceed byte budget");
        assert!(matches!(err_bytes, DesktopError::InvalidInput(_)));
    }

    #[test]
    fn host_scratch_lease_enforces_aggregate_quota_and_releases_on_cleanup() {
        let active_total = Arc::new(AtomicU64::new(0));
        let max_slots =
            usize::try_from(MAX_HOST_LOK_SCRATCH_TOTAL_BYTES / HOST_SCRATCH_RESERVATION_BYTES)
                .expect("slot count");
        let mut leases = Vec::new();
        for _ in 0..max_slots {
            leases
                .push(HostScratchLease::acquire(Arc::clone(&active_total)).expect("acquire lease"));
        }
        assert_eq!(
            active_total.load(Ordering::SeqCst),
            MAX_HOST_LOK_SCRATCH_TOTAL_BYTES
        );
        let err = HostScratchLease::acquire(Arc::clone(&active_total))
            .err()
            .expect("quota must reject overflow lease");
        assert!(matches!(err, DesktopError::InvalidInput(_)));

        // Releasing one lease frees quota for another acquisition.
        let released = leases.pop().expect("pop lease");
        assert!(released.cleanup_now());
        let reacquired =
            HostScratchLease::acquire(Arc::clone(&active_total)).expect("reacquire after release");
        leases.push(reacquired);
        drop(leases);
        assert_eq!(active_total.load(Ordering::SeqCst), 0);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_lok_policy_only_relaxes_dynamic_code_for_real_lok() {
        let base = lok_default_sandbox_policy();
        assert!(base.mitigations.disable_dynamic_code);

        let mock_pol = build_windows_lok_policy(&base, true);
        assert!(mock_pol.mitigations.disable_dynamic_code);
        assert!(mock_pol.mitigations.disallow_child_process_creation);
        assert!(mock_pol.mitigations.enforce_strict_handle_checks);
        assert!(!mock_pol.allow_network);
        assert!(!mock_pol.allow_clipboard);

        let real_pol = build_windows_lok_policy(&base, false);
        assert!(!real_pol.mitigations.disable_dynamic_code);
        assert!(real_pol.mitigations.disallow_child_process_creation);
        assert!(real_pol.mitigations.enforce_strict_handle_checks);
        assert!(!real_pol.allow_network);
        assert!(!real_pol.allow_clipboard);
        assert!(real_pol.validate_hardened().is_ok());
    }

    #[test]
    fn lok_bridge_multi_session_empty_accessors_and_serde_defaults() {
        let posture = Arc::new(SandboxPostureManager::new(
            crate::sandbox_posture::SandboxSecurityConfig::default(),
        ));
        let mgr = LokBridgeManager::new_with_sandbox_posture(posture);
        let random_doc = Uuid::new_v4();

        assert_eq!(mgr.session_count(), 0);
        assert_eq!(mgr.pending_open_count(), 0);
        assert_eq!(mgr.active_document_session_ids(), Vec::<Uuid>::new());
        assert!(mgr.active_document_session_id().is_none());
        assert!(mgr.active_worker_pid().is_none());
        assert!(mgr.active_worker_sandbox_tier().is_none());
        assert!(!mgr.is_document_active(random_doc));
        assert!(mgr.worker_pid_for_document(random_doc).is_none());
        assert!(mgr.worker_sandbox_tier_for_document(random_doc).is_none());

        let default_req: LokOpenDocumentRequest = serde_json::from_str("{}")
            .expect("empty LokOpenDocumentRequest should deserialize with defaults");
        assert!(
            default_req.close_previous_sessions,
            "close_previous_sessions must default to true for backwards compatibility"
        );

        let multi_tab_req: LokOpenDocumentRequest =
            serde_json::from_str(r#"{"close_previous_sessions":false}"#)
                .expect("explicit close_previous_sessions=false should deserialize");
        assert!(
            !multi_tab_req.close_previous_sessions,
            "multi-tab requests must preserve close_previous_sessions=false"
        );
    }

    #[test]
    fn concurrent_lok_session_cap_enforces_bound_while_allowing_reopen() {
        let mut sessions: BTreeMap<Uuid, u8> = BTreeMap::new();
        let mut existing_ids = Vec::new();
        for _ in 0..MAX_CONCURRENT_LOK_SESSIONS {
            let id = Uuid::new_v4();
            assert!(ensure_concurrent_lok_session_capacity(&sessions, id).is_ok());
            sessions.insert(id, 1);
            existing_ids.push(id);
        }

        // Re-opening an already-open document does not consume a new slot.
        assert!(
            ensure_concurrent_lok_session_capacity(&sessions, existing_ids[0]).is_ok(),
            "re-opening an existing doc_id must remain allowed at cap"
        );

        // Opening a (MAX_CONCURRENT_LOK_SESSIONS + 1)-th distinct document fails closed cleanly.
        let overflow_id = Uuid::new_v4();
        let err = ensure_concurrent_lok_session_capacity(&sessions, overflow_id).unwrap_err();
        assert!(matches!(err, DesktopError::InvalidInput(_)));
        let msg = err.to_string();
        assert!(msg.contains(&MAX_CONCURRENT_LOK_SESSIONS.to_string()));
        assert!(!msg.contains("LOK"));
        assert!(!msg.contains("Rust"));
    }

    #[test]
    fn windows_private_scratch_parent_prefers_localappdata_then_userprofile_and_rejects_unc_or_missing()
     {
        // 1. Prefers LOCALAPPDATA when present.
        let from_local = resolve_windows_private_scratch_base_from_env(
            Some(OsStr::new(r"C:\Users\Alice\AppData\Local")),
            Some(OsStr::new(r"C:\Users\Ignored")),
        )
        .expect("LOCALAPPDATA should resolve");
        assert_eq!(from_local, PathBuf::from(r"C:\Users\Alice\AppData\Local"));

        // 2. Falls back to USERPROFILE\AppData\Local when LOCALAPPDATA is unset or empty.
        let from_profile = resolve_windows_private_scratch_base_from_env(
            Some(OsStr::new("")),
            Some(OsStr::new(r"D:\Users\Bob")),
        )
        .expect("USERPROFILE should resolve");
        assert_eq!(
            from_profile,
            PathBuf::from(r"D:\Users\Bob").join("AppData").join("Local")
        );

        // 3. Rejects missing/empty env vars fail-closed (never temp_dir()).
        assert!(matches!(
            resolve_windows_private_scratch_base_from_env(None, None),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
        assert!(matches!(
            resolve_windows_private_scratch_base_from_env(
                Some(OsStr::new("")),
                Some(OsStr::new(""))
            ),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 4. Rejects UNC, device paths, relative paths, traversal, and control characters.
        for bad in [
            r"\\server\share\Local",
            r"//server/share/Local",
            r"\\?\UNC\server\share",
            r"\\.\C:\Temp",
            r"relative\path",
            r"\Users\NoDrive",
            r"C:\Users\Alice\..\Public",
            "C:\\Users\\Alice\nInject",
        ] {
            assert!(
                matches!(
                    resolve_windows_private_scratch_base_from_env(Some(OsStr::new(bad)), None),
                    Err(DesktopError::SecurityPolicyViolation(_))
                ),
                "path `{bad}` must be rejected fail-closed"
            );
        }
    }

    #[test]
    fn desktop_warnings_redact_ooxml_part_names_and_emit_opaque_reason_codes() {
        use std::fmt::Write as _;
        use tracing::field::{Field, Visit};
        use tracing_subscriber::Layer;
        use tracing_subscriber::layer::{Context, SubscriberExt as _};
        use veil_sandbox::{
            HardwareAttestationReport, HardwareIsolationPosture, SandboxCapabilities,
            SandboxEnforcementMode, SandboxHostPosture, SandboxPlatform,
        };

        struct CaptureVisitor(String);
        impl Visit for CaptureVisitor {
            fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
                let _ = write!(&mut self.0, "{}={value:?} ", field.name());
            }
            fn record_str(&mut self, field: &Field, value: &str) {
                let _ = write!(&mut self.0, "{}={value} ", field.name());
            }
        }

        #[derive(Clone, Default)]
        struct CaptureLayer(Arc<Mutex<Vec<String>>>);

        impl<S: tracing::Subscriber> Layer<S> for CaptureLayer {
            fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
                let mut visitor = CaptureVisitor(String::new());
                event.record(&mut visitor);
                lock_unpoisoned(&self.0).push(visitor.0);
            }
        }

        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let subscriber = tracing_subscriber::registry().with(CaptureLayer(Arc::clone(&captured)));

        let posture_stub = SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: true,
            active_tier: SandboxConfinementTier::LinuxNamespaces,
            active_executor_name: "linux-namespaces".to_owned(),
            capabilities: SandboxCapabilities::default(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::LinuxKernelHardened,
                verified: true,
                platform: "linux".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "test".to_owned(),
            },
            details: "test".to_owned(),
        };
        let adaptive = SandboxPostureManager::with_posture_and_executor(
            crate::sandbox_posture::SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::PlatformAdaptive,
            },
            posture_stub,
            Some(Arc::new(OsPipeSandboxExecutor::new())),
        );

        let pre_canary = "word/customXml/SECRET_PRE_CANARY_9187.xml";
        let native_canary = "LibreOffice native C++ raw diagnostic SECRET_CPP_9187";
        let post_canary = "word/SECRET_POST_CANARY_9187.xml";

        tracing::subscriber::with_default(subscriber, || {
            let _ = execute_primary_with_adaptive_fallback(
                &adaptive,
                "linux_namespaces",
                || {
                    Err(LokLaunchError::SandboxStartup(DesktopError::Sandbox(
                        veil_sandbox::SandboxError::SpawnFailed(format!(
                            "spawn error mentioning {pre_canary} and {native_canary}"
                        )),
                    )))
                },
                || Ok(()),
            );
            let _ = execute_primary_with_adaptive_fallback::<(), _, _>(
                &adaptive,
                "linux_namespaces",
                || {
                    Err(LokLaunchError::PostSubmission(DesktopError::InvalidInput(
                        format!("OOXML validation failed on {post_canary}"),
                    )))
                },
                || Ok(()),
            );
        });

        let joined = lock_unpoisoned(&captured).join("\n");
        assert!(
            joined.contains("reason_code=sandbox_error"),
            "expected opaque pre-submission reason_code in logs: {joined}"
        );
        assert!(
            joined.contains("reason_code=invalid_input"),
            "expected opaque post-submission reason_code in logs: {joined}"
        );
        for secret in [
            "SECRET_PRE_CANARY_9187",
            "SECRET_CPP_9187",
            "SECRET_POST_CANARY_9187",
            "customXml",
        ] {
            assert!(
                !joined.contains(secret),
                "desktop warning log leaked sensitive canary `{secret}`: {joined}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn attempt_spawn_and_open_classifies_post_submission_failure_and_never_retries_weaker_fallback()
    {
        use std::sync::atomic::AtomicUsize;
        use veil_crypto::SharedSecretHandle;
        use veil_lok_worker::{
            ResponseEnvelope, WorkerErrorCode, WorkerMessage, WorkerRequest, WorkerResponse,
            decode_request_frame, encode_worker_message_frame,
        };
        use veil_sandbox::{
            HardwareAttestationReport, HardwareIsolationPosture, SandboxCapabilities,
            SandboxEnforcementMode, SandboxError, SandboxExitStatus, SandboxHostPosture,
            SandboxPlatform, SharedMemoryRegion,
        };

        #[derive(Debug)]
        struct FakeProcess {
            channel: MemoryPipeChannel,
            worker_join: Option<JoinHandle<()>>,
        }
        impl SandboxProcess for FakeProcess {
            fn pid(&self) -> Option<u32> {
                None
            }
            fn channel(&mut self) -> &mut MemoryPipeChannel {
                &mut self.channel
            }
            fn shared_memory(&self) -> Option<&SharedSecretHandle<SharedMemoryRegion>> {
                None
            }
            fn is_alive(&mut self) -> Result<bool, SandboxError> {
                Ok(self.worker_join.is_some())
            }
            fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
                self.channel.close();
                if let Some(j) = self.worker_join.take() {
                    let _ = j.join();
                }
                Ok(SandboxExitStatus {
                    code: Some(1),
                    terminated_by_signal: None,
                    forced_termination: true,
                    reaped: true,
                })
            }
        }

        #[derive(Debug)]
        struct FakePostSubmissionFailExecutor;
        impl SandboxExecutor for FakePostSubmissionFailExecutor {
            fn name(&self) -> &'static str {
                "fake-post-submission-fail"
            }
            fn platform(&self) -> SandboxPlatform {
                SandboxPlatform::Linux
            }
            fn capabilities(&self) -> SandboxCapabilities {
                SandboxCapabilities::default()
            }
            fn spawn(
                &self,
                _spec: SandboxSpawnSpec,
                _policy: &SandboxPolicy,
                _purge_registry: &PurgeRegistry,
            ) -> Result<Box<dyn SandboxProcess>, SandboxError> {
                let pair = MemoryPipePair::new_os_pair(MemoryPipeConfig {
                    max_frame_bytes: LOK_IPC_MAX_FRAME_BYTES,
                    io_timeout: Duration::from_secs(5),
                    ..MemoryPipeConfig::default()
                })?;
                let MemoryPipePair { parent, mut child } = pair;
                let worker_join = std::thread::spawn(move || {
                    // 1. Answer pre-submission PollEvents readiness check with Ack.
                    let Ok(frame1) = child.recv_frame() else {
                        return;
                    };
                    let Ok(req1) = decode_request_frame(&frame1) else {
                        return;
                    };
                    if !matches!(req1.request, WorkerRequest::PollEvents) {
                        return;
                    }
                    let ack = WorkerMessage::Response(ResponseEnvelope {
                        request_id: req1.request_id,
                        response: WorkerResponse::Ack,
                    });
                    if let Ok(enc) = encode_worker_message_frame(&ack, LOK_IPC_MAX_FRAME_BYTES) {
                        let _ = child.send_frame(&enc);
                    }
                    // 2. Receive OpenDocument (document bytes submitted!) and fail with InvalidArgument.
                    let Ok(frame2) = child.recv_frame() else {
                        return;
                    };
                    if let Ok(req2) = decode_request_frame(&frame2)
                        && matches!(req2.request, WorkerRequest::OpenDocument { .. })
                    {
                        let err_msg = WorkerMessage::Response(ResponseEnvelope {
                            request_id: req2.request_id,
                            response: WorkerResponse::Error {
                                code: WorkerErrorCode::InvalidArgument,
                                message: "worker rejected invalid document or request argument"
                                    .to_owned(),
                            },
                        });
                        if let Ok(enc) =
                            encode_worker_message_frame(&err_msg, LOK_IPC_MAX_FRAME_BYTES)
                        {
                            let _ = child.send_frame(&enc);
                        }
                    }
                    child.close();
                });
                Ok(Box::new(FakeProcess {
                    channel: parent,
                    worker_join: Some(worker_join),
                }))
            }
        }

        let posture_stub = SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: true,
            active_tier: SandboxConfinementTier::LinuxNamespaces,
            active_executor_name: "linux-namespaces".to_owned(),
            capabilities: SandboxCapabilities::default(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::LinuxKernelHardened,
                verified: true,
                platform: "linux".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "test".to_owned(),
            },
            details: "test".to_owned(),
        };
        let adaptive = Arc::new(SandboxPostureManager::with_posture_and_executor(
            crate::sandbox_posture::SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::PlatformAdaptive,
            },
            posture_stub,
            Some(Arc::new(OsPipeSandboxExecutor::new())),
        ));
        let plan = SupervisorSpawnPlan {
            launch_mode: LokWorkerLaunchMode::MockSandboxedBinary,
            worker_bin: Some(PathBuf::from("/fake/veil-lok-worker")),
            program_dir: None,
            io_timeout: Duration::from_secs(5),
            sandbox_posture: Arc::clone(&adaptive),
            format: LokDocumentFormat::Docx,
            document_bytes: Zeroizing::new(b"UNTRUSTED_DOCX_BYTES".to_vec()),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            active_attempt_registry: Arc::new(Mutex::new(None)),
            active_host_scratch_bytes: Arc::new(AtomicU64::new(0)),
        };

        let fallback_invocations = AtomicUsize::new(0);
        let base_policy = lok_default_sandbox_policy();
        let res = execute_primary_with_adaptive_fallback(
            adaptive.as_ref(),
            "linux_namespaces",
            || {
                attempt_spawn_and_open_with_executor(
                    &plan,
                    Path::new("/fake/veil-lok-worker"),
                    true,
                    &FakePostSubmissionFailExecutor,
                    SandboxConfinementTier::LinuxNamespaces,
                    &base_policy,
                    None,
                    None,
                )
            },
            || {
                fallback_invocations.fetch_add(1, Ordering::SeqCst);
                Err(DesktopError::Runtime("fallback must not run".to_owned()))
            },
        );
        assert!(
            matches!(res, Err(DesktopError::InvalidInput(_))),
            "expected post-submission InvalidInput error, got {}",
            res.err()
                .map_or_else(|| "Ok".to_owned(), |e| format!("{e:?}"))
        );
        assert_eq!(
            fallback_invocations.load(Ordering::SeqCst),
            0,
            "post-submission error from sandboxed worker MUST NEVER invoke weaker fallback"
        );

        // Also verify Cancelled never invokes weaker fallback and preserves SessionLocked.
        plan.cancel_flag.store(true, Ordering::SeqCst);
        let cancel_res = execute_primary_with_adaptive_fallback(
            adaptive.as_ref(),
            "linux_namespaces",
            || {
                attempt_spawn_and_open_with_executor(
                    &plan,
                    Path::new("/fake/veil-lok-worker"),
                    true,
                    &FakePostSubmissionFailExecutor,
                    SandboxConfinementTier::LinuxNamespaces,
                    &base_policy,
                    None,
                    None,
                )
            },
            || {
                fallback_invocations.fetch_add(1, Ordering::SeqCst);
                Err(DesktopError::Runtime("fallback must not run".to_owned()))
            },
        );
        assert!(matches!(cancel_res, Err(DesktopError::SessionLocked(_))));
        assert_eq!(fallback_invocations.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn scratch_cleanup_worker_wipes_ephemeral_dir_and_handles_offload() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = tmp.path().join("vh-offload-test");
        fs::create_dir_all(&target).expect("mkdir target");
        fs::write(target.join("payload.bin"), vec![0xAB; 4096]).expect("write payload");
        assert!(ScratchCleanupWorker::wipe_or_offload(&target));
        let deadline = Instant::now() + Duration::from_secs(3);
        while target.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !target.exists(),
            "scratch directory must be wiped and removed by ScratchCleanupWorker"
        );
    }

    #[test]
    fn windows_dos_path_normalizer_strips_verbatim_prefix_and_rejects_unc_or_device() {
        assert_eq!(
            normalize_windows_dos_path_for_compare(r"\\?\C:\Users\Alice\AppData\Local\Veil\"),
            Some(r"C:\Users\Alice\AppData\Local\Veil".to_owned())
        );
        assert_eq!(
            normalize_windows_dos_path_for_compare("C:/Users/Alice/AppData/Local/Veil"),
            Some(r"C:\Users\Alice\AppData\Local\Veil".to_owned())
        );
        assert_eq!(
            normalize_windows_dos_path_for_compare(r"\\?\UNC\fileserver\share\Veil"),
            None
        );
        assert_eq!(
            normalize_windows_dos_path_for_compare(r"\\.\PhysicalDrive0"),
            None
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn attempt_spawn_and_open_force_terminates_wedged_or_cancelled_worker_without_rpc_stall() {
        use veil_crypto::SharedSecretHandle;
        use veil_lok_worker::{
            ResponseEnvelope, WorkerMessage, WorkerRequest, WorkerResponse, decode_request_frame,
            encode_worker_message_frame,
        };
        use veil_sandbox::{
            HardwareAttestationReport, HardwareIsolationPosture, SandboxCapabilities,
            SandboxEnforcementMode, SandboxError, SandboxExitStatus, SandboxHostPosture,
            SandboxPlatform, SharedMemoryRegion,
        };

        #[derive(Debug)]
        struct WedgedFakeProcess {
            channel: MemoryPipeChannel,
            terminated: Arc<AtomicBool>,
            stop_signal: Arc<AtomicBool>,
            worker_join: Option<JoinHandle<()>>,
        }
        impl SandboxProcess for WedgedFakeProcess {
            fn pid(&self) -> Option<u32> {
                None
            }
            fn channel(&mut self) -> &mut MemoryPipeChannel {
                &mut self.channel
            }
            fn shared_memory(&self) -> Option<&SharedSecretHandle<SharedMemoryRegion>> {
                None
            }
            fn is_alive(&mut self) -> Result<bool, SandboxError> {
                Ok(!self.terminated.load(Ordering::SeqCst))
            }
            fn terminate_and_reap(&mut self) -> Result<SandboxExitStatus, SandboxError> {
                self.terminated.store(true, Ordering::SeqCst);
                self.stop_signal.store(true, Ordering::SeqCst);
                self.channel.close();
                if let Some(j) = self.worker_join.take() {
                    let _ = j.join();
                }
                Ok(SandboxExitStatus {
                    code: Some(137),
                    terminated_by_signal: Some(9),
                    forced_termination: true,
                    reaped: true,
                })
            }
        }

        #[derive(Debug)]
        struct WedgedExecutor {
            io_timeout: Duration,
            ack_poll_events: bool,
            cancel_during_spawn: Option<Arc<AtomicBool>>,
            terminated_flag: Arc<AtomicBool>,
        }
        impl SandboxExecutor for WedgedExecutor {
            fn name(&self) -> &'static str {
                "fake-wedged-executor"
            }
            fn platform(&self) -> SandboxPlatform {
                SandboxPlatform::Linux
            }
            fn capabilities(&self) -> SandboxCapabilities {
                SandboxCapabilities::default()
            }
            fn spawn(
                &self,
                _spec: SandboxSpawnSpec,
                _policy: &SandboxPolicy,
                _purge_registry: &PurgeRegistry,
            ) -> Result<Box<dyn SandboxProcess>, SandboxError> {
                let pair = MemoryPipePair::new_os_pair(MemoryPipeConfig {
                    max_frame_bytes: LOK_IPC_MAX_FRAME_BYTES,
                    io_timeout: self.io_timeout,
                    ..MemoryPipeConfig::default()
                })?;
                let MemoryPipePair { parent, mut child } = pair;
                let stop_signal = Arc::new(AtomicBool::new(false));
                let child_stop = Arc::clone(&stop_signal);
                let ack_poll = self.ack_poll_events;
                let worker_join = std::thread::spawn(move || {
                    if ack_poll
                        && let Ok(frame1) = child.recv_frame()
                        && let Ok(req1) = decode_request_frame(&frame1)
                        && matches!(req1.request, WorkerRequest::PollEvents)
                    {
                        let ack = WorkerMessage::Response(ResponseEnvelope {
                            request_id: req1.request_id,
                            response: WorkerResponse::Ack,
                        });
                        if let Ok(enc) = encode_worker_message_frame(&ack, LOK_IPC_MAX_FRAME_BYTES)
                        {
                            let _ = child.send_frame(&enc);
                        }
                    }
                    // Simulate a wedged worker that keeps the pipe open and never responds
                    // until forcibly killed (`stop_signal` set by `terminate_and_reap`).
                    while !child_stop.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    child.close();
                });
                if let Some(cancel) = &self.cancel_during_spawn {
                    cancel.store(true, Ordering::SeqCst);
                }
                Ok(Box::new(WedgedFakeProcess {
                    channel: parent,
                    terminated: Arc::clone(&self.terminated_flag),
                    stop_signal,
                    worker_join: Some(worker_join),
                }))
            }
        }

        let posture_stub = SandboxHostPosture {
            platform: SandboxPlatform::Linux,
            os_sandbox_available: true,
            active_tier: SandboxConfinementTier::LinuxNamespaces,
            active_executor_name: "linux-namespaces".to_owned(),
            capabilities: SandboxCapabilities::default(),
            hardware_attestation: HardwareAttestationReport {
                posture: HardwareIsolationPosture::LinuxKernelHardened,
                verified: true,
                platform: "linux".to_owned(),
                key_algorithm: "x25519".to_owned(),
                details: "test".to_owned(),
            },
            details: "test".to_owned(),
        };
        let adaptive = Arc::new(SandboxPostureManager::with_posture_and_executor(
            crate::sandbox_posture::SandboxSecurityConfig {
                enforcement: SandboxEnforcementMode::PlatformAdaptive,
            },
            posture_stub,
            Some(Arc::new(OsPipeSandboxExecutor::new())),
        ));
        let base_policy = lok_default_sandbox_policy();

        // Case 1: Lock/cancel occurs while `spawn` is in progress against a silent/wedged worker
        // with a 5s I/O timeout. Teardown MUST force-terminate immediately without waiting
        // 2 * 5s = 10s for blocking CloseDocument + Shutdown RPCs!
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let terminated_cancel = Arc::new(AtomicBool::new(false));
        let cancel_plan = SupervisorSpawnPlan {
            launch_mode: LokWorkerLaunchMode::MockSandboxedBinary,
            worker_bin: Some(PathBuf::from("/fake/veil-lok-worker")),
            program_dir: None,
            io_timeout: Duration::from_secs(5),
            sandbox_posture: Arc::clone(&adaptive),
            format: LokDocumentFormat::Docx,
            document_bytes: Zeroizing::new(b"CANCEL_RACE_BYTES".to_vec()),
            cancel_flag: Arc::clone(&cancel_flag),
            active_attempt_registry: Arc::new(Mutex::new(None)),
            active_host_scratch_bytes: Arc::new(AtomicU64::new(0)),
        };
        let cancel_exec = WedgedExecutor {
            io_timeout: Duration::from_secs(5),
            ack_poll_events: false,
            cancel_during_spawn: Some(cancel_flag),
            terminated_flag: Arc::clone(&terminated_cancel),
        };
        let cancel_started = Instant::now();
        let cancel_res = attempt_spawn_and_open_with_executor(
            &cancel_plan,
            Path::new("/fake/veil-lok-worker"),
            true,
            &cancel_exec,
            SandboxConfinementTier::LinuxNamespaces,
            &base_policy,
            None,
            None,
        );
        let cancel_elapsed = cancel_started.elapsed();
        assert!(matches!(
            cancel_res,
            Err(LokLaunchError::Cancelled(DesktopError::SessionLocked(_)))
        ));
        assert!(
            terminated_cancel.load(Ordering::SeqCst),
            "cancelled worker must be force-terminated and reaped"
        );
        assert!(
            cancel_elapsed < Duration::from_secs(1),
            "cancelled silent worker teardown stalled on blocking RPCs: {cancel_elapsed:?}"
        );

        // Case 2: Worker passes PollEvents readiness check, then wedges during `open_document`
        // (io_timeout = 350ms). Teardown MUST force-terminate immediately without stalling an
        // additional 2 * io_timeout (700ms+) on CloseDocument + Shutdown RPCs!
        let terminated_timeout = Arc::new(AtomicBool::new(false));
        let timeout_io = Duration::from_millis(350);
        let timeout_plan = SupervisorSpawnPlan {
            launch_mode: LokWorkerLaunchMode::MockSandboxedBinary,
            worker_bin: Some(PathBuf::from("/fake/veil-lok-worker")),
            program_dir: None,
            io_timeout: timeout_io,
            sandbox_posture: adaptive,
            format: LokDocumentFormat::Docx,
            document_bytes: Zeroizing::new(b"WEDGED_DOC_BYTES".to_vec()),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            active_attempt_registry: Arc::new(Mutex::new(None)),
            active_host_scratch_bytes: Arc::new(AtomicU64::new(0)),
        };
        let timeout_exec = WedgedExecutor {
            io_timeout: timeout_io,
            ack_poll_events: true,
            cancel_during_spawn: None,
            terminated_flag: Arc::clone(&terminated_timeout),
        };
        let timeout_started = Instant::now();
        let timeout_res = attempt_spawn_and_open_with_executor(
            &timeout_plan,
            Path::new("/fake/veil-lok-worker"),
            true,
            &timeout_exec,
            SandboxConfinementTier::LinuxNamespaces,
            &base_policy,
            None,
            None,
        );
        let timeout_elapsed = timeout_started.elapsed();
        assert!(matches!(
            timeout_res,
            Err(LokLaunchError::PostSubmission(_))
        ));
        assert!(
            terminated_timeout.load(Ordering::SeqCst),
            "timed-out wedged worker must be force-terminated and reaped"
        );
        assert!(
            timeout_elapsed < Duration::from_millis(950),
            "wedged open_document teardown stalled beyond single io_timeout: {timeout_elapsed:?}"
        );
    }

    #[test]
    fn windows_83_short_path_equivalence_accepts_short_aliases_and_rejects_redirections() {
        assert!(windows_dos_paths_equivalent_allowing_83_short(
            r"C:\Users\RUNNER~1\AppData\Local\Veil\lok-scratch",
            r"\\?\C:\Users\runneradmin\AppData\Local\Veil\lok-scratch",
        ));
        assert!(windows_dos_paths_equivalent_allowing_83_short(
            r"c:\PROGRA~1\Veil\lok-scratch",
            r"C:\Program Files\Veil\lok-scratch",
        ));
        assert!(!windows_dos_paths_equivalent_allowing_83_short(
            r"C:\Users\RUNNER~1\AppData\Local",
            r"D:\Users\runneradmin\AppData\Local",
        ));
        assert!(!windows_dos_paths_equivalent_allowing_83_short(
            r"C:\Users\alice\link",
            r"C:\Users\alice\target",
        ));
        assert!(!windows_dos_paths_equivalent_allowing_83_short(
            r"C:\Users\RUNNER~1\AppData\Local",
            r"\\?\UNC\server\share\Local",
        ));
    }

    #[test]
    fn validate_recovered_lok_bytes_enforces_bounds_and_ooxml_archive_under_real_mode() {
        // Empty drafts MUST fail closed in EVERY mode (preventing empty worker spawn/reload).
        for mode in [
            LokWorkerLaunchMode::RealSandboxedBinary,
            LokWorkerLaunchMode::MockSandboxedBinary,
            LokWorkerLaunchMode::InProcessMockPipe,
        ] {
            assert!(
                validate_recovered_lok_bytes(mode, LokDocumentFormat::Docx, b"").is_err(),
                "empty recovered LOK draft must fail closed in {mode:?}"
            );
            // Corrupted / non-ZIP bytes MUST fail closed in EVERY mode BEFORE touching any worker.
            assert!(
                validate_recovered_lok_bytes(
                    mode,
                    LokDocumentFormat::Docx,
                    b"NOT_A_VALID_OOXML_ZIP_ARCHIVE",
                )
                .is_err(),
                "corrupt non-ZIP payload must fail closed in {mode:?}"
            );
            // Corrupt bytes with trailing mock marker MUST STILL fail closed in EVERY mode.
            assert!(
                validate_recovered_lok_bytes(
                    mode,
                    LokDocumentFormat::Docx,
                    b"NOT_A_VALID_OOXML_ZIP\n<!--MOCK_EDITED:Hi-->",
                )
                .is_err(),
                "corrupt payload with trailing mock marker must fail closed in {mode:?}"
            );
        }

        // Oversized drafts (> MAX_DOCUMENT_BYTES) MUST fail closed before worker spawn/reload.
        let oversized = vec![b'A'; MAX_DOCUMENT_BYTES + 1];
        assert!(matches!(
            validate_recovered_lok_bytes(
                LokWorkerLaunchMode::RealSandboxedBinary,
                LokDocumentFormat::Docx,
                &oversized,
            ),
            Err(DesktopError::InvalidInput(_))
        ));
        drop(oversized);

        // Valid minimal `.docx` OOXML archive MUST pass pre-validation in all modes,
        // while presenting that `.docx` archive as `.xlsx` MUST fail closed!
        let valid_docx = crate::document_create::generate_blank_office_bytes(
            crate::document_create::OfficeDocumentFormat::Docx,
        )
        .unwrap();
        for mode in [
            LokWorkerLaunchMode::RealSandboxedBinary,
            LokWorkerLaunchMode::MockSandboxedBinary,
            LokWorkerLaunchMode::InProcessMockPipe,
        ] {
            assert!(
                validate_recovered_lok_bytes(mode, LokDocumentFormat::Docx, valid_docx.as_slice())
                    .is_ok(),
                "valid docx must pass in {mode:?}"
            );
            assert!(
                validate_recovered_lok_bytes(mode, LokDocumentFormat::Xlsx, valid_docx.as_slice())
                    .is_err(),
                "wrong OOXML format (.docx presented as .xlsx) must fail closed in {mode:?}"
            );
        }

        // Mock-edited OOXML (`valid_docx + \n<!--MOCK_EDITED:Hi-->`) MUST FAIL strictly under
        // `RealSandboxedBinary` (zero suffix stripping in production) and succeed under mock modes.
        let mut mock_edited_docx = valid_docx.as_slice().to_vec();
        mock_edited_docx.extend_from_slice(b"\n<!--MOCK_EDITED:Hi-->");
        assert!(
            validate_recovered_lok_bytes(
                LokWorkerLaunchMode::RealSandboxedBinary,
                LokDocumentFormat::Docx,
                mock_edited_docx.as_slice(),
            )
            .is_err(),
            "RealSandboxedBinary MUST NOT strip mock trailing markers"
        );
        for mock_mode in [
            LokWorkerLaunchMode::MockSandboxedBinary,
            LokWorkerLaunchMode::InProcessMockPipe,
        ] {
            assert!(
                validate_recovered_lok_bytes(
                    mock_mode,
                    LokDocumentFormat::Docx,
                    mock_edited_docx.as_slice(),
                )
                .is_ok(),
                "mock mode {mock_mode:?} must accept deterministic MockLokEngine trailing markers on valid OOXML"
            );
        }
    }

    #[tokio::test]
    async fn reload_recovered_draft_failure_deterministically_reaps_active_lok_session() {
        let posture = Arc::new(SandboxPostureManager::new(
            crate::sandbox_posture::SandboxSecurityConfig::default(),
        ));
        let mgr = LokBridgeManager::new_with_sandbox_posture(posture);

        for (mark_dirty, simulate_termination) in
            [(true, false), (true, true), (false, false), (false, true)]
        {
            let doc_id = Uuid::new_v4();
            let owner_sid = Uuid::new_v4();
            let worker_purge_registry = PurgeRegistry::new();
            let secret_handle = worker_purge_registry.register_secret(
                SecretBuffer::with_policy(b"worker-secret", MemoryLockPolicy::NoLock).unwrap(),
            );
            let supervisor_exited = Arc::new((Mutex::new(false), Condvar::new()));
            let supervisor_exited_bg = Arc::clone(&supervisor_exited);
            let cmd_queue = SupervisorCommandQueue::new(16, 1024 * 1024);
            let cmd_queue_bg = cmd_queue.clone();
            let join_handle = std::thread::spawn(move || {
                // Exit cleanly as soon as `force_kill_document` closes the queue.
                while cmd_queue_bg.recv_next().is_some() {}
                let (lock, cvar) = &*supervisor_exited_bg;
                *lock_unpoisoned(lock) = true;
                cvar.notify_all();
            });
            let active = Arc::new(AtomicBool::new(true));
            lock_unpoisoned(&mgr.inner).sessions.insert(
                doc_id,
                ActiveLokSession {
                    document_session_id: doc_id,
                    owner_session_id: owner_sid,
                    format: LokDocumentFormat::Docx,
                    read_only: false,
                    session_epoch: 1,
                    sandbox_tier: SandboxConfinementTier::OsPipeOnly,
                    worker_pid: None,
                    worker_purge_registry,
                    host_scratch_lease: None,
                    supervisor_exited,
                    cmd_queue,
                    join_handle: Some(join_handle),
                    active: Arc::clone(&active),
                    terminated: false,
                    dirty: false,
                    edit_revision: 0,
                    base_plaintext_sha256: [0u8; 32],
                },
            );
            assert!(mgr.is_document_active(doc_id));
            assert_eq!(mgr.session_count(), 1);

            let (reply_tx, reply_rx) = oneshot::channel();
            if simulate_termination {
                drop(reply_tx);
            } else {
                let _ = reply_tx.send(Err(DesktopError::Runtime(
                    "simulated worker load error after close".to_owned(),
                )));
            }

            let err = mgr
                .await_reload_reply(doc_id, reply_rx, mark_dirty)
                .await
                .unwrap_err();
            assert!(
                matches!(err, DesktopError::Runtime(_)),
                "expected Runtime error on reload failure, got: {err:?}"
            );
            if simulate_termination {
                if mark_dirty {
                    assert!(
                        err.to_string().contains("during draft reload"),
                        "expected draft reload label, got: {err}"
                    );
                } else {
                    assert!(
                        err.to_string().contains("during live reload"),
                        "expected live reload label, got: {err}"
                    );
                }
            }
            assert!(
                !mgr.is_document_active(doc_id),
                "H-5: failed reload MUST reap ActiveLokSession (zero zombie session)"
            );
            assert_eq!(mgr.session_count(), 0);
            assert!(!active.load(Ordering::SeqCst));
            assert!(
                secret_handle.is_purged(),
                "H-5: failed reload MUST purge worker_purge_registry"
            );
        }
    }

    #[tokio::test]
    async fn live_export_crash_and_timeout_reap_active_lok_session_and_reject_zero_bytes() {
        let posture = Arc::new(SandboxPostureManager::new(
            crate::sandbox_posture::SandboxSecurityConfig::default(),
        ));
        let mgr = LokBridgeManager::with_config(
            LokBridgeConfig {
                io_timeout: Duration::from_millis(50),
                ..LokBridgeConfig::default()
            },
            posture,
        );

        // 1. Worker crash (dropped reply sender) and timeout MUST deterministically reap the
        //    ActiveLokSession and purge worker_purge_registry (H-2).
        for simulate_timeout in [false, true] {
            let doc_id = Uuid::new_v4();
            let owner_sid = Uuid::new_v4();
            let worker_purge_registry = PurgeRegistry::new();
            let secret_handle = worker_purge_registry.register_secret(
                SecretBuffer::with_policy(b"export-worker-secret", MemoryLockPolicy::NoLock)
                    .unwrap(),
            );
            let supervisor_exited = Arc::new((Mutex::new(false), Condvar::new()));
            let supervisor_exited_bg = Arc::clone(&supervisor_exited);
            let cmd_queue = SupervisorCommandQueue::new(16, 1024 * 1024);
            let cmd_queue_bg = cmd_queue.clone();
            let join_handle = std::thread::spawn(move || {
                while cmd_queue_bg.recv_next().is_some() {}
                let (lock, cvar) = &*supervisor_exited_bg;
                *lock_unpoisoned(lock) = true;
                cvar.notify_all();
            });
            let active = Arc::new(AtomicBool::new(true));
            lock_unpoisoned(&mgr.inner).sessions.insert(
                doc_id,
                ActiveLokSession {
                    document_session_id: doc_id,
                    owner_session_id: owner_sid,
                    format: LokDocumentFormat::Xlsx,
                    read_only: false,
                    session_epoch: 7,
                    sandbox_tier: SandboxConfinementTier::OsPipeOnly,
                    worker_pid: None,
                    worker_purge_registry,
                    host_scratch_lease: None,
                    supervisor_exited,
                    cmd_queue,
                    join_handle: Some(join_handle),
                    active: Arc::clone(&active),
                    terminated: false,
                    dirty: true,
                    edit_revision: 1,
                    base_plaintext_sha256: [0u8; 32],
                },
            );

            let (reply_tx, reply_rx) = oneshot::channel();
            let _held_tx = if simulate_timeout {
                Some(reply_tx)
            } else {
                drop(reply_tx);
                None
            };

            let err = mgr
                .await_live_export_reply(doc_id, 7, reply_rx)
                .await
                .unwrap_err();
            assert!(matches!(err, DesktopError::Runtime(_)));
            if simulate_timeout {
                assert!(
                    err.to_string()
                        .contains("timed out during live document export")
                );
            } else {
                assert!(
                    err.to_string()
                        .contains("terminated during live document export")
                );
            }
            assert!(
                !mgr.is_document_active(doc_id),
                "H-2: failed live export must reap ActiveLokSession"
            );
            assert_eq!(mgr.session_count(), 0);
            assert!(!active.load(Ordering::SeqCst));
            assert!(
                secret_handle.is_purged(),
                "H-2: failed live export must purge worker_purge_registry"
            );
        }

        // 2. Zero-byte export MUST fail closed with InvalidInput.
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = reply_tx.send(Ok(Zeroizing::new(Vec::new())));
        let zero_err = mgr
            .await_live_export_reply(Uuid::new_v4(), 1, reply_rx)
            .await
            .unwrap_err();
        assert!(
            matches!(zero_err, DesktopError::InvalidInput(_)),
            "H-2: 0-byte export must fail closed with InvalidInput, got {zero_err:?}"
        );
    }

    #[tokio::test]
    async fn await_reload_reply_times_out_and_reaps_active_lok_session() {
        let posture = Arc::new(SandboxPostureManager::new(
            crate::sandbox_posture::SandboxSecurityConfig::default(),
        ));
        let mgr = LokBridgeManager::with_config(
            LokBridgeConfig {
                io_timeout: Duration::from_millis(50),
                ..LokBridgeConfig::default()
            },
            posture,
        );
        let doc_id = Uuid::new_v4();
        let owner_sid = Uuid::new_v4();
        let worker_purge_registry = PurgeRegistry::new();
        let secret_handle = worker_purge_registry.register_secret(
            SecretBuffer::with_policy(b"reload-timeout-secret", MemoryLockPolicy::NoLock).unwrap(),
        );
        let supervisor_exited = Arc::new((Mutex::new(false), Condvar::new()));
        let supervisor_exited_bg = Arc::clone(&supervisor_exited);
        let cmd_queue = SupervisorCommandQueue::new(16, 1024 * 1024);
        let cmd_queue_bg = cmd_queue.clone();
        let join_handle = std::thread::spawn(move || {
            while cmd_queue_bg.recv_next().is_some() {}
            let (lock, cvar) = &*supervisor_exited_bg;
            *lock_unpoisoned(lock) = true;
            cvar.notify_all();
        });
        let active = Arc::new(AtomicBool::new(true));
        lock_unpoisoned(&mgr.inner).sessions.insert(
            doc_id,
            ActiveLokSession {
                document_session_id: doc_id,
                owner_session_id: owner_sid,
                format: LokDocumentFormat::Docx,
                read_only: false,
                session_epoch: 1,
                sandbox_tier: SandboxConfinementTier::OsPipeOnly,
                worker_pid: None,
                worker_purge_registry,
                host_scratch_lease: None,
                supervisor_exited,
                cmd_queue,
                join_handle: Some(join_handle),
                active: Arc::clone(&active),
                terminated: false,
                dirty: true,
                edit_revision: 0,
                base_plaintext_sha256: [0u8; 32],
            },
        );

        let (_held_tx, reply_rx) = oneshot::channel();
        let err = mgr
            .await_reload_reply(doc_id, reply_rx, false)
            .await
            .unwrap_err();
        assert!(matches!(err, DesktopError::Runtime(_)));
        assert!(err.to_string().contains("timed out during live reload"));
        assert!(!mgr.is_document_active(doc_id));
        assert_eq!(mgr.session_count(), 0);
        assert!(secret_handle.is_purged());
    }

    #[test]
    fn try_enqueue_reload_drops_stale_non_mutating_render_and_poll_commands() {
        let q = SupervisorCommandQueue::new(2, 2048);
        let (tx1, _rx1) = oneshot::channel();
        let (tx2, _rx2) = oneshot::channel();
        q.try_enqueue(SupervisorCmd::PollEvents { reply: tx1 })
            .unwrap();
        q.try_enqueue(SupervisorCmd::RenderPartPreview {
            part: 0,
            max_width_px: 256,
            max_height_px: 256,
            reply: tx2,
        })
        .unwrap();

        // Queue is completely full of stale non-mutating render/poll commands, and the
        // reload payload exceeds `max_bytes` (2048); `try_enqueue_reload` MUST drop the
        // stale render/poll commands and enqueue the reload cleanly (`H-3`).
        let (reload_tx, _reload_rx) = oneshot::channel();
        q.try_enqueue_reload(SupervisorCmd::ReloadDocument {
            format: LokDocumentFormat::Docx,
            bytes: Zeroizing::new(vec![0x50; 4096]),
            reply: reload_tx,
        })
        .expect("try_enqueue_reload must drop stale render/poll commands instead of failing busy");
    }
}
