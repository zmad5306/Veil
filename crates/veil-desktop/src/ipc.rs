//! Typed, zero-knowledge Rust-to-`WebView` IPC request/response contracts and
//! Tauri v2 command handlers.
//!
//! # Security Boundary
//! - Request structs accepting credentials (`LoginRequest`, `VerifyTotpRequest`,
//!   `ListWorkspaceEntriesRequest`, `OpenDocumentSessionRequest`) wrap sensitive
//!   strings in zeroizing [`SecretText`], redact all secret fields in [`fmt::Debug`],
//!   and intentionally omit [`Serialize`] so secrets can never be echoed back.
//! - Response DTOs serialize ONLY non-secret status, session lifecycle metadata,
//!   decrypted workspace entry listings, and verified document session summaries.
//!   Raw private keys, WKEKs, DEKs, keystore passphrases, bearer/refresh/step-up
//!   tokens, and decrypted document plaintext bytes NEVER cross IPC into JS memory.

use core::fmt;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter as _, Manager as _, State};
use uuid::Uuid;
use veil_cli::{CapabilityAccessMode, SecretText};

use crate::display_protection::{
    self, DISPLAY_PROTECTION_MAIN_THREAD_TIMEOUT, DisplayProtectionManager,
    EVENT_DISPLAY_PROTECTION_STATUS,
};
use crate::error::DesktopError;
use crate::state::{DesktopAppState, SessionLifecycleStatus};

/// Non-secret Tauri event emitted when the session transitions to locked and
/// all Rust-side document sessions & tokens are purged.
pub const EVENT_SESSION_LOCKED: &str = "veil://session-locked";

/// Non-secret Tauri event emitted when all Rust-side secrets are purged on
/// logout, window close, or application exit.
pub const EVENT_SESSION_PURGED: &str = "veil://session-purged";

/// Non-secret Tauri event emitted when the user clicks the native close button
/// while open document tabs exist, allowing the frontend to present the
/// Save All / Discard & Close / Cancel confirmation dialog.
pub const EVENT_WINDOW_CLOSE_REQUESTED: &str = "veil://window-close-requested";

// ---------------------------------------------------------------------------
// IPC Request Payloads (Deserialize ONLY — NEVER Serialize)
// ---------------------------------------------------------------------------

/// Credentials submitted by the `WebView` to authenticate with `veil-server`.
#[derive(Deserialize)]
pub struct LoginRequest {
    /// Account email address or username.
    pub email: String,
    /// Account password wrapped in zeroizing [`SecretText`].
    pub password: SecretText,
    /// Optional 6-digit RFC 6238 TOTP code for single-step MFA login.
    #[serde(default)]
    pub totp_code: Option<SecretText>,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("totp_code", &self.totp_code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Live RFC 6238 TOTP code submitted to complete MFA login or refresh step-up.
#[derive(Deserialize)]
pub struct VerifyTotpRequest {
    /// 6-digit TOTP authenticator code wrapped in zeroizing [`SecretText`].
    pub code: SecretText,
}

impl fmt::Debug for VerifyTotpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyTotpRequest")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

/// Local device keystore passphrase submitted to unlock the session vault in RAM.
#[derive(Deserialize)]
pub struct UnlockVaultRequest {
    /// Local device keystore passphrase wrapped in zeroizing [`SecretText`].
    pub passphrase: SecretText,
    /// Optional explicit device identifier override (defaults to active enrolled device).
    #[serde(default)]
    pub device_id: Option<String>,
}

impl fmt::Debug for UnlockVaultRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockVaultRequest")
            .field("device_id", &self.device_id)
            .field("passphrase", &"[REDACTED]")
            .finish()
    }
}

/// Parameters for VFS-safe encrypted workspace manifest listing.
#[derive(Deserialize)]
pub struct ListWorkspaceEntriesRequest {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    pub workspace_id: String,
    /// Optional explicit device identifier override (defaults to active enrolled device).
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional local device keystore passphrase wrapped in zeroizing [`SecretText`].
    /// When omitted, uses the active session's RAM-only unlocked vault or fails closed with
    /// [`DesktopError::VaultLocked`].
    #[serde(default)]
    pub passphrase: Option<SecretText>,
}

impl fmt::Debug for ListWorkspaceEntriesRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListWorkspaceEntriesRequest")
            .field("workspace_id", &self.workspace_id)
            .field("device_id", &self.device_id)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Parameters for opening a policy-verified, Rust-resident in-memory document session.
#[derive(Deserialize)]
pub struct OpenDocumentSessionRequest {
    /// Opaque workspace identifier owning the document.
    pub workspace_id: String,
    /// Opaque resource identifier to retrieve and decrypt strictly in Rust memory.
    pub resource_id: String,
    /// Optional explicit device identifier override (defaults to active enrolled device).
    #[serde(default)]
    pub device_id: Option<String>,
    /// Optional local device keystore passphrase wrapped in zeroizing [`SecretText`].
    /// When omitted, uses the active session's RAM-only unlocked vault or fails closed with
    /// [`DesktopError::VaultLocked`].
    #[serde(default)]
    pub passphrase: Option<SecretText>,
}

impl fmt::Debug for OpenDocumentSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenDocumentSessionRequest")
            .field("workspace_id", &self.workspace_id)
            .field("resource_id", &self.resource_id)
            .field("device_id", &self.device_id)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Parameters for closing and zeroizing a single Rust-side document session.
#[derive(Debug, Clone, Deserialize)]
pub struct CloseDocumentSessionRequest {
    /// Unique Rust-side document session identifier returned by `open_document_session`.
    pub document_session_id: Uuid,
}

/// Parameters for toggling native OS fullscreen mode on the single protected `"main"` window.
#[derive(Debug, Clone, Deserialize)]
pub struct SetWindowFullscreenRequest {
    /// `true` to enter native OS fullscreen; `false` to exit.
    pub fullscreen: bool,
}

// ---------------------------------------------------------------------------
// Non-Secret IPC Response DTOs
// ---------------------------------------------------------------------------

fn default_storage_backend_kind() -> String {
    "nextcloud".to_owned()
}

fn default_keystore_memory_lock_policy() -> String {
    "required".to_owned()
}

/// Non-secret runtime metadata returned by `app_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStatusDto {
    /// `veil-desktop` crate version.
    pub desktop_version: String,
    /// `veil-core` crate version.
    pub core_version: String,
    /// AEAD envelope format version.
    pub envelope_format_version: u16,
    /// Supported AEAD payload cipher suites.
    pub cipher_suites: Vec<String>,
    /// Supported asymmetric key-wrapping algorithms (Post-Quantum Hybrid + legacy classical).
    #[serde(default)]
    pub key_wrap_algorithms: Vec<String>,
    /// Configured Orchestration Server base URL.
    pub server_url: String,
    /// Configured Nextcloud storage endpoint URL.
    pub nextcloud_url: String,
    /// Active blind storage backend identifier (`nextcloud`, `nextcloud-local`, `s3`, `onedrive`, or `gdrive`).
    #[serde(default = "default_storage_backend_kind")]
    pub storage_backend: String,
    /// Whether the active blind storage backend is configured and ready.
    #[serde(default)]
    pub storage_configured: bool,
    /// Whether a local Nextcloud sync root directory is configured.
    pub sync_root_configured: bool,
    /// Host operating system identifier (`linux`, `macos`, `windows`).
    pub platform: String,
    /// Whether hardened CSP and minimized Tauri capabilities passed verification.
    pub csp_enforced: bool,
    /// Active keystore OS memory-pinning posture (`required` or `best_effort`).
    #[serde(default = "default_keystore_memory_lock_policy")]
    pub keystore_memory_lock_policy: String,
    /// Number of currently open Rust-side in-memory document sessions.
    pub open_document_sessions: usize,
}

/// Non-secret summary of a currently open Rust-side document session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDocumentSessionDto {
    /// Unique Rust-side session handle identifier.
    pub document_session_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Opaque encrypted blob identifier in blind storage.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark_label: Option<String>,
    /// Decrypted original filename from `DocumentMetadata`.
    pub original_filename: String,
    /// Decrypted virtual path from `DocumentMetadata`.
    pub virtual_path: String,
    /// Decrypted MIME rendering hint from `DocumentMetadata`.
    pub mime_hint: String,
    /// Decrypted document revision counter.
    pub document_version: u64,
    /// Exact decrypted plaintext length in bytes (kept strictly in Rust `SecretBuffer`).
    pub plaintext_bytes: u64,
    /// Lowercase hex SHA-256 digest of the decrypted plaintext (computed strictly in Rust).
    pub plaintext_sha256: String,
    /// Document creation timestamp from `DocumentMetadata`.
    pub created_at: DateTime<Utc>,
    /// Document last-modification timestamp from `DocumentMetadata`.
    pub modified_at: DateTime<Utc>,
    /// Timestamp when this Rust-side document session was opened.
    pub opened_at: DateTime<Utc>,
    /// Expiration timestamp of the verified Ed25519 capability claim.
    pub claim_expires_at: DateTime<Utc>,
    /// Non-secret key-wrapping mode (`"workspace_wrapped"` or `"restricted_device_envelopes"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_wrapping_mode: Option<String>,
    /// Workspace key (`WKEK`) version under which the document DEK is wrapped (team-pool docs only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wk_version: Option<u32>,
}

/// Non-secret session lifecycle snapshot returned by `session_state`, `login`, `verify_totp`,
/// `unlock_vault`, and `refresh_session`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct SessionStateDto {
    /// Current session lifecycle state (`unauthenticated`, `pending_totp`, `authenticated`, `locked`).
    pub status: SessionLifecycleStatus,
    /// Active Orchestration Server base URL.
    pub server_url: String,
    /// Authenticated or locked opaque user identifier, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Normalized account username/email, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Active server-side session identifier, if authenticated or pending TOTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    /// Assigned account role (`user` or `admin`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Whether RFC 6238 TOTP MFA is confirmed on this account.
    pub totp_enrolled: bool,
    /// Whether the active session completed TOTP verification.
    pub totp_verified: bool,
    /// Whether a non-expired TOTP step-up assertion is currently held in Rust memory.
    pub step_up_valid: bool,
    /// Whether the local device keystore has been unlocked into RAM for this session.
    #[serde(default)]
    pub vault_unlocked: bool,
    /// Access token expiration timestamp, if active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_expires_at: Option<DateTime<Utc>>,
    /// Refresh token expiration timestamp, if active (non-secret metadata only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_expires_at: Option<DateTime<Utc>>,
    /// Cached step-up assertion expiration timestamp, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_expires_at: Option<DateTime<Utc>>,
    /// Active enrolled local device identifier, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_device_id: Option<String>,
    /// Active device cryptographic posture (`"pq_hybrid_x25519_mlkem768"` or `"classical_x25519"`),
    /// derived strictly from non-secret keystore metadata when `active_device_id` is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto_posture: Option<String>,
    /// Active device asymmetric key algorithm (`"x25519-mlkem768"` or `"x25519"`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_key_algorithm: Option<String>,
    /// Non-secret summaries of currently open Rust-side document sessions.
    pub open_document_sessions: Vec<OpenDocumentSessionDto>,
}

/// Non-secret summary returned by `logout`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutResponseDto {
    /// Whether the remote session on `veil-server` was revoked.
    pub session_revoked: bool,
    /// Whether active in-memory desktop session state was scrubbed.
    pub local_session_cleared: bool,
    /// Number of open Rust-side document sessions closed and zeroized.
    pub purged_document_sessions: usize,
    /// Number of registered [`veil_crypto::Purgeable`] targets scrubbed.
    pub purged_secret_targets: usize,
}

/// Non-secret summary returned by `lock_session`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockSessionResponseDto {
    /// Resulting session lifecycle state (`locked` or `unauthenticated`).
    pub status: SessionLifecycleStatus,
    /// Number of open Rust-side document sessions closed and zeroized.
    pub purged_document_sessions: usize,
    /// Number of registered [`veil_crypto::Purgeable`] targets scrubbed.
    pub purged_secret_targets: usize,
}

/// Non-secret workspace document entry returned by `list_workspace_entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEntryDto {
    /// Decrypted client-side virtual document path.
    pub virtual_path: String,
    /// Associated opaque resource identifier, if indexed in the workspace manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Opaque encrypted blob identifier in blind storage.
    pub opaque_blob_id: String,
    /// Ciphertext size in bytes reported by blind storage metadata.
    pub size_bytes: u64,
    /// VFS local materialization posture (`hydrated`, `dehydrated_placeholder`, or `missing`).
    pub hydration: String,
    /// Normalized sync/conflict posture (`synced`, `conflict`, or `missing_on_storage`).
    pub sync_status: String,
    /// Opaque conflict sibling blob IDs observed on disk, if any.
    #[serde(default)]
    pub conflict_blobs: Vec<String>,
}

/// Non-secret workspace listing returned by `list_workspace_entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEntriesDto {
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
    pub entries: Vec<WorkspaceEntryDto>,
    /// Opaque blobs on storage not indexed in the workspace manifest.
    #[serde(default)]
    pub unindexed_blobs: Vec<String>,
}

/// Non-secret summary returned by `close_document_session`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseDocumentSessionResponseDto {
    /// Closed Rust-side document session identifier.
    pub document_session_id: Uuid,
    /// Always `true` when the session was found and closed.
    pub closed: bool,
    /// Number of registered [`veil_crypto::Purgeable`] targets scrubbed for this document.
    pub purged_targets: usize,
    /// Remaining open Rust-side document sessions.
    pub remaining_open_sessions: usize,
}

/// Non-secret payload emitted on `veil://session-locked` and `veil://session-purged`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPurgeEventDto {
    /// Lifecycle trigger description (`lock_session`, `logout`, `window_close`, `app_exit`).
    pub reason: String,
    /// Number of open document sessions closed and zeroized.
    pub purged_document_sessions: usize,
    /// Number of registered secret containers scrubbed.
    pub purged_secret_targets: usize,
}

// ---------------------------------------------------------------------------
// Tauri v2 IPC Command Handlers
// ---------------------------------------------------------------------------

/// Returns non-secret desktop runtime, cryptographic suite, and security posture metadata.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn app_status(state: State<'_, Arc<DesktopAppState>>) -> Result<AppStatusDto, DesktopError> {
    Ok(state.app_status())
}

/// Returns the current non-secret session lifecycle snapshot and open document session summaries.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn session_state(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<SessionStateDto, DesktopError> {
    Ok(state.session_state())
}

/// Authenticates with `veil-server`, keeping all bearer/refresh/step-up tokens strictly in Rust memory.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn login(
    state: State<'_, Arc<DesktopAppState>>,
    request: LoginRequest,
) -> Result<SessionStateDto, DesktopError> {
    state.login(request).await
}

/// Verifies a live RFC 6238 TOTP code to complete MFA login or refresh a step-up assertion.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn verify_totp(
    state: State<'_, Arc<DesktopAppState>>,
    request: VerifyTotpRequest,
) -> Result<SessionStateDto, DesktopError> {
    state.verify_totp(request).await
}

/// Unlocks the enrolled local device keystore into RAM-only session memory (`PurgeRegistry`)
/// for the lifetime of the active authenticated session.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn unlock_vault(
    state: State<'_, Arc<DesktopAppState>>,
    request: UnlockVaultRequest,
) -> Result<SessionStateDto, DesktopError> {
    state.unlock_vault(request).await
}

/// Rotates the active authenticated session's access and refresh tokens in place
/// without disturbing `unlocked_vault`, step-up state, or open document sessions.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn refresh_session(
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<SessionStateDto, DesktopError> {
    state.refresh_session().await
}

/// Purges all open document sessions, revokes the remote session, and wipes local tokens.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn logout(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<LogoutResponseDto, DesktopError> {
    exit_main_window_fullscreen_best_effort(&app);
    let resp = state.logout().await?;
    let _ = app.emit(
        EVENT_SESSION_PURGED,
        SessionPurgeEventDto {
            reason: "logout".to_owned(),
            purged_document_sessions: resp.purged_document_sessions,
            purged_secret_targets: resp.purged_secret_targets,
        },
    );
    Ok(resp)
}

/// Immediately purges all open document sessions and in-memory tokens and locks the desktop session.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn lock_session(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<LockSessionResponseDto, DesktopError> {
    exit_main_window_fullscreen_best_effort(&app);
    let resp = state.lock_session();
    let _ = app.emit(
        EVENT_SESSION_LOCKED,
        SessionPurgeEventDto {
            reason: "lock_session".to_owned(),
            purged_document_sessions: resp.purged_document_sessions,
            purged_secret_targets: resp.purged_secret_targets,
        },
    );
    Ok(resp)
}

/// Performs VFS-safe workspace listing by verifying the pinned Ed25519 manifest capability
/// and decrypting ONLY the workspace manifest strictly inside Rust memory.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn list_workspace_entries(
    state: State<'_, Arc<DesktopAppState>>,
    request: ListWorkspaceEntriesRequest,
) -> Result<WorkspaceEntriesDto, DesktopError> {
    state.list_workspace_entries(request).await
}

/// Verifies the pinned Ed25519 document capability, unwraps the DEK, decrypts the document
/// strictly inside Rust swap-pinned `ZeroizingPlaintext` memory, and returns non-secret metadata.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn open_document_session(
    state: State<'_, Arc<DesktopAppState>>,
    request: OpenDocumentSessionRequest,
) -> Result<OpenDocumentSessionDto, DesktopError> {
    state.open_document_session(request).await
}

/// Closes a single Rust-side document session and immediately invokes `PurgeRegistry::on_file_close()`.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn close_document_session(
    state: State<'_, Arc<DesktopAppState>>,
    request: CloseDocumentSessionRequest,
) -> Result<CloseDocumentSessionResponseDto, DesktopError> {
    state.close_document_session(request.document_session_id)
}

/// Pure single-window label guard ensuring fullscreen toggling is strictly scoped to `"main"`.
pub(crate) fn validate_fullscreen_window_label(label: &str) -> Result<(), DesktopError> {
    if label == "main" {
        Ok(())
    } else {
        Err(DesktopError::SecurityPolicyViolation(
            "fullscreen toggle is only permitted on the `main` window".to_owned(),
        ))
    }
}

/// Best-effort main-thread exit of native OS fullscreen on the `"main"` window during
/// security teardown (lock, logout, display-capture protection loss).
pub(crate) fn exit_main_window_fullscreen_best_effort(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let win_for_main = win.clone();
        let _ = win.run_on_main_thread(move || {
            if win_for_main.is_fullscreen().unwrap_or(false) {
                let _ = win_for_main.set_fullscreen(false);
            }
        });
    }
}

pub(crate) fn validate_fullscreen_transition(
    window_label: &str,
    fullscreen: bool,
    state: &DesktopAppState,
) -> Result<(), DesktopError> {
    validate_fullscreen_window_label(window_label)?;
    if fullscreen {
        let _ = state.active_authenticated_session_id()?;
    }
    Ok(())
}

/// Toggles native OS fullscreen mode on the single protected `"main"` desktop window
/// without granting `core:window:*` `WebView` capabilities.
///
/// Enforces single-window `"main"` scoping, requires an active authenticated session when
/// entering fullscreen (`fullscreen == true`) both before dispatch and on the OS UI main thread,
/// dispatches `WebviewWindow::set_fullscreen` strictly on the OS UI main thread (satisfying macOS
/// `AppKit` `MainThreadMarker`), and re-verifies OS display-capture protection when entering
/// fullscreen so window transitions never weaken capture protection. Exiting fullscreen
/// (`fullscreen == false`) is always allowed.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn set_window_fullscreen(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<DesktopAppState>>,
    display_protection: State<'_, Arc<DisplayProtectionManager>>,
    request: SetWindowFullscreenRequest,
) -> Result<(), DesktopError> {
    let fullscreen = request.fullscreen;
    validate_fullscreen_transition(window.label(), fullscreen, &state)?;

    let window_for_main = window.clone();
    let state_for_main = Arc::clone(&state);
    let dp_for_main = Arc::clone(&display_protection);
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<(), DesktopError>>();

    let dispatch_result = window.run_on_main_thread(move || {
        if window_for_main
            .app_handle()
            .get_webview_window("main")
            .is_none()
        {
            let _ = tx.send(Err(DesktopError::Runtime(
                "main window is no longer available for fullscreen transition".to_owned(),
            )));
            return;
        }
        if fullscreen && state_for_main.active_authenticated_session_id().is_err() {
            let _ = tx.send(Err(DesktopError::SessionLocked(
                "desktop session locked or unauthenticated before entering fullscreen".to_owned(),
            )));
            return;
        }
        if let Err(err) = window_for_main.set_fullscreen(fullscreen) {
            let _ = tx.send(Err(DesktopError::Runtime(format!(
                "failed to set native fullscreen state: {err}"
            ))));
            return;
        }
        if fullscreen && state_for_main.active_authenticated_session_id().is_err() {
            let _ = window_for_main.set_fullscreen(false);
            let _ = tx.send(Err(DesktopError::SessionLocked(
                "desktop session locked while entering fullscreen".to_owned(),
            )));
            return;
        }
        if fullscreen
            && let Err(err) =
                dp_for_main.protect_webview_window(&window_for_main, "fullscreen_enter")
            && dp_for_main
                .ensure_sensitive_document_access_allowed()
                .is_err()
        {
            let _ = window_for_main.set_fullscreen(false);
            let _ = tx.send(Err(err));
            return;
        }
        let _ = tx.send(Ok(()));
    });

    let outcome = match dispatch_result {
        Err(err) => Err(DesktopError::Runtime(format!(
            "failed to dispatch fullscreen toggle onto UI main thread: {err}"
        ))),
        Ok(()) => match tokio::time::timeout(DISPLAY_PROTECTION_MAIN_THREAD_TIMEOUT, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_closed)) => Err(DesktopError::Runtime(
                "main-thread fullscreen transition channel closed before completion".to_owned(),
            )),
            Err(_elapsed) => Err(DesktopError::Runtime(format!(
                "native fullscreen transition timed out after {} ms",
                DISPLAY_PROTECTION_MAIN_THREAD_TIMEOUT.as_millis()
            ))),
        },
    };

    if fullscreen
        && outcome.is_err()
        && display_protection
            .ensure_sensitive_document_access_allowed()
            .is_err()
    {
        let app = window.app_handle().clone();
        let _summary = display_protection::handle_display_protection_loss(
            &state,
            &display_protection,
            |snapshot, purge_evt| {
                let _ = app.emit(EVENT_DISPLAY_PROTECTION_STATUS, snapshot);
                let _ = app.emit(EVENT_SESSION_PURGED, purge_evt);
            },
        );
    }

    outcome
}

/// Approves closing the `"main"` desktop window after user dirty-tab confirmation,
/// immediately exiting fullscreen, purging all in-memory sessions & keys, and
/// closing the native window on the OS UI main thread.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn approve_window_close(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<DesktopAppState>>,
) -> Result<(), DesktopError> {
    validate_fullscreen_window_label(window.label())?;
    exit_main_window_fullscreen_best_effort(window.app_handle());
    state.approve_window_close();
    let summary = state.purge_all_for_window_close();
    let _ = window.emit(
        EVENT_SESSION_PURGED,
        SessionPurgeEventDto {
            reason: "window_close".to_owned(),
            purged_document_sessions: summary.purged_document_sessions,
            purged_secret_targets: summary.purged_secret_targets,
        },
    );
    let window_for_main = window.clone();
    window
        .run_on_main_thread(move || {
            let _ = window_for_main.close();
        })
        .map_err(|err| {
            DesktopError::Runtime(format!(
                "failed to dispatch main-window close onto UI main thread: {err}"
            ))
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_debug_implementations_redact_all_secrets() {
        let login = LoginRequest {
            email: "alice@veil.test".to_owned(),
            password: SecretText::new("SuperSecretPassword!999"),
            totp_code: Some(SecretText::new("654321")),
        };
        let login_dbg = format!("{login:?}");
        assert!(!login_dbg.contains("SuperSecretPassword"));
        assert!(!login_dbg.contains("654321"));
        assert!(login_dbg.contains("[REDACTED]"));

        let totp = VerifyTotpRequest {
            code: SecretText::new("987654"),
        };
        let totp_dbg = format!("{totp:?}");
        assert!(!totp_dbg.contains("987654"));
        assert!(totp_dbg.contains("[REDACTED]"));

        let unlock_req = UnlockVaultRequest {
            passphrase: SecretText::new("VaultUnlockSecret!777"),
            device_id: Some("dev_01".to_owned()),
        };
        let unlock_dbg = format!("{unlock_req:?}");
        assert!(!unlock_dbg.contains("VaultUnlockSecret"));
        assert!(unlock_dbg.contains("[REDACTED]"));

        let list_req = ListWorkspaceEntriesRequest {
            workspace_id: "ws_test".to_owned(),
            device_id: Some("dev_01".to_owned()),
            passphrase: Some(SecretText::new("KeystorePassphrase!Secret")),
        };
        let list_dbg = format!("{list_req:?}");
        assert!(!list_dbg.contains("KeystorePassphrase"));
        assert!(list_dbg.contains("[REDACTED]"));

        let open_req = OpenDocumentSessionRequest {
            workspace_id: "ws_test".to_owned(),
            resource_id: "res_01".to_owned(),
            device_id: None,
            passphrase: Some(SecretText::new("AnotherSecretPassphrase!42")),
        };
        let open_dbg = format!("{open_req:?}");
        assert!(!open_dbg.contains("AnotherSecretPassphrase"));
        assert!(open_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn optional_passphrase_deserializes_omitted_null_and_some() {
        let omitted: ListWorkspaceEntriesRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_test"}"#).expect("omitted passphrase");
        assert!(omitted.passphrase.is_none());

        let null_val: OpenDocumentSessionRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_test","resource_id":"res_01","passphrase":null}"#,
        )
        .expect("null passphrase");
        assert!(null_val.passphrase.is_none());

        let present: OpenDocumentSessionRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_test","resource_id":"res_01","passphrase":"secret"}"#,
        )
        .expect("present passphrase");
        assert_eq!(
            present.passphrase.as_ref().map(SecretText::expose_secret),
            Some("secret")
        );
    }

    #[test]
    fn vault_locked_error_serializes_stable_ipc_code() {
        let err = DesktopError::VaultLocked("unlock Veil to continue".to_owned());
        assert_eq!(err.ipc_code(), "vault_locked");
        let dto = err.to_ipc_dto();
        assert_eq!(dto.code, "vault_locked");
        assert!(dto.message.contains("unlock Veil to continue"));
        assert!(dto.status.is_none());
    }

    #[test]
    fn set_window_fullscreen_label_guard_allows_only_main_window() {
        assert!(validate_fullscreen_window_label("main").is_ok());
        for forbidden in ["popup", "secondary", "", "MAIN", "main "] {
            let err = validate_fullscreen_window_label(forbidden).unwrap_err();
            assert!(
                matches!(err, DesktopError::SecurityPolicyViolation(_)),
                "expected SecurityPolicyViolation for window label `{forbidden}`, got {err:?}"
            );
        }

        let req_enter: SetWindowFullscreenRequest =
            serde_json::from_str(r#"{"fullscreen":true}"#).expect("fullscreen=true");
        assert!(req_enter.fullscreen);
        let req_exit: SetWindowFullscreenRequest =
            serde_json::from_str(r#"{"fullscreen":false}"#).expect("fullscreen=false");
        assert!(!req_exit.fullscreen);
    }

    #[test]
    fn validate_fullscreen_transition_requires_authenticated_session_to_enter_but_always_allows_exit()
     {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = crate::state::DesktopRuntimeConfig {
            server_url: "http://127.0.0.1:18080".to_owned(),
            nextcloud_url: "http://127.0.0.1:18081".to_owned(),
            config_dir: tmp.path().join("cfg"),
            sync_root: Some(tmp.path().join("sync")),
            storage_backend: crate::state::StorageBackendConfig::NextcloudLocal { sync_root: None },
            sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
            keystore_memory_lock_policy: veil_crypto::MemoryLockPolicy::Required,
            pinned_capability_key_fingerprint: None,
            kdf_params: veil_crypto::KdfParams::new(1024, 1, 1).expect("kdf"),
        };
        let state = DesktopAppState::new(cfg).expect("state");

        // Unauthenticated: entering fullscreen fails closed, exiting is always allowed.
        let enter_err = validate_fullscreen_transition("main", true, &state).unwrap_err();
        assert!(matches!(enter_err, DesktopError::NotAuthenticated(_)));
        assert!(validate_fullscreen_transition("main", false, &state).is_ok());

        // Locked: entering fullscreen fails closed, exiting is always allowed.
        let _ = state.lock_session();
        let locked_err = validate_fullscreen_transition("main", true, &state).unwrap_err();
        assert!(matches!(
            locked_err,
            DesktopError::SessionLocked(_) | DesktopError::NotAuthenticated(_)
        ));
        assert!(validate_fullscreen_transition("main", false, &state).is_ok());
    }
}
