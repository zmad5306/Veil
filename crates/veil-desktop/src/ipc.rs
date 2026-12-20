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
use crate::editor_io::{
    EditorIoService, ForceOverwriteDocumentSessionRequest,
    ForceOverwriteDocumentSessionResponseDto, ReloadDocumentSessionRequest,
    ReloadDocumentSessionResponseDto, SaveDocumentAsCopyRequest, SaveDocumentAsCopyResponseDto,
    force_overwrite_document_session_inner, reload_document_session_inner,
    save_document_as_copy_inner,
};
use crate::editor_runtime::EditorRuntimeManager;
use crate::error::DesktopError;
use crate::lok_bridge::{LokBridgeManager, TauriLokEventSink};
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
    /// When `true`, explicitly requests a `ViewOnly` read-only document open without
    /// acquiring an edit lease or starting a renewal heartbeat.
    #[serde(default)]
    pub read_only: bool,
    /// When `true` ("Edit Anyway"), opens editable without acquiring or stealing another
    /// collaborator's edit lease and without starting a renewal heartbeat.
    #[serde(default)]
    pub skip_edit_lease: bool,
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
            .field("read_only", &self.read_only)
            .field("skip_edit_lease", &self.skip_edit_lease)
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

/// Parameters for listing direct document grants and inherited workspace members.
#[derive(Debug, Clone, Deserialize)]
pub struct ListDocumentAccessRequest {
    /// Opaque workspace identifier owning the document.
    pub workspace_id: String,
    /// Opaque resource identifier of the document.
    pub resource_id: String,
}

/// Parameters for zero-knowledge sharing of a document with another user.
#[derive(Debug, Clone, Deserialize)]
pub struct ShareDocumentWithUserRequest {
    /// Opaque workspace identifier owning the document.
    pub workspace_id: String,
    /// Opaque resource identifier of the document to share.
    pub resource_id: String,
    /// Recipient user identifier (`usr_...`).
    pub recipient_user_id: String,
    /// Resource-scoped permission level (`"viewer"` or `"editor"`).
    pub role: String,
    /// Optional explicit caller device identifier override (defaults to active unlocked device).
    #[serde(default)]
    pub device_id: Option<String>,
}

/// Parameters for revoking a user's direct document access and cascade-revoking envelopes.
#[derive(Debug, Clone, Deserialize)]
pub struct RevokeDocumentAccessRequest {
    /// Opaque workspace identifier owning the document.
    pub workspace_id: String,
    /// Opaque resource identifier of the document.
    pub resource_id: String,
    /// Recipient user identifier (`usr_...`) whose direct access will be revoked.
    pub recipient_user_id: String,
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
    /// Optional non-secret advisory edit-lease summary obtained on editable document open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_lease: Option<crate::edit_lease::DocumentEditLeaseDto>,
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
    /// Decrypted explicit folder paths persisted in the encrypted workspace manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<String>,
    /// Opaque blobs on storage not indexed in the workspace manifest.
    #[serde(default)]
    pub unindexed_blobs: Vec<String>,
    /// Current server-side workspace key (WKEK) version for this workspace manifest.
    #[serde(default)]
    pub wk_version: u32,
    /// `true` when the workspace manifest's WKEK epoch is stale after a revocation.
    #[serde(default)]
    pub wkek_stale: bool,
    /// Optional server-reported stale reason (`DEVICE_REVOKED`, `ACCOUNT_REVOKED`,
    /// `MEMBER_ROLE_REVOKED`, or `ENVELOPE_REVOKED`), serialized explicitly as `null` when absent.
    #[serde(default)]
    pub wkek_stale_reason: Option<String>,
    /// Optional UTC timestamp when the workspace transitioned to stale, serialized explicitly as
    /// `null` when absent.
    #[serde(default)]
    pub wkek_stale_since: Option<DateTime<Utc>>,
    /// `true` when the authenticated caller holds sufficient permissions (Owner/Admin) to rotate
    /// workspace keys.
    #[serde(default)]
    pub caller_can_rotate_wkek: bool,
    /// Latest verified signed `WorkspaceAuthorityStatement` sequence number (`None` for legacy
    /// unsigned workspaces).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_seq: Option<u64>,
    /// Optional canonical ADR-005 security alert code surfaced to the workspace hub banner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_alert_code: Option<String>,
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

/// Non-secret role grant entry for direct document access or inherited workspace membership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentAccessGrantDto {
    /// Target user identifier (`usr_...`).
    pub user_id: String,
    /// Assigned role (`"viewer"`, `"editor"`, `"admin"`, or `"owner"`).
    pub role: String,
    /// User identifier that granted this role binding.
    pub granted_by: String,
    /// UTC timestamp when the role binding was granted.
    pub granted_at: DateTime<Utc>,
}

/// Non-secret document access summary returned by `list_document_access`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentAccessListDto {
    /// Opaque workspace identifier owning the document.
    pub workspace_id: String,
    /// Opaque resource identifier of the document.
    pub resource_id: String,
    /// Direct resource-scoped role grants (`resource_id == Some(target)`).
    pub document_grants: Vec<DocumentAccessGrantDto>,
    /// Inherited workspace-wide member roles (`resource_id == None`).
    pub workspace_members: Vec<DocumentAccessGrantDto>,
}

/// Non-secret summary returned by `share_document_with_user`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareDocumentResponseDto {
    /// Opaque workspace identifier owning the document.
    pub workspace_id: String,
    /// Opaque resource identifier of the shared document.
    pub resource_id: String,
    /// Recipient user identifier (`usr_...`).
    pub recipient_user_id: String,
    /// Assigned resource-scoped role (`"viewer"` or `"editor"`).
    pub role: String,
    /// Active key version shared with the recipient's devices.
    pub key_version: u32,
    /// Number of wrapped envelopes newly published to `veil-server`.
    pub shared_envelopes: u64,
    /// Count of active recipient devices wrapped with PQ-hybrid (`X25519 + ML-KEM-768`).
    pub pq_protected_devices: usize,
    /// Count of active recipient devices wrapped with classical `X25519`.
    pub classical_devices: usize,
}

/// Non-secret summary returned by `revoke_document_access`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeDocumentAccessResponseDto {
    /// Opaque workspace identifier owning the document.
    pub workspace_id: String,
    /// Opaque resource identifier of the document.
    pub resource_id: String,
    /// Recipient user identifier (`usr_...`) whose direct access was revoked.
    pub recipient_user_id: String,
    /// Whether an active resource-scoped role binding was revoked.
    pub revoked: bool,
    /// Number of active resource-scoped wrapped envelopes cascade-revoked.
    pub revoked_envelopes: u64,
    /// Whether the recipient still holds an active workspace-wide role inheriting access.
    pub has_inherited_workspace_role: bool,
    /// Active inherited workspace-level role if `has_inherited_workspace_role` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited_workspace_role: Option<String>,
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

/// Performs a strictly bounded best-effort pre-lock encrypted draft flush for dirty sessions
/// (when vault keys are live and display protection is compliant) and unconditionally purges
/// all open document sessions and in-memory tokens before locking the desktop session.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn lock_session(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
) -> Result<LockSessionResponseDto, DesktopError> {
    exit_main_window_fullscreen_best_effort(&app);
    let resp = crate::draft_ipc::lock_session_with_bounded_draft_flush(
        state.inner(),
        editor.inner(),
        lok_bridge.inner(),
    )
    .await;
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
    let summary = state.purge_all_for_window_close_with_lease_release().await;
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

/// Lists direct document-scoped role grants and inherited workspace-wide members.
/// Requires an active authenticated session and fresh TOTP step-up verification.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn list_document_access(
    state: State<'_, Arc<DesktopAppState>>,
    request: ListDocumentAccessRequest,
) -> Result<DocumentAccessListDto, DesktopError> {
    state.list_document_access(request).await
}

/// Shares a document with another user by unwrapping the active DEK strictly inside
/// swap-pinned Rust memory, wrapping fresh per-device envelopes (PQ-hybrid or classical),
/// assigning the resource-scoped role, and publishing the envelopes to `veil-server`.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn share_document_with_user(
    state: State<'_, Arc<DesktopAppState>>,
    request: ShareDocumentWithUserRequest,
) -> Result<ShareDocumentResponseDto, DesktopError> {
    state.share_document_with_user(request).await
}

/// Revokes a user's direct document-scoped role and cascade-revokes their document envelopes,
/// reporting whether the user retains an inherited workspace-wide role.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn revoke_document_access(
    state: State<'_, Arc<DesktopAppState>>,
    request: RevokeDocumentAccessRequest,
) -> Result<RevokeDocumentAccessResponseDto, DesktopError> {
    state.revoke_document_access(request).await
}

/// Captures the dirty active editor's plaintext in RAM and saves it as a unique non-colliding
/// sibling copy in the same parent folder (`#193`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn save_document_as_copy(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: SaveDocumentAsCopyRequest,
) -> Result<SaveDocumentAsCopyResponseDto, DesktopError> {
    save_document_as_copy_inner(state.inner(), editor.inner(), lok_bridge.inner(), request).await
}

/// Re-fetches and decrypts the latest live version of an active editable document, reloads the
/// live editor buffer cleanly (`dirty = false`) across Basic, LOK Office, and Markdown Wiki, and
/// deletes any obsolete local encrypted draft (`#193`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn reload_document_session(
    app: AppHandle,
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    editor_io: State<'_, Arc<EditorIoService>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: ReloadDocumentSessionRequest,
) -> Result<ReloadDocumentSessionResponseDto, DesktopError> {
    let sink = TauriLokEventSink::new(app);
    reload_document_session_inner(
        state.inner(),
        editor.inner(),
        editor_io.inner(),
        lok_bridge.inner(),
        &sink,
        request,
    )
    .await
}

/// Explicitly overwrites the remote version of an active editable document after `confirm_overwrite:
/// true` and fresh TOTP step-up, automatically selecting Branch A (fresh DEK + `POST /v1/keys/rotate`
/// CAS) vs Branch B (fresh opaque blob `IfNotExists` + atomic `POST .../commitment` CAS) (`#193`, `#185`).
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub async fn force_overwrite_document_session(
    state: State<'_, Arc<DesktopAppState>>,
    editor: State<'_, Arc<EditorRuntimeManager>>,
    editor_io: State<'_, Arc<EditorIoService>>,
    lok_bridge: State<'_, Arc<LokBridgeManager>>,
    request: ForceOverwriteDocumentSessionRequest,
) -> Result<ForceOverwriteDocumentSessionResponseDto, DesktopError> {
    force_overwrite_document_session_inner(
        state.inner(),
        editor.inner(),
        editor_io.inner(),
        lok_bridge.inner(),
        request,
    )
    .await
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
            read_only: false,
            skip_edit_lease: false,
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
            require_blob_commitments: false,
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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn document_sharing_dtos_roundtrip_and_contain_no_secrets() {
        let list_req: ListDocumentAccessRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_alpha","resource_id":"res_doc_1"}"#)
                .expect("list request");
        assert_eq!(list_req.workspace_id, "ws_alpha");
        assert_eq!(list_req.resource_id, "res_doc_1");

        let share_omitted: ShareDocumentWithUserRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_alpha","resource_id":"res_doc_1","recipient_user_id":"usr_bob","role":"viewer"}"#,
        )
        .expect("share omitted device");
        assert!(share_omitted.device_id.is_none());

        let share_null: ShareDocumentWithUserRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_alpha","resource_id":"res_doc_1","recipient_user_id":"usr_bob","role":"editor","device_id":null}"#,
        )
        .expect("share null device");
        assert!(share_null.device_id.is_none());

        let share_some: ShareDocumentWithUserRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_alpha","resource_id":"res_doc_1","recipient_user_id":"usr_bob","role":"editor","device_id":"dev_01"}"#,
        )
        .expect("share explicit device");
        assert_eq!(share_some.device_id.as_deref(), Some("dev_01"));

        let revoke_req: RevokeDocumentAccessRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_alpha","resource_id":"res_doc_1","recipient_user_id":"usr_bob"}"#,
        )
        .expect("revoke request");
        assert_eq!(revoke_req.recipient_user_id, "usr_bob");

        let granted_at = DateTime::<Utc>::from_timestamp(1_796_848_000, 0).expect("ts");
        let access_list = DocumentAccessListDto {
            workspace_id: "ws_alpha".to_owned(),
            resource_id: "res_doc_1".to_owned(),
            document_grants: vec![DocumentAccessGrantDto {
                user_id: "usr_bob".to_owned(),
                role: "viewer".to_owned(),
                granted_by: "usr_alice".to_owned(),
                granted_at,
            }],
            workspace_members: vec![DocumentAccessGrantDto {
                user_id: "usr_alice".to_owned(),
                role: "owner".to_owned(),
                granted_by: "usr_alice".to_owned(),
                granted_at,
            }],
        };
        let access_json = serde_json::to_value(&access_list).expect("serialize access list");
        let access_roundtrip: DocumentAccessListDto =
            serde_json::from_value(access_json.clone()).expect("roundtrip access list");
        assert_eq!(access_roundtrip, access_list);
        assert!(access_json.get("access_token").is_none());
        assert!(access_json.get("dek").is_none());

        let share_resp = ShareDocumentResponseDto {
            workspace_id: "ws_alpha".to_owned(),
            resource_id: "res_doc_1".to_owned(),
            recipient_user_id: "usr_bob".to_owned(),
            role: "editor".to_owned(),
            key_version: 2,
            shared_envelopes: 2,
            pq_protected_devices: 1,
            classical_devices: 1,
        };
        let share_json = serde_json::to_value(&share_resp).expect("serialize share resp");
        let share_roundtrip: ShareDocumentResponseDto =
            serde_json::from_value(share_json).expect("roundtrip share resp");
        assert_eq!(share_roundtrip, share_resp);

        let revoke_without_inherited = RevokeDocumentAccessResponseDto {
            workspace_id: "ws_alpha".to_owned(),
            resource_id: "res_doc_1".to_owned(),
            recipient_user_id: "usr_bob".to_owned(),
            revoked: true,
            revoked_envelopes: 2,
            has_inherited_workspace_role: false,
            inherited_workspace_role: None,
        };
        let revoke_without_json =
            serde_json::to_value(&revoke_without_inherited).expect("serialize revoke no inherited");
        assert!(
            revoke_without_json
                .get("inherited_workspace_role")
                .is_none()
        );
        assert_eq!(
            revoke_without_json["has_inherited_workspace_role"],
            serde_json::json!(false)
        );

        let revoke_with_inherited = RevokeDocumentAccessResponseDto {
            workspace_id: "ws_alpha".to_owned(),
            resource_id: "res_doc_1".to_owned(),
            recipient_user_id: "usr_carol".to_owned(),
            revoked: true,
            revoked_envelopes: 1,
            has_inherited_workspace_role: true,
            inherited_workspace_role: Some("viewer".to_owned()),
        };
        let revoke_with_json =
            serde_json::to_value(&revoke_with_inherited).expect("serialize revoke inherited");
        assert_eq!(
            revoke_with_json["has_inherited_workspace_role"],
            serde_json::json!(true)
        );
        assert_eq!(
            revoke_with_json["inherited_workspace_role"],
            serde_json::json!("viewer")
        );
        let revoke_roundtrip: RevokeDocumentAccessResponseDto =
            serde_json::from_value(revoke_with_json).expect("roundtrip revoke resp");
        assert_eq!(revoke_roundtrip, revoke_with_inherited);
    }

    #[test]
    fn story_183_request_dtos_reject_passphrase_and_unknown_fields() {
        use crate::workspace_keys::{
            ListAccountDevicesRequest, RevokeAccountDeviceRequest, RotateWorkspaceWkekRequest,
        };

        // Minimal + full valid payloads deserialize cleanly.
        let min_rot: RotateWorkspaceWkekRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_alpha"}"#).expect("minimal rotate");
        assert_eq!(min_rot.workspace_id, "ws_alpha");
        assert!(!min_rot.require_pq);
        assert!(min_rot.device_id.is_none());
        assert!(min_rot.expected_session_id.is_none());

        let sid = Uuid::new_v4();
        let full_rot: RotateWorkspaceWkekRequest = serde_json::from_str(&format!(
            r#"{{"workspace_id":"ws_alpha","require_pq":true,"device_id":"dev_01","expected_session_id":"{sid}"}}"#
        ))
        .expect("full rotate");
        assert!(full_rot.require_pq);
        assert_eq!(full_rot.device_id.as_deref(), Some("dev_01"));
        assert_eq!(full_rot.expected_session_id, Some(sid));

        let null_rot: RotateWorkspaceWkekRequest = serde_json::from_str(
            r#"{"workspace_id":"ws_alpha","device_id":null,"expected_session_id":null}"#,
        )
        .expect("null optionals rotate");
        assert!(null_rot.device_id.is_none());
        assert!(null_rot.expected_session_id.is_none());

        let empty_list: ListAccountDevicesRequest = serde_json::from_str("{}").expect("empty list");
        assert!(empty_list.expected_session_id.is_none());
        let null_list: ListAccountDevicesRequest =
            serde_json::from_str(r#"{"expected_session_id":null}"#).expect("null list");
        assert!(null_list.expected_session_id.is_none());
        let sid_list: ListAccountDevicesRequest =
            serde_json::from_str(&format!(r#"{{"expected_session_id":"{sid}"}}"#))
                .expect("sid list");
        assert_eq!(sid_list.expected_session_id, Some(sid));

        let min_rev: RevokeAccountDeviceRequest =
            serde_json::from_str(r#"{"device_id":"dev_01"}"#).expect("minimal revoke");
        assert_eq!(min_rev.device_id, "dev_01");
        assert!(min_rev.expected_session_id.is_none());

        // `deny_unknown_fields` MUST reject inline `passphrase` and arbitrary unknown keys.
        assert!(
            serde_json::from_str::<RotateWorkspaceWkekRequest>(
                r#"{"workspace_id":"ws_alpha","passphrase":"secret"}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<RotateWorkspaceWkekRequest>(
                r#"{"workspace_id":"ws_alpha","extra":1}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ListAccountDevicesRequest>(r#"{"passphrase":"secret"}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<ListAccountDevicesRequest>(r#"{"unknown":true}"#).is_err());
        assert!(
            serde_json::from_str::<RevokeAccountDeviceRequest>(
                r#"{"device_id":"dev_01","passphrase":"secret"}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<RevokeAccountDeviceRequest>(
                r#"{"device_id":"dev_01","unknown":1}"#,
            )
            .is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn story_183_response_dtos_match_ts_contract_and_contain_no_secrets() {
        use std::collections::BTreeSet;

        use crate::workspace_keys::{
            AccountDeviceSummaryDto, AccountDevicesDto, RevokeAccountDeviceResponseDto,
            RotateWorkspaceWkekResponseDto,
        };

        let ts = DateTime::<Utc>::from_timestamp(1_797_169_800, 0).expect("ts");

        // WorkspaceEntriesDto explicit nullability for F13 fields.
        let entries_dto = WorkspaceEntriesDto {
            workspace_id: "ws_1".to_owned(),
            display_name: "Alpha".to_owned(),
            manifest_revision: 2,
            manifest_blob_id: "blob_1".to_owned(),
            access_mode: CapabilityAccessMode::Editable,
            entries: Vec::new(),
            folders: Vec::new(),
            unindexed_blobs: Vec::new(),
            wk_version: 2,
            wkek_stale: false,
            wkek_stale_reason: None,
            wkek_stale_since: None,
            caller_can_rotate_wkek: true,
            authority_seq: Some(3),
            security_alert_code: None,
        };
        let entries_val = serde_json::to_value(&entries_dto).expect("serialize entries");
        assert_eq!(entries_val["wk_version"], serde_json::json!(2));
        assert_eq!(entries_val["wkek_stale"], serde_json::json!(false));
        assert_eq!(entries_val["wkek_stale_reason"], serde_json::Value::Null);
        assert_eq!(entries_val["wkek_stale_since"], serde_json::Value::Null);
        assert_eq!(
            entries_val["caller_can_rotate_wkek"],
            serde_json::json!(true)
        );
        assert_eq!(entries_val["authority_seq"], serde_json::json!(3));
        assert!(entries_val.get("security_alert_code").is_none());

        // RotateWorkspaceWkekResponseDto exact keys.
        let rot_resp = RotateWorkspaceWkekResponseDto {
            workspace_id: "ws_1".to_owned(),
            previous_wk_version: 1,
            new_wk_version: 2,
            wrapped_device_count: 3,
            recipient_user_count: 2,
            all_pq_hybrid: true,
            wkek_stale: false,
            superseded_manifest_conflict: false,
        };
        let rot_val = serde_json::to_value(&rot_resp).expect("serialize rotate resp");
        let rot_keys: BTreeSet<&str> = rot_val
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            rot_keys,
            BTreeSet::from([
                "all_pq_hybrid",
                "new_wk_version",
                "previous_wk_version",
                "recipient_user_count",
                "wkek_stale",
                "workspace_id",
                "wrapped_device_count",
            ])
        );

        // AccountDevicesDto & AccountDeviceSummaryDto exact non-secret keys + explicit nulls.
        let dev_resp = AccountDevicesDto {
            current_device_id: None,
            devices: vec![AccountDeviceSummaryDto {
                device_id: "dev_1".to_owned(),
                label: None,
                algorithm: "x25519-mlkem768".to_owned(),
                is_post_quantum: true,
                status: "active".to_owned(),
                is_current_device: false,
                enrolled_at: ts,
                revoked_at: None,
                roster_verified: true,
            }],
        };
        let dev_val = serde_json::to_value(&dev_resp).expect("serialize devices");
        assert_eq!(dev_val["current_device_id"], serde_json::Value::Null);
        let item_obj = dev_val["devices"][0].as_object().expect("item object");
        let item_keys: BTreeSet<&str> = item_obj.keys().map(String::as_str).collect();
        assert_eq!(
            item_keys,
            BTreeSet::from([
                "algorithm",
                "device_id",
                "enrolled_at",
                "is_current_device",
                "is_post_quantum",
                "label",
                "revoked_at",
                "roster_verified",
                "status",
            ])
        );
        assert_eq!(item_obj["label"], serde_json::Value::Null);
        assert_eq!(item_obj["revoked_at"], serde_json::Value::Null);
        assert_eq!(item_obj["roster_verified"], serde_json::json!(true));

        // RevokeAccountDeviceResponseDto exact keys.
        let rev_resp = RevokeAccountDeviceResponseDto {
            device_id: "dev_1".to_owned(),
            status: "revoked".to_owned(),
            revoked_at: ts,
            revoked_envelopes: 4,
            affected_stale_workspace_ids: vec!["ws_1".to_owned()],
            revoked_current_device: true,
        };
        let rev_val = serde_json::to_value(&rev_resp).expect("serialize revoke resp");
        let rev_keys: BTreeSet<&str> = rev_val
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            rev_keys,
            BTreeSet::from([
                "affected_stale_workspace_ids",
                "device_id",
                "revoked_at",
                "revoked_current_device",
                "revoked_envelopes",
                "status",
            ])
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn story_194_edit_lease_dtos_deny_unknown_fields_and_omit_secrets() {
        use std::collections::BTreeSet;

        use crate::edit_lease::{
            AcquireDocumentEditLeaseRequest, DocumentEditLeaseDto, ListWorkspaceEditLeasesRequest,
            ReleaseDocumentEditLeaseRequest, ReleaseDocumentEditLeaseResponseDto,
            WorkspaceEditLeaseEntryDto, WorkspaceEditLeasesDto,
        };
        use crate::editor_io::EditorIoOpenRequest;
        use crate::lok_bridge::LokOpenDocumentRequest;

        let sid = Uuid::new_v4();

        // Backwards-compatible defaults for `read_only` & `skip_edit_lease`.
        let open_legacy: OpenDocumentSessionRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_1","resource_id":"res_1"}"#)
                .expect("legacy open req");
        assert!(!open_legacy.read_only);
        assert!(!open_legacy.skip_edit_lease);

        let editor_legacy: EditorIoOpenRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_1","resource_id":"res_1"}"#)
                .expect("legacy editor io req");
        assert!(!editor_legacy.read_only);
        assert!(!editor_legacy.skip_edit_lease);

        let lok_legacy: LokOpenDocumentRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_1","resource_id":"res_1"}"#)
                .expect("legacy lok req");
        assert!(!lok_legacy.read_only);
        assert!(!lok_legacy.skip_edit_lease);

        // Valid minimal + full edit-lease request payloads.
        let acq_min: AcquireDocumentEditLeaseRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_1","resource_id":"res_1"}"#)
                .expect("acquire min");
        assert!(acq_min.ttl_secs.is_none());
        assert!(acq_min.expected_session_id.is_none());

        let acq_full: AcquireDocumentEditLeaseRequest = serde_json::from_str(&format!(
            r#"{{"workspace_id":"ws_1","resource_id":"res_1","ttl_secs":120,"expected_session_id":"{sid}"}}"#
        ))
        .expect("acquire full");
        assert_eq!(acq_full.ttl_secs, Some(120));
        assert_eq!(acq_full.expected_session_id, Some(sid));
        assert!(format!("{acq_full:?}").contains("AcquireDocumentEditLeaseRequest"));

        let rel_min: ReleaseDocumentEditLeaseRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_1","resource_id":"res_1"}"#)
                .expect("release min");
        assert!(!rel_min.force);
        assert!(rel_min.expected_session_id.is_none());

        let rel_force: ReleaseDocumentEditLeaseRequest = serde_json::from_str(&format!(
            r#"{{"workspace_id":"ws_1","resource_id":"res_1","force":true,"expected_session_id":"{sid}"}}"#
        ))
        .expect("release force");
        assert!(rel_force.force);
        assert_eq!(rel_force.expected_session_id, Some(sid));
        assert!(format!("{rel_force:?}").contains("ReleaseDocumentEditLeaseRequest"));

        let list_min: ListWorkspaceEditLeasesRequest =
            serde_json::from_str(r#"{"workspace_id":"ws_1"}"#).expect("list min");
        assert!(list_min.limit.is_none());
        assert!(list_min.expected_session_id.is_none());
        assert!(format!("{list_min:?}").contains("ListWorkspaceEditLeasesRequest"));

        // `deny_unknown_fields` MUST reject inline `passphrase` and extra keys on all 3 requests.
        assert!(
            serde_json::from_str::<AcquireDocumentEditLeaseRequest>(
                r#"{"workspace_id":"ws_1","resource_id":"res_1","passphrase":"secret"}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<AcquireDocumentEditLeaseRequest>(
                r#"{"workspace_id":"ws_1","resource_id":"res_1","extra":true}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ReleaseDocumentEditLeaseRequest>(
                r#"{"workspace_id":"ws_1","resource_id":"res_1","passphrase":"secret"}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ReleaseDocumentEditLeaseRequest>(
                r#"{"workspace_id":"ws_1","resource_id":"res_1","unknown":1}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ListWorkspaceEditLeasesRequest>(
                r#"{"workspace_id":"ws_1","passphrase":"secret"}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ListWorkspaceEditLeasesRequest>(
                r#"{"workspace_id":"ws_1","unknown":1}"#,
            )
            .is_err()
        );

        // Response DTOs MUST NEVER contain `lease_token` or `holder_device_id`.
        let ts = DateTime::<Utc>::from_timestamp(1_797_169_800, 0).expect("ts");
        let lease_dto = DocumentEditLeaseDto {
            acquired: true,
            workspace_id: "ws_1".to_owned(),
            resource_id: "res_1".to_owned(),
            holder_user_id: "usr_alice".to_owned(),
            is_self: true,
            acquired_at: ts,
            expires_at: ts + chrono::Duration::seconds(120),
        };
        let lease_val = serde_json::to_value(&lease_dto).expect("serialize lease dto");
        let lease_keys: BTreeSet<&str> = lease_val
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            lease_keys,
            BTreeSet::from([
                "acquired",
                "acquired_at",
                "expires_at",
                "holder_user_id",
                "is_self",
                "resource_id",
                "workspace_id",
            ])
        );
        assert!(lease_val.get("lease_token").is_none());
        assert!(lease_val.get("holder_device_id").is_none());

        let list_dto = WorkspaceEditLeasesDto {
            workspace_id: "ws_1".to_owned(),
            leases: vec![WorkspaceEditLeaseEntryDto {
                resource_id: "res_1".to_owned(),
                holder_user_id: "usr_bob".to_owned(),
                is_self: false,
                acquired_at: ts,
                expires_at: ts + chrono::Duration::seconds(120),
            }],
            truncated: false,
        };
        let list_val = serde_json::to_value(&list_dto).expect("serialize list dto");
        let entry_keys: BTreeSet<&str> = list_val["leases"][0]
            .as_object()
            .expect("entry object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            entry_keys,
            BTreeSet::from([
                "acquired_at",
                "expires_at",
                "holder_user_id",
                "is_self",
                "resource_id",
            ])
        );

        let rel_dto = ReleaseDocumentEditLeaseResponseDto {
            released: true,
            forced: true,
            workspace_id: "ws_1".to_owned(),
            resource_id: "res_1".to_owned(),
            previous_holder_user_id: Some("usr_bob".to_owned()),
        };
        let rel_val = serde_json::to_value(&rel_dto).expect("serialize release dto");
        let rel_keys: BTreeSet<&str> = rel_val
            .as_object()
            .expect("rel object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            rel_keys,
            BTreeSet::from([
                "forced",
                "previous_holder_user_id",
                "released",
                "resource_id",
                "workspace_id",
            ])
        );
    }
}
