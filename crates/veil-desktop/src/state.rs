//! Rust-side zero-knowledge application state, active document session registry,
//! and deterministic memory-hygiene lifecycle coordination for `veil-desktop`.
//!
//! # Zero-Knowledge & Memory Hygiene Guarantees
//! - All bearer/refresh/step-up tokens live **strictly** inside a
//!   [`SharedSecretHandle<LocalSession>`] tracked by [`DesktopAppState::session_registry`]
//!   in RAM. `veil-desktop` NEVER writes plaintext session tokens to `session.json` on disk,
//!   ensuring zero live tokens linger on disk after lock, window close, or exit.
//! - All decrypted document plaintexts ([`ZeroizingPlaintext`]) and [`DocumentMetadata`]
//!   live strictly inside per-document [`ActiveDocumentSession`] records owned by
//!   [`DesktopAppState`] and tracked by dedicated [`PurgeRegistry`] instances.
//! - Keystore passphrases, unlocked X25519 [`ClientKeyPair`]s, WKEKs, and DEKs are
//!   registered in scoped [`PurgeRegistry`] instances with RAII [`ScopedFileCloseGuard`]s
//!   that unconditionally invoke [`PurgeRegistry::on_file_close()`] on every return path.
//! - All session mutations enforce strict lock ordering (`session` -> `active_documents`)
//!   and `expected_session_id` continuity checks across `.await` boundaries so no
//!   in-flight `verify_totp`, `list_workspace_entries`, or `open_document_session` can
//!   ever resurrect credentials, leak post-lock metadata, or attach documents to another user.
//! - Window close, app exit, logout, and session lock immediately invoke
//!   [`PurgeRegistry::on_file_close()`] across every open document session and scrub
//!   all active session secret handles.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use veil_cli::envelope_codec::{
    WORKSPACE_MANIFEST_AAD_CONTEXT, WORKSPACE_MANIFEST_RESOURCE_ID, find_active_device_envelope,
    manifest_resource_attr_key, unwrap_file_dek_from_server, unwrap_workspace_key_from_server,
};
use veil_cli::{
    CapabilityAccessMode, CliClock, EncryptedDeviceKeystore, LocalSession, SESSION_SCHEMA_VERSION,
    SecretText, SessionProfileDto, SessionStore, VeilApiClient, WorkspaceStateStore,
    ephemeral_retrieve_verified,
};
use veil_core::{ClientEnvironmentConfig, DeviceId, ResourceId, WorkspaceId};
use veil_crypto::{
    CipherSuite, ClientKeyPair, DocumentMetadata, ENVELOPE_FORMAT_VERSION,
    EncryptedWorkspaceManifest, KdfParams, MemoryLockPolicy, OpaqueBlobName, PayloadKey,
    PurgeRegistry, SealedBlob, SharedSecretHandle, TerminationPurgeGuard, WorkspaceManifest,
    ZeroizingPlaintext,
};
use veil_storage::{
    BlobAddress, BlobHydrationState, BlobId, BlobMetadata, NEXTCLOUD_VEIL_ROOT_DIR,
    NextcloudSyncBackend, NextcloudSyncConfig, StorageBackend, VersionToken,
};

use crate::display_protection::DisplayProtectionManager;
use crate::error::DesktopError;
use crate::ipc::{
    AppStatusDto, CloseDocumentSessionResponseDto, ListWorkspaceEntriesRequest,
    LockSessionResponseDto, LoginRequest, LogoutResponseDto, OpenDocumentSessionDto,
    OpenDocumentSessionRequest, SessionStateDto, VerifyTotpRequest, WorkspaceEntriesDto,
    WorkspaceEntryDto,
};
use crate::security::validate_embedded_security_configs;
use crate::watermark::WatermarkState;

/// Session lifecycle state exposed safely to the `WebView` UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycleStatus {
    /// No active authenticated session in Rust memory.
    Unauthenticated,
    /// Password verified; awaiting mandatory RFC 6238 TOTP code before unlocking workspace access.
    PendingTotp,
    /// Authenticated session active in Rust memory.
    Authenticated,
    /// Session explicitly locked; all document sessions and secret tokens have been purged.
    Locked,
}

/// Summary returned by lifecycle purge triggers (`window_close`, `app_exit`, `lock`, `logout`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeSummary {
    /// Number of open Rust-side document sessions closed and zeroized.
    pub purged_document_sessions: usize,
    /// Total number of [`veil_crypto::Purgeable`] targets scrubbed across registries.
    pub purged_secret_targets: usize,
}

/// Non-secret local opaque workspace discovery record (never stores plaintext names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalDiscoveredWorkspace {
    /// Opaque workspace identifier (`ws_<uuid-v4>` or `ws_<64-hex>`).
    pub workspace_id: String,
    /// Discovery origin (`workspace_state`, `sync_root`, or `workspace_state+sync_root`).
    pub source: String,
    /// Optional opaque manifest blob identifier recorded in local workspace state.
    pub manifest_blob_id: Option<String>,
    /// Optional UTC mount timestamp recorded in local workspace state.
    pub mounted_at: Option<DateTime<Utc>>,
}

/// Runtime configuration for [`DesktopAppState`].
#[derive(Debug, Clone)]
pub struct DesktopRuntimeConfig {
    /// Base URL of the Veil Orchestration Server.
    pub server_url: String,
    /// Base URL of the Nextcloud storage endpoint (for status display).
    pub nextcloud_url: String,
    /// Owner-only directory storing capability pins and encrypted device keystores.
    pub config_dir: PathBuf,
    /// Optional local Nextcloud sync root housing `/Veil/<opaque-workspace-id>/<opaque-blob-id>`.
    pub sync_root: Option<PathBuf>,
    /// Optional explicit 64-hex SHA-256 fingerprint pin for the server's Ed25519 capability key.
    pub pinned_capability_key_fingerprint: Option<String>,
    /// Argon2id parameters used for keystore operations.
    pub kdf_params: KdfParams,
}

impl DesktopRuntimeConfig {
    /// Resolves desktop configuration from standard `VEIL_*` environment variables,
    /// falling back to isolated loopback development defaults.
    pub fn from_env() -> Result<Self, DesktopError> {
        let env_cfg = ClientEnvironmentConfig::from_env();
        let sync_root = std::env::var("VEIL_SYNC_ROOT")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .or(env_cfg.nextcloud_sync_dir);
        let config_dir = SessionStore::default_config_dir()?;
        let pinned_capability_key_fingerprint =
            std::env::var("VEIL_SERVER_CAPABILITY_KEY_FINGERPRINT")
                .ok()
                .filter(|v| !v.trim().is_empty());

        Ok(Self {
            server_url: env_cfg.server_url,
            nextcloud_url: env_cfg.nextcloud_url,
            config_dir,
            sync_root,
            pinned_capability_key_fingerprint,
            kdf_params: KdfParams::owasp_recommended(),
        })
    }
}

/// RAII scope guard that unconditionally triggers [`PurgeRegistry::on_file_close`]
/// on drop so ephemeral passphrases, keypairs, WKEKs, DEKs, and working session
/// copies are scrubbed even on early error returns.
struct ScopedFileCloseGuard {
    registry: PurgeRegistry,
}

impl ScopedFileCloseGuard {
    fn new(registry: PurgeRegistry) -> Self {
        Self { registry }
    }
}

impl Drop for ScopedFileCloseGuard {
    fn drop(&mut self) {
        let _ = self.registry.on_file_close();
    }
}

/// Rust-side active document session holding swap-pinned decrypted plaintext and
/// metadata strictly inside a dedicated [`PurgeRegistry`].
struct ActiveDocumentSession {
    summary: OpenDocumentSessionDto,
    blob_version: VersionToken,
    doc_registry: PurgeRegistry,
    _metadata_handle: SharedSecretHandle<DocumentMetadata>,
    _plaintext_handle: SharedSecretHandle<ZeroizingPlaintext>,
}

/// Scoped non-leaking snapshot of an active editable document prepared for atomic save/rotation.
pub(crate) struct EditableSaveSnapshot {
    pub(crate) session_handle: SharedSecretHandle<LocalSession>,
    pub(crate) expected_session_id: Uuid,
    pub(crate) summary: OpenDocumentSessionDto,
    pub(crate) expected_blob_version: VersionToken,
    pub(crate) metadata_handle: SharedSecretHandle<DocumentMetadata>,
    pub(crate) initial_switch_epoch: u64,
}

/// Updated metadata and swap-pinned plaintext committed back into [`ActiveDocumentSession`]
/// after an atomic storage save or key rotation completes.
pub(crate) struct SavedDocumentCommit {
    pub(crate) opaque_blob_id: String,
    pub(crate) blob_version: VersionToken,
    pub(crate) key_version: u32,
    pub(crate) cipher_suite: String,
    pub(crate) metadata: DocumentMetadata,
    pub(crate) plaintext: ZeroizingPlaintext,
    pub(crate) plaintext_bytes: u64,
    pub(crate) plaintext_sha256: String,
    pub(crate) claim_expires_at: DateTime<Utc>,
}

impl ActiveDocumentSession {
    fn purge_and_close(&self) -> usize {
        self.doc_registry.on_file_close().purged_targets
    }
}

impl Drop for ActiveDocumentSession {
    fn drop(&mut self) {
        let _ = self.doc_registry.on_file_close();
    }
}

impl fmt::Debug for ActiveDocumentSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveDocumentSession")
            .field("document_session_id", &self.summary.document_session_id)
            .field("workspace_id", &self.summary.workspace_id)
            .field("resource_id", &self.summary.resource_id)
            .field("access_mode", &self.summary.access_mode)
            .field("plaintext", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Internal session state slot protected by a short-lived `Mutex` (never held across `.await`).
enum SessionSlot {
    Unauthenticated,
    PendingTotp {
        handle: SharedSecretHandle<LocalSession>,
        user_id: String,
        username: String,
        session_id: Uuid,
        role: String,
        totp_enrolled: bool,
        access_expires_at: DateTime<Utc>,
        active_device_id: Option<String>,
    },
    Authenticated {
        handle: SharedSecretHandle<LocalSession>,
        user_id: String,
        username: String,
        session_id: Uuid,
        role: String,
        totp_enrolled: bool,
        totp_verified: bool,
        access_expires_at: DateTime<Utc>,
        step_up_expires_at: Option<DateTime<Utc>>,
        active_device_id: Option<String>,
    },
    Locked {
        user_id: String,
        username: String,
        role: String,
        totp_enrolled: bool,
        active_device_id: Option<String>,
    },
}

impl SessionSlot {
    fn purge_handle_if_present(&self) {
        match self {
            Self::PendingTotp { handle, .. } | Self::Authenticated { handle, .. } => {
                handle.purge_now();
            }
            Self::Unauthenticated | Self::Locked { .. } => {}
        }
    }

    fn active_device_for_user(&self, target_user_id: &str) -> Option<String> {
        match self {
            Self::PendingTotp {
                user_id,
                active_device_id,
                ..
            }
            | Self::Authenticated {
                user_id,
                active_device_id,
                ..
            }
            | Self::Locked {
                user_id,
                active_device_id,
                ..
            } if user_id == target_user_id => active_device_id.clone(),
            _ => None,
        }
    }
}

impl fmt::Debug for SessionSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticated => f.write_str("SessionSlot::Unauthenticated"),
            Self::PendingTotp {
                user_id,
                session_id,
                ..
            } => f
                .debug_struct("SessionSlot::PendingTotp")
                .field("user_id", user_id)
                .field("session_id", session_id)
                .field("tokens", &"[REDACTED]")
                .finish(),
            Self::Authenticated {
                user_id,
                session_id,
                totp_verified,
                ..
            } => f
                .debug_struct("SessionSlot::Authenticated")
                .field("user_id", user_id)
                .field("session_id", session_id)
                .field("totp_verified", totp_verified)
                .field("tokens", &"[REDACTED]")
                .finish(),
            Self::Locked { user_id, .. } => f
                .debug_struct("SessionSlot::Locked")
                .field("user_id", user_id)
                .finish(),
        }
    }
}

/// Callback invoked when active decrypted documents are purged due to
/// display-capture protection loss (returning cleared subsystem record count).
type DocumentLossHook = Arc<dyn Fn() -> usize + Send + Sync>;

/// Callback invoked when a single active document session is closed or purged
/// (single-doc close, workspace switch, expiry, or session teardown), returning
/// the number of cleared subsystem records.
type DocumentCloseHook = Arc<dyn Fn(Uuid) -> usize + Send + Sync>;

/// Active decrypted document sessions plus monotonic workspace-switch epoch,
/// display-protection purge epoch, and active workspace scope protected by
/// `DesktopAppState::active_documents` (always acquired AFTER `DesktopAppState::session`
/// in canonical lock order).
#[derive(Default)]
struct ActiveDocumentsState {
    docs: BTreeMap<Uuid, ActiveDocumentSession>,
    workspace_switch_epoch: u64,
    display_protection_purge_epoch: u64,
    active_workspace_scope: Option<String>,
}

/// Shared Rust-side application state managed by Tauri (`Arc<DesktopAppState>`).
///
/// Owns all cryptographic key lifetimes, RAM-only session tokens, capability pinning,
/// and active in-memory document sessions strictly on the Rust side of IPC.
pub struct DesktopAppState {
    config: DesktopRuntimeConfig,
    api: VeilApiClient,
    store: SessionStore,
    clock: CliClock,
    csp_enforced: bool,
    session_registry: PurgeRegistry,
    _termination_guard: TerminationPurgeGuard,
    session: Mutex<SessionSlot>,
    active_documents: Mutex<ActiveDocumentsState>,
    custom_storage_backend: Mutex<Option<Arc<dyn StorageBackend>>>,
    default_nextcloud_backend: Mutex<Option<Arc<NextcloudSyncBackend>>>,
    display_protection: Mutex<Option<Arc<DisplayProtectionManager>>>,
    watermark_state: Mutex<Arc<WatermarkState>>,
    document_close_hooks: Mutex<Vec<DocumentCloseHook>>,
    document_loss_hooks: Mutex<Vec<DocumentLossHook>>,
}

impl fmt::Debug for DesktopAppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let session_dbg = format!("{:?}", *lock_unpoisoned(&self.session));
        let doc_count = lock_unpoisoned(&self.active_documents).docs.len();
        f.debug_struct("DesktopAppState")
            .field("server_url", &self.config.server_url)
            .field("csp_enforced", &self.csp_enforced)
            .field("session", &session_dbg)
            .field("open_document_sessions", &doc_count)
            .finish_non_exhaustive()
    }
}

impl DesktopAppState {
    /// Constructs a new [`DesktopAppState`] using the system UTC clock and
    /// verifying Veil's embedded hardened CSP & capability configuration.
    pub fn new(config: DesktopRuntimeConfig) -> Result<Self, DesktopError> {
        Self::with_clock(config, Arc::new(Utc::now))
    }

    /// Constructs a new [`DesktopAppState`] with an injectable clock for
    /// deterministic time-sensitive tests (e.g., capability claim expiry).
    pub fn with_clock(config: DesktopRuntimeConfig, clock: CliClock) -> Result<Self, DesktopError> {
        validate_embedded_security_configs()?;
        let api = VeilApiClient::new(&config.server_url)?;
        let store = SessionStore::new(config.config_dir.clone());
        let session_registry = PurgeRegistry::new();
        let termination_guard = session_registry.termination_guard();
        let watermark_state = Arc::new(WatermarkState::new());
        let _watermark_purge_hook = watermark_state.register_purge_hook(&session_registry);

        Ok(Self {
            config,
            api,
            store,
            clock,
            csp_enforced: true,
            session_registry,
            _termination_guard: termination_guard,
            session: Mutex::new(SessionSlot::Unauthenticated),
            active_documents: Mutex::new(ActiveDocumentsState::default()),
            custom_storage_backend: Mutex::new(None),
            default_nextcloud_backend: Mutex::new(None),
            display_protection: Mutex::new(None),
            watermark_state: Mutex::new(watermark_state),
            document_close_hooks: Mutex::new(Vec::new()),
            document_loss_hooks: Mutex::new(Vec::new()),
        })
    }

    /// Returns the shared authoritative [`WatermarkState`] attached to this desktop state.
    #[must_use]
    pub fn watermark_state(&self) -> Arc<WatermarkState> {
        Arc::clone(&lock_unpoisoned(&self.watermark_state))
    }

    /// Replaces the shared [`WatermarkState`] (for deterministic TTL testing) and registers
    /// its [`PurgeRegistry`] cleanup hook on this state's session registry.
    pub fn attach_watermark_state(&self, watermark: Arc<WatermarkState>) {
        let _hook = watermark.register_purge_hook(&self.session_registry);
        *lock_unpoisoned(&self.watermark_state) = watermark;
    }

    /// Registers a subsystem cleanup hook invoked whenever an individual active document
    /// session is closed or purged (single-doc close, workspace switch, expiry, or teardown).
    ///
    /// Hooks are strictly invoked AFTER releasing `DesktopAppState::session` and
    /// `DesktopAppState::active_documents` locks.
    pub fn register_document_close_hook<F>(&self, hook: F)
    where
        F: Fn(Uuid) -> usize + Send + Sync + 'static,
    {
        lock_unpoisoned(&self.document_close_hooks).push(Arc::new(hook));
    }

    /// Returns the current UTC timestamp from the configured clock.
    #[must_use]
    pub fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    /// Returns a clone of the session-scoped [`PurgeRegistry`] (useful for registering
    /// lifecycle hooks or verifying teardown zeroization in integration tests).
    #[must_use]
    pub fn session_purge_registry(&self) -> PurgeRegistry {
        self.session_registry.clone()
    }

    /// Returns the current count of open Rust-side in-memory document sessions.
    #[must_use]
    pub fn open_document_session_count(&self) -> usize {
        lock_unpoisoned(&self.active_documents).docs.len()
    }

    /// Returns non-secret desktop runtime and security posture metadata (`app_status`).
    #[must_use]
    pub fn app_status(&self) -> AppStatusDto {
        AppStatusDto {
            desktop_version: env!("CARGO_PKG_VERSION").to_owned(),
            core_version: veil_core::core_version().to_owned(),
            envelope_format_version: ENVELOPE_FORMAT_VERSION,
            cipher_suites: vec![
                CipherSuite::Aes256Gcm.as_str().to_owned(),
                CipherSuite::ChaCha20Poly1305.as_str().to_owned(),
            ],
            server_url: self.api.base_url().to_owned(),
            nextcloud_url: self.config.nextcloud_url.clone(),
            sync_root_configured: self.config.sync_root.is_some(),
            platform: std::env::consts::OS.to_owned(),
            csp_enforced: self.csp_enforced,
            open_document_sessions: self.open_document_session_count(),
        }
    }

    /// Returns the current non-secret session lifecycle snapshot (`session_state`).
    #[must_use]
    pub fn session_state(&self) -> SessionStateDto {
        let now = self.now();
        // Acquire `session` -> `active_documents` in canonical lock order for a consistent snapshot.
        let slot = lock_unpoisoned(&self.session);
        let open_document_sessions: Vec<OpenDocumentSessionDto> =
            lock_unpoisoned(&self.active_documents)
                .docs
                .values()
                .map(|doc| doc.summary.clone())
                .collect();

        match &*slot {
            SessionSlot::Unauthenticated => SessionStateDto {
                status: SessionLifecycleStatus::Unauthenticated,
                server_url: self.api.base_url().to_owned(),
                user_id: None,
                username: None,
                session_id: None,
                role: None,
                totp_enrolled: false,
                totp_verified: false,
                step_up_valid: false,
                access_expires_at: None,
                step_up_expires_at: None,
                active_device_id: None,
                open_document_sessions,
            },
            SessionSlot::PendingTotp {
                user_id,
                username,
                session_id,
                role,
                totp_enrolled,
                access_expires_at,
                active_device_id,
                ..
            } => SessionStateDto {
                status: SessionLifecycleStatus::PendingTotp,
                server_url: self.api.base_url().to_owned(),
                user_id: Some(user_id.clone()),
                username: Some(username.clone()),
                session_id: Some(*session_id),
                role: Some(role.clone()),
                totp_enrolled: *totp_enrolled,
                totp_verified: false,
                step_up_valid: false,
                access_expires_at: Some(*access_expires_at),
                step_up_expires_at: None,
                active_device_id: active_device_id.clone(),
                open_document_sessions,
            },
            SessionSlot::Authenticated {
                user_id,
                username,
                session_id,
                role,
                totp_enrolled,
                totp_verified,
                access_expires_at,
                step_up_expires_at,
                active_device_id,
                ..
            } => {
                let step_up_valid = step_up_expires_at.is_some_and(|exp| exp > now);
                SessionStateDto {
                    status: SessionLifecycleStatus::Authenticated,
                    server_url: self.api.base_url().to_owned(),
                    user_id: Some(user_id.clone()),
                    username: Some(username.clone()),
                    session_id: Some(*session_id),
                    role: Some(role.clone()),
                    totp_enrolled: *totp_enrolled,
                    totp_verified: *totp_verified,
                    step_up_valid,
                    access_expires_at: Some(*access_expires_at),
                    step_up_expires_at: *step_up_expires_at,
                    active_device_id: active_device_id.clone(),
                    open_document_sessions,
                }
            }
            SessionSlot::Locked {
                user_id,
                username,
                role,
                totp_enrolled,
                active_device_id,
            } => SessionStateDto {
                status: SessionLifecycleStatus::Locked,
                server_url: self.api.base_url().to_owned(),
                user_id: Some(user_id.clone()),
                username: Some(username.clone()),
                session_id: None,
                role: Some(role.clone()),
                totp_enrolled: *totp_enrolled,
                totp_verified: false,
                step_up_valid: false,
                access_expires_at: None,
                step_up_expires_at: None,
                active_device_id: active_device_id.clone(),
                open_document_sessions,
            },
        }
    }

    /// Authenticates against `veil-server` (`login`), keeping all issued session
    /// tokens strictly in [`PurgeRegistry`]-managed RAM (never persisted to `session.json`).
    ///
    /// Purges the caller's password and optional inline TOTP code immediately after
    /// the HTTP exchange. When `totp_enrolled == true` and no inline `totp_code` is
    /// provided, stores the unverified session strictly in Rust `PendingTotp` state
    /// (blocking all workspace/document IPC commands until `verify_totp` succeeds).
    #[allow(clippy::too_many_lines)]
    pub async fn login(&self, mut request: LoginRequest) -> Result<SessionStateDto, DesktopError> {
        let email = request.email.trim().to_owned();
        if email.is_empty() {
            request.password.purge();
            if let Some(code) = request.totp_code.as_mut() {
                code.purge();
            }
            return Err(DesktopError::InvalidInput(
                "email must not be empty".to_owned(),
            ));
        }
        if request.password.is_empty() {
            request.password.purge();
            if let Some(code) = request.totp_code.as_mut() {
                code.purge();
            }
            return Err(DesktopError::InvalidInput(
                "password must not be empty".to_owned(),
            ));
        }

        let login_res = self.api.login(&email, &request.password).await;
        request.password.purge();
        let issued = match login_res {
            Ok(resp) => resp,
            Err(err) => {
                if let Some(code) = request.totp_code.as_mut() {
                    code.purge();
                }
                return Err(err.into());
            }
        };

        let active_device_id = self.discover_active_device_id(&issued.user_id);

        let mut local_session = LocalSession {
            version: SESSION_SCHEMA_VERSION,
            server_url: self.api.base_url().to_owned(),
            user_id: issued.user_id,
            username: email.to_ascii_lowercase(),
            session_id: issued.session_id,
            role: issued.role,
            access_token: issued.access_token,
            refresh_token: issued.refresh_token,
            access_expires_at: issued.access_expires_at,
            refresh_expires_at: issued.refresh_expires_at,
            totp_enrolled: issued.totp_enrolled,
            step_up_token: None,
            step_up_verified_at: None,
            step_up_expires_at: None,
            active_device_id,
        };

        let mut inline_totp = request.totp_code.take().map(|c| c.trimmed());
        if local_session.totp_enrolled {
            if let Some(mut code) = inline_totp.take().filter(|c| !c.is_empty()) {
                let verify_res = self
                    .api
                    .totp_verify(&local_session.access_token, &code)
                    .await;
                code.purge();
                match verify_res {
                    Ok(assertion) => {
                        local_session.totp_enrolled = assertion.totp_confirmed;
                        local_session.step_up_token = Some(assertion.step_up_token);
                        local_session.step_up_verified_at = Some(assertion.verified_at);
                        local_session.step_up_expires_at = Some(assertion.expires_at);
                    }
                    Err(err) => {
                        let _ = self.api.logout(&local_session.access_token).await;
                        local_session.purge();
                        return Err(err.into());
                    }
                }
            } else {
                // Two-step desktop MFA login: keep session in PendingTotp until verify_totp succeeds.
                let user_id = local_session.user_id.clone();
                let username = local_session.username.clone();
                let session_id = local_session.session_id;
                let role = local_session.role.clone();
                let totp_enrolled = local_session.totp_enrolled;
                let access_expires_at = local_session.access_expires_at;
                let active_device_id = local_session.active_device_id.clone();
                self.commit_login_session_slot(local_session, |handle| SessionSlot::PendingTotp {
                    handle,
                    user_id: user_id.clone(),
                    username,
                    session_id,
                    role,
                    totp_enrolled,
                    access_expires_at,
                    active_device_id,
                });

                tracing::info!(
                    user_id = %user_id,
                    "login password verified; awaiting TOTP MFA verification"
                );
                return Ok(self.session_state());
            }
        } else if let Some(mut unused_code) = inline_totp.take() {
            unused_code.purge();
        }

        // Keep desktop session tokens strictly in PurgeRegistry-managed RAM (never written to disk).
        let totp_verified = local_session.step_up_token.is_some();
        let user_id = local_session.user_id.clone();
        let username = local_session.username.clone();
        let session_id = local_session.session_id;
        let role = local_session.role.clone();
        let totp_enrolled = local_session.totp_enrolled;
        let access_expires_at = local_session.access_expires_at;
        let step_up_expires_at = local_session.step_up_expires_at;
        let active_device_id = local_session.active_device_id.clone();
        self.commit_login_session_slot(local_session, |handle| SessionSlot::Authenticated {
            handle,
            user_id: user_id.clone(),
            username,
            session_id,
            role,
            totp_enrolled,
            totp_verified,
            access_expires_at,
            step_up_expires_at,
            active_device_id,
        });

        tracing::info!(
            user_id = %user_id,
            session_id = %session_id,
            totp_verified = totp_verified,
            "desktop session authenticated in RAM"
        );
        Ok(self.session_state())
    }

    /// Verifies a live RFC 6238 TOTP code (`verify_totp`), either promoting a
    /// `PendingTotp` session to `Authenticated` or refreshing the step-up assertion
    /// of an already `Authenticated` session.
    ///
    /// Enforces session-continuity checking under `self.session` before committing the
    /// refreshed in-memory handle so concurrent `lock_session`, `logout`, window close,
    /// or exit can never resurrect revoked or locked credentials.
    #[allow(clippy::too_many_lines)]
    pub async fn verify_totp(
        &self,
        mut request: VerifyTotpRequest,
    ) -> Result<SessionStateDto, DesktopError> {
        let mut code = request.code.trimmed();
        request.code.purge();
        if code.is_empty() {
            code.purge();
            return Err(DesktopError::InvalidInput(
                "TOTP verification code must not be empty".to_owned(),
            ));
        }

        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());

        let (session_copy, expected_session_id) = {
            let slot = lock_unpoisoned(&self.session);
            match &*slot {
                SessionSlot::Unauthenticated => {
                    code.purge();
                    return Err(DesktopError::NotAuthenticated(
                        "no active desktop session; log in first".to_owned(),
                    ));
                }
                SessionSlot::Locked { .. } => {
                    code.purge();
                    return Err(DesktopError::SessionLocked(
                        "session is locked; log in again to unlock".to_owned(),
                    ));
                }
                SessionSlot::PendingTotp {
                    handle, session_id, ..
                }
                | SessionSlot::Authenticated {
                    handle, session_id, ..
                } => {
                    let cloned = handle.with_lock(|v| v.clone());
                    (op_registry.register_secret(cloned), *session_id)
                }
            }
        };

        let access_token = session_copy.with_lock(|s| s.access_token.clone());
        let access_token_handle = op_registry.register_secret(access_token);
        let verify_res = {
            let token_snapshot = access_token_handle.with_lock(|v| v.clone());
            let res = self.api.totp_verify(&token_snapshot, &code).await;
            drop(token_snapshot);
            res
        };
        code.purge();
        access_token_handle.purge_now();
        let assertion = verify_res?;

        let updated_session = session_copy.with_lock(|s| {
            let mut next = s.clone();
            next.totp_enrolled = assertion.totp_confirmed;
            next.step_up_token = Some(assertion.step_up_token.clone());
            next.step_up_verified_at = Some(assertion.verified_at);
            next.step_up_expires_at = Some(assertion.expires_at);
            next
        });
        session_copy.purge_now();

        let user_id = updated_session.user_id.clone();
        let username = updated_session.username.clone();
        let session_id = updated_session.session_id;
        let role = updated_session.role.clone();
        let totp_enrolled = updated_session.totp_enrolled;
        let access_expires_at = updated_session.access_expires_at;
        let step_up_expires_at = updated_session.step_up_expires_at;
        let active_device_id = updated_session.active_device_id.clone();
        let new_handle = self.session_registry.register_secret(updated_session);

        // Verify session continuity under `self.session` BEFORE committing the handle
        // (and never write tokens to disk).
        let mut slot = lock_unpoisoned(&self.session);
        let current_matches = match &*slot {
            SessionSlot::PendingTotp {
                session_id: cur, ..
            }
            | SessionSlot::Authenticated {
                session_id: cur, ..
            } => *cur == expected_session_id,
            SessionSlot::Unauthenticated | SessionSlot::Locked { .. } => false,
        };
        if !current_matches {
            new_handle.purge_now();
            return Err(DesktopError::SessionLocked(
                "session state changed while verifying TOTP; please authenticate again".to_owned(),
            ));
        }

        slot.purge_handle_if_present();
        *slot = SessionSlot::Authenticated {
            handle: new_handle,
            user_id: user_id.clone(),
            username,
            session_id,
            role,
            totp_enrolled,
            totp_verified: true,
            access_expires_at,
            step_up_expires_at,
            active_device_id,
        };
        drop(slot);

        tracing::info!(
            user_id = %user_id,
            session_id = %session_id,
            "verified TOTP step-up assertion in RAM"
        );
        Ok(self.session_state())
    }

    /// Atomically clears the active session, purges all open document sessions,
    /// revokes the active server session, and scrubs all in-memory tokens (`logout`).
    pub async fn logout(&self) -> Result<LogoutResponseDto, DesktopError> {
        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());

        // Atomically transition `session` -> `Unauthenticated` and drain `active_documents`
        // under canonical lock order (`session` -> `active_documents`).
        let (token_for_revoke, had_local_session, drained_docs) = {
            let mut slot = lock_unpoisoned(&self.session);
            let (extracted, had_session) = match &*slot {
                SessionSlot::PendingTotp { handle, .. }
                | SessionSlot::Authenticated { handle, .. } => {
                    let tok = handle.with_lock(|s| s.access_token.clone());
                    handle.purge_now();
                    (Some(op_registry.register_secret(tok)), true)
                }
                SessionSlot::Locked { .. } => (None, true),
                SessionSlot::Unauthenticated => (None, false),
            };
            *slot = SessionSlot::Unauthenticated;
            let mut docs = lock_unpoisoned(&self.active_documents);
            let drained = drain_active_documents_locked(&mut docs);
            (extracted, had_session, drained)
        };

        let doc_purge = self.purge_drained_documents(drained_docs);
        // Immediately purge all registered session-scoped secrets and trigger subsystem
        // teardown hooks (including active sync watchers) BEFORE awaiting remote HTTP I/O.
        // `token_for_revoke` is tracked in `op_registry`, so remote revocation still runs.
        let session_report = self.session_registry.on_file_close();

        let session_revoked = if let Some(tok_handle) = token_for_revoke {
            let tok = tok_handle.with_lock(|v| v.clone());
            let res = self.api.logout(&tok).await;
            drop(tok);
            tok_handle.purge_now();
            match res {
                Ok(()) => true,
                Err(veil_cli::CliError::Server { status: 401, .. }) => false,
                Err(err) => {
                    return Err(err.into());
                }
            }
        } else {
            false
        };

        tracing::info!(
            session_revoked = session_revoked,
            purged_document_sessions = doc_purge.purged_document_sessions,
            "logged out and purged all desktop session memory"
        );

        Ok(LogoutResponseDto {
            session_revoked,
            local_session_cleared: had_local_session,
            purged_document_sessions: doc_purge.purged_document_sessions,
            purged_secret_targets: doc_purge.purged_secret_targets + session_report.purged_targets,
        })
    }

    /// Immediately purges all open document sessions and in-memory session tokens
    /// without revoking the remote account, transitioning into `Locked` (`lock_session`).
    #[must_use]
    pub fn lock_session(&self) -> LockSessionResponseDto {
        // Atomically transition `session` and drain `active_documents` under canonical
        // lock order (`session` -> `active_documents`).
        let (resulting_status, drained_docs) = {
            let mut slot = lock_unpoisoned(&self.session);
            let next = match &*slot {
                SessionSlot::Unauthenticated => SessionSlot::Unauthenticated,
                SessionSlot::PendingTotp {
                    handle,
                    user_id,
                    username,
                    role,
                    totp_enrolled,
                    active_device_id,
                    ..
                }
                | SessionSlot::Authenticated {
                    handle,
                    user_id,
                    username,
                    role,
                    totp_enrolled,
                    active_device_id,
                    ..
                } => {
                    handle.purge_now();
                    SessionSlot::Locked {
                        user_id: user_id.clone(),
                        username: username.clone(),
                        role: role.clone(),
                        totp_enrolled: *totp_enrolled,
                        active_device_id: active_device_id.clone(),
                    }
                }
                SessionSlot::Locked {
                    user_id,
                    username,
                    role,
                    totp_enrolled,
                    active_device_id,
                } => SessionSlot::Locked {
                    user_id: user_id.clone(),
                    username: username.clone(),
                    role: role.clone(),
                    totp_enrolled: *totp_enrolled,
                    active_device_id: active_device_id.clone(),
                },
            };
            *slot = next;
            let status = match &*slot {
                SessionSlot::Locked { .. } => SessionLifecycleStatus::Locked,
                SessionSlot::Unauthenticated => SessionLifecycleStatus::Unauthenticated,
                SessionSlot::PendingTotp { .. } => SessionLifecycleStatus::PendingTotp,
                SessionSlot::Authenticated { .. } => SessionLifecycleStatus::Authenticated,
            };
            let mut docs = lock_unpoisoned(&self.active_documents);
            let drained = drain_active_documents_locked(&mut docs);
            (status, drained)
        };

        let doc_purge = self.purge_drained_documents(drained_docs);
        let file_close_report = self.session_registry.on_file_close();
        let idle_report = self.session_registry.on_idle_timeout();

        tracing::info!(
            purged_document_sessions = doc_purge.purged_document_sessions,
            "locked desktop session and purged active secrets"
        );

        LockSessionResponseDto {
            status: resulting_status,
            purged_document_sessions: doc_purge.purged_document_sessions,
            purged_secret_targets: doc_purge.purged_secret_targets
                + file_close_report.purged_targets
                + idle_report.purged_targets,
        }
    }

    /// Performs VFS-safe workspace entry listing (`list_workspace_entries`) by
    /// offline-verifying the pinned Ed25519 manifest capability, unwrapping the WKEK
    /// into swap-pinned memory, decrypting ONLY the workspace manifest blob, and
    /// immediately scrubbing all keys & manifest buffers via `PurgeRegistry::on_file_close()`.
    ///
    /// Re-verifies `expected_session_id` continuity after I/O so an in-flight call
    /// cannot return decrypted workspace metadata after `lock_session` or `logout`.
    #[allow(clippy::too_many_lines)]
    pub async fn list_workspace_entries(
        &self,
        request: ListWorkspaceEntriesRequest,
    ) -> Result<WorkspaceEntriesDto, DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;
        let initial_display_guard = self.current_display_protection_manager_and_epoch()?;

        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());
        let passphrase_handle = op_registry.register_secret(request.passphrase);

        let crypto_ws_id = veil_crypto::WorkspaceId::parse(&request.workspace_id)?;
        let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;

        let (session_handle, expected_session_id) =
            self.clone_authenticated_session(&op_registry)?;
        let device_id = session_handle
            .with_lock(|session| resolve_device_id(session, request.device_id.as_deref()))?;
        let keypair_handle = self.unlock_device_keypair(
            &session_handle,
            &device_id,
            &passphrase_handle,
            &op_registry,
        )?;
        passphrase_handle.purge_now();

        let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
        let retrieved = {
            let session_snapshot = session_handle.with_lock(|v| v.clone());
            let res = ephemeral_retrieve_verified(
                &self.api,
                &self.store,
                &session_snapshot,
                self.config.pinned_capability_key_fingerprint.as_deref(),
                &core_ws_id,
                &manifest_res_id,
                &device_id,
                None,
                self.now(),
            )
            .await;
            drop(session_snapshot);
            res?
        };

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
                retrieved.current_key_version,
                MemoryLockPolicy::BestEffort,
            )
        })?;
        keypair_handle.purge_now();

        let wkek_key = PayloadKey::from_secret_buffer(wkek_buf)?;
        let wkek_handle = op_registry.register_secret(wkek_key);

        let (backend, conflicts) = self
            .resolve_mounted_backend_for_listing(&core_ws_id)
            .await?;
        let storage_ws_id = core_ws_id.to_storage_id()?;
        let blobs = backend.list_blobs(&storage_ws_id).await?;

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

        let manifest_blob_id = BlobId::new(&retrieved.current_blob_id)?;
        let manifest_addr = BlobAddress::new(storage_ws_id, manifest_blob_id);
        let (manifest_bytes, _) = backend.get_blob(&manifest_addr).await?.into_bytes().await?;
        let encrypted_manifest = EncryptedWorkspaceManifest::from_bytes(&manifest_bytes)?;
        let manifest = wkek_handle.with_lock(|key| {
            encrypted_manifest.open(&crypto_ws_id, key, WORKSPACE_MANIFEST_AAD_CONTEXT)
        })?;
        wkek_handle.purge_now();

        let manifest_handle = op_registry.register_secret(manifest);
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

                entries.push(WorkspaceEntryDto {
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

            WorkspaceEntriesDto {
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

        // Enforce display-capture protection & session continuity after async I/O so an
        // in-flight listing cannot leak decrypted workspace names or virtual filenames
        // after display-protection degradation, lock, logout, or account switch.
        self.ensure_display_capture_protection_for_document_access()?;
        if let Some((ref mgr, initial_epoch)) = initial_display_guard
            && mgr.failure_epoch() != initial_epoch
        {
            return Err(DesktopError::SecurityPolicyViolation(
                "display capture protection degraded while listing workspace entries".to_owned(),
            ));
        }
        if !self.is_authenticated_session(expected_session_id) {
            return Err(DesktopError::SessionLocked(
                "session changed, locked, or logged out while listing workspace entries".to_owned(),
            ));
        }

        tracing::info!(
            workspace_id = %output.workspace_id,
            entry_count = output.entries.len(),
            "listed workspace entries for desktop WebView"
        );
        Ok(output)
    }

    /// Opens a policy-verified, Rust-resident in-memory document session (`open_document_session`).
    ///
    /// Performs pinned Ed25519 capability verification, unwraps the per-file DEK into
    /// swap-pinned memory, decrypts the document strictly into [`ZeroizingPlaintext`],
    /// immediately scrubs the device keypair and DEK, verifies `expected_session_id`
    /// continuity under `self.session` before storing the active document session inside
    /// Rust-side `PurgeRegistry` state, and returns ONLY non-secret metadata.
    #[allow(clippy::too_many_lines)]
    pub async fn open_document_session(
        &self,
        request: OpenDocumentSessionRequest,
    ) -> Result<OpenDocumentSessionDto, DesktopError> {
        self.open_document_session_with_mode(request, None).await
    }

    /// Opens a policy-verified, Rust-resident in-memory document session while optionally
    /// requiring a specific [`CapabilityAccessMode`] (e.g., `Some(CapabilityAccessMode::Editable)`
    /// for in-memory editor open interception, failing closed on `ViewOnly` before envelope release).
    #[allow(clippy::too_many_lines)]
    pub async fn open_document_session_with_mode(
        &self,
        request: OpenDocumentSessionRequest,
        requested_mode: Option<CapabilityAccessMode>,
    ) -> Result<OpenDocumentSessionDto, DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;
        let initial_display_guard = self.current_display_protection_manager_and_epoch()?;

        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());
        let passphrase_handle = op_registry.register_secret(request.passphrase);

        let crypto_ws_id = veil_crypto::WorkspaceId::parse(&request.workspace_id)?;
        let core_ws_id = WorkspaceId::new(crypto_ws_id.as_str())?;
        let resource_id = ResourceId::new(&request.resource_id)?;
        if resource_id.as_str() == WORKSPACE_MANIFEST_RESOURCE_ID {
            return Err(DesktopError::InvalidInput(format!(
                "resource_id `{WORKSPACE_MANIFEST_RESOURCE_ID}` is reserved for workspace manifests"
            )));
        }

        let (
            session_handle,
            expected_session_id,
            initial_switch_epoch,
            initial_display_purge_epoch,
        ) = self.clone_authenticated_session_with_epochs(&op_registry)?;
        let device_id = session_handle
            .with_lock(|session| resolve_device_id(session, request.device_id.as_deref()))?;
        let keypair_handle = self.unlock_device_keypair(
            &session_handle,
            &device_id,
            &passphrase_handle,
            &op_registry,
        )?;
        passphrase_handle.purge_now();

        let retrieved = {
            let session_snapshot = session_handle.with_lock(|v| v.clone());
            let res = ephemeral_retrieve_verified(
                &self.api,
                &self.store,
                &session_snapshot,
                self.config.pinned_capability_key_fingerprint.as_deref(),
                &core_ws_id,
                &resource_id,
                &device_id,
                requested_mode,
                self.now(),
            )
            .await;
            drop(session_snapshot);
            res?
        };

        if let Some(required) = requested_mode
            && retrieved.capability_claim.claims.access_mode != required
        {
            keypair_handle.purge_now();
            return Err(DesktopError::CapabilityDenied(format!(
                "verified capability access_mode `{}` does not satisfy required `{required}` mode",
                retrieved.capability_claim.claims.access_mode
            )));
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
                retrieved.current_key_version,
                MemoryLockPolicy::BestEffort,
            )
        })?;
        keypair_handle.purge_now();

        let dek_key = PayloadKey::from_secret_buffer(dek_buf)?;
        let dek_handle = op_registry.register_secret(dek_key);

        let backend = self.resolve_mounted_storage_backend(&core_ws_id).await?;
        let storage_ws_id = core_ws_id.to_storage_id()?;
        let blob_name = OpaqueBlobName::parse(&retrieved.current_blob_id)?;
        let blob_id = BlobId::new(blob_name.as_str())?;
        let blob_addr = BlobAddress::new(storage_ws_id, blob_id);

        let (ciphertext_bytes, blob_meta) =
            backend.get_blob(&blob_addr).await?.into_bytes().await?;
        let sealed = SealedBlob {
            workspace_id: crypto_ws_id,
            blob_name,
            bytes: ciphertext_bytes,
        };

        let (doc_meta, plaintext) =
            dek_handle.with_lock(|key| sealed.open(key, resource_id.as_str().as_bytes()))?;
        dek_handle.purge_now();

        // Register the decrypted DocumentMetadata and ZeroizingPlaintext inside a
        // dedicated per-document PurgeRegistry owned strictly by Rust state.
        let doc_registry = PurgeRegistry::new();
        let metadata_handle = doc_registry.register_secret(doc_meta);
        let plaintext_handle = doc_registry.register_secret(plaintext);

        let (plaintext_bytes, plaintext_sha256) = plaintext_handle.with_lock(|pt| {
            let slice = pt.try_as_slice()?;
            let digest = hex::encode(Sha256::digest(slice));
            let len = u64::try_from(slice.len()).unwrap_or(u64::MAX);
            Ok::<(u64, String), DesktopError>((len, digest))
        })?;

        let document_session_id = Uuid::new_v4();
        let claim = &retrieved.capability_claim.claims;
        let opened_at = self.now();
        let summary = metadata_handle.with_lock(|meta| OpenDocumentSessionDto {
            document_session_id,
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
            opened_at,
            claim_expires_at: claim.expires_at,
        });

        let active_doc = ActiveDocumentSession {
            summary: summary.clone(),
            blob_version: blob_meta.version,
            doc_registry,
            _metadata_handle: metadata_handle,
            _plaintext_handle: plaintext_handle,
        };

        // Re-verify display-capture protection AFTER all `.await` boundaries and
        // decryption, strictly BEFORE acquiring `session -> active_documents`.
        if let Err(err) = self.ensure_display_capture_protection_for_document_access() {
            let _ = active_doc.purge_and_close();
            drop(active_doc);
            return Err(err);
        }
        let commit_display_guard = match self.current_display_protection_manager_and_epoch() {
            Ok(guard) => guard,
            Err(err) => {
                let _ = active_doc.purge_and_close();
                drop(active_doc);
                return Err(err);
            }
        };

        // Atomically verify exact session continuity (`session_id == expected_session_id`),
        // unconditional display-protection purge & failure epoch continuity, AND
        // workspace-switch epoch/scope validity, then insert `active_doc` in canonical
        // lock order (`session` -> `active_documents`).
        let rejection: Option<(ActiveDocumentSession, DesktopError)> = {
            let slot = lock_unpoisoned(&self.session);
            let matches_expected = matches!(
                *slot,
                SessionSlot::Authenticated { session_id, .. } if session_id == expected_session_id
            );
            if matches_expected {
                let mut docs_state = lock_unpoisoned(&self.active_documents);
                let display_purge_unchanged =
                    docs_state.display_protection_purge_epoch == initial_display_purge_epoch;
                let initial_failure_epoch_unchanged = initial_display_guard
                    .as_ref()
                    .is_none_or(|(mgr, initial_epoch)| mgr.failure_epoch() == *initial_epoch);
                let commit_failure_epoch_unchanged = commit_display_guard
                    .as_ref()
                    .is_none_or(|(mgr, commit_epoch)| mgr.failure_epoch() == *commit_epoch);
                let workspace_still_valid = docs_state.workspace_switch_epoch
                    == initial_switch_epoch
                    || docs_state.active_workspace_scope.as_deref() == Some(core_ws_id.as_str());

                if !display_purge_unchanged
                    || !initial_failure_epoch_unchanged
                    || !commit_failure_epoch_unchanged
                {
                    Some((
                        active_doc,
                        DesktopError::SecurityPolicyViolation(
                            "display capture protection degraded or purged while opening document; buffers purged"
                                .to_owned(),
                        ),
                    ))
                } else if workspace_still_valid {
                    docs_state.docs.insert(document_session_id, active_doc);
                    None
                } else {
                    Some((
                        active_doc,
                        DesktopError::SessionLocked(
                            "workspace switched or purged while opening document; buffers purged"
                                .to_owned(),
                        ),
                    ))
                }
            } else {
                Some((
                    active_doc,
                    DesktopError::SessionLocked(
                        "session changed, locked, or logged out while opening document; buffers purged"
                            .to_owned(),
                    ),
                ))
            }
        };

        if let Some((rejected_doc, err)) = rejection {
            let _ = rejected_doc.purge_and_close();
            drop(rejected_doc);
            return Err(err);
        }

        tracing::info!(
            document_session_id = %summary.document_session_id,
            workspace_id = %summary.workspace_id,
            resource_id = %summary.resource_id,
            access_mode = %summary.access_mode,
            "opened verified Rust-side in-memory document session"
        );
        Ok(summary)
    }

    /// Closes a single open Rust-side document session and immediately calls
    /// [`PurgeRegistry::on_file_close()`] on its secret handles (`close_document_session`).
    pub fn close_document_session(
        &self,
        document_session_id: Uuid,
    ) -> Result<CloseDocumentSessionResponseDto, DesktopError> {
        let (removed, remaining_open_sessions) = {
            let mut docs = lock_unpoisoned(&self.active_documents);
            let removed = docs.docs.remove(&document_session_id);
            (removed, docs.docs.len())
        };

        let Some(doc_session) = removed else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };

        let mut purged_targets = doc_session.purge_and_close();
        drop(doc_session);
        purged_targets =
            purged_targets.saturating_add(self.notify_document_closed(document_session_id));

        tracing::info!(
            document_session_id = %document_session_id,
            purged_targets = purged_targets,
            remaining_open_sessions = remaining_open_sessions,
            "closed and zeroized Rust-side document session"
        );

        Ok(CloseDocumentSessionResponseDto {
            document_session_id,
            closed: true,
            purged_targets,
            remaining_open_sessions,
        })
    }

    /// Synchronously purges all open document sessions and active session tokens
    /// when a desktop window is closed (`WindowEvent::CloseRequested` / `Destroyed`).
    #[must_use]
    pub fn purge_all_for_window_close(&self) -> PurgeSummary {
        let lock_res = self.lock_session();
        PurgeSummary {
            purged_document_sessions: lock_res.purged_document_sessions,
            purged_secret_targets: lock_res.purged_secret_targets,
        }
    }

    /// Synchronously purges all open document sessions and triggers
    /// [`PurgeRegistry::on_file_close()`] + [`PurgeRegistry::on_app_termination()`]
    /// across all Rust-side secret handles upon application exit (`RunEvent::ExitRequested` / `Exit`).
    #[must_use]
    pub fn purge_all_for_app_exit(&self) -> PurgeSummary {
        let drained_docs = {
            let mut slot = lock_unpoisoned(&self.session);
            slot.purge_handle_if_present();
            *slot = SessionSlot::Unauthenticated;
            let mut docs = lock_unpoisoned(&self.active_documents);
            drain_active_documents_locked(&mut docs)
        };

        let doc_purge = self.purge_drained_documents(drained_docs);
        let close_report = self.session_registry.on_file_close();
        let term_report = self.session_registry.on_app_termination();

        tracing::info!(
            purged_document_sessions = doc_purge.purged_document_sessions,
            purged_secret_targets = doc_purge.purged_secret_targets + close_report.purged_targets,
            "purged all desktop document sessions and secrets on application exit"
        );

        PurgeSummary {
            purged_document_sessions: doc_purge.purged_document_sessions,
            purged_secret_targets: doc_purge.purged_secret_targets
                + close_report.purged_targets
                + term_report.purged_targets,
        }
    }

    // -----------------------------------------------------------------------
    // View-Only Renderer Helpers (#40 / #41)
    // -----------------------------------------------------------------------

    /// Returns the active authenticated session identifier, failing closed if the
    /// desktop session is unauthenticated, pending TOTP, locked, or expired.
    pub fn active_authenticated_session_id(&self) -> Result<Uuid, DesktopError> {
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before viewing documents".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "desktop session is locked; re-authenticate to view documents".to_owned(),
            )),
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } => {
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session access token expired; re-authenticate to continue"
                            .to_owned(),
                    ));
                }
                Ok(*session_id)
            }
        }
    }

    /// Runs `f` with a read-only view of an active document session's metadata and
    /// swap-pinned [`ZeroizingPlaintext`] slice while enforcing canonical lock order
    /// (`session` -> `active_documents`), session continuity (`expected_session_id`),
    /// and capability claim expiration.
    #[allow(clippy::used_underscore_binding)]
    pub fn with_active_document_plaintext<F, R>(
        &self,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        f: F,
    ) -> Result<(Uuid, R), DesktopError>
    where
        F: FnOnce(Uuid, &OpenDocumentSessionDto, &[u8]) -> Result<R, DesktopError>,
    {
        self.ensure_display_capture_protection_for_document_access()?;

        let now = self.now();
        let slot = lock_unpoisoned(&self.session);
        let active_session_id = match &*slot {
            SessionSlot::Unauthenticated => {
                return Err(DesktopError::NotAuthenticated(
                    "no active desktop session; log in first".to_owned(),
                ));
            }
            SessionSlot::PendingTotp { .. } => {
                return Err(DesktopError::TotpRequired(
                    "complete TOTP verification before viewing documents".to_owned(),
                ));
            }
            SessionSlot::Locked { .. } => {
                return Err(DesktopError::SessionLocked(
                    "desktop session is locked; re-authenticate to view documents".to_owned(),
                ));
            }
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } => {
                if let Some(expected) = expected_session_id
                    && *session_id != expected
                {
                    return Err(DesktopError::SessionLocked(
                        "active desktop session changed; document access denied".to_owned(),
                    ));
                }
                if now >= *access_expires_at {
                    return Err(DesktopError::SessionLocked(
                        "desktop session access token expired; re-authenticate to continue"
                            .to_owned(),
                    ));
                }
                *session_id
            }
        };

        let docs = lock_unpoisoned(&self.active_documents);
        let Some(doc) = docs.docs.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if now >= doc.summary.claim_expires_at {
            return Err(DesktopError::CapabilityDenied(
                "document capability claim has expired; re-open the document".to_owned(),
            ));
        }

        let result = doc._plaintext_handle.with_lock(|pt| {
            let slice = pt.try_as_slice()?;
            f(active_session_id, &doc.summary, slice)
        })?;

        Ok((active_session_id, result))
    }

    // -----------------------------------------------------------------------
    // Watermark (#44) Helpers
    // -----------------------------------------------------------------------

    /// Fetches an authoritative [`SessionProfileDto`] from `GET /v1/auth/me` using the
    /// active RAM-only session token while enforcing `expected_session_id` continuity
    /// across the `.await` boundary and verifying server-returned identity matches the
    /// active Rust session.
    pub async fn fetch_server_session_profile(
        &self,
    ) -> Result<(Uuid, SessionProfileDto), DesktopError> {
        let op_registry = PurgeRegistry::new();
        let _purge_guard = ScopedFileCloseGuard::new(op_registry.clone());

        let (session_handle, expected_session_id) =
            self.clone_authenticated_session(&op_registry)?;
        let (expected_user_id, expected_username, token_handle) =
            session_handle.with_lock(|session| {
                (
                    session.user_id.clone(),
                    session.username.clone(),
                    op_registry.register_secret(session.access_token.clone()),
                )
            });

        let tok = token_handle.with_lock(|v| v.clone());
        let profile_res = self.api.me(&tok).await;
        drop(tok);
        token_handle.purge_now();
        session_handle.purge_now();

        if !self.is_authenticated_session(expected_session_id) {
            return Err(DesktopError::SessionLocked(
                "session changed, locked, or logged out while verifying watermark profile"
                    .to_owned(),
            ));
        }

        let profile = profile_res?;

        if profile.session_id != expected_session_id
            || profile.user_id != expected_user_id
            || profile.username != expected_username
        {
            return Err(DesktopError::SecurityPolicyViolation(
                "server session profile identity does not match active desktop session".to_owned(),
            ));
        }

        Ok((expected_session_id, profile))
    }

    /// Returns the active authenticated `session_id` and non-secret [`OpenDocumentSessionDto`]
    /// summary for `doc_id`, acquiring locks strictly in canonical order
    /// (`session` -> `active_documents`).
    pub fn document_session_summary(
        &self,
        doc_id: Uuid,
    ) -> Result<(Uuid, OpenDocumentSessionDto), DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;

        let slot = lock_unpoisoned(&self.session);
        let session_id = match &*slot {
            SessionSlot::Unauthenticated => {
                return Err(DesktopError::NotAuthenticated(
                    "no active desktop session; log in first".to_owned(),
                ));
            }
            SessionSlot::PendingTotp { .. } => {
                return Err(DesktopError::TotpRequired(
                    "complete TOTP verification before accessing document watermark metadata"
                        .to_owned(),
                ));
            }
            SessionSlot::Locked { .. } => {
                return Err(DesktopError::SessionLocked(
                    "desktop session is locked; re-authenticate to continue".to_owned(),
                ));
            }
            SessionSlot::Authenticated { session_id, .. } => *session_id,
        };

        let docs = lock_unpoisoned(&self.active_documents);
        let summary = docs
            .docs
            .get(&doc_id)
            .map(|doc| doc.summary.clone())
            .ok_or(DesktopError::DocumentSessionNotFound(doc_id))?;
        Ok((session_id, summary))
    }

    /// Returns `(user_id, username)` for the active authenticated session if and only if
    /// its `session_id` matches `expected_session_id`.
    pub(crate) fn authenticated_session_identity(
        &self,
        expected_session_id: Uuid,
    ) -> Result<(String, String), DesktopError> {
        let slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Authenticated {
                session_id,
                user_id,
                username,
                ..
            } if *session_id == expected_session_id => Ok((user_id.clone(), username.clone())),
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before accessing document watermark metadata"
                    .to_owned(),
            )),
            SessionSlot::Locked { .. } | SessionSlot::Authenticated { .. } => {
                Err(DesktopError::SessionLocked(
                    "session changed, locked, or logged out during watermark verification"
                        .to_owned(),
                ))
            }
        }
    }

    // -----------------------------------------------------------------------
    // Editor Runtime Access Helpers (#36)
    // -----------------------------------------------------------------------

    /// Returns the active authenticated server `session_id`, failing closed if the
    /// desktop session is unauthenticated, awaiting TOTP MFA, locked, or expired.
    pub fn current_authenticated_session_id(&self) -> Result<Uuid, DesktopError> {
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before accessing editor sessions".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "desktop session is locked; re-authenticate to continue".to_owned(),
            )),
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } => {
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session access token expired; re-authenticate to continue"
                            .to_owned(),
                    ));
                }
                Ok(*session_id)
            }
        }
    }

    /// Verifies that `expected_session_id` still matches the active non-expired
    /// authenticated session (and optionally that `document_session_id` remains open,
    /// non-expired, and has [`veil_cli::CapabilityAccessMode::Editable`]), preserving
    /// canonical lock order (`session` -> `active_documents`).
    pub fn verify_authenticated_session_continuity(
        &self,
        expected_session_id: Uuid,
        document_session_id: Option<Uuid>,
    ) -> Result<(), DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => {
                return Err(DesktopError::NotAuthenticated(
                    "no active desktop session; log in first".to_owned(),
                ));
            }
            SessionSlot::PendingTotp { .. } => {
                return Err(DesktopError::TotpRequired(
                    "complete TOTP verification before accessing editor sessions".to_owned(),
                ));
            }
            SessionSlot::Locked { .. } => {
                return Err(DesktopError::SessionLocked(
                    "desktop session is locked; re-authenticate to continue".to_owned(),
                ));
            }
            SessionSlot::Authenticated { session_id, .. } if *session_id != expected_session_id => {
                return Err(DesktopError::SessionLocked(
                    "active session changed; editor session continuity invalidated".to_owned(),
                ));
            }
            SessionSlot::Authenticated {
                access_expires_at, ..
            } => {
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session access token expired; re-authenticate to continue"
                            .to_owned(),
                    ));
                }
            }
        }

        if let Some(doc_id) = document_session_id {
            let mut docs = lock_unpoisoned(&self.active_documents);
            let Some(doc) = docs.docs.get(&doc_id) else {
                return Err(DesktopError::DocumentSessionNotFound(doc_id));
            };
            if now >= doc.summary.claim_expires_at {
                let expired_doc = docs.docs.remove(&doc_id);
                drop(docs);
                drop(slot);
                if let Some(doc_session) = expired_doc {
                    let _ = doc_session.purge_and_close();
                    drop(doc_session);
                    let _ = self.notify_document_closed(doc_id);
                }
                return Err(DesktopError::CapabilityDenied(
                    "document capability claim has expired; re-open the document".to_owned(),
                ));
            }
            if doc.summary.access_mode != veil_cli::CapabilityAccessMode::Editable {
                return Err(DesktopError::CapabilityDenied(
                    "document session is view-only; editable capability required".to_owned(),
                ));
            }
        }

        Ok(())
    }

    /// Grants scoped, read-only Rust-side access to the decrypted plaintext bytes of
    /// an active [`veil_cli::CapabilityAccessMode::Editable`] document session after
    /// verifying authentication, access-token expiry, capability-claim expiry, and
    /// optional `expected_session_id` continuity under canonical lock order
    /// (`session` -> `active_documents`).
    ///
    /// Returns the document summary, authenticated `session_id`, per-document
    /// [`PurgeRegistry`], and closure result while releasing all [`DesktopAppState`]
    /// locks before returning to the caller.
    #[allow(clippy::used_underscore_binding)]
    pub fn with_editable_document_plaintext<R, F>(
        &self,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        f: F,
    ) -> Result<(OpenDocumentSessionDto, Uuid, PurgeRegistry, R), DesktopError>
    where
        F: FnOnce(&OpenDocumentSessionDto, &[u8]) -> Result<R, DesktopError>,
    {
        self.ensure_display_capture_protection_for_document_access()?;

        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        let active_session_id = match &*slot {
            SessionSlot::Unauthenticated => {
                return Err(DesktopError::NotAuthenticated(
                    "no active desktop session; log in first".to_owned(),
                ));
            }
            SessionSlot::PendingTotp { .. } => {
                return Err(DesktopError::TotpRequired(
                    "complete TOTP verification before opening an editable document".to_owned(),
                ));
            }
            SessionSlot::Locked { .. } => {
                return Err(DesktopError::SessionLocked(
                    "desktop session is locked; re-authenticate to continue".to_owned(),
                ));
            }
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } => {
                if let Some(expected) = expected_session_id
                    && *session_id != expected
                {
                    return Err(DesktopError::SessionLocked(
                        "session changed or invalidated before opening editor session".to_owned(),
                    ));
                }
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session access token expired; re-authenticate to continue"
                            .to_owned(),
                    ));
                }
                *session_id
            }
        };

        let mut docs = lock_unpoisoned(&self.active_documents);
        let Some(doc) = docs.docs.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };

        if now >= doc.summary.claim_expires_at {
            let expired_doc = docs.docs.remove(&document_session_id);
            drop(docs);
            drop(slot);
            if let Some(doc_session) = expired_doc {
                let _ = doc_session.purge_and_close();
                drop(doc_session);
                let _ = self.notify_document_closed(document_session_id);
            }
            return Err(DesktopError::CapabilityDenied(
                "document capability claim has expired; re-open the document".to_owned(),
            ));
        }

        if doc.summary.access_mode != veil_cli::CapabilityAccessMode::Editable {
            return Err(DesktopError::CapabilityDenied(
                "document session is view-only; editable capability required for embedded editor"
                    .to_owned(),
            ));
        }

        let summary = doc.summary.clone();
        let doc_registry = doc.doc_registry.clone();
        let result = doc._plaintext_handle.with_lock(|pt| {
            let slice = pt.try_as_slice().map_err(DesktopError::from)?;
            f(&summary, slice)
        })?;

        Ok((summary, active_session_id, doc_registry, result))
    }

    // -----------------------------------------------------------------------
    // Workspace Browser Helpers (#34)
    // -----------------------------------------------------------------------

    /// Returns the configured local Nextcloud sync root directory, if set.
    #[must_use]
    pub fn sync_root(&self) -> Option<&Path> {
        self.config.sync_root.as_deref()
    }

    /// Registers or clears a pluggable [`StorageBackend`] (`NextcloudSyncBackend`,
    /// `S3StorageBackend`, `OneDriveStorageBackend`, `GoogleDriveStorageBackend`, or
    /// `InMemoryBlobStore` in deterministic tests).
    pub fn set_storage_backend(&self, backend: Option<Arc<dyn StorageBackend>>) {
        *lock_unpoisoned(&self.custom_storage_backend) = backend;
    }

    /// Builder-style helper attaching an explicit pluggable [`StorageBackend`].
    #[must_use]
    pub fn with_storage_backend(self, backend: Arc<dyn StorageBackend>) -> Self {
        self.set_storage_backend(Some(backend));
        self
    }

    /// Returns the currently registered custom [`StorageBackend`], or the cached
    /// default [`NextcloudSyncBackend`] if already initialized.
    #[must_use]
    pub fn storage_backend(&self) -> Option<Arc<dyn StorageBackend>> {
        if let Some(custom) = lock_unpoisoned(&self.custom_storage_backend).clone() {
            return Some(custom);
        }
        lock_unpoisoned(&self.default_nextcloud_backend)
            .clone()
            .map(|nc| nc as Arc<dyn StorageBackend>)
    }

    /// Resolves the active [`StorageBackend`] (registered pluggable driver or cached
    /// [`NextcloudSyncBackend`] for `config.sync_root`) and ensures `workspace_id` is mounted.
    pub async fn resolve_mounted_storage_backend(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<Arc<dyn StorageBackend>, DesktopError> {
        let storage_ws = workspace_id.to_storage_id()?;
        let custom_backend = lock_unpoisoned(&self.custom_storage_backend).clone();
        if let Some(custom) = custom_backend {
            custom.mount_workspace(&storage_ws).await?;
            return Ok(custom);
        }
        let nextcloud = self.get_or_init_nextcloud_backend()?;
        nextcloud.mount_workspace(&storage_ws).await?;
        Ok(nextcloud as Arc<dyn StorageBackend>)
    }

    /// Returns the active authenticated server session identifier, or a typed
    /// authentication/MFA/lock error when the session is not in `Authenticated` state
    /// or its access token has expired.
    pub fn authenticated_session_id(&self) -> Result<Uuid, DesktopError> {
        let now = self.now();
        let mut slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before accessing workspaces or documents".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "desktop session is locked; re-authenticate to continue".to_owned(),
            )),
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } => {
                if now >= *access_expires_at {
                    let drained = self.transition_expired_session_locked(&mut slot);
                    drop(slot);
                    self.finalize_expired_session_purge(drained);
                    return Err(DesktopError::SessionLocked(
                        "desktop session access token expired; re-authenticate to continue"
                            .to_owned(),
                    ));
                }
                Ok(*session_id)
            }
        }
    }

    /// Returns `true` if the session is currently `Authenticated` with `expected_session_id`.
    #[must_use]
    pub fn is_authenticated_session_active(&self, expected_session_id: Uuid) -> bool {
        self.is_authenticated_session(expected_session_id)
    }

    /// Immediately closes and zeroizes all active decrypted Rust-side document sessions
    /// (`PurgeRegistry::on_file_close()`) upon workspace switch without locking the session,
    /// bumping the workspace-switch epoch and clearing the active workspace scope.
    #[must_use]
    pub fn purge_documents_for_workspace_switch(&self) -> PurgeSummary {
        let drained = {
            let mut docs = lock_unpoisoned(&self.active_documents);
            drain_active_documents_locked(&mut docs)
        };
        let summary = self.purge_drained_documents(drained);
        tracing::info!(
            purged_document_sessions = summary.purged_document_sessions,
            purged_secret_targets = summary.purged_secret_targets,
            "purged active decrypted document sessions on workspace switch"
        );
        summary
    }

    /// Session-scoped variant of [`Self::purge_documents_for_workspace_switch`]: acquires
    /// `session` -> `active_documents` in canonical lock order and no-ops if the current
    /// authenticated session no longer matches `expected_session_id`.
    #[must_use]
    pub fn purge_documents_for_workspace_switch_for_session(
        &self,
        expected_session_id: Uuid,
    ) -> PurgeSummary {
        let drained = {
            let slot = lock_unpoisoned(&self.session);
            let matches_expected = matches!(
                *slot,
                SessionSlot::Authenticated { session_id, .. } if session_id == expected_session_id
            );
            if !matches_expected {
                return PurgeSummary {
                    purged_document_sessions: 0,
                    purged_secret_targets: 0,
                };
            }
            let mut docs = lock_unpoisoned(&self.active_documents);
            drain_active_documents_locked(&mut docs)
        };
        let summary = self.purge_drained_documents(drained);
        tracing::info!(
            purged_document_sessions = summary.purged_document_sessions,
            purged_secret_targets = summary.purged_secret_targets,
            "purged active decrypted document sessions on session-scoped workspace switch"
        );
        summary
    }

    /// Immediately closes and zeroizes every active decrypted Rust-side document session
    /// whose `workspace_id` does not match `workspace_id` without locking the session,
    /// bumping the workspace-switch epoch and setting `active_workspace_scope`.
    #[must_use]
    pub fn purge_documents_not_in_workspace(&self, workspace_id: &str) -> PurgeSummary {
        let drained = {
            let mut docs = lock_unpoisoned(&self.active_documents);
            drain_foreign_workspace_documents_locked(&mut docs, workspace_id)
        };
        let summary = self.purge_drained_documents(drained);
        if summary.purged_document_sessions > 0 {
            tracing::info!(
                active_workspace_id = %workspace_id,
                purged_document_sessions = summary.purged_document_sessions,
                purged_secret_targets = summary.purged_secret_targets,
                "purged foreign-workspace decrypted document sessions"
            );
        }
        summary
    }

    /// Session-scoped variant of [`Self::purge_documents_not_in_workspace`]: acquires
    /// `session` -> `active_documents` in canonical lock order and no-ops if the current
    /// authenticated session no longer matches `expected_session_id`.
    #[must_use]
    pub fn purge_documents_not_in_workspace_for_session(
        &self,
        expected_session_id: Uuid,
        target_ws_id: &str,
    ) -> PurgeSummary {
        let drained = {
            let slot = lock_unpoisoned(&self.session);
            let matches_expected = matches!(
                *slot,
                SessionSlot::Authenticated { session_id, .. } if session_id == expected_session_id
            );
            if !matches_expected {
                return PurgeSummary {
                    purged_document_sessions: 0,
                    purged_secret_targets: 0,
                };
            }
            let mut docs = lock_unpoisoned(&self.active_documents);
            drain_foreign_workspace_documents_locked(&mut docs, target_ws_id)
        };
        let summary = self.purge_drained_documents(drained);
        if summary.purged_document_sessions > 0 {
            tracing::info!(
                active_workspace_id = %target_ws_id,
                purged_document_sessions = summary.purged_document_sessions,
                purged_secret_targets = summary.purged_secret_targets,
                "purged foreign-workspace decrypted document sessions for active session"
            );
        }
        summary
    }

    /// Discovers strictly opaque local workspace identifiers from `<config_dir>/workspaces/*.json`
    /// and `<sync_root>/Veil/<workspace-id>` without exposing any plaintext metadata or following
    /// symlinks.
    #[must_use]
    pub fn discover_local_workspaces(&self) -> Vec<LocalDiscoveredWorkspace> {
        let mut by_id: BTreeMap<String, LocalDiscoveredWorkspace> = BTreeMap::new();

        let ws_store = WorkspaceStateStore::from_session_store(&self.store);
        if let Ok(entries) = fs::read_dir(ws_store.dir()) {
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let file_name = entry.file_name();
                let Some(stem) = file_name.to_str().and_then(|n| n.strip_suffix(".json")) else {
                    continue;
                };
                let Ok(strict_ws) = veil_crypto::WorkspaceId::parse(stem) else {
                    continue;
                };
                let Ok(ws_id) = WorkspaceId::new(strict_ws.as_str()) else {
                    continue;
                };
                let Ok(Some(record)) = ws_store.load_optional(&ws_id) else {
                    continue;
                };
                by_id.insert(
                    strict_ws.as_str().to_owned(),
                    LocalDiscoveredWorkspace {
                        workspace_id: strict_ws.as_str().to_owned(),
                        source: "workspace_state".to_owned(),
                        manifest_blob_id: record.manifest_blob_id,
                        mounted_at: Some(record.mounted_at),
                    },
                );
            }
        }

        if let Some(sync_root) = self.config.sync_root.as_deref() {
            let veil_dir = sync_root.join(NEXTCLOUD_VEIL_ROOT_DIR);
            if let Ok(entries) = fs::read_dir(veil_dir) {
                for entry in entries.flatten() {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() || !ft.is_dir() {
                        continue;
                    }
                    let dir_name = entry.file_name();
                    let Some(name) = dir_name.to_str() else {
                        continue;
                    };
                    let Ok(strict_ws) = veil_crypto::WorkspaceId::parse(name) else {
                        continue;
                    };
                    by_id
                        .entry(strict_ws.as_str().to_owned())
                        .and_modify(|existing| {
                            "workspace_state+sync_root".clone_into(&mut existing.source);
                        })
                        .or_insert_with(|| LocalDiscoveredWorkspace {
                            workspace_id: strict_ws.as_str().to_owned(),
                            source: "sync_root".to_owned(),
                            manifest_blob_id: None,
                            mounted_at: None,
                        });
                }
            }
        }

        by_id.into_values().collect()
    }

    // -----------------------------------------------------------------------
    // Internal Helpers
    // -----------------------------------------------------------------------

    fn notify_document_closed(&self, doc_id: Uuid) -> usize {
        // Executed strictly with ZERO `DesktopAppState` session/active_documents locks held.
        let _ = self.watermark_state().clear_document(doc_id);
        let hooks: Vec<DocumentCloseHook> = lock_unpoisoned(&self.document_close_hooks).clone();
        let mut cleared = 0usize;
        for hook in hooks {
            cleared = cleared.saturating_add(hook(doc_id));
        }
        cleared
    }

    fn purge_drained_documents(&self, drained: Vec<ActiveDocumentSession>) -> PurgeSummary {
        let purged_document_sessions = drained.len();
        let mut purged_secret_targets = 0usize;
        for doc in drained {
            let doc_id = doc.summary.document_session_id;
            purged_secret_targets = purged_secret_targets.saturating_add(doc.purge_and_close());
            drop(doc);
            purged_secret_targets =
                purged_secret_targets.saturating_add(self.notify_document_closed(doc_id));
        }
        PurgeSummary {
            purged_document_sessions,
            purged_secret_targets,
        }
    }

    /// Atomically purges an expired `SessionSlot::Authenticated` handle, transitions
    /// the slot to `SessionSlot::Locked`, and drains all active documents under
    /// canonical lock order (`session` -> `active_documents`).
    ///
    /// Caller MUST drop `slot` BEFORE calling [`Self::finalize_expired_session_purge`].
    fn transition_expired_session_locked(
        &self,
        slot: &mut SessionSlot,
    ) -> Vec<ActiveDocumentSession> {
        let next = match &*slot {
            SessionSlot::Authenticated {
                handle,
                user_id,
                username,
                role,
                totp_enrolled,
                active_device_id,
                ..
            } => {
                handle.purge_now();
                SessionSlot::Locked {
                    user_id: user_id.clone(),
                    username: username.clone(),
                    role: role.clone(),
                    totp_enrolled: *totp_enrolled,
                    active_device_id: active_device_id.clone(),
                }
            }
            _ => return Vec::new(),
        };
        *slot = next;
        let mut docs = lock_unpoisoned(&self.active_documents);
        drain_active_documents_locked(&mut docs)
    }

    /// Completes deterministic secret zeroization and subsystem hook teardown for an
    /// expired session strictly AFTER releasing `self.session` and `self.active_documents`.
    fn finalize_expired_session_purge(&self, drained_docs: Vec<ActiveDocumentSession>) {
        let doc_purge = self.purge_drained_documents(drained_docs);
        let _file_close_report = self.session_registry.on_file_close();
        let _idle_report = self.session_registry.on_idle_timeout();
        tracing::warn!(
            purged_document_sessions = doc_purge.purged_document_sessions,
            purged_secret_targets = doc_purge.purged_secret_targets,
            "purged expired desktop session and active document sessions"
        );
    }

    fn purge_prior_session_before_login(&self) {
        let drained = {
            let mut slot = lock_unpoisoned(&self.session);
            slot.purge_handle_if_present();
            *slot = SessionSlot::Unauthenticated;
            let mut docs = lock_unpoisoned(&self.active_documents);
            drain_active_documents_locked(&mut docs)
        };
        let _ = self.purge_drained_documents(drained);
        let _ = self.session_registry.on_file_close();
    }

    fn is_authenticated_session(&self, expected_session_id: Uuid) -> bool {
        matches!(
            *lock_unpoisoned(&self.session),
            SessionSlot::Authenticated { session_id, .. } if session_id == expected_session_id
        )
    }

    /// Atomically clears any prior session/documents and triggers session purge hooks
    /// (stopping prior-user subsystems such as active sync watchers, viewer state,
    /// watermark cache, and the embedded editor backend) BEFORE registering the
    /// replacement `local_session` handle in `session_registry`.
    fn commit_login_session_slot(
        &self,
        local_session: LocalSession,
        build_slot: impl FnOnce(SharedSecretHandle<LocalSession>) -> SessionSlot,
    ) {
        self.purge_prior_session_before_login();

        let handle = self.session_registry.register_secret(local_session);
        let racing_docs = {
            let mut slot = lock_unpoisoned(&self.session);
            slot.purge_handle_if_present();
            *slot = build_slot(handle);
            let mut docs = lock_unpoisoned(&self.active_documents);
            drain_active_documents_locked(&mut docs)
        };
        let _ = self.purge_drained_documents(racing_docs);
    }

    /// Discovers a non-secret `active_device_id` hint for `user_id` without ever
    /// writing session tokens to disk:
    /// 1. Prior in-memory session slot for the same `user_id`.
    /// 2. Read-only inspection of any CLI `session.json` for `(user_id, server_url)`
    ///    (immediately purged in memory after reading `active_device_id`).
    /// 3. Unique matching encrypted keystore metadata under `<config_dir>/devices/*.keystore.json`.
    fn discover_active_device_id(&self, user_id: &str) -> Option<String> {
        if let Some(in_mem) = lock_unpoisoned(&self.session).active_device_for_user(user_id) {
            return Some(in_mem);
        }

        if let Ok(Some(mut cli_session)) = self.store.load_optional() {
            let matched = if cli_session.user_id == user_id
                && cli_session.server_url.trim().trim_end_matches('/') == self.api.base_url()
            {
                cli_session.active_device_id.clone()
            } else {
                None
            };
            cli_session.purge();
            if matched.is_some() {
                return matched;
            }
        }

        let devices_dir = self.store.devices_dir();
        let entries = fs::read_dir(devices_dir).ok()?;
        let mut matched_devices = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".keystore.json"))
                && let Ok(ks) = EncryptedDeviceKeystore::load(&path)
                && ks.user_id == user_id
            {
                matched_devices.push(ks.device_id);
            }
        }
        if matched_devices.len() == 1 {
            matched_devices.into_iter().next()
        } else {
            None
        }
    }

    fn clone_authenticated_session(
        &self,
        op_registry: &PurgeRegistry,
    ) -> Result<(SharedSecretHandle<LocalSession>, Uuid), DesktopError> {
        let slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before accessing workspaces or documents".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "desktop session is locked; re-authenticate to continue".to_owned(),
            )),
            SessionSlot::Authenticated {
                handle, session_id, ..
            } => {
                let copy = handle.with_lock(|v| v.clone());
                Ok((op_registry.register_secret(copy), *session_id))
            }
        }
    }

    fn clone_authenticated_session_with_epochs(
        &self,
        op_registry: &PurgeRegistry,
    ) -> Result<(SharedSecretHandle<LocalSession>, Uuid, u64, u64), DesktopError> {
        // Canonical lock order: `session` -> `active_documents`.
        let slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => Err(DesktopError::NotAuthenticated(
                "no active desktop session; log in first".to_owned(),
            )),
            SessionSlot::PendingTotp { .. } => Err(DesktopError::TotpRequired(
                "complete TOTP verification before accessing workspaces or documents".to_owned(),
            )),
            SessionSlot::Locked { .. } => Err(DesktopError::SessionLocked(
                "desktop session is locked; re-authenticate to continue".to_owned(),
            )),
            SessionSlot::Authenticated {
                handle, session_id, ..
            } => {
                let docs = lock_unpoisoned(&self.active_documents);
                let initial_switch_epoch = docs.workspace_switch_epoch;
                let initial_display_purge_epoch = docs.display_protection_purge_epoch;
                drop(docs);
                let copy = handle.with_lock(|v| v.clone());
                Ok((
                    op_registry.register_secret(copy),
                    *session_id,
                    initial_switch_epoch,
                    initial_display_purge_epoch,
                ))
            }
        }
    }

    fn unlock_device_keypair(
        &self,
        session_handle: &SharedSecretHandle<LocalSession>,
        device_id: &DeviceId,
        passphrase_handle: &SharedSecretHandle<SecretText>,
        op_registry: &PurgeRegistry,
    ) -> Result<SharedSecretHandle<ClientKeyPair>, DesktopError> {
        let is_empty = passphrase_handle.with_lock(|pw| pw.is_empty());
        if is_empty {
            return Err(DesktopError::InvalidInput(
                "keystore passphrase must not be empty".to_owned(),
            ));
        }

        let path = self.store.device_keystore_path(device_id);
        if !path.exists() {
            return Err(DesktopError::Config(format!(
                "local encrypted device keystore not found for `{device_id}`"
            )));
        }
        let keystore = EncryptedDeviceKeystore::load(&path)?;
        let expected_user_id = session_handle.with_lock(|s| s.user_id.clone());
        if keystore.user_id != expected_user_id || keystore.device_id != device_id.as_str() {
            return Err(DesktopError::Config(
                "local device keystore account/device binding does not match active session"
                    .to_owned(),
            ));
        }

        let keypair = passphrase_handle.with_lock(|pw| keystore.unlock(pw, op_registry))?;
        Ok(op_registry.register_secret(keypair))
    }

    fn get_or_init_nextcloud_backend(&self) -> Result<Arc<NextcloudSyncBackend>, DesktopError> {
        let mut slot = lock_unpoisoned(&self.default_nextcloud_backend);
        if let Some(existing) = slot.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let sync_root = self.config.sync_root.clone().ok_or_else(|| {
            DesktopError::Config(
                "Nextcloud sync root not configured; set VEIL_SYNC_ROOT or VEIL_NEXTCLOUD_SYNC_DIR"
                    .to_owned(),
            )
        })?;
        let config = NextcloudSyncConfig::from_nextcloud_root(sync_root);
        let backend = Arc::new(NextcloudSyncBackend::new(config)?);
        *slot = Some(Arc::clone(&backend));
        Ok(backend)
    }

    async fn resolve_mounted_backend_for_listing(
        &self,
        workspace_id: &WorkspaceId,
    ) -> Result<(Arc<dyn StorageBackend>, Vec<(BlobId, BlobMetadata)>), DesktopError> {
        let storage_ws = workspace_id.to_storage_id()?;
        let custom_backend = lock_unpoisoned(&self.custom_storage_backend).clone();
        if let Some(custom) = custom_backend {
            custom.mount_workspace(&storage_ws).await?;
            return Ok((custom, Vec::new()));
        }
        let nextcloud = self.get_or_init_nextcloud_backend()?;
        nextcloud.mount_workspace(&storage_ws).await?;
        let conflicts = nextcloud.list_conflicts(&storage_ws)?;
        Ok((nextcloud as Arc<dyn StorageBackend>, conflicts))
    }

    // -----------------------------------------------------------------------
    // Editor In-Memory I/O & Atomic Save/Rotation Helpers (#37 / #38)
    // -----------------------------------------------------------------------

    /// Returns a reference to the underlying verified [`VeilApiClient`].
    #[must_use]
    pub(crate) fn api_client(&self) -> &VeilApiClient {
        &self.api
    }

    /// Returns a reference to the local owner-only [`SessionStore`] (keystores & pins).
    #[must_use]
    pub(crate) fn session_store(&self) -> &SessionStore {
        &self.store
    }

    /// Returns the optional pinned Ed25519 capability verifying-key fingerprint.
    #[must_use]
    pub(crate) fn pinned_capability_key_fingerprint(&self) -> Option<&str> {
        self.config.pinned_capability_key_fingerprint.as_deref()
    }

    /// Returns the last observed blind-storage optimistic concurrency [`VersionToken`]
    /// for an active Rust-side document session.
    pub fn document_blob_version(
        &self,
        document_session_id: Uuid,
    ) -> Result<VersionToken, DesktopError> {
        let docs = lock_unpoisoned(&self.active_documents);
        docs.docs
            .get(&document_session_id)
            .map(|doc| doc.blob_version.clone())
            .ok_or(DesktopError::DocumentSessionNotFound(document_session_id))
    }

    /// Prepares an active [`CapabilityAccessMode::Editable`] document session for atomic
    /// save/rotation while enforcing canonical lock order (`session` -> `active_documents`),
    /// `expected_session_id` continuity, access-token expiry, and capability-claim expiry.
    #[allow(clippy::used_underscore_binding)]
    pub(crate) fn prepare_editable_document_for_save(
        &self,
        document_session_id: Uuid,
        expected_session_id: Option<Uuid>,
        op_registry: &PurgeRegistry,
    ) -> Result<EditableSaveSnapshot, DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;

        let now = self.now();
        let slot = lock_unpoisoned(&self.session);
        let (session_handle, active_session_id) = match &*slot {
            SessionSlot::Unauthenticated => {
                return Err(DesktopError::NotAuthenticated(
                    "no active desktop session; log in first".to_owned(),
                ));
            }
            SessionSlot::PendingTotp { .. } => {
                return Err(DesktopError::TotpRequired(
                    "complete TOTP verification before saving documents".to_owned(),
                ));
            }
            SessionSlot::Locked { .. } => {
                return Err(DesktopError::SessionLocked(
                    "desktop session is locked; re-authenticate to save documents".to_owned(),
                ));
            }
            SessionSlot::Authenticated {
                handle,
                session_id,
                access_expires_at,
                ..
            } => {
                if let Some(expected) = expected_session_id
                    && *session_id != expected
                {
                    return Err(DesktopError::SessionLocked(
                        "active desktop session changed; document save rejected".to_owned(),
                    ));
                }
                if now >= *access_expires_at {
                    return Err(DesktopError::SessionLocked(
                        "desktop session access token expired; re-authenticate to save".to_owned(),
                    ));
                }
                let copy = handle.with_lock(|v| v.clone());
                (op_registry.register_secret(copy), *session_id)
            }
        };

        let docs_state = lock_unpoisoned(&self.active_documents);
        let Some(doc) = docs_state.docs.get(&document_session_id) else {
            session_handle.purge_now();
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if doc.summary.access_mode != CapabilityAccessMode::Editable {
            session_handle.purge_now();
            return Err(DesktopError::CapabilityDenied(
                "document session is view-only; saving or modifying ciphertext is forbidden"
                    .to_owned(),
            ));
        }
        if now >= doc.summary.claim_expires_at {
            session_handle.purge_now();
            return Err(DesktopError::CapabilityDenied(
                "document capability claim has expired; re-open the document before saving"
                    .to_owned(),
            ));
        }

        let metadata_clone = doc._metadata_handle.with_lock(|m| m.clone());
        let metadata_handle = op_registry.register_secret(metadata_clone);

        Ok(EditableSaveSnapshot {
            session_handle,
            expected_session_id: active_session_id,
            summary: doc.summary.clone(),
            expected_blob_version: doc.blob_version.clone(),
            metadata_handle,
            initial_switch_epoch: docs_state.workspace_switch_epoch,
        })
    }

    /// Resolves the target [`DeviceId`] and unlocks the local encrypted X25519 keypair
    /// into `op_registry` without retaining the passphrase.
    pub(crate) fn resolve_and_unlock_device_keypair(
        &self,
        session_handle: &SharedSecretHandle<LocalSession>,
        explicit_device_id: Option<&str>,
        passphrase_handle: &SharedSecretHandle<SecretText>,
        op_registry: &PurgeRegistry,
    ) -> Result<(DeviceId, SharedSecretHandle<ClientKeyPair>), DesktopError> {
        let device_id =
            session_handle.with_lock(|session| resolve_device_id(session, explicit_device_id))?;
        let keypair_handle =
            self.unlock_device_keypair(session_handle, &device_id, passphrase_handle, op_registry)?;
        Ok((device_id, keypair_handle))
    }

    /// Re-verifies exact `expected_session_id`, workspace-switch epoch, active document
    /// presence, and `CapabilityAccessMode::Editable` continuity across `.await` boundaries
    /// strictly in canonical lock order (`session` -> `active_documents`).
    pub(crate) fn verify_save_session_continuity(
        &self,
        expected_session_id: Uuid,
        document_session_id: Uuid,
        initial_switch_epoch: u64,
    ) -> Result<(), DesktopError> {
        self.ensure_display_capture_protection_for_document_access()?;

        let now = self.now();
        let slot = lock_unpoisoned(&self.session);
        match &*slot {
            SessionSlot::Unauthenticated => {
                return Err(DesktopError::NotAuthenticated(
                    "desktop session ended while saving document".to_owned(),
                ));
            }
            SessionSlot::PendingTotp { .. } => {
                return Err(DesktopError::TotpRequired(
                    "TOTP verification required; save aborted".to_owned(),
                ));
            }
            SessionSlot::Locked { .. } => {
                return Err(DesktopError::SessionLocked(
                    "desktop session locked while saving document".to_owned(),
                ));
            }
            SessionSlot::Authenticated {
                session_id,
                access_expires_at,
                ..
            } => {
                if *session_id != expected_session_id {
                    return Err(DesktopError::SessionLocked(
                        "active desktop session changed while saving document".to_owned(),
                    ));
                }
                if now >= *access_expires_at {
                    return Err(DesktopError::SessionLocked(
                        "desktop session expired while saving document".to_owned(),
                    ));
                }
            }
        }

        let docs_state = lock_unpoisoned(&self.active_documents);
        if docs_state.workspace_switch_epoch != initial_switch_epoch {
            return Err(DesktopError::SessionLocked(
                "workspace switched or purged while saving document".to_owned(),
            ));
        }
        let Some(doc) = docs_state.docs.get(&document_session_id) else {
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };
        if doc.summary.access_mode != CapabilityAccessMode::Editable {
            return Err(DesktopError::CapabilityDenied(
                "document session is view-only; save rejected".to_owned(),
            ));
        }
        Ok(())
    }

    /// Atomically installs updated metadata, swap-pinned plaintext, `opaque_blob_id`,
    /// `key_version`, and `blob_version` into an active [`ActiveDocumentSession`] after
    /// storage commit while purging the superseded handles.
    #[allow(clippy::used_underscore_binding)]
    pub(crate) fn commit_saved_document_state(
        &self,
        expected_session_id: Uuid,
        document_session_id: Uuid,
        initial_switch_epoch: u64,
        mut commit: SavedDocumentCommit,
    ) -> Result<OpenDocumentSessionDto, DesktopError> {
        if let Err(err) = self.ensure_display_capture_protection_for_document_access() {
            commit.plaintext.purge();
            return Err(err);
        }

        let slot = lock_unpoisoned(&self.session);
        let session_matches = matches!(
            *slot,
            SessionSlot::Authenticated { session_id, .. } if session_id == expected_session_id
        );
        if !session_matches {
            commit.plaintext.purge();
            return Err(DesktopError::SessionLocked(
                "session changed or locked before committing saved document state".to_owned(),
            ));
        }

        let mut docs_state = lock_unpoisoned(&self.active_documents);
        if docs_state.workspace_switch_epoch != initial_switch_epoch {
            commit.plaintext.purge();
            return Err(DesktopError::SessionLocked(
                "workspace switched before committing saved document state".to_owned(),
            ));
        }
        let Some(doc) = docs_state.docs.get_mut(&document_session_id) else {
            commit.plaintext.purge();
            return Err(DesktopError::DocumentSessionNotFound(document_session_id));
        };

        doc.blob_version = commit.blob_version;
        doc.summary.opaque_blob_id = commit.opaque_blob_id;
        doc.summary.key_version = commit.key_version;
        doc.summary.cipher_suite = commit.cipher_suite;
        doc.summary.document_version = commit.metadata.version;
        doc.summary.plaintext_bytes = commit.plaintext_bytes;
        doc.summary.plaintext_sha256 = commit.plaintext_sha256;
        doc.summary.modified_at = commit.metadata.modified_at;
        doc.summary.claim_expires_at = commit.claim_expires_at;

        // Immediately scrub superseded metadata & plaintext before replacing handles.
        doc._metadata_handle.purge_now();
        doc._plaintext_handle.purge_now();
        doc._metadata_handle = doc.doc_registry.register_secret(commit.metadata);
        doc._plaintext_handle = doc.doc_registry.register_secret(commit.plaintext);

        Ok(doc.summary.clone())
    }

    // -----------------------------------------------------------------------
    // OS Display-Capture Protection Helpers (#46 / #47)
    // -----------------------------------------------------------------------

    /// Attaches a [`DisplayProtectionManager`] used to enforce fail-closed OS
    /// display-capture protection before sensitive documents or workspace metadata
    /// are opened, listed, viewed, edited, watermarked, or saved.
    pub fn attach_display_protection(&self, manager: Arc<DisplayProtectionManager>) {
        if let Ok(mut guard) = self.display_protection.lock() {
            *guard = Some(manager);
        } else {
            tracing::error!(
                "display protection manager mutex poisoned during attach; keeping fail-closed poisoned state"
            );
        }
    }

    /// Returns the attached [`DisplayProtectionManager`], if configured and unlocked.
    #[must_use]
    pub fn display_protection_manager(&self) -> Option<Arc<DisplayProtectionManager>> {
        self.display_protection
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Registers a callback invoked when active decrypted documents are purged due
    /// to display-capture protection loss (without logging out the user).
    ///
    /// Callbacks execute strictly after `session` and `active_documents` locks are
    /// released and return the count of cleared subsystem records (e.g., view-only
    /// renderer sessions).
    pub fn register_document_loss_hook<F>(&self, hook: F)
    where
        F: Fn() -> usize + Send + Sync + 'static,
    {
        lock_unpoisoned(&self.document_loss_hooks).push(Arc::new(hook));
    }

    pub(crate) fn current_display_protection_manager_and_epoch(
        &self,
    ) -> Result<Option<(Arc<DisplayProtectionManager>, u64)>, DesktopError> {
        let manager = match self.display_protection.lock() {
            Ok(guard) => guard.clone(),
            Err(_poisoned) => {
                return Err(DesktopError::SecurityPolicyViolation(
                    "display capture protection state lock poisoned; failing closed".to_owned(),
                ));
            }
        };
        Ok(manager.map(|mgr| {
            let epoch = mgr.failure_epoch();
            (mgr, epoch)
        }))
    }

    /// Verifies that OS display-capture protection permits sensitive document access.
    ///
    /// Clones the manager `Arc` and releases `self.display_protection` before running
    /// policy evaluation so no mutex is ever nested with `self.session` or
    /// `self.active_documents`. Fails closed without panicking if the mutex is poisoned.
    pub fn ensure_display_capture_protection_for_document_access(
        &self,
    ) -> Result<(), DesktopError> {
        let manager = match self.display_protection.lock() {
            Ok(guard) => guard.clone(),
            Err(_poisoned) => {
                return Err(DesktopError::SecurityPolicyViolation(
                    "display capture protection state lock poisoned; failing closed".to_owned(),
                ));
            }
        };
        if let Some(mgr) = manager {
            mgr.ensure_sensitive_document_access_allowed()?;
        }
        Ok(())
    }

    /// Immediately closes and zeroizes all active decrypted Rust-side document sessions
    /// and invokes registered document-loss hooks (such as [`crate::viewer::ViewerState`])
    /// when OS display-capture protection degrades mid-session (without logging out the
    /// authenticated user), acquiring locks strictly in canonical `session` ->
    /// `active_documents` order.
    #[must_use]
    pub fn purge_documents_for_display_protection_loss(&self) -> PurgeSummary {
        let drained = {
            // Canonical lock order: `session` -> `active_documents`.
            let _session_guard = lock_unpoisoned(&self.session);
            let mut docs = lock_unpoisoned(&self.active_documents);
            docs.display_protection_purge_epoch =
                docs.display_protection_purge_epoch.saturating_add(1);
            drain_active_documents_locked(&mut docs)
        };
        let mut summary = self.purge_drained_documents(drained);
        self.watermark_state().purge();

        // Snapshot hooks and release `document_loss_hooks` before invoking them so
        // subsystem locks (e.g., `ViewerState`) never nest with `DesktopAppState` locks.
        let hooks: Vec<DocumentLossHook> = lock_unpoisoned(&self.document_loss_hooks).clone();
        let mut cleared_subsystem_sessions: usize = 0;
        for hook in hooks {
            cleared_subsystem_sessions = cleared_subsystem_sessions.saturating_add(hook());
        }
        summary.purged_secret_targets = summary
            .purged_secret_targets
            .saturating_add(cleared_subsystem_sessions);

        tracing::warn!(
            purged_document_sessions = summary.purged_document_sessions,
            cleared_subsystem_sessions,
            purged_secret_targets = summary.purged_secret_targets,
            "purged active decrypted document sessions due to display-capture protection failure"
        );
        summary
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    fn insert_test_document_session(
        &self,
        plaintext: &[u8],
    ) -> (
        Uuid,
        SharedSecretHandle<DocumentMetadata>,
        SharedSecretHandle<ZeroizingPlaintext>,
    ) {
        let doc_registry = PurgeRegistry::new();
        let meta = DocumentMetadata::from_virtual_path(
            "/Confidential/Board_Memo.pdf",
            "application/pdf",
            Some(u64::try_from(plaintext.len()).unwrap_or(0)),
        )
        .unwrap();
        let pt = ZeroizingPlaintext::with_policy(plaintext, MemoryLockPolicy::NoLock).unwrap();
        let meta_handle = doc_registry.register_secret(meta);
        let pt_handle = doc_registry.register_secret(pt);
        let doc_id = Uuid::new_v4();
        let now = self.now();
        let summary = OpenDocumentSessionDto {
            document_session_id: doc_id,
            workspace_id: "ws_test".to_owned(),
            resource_id: "res_test".to_owned(),
            opaque_blob_id: "blob_test".to_owned(),
            key_version: 1,
            cipher_suite: CipherSuite::Aes256Gcm.as_str().to_owned(),
            claim_id: Uuid::new_v4(),
            server_key_id: "cap_ed25519_0000000000000000".to_owned(),
            access_mode: veil_cli::CapabilityAccessMode::ViewOnly,
            watermark_required: true,
            watermark_label: Some("CONFIDENTIAL".to_owned()),
            original_filename: "Board_Memo.pdf".to_owned(),
            virtual_path: "/Confidential/Board_Memo.pdf".to_owned(),
            mime_hint: "application/pdf".to_owned(),
            document_version: 1,
            plaintext_bytes: u64::try_from(plaintext.len()).unwrap_or(0),
            plaintext_sha256: hex::encode(Sha256::digest(plaintext)),
            created_at: now,
            modified_at: now,
            opened_at: now,
            claim_expires_at: now,
        };
        let active = ActiveDocumentSession {
            summary,
            blob_version: VersionToken::from_revision(1),
            doc_registry,
            _metadata_handle: meta_handle.clone(),
            _plaintext_handle: pt_handle.clone(),
        };
        lock_unpoisoned(&self.active_documents)
            .docs
            .insert(doc_id, active);
        (doc_id, meta_handle, pt_handle)
    }
}

fn drain_active_documents_locked(state: &mut ActiveDocumentsState) -> Vec<ActiveDocumentSession> {
    state.workspace_switch_epoch = state.workspace_switch_epoch.wrapping_add(1);
    state.active_workspace_scope = None;
    let keys: Vec<Uuid> = state.docs.keys().copied().collect();
    let mut removed = Vec::with_capacity(keys.len());
    for id in keys {
        if let Some(doc) = state.docs.remove(&id) {
            removed.push(doc);
        }
    }
    removed
}

fn drain_foreign_workspace_documents_locked(
    state: &mut ActiveDocumentsState,
    target_ws_id: &str,
) -> Vec<ActiveDocumentSession> {
    state.workspace_switch_epoch = state.workspace_switch_epoch.wrapping_add(1);
    state.active_workspace_scope = Some(target_ws_id.to_owned());
    let foreign_keys: Vec<Uuid> = state
        .docs
        .iter()
        .filter(|(_, doc)| doc.summary.workspace_id != target_ws_id)
        .map(|(id, _)| *id)
        .collect();
    let mut removed = Vec::with_capacity(foreign_keys.len());
    for id in foreign_keys {
        if let Some(doc) = state.docs.remove(&id) {
            removed.push(doc);
        }
    }
    removed
}

fn resolve_device_id(
    session: &LocalSession,
    explicit: Option<&str>,
) -> Result<DeviceId, DesktopError> {
    let raw = explicit
        .filter(|s| !s.trim().is_empty())
        .or(session.active_device_id.as_deref())
        .ok_or_else(|| {
            DesktopError::Config(
                "no active enrolled device configured; enroll a device or supply `device_id`"
                    .to_owned(),
            )
        })?;
    Ok(DeviceId::new(raw)?)
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn test_state(tmp: &tempfile::TempDir) -> DesktopAppState {
        DesktopAppState::new(DesktopRuntimeConfig {
            server_url: "http://127.0.0.1:8443".to_owned(),
            nextcloud_url: "http://127.0.0.1:8088".to_owned(),
            config_dir: tmp.path().join("cfg"),
            sync_root: Some(tmp.path().join("sync")),
            pinned_capability_key_fingerprint: None,
            kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
        })
        .unwrap()
    }

    #[test]
    fn initial_state_is_unauthenticated_and_rejects_unknown_document_close() {
        let tmp = tempdir().unwrap();
        let state = test_state(&tmp);

        let status = state.app_status();
        assert!(status.csp_enforced);
        assert!(status.sync_root_configured);
        assert_eq!(status.open_document_sessions, 0);

        let sess = state.session_state();
        assert_eq!(sess.status, SessionLifecycleStatus::Unauthenticated);
        assert_eq!(sess.open_document_sessions.len(), 0);

        let unknown_id = Uuid::new_v4();
        let err = state.close_document_session(unknown_id).unwrap_err();
        assert!(matches!(err, DesktopError::DocumentSessionNotFound(id) if id == unknown_id));
    }

    #[test]
    fn close_document_session_and_lifecycle_teardown_immediately_zeroize_handles() {
        let tmp = tempdir().unwrap();
        let state = test_state(&tmp);

        // Open two Rust-side document sessions and verify individual close scrubs immediately.
        let (doc1, meta1, pt1) = state.insert_test_document_session(b"SECRET_DOC_ONE_PLAINTEXT");
        let (doc2, meta2, pt2) = state.insert_test_document_session(b"SECRET_DOC_TWO_PLAINTEXT");
        assert_eq!(state.open_document_session_count(), 2);
        assert!(!pt1.is_purged());
        assert!(!meta1.is_purged());

        let close_resp = state.close_document_session(doc1).unwrap();
        assert!(close_resp.closed);
        assert_eq!(close_resp.remaining_open_sessions, 1);
        assert!(close_resp.purged_targets >= 2);
        assert!(pt1.is_purged());
        assert!(meta1.is_purged());
        assert!(!pt2.is_purged());

        // Window close hook purges remaining open document sessions immediately.
        let win_purge = state.purge_all_for_window_close();
        assert_eq!(win_purge.purged_document_sessions, 1);
        assert!(win_purge.purged_secret_targets >= 2);
        assert_eq!(state.open_document_session_count(), 0);
        assert!(pt2.is_purged());
        assert!(meta2.is_purged());

        // App exit hook purges all open sessions + registered session secrets.
        let (_doc3, meta3, pt3) = state.insert_test_document_session(b"SECRET_DOC_THREE_EXIT");
        let sess_secret = state
            .session_purge_registry()
            .register_secret(SecretText::new("BEARER_ACCESS_TOKEN_SENTINEL"));
        assert!(!pt3.is_purged());
        assert!(!sess_secret.is_purged());

        let exit_purge = state.purge_all_for_app_exit();
        assert_eq!(exit_purge.purged_document_sessions, 1);
        assert_eq!(state.open_document_session_count(), 0);
        assert!(pt3.is_purged());
        assert!(meta3.is_purged());
        assert!(sess_secret.is_purged());
        assert_ne!(doc2, doc1);
    }

    #[tokio::test]
    async fn unauthenticated_and_locked_states_fail_closed_on_protected_commands() {
        let tmp = tempdir().unwrap();
        let state = test_state(&tmp);

        let totp_err = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new("123456"),
            })
            .await
            .unwrap_err();
        assert!(matches!(totp_err, DesktopError::NotAuthenticated(_)));

        let list_err = state
            .list_workspace_entries(ListWorkspaceEntriesRequest {
                workspace_id: veil_crypto::WorkspaceId::random().as_str().to_owned(),
                device_id: Some("dev_01".to_owned()),
                passphrase: SecretText::new("passphrase"),
            })
            .await
            .unwrap_err();
        assert!(matches!(list_err, DesktopError::NotAuthenticated(_)));

        let open_err = state
            .open_document_session(OpenDocumentSessionRequest {
                workspace_id: veil_crypto::WorkspaceId::random().as_str().to_owned(),
                resource_id: "res_001".to_owned(),
                device_id: Some("dev_01".to_owned()),
                passphrase: SecretText::new("passphrase"),
            })
            .await
            .unwrap_err();
        assert!(matches!(open_err, DesktopError::NotAuthenticated(_)));
    }

    #[test]
    fn purge_documents_not_in_workspace_only_scrubs_foreign_workspace_docs() {
        let tmp = tempdir().unwrap();
        let state = test_state(&tmp);

        let (_doc_a, _meta_a, pt_a) = state.insert_test_document_session(b"WS_A_SECRET");
        let (doc_b, _meta_b, pt_b) = state.insert_test_document_session(b"WS_B_SECRET");
        {
            let mut docs = lock_unpoisoned(&state.active_documents);
            if let Some(entry) = docs.docs.get_mut(&doc_b) {
                "ws_target".clone_into(&mut entry.summary.workspace_id);
            }
        }

        // Session-scoped purge MUST no-op when no matching authenticated session exists.
        let stale_summary =
            state.purge_documents_not_in_workspace_for_session(Uuid::new_v4(), "ws_other");
        assert_eq!(stale_summary.purged_document_sessions, 0);
        assert_eq!(state.open_document_session_count(), 2);
        let stale_switch = state.purge_documents_for_workspace_switch_for_session(Uuid::new_v4());
        assert_eq!(stale_switch.purged_document_sessions, 0);
        assert_eq!(state.open_document_session_count(), 2);

        let summary = state.purge_documents_not_in_workspace("ws_target");
        assert_eq!(summary.purged_document_sessions, 1);
        assert!(summary.purged_secret_targets >= 2);
        assert!(pt_a.is_purged());
        assert!(!pt_b.is_purged());
        assert_eq!(state.open_document_session_count(), 1);
    }

    #[test]
    fn discover_local_workspaces_enforces_strict_opaque_ids_and_rejects_symlinks() {
        let tmp = tempdir().unwrap();
        let state = test_state(&tmp);

        let valid_sync_ws = veil_crypto::WorkspaceId::random().as_str().to_owned();
        let valid_state_ws = veil_crypto::WorkspaceId::random().as_str().to_owned();
        let ws_dir = tmp.path().join("cfg").join("workspaces");
        let veil_dir = tmp.path().join("sync").join(NEXTCLOUD_VEIL_ROOT_DIR);
        fs::create_dir_all(&ws_dir).unwrap();
        fs::create_dir_all(&veil_dir).unwrap();

        // Valid opaque workspace directory under sync_root/Veil/
        fs::create_dir_all(veil_dir.join(&valid_sync_ws)).unwrap();
        // Plaintext directory name that MUST be rejected
        fs::create_dir_all(veil_dir.join("Payroll_2026_Confidential")).unwrap();

        // Valid opaque workspace state JSON under config_dir/workspaces/
        let ws_store = WorkspaceStateStore::from_session_store(&state.store);
        let state_ws_core = WorkspaceId::new(&valid_state_ws).unwrap();
        let valid_record = veil_cli::LocalWorkspaceState {
            version: 1,
            workspace_id: valid_state_ws.clone(),
            manifest_resource_id: "res_manifest_valid".to_owned(),
            manifest_blob_id: Some("blob_manifest_valid".to_owned()),
            mounted_at: Utc::now(),
            pending_wkek_envelopes: Vec::new(),
        };
        ws_store.save(&state_ws_core, &valid_record).unwrap();

        // Plaintext state JSON that MUST be rejected
        let plain_json = serde_json::to_vec(&valid_record).unwrap();
        fs::write(ws_dir.join("Plaintext_State_Name.json"), &plain_json).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside_dir = tmp.path().join("outside_dir");
            fs::create_dir_all(&outside_dir).unwrap();
            let symlink_ws = veil_crypto::WorkspaceId::random().as_str().to_owned();
            symlink(&outside_dir, veil_dir.join(&symlink_ws)).unwrap();
            symlink(&outside_dir, veil_dir.join("etc_symlink_leak")).unwrap();

            let outside_state = tmp.path().join("outside_ws.json");
            let symlink_state_ws = veil_crypto::WorkspaceId::random().as_str().to_owned();
            let outside_record = veil_cli::LocalWorkspaceState {
                version: 1,
                workspace_id: symlink_state_ws.clone(),
                manifest_resource_id: "res_manifest_symlink".to_owned(),
                manifest_blob_id: Some("blob_symlink_leak".to_owned()),
                mounted_at: Utc::now(),
                pending_wkek_envelopes: Vec::new(),
            };
            fs::write(&outside_state, serde_json::to_vec(&outside_record).unwrap()).unwrap();
            symlink(
                &outside_state,
                ws_dir.join(format!("{symlink_state_ws}.json")),
            )
            .unwrap();
        }

        let discovered = state.discover_local_workspaces();
        let ids: Vec<&str> = discovered.iter().map(|d| d.workspace_id.as_str()).collect();
        let mut expected = vec![valid_sync_ws.as_str(), valid_state_ws.as_str()];
        expected.sort_unstable();
        assert_eq!(ids, expected);
    }

    #[test]
    fn poisoned_display_protection_slot_mutex_fails_closed_without_panicking() {
        let tmp = tempdir().unwrap();
        let state = Arc::new(test_state(&tmp));

        let poison_state = Arc::clone(&state);
        let join_res = std::thread::spawn(move || {
            let _guard = poison_state
                .display_protection
                .lock()
                .expect("acquire display_protection lock to poison");
            panic!("intentional panic while holding DesktopAppState::display_protection");
        })
        .join();
        assert!(join_res.is_err(), "poisoning thread must panic");

        let err = state
            .ensure_display_capture_protection_for_document_access()
            .expect_err("poisoned display_protection lock must fail closed");
        assert!(matches!(
            err,
            DesktopError::SecurityPolicyViolation(ref msg) if msg.contains("poisoned")
        ));
        assert!(state.display_protection_manager().is_none());
    }
}
