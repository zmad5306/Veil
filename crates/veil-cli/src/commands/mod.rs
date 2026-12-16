//! CLI subcommand implementations (`admin`, `auth`, `totp`, `identity`, `device`, `workspace`, `documents`).

pub mod admin;
pub mod auth;
pub mod device;
pub mod documents;
pub mod identity;
pub mod totp;
pub mod workspace;

use core::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Client, Method, StatusCode, Url};
use serde::Serialize;
use veil_core::{DeviceId, ResourceId, WorkspaceId};
use veil_crypto::{KdfParams, PurgeRegistry, SharedSecretHandle};
use veil_storage::{
    BlobAddress, BlobId, BlobMetadata, NEXTCLOUD_VEIL_ROOT_DIR, NextcloudSyncBackend,
    NextcloudSyncConfig, NextcloudWebDavAuth, NextcloudWebDavBackend, NextcloudWebDavConfig,
    StorageBackend, StorageError,
};
use zeroize::Zeroizing;

use crate::CliStorageConfig;
use crate::capability::CapabilityAccessMode;
use crate::client::{KeyEnvelopeAccessResponseDto, VeilApiClient};
use crate::envelope_codec::WORKSPACE_MANIFEST_RESOURCE_ID;
use crate::error::CliError;
use crate::keystore::{EncryptedDeviceKeystore, UnlockedDeviceKeypair};
use crate::secret::SecretInput;
use crate::session::{LocalSession, SessionStore};
use crate::workspace_state::WorkspaceStateStore;

use std::borrow::Cow;
use std::fmt::Write as _;

/// Clock callback providing the current UTC timestamp for capability expiry and step-up checks.
pub type CliClock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Maximum encrypted workspace manifest blob size read into memory (8 MiB + 1 KiB framing slack,
/// aligned with `veil_crypto::EncryptedWorkspaceManifest`'s 8 MiB wire ceiling).
pub const MAX_MANIFEST_BLOB_BYTES: usize = 8 * 1024 * 1024 + 1024;

/// Maximum encrypted document ciphertext blob size read into memory by CLI operations (256 MiB).
pub const MAX_DOCUMENT_BLOB_BYTES: usize = 256 * 1024 * 1024;

/// Returns `true` when `ch` is an unsafe terminal control, ANSI escape initiator,
/// Unicode line/paragraph separator, or bidirectional formatting control character.
const fn is_unsafe_terminal_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'..='\u{009F}'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Escapes ANSI/C0/DEL/C1 control characters, Unicode line/paragraph separators, and
/// bidirectional formatting controls for safe human-readable CLI terminal output.
///
/// Never mutates stored values or `--json` output; returns `Cow::Borrowed` untouched when
/// all characters are already terminal-safe (including normal ASCII, Windows paths, and
/// ordinary Unicode such as CJK, accented scripts, Cyrillic, and emoji).
#[must_use]
pub fn sanitize_terminal_text(raw: &str) -> Cow<'_, str> {
    if !raw.chars().any(is_unsafe_terminal_char) {
        return Cow::Borrowed(raw);
    }

    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_unsafe_terminal_char(ch) {
            let code = u32::from(ch);
            if code <= 0xFF {
                let _ = write!(&mut escaped, "\\x{code:02x}");
            } else {
                let _ = write!(&mut escaped, "\\u{{{code:04x}}}");
            }
        } else {
            escaped.push(ch);
        }
    }
    Cow::Owned(escaped)
}

/// Returns `true` when `raw` is a syntactically valid Veil workspace identifier safe to
/// interpolate into copy-pasteable CLI commands (`veil workspace rotate-wkek --workspace-id <WS>`).
///
/// Rejects leading-hyphen option-injection tokens (`--remove-member`, `-h`, etc.), requires the
/// canonical `ws_` prefix, and validates full [`WorkspaceId`] syntax (no whitespace, control
/// characters, or shell metacharacters).
#[must_use]
pub(crate) fn is_safe_copy_paste_workspace_id(raw: &str) -> bool {
    !raw.starts_with('-') && raw.starts_with("ws_") && WorkspaceId::new(raw).is_ok()
}

/// Execution context shared across all CLI subcommands.
///
/// Injecting `input`, `stdout`, `stderr`, `kdf_params`, `sync_root`, and `clock`
/// enables deterministic end-to-end integration tests alongside production terminal execution.
pub struct CommandContext<'a> {
    /// HTTP client targeting the Veil Orchestration Server.
    pub api: VeilApiClient,
    /// Owner-only local session and keystore storage manager.
    pub store: SessionStore,
    /// Configured local Nextcloud sync root (`--sync-root` / `VEIL_SYNC_ROOT`), if local sync is active.
    pub sync_root: Option<PathBuf>,
    /// Resolved blind storage backend configuration (direct Nextcloud `WebDAV` HTTPS or local sync).
    pub storage: CliStorageConfig,
    /// Optional explicit SHA-256 fingerprint pin for the server's Ed25519 capability verifying key.
    pub pinned_capability_key_fingerprint: Option<String>,
    /// Phase-3 client-side enforcement: when `true` (`--require-blob-commitments` or
    /// `VEIL_REQUIRE_BLOB_COMMITMENTS=true`), fail closed on any uncommitted blob/manifest read
    /// even for resources not yet locally pinned.
    pub require_blob_commitments: bool,
    /// When `true`, emit machine-readable JSON to `stdout`.
    pub json: bool,
    /// Argon2id parameters used to seal newly generated local device keystores.
    pub kdf_params: KdfParams,
    /// Coordinated in-memory secret purge registry triggered on command exit.
    pub registry: PurgeRegistry,
    /// Clock provider for verifying capability claim and step-up validity windows.
    pub clock: CliClock,
    /// Credential / TOTP code input reader (hidden TTY or stdin).
    pub input: &'a mut dyn SecretInput,
    /// Standard output writer.
    pub stdout: &'a mut dyn io::Write,
    /// Standard error writer (prompts and diagnostics).
    pub stderr: &'a mut dyn io::Write,
}

impl fmt::Debug for CommandContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandContext")
            .field("api", &self.api)
            .field("store", &self.store)
            .field("sync_root", &self.sync_root)
            .field("storage", &self.storage)
            .field(
                "pinned_capability_key_fingerprint",
                &self.pinned_capability_key_fingerprint,
            )
            .field("require_blob_commitments", &self.require_blob_commitments)
            .field("json", &self.json)
            .field("kdf_params", &self.kdf_params)
            .field("input", &self.input)
            .finish_non_exhaustive()
    }
}

impl CommandContext<'_> {
    /// Returns the current UTC timestamp from the injected clock.
    #[must_use]
    pub fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    /// Returns the active local Nextcloud sync root if `nextcloud-local` folder sync is configured.
    ///
    /// Returns `None` when direct Nextcloud `WebDAV` HTTPS storage is active so commands like
    /// `veil open --output <PATH>` do not require a local sync folder on disk.
    #[must_use]
    pub fn effective_local_sync_root(&self) -> Option<&Path> {
        match &self.storage {
            CliStorageConfig::NextcloudLocal { sync_root } => Some(sync_root.as_path()),
            CliStorageConfig::NextcloudWebDav(_) => None,
            CliStorageConfig::Unconfigured => self.sync_root.as_deref(),
        }
    }

    /// Returns the configured local Nextcloud sync root or fails with [`CliError::Config`].
    pub fn require_sync_root(&self) -> Result<PathBuf, CliError> {
        self.effective_local_sync_root()
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                CliError::Config(
                    "Nextcloud sync root not configured; pass --sync-root <PATH> or set VEIL_SYNC_ROOT"
                        .to_owned(),
                )
            })
    }

    /// Writes a non-secret serializable output struct as pretty-printed JSON to `stdout`.
    pub(crate) fn write_json<T: Serialize>(&mut self, value: &T) -> Result<(), CliError> {
        let encoded = serde_json::to_string_pretty(value)
            .map_err(|_| CliError::Serialization("failed to format JSON output".to_owned()))?;
        writeln!(self.stdout, "{encoded}")?;
        self.stdout.flush()?;
        Ok(())
    }
}

/// Returns `true` if a fresh TOTP step-up verification should be performed before
/// invoking a step-up-protected server endpoint.
pub(crate) fn needs_step_up_refresh(
    session: &LocalSession,
    totp_stdin: bool,
    is_interactive: bool,
    now: DateTime<Utc>,
) -> bool {
    if totp_stdin {
        return true;
    }
    if !is_interactive {
        return false;
    }
    match (&session.step_up_token, session.step_up_expires_at) {
        (None, _) => true,
        (Some(_), Some(expires_at)) => expires_at <= now,
        (Some(_), None) => false,
    }
}

/// Ensures `session` carries a fresh TOTP step-up assertion when `totp_stdin` is set
/// or when running interactively with a missing/expired cached assertion.
pub(crate) async fn ensure_step_up(
    ctx: &mut CommandContext<'_>,
    session: &mut LocalSession,
    totp_stdin: bool,
) -> Result<(), CliError> {
    let now = ctx.now();
    if !needs_step_up_refresh(session, totp_stdin, ctx.input.is_interactive(), now) {
        return Ok(());
    }

    let mut code = ctx
        .input
        .read_totp_code("TOTP code: ", totp_stdin, ctx.stderr)?;
    if code.is_empty() {
        code.purge();
        return Err(CliError::TotpCodeRequired(
            "TOTP verification code must not be empty".to_owned(),
        ));
    }

    let verify_res = ctx.api.totp_verify(&session.access_token, &code).await;
    code.purge();
    let assertion = verify_res?;

    session.totp_enrolled = assertion.totp_confirmed;
    session.step_up_token = Some(assertion.step_up_token);
    session.step_up_verified_at = Some(assertion.verified_at);
    session.step_up_expires_at = Some(assertion.expires_at);
    ctx.store.save(session)
}

/// Resolves the active local [`DeviceId`] from an explicit flag or `session.active_device_id`.
pub(crate) fn resolve_device_id(
    session: &LocalSession,
    explicit: Option<&str>,
) -> Result<DeviceId, CliError> {
    let raw = explicit
        .or(session.active_device_id.as_deref())
        .ok_or_else(|| {
            CliError::Config(
                "no active enrolled device configured; run `veil device enroll --device-id <ID>` or pass --device-id"
                    .to_owned(),
            )
        })?;
    Ok(DeviceId::new(raw)?)
}

/// Loads the encrypted local device keystore for `device_id` and verifies account ownership.
pub(crate) fn load_device_keystore(
    ctx: &CommandContext<'_>,
    session: &LocalSession,
    device_id: &DeviceId,
) -> Result<EncryptedDeviceKeystore, CliError> {
    let path = ctx.store.device_keystore_path(device_id);
    if !path.exists() {
        return Err(CliError::Config(format!(
            "local encrypted device keystore not found for `{device_id}` at `{}`",
            path.display()
        )));
    }
    let keystore = EncryptedDeviceKeystore::load(&path)?;
    if keystore.user_id != session.user_id || keystore.device_id != device_id.as_str() {
        return Err(CliError::Config(
            "local device keystore account/device binding does not match active session".to_owned(),
        ));
    }
    Ok(keystore)
}

/// Prompts for the local device keystore passphrase, unlocks the [`UnlockedDeviceKeypair`]
/// (v3 hybrid PQ + Ed25519 `DPoP`, v2 hybrid `X25519 + ML-KEM-768`, or v1 classical `X25519`)
/// into swap-pinned memory registered with `ctx.registry`, attaches it as the active `DPoP`
/// signer on `ctx.api`, and immediately purges the passphrase.
pub(crate) fn unlock_device_keypair(
    ctx: &mut CommandContext<'_>,
    session: &LocalSession,
    device_id: &DeviceId,
    passphrase_stdin: bool,
) -> Result<SharedSecretHandle<UnlockedDeviceKeypair>, CliError> {
    let keystore = load_device_keystore(ctx, session, device_id)?;
    unlock_loaded_device_keypair(ctx, device_id, &keystore, passphrase_stdin)
}

/// Unlocks the local device keystore for `device_id` and attaches it as the active `DPoP`
/// signer on `ctx.api` **only** when the local keystore is a v3 keystore carrying an Ed25519
/// `DPoP` signing key (`keystore.has_signing_key()`).
///
/// For legacy v1/v2 keystores, returns `Ok(None)` without prompting for a passphrase so
/// commands that do not unwrap envelopes remain backward-compatible during Phase 1/2 rollouts.
pub(crate) fn unlock_device_keypair_if_v3(
    ctx: &mut CommandContext<'_>,
    session: &LocalSession,
    device_id: &DeviceId,
    passphrase_stdin: bool,
) -> Result<Option<SharedSecretHandle<UnlockedDeviceKeypair>>, CliError> {
    let keystore = load_device_keystore(ctx, session, device_id)?;
    if !keystore.has_signing_key() {
        return Ok(None);
    }
    Ok(Some(unlock_loaded_device_keypair(
        ctx,
        device_id,
        &keystore,
        passphrase_stdin,
    )?))
}

fn unlock_loaded_device_keypair(
    ctx: &mut CommandContext<'_>,
    device_id: &DeviceId,
    keystore: &EncryptedDeviceKeystore,
    passphrase_stdin: bool,
) -> Result<SharedSecretHandle<UnlockedDeviceKeypair>, CliError> {
    let passphrase =
        ctx.input
            .read_secret("Device keystore passphrase: ", passphrase_stdin, ctx.stderr)?;
    if passphrase.is_empty() {
        return Err(CliError::InvalidInput(
            "keystore passphrase must not be empty".to_owned(),
        ));
    }
    let passphrase_handle = ctx.registry.register_secret(passphrase);
    let unlock_res = passphrase_handle.with_lock(|pw| keystore.unlock(pw, &ctx.registry));
    passphrase_handle.purge_now();
    let keypair = unlock_res?;
    let handle = ctx.registry.register_secret(keypair);
    ctx.api.set_dpop_signer(device_id.clone(), handle.clone());
    Ok(handle)
}

/// Prompts for the account root identity keystore passphrase, rejecting empty input fail-closed.
pub(crate) fn read_root_passphrase(
    ctx: &mut CommandContext<'_>,
    from_stdin: bool,
) -> Result<crate::secret::SecretText, CliError> {
    let mut passphrase = ctx.input.read_secret(
        "Root identity keystore passphrase: ",
        from_stdin,
        ctx.stderr,
    )?;
    if passphrase.is_empty() {
        passphrase.purge();
        return Err(CliError::InvalidInput(
            "root identity keystore passphrase must not be empty".to_owned(),
        ));
    }
    Ok(passphrase)
}

/// Parses and validates a 64-character hexadecimal 32-byte SHA-256 fingerprint.
pub(crate) fn verify_hex_fingerprint_32(raw: &str, label: &str) -> Result<[u8; 32], CliError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(CliError::InvalidInput(format!(
            "{label} must be a 64-character hex SHA-256 digest"
        )));
    }
    let decoded = hex::decode(trimmed).map_err(|_| {
        CliError::InvalidInput(format!("{label} contains invalid hexadecimal characters"))
    })?;
    decoded
        .try_into()
        .map_err(|_| CliError::InvalidInput(format!("{label} must decode to exactly 32 bytes")))
}

/// Mounted blind storage handle backed by `Arc<dyn StorageBackend>`.
///
/// Optionally retains a typed Nextcloud handle strictly for non-secret workspace location
/// formatting and conflict-copy inspection (`list_conflicts`).
pub(crate) struct MountedCliStorage {
    backend: Arc<dyn StorageBackend>,
    local: Option<Arc<NextcloudSyncBackend>>,
    webdav: Option<Arc<NextcloudWebDavBackend>>,
}

impl MountedCliStorage {
    /// Borrows the underlying object-safe [`StorageBackend`] trait object.
    #[must_use]
    pub(crate) fn as_dyn(&self) -> &dyn StorageBackend {
        self.backend.as_ref()
    }

    /// Returns a non-secret human-readable location string for the mounted opaque workspace:
    /// the local filesystem directory path for `nextcloud-local`, or the sanitized remote
    /// `WebDAV` collection URL (containing zero credentials) for direct `nextcloud`.
    pub(crate) fn workspace_location(
        &self,
        storage_ws_id: &veil_storage::WorkspaceId,
    ) -> Result<String, CliError> {
        if let Some(local) = &self.local {
            let dir = local.workspace_dir(storage_ws_id).ok_or_else(|| {
                CliError::Config("mounted workspace directory could not be resolved".to_owned())
            })?;
            return Ok(dir.display().to_string());
        }
        if let Some(webdav) = &self.webdav {
            return Ok(webdav.workspace_collection_url(storage_ws_id));
        }
        Ok(format!("storage://{}", storage_ws_id.as_str()))
    }

    /// Lists active conflict copies in `storage_ws_id` without hydrating or decrypting blobs.
    pub(crate) async fn list_conflicts(
        &self,
        storage_ws_id: &veil_storage::WorkspaceId,
    ) -> Result<Vec<(BlobId, BlobMetadata)>, CliError> {
        if let Some(local) = &self.local {
            return Ok(local.list_conflicts(storage_ws_id)?);
        }
        if let Some(webdav) = &self.webdav {
            return Ok(webdav.list_conflicts(storage_ws_id).await?);
        }
        Ok(Vec::new())
    }
}

/// Opens the configured blind storage backend (`NextcloudWebDavBackend` or `NextcloudSyncBackend`)
/// and mounts ONLY the specified authorized `workspace_id`.
pub(crate) async fn open_mounted_storage(
    ctx: &CommandContext<'_>,
    workspace_id: &WorkspaceId,
) -> Result<MountedCliStorage, CliError> {
    let storage_ws = workspace_id.to_storage_id()?;
    match &ctx.storage {
        CliStorageConfig::NextcloudWebDav(config) => {
            let webdav = Arc::new(NextcloudWebDavBackend::new((**config).clone())?);
            let backend: Arc<dyn StorageBackend> = Arc::clone(&webdav) as Arc<dyn StorageBackend>;
            backend.mount_workspace(&storage_ws).await?;
            Ok(MountedCliStorage {
                backend,
                local: None,
                webdav: Some(webdav),
            })
        }
        CliStorageConfig::NextcloudLocal { sync_root } => {
            let config = NextcloudSyncConfig::from_nextcloud_root(sync_root.clone());
            let local = Arc::new(NextcloudSyncBackend::new(config)?);
            let backend: Arc<dyn StorageBackend> = Arc::clone(&local) as Arc<dyn StorageBackend>;
            backend.mount_workspace(&storage_ws).await?;
            Ok(MountedCliStorage {
                backend,
                local: Some(local),
                webdav: None,
            })
        }
        CliStorageConfig::Unconfigured => Err(CliError::Config(
            "storage backend not configured; configure direct Nextcloud HTTPS \
             (--nextcloud-url and --nextcloud-user with VEIL_NEXTCLOUD_APP_PASSWORD, \
             VEIL_NEXTCLOUD_BEARER_TOKEN, or --nextcloud-password-stdin) or pass \
             --storage-backend nextcloud-local with --sync-root <PATH> / VEIL_SYNC_ROOT \
             for local folder sync"
                .to_owned(),
        )),
    }
}

/// Mounts the workspace storage backend when configured, returning `Ok(None)` ONLY when
/// `ctx.storage` is `CliStorageConfig::Unconfigured` (never swallowing real storage I/O errors).
pub(crate) async fn open_mounted_storage_optional(
    ctx: &CommandContext<'_>,
    workspace_id: &WorkspaceId,
) -> Result<Option<MountedCliStorage>, CliError> {
    if matches!(ctx.storage, CliStorageConfig::Unconfigured) {
        return Ok(None);
    }
    open_mounted_storage(ctx, workspace_id).await.map(Some)
}

/// Inspects `path` via `lstat`/`symlink_metadata` without following symlinks and without creating
/// any directories on disk.
///
/// Returns:
/// - `Ok(true)` when `path` exists as a non-symlink directory.
/// - `Ok(false)` when `path` does not exist (`io::ErrorKind::NotFound`).
/// - `Err(CliError::Storage(..))` when `path` is a symlink/non-directory or inaccessible due to
///   permissions or other OS errors (fail closed).
fn probe_existing_non_symlink_dir(path: &Path, label: &str) -> Result<bool, CliError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CliError::Storage(StorageError::Io(format!(
                    "refusing to inspect symlinked or non-directory {label} `{}`",
                    path.display()
                ))));
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CliError::Storage(StorageError::Offline(format!(
            "{label} `{}` is not accessible: {err}",
            path.display()
        )))),
    }
}

/// Opens a local blind storage workspace strictly read-only without creating any missing
/// directories on disk.
///
/// Returns `Ok(None)` when `<sync_root>`, `<sync_root>/Veil`, or `<sync_root>/Veil/<ws_id>` does
/// not exist yet (succeeding cleanly even on `0o500` read-only sync roots). All symlink,
/// non-directory, and permission/I/O security checks remain strictly fail-closed.
pub(crate) async fn open_mounted_storage_read_only(
    ctx: &CommandContext<'_>,
    workspace_id: &WorkspaceId,
) -> Result<Option<MountedCliStorage>, CliError> {
    let storage_ws = workspace_id.to_storage_id()?;
    match &ctx.storage {
        CliStorageConfig::NextcloudLocal { sync_root } => {
            if !probe_existing_non_symlink_dir(sync_root, "Nextcloud sync root")? {
                return Ok(None);
            }
            let veil_root = sync_root.join(NEXTCLOUD_VEIL_ROOT_DIR);
            if !probe_existing_non_symlink_dir(&veil_root, "Nextcloud Veil root")? {
                return Ok(None);
            }
            let ws_dir = veil_root.join(storage_ws.as_str());
            match std::fs::symlink_metadata(&ws_dir) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => {
                    return Err(CliError::Storage(StorageError::Offline(format!(
                        "workspace directory `{}` is not accessible: {err}",
                        ws_dir.display()
                    ))));
                }
            }

            let config = NextcloudSyncConfig::from_nextcloud_root(sync_root.clone())
                .with_create_missing_dirs(false);
            let local = Arc::new(NextcloudSyncBackend::new(config)?);
            let backend: Arc<dyn StorageBackend> = Arc::clone(&local) as Arc<dyn StorageBackend>;
            match backend.mount_workspace(&storage_ws).await {
                Ok(()) => Ok(Some(MountedCliStorage {
                    backend,
                    local: Some(local),
                    webdav: None,
                })),
                Err(StorageError::Offline(_))
                    if matches!(
                        std::fs::symlink_metadata(&ws_dir),
                        Err(ref e) if e.kind() == io::ErrorKind::NotFound
                    ) =>
                {
                    Ok(None)
                }
                Err(err) => Err(CliError::Storage(err)),
            }
        }
        CliStorageConfig::NextcloudWebDav(_) | CliStorageConfig::Unconfigured => Ok(None),
    }
}

/// Builds an HTTP `Authorization` header for a read-only Nextcloud `WebDAV` `GET` request using
/// zeroizing buffers marked sensitive so credentials are never printed in diagnostics.
async fn build_webdav_auth_header(
    config: &NextcloudWebDavConfig,
    force_bearer_refresh: bool,
) -> Result<HeaderValue, CliError> {
    match &config.auth {
        NextcloudWebDavAuth::AppPassword { app_password } => {
            let raw = Zeroizing::new(format!(
                "{}:{}",
                config.username,
                app_password.expose_secret()
            ));
            let encoded = Zeroizing::new(BASE64_STANDARD.encode(raw.as_bytes()));
            let value = Zeroizing::new(format!("Basic {}", encoded.as_str()));
            let mut header = HeaderValue::from_str(value.as_str()).map_err(|_| {
                CliError::Storage(StorageError::BackendUnavailable(
                    "invalid Nextcloud WebDAV Basic authorization header".to_owned(),
                ))
            })?;
            header.set_sensitive(true);
            Ok(header)
        }
        NextcloudWebDavAuth::BearerToken { token_provider } => {
            let token = if force_bearer_refresh {
                token_provider.refresh_token().await?
            } else {
                token_provider.access_token().await?
            };
            let value = Zeroizing::new(format!("Bearer {}", token.expose_secret()));
            let mut header = HeaderValue::from_str(value.as_str()).map_err(|_| {
                CliError::Storage(StorageError::BackendUnavailable(
                    "invalid Nextcloud WebDAV Bearer authorization header".to_owned(),
                ))
            })?;
            header.set_sensitive(true);
            Ok(header)
        }
    }
}

/// Builds a hardened `reqwest::Client` mirroring [`NextcloudWebDavBackend::new`]'s HTTPS-only,
/// no-redirect, custom-CA, and timeout invariants for read-only `WebDAV` `GET` requests.
fn build_read_only_webdav_client(config: &NextcloudWebDavConfig) -> Result<Client, CliError> {
    let mut builder = Client::builder()
        .connect_timeout(config.connect_timeout)
        .read_timeout(config.request_timeout)
        .timeout(config.request_timeout)
        .https_only(!config.allow_insecure_http)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("veil-storage/0.1");
    if let Some(ref pem) = config.custom_ca_pem {
        let cert = reqwest::Certificate::from_pem(pem).map_err(|err| {
            CliError::Storage(StorageError::BackendUnavailable(format!(
                "invalid custom Nextcloud CA PEM certificate: {err}"
            )))
        })?;
        builder = builder.add_root_certificate(cert);
    }
    builder.build().map_err(|err| {
        CliError::Storage(StorageError::BackendUnavailable(format!(
            "failed to initialize Nextcloud WebDAV HTTP client: {}",
            err.without_url()
        )))
    })
}

/// Fetches a single opaque blob over Nextcloud `WebDAV` using strictly read-only `GET` (ZERO
/// `MKCOL` collection mutations), enforcing identical HTTPS-only, no-redirect, same-origin,
/// custom-CA, single-refresh Bearer auth, and hard byte-ceiling invariants as
/// [`NextcloudWebDavBackend`].
async fn read_webdav_blob_bounded_read_only(
    config: &NextcloudWebDavConfig,
    storage_ws: &veil_storage::WorkspaceId,
    blob_id: &BlobId,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, CliError> {
    // Delegate full URL, HTTPS/loopback, CA PEM, username, root path, and auth validation to
    // the canonical frozen `veil-storage` constructor.
    let webdav = NextcloudWebDavBackend::new(config.clone())?;
    let blob_url = format!(
        "{}/{}",
        webdav.workspace_collection_url(storage_ws),
        blob_id.as_str()
    );
    let parsed_blob = Url::parse(&blob_url).map_err(|_| {
        CliError::Storage(StorageError::BackendUnavailable(
            "failed to construct Nextcloud WebDAV blob URL".to_owned(),
        ))
    })?;
    let parsed_base = Url::parse(&config.base_url).map_err(|_| {
        CliError::Storage(StorageError::BackendUnavailable(
            "invalid Nextcloud WebDAV base URL".to_owned(),
        ))
    })?;
    if parsed_blob.origin() != parsed_base.origin() {
        return Err(CliError::Storage(StorageError::BackendUnavailable(
            "refusing to send Nextcloud WebDAV credentials to cross-origin URL".to_owned(),
        )));
    }

    let client = build_read_only_webdav_client(config)?;

    let mut auth_header = build_webdav_auth_header(config, false).await?;
    let mut refreshed_once = false;
    let mut resp = loop {
        let candidate = client
            .request(Method::GET, parsed_blob.clone())
            .header(AUTHORIZATION, auth_header.clone())
            .send()
            .await
            .map_err(|err| {
                CliError::Storage(StorageError::Offline(format!(
                    "Nextcloud WebDAV GET failed: {}",
                    err.without_url()
                )))
            })?;
        let status = candidate.status();
        if status.is_redirection() {
            return Err(CliError::Storage(StorageError::BackendUnavailable(
                format!(
                    "Nextcloud WebDAV server returned unexpected HTTP redirect ({}); redirects are disabled for security",
                    status.as_u16()
                ),
            )));
        }
        if status == StatusCode::UNAUTHORIZED
            && !refreshed_once
            && matches!(config.auth, NextcloudWebDavAuth::BearerToken { .. })
        {
            auth_header = build_webdav_auth_header(config, true).await?;
            refreshed_once = true;
            continue;
        }
        break candidate;
    };

    let status = resp.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err(CliError::Storage(StorageError::BackendUnavailable(
            "Nextcloud WebDAV authentication failed (HTTP 401)".to_owned(),
        )));
    }
    if status != StatusCode::OK {
        return Err(CliError::Storage(StorageError::BackendUnavailable(
            format!(
                "Nextcloud WebDAV GET failed with unexpected HTTP status {}",
                status.as_u16()
            ),
        )));
    }

    if let Some(content_len) = resp.content_length()
        && !usize::try_from(content_len).is_ok_and(|len| len <= max_bytes)
    {
        return Err(CliError::Storage(StorageError::StreamError(format!(
            "opaque byte stream exceeded maximum allowed size of {max_bytes} byte(s)"
        ))));
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        CliError::Storage(StorageError::StreamError(format!(
            "Nextcloud WebDAV stream read failed: {}",
            err.without_url()
        )))
    })? {
        let remaining = max_bytes.saturating_sub(bytes.len());
        if chunk.len() > remaining {
            return Err(CliError::Storage(StorageError::StreamError(format!(
                "opaque byte stream exceeded maximum allowed size of {max_bytes} byte(s)"
            ))));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(bytes))
}

/// Reads an opaque ciphertext blob up to `max_bytes` strictly read-only without mutating local
/// directories (`NextcloudLocal`) or remote collections (`NextcloudWebDav`, zero `MKCOL`).
///
/// Returns `Ok(None)` when storage is unconfigured or when the workspace folder/collection or
/// target blob does not exist. All symlink, permission, transport, and size-limit violations
/// fail closed.
pub(crate) async fn read_blob_bounded_read_only(
    ctx: &CommandContext<'_>,
    workspace_id: &WorkspaceId,
    blob_id: &BlobId,
    max_bytes: usize,
) -> Result<Option<(Vec<u8>, String)>, CliError> {
    let storage_ws = workspace_id.to_storage_id()?;
    match &ctx.storage {
        CliStorageConfig::NextcloudLocal { .. } => {
            let Some(mounted) = open_mounted_storage_read_only(ctx, workspace_id).await? else {
                return Ok(None);
            };
            let addr = BlobAddress::new(storage_ws, blob_id.clone());
            match mounted.as_dyn().get_blob(&addr).await {
                Ok(blob) => {
                    let (bytes, meta) = blob.into_bytes_bounded(max_bytes).await?;
                    Ok(Some((bytes, meta.id.as_str().to_owned())))
                }
                Err(StorageError::NotFound { .. }) => Ok(None),
                Err(err) => Err(CliError::Storage(err)),
            }
        }
        CliStorageConfig::NextcloudWebDav(config) => {
            Ok(
                read_webdav_blob_bounded_read_only(config, &storage_ws, blob_id, max_bytes)
                    .await?
                    .map(|bytes| (bytes, blob_id.as_str().to_owned())),
            )
        }
        CliStorageConfig::Unconfigured => Ok(None),
    }
}

/// Executes the full ephemeral key-retrieval handshake against `veil-server` and
/// offline-verifies the returned Ed25519 [`crate::capability::SignedCapabilityClaimDto`]
/// signature, key ID, validity window, resource/version bindings, and single-use nonce.
pub(crate) async fn ephemeral_retrieve_verified(
    ctx: &CommandContext<'_>,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    device_id: &DeviceId,
    access_mode: Option<CapabilityAccessMode>,
) -> Result<KeyEnvelopeAccessResponseDto, CliError> {
    crate::capability::ephemeral_retrieve_verified(
        &ctx.api,
        &ctx.store,
        session,
        ctx.pinned_capability_key_fingerprint.as_deref(),
        workspace_id,
        resource_id,
        device_id,
        access_mode,
        ctx.now(),
    )
    .await
}

/// Executes [`crate::capability::ephemeral_retrieve_best_available`] probing `Editable`
/// first and falling back cleanly to `ViewOnly` when edit authorization is denied.
pub(crate) async fn ephemeral_retrieve_best_available(
    ctx: &CommandContext<'_>,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    resource_id: &ResourceId,
    device_id: &DeviceId,
) -> Result<KeyEnvelopeAccessResponseDto, CliError> {
    crate::capability::ephemeral_retrieve_best_available(
        &ctx.api,
        &ctx.store,
        session,
        ctx.pinned_capability_key_fingerprint.as_deref(),
        workspace_id,
        resource_id,
        device_id,
        ctx.now(),
    )
    .await
}

/// Publishes any pending locally-wrapped WKEK envelopes for `workspace_id` to `veil-server`
/// once the workspace creator has been granted a role on `workspace_id`.
pub(crate) async fn sync_pending_workspace_manifest_envelope(
    ctx: &CommandContext<'_>,
    session: &LocalSession,
    workspace_id: &WorkspaceId,
    device_id: &DeviceId,
) -> Result<bool, CliError> {
    let ws_store = WorkspaceStateStore::from_session_store(&ctx.store);
    let Some(mut state) = ws_store.load_optional(workspace_id)? else {
        return Ok(false);
    };
    if state.pending_wkek_envelopes.is_empty() {
        return Ok(false);
    }
    let Some(manifest_blob_id) = state.manifest_blob_id.clone() else {
        return Ok(false);
    };

    let manifest_res_id = ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID)?;
    let create_res = ctx
        .api
        .create_resource_envelopes(
            &session.access_token,
            session.step_up_token.as_ref(),
            workspace_id,
            &manifest_res_id,
            &manifest_blob_id,
            1,
            &[],
            device_id,
            &state.pending_wkek_envelopes,
        )
        .await;

    match create_res {
        Ok(_) | Err(CliError::Server { status: 409, .. }) => {
            state.pending_wkek_envelopes.clear();
            ws_store.save(workspace_id, &state)?;
            Ok(true)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_text_escapes_ansi_c0_del_c1_bidi_and_preserves_unicode() {
        // Fast-path: ordinary ASCII, Windows paths, and Unicode return Borrowed untouched.
        for safe in [
            "plain/path/doc.pdf",
            r"C:\Users\alice\Documents\report.docx",
            "日本語ドキュメント_résumé_кириллица.md",
        ] {
            let out = sanitize_terminal_text(safe);
            assert!(matches!(out, Cow::Borrowed(_)));
            assert_eq!(out, safe);
        }

        // ANSI CSI, OSC, C0, DEL, C1, line separators, and BiDi overrides/isolates are escaped.
        let hostile = "\x1b[31mred\x1b]0;title\x07\r\n\t\x00\x7f\u{009b}2J\u{202e}fdp.exe\u{2066}iso\u{2069}\u{061c}\u{200e}\u{200f}\u{2028}\u{2029}";
        let out = sanitize_terminal_text(hostile);
        assert!(matches!(out, Cow::Owned(_)));
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\x07'));
        assert!(!out.contains('\r'));
        assert!(!out.contains('\n'));
        assert!(!out.contains('\u{009b}'));
        assert!(!out.contains('\u{202e}'));
        assert!(!out.contains('\u{2066}'));
        assert!(!out.contains('\u{061c}'));
        assert!(out.contains("\\x1b[31mred\\x1b]0;title\\x07\\x0d\\x0a\\x09\\x00\\x7f\\x9b2J"));
        assert!(out.contains(
            "\\u{202e}fdp.exe\\u{2066}iso\\u{2069}\\u{061c}\\u{200e}\\u{200f}\\u{2028}\\u{2029}"
        ));
    }

    #[test]
    fn is_safe_copy_paste_workspace_id_rejects_leading_hyphen_and_non_ws_prefix() {
        for valid in [
            "ws_alpha_1",
            "ws_00000000-0000-4000-8000-000000000001",
            "ws_0123456789abcdef",
        ] {
            assert!(
                is_safe_copy_paste_workspace_id(valid),
                "expected valid workspace ID `{valid}` to be accepted"
            );
        }

        for rejected in [
            "--remove-member",
            "-h",
            "-x",
            "-ws_leading_dash",
            "alpha_1",
            "not_ws_prefix",
            "",
            "ws_bad; rm -rf /",
            "ws_bad$(whoami)",
            "ws_ansi\x1b[31mred",
            "ws_space 1",
        ] {
            assert!(
                !is_safe_copy_paste_workspace_id(rejected),
                "expected hostile/invalid workspace ID `{rejected:?}` to be rejected"
            );
        }
    }
}
