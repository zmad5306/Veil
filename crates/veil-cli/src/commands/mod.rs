//! CLI subcommand implementations (`auth`, `totp`, `device`, `workspace`, `documents`).

pub mod auth;
pub mod device;
pub mod documents;
pub mod totp;
pub mod workspace;

use core::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::Serialize;
use veil_core::{DeviceId, ResourceId, WorkspaceId};
use veil_crypto::{ClientKeyPair, KdfParams, PurgeRegistry, SharedSecretHandle};
use veil_storage::{NextcloudSyncBackend, NextcloudSyncConfig, StorageBackend as _};

use crate::capability::{CapabilityAccessMode, CapabilityPinStore, ExpectedCapabilityContext};
use crate::client::{KeyEnvelopeAccessResponseDto, VeilApiClient};
use crate::envelope_codec::WORKSPACE_MANIFEST_RESOURCE_ID;
use crate::error::CliError;
use crate::keystore::EncryptedDeviceKeystore;
use crate::secret::SecretInput;
use crate::session::{LocalSession, SessionStore};
use crate::workspace_state::WorkspaceStateStore;

/// Clock callback providing the current UTC timestamp for capability expiry and step-up checks.
pub type CliClock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Execution context shared across all CLI subcommands.
///
/// Injecting `input`, `stdout`, `stderr`, `kdf_params`, `sync_root`, and `clock`
/// enables deterministic end-to-end integration tests alongside production terminal execution.
pub struct CommandContext<'a> {
    /// HTTP client targeting the Veil Orchestration Server.
    pub api: VeilApiClient,
    /// Owner-only local session and keystore storage manager.
    pub store: SessionStore,
    /// Configured Nextcloud sync root (`--sync-root` / `VEIL_SYNC_ROOT`).
    pub sync_root: Option<PathBuf>,
    /// Optional explicit SHA-256 fingerprint pin for the server's Ed25519 capability verifying key.
    pub pinned_capability_key_fingerprint: Option<String>,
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
            .field(
                "pinned_capability_key_fingerprint",
                &self.pinned_capability_key_fingerprint,
            )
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

    /// Returns the configured Nextcloud sync root or fails with [`CliError::Config`].
    pub fn require_sync_root(&self) -> Result<PathBuf, CliError> {
        self.sync_root.clone().ok_or_else(|| {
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

/// Prompts for the local device keystore passphrase, unlocks the X25519 [`ClientKeyPair`]
/// into swap-pinned memory registered with `ctx.registry`, and immediately purges the passphrase.
pub(crate) fn unlock_device_keypair(
    ctx: &mut CommandContext<'_>,
    session: &LocalSession,
    device_id: &DeviceId,
    passphrase_stdin: bool,
) -> Result<SharedSecretHandle<ClientKeyPair>, CliError> {
    let keystore = load_device_keystore(ctx, session, device_id)?;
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
    Ok(ctx.registry.register_secret(keypair))
}

/// Opens a [`NextcloudSyncBackend`] rooted at `<sync-root>/Veil` and mounts ONLY
/// the specified authorized `workspace_id`.
pub(crate) async fn open_mounted_nextcloud(
    ctx: &CommandContext<'_>,
    workspace_id: &WorkspaceId,
) -> Result<NextcloudSyncBackend, CliError> {
    let sync_root = ctx.require_sync_root()?;
    let config = NextcloudSyncConfig::from_nextcloud_root(sync_root);
    let backend = NextcloudSyncBackend::new(config)?;
    let storage_ws = workspace_id.to_storage_id()?;
    backend.mount_workspace(&storage_ws).await?;
    Ok(backend)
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
    let server_key = ctx.api.capability_public_key().await?;
    let pin_store = CapabilityPinStore::from_session_store(&ctx.store);
    pin_store.verify_and_pin(
        ctx.api.base_url(),
        &server_key,
        ctx.pinned_capability_key_fingerprint.as_deref(),
        ctx.now(),
    )?;

    let mut exchange = ctx
        .api
        .create_exchange_session(
            &session.access_token,
            session.step_up_token.as_ref(),
            workspace_id,
            resource_id,
            device_id,
            access_mode,
        )
        .await?;

    let retrieve_res = ctx
        .api
        .retrieve_key_envelopes(
            &session.access_token,
            session.step_up_token.as_ref(),
            workspace_id,
            resource_id,
            device_id,
            exchange.exchange_session_id,
            &exchange.retrieval_nonce,
            access_mode,
        )
        .await;

    let response = match retrieve_res {
        Ok(resp) => resp,
        Err(err) => {
            exchange.retrieval_nonce.purge();
            return Err(err);
        }
    };

    let expected = ExpectedCapabilityContext {
        user_id: &session.user_id,
        device_id: device_id.as_str(),
        workspace_id: workspace_id.as_str(),
        resource_id: resource_id.as_str(),
        key_version: response.current_key_version,
        retrieval_nonce: exchange.retrieval_nonce.expose_secret(),
    };
    let verify_res = response
        .capability_claim
        .verify_strict(&server_key, &expected, ctx.now());
    exchange.retrieval_nonce.purge();
    verify_res?;

    Ok(response)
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
